package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

var defaultDirectDoHEndpoints = []string{
	"https://223.5.5.5/dns-query",
	"https://1.12.12.12/dns-query",
}

const (
	directDNSMinTTL  = 30 * time.Second
	directDNSMaxTTL  = 10 * time.Minute
	directDNSDefTTL  = 2 * time.Minute
	directDNSTimeout = 3 * time.Second
)

type cachedDNSRecord struct {
	ips       []net.IP
	expiresAt time.Time
}

// DirectDNSResolver resolves upstream proxy hostnames via IP-literal DoH (:443)
// using physical-interface bypass dialing so Fake-IP TUN DNS interceptors cannot
// poison upstream gateway resolution. Never used for Claude target domains.
type DirectDNSResolver struct {
	mu        sync.RWMutex
	endpoints []string
	cache     map[string]cachedDNSRecord
	dialFn    func(ctx context.Context, network, addr string) (net.Conn, error)
	client    *http.Client
	nowFn     func() time.Time
}

var defaultDirectDNS = NewDirectDNSResolver()

// DefaultDirectDNSResolver returns the process-wide IP-literal DoH resolver.
func DefaultDirectDNSResolver() *DirectDNSResolver {
	return defaultDirectDNS
}

// NewDirectDNSResolver constructs a DirectDNSResolver targeting the given DoH endpoints
// (defaulting to IP-literal AliDNS 223.5.5.5 and DNSPod 1.12.12.12 over HTTPS :443).
func NewDirectDNSResolver(endpoints ...string) *DirectDNSResolver {
	eps := endpoints
	if len(eps) == 0 {
		eps = append([]string(nil), defaultDirectDoHEndpoints...)
	}
	r := &DirectDNSResolver{
		endpoints: eps,
		cache:     make(map[string]cachedDNSRecord),
		nowFn:     time.Now,
	}
	r.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := DialPhysicalBypass(ctx, addr)
		if err == nil {
			return conn, nil
		}
		var d net.Dialer
		d.Timeout = directDNSTimeout
		return d.DialContext(ctx, network, addr)
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return r.dial(ctx, network, addr)
		},
		TLSHandshakeTimeout:   directDNSTimeout,
		ResponseHeaderTimeout: directDNSTimeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       60 * time.Second,
	}
	r.client = &http.Client{
		Transport: tr,
		Timeout:   directDNSTimeout,
	}
	return r
}

func (r *DirectDNSResolver) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	r.mu.RLock()
	fn := r.dialFn
	r.mu.RUnlock()
	if fn != nil {
		return fn(ctx, network, addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func (r *DirectDNSResolver) now() time.Time {
	r.mu.RLock()
	fn := r.nowFn
	r.mu.RUnlock()
	if fn != nil {
		return fn()
	}
	return time.Now()
}

// ClearCache drops all cached DNS entries.
func (r *DirectDNSResolver) ClearCache() {
	r.mu.Lock()
	r.cache = make(map[string]cachedDNSRecord)
	r.mu.Unlock()
}

// ResolveHost resolves host to real (non-Fake-IP) IP addresses via IP-literal DoH :443.
// IP literals return immediately with zero network traffic.
func (r *DirectDNSResolver) ResolveHost(ctx context.Context, host string) ([]net.IP, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return nil, errors.New("主机名为空")
	}
	if ip := net.ParseIP(h); ip != nil {
		return []net.IP{ip}, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	now := r.now()
	r.mu.RLock()
	if rec, ok := r.cache[h]; ok && now.Before(rec.expiresAt) && len(rec.ips) > 0 {
		out := make([]net.IP, len(rec.ips))
		copy(out, rec.ips)
		r.mu.RUnlock()
		return out, nil
	}
	endpoints := append([]string(nil), r.endpoints...)
	client := r.client
	r.mu.RUnlock()

	var lastErr error
	for _, ep := range endpoints {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ips, ttl, err := queryDoHRecord(ctx, client, ep, h, 1) // A record first
		if err != nil {
			// Transport/HTTP/DNS error on this endpoint: fail over to the next DoH endpoint immediately
			// rather than burning another 3s timeout querying AAAA on the same broken endpoint.
			lastErr = err
			continue
		}
		if len(ips) == 0 {
			// Valid NODATA response for A: try AAAA on this working endpoint.
			ips6, ttl6, err6 := queryDoHRecord(ctx, client, ep, h, 28)
			if err6 != nil {
				lastErr = err6
				continue
			}
			if len(ips6) == 0 {
				lastErr = fmt.Errorf("DoH %s 未返回 A/AAAA 记录", ep)
				continue
			}
			ips, ttl = ips6, ttl6
		}

		filtered := make([]net.IP, 0, len(ips))
		for _, ip := range ips {
			if ip == nil || ip.IsUnspecified() || isFakeIPAddr(ip) {
				continue
			}
			filtered = append(filtered, ip)
		}
		if len(filtered) == 0 {
			lastErr = fmt.Errorf("DoH %s 未返回有效非 Fake-IP 地址", ep)
			continue
		}

		if ttl <= 0 {
			ttl = directDNSDefTTL
		} else if ttl < directDNSMinTTL {
			ttl = directDNSMinTTL
		} else if ttl > directDNSMaxTTL {
			ttl = directDNSMaxTTL
		}

		exp := r.now().Add(ttl)
		r.mu.Lock()
		r.cache[h] = cachedDNSRecord{
			ips:       append([]net.IP(nil), filtered...),
			expiresAt: exp,
		}
		r.mu.Unlock()
		return filtered, nil
	}

	if lastErr == nil {
		lastErr = fmt.Errorf("无法解析域名 %s", h)
	}
	return nil, lastErr
}

func queryDoHRecord(ctx context.Context, client *http.Client, endpoint, host string, qtype uint16) ([]net.IP, time.Duration, error) {
	wireQuery, err := buildDNSQuery(host, qtype)
	if err != nil {
		return nil, 0, err
	}

	reqCtx, cancel := context.WithTimeout(ctx, directDNSTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(wireQuery))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message, application/dns-json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16384))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, 0, readErr
	}
	if resp.StatusCode != http.StatusOK {
		// Retry once with RFC 8484 JSON GET if server rejects wire POST (e.g. 405/415).
		if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusUnsupportedMediaType {
			return queryDoHJSON(reqCtx, client, endpoint, host, qtype)
		}
		return nil, 0, fmt.Errorf("DoH HTTP %d", resp.StatusCode)
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "json") {
		return parseDNSJSON(body, qtype)
	}
	return parseDNSWireResponse(body, qtype)
}

func queryDoHJSON(ctx context.Context, client *http.Client, endpoint, host string, qtype uint16) ([]net.IP, time.Duration, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, 0, err
	}
	q := u.Query()
	q.Set("name", host)
	if qtype == 28 {
		q.Set("type", "AAAA")
	} else {
		q.Set("type", "A")
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 16384))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, 0, readErr
	}
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("DoH JSON HTTP %d", resp.StatusCode)
	}
	return parseDNSJSON(body, qtype)
}

func parseDNSJSON(body []byte, qtype uint16) ([]net.IP, time.Duration, error) {
	var parsed struct {
		Status int `json:"Status"`
		Answer []struct {
			Type uint16 `json:"type"`
			TTL  uint32 `json:"TTL"`
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, 0, err
	}
	if parsed.Status != 0 {
		return nil, 0, fmt.Errorf("DNS JSON status=%d", parsed.Status)
	}
	var ips []net.IP
	var minTTL time.Duration
	for _, ans := range parsed.Answer {
		if ans.Type != qtype {
			continue
		}
		ip := net.ParseIP(strings.TrimSpace(ans.Data))
		if ip == nil {
			continue
		}
		if qtype == 1 && ip.To4() == nil {
			continue
		}
		if qtype == 28 && ip.To4() != nil {
			continue
		}
		ips = append(ips, ip)
		if ans.TTL > 0 {
			d := time.Duration(ans.TTL) * time.Second
			if minTTL == 0 || d < minTTL {
				minTTL = d
			}
		}
	}
	return ips, minTTL, nil
}

// buildDNSQuery constructs an RFC 1035 wire-format DNS query packet for host and qtype (1=A, 28=AAAA).
func buildDNSQuery(host string, qtype uint16) ([]byte, error) {
	labels := strings.Split(strings.TrimSuffix(host, "."), ".")
	if len(labels) == 0 {
		return nil, errors.New("无效域名")
	}
	var idBytes [2]byte
	_, _ = rand.Read(idBytes[:])

	buf := make([]byte, 0, 64)
	// Header: ID (2), Flags=0x0100 RD (2), QDCOUNT=1 (2), ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
	buf = append(buf, idBytes[0], idBytes[1], 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("DNS 标签长度无效: %q", label)
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0x00) // root label
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN class
	buf = append(buf, tail[:]...)
	return buf, nil
}

// parseDNSWireResponse extracts A/AAAA records and minimum TTL from an RFC 1035 DNS wire response.
func parseDNSWireResponse(msg []byte, qtype uint16) ([]net.IP, time.Duration, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("DNS 响应报文过短")
	}
	rcode := msg[3] & 0x0F
	if rcode != 0 {
		return nil, 0, fmt.Errorf("DNS 响应错误码 rcode=%d", rcode)
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	var err error
	for i := 0; i < qdCount; i++ {
		off, err = skipDNSName(msg, off)
		if err != nil || off+4 > len(msg) {
			return nil, 0, errors.New("DNS 问题段解析失败")
		}
		off += 4 // QTYPE + QCLASS
	}

	var ips []net.IP
	var minTTL time.Duration
	for i := 0; i < anCount; i++ {
		off, err = skipDNSName(msg, off)
		if err != nil || off+10 > len(msg) {
			return nil, 0, errors.New("DNS 应答段解析失败")
		}
		rType := binary.BigEndian.Uint16(msg[off : off+2])
		rClass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		rTTL := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			return nil, 0, errors.New("DNS RDATA 越界")
		}
		rdata := msg[off : off+rdLen]
		off += rdLen

		if rClass != 1 || rType != qtype {
			continue
		}
		if qtype == 1 && rdLen == 4 {
			ip := make(net.IP, 4)
			copy(ip, rdata)
			ips = append(ips, ip)
		} else if qtype == 28 && rdLen == 16 {
			ip := make(net.IP, 16)
			copy(ip, rdata)
			ips = append(ips, ip)
		} else {
			continue
		}
		if rTTL > 0 {
			d := time.Duration(rTTL) * time.Second
			if minTTL == 0 || d < minTTL {
				minTTL = d
			}
		}
	}
	return ips, minTTL, nil
}

func skipDNSName(msg []byte, off int) (int, error) {
	if off < 0 || off >= len(msg) {
		return 0, errors.New("DNS 偏移越界")
	}
	jumps := 0
	for {
		if off >= len(msg) {
			return 0, errors.New("DNS 名称截断")
		}
		l := int(msg[off])
		if l == 0 {
			return off + 1, nil
		}
		if (l & 0xC0) == 0xC0 {
			if off+2 > len(msg) {
				return 0, errors.New("DNS 压缩指针截断")
			}
			jumps++
			if jumps > 16 {
				return 0, errors.New("DNS 压缩指针循环")
			}
			return off + 2, nil
		}
		if (l & 0xC0) != 0 {
			return 0, errors.New("DNS 非法标签头")
		}
		off += 1 + l
		if off > len(msg) {
			return 0, errors.New("DNS 标签越界")
		}
	}
}

// encodeWindowsIPv4UnicastIF encodes an IPv4 interface index into the network byte order
// (big-endian) 32-bit value required by Windows Winsock2 IP_UNICAST_IF when passed via
// little-endian SetsockoptInt. (IPv6 IPV6_UNICAST_IF uses host byte order directly.)
func encodeWindowsIPv4UnicastIF(ifIndex uint32) uint32 {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ifIndex)
	return binary.LittleEndian.Uint32(b[:])
}

// isWindowsVirtualOrTunAdapterName identifies virtual, VPN, or proxy TUN adapters on Windows
// by friendly name + description. Uses alphanumeric tokenization for "meta" and "tun"/"tun<N>"
// so legitimate vendor NICs whose names happen to contain "meta" (e.g. Metalink) are not excluded.
func isWindowsVirtualOrTunAdapterName(friendly, desc string) bool {
	combined := strings.ToLower(strings.TrimSpace(friendly + " " + desc))
	if combined == "" {
		return false
	}
	for _, kw := range []string{
		"wintun", "sing-box", "singbox", "sing-tun", "mihomo", "clash", "flclash", "hiddify",
		"v2ray", "nekoray", "nekobox", "shadowrocket", "surge", "stash",
		"wireguard", "tailscale", "cloudflare warp", "cloudflarewarp", "warp",
		"tap-windows", "openvpn", "zerotier", "hyper-v", "vethernet",
		"virtualbox", "vmware", "npcap", "loopback", "utun",
	} {
		if strings.Contains(combined, kw) {
			return true
		}
	}
	for _, tok := range splitAlphaNumTokensCore(combined) {
		if tok == "meta" || tok == "tun" || (strings.HasPrefix(tok, "tun") && isAllDigitsCore(tok[len("tun"):])) {
			return true
		}
	}
	return false
}

func splitAlphaNumTokensCore(s string) []string {
	var out []string
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAN := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAN {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			out = append(out, s[start:i])
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

func isAllDigitsCore(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
