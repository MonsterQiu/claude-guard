package core

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProxyProtocol is what a local proxy port speaks.
type ProxyProtocol string

const (
	ProtoUnknown ProxyProtocol = ""
	ProtoHTTP    ProxyProtocol = "http"
	ProtoSOCKS5  ProxyProtocol = "socks5"
	ProtoMixed   ProxyProtocol = "mixed" // HTTP and SOCKS5 on one port
)

// SupportsHTTP reports whether HTTP_PROXY-style clients (Claude Code) can use the port.
func (p ProxyProtocol) SupportsHTTP() bool { return p != ProtoSOCKS5 }

const (
	proxyProtoCacheTTL        = 15 * time.Second
	proxyProtoNegCacheTTL     = 2 * time.Second
	proxyProtoCacheMaxEntries = 128
	proxyProbeDialTimeout     = 200 * time.Millisecond
	proxyProbeIOTimeout       = 400 * time.Millisecond
	optimistic200Wait         = 30 * time.Millisecond
)

type cachedProxyProfile struct {
	profile  ProxyProfile
	cachedAt time.Time
}

var (
	proxyProtoCacheMu sync.RWMutex
	proxyProtoCache   = make(map[string]cachedProxyProfile)
)

// InvalidateProxyProtocolCache clears all cached per-endpoint protocol detection results
// and Fake-IP DNS probe results. Call after network transitions or local proxy restarts.
func InvalidateProxyProtocolCache() {
	proxyProtoCacheMu.Lock()
	proxyProtoCache = make(map[string]cachedProxyProfile)
	proxyProtoCacheMu.Unlock()
	InvalidateFakeIPCache()
}

// DetectProxyProtocol asks 127.0.0.1:port whether it speaks HTTP CONNECT, SOCKS5, or both,
// using cached closed-port CONNECT and SOCKS5 auth-aware probes. Ports that require
// authentication or belong to Furci itself (SelfLoop) are treated as unusable (ProtoUnknown).
func DetectProxyProtocol(port int) ProxyProtocol {
	if port <= 0 || port > 65535 {
		return ProtoUnknown
	}
	prof := ProbeProxyEndpoint(context.Background(), "127.0.0.1", port)
	if prof.SelfLoop || prof.RequiresAuth {
		return ProtoUnknown
	}
	return prof.Proto
}

// ProbeProxyEndpoint probes host:port with per-endpoint TTL caching and returns its full ProxyProfile.
func ProbeProxyEndpoint(ctx context.Context, host string, port int) ProxyProfile {
	return probeProxyEndpointCached(ctx, host, port, "")
}

func probeProxyEndpointCached(ctx context.Context, host string, port int, sharedClosedTarget string) ProxyProfile {
	host = normalizeProxyHost(host)
	if port <= 0 || port > 65535 {
		return ProxyProfile{Host: host, Port: port, Proto: ProtoUnknown}
	}
	key := net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))

	proxyProtoCacheMu.RLock()
	entry, ok := proxyProtoCache[key]
	proxyProtoCacheMu.RUnlock()
	if ok {
		ttl := proxyProtoCacheTTL
		if entry.profile.Proto == ProtoUnknown {
			ttl = proxyProtoNegCacheTTL
		}
		if time.Since(entry.cachedAt) < ttl {
			return entry.profile
		}
	}

	prof := probeProxyEndpointUncached(ctx, host, port, sharedClosedTarget)
	now := time.Now()
	proxyProtoCacheMu.Lock()
	if _, exists := proxyProtoCache[key]; !exists && len(proxyProtoCache) >= proxyProtoCacheMaxEntries {
		for k, v := range proxyProtoCache {
			ttl := proxyProtoCacheTTL
			if v.profile.Proto == ProtoUnknown {
				ttl = proxyProtoNegCacheTTL
			}
			if now.Sub(v.cachedAt) >= ttl {
				delete(proxyProtoCache, k)
			}
		}
		for len(proxyProtoCache) >= proxyProtoCacheMaxEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range proxyProtoCache {
				if oldestKey == "" || v.cachedAt.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.cachedAt
				}
			}
			if oldestKey == "" {
				break
			}
			delete(proxyProtoCache, oldestKey)
		}
	}
	proxyProtoCache[key] = cachedProxyProfile{profile: prof, cachedAt: now}
	proxyProtoCacheMu.Unlock()
	return prof
}

func normalizeProxyHost(host string) string {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		h = strings.TrimSpace(h[1 : len(h)-1])
	}
	if h == "" {
		return "127.0.0.1"
	}
	return h
}

func ephemeralClosedAddr() string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "127.0.0.1:1"
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

type httpProbeOutcome struct {
	tcpOpen          bool
	isProxy          bool
	requiresAuth     bool
	optimistic200    bool
	selfLoop         bool
	rejectedNonProxy bool
}

type socksProbeOutcome struct {
	tcpOpen      bool
	usableNoAuth bool
	requiresAuth bool
}

func probeProxyEndpointUncached(ctx context.Context, host string, port int, closedTarget string) ProxyProfile {
	if ctx == nil {
		ctx = context.Background()
	}
	if closedTarget == "" {
		closedTarget = ephemeralClosedAddr()
	}

	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	httpCh := make(chan httpProbeOutcome, 1)
	socksCh := make(chan socksProbeOutcome, 1)
	go func() { httpCh <- probeHTTPProxyEndpoint(probeCtx, host, port, closedTarget) }()
	go func() { socksCh <- probeSOCKS5Endpoint(probeCtx, host, port) }()

	var httpRes httpProbeOutcome
	var socksRes socksProbeOutcome
	var haveHTTP, haveSOCKS bool

	// Wait for both probes, but if HTTP already confirmed a proxy and SOCKS5 stalls
	// (common on HTTP-only servers whose HTTP parser blocks waiting for '\n' on binary
	// SOCKS5 bytes), give SOCKS5 a brief grace window and move on without blocking.
	socksGrace := 35 * time.Millisecond
	if !isLoopbackHost(host) {
		socksGrace = 120 * time.Millisecond
	}
	var graceTimer *time.Timer
	var graceC <-chan time.Time
	defer func() {
		if graceTimer != nil {
			graceTimer.Stop()
		}
	}()

	for !haveHTTP || !haveSOCKS {
		select {
		case httpRes = <-httpCh:
			haveHTTP = true
			if httpRes.selfLoop {
				cancel()
				haveSOCKS = true
			} else if httpRes.isProxy && !haveSOCKS {
				graceTimer = time.NewTimer(socksGrace)
				graceC = graceTimer.C
			}
		case socksRes = <-socksCh:
			haveSOCKS = true
		case <-graceC:
			cancel()
			haveSOCKS = true
		}
	}

	prof := ProxyProfile{
		Host:             host,
		Port:             port,
		Optimistic200:    httpRes.optimistic200,
		SelfLoop:         httpRes.selfLoop,
		tcpOpen:          httpRes.tcpOpen || socksRes.tcpOpen,
		rejectedNonProxy: httpRes.rejectedNonProxy && !socksRes.usableNoAuth && !socksRes.requiresAuth,
	}

	if httpRes.selfLoop {
		prof.Proto = ProtoHTTP
		return prof
	}

	httpUsable := httpRes.isProxy && !httpRes.requiresAuth
	socksUsable := socksRes.usableNoAuth

	switch {
	case httpUsable && socksUsable:
		prof.Proto = ProtoMixed
	case httpUsable:
		prof.Proto = ProtoHTTP
	case socksUsable:
		prof.Proto = ProtoSOCKS5
	case httpRes.requiresAuth && socksRes.requiresAuth:
		prof.Proto = ProtoMixed
		prof.RequiresAuth = true
	case httpRes.requiresAuth:
		prof.Proto = ProtoHTTP
		prof.RequiresAuth = true
	case socksRes.requiresAuth:
		prof.Proto = ProtoSOCKS5
		prof.RequiresAuth = true
	default:
		prof.Proto = ProtoUnknown
	}
	return prof
}

func dialProbeTarget(ctx context.Context, host string, port int) (net.Conn, error) {
	dialTimeout := proxyProbeDialTimeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem <= 0 {
			return nil, context.DeadlineExceeded
		} else if rem < dialTimeout {
			dialTimeout = rem
		}
	}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	ioTimeout := proxyProbeIOTimeout
	if dl, ok := ctx.Deadline(); ok {
		if rem := time.Until(dl); rem < ioTimeout {
			ioTimeout = rem
		}
	}
	if ioTimeout <= 0 {
		_ = conn.Close()
		return nil, context.DeadlineExceeded
	}
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	return conn, nil
}

// probeSOCKS5Endpoint sends {0x05, 0x02, 0x00, 0x02} offering both no-auth (0x00)
// and username/password (0x02) so servers requiring credentials reply 0x02 instead
// of being misclassified as usable unauthenticated SOCKS5 proxies.
func probeSOCKS5Endpoint(ctx context.Context, host string, port int) socksProbeOutcome {
	conn, err := dialProbeTarget(ctx, host, port)
	if err != nil {
		return socksProbeOutcome{}
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	if _, err := conn.Write([]byte{0x05, 0x02, 0x00, 0x02}); err != nil {
		return socksProbeOutcome{tcpOpen: true}
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return socksProbeOutcome{tcpOpen: true}
	}
	if reply[0] != 0x05 {
		return socksProbeOutcome{tcpOpen: true}
	}
	switch reply[1] {
	case 0x00:
		return socksProbeOutcome{tcpOpen: true, usableNoAuth: true}
	case 0x02:
		return socksProbeOutcome{tcpOpen: true, requiresAuth: true}
	default:
		return socksProbeOutcome{tcpOpen: true}
	}
}

// probeHTTPProxyEndpoint sends CONNECT to a freshly closed ephemeral loopback port.
// Distinguishes:
//   - X-Furci-Relay header            -> SelfLoop
//   - 200 followed by EOF/RST/timeout -> Optimistic200 proxy (Clash/Mihomo/FlClash)
//   - 407                             -> RequiresAuth HTTP proxy
//   - 403/502/503/504                 -> standard eager HTTP proxy
//   - 400/404/405/30x/HTML            -> non-proxy web/dev server (rejected)
func probeHTTPProxyEndpoint(ctx context.Context, host string, port int, closedTarget string) httpProbeOutcome {
	conn, err := dialProbeTarget(ctx, host, port)
	if err != nil {
		return httpProbeOutcome{}
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

	if !isValidConnectHostPort(closedTarget) {
		return httpProbeOutcome{tcpOpen: true}
	}
	reqLine := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", closedTarget, closedTarget)
	if _, err := io.WriteString(conn, reqLine); err != nil {
		return httpProbeOutcome{tcpOpen: true}
	}

	br := bufio.NewReader(conn)
	resp, err := readBoundedHTTPConnectResponse(br)
	if err != nil {
		return httpProbeOutcome{tcpOpen: true}
	}
	defer resp.Body.Close()

	if resp.Header.Get("X-Furci-Relay") != "" {
		return httpProbeOutcome{tcpOpen: true, isProxy: true, selfLoop: true}
	}

	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	isHTML := strings.Contains(ct, "text/html")

	switch resp.StatusCode {
	case http.StatusProxyAuthRequired:
		return httpProbeOutcome{tcpOpen: true, isProxy: true, requiresAuth: true}
	case http.StatusForbidden, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return httpProbeOutcome{tcpOpen: true, isProxy: true}
	case http.StatusOK:
		if isHTML || resp.ContentLength > 0 {
			return httpProbeOutcome{tcpOpen: true, rejectedNonProxy: true}
		}
		// Inspect any buffered bytes or wait briefly for EOF/RST/timeout on the closed target.
		waitDeadline := time.Now().Add(optimistic200Wait)
		if dl, ok := ctx.Deadline(); ok && dl.Before(waitDeadline) {
			waitDeadline = dl
		}
		_ = conn.SetReadDeadline(waitDeadline)
		var peek [8]byte
		n, rErr := br.Read(peek[:])
		if n > 0 {
			sample := strings.ToLower(strings.TrimSpace(string(peek[:n])))
			if strings.HasPrefix(sample, "<") || strings.HasPrefix(sample, "<!") {
				return httpProbeOutcome{tcpOpen: true, rejectedNonProxy: true}
			}
		}
		// Closed port cannot legitimately produce an active tunnel; EOF/RST/timeout confirms optimistic 200.
		if rErr != nil || n == 0 {
			return httpProbeOutcome{tcpOpen: true, isProxy: true, optimistic200: true}
		}
		return httpProbeOutcome{tcpOpen: true, isProxy: true, optimistic200: true}
	case http.StatusBadRequest:
		// Reject ordinary web/dev servers returning 400 unless explicit proxy headers are present.
		if !isHTML && (resp.Header.Get("Proxy-Agent") != "" || resp.Header.Get("Via") != "") {
			return httpProbeOutcome{tcpOpen: true, isProxy: true}
		}
		return httpProbeOutcome{tcpOpen: true, rejectedNonProxy: true}
	default:
		// 30x, 404, 405, 501, etc. belong to non-proxy web/dev servers.
		return httpProbeOutcome{tcpOpen: true, rejectedNonProxy: true}
	}
}

// ProxyURL is the URL clients use for the port, socks5h:// when it speaks only SOCKS5.
func ProxyURL(port int, proto ProxyProtocol) string {
	return ProxyURLForHost("127.0.0.1", port, proto)
}

// ProxyURLForHost builds the client proxy URL for an arbitrary host and port.
func ProxyURLForHost(host string, port int, proto ProxyProtocol) string {
	addr := net.JoinHostPort(normalizeProxyHost(host), strconv.Itoa(port))
	if proto == ProtoSOCKS5 {
		return "socks5h://" + addr
	}
	return "http://" + addr
}
