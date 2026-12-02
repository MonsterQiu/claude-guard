package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// CommonProxyPorts lists popular local HTTP/Mixed/SOCKS5 proxy ports across macOS & Windows clients
// (Shadowrocket, Clash Verge Rev, Mihomo Party, Surge, Stash, v2rayN, v2rayA, Sing-box, NekoRay).
var CommonProxyPorts = []int{7890, 7897, 7892, 7891, 10809, 10808, 6152, 2080, 20171, 20172, 10800, 1087, 1080}

var (
	probeIPInfoURL = "https://ipinfo.io/json"
	probeIPWhoURL  = "https://ipwho.is/"
	probeTraceURLs = []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://1.1.1.1/cdn-cgi/trace",
	}
)

// IsLocalPortOpen checks if 127.0.0.1:port accepts TCP connections within timeout.
func IsLocalPortOpen(port int, timeout time.Duration) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// DetectProxyPort finds the active local proxy port (excluding Claude Guard's own relay port range)
// using user settings, OS proxy config, and common ports. Candidates are dialed concurrently so
// an offline machine answers in one dial timeout (~300ms) instead of N serial timeouts.
func DetectProxyPort(cfg Config, sysPortFn func() int) (int, bool) {
	if !cfg.AutoPort && cfg.CustomPort > 0 && !IsGuardRelayPort(cfg.CustomPort) {
		return cfg.CustomPort, IsLocalPortOpen(cfg.CustomPort, 300*time.Millisecond)
	}

	var candidates []int
	add := func(p int) {
		if p > 0 && p <= 65535 && !IsGuardRelayPort(p) && !slices.Contains(candidates, p) {
			candidates = append(candidates, p)
		}
	}
	if sysPortFn != nil {
		add(sysPortFn())
	}
	add(cfg.CustomPort)
	for _, p := range CommonProxyPorts {
		add(p)
	}
	if p, ok := FirstOpenPort(candidates, 300*time.Millisecond); ok {
		return p, true
	}

	if cfg.CustomPort > 0 && !IsGuardRelayPort(cfg.CustomPort) {
		return cfg.CustomPort, false
	}
	return 7890, false
}

// FirstOpenPort dials every port concurrently and returns the first one, in preference order,
// that accepts a connection as soon as the outcome is decided.
func FirstOpenPort(ports []int, timeout time.Duration) (int, bool) {
	type result struct {
		i    int
		open bool
	}
	results := make(chan result, len(ports))
	for i, p := range ports {
		go func(idx, port int) { results <- result{idx, IsLocalPortOpen(port, timeout)} }(i, p)
	}
	state := make([]int8, len(ports)) // 0 = pending, 1 = open, -1 = closed
	for range ports {
		r := <-results
		state[r.i] = -1
		if r.open {
			state[r.i] = 1
		}
		for i, s := range state {
			if s == 0 {
				break
			}
			if s == 1 {
				return ports[i], true
			}
		}
	}
	return 0, false
}

// MaskIP redacts the lower half of IPv4 or IPv6 addresses so UI/logs never expose raw IPs.
func MaskIP(ip string) string {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	if strings.Contains(ip, ".") {
		parts := strings.Split(ip, ".")
		if len(parts) == 4 {
			return fmt.Sprintf("%s.%s.*.*", parts[0], parts[1])
		}
	}
	if strings.Contains(ip, ":") {
		parts := strings.Split(ip, ":")
		if len(parts) >= 2 && parts[0] != "" {
			return fmt.Sprintf("%s:%s:*:*::*", parts[0], parts[1])
		}
		return "ipv6::*"
	}
	return ip
}

// CountryDisplayName returns a readable Chinese label for an ISO country code.
func CountryDisplayName(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if name, ok := RestrictedRegions[cc]; ok {
		return name
	}
	if name, ok := RegionNames[cc]; ok {
		return name
	}
	if cc == "" {
		return "未知地区"
	}
	return cc
}

// IsRestrictedCountry reports whether the given ISO country code triggers Anthropic's region block.
func IsRestrictedCountry(cc string) (bool, string) {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if name, ok := RestrictedRegions[cc]; ok {
		return true, name
	}
	return false, ""
}

// ClassifyASNOrg distinguishes datacenter/cloud hosting ASNs from residential/telecom ISP networks.
func ClassifyASNOrg(org string) (nodeType, label string) {
	s := strings.ToLower(strings.TrimSpace(org))
	if s == "" {
		return "", ""
	}
	hostingKeywords := []string{
		"amazon", "aws", "ec2", "google", "gcp", "microsoft", "azure",
		"digitalocean", "vultr", "choopa", "constant company", "linode", "akamai connected cloud",
		"hetzner", "ovh", "contabo", "leaseweb", "oracle", "alibaba", "aliyun", "tencent", "huawei",
		"cloudflare", "m247", "tzulo", "psychz", "sharktech", "multacom", "zenlayer", "datacamp",
		"cdn77", "racknerd", "colocrossing", "frantech", "buyvm", "hostinger", "kamatera",
		"scaleway", "upcloud", "ionos", "equinix", "velia", "dedipath", "teraswitch",
		"dmit", "cloud", "vps", "hosting", "datacenter", "data center", "server",
		"bandwagon", "it7", "lightnode", "clawcloud",
	}
	for _, kw := range hostingKeywords {
		if strings.Contains(s, kw) {
			return "hosting", "机房节点"
		}
	}
	return "isp", "ISP 住宅"
}

// DefaultTimezoneForCountry returns a canonical IANA timezone for a given ISO country code.
func DefaultTimezoneForCountry(cc string) string {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if tz, ok := CountryDefaultTimezones[cc]; ok {
		return tz
	}
	return "America/Los_Angeles"
}

// ResolveEffectiveTimezone computes the exact IANA timezone to inject into Claude processes.
// Returns "" when TimezoneMode == TimezoneSystem (leave OS default untouched).
func ResolveEffectiveTimezone(cfg Config, exit ExitInfo) string {
	mode := strings.TrimSpace(cfg.TimezoneMode)
	if mode == TimezoneSystem {
		return ""
	}
	if mode != "" && mode != TimezoneAuto {
		return mode
	}
	if exit.Reachable && !exit.Restricted {
		if tz := strings.TrimSpace(exit.Timezone); tz != "" && !isMainlandTimezoneName(tz) {
			return tz
		}
		if exit.CountryCode != "" {
			return DefaultTimezoneForCountry(exit.CountryCode)
		}
	}
	return "America/Los_Angeles"
}

func isMainlandTimezoneName(tz string) bool {
	switch strings.TrimSpace(tz) {
	case "Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "Asia/Urumqi", "PRC":
		return true
	default:
		return false
	}
}

// TimezoneOptionLabel returns the UI label for a configured TimezoneMode.
func TimezoneOptionLabel(mode string) string {
	mode = strings.TrimSpace(mode)
	if mode == "" {
		mode = TimezoneAuto
	}
	for _, opt := range TimezoneOptions {
		if opt.Value == mode {
			return opt.Label
		}
	}
	return mode
}

// ProbeExitViaProxy queries non-Anthropic public endpoints strictly through 127.0.0.1:port,
// speaking SOCKS5h when the port only supports SOCKS5. Prefers ipinfo.io/json for city-level
// IANA timezone and ASN/ISP metadata, falling back to Cloudflare cdn-cgi/trace.
func ProbeExitViaProxy(ctx context.Context, port int) ExitInfo {
	if !IsLocalPortOpen(port, 300*time.Millisecond) {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}

	proto := DetectProxyProtocol(port)
	info := probeExit(ctx, port, proto, true)
	info.Protocol = proto
	return info
}

// ProbeExitCountryViaProxy is ProbeExitViaProxy without the ipinfo.io lookup:
// it reads the exit IP and country from Cloudflare's trace alone, which has
// no rate limit, for the watchdog's frequent checks of where Claude exits.
// Its timezone is the country's default and it carries no ASN.
func ProbeExitCountryViaProxy(ctx context.Context, port int) ExitInfo {
	if !IsLocalPortOpen(port, 300*time.Millisecond) {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}
	proto := DetectProxyProtocol(port)
	info := probeExit(ctx, port, proto, false)
	info.Protocol = proto
	return info
}

func probeExit(ctx context.Context, port int, proto ProxyProtocol, details bool) ExitInfo {
	proxyURL, err := url.Parse(ProxyURL(port, proto))
	if err != nil {
		return ExitInfo{Reachable: false, Message: "代理端口格式无效"}
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   5000 * time.Millisecond,
		ResponseHeaderTimeout: 5500 * time.Millisecond,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   7500 * time.Millisecond,
	}
	defer transport.CloseIdleConnections()

	start := time.Now()

	// 1. Try ipinfo.io/json first to capture exact city-level IANA timezone and ASN org
	if details {
		ipinfoCtx, cancelIpinfo := context.WithTimeout(ctx, 4500*time.Millisecond)
		req, err := http.NewRequestWithContext(ipinfoCtx, http.MethodGet, probeIPInfoURL, nil)
		if err == nil {
			req.Header.Set("User-Agent", "curl/8.7.1")
			if resp, err := client.Do(req); err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var parsed struct {
						IP       string `json:"ip"`
						Country  string `json:"country"`
						Timezone string `json:"timezone"`
						Org      string `json:"org"`
					}
					if json.Unmarshal(body, &parsed) == nil && parsed.IP != "" {
						cancelIpinfo()
						return buildExitInfo(parsed.IP, parsed.Country, parsed.Timezone, parsed.Org, time.Since(start))
					}
				}
			}
		}
		cancelIpinfo()

		// 1b. Secondary city-level fallback via ipwho.is when ipinfo.io rate-limits (HTTP 429) or times out
		ipwhoCtx, cancelIpwho := context.WithTimeout(ctx, 4500*time.Millisecond)
		wReq, wErr := http.NewRequestWithContext(ipwhoCtx, http.MethodGet, probeIPWhoURL, nil)
		if wErr == nil {
			wReq.Header.Set("User-Agent", "curl/8.7.1")
			wReq.Header.Set("Accept", "application/json")
			if resp, err := client.Do(wReq); err == nil {
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					var parsed struct {
						Success     *bool  `json:"success"`
						IP          string `json:"ip"`
						CountryCode string `json:"country_code"`
						Connection  struct {
							ASN int    `json:"asn"`
							Org string `json:"org"`
							ISP string `json:"isp"`
						} `json:"connection"`
						Timezone struct {
							ID string `json:"id"`
						} `json:"timezone"`
					}
					if json.Unmarshal(body, &parsed) == nil &&
						(parsed.Success == nil || *parsed.Success) &&
						strings.TrimSpace(parsed.IP) != "" &&
						strings.TrimSpace(parsed.CountryCode) != "" {
						org := strings.TrimSpace(parsed.Connection.Org)
						if org == "" {
							org = strings.TrimSpace(parsed.Connection.ISP)
						}
						if parsed.Connection.ASN > 0 && org != "" && !strings.HasPrefix(strings.ToUpper(org), "AS") {
							org = fmt.Sprintf("AS%d %s", parsed.Connection.ASN, org)
						}
						cancelIpwho()
						return buildExitInfo(parsed.IP, parsed.CountryCode, parsed.Timezone.ID, org, time.Since(start))
					}
				}
			}
		}
		cancelIpwho()
	}

	// 2. Fallback to Cloudflare cdn-cgi/trace + country-to-timezone mapping
	for _, ep := range probeTraceURLs {
		tReq, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		tReq.Header.Set("User-Agent", "curl/8.7.1")
		resp, err := client.Do(tReq)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			ip, cc := parseCdnCgiTrace(string(body))
			if ip != "" {
				return buildExitInfo(ip, cc, DefaultTimezoneForCountry(cc), "", time.Since(start))
			}
		}
	}

	return ExitInfo{
		Reachable: false,
		Message:   "代理通道不可用或无法连通海外网络",
	}
}

// ProbeDomainExitTrace checks the actual exit IP & country used when routing to a target domain's
// Cloudflare edge (/cdn-cgi/trace) via 127.0.0.1:port, detecting proxy split-routing mismatches.
func ProbeDomainExitTrace(ctx context.Context, port int, proto ProxyProtocol, traceURL string) (rawIP, country string, ok bool) {
	proxyURL, err := url.Parse(ProxyURL(port, proto))
	if err != nil {
		return "", "", false
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   4500 * time.Millisecond,
		ResponseHeaderTimeout: 5000 * time.Millisecond,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 6000 * time.Millisecond}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return "", "", false
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", false
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", false
	}
	ip, loc := parseCdnCgiTrace(string(body))
	if ip == "" || loc == "" {
		return "", "", false
	}
	return ip, loc, true
}

func buildExitInfo(ip, cc, tz, org string, elapsed time.Duration) ExitInfo {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	tz = strings.TrimSpace(tz)
	org = strings.TrimSpace(org)
	restricted, restName := IsRestrictedCountry(cc)
	if tz == "" && cc != "" && !restricted {
		tz = DefaultTimezoneForCountry(cc)
	}
	cName := CountryDisplayName(cc)
	nodeType, nodeLabel := ClassifyASNOrg(org)
	msg := "出口地区受支持"
	if restricted {
		msg = fmt.Sprintf("高危受限地区：%s (%s)", restName, cc)
	}
	return ExitInfo{
		Reachable:     true,
		RawIP:         ip,
		MaskedIP:      MaskIP(ip),
		CountryCode:   cc,
		CountryName:   cName,
		Timezone:      tz,
		Org:           org,
		NodeType:      nodeType,
		NodeLabel:     nodeLabel,
		Restricted:    restricted,
		Message:       msg,
		LatencyMillis: elapsed.Milliseconds(),
	}
}

func parseCdnCgiTrace(body string) (ip, loc string) {
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		if idx := strings.IndexByte(line, '='); idx > 0 {
			k := strings.TrimSpace(line[:idx])
			v := strings.TrimSpace(line[idx+1:])
			switch k {
			case "ip":
				ip = v
			case "loc":
				loc = strings.ToUpper(v)
			}
		}
	}
	return ip, loc
}
