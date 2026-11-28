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

// CommonProxyPorts lists popular local HTTP/Mixed proxy ports across macOS & Windows clients
// (Shadowrocket, Clash Verge Rev, Mihomo Party, Surge, Stash, v2rayN, Sing-box).
var CommonProxyPorts = []int{7890, 7897, 6152, 10808, 10809, 7891, 2080, 1087, 1080}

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

// DetectProxyPort finds the active local proxy port using user settings, OS proxy config, and common ports.
// In auto mode the candidates are, in order of preference: the OS proxy port, the saved custom port,
// then CommonProxyPorts. They are dialed concurrently, so a machine without a proxy answers in one
// dial timeout instead of one per port (on Windows a refused loopback dial is not immediate).
func DetectProxyPort(cfg Config, sysPortFn func() int) (int, bool) {
	if !cfg.AutoPort && cfg.CustomPort > 0 {
		return cfg.CustomPort, IsLocalPortOpen(cfg.CustomPort, 300*time.Millisecond)
	}

	var candidates []int
	add := func(p int) {
		if p > 0 && p <= 65535 && !slices.Contains(candidates, p) {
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

	if cfg.CustomPort > 0 {
		return cfg.CustomPort, false
	}
	return 7890, false
}

// FirstOpenPort dials every port at once and returns the first one, in the
// order given, that accepts a connection. It returns as soon as the outcome
// is decided: a preferred port that answers does not wait for the others.
func FirstOpenPort(ports []int, timeout time.Duration) (int, bool) {
	type result struct {
		i    int
		open bool
	}
	results := make(chan result, len(ports))
	for i, p := range ports {
		go func() { results <- result{i, IsLocalPortOpen(p, timeout)} }()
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

// ProbeExitViaProxy queries non-Anthropic public trace endpoints strictly through 127.0.0.1:port,
// over SOCKS5 when the port speaks only SOCKS5. The result carries the port's protocol.
func ProbeExitViaProxy(ctx context.Context, port int) ExitInfo {
	if !IsLocalPortOpen(port, 300*time.Millisecond) {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}
	proto := DetectProxyProtocol(port)
	info := probeExit(ctx, port, proto)
	info.Protocol = proto
	return info
}

func probeExit(ctx context.Context, port int, proto ProxyProtocol) ExitInfo {
	proxyURL, err := url.Parse(ProxyURL(port, proto))
	if err != nil {
		return ExitInfo{Reachable: false, Message: "代理端口格式无效"}
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   3200 * time.Millisecond,
		ResponseHeaderTimeout: 3500 * time.Millisecond,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   4200 * time.Millisecond,
	}
	defer transport.CloseIdleConnections()

	start := time.Now()
	traceEndpoints := []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://1.1.1.1/cdn-cgi/trace",
	}

	for _, ep := range traceEndpoints {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, ep, nil)
		if err != nil {
			continue
		}
		req.Header.Set("User-Agent", "curl/8.7.1")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			ip, cc := parseCdnCgiTrace(string(body))
			if ip != "" {
				return buildExitInfo(ip, cc, time.Since(start))
			}
		}
	}

	// Fallback to ipinfo.io/json
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/json", nil)
	if err == nil {
		req.Header.Set("User-Agent", "curl/8.7.1")
		if resp, err := client.Do(req); err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				var parsed struct {
					IP      string `json:"ip"`
					Country string `json:"country"`
				}
				if json.Unmarshal(body, &parsed) == nil && parsed.IP != "" {
					return buildExitInfo(parsed.IP, parsed.Country, time.Since(start))
				}
			}
		}
	}

	return ExitInfo{
		Reachable: false,
		Message:   "代理端口已开启，但无法连通海外网络",
	}
}

func buildExitInfo(ip, cc string, elapsed time.Duration) ExitInfo {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	restricted, restName := IsRestrictedCountry(cc)
	cName := CountryDisplayName(cc)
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
