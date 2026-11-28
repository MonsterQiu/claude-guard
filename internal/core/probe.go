package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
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
func DetectProxyPort(cfg Config, sysPortFn func() int) (int, bool) {
	if !cfg.AutoPort && cfg.CustomPort > 0 {
		return cfg.CustomPort, IsLocalPortOpen(cfg.CustomPort, 300*time.Millisecond)
	}

	if sysPortFn != nil {
		if sp := sysPortFn(); sp > 0 && IsLocalPortOpen(sp, 300*time.Millisecond) {
			return sp, true
		}
	}

	if cfg.CustomPort > 0 && IsLocalPortOpen(cfg.CustomPort, 250*time.Millisecond) {
		return cfg.CustomPort, true
	}

	for _, p := range CommonProxyPorts {
		if IsLocalPortOpen(p, 200*time.Millisecond) {
			return p, true
		}
	}

	if cfg.CustomPort > 0 {
		return cfg.CustomPort, false
	}
	return 7890, false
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
	// Auto-match exit node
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

// ProbeExitViaProxy queries non-Anthropic public endpoints strictly through 127.0.0.1:port.
// Prefers ipinfo.io/json for exact city-level IANA timezone, with Cloudflare trace fallback.
func ProbeExitViaProxy(ctx context.Context, port int) ExitInfo {
	if !IsLocalPortOpen(port, 300*time.Millisecond) {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}

	proxyURL, err := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	if err != nil {
		return ExitInfo{Reachable: false, Message: "代理端口格式无效"}
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   2800 * time.Millisecond,
		ResponseHeaderTimeout: 3000 * time.Millisecond,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   3600 * time.Millisecond,
	}
	defer transport.CloseIdleConnections()

	start := time.Now()

	// 1. Try ipinfo.io/json first to capture exact city-level IANA timezone (e.g. America/Los_Angeles vs America/New_York)
	ipinfoCtx, cancelIpinfo := context.WithTimeout(ctx, 2600*time.Millisecond)
	req, err := http.NewRequestWithContext(ipinfoCtx, http.MethodGet, "https://ipinfo.io/json", nil)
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
				}
				if json.Unmarshal(body, &parsed) == nil && parsed.IP != "" {
					cancelIpinfo()
					return buildExitInfo(parsed.IP, parsed.Country, parsed.Timezone, time.Since(start))
				}
			}
		}
	}
	cancelIpinfo()

	// 2. Fallback to Cloudflare cdn-cgi/trace + country-to-timezone mapping
	for _, ep := range []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://1.1.1.1/cdn-cgi/trace",
	} {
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
				return buildExitInfo(ip, cc, DefaultTimezoneForCountry(cc), time.Since(start))
			}
		}
	}

	return ExitInfo{
		Reachable: false,
		Message:   "代理端口已开启，但无法连通海外网络",
	}
}

func buildExitInfo(ip, cc, tz string, elapsed time.Duration) ExitInfo {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	tz = strings.TrimSpace(tz)
	restricted, restName := IsRestrictedCountry(cc)
	if tz == "" && cc != "" && !restricted {
		tz = DefaultTimezoneForCountry(cc)
	}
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
		Timezone:      tz,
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
