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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CommonProxyPorts lists popular local HTTP/Mixed/SOCKS5 proxy ports across macOS & Windows clients
// (Shadowrocket, Clash Verge Rev, Mihomo Party, Hiddify, Surge, Stash, v2rayN, v2rayA, Sing-box, NekoRay).
var CommonProxyPorts = []int{7890, 7897, 7892, 7891, 12334, 10809, 10808, 6152, 6153, 2081, 2080, 20171, 20172, 10800, 1087, 1080}

const (
	ipinfoRateLimitCooldown = 30 * time.Minute
	ipMetaCacheTTL          = 6 * time.Hour
	ipMetaCacheMaxEntries   = 128
)

type cachedIPMeta struct {
	CountryCode string
	Timezone    string
	Org         string
	NodeType    string
	NodeLabel   string
	CachedAt    time.Time
}

var (
	probeIPInfoURL = "https://ipinfo.io/json"
	probeIPWhoURL  = "https://ipwho.is/"
	probeTraceURLs = []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://1.1.1.1/cdn-cgi/trace",
	}
	probeStaggerDelay = 1200 * time.Millisecond
	// How much longer to wait for a lookup of the exit IP under way, once a trace told the
	// country but the country has several timezones.
	probeTimezoneGrace = 1500 * time.Millisecond

	probeStateMu        sync.RWMutex
	ipinfoCooldownUntil time.Time
	probeMetaCache      = make(map[string]cachedIPMeta)
	probeNow            = time.Now
)

func resetProbeCacheForTest() {
	probeStateMu.Lock()
	ipinfoCooldownUntil = time.Time{}
	probeMetaCache = make(map[string]cachedIPMeta)
	probeNow = time.Now
	probeStateMu.Unlock()
}

func setProbeNowForTest(fn func() time.Time) {
	probeStateMu.Lock()
	if fn == nil {
		probeNow = time.Now
	} else {
		probeNow = fn
	}
	probeStateMu.Unlock()
}

func currentProbeTime() time.Time {
	probeStateMu.RLock()
	fn := probeNow
	probeStateMu.RUnlock()
	return fn()
}

func isIPInfoCoolingDown(now time.Time) bool {
	probeStateMu.RLock()
	until := ipinfoCooldownUntil
	probeStateMu.RUnlock()
	return !until.IsZero() && now.Before(until)
}

func markIPInfoRateLimited(now time.Time) {
	probeStateMu.Lock()
	ipinfoCooldownUntil = now.Add(ipinfoRateLimitCooldown)
	probeStateMu.Unlock()
}

func storeCachedIPMeta(info ExitInfo, now time.Time) {
	ip := strings.TrimSpace(info.RawIP)
	cc := strings.ToUpper(strings.TrimSpace(info.CountryCode))
	if ip == "" || cc == "" {
		return
	}
	probeStateMu.Lock()
	defer probeStateMu.Unlock()

	if _, exists := probeMetaCache[ip]; !exists && len(probeMetaCache) >= ipMetaCacheMaxEntries {
		for k, v := range probeMetaCache {
			if now.Sub(v.CachedAt) > ipMetaCacheTTL {
				delete(probeMetaCache, k)
			}
		}
		if len(probeMetaCache) >= ipMetaCacheMaxEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range probeMetaCache {
				if oldestKey == "" || v.CachedAt.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.CachedAt
				}
			}
			if oldestKey != "" {
				delete(probeMetaCache, oldestKey)
			}
		}
	}

	probeMetaCache[ip] = cachedIPMeta{
		CountryCode: cc,
		Timezone:    strings.TrimSpace(info.Timezone),
		Org:         strings.TrimSpace(info.Org),
		NodeType:    info.NodeType,
		NodeLabel:   info.NodeLabel,
		CachedAt:    now,
	}
}

func lookupCachedIPMeta(rawIP string, now time.Time) (cachedIPMeta, bool) {
	ip := strings.TrimSpace(rawIP)
	if ip == "" {
		return cachedIPMeta{}, false
	}
	probeStateMu.RLock()
	meta, ok := probeMetaCache[ip]
	probeStateMu.RUnlock()
	if !ok || now.Sub(meta.CachedAt) > ipMetaCacheTTL {
		return cachedIPMeta{}, false
	}
	return meta, true
}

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

// DetectProxyPort finds the active local proxy port (excluding Furci's own relay port range)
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
// speaking SOCKS5h when the port only supports SOCKS5. Prefers ipinfo.io/json (or ipwho.is while
// ipinfo.io cools down after HTTP 429) for city-level IANA timezone and ASN/ISP metadata, falling
// back to Cloudflare cdn-cgi/trace enriched with cached per-IP metadata.
func ProbeExitViaProxy(ctx context.Context, port int) ExitInfo {
	if !IsLocalPortOpen(port, 300*time.Millisecond) {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}

	proto := ProtoHTTP
	if !IsGuardRelayPort(port) {
		proto = DetectProxyProtocol(port)
	}
	info := probeExit(ctx, port, proto, true)
	info.Protocol = proto
	return info
}

// ProbeExitCountryViaProxy is ProbeExitViaProxy without the ipinfo.io lookup:
// it reads the exit IP and country from Cloudflare's trace alone, which has
// no rate limit, for the watchdog's frequent checks of where Claude exits,
// enriching timezone and ASN metadata from the in-memory per-IP cache when available.
func ProbeExitCountryViaProxy(ctx context.Context, port int) ExitInfo {
	if !IsLocalPortOpen(port, 300*time.Millisecond) {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}
	proto := ProtoHTTP
	if !IsGuardRelayPort(port) {
		proto = DetectProxyProtocol(port)
	}
	info := probeExit(ctx, port, proto, false)
	info.Protocol = proto
	return info
}

// ProbeExitViaDirectHTTPProxy probes the exit IP and full metadata strictly through an explicit
// local HTTP CONNECT proxy at 127.0.0.1:port without running DetectProxyProtocol (zero loopback
// CONNECT probe and zero proxyProtoCache insertion). When useRelayTimeouts is true, applies the
// 2-hop guard relay timeout budget even for ephemeral ports (e.g. serveBypassProbeProxy).
func ProbeExitViaDirectHTTPProxy(ctx context.Context, port int, useRelayTimeouts bool) ExitInfo {
	if port <= 0 || port > 65535 {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}
	info := probeExitWithBudget(ctx, port, ProtoHTTP, true, useRelayTimeouts)
	info.Protocol = ProtoHTTP
	return info
}

// ProbeExitCountryViaDirectHTTPProxy probes the exit IP and country via trace endpoints strictly
// through an explicit local HTTP CONNECT proxy at 127.0.0.1:port without running DetectProxyProtocol
// (zero loopback CONNECT probe and zero proxyProtoCache insertion).
func ProbeExitCountryViaDirectHTTPProxy(ctx context.Context, port int, useRelayTimeouts bool) ExitInfo {
	if port <= 0 || port > 65535 {
		return ExitInfo{
			Reachable: false,
			Message:   "未检测到本地代理监听端口",
		}
	}
	info := probeExitWithBudget(ctx, port, ProtoHTTP, false, useRelayTimeouts)
	info.Protocol = ProtoHTTP
	return info
}

type probeBudget struct {
	tlsHandshake   time.Duration
	responseHeader time.Duration
	ipinfo         time.Duration
	ipwho          time.Duration
	ipwhoReserve   time.Duration
	trace          time.Duration
}

// probeTimeouts scales per-request probe budgets for 2-hop dedicated relays
// (127.0.0.1:17890..17899 -> local jump proxy -> residential static IP -> target),
// where normal cross-border handshakes take 3.5-5.5s and would otherwise get cut off
// prematurely before DialAuto's 5s chain attempt budget finishes or when ipinfo.io returns 429.
func probeTimeouts(port int) probeBudget {
	return probeTimeoutsForRelay(IsGuardRelayPort(port))
}

func probeTimeoutsForRelay(useRelayTimeouts bool) probeBudget {
	if useRelayTimeouts {
		return probeBudget{
			tlsHandshake:   6500 * time.Millisecond,
			responseHeader: 7000 * time.Millisecond,
			ipinfo:         7500 * time.Millisecond,
			ipwho:          7500 * time.Millisecond,
			ipwhoReserve:   3500 * time.Millisecond,
			trace:          7500 * time.Millisecond,
		}
	}
	return probeBudget{
		tlsHandshake:   4000 * time.Millisecond,
		responseHeader: 4500 * time.Millisecond,
		ipinfo:         5000 * time.Millisecond,
		ipwho:          5000 * time.Millisecond,
		ipwhoReserve:   2200 * time.Millisecond,
		trace:          5000 * time.Millisecond,
	}
}

type probeStep struct {
	kind string // "ipinfo" | "ipwho" | "trace"
	url  string
}

type probeStepResult struct {
	info      ExitInfo
	ok        bool
	authErr   bool
	lookup    bool // from a service that looks up the exit IP, not a mere trace
	guessedTZ bool // the timezone is only a guess, see GuessExitTimezone
}

func probeExit(ctx context.Context, port int, proto ProxyProtocol, details bool) ExitInfo {
	return probeExitWithBudget(ctx, port, proto, details, IsGuardRelayPort(port))
}

func probeExitWithBudget(ctx context.Context, port int, proto ProxyProtocol, details bool, useRelayTimeouts bool) ExitInfo {
	if ctx == nil {
		ctx = context.Background()
	}
	proxyURL, err := url.Parse(ProxyURL(port, proto))
	if err != nil {
		return ExitInfo{Reachable: false, Message: "代理端口格式无效"}
	}

	var proxyAuthErr atomic.Bool
	budget := probeTimeoutsForRelay(useRelayTimeouts)
	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   budget.tlsHandshake,
		ResponseHeaderTimeout: budget.responseHeader,
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
			if resp != nil && (resp.StatusCode == http.StatusProxyAuthRequired || resp.Header.Get("X-Furci-Auth-Error") != "") {
				proxyAuthErr.Store(true)
			}
			return nil
		},
	}
	if useRelayTimeouts || IsGuardRelayPort(port) {
		transport.ProxyConnectHeader = http.Header{probeHeader: {probeToken}}
	}
	client := &http.Client{
		Transport: transport,
	}
	defer transport.CloseIdleConnections()

	steps := buildProbeSteps(details)
	if len(steps) == 0 {
		return ExitInfo{Reachable: false, Message: "代理通道不可用或无法连通海外网络"}
	}

	start := time.Now()
	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	resCh := make(chan probeStepResult, len(steps))
	lookups := 0 // in flight
	launch := func(step probeStep) {
		if step.kind != "trace" {
			lookups++
		}
		go func(st probeStep) {
			res := executeProbeStep(raceCtx, client, &proxyAuthErr, port, st, budget, start)
			res.lookup = st.kind != "trace"
			resCh <- res
		}(step)
	}

	stagger := probeStaggerDelay
	if stagger <= 0 {
		stagger = 1200 * time.Millisecond
	}

	nextIdx := 0
	inFlight := 0
	launch(steps[nextIdx])
	nextIdx++
	inFlight++

	var timer *time.Timer
	var timerC <-chan time.Time
	armTimer := func() {
		if timer != nil {
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
		}
		if nextIdx < len(steps) {
			if timer == nil {
				timer = time.NewTimer(stagger)
			} else {
				timer.Reset(stagger)
			}
			timerC = timer.C
		} else {
			timerC = nil
		}
	}
	armTimer()
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()

	// traced is an answer whose timezone is a guess, held back for a lookup still under way.
	var traced *ExitInfo
	var graceC <-chan time.Time

	for inFlight > 0 || nextIdx < len(steps) {
		if traced != nil && lookups == 0 {
			break
		}
		if inFlight == 0 && nextIdx < len(steps) {
			launch(steps[nextIdx])
			nextIdx++
			inFlight++
			armTimer()
			continue
		}

		select {
		case res := <-resCh:
			inFlight--
			if res.lookup {
				lookups--
			}
			if res.authErr {
				raceCancel()
				return ExitInfo{
					Reachable: false,
					Message:   "专属 IP 账号或密码认证失败 (407)",
				}
			}
			switch {
			case !res.ok:
			case traced == nil && res.guessedTZ && lookups > 0:
				info := res.info
				traced = &info
				nextIdx, timerC = len(steps), nil
				grace := time.NewTimer(probeTimezoneGrace)
				defer grace.Stop()
				graceC = grace.C
			case traced == nil:
				raceCancel()
				return res.info
			case res.lookup && strings.EqualFold(res.info.CountryCode, traced.CountryCode):
				raceCancel()
				res.info.LatencyMillis = traced.LatencyMillis
				return res.info
			}
		case <-graceC:
			raceCancel()
			return *traced
		case <-timerC:
			if nextIdx < len(steps) {
				launch(steps[nextIdx])
				nextIdx++
				inFlight++
				armTimer()
			} else {
				timerC = nil
			}
		case <-ctx.Done():
			raceCancel()
			if traced != nil {
				return *traced
			}
			if proxyAuthErr.Load() {
				return ExitInfo{
					Reachable: false,
					Message:   "专属 IP 账号或密码认证失败 (407)",
				}
			}
			return ExitInfo{
				Reachable: false,
				Message:   "代理通道不可用或无法连通海外网络",
			}
		}
	}

	if traced != nil {
		raceCancel()
		return *traced
	}
	if proxyAuthErr.Load() {
		return ExitInfo{
			Reachable: false,
			Message:   "专属 IP 账号或密码认证失败 (407)",
		}
	}
	return ExitInfo{
		Reachable: false,
		Message:   "代理通道不可用或无法连通海外网络",
	}
}

func buildProbeSteps(details bool) []probeStep {
	probeStateMu.RLock()
	infoURL := probeIPInfoURL
	whoURL := probeIPWhoURL
	traces := append([]string(nil), probeTraceURLs...)
	probeStateMu.RUnlock()

	steps := make([]probeStep, 0, 2+len(traces))
	if details {
		if !isIPInfoCoolingDown(currentProbeTime()) && strings.TrimSpace(infoURL) != "" {
			steps = append(steps, probeStep{kind: "ipinfo", url: infoURL})
		}
		if strings.TrimSpace(whoURL) != "" {
			steps = append(steps, probeStep{kind: "ipwho", url: whoURL})
		}
	}
	for _, ep := range traces {
		if strings.TrimSpace(ep) != "" {
			steps = append(steps, probeStep{kind: "trace", url: ep})
		}
	}
	return steps
}

func executeProbeStep(
	ctx context.Context,
	client *http.Client,
	proxyAuthErr *atomic.Bool,
	port int,
	step probeStep,
	budget probeBudget,
	start time.Time,
) probeStepResult {
	if proxyAuthErr.Load() {
		return probeStepResult{authErr: true}
	}

	var stepTimeout time.Duration
	switch step.kind {
	case "ipinfo":
		stepTimeout = budget.ipinfo
	case "ipwho":
		stepTimeout = budget.ipwho
	default:
		stepTimeout = budget.trace
	}
	if minBudget := budget.responseHeader + 500*time.Millisecond; stepTimeout < minBudget {
		stepTimeout = minBudget
	}
	if stepTimeout <= 0 {
		stepTimeout = 5000 * time.Millisecond
	}

	stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(stepCtx, http.MethodGet, step.url, nil)
	if err != nil {
		return probeStepResult{}
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	if step.kind == "ipwho" {
		req.Header.Set("Accept", "application/json")
	}

	resp, err := client.Do(req)
	if err != nil {
		if proxyAuthErr.Load() || strings.Contains(err.Error(), "Proxy Authentication Required") {
			proxyAuthErr.Store(true)
			return probeStepResult{authErr: true}
		}
		return probeStepResult{}
	}

	limit := int64(4096)
	if step.kind == "ipwho" {
		limit = 8192
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limit))
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusProxyAuthRequired || resp.Header.Get("X-Furci-Auth-Error") != "" {
		proxyAuthErr.Store(true)
		return probeStepResult{authErr: true}
	}

	switch step.kind {
	case "ipinfo":
		switch resp.StatusCode {
		case http.StatusTooManyRequests:
			markIPInfoRateLimited(currentProbeTime())
		case http.StatusOK:
			var parsed struct {
				IP       string `json:"ip"`
				Country  string `json:"country"`
				Timezone string `json:"timezone"`
				Org      string `json:"org"`
			}
			if json.Unmarshal(body, &parsed) == nil && strings.TrimSpace(parsed.IP) != "" {
				info := buildExitInfo(parsed.IP, parsed.Country, parsed.Timezone, parsed.Org, time.Since(start))
				storeCachedIPMeta(info, currentProbeTime())
				return probeStepResult{info: info, ok: true}
			}
		}
	case "ipwho":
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
				info := buildExitInfo(parsed.IP, parsed.CountryCode, parsed.Timezone.ID, org, time.Since(start))
				storeCachedIPMeta(info, currentProbeTime())
				return probeStepResult{info: info, ok: true}
			}
		}
	default: // "trace"
		if resp.StatusCode == http.StatusOK {
			ip, cc := parseCdnCgiTrace(string(body))
			if ip != "" {
				tz := ""
				org := ""
				var cachedNodeType, cachedNodeLabel string
				if meta, ok := lookupCachedIPMeta(ip, currentProbeTime()); ok {
					if cc == "" {
						cc = meta.CountryCode
					}
					if strings.EqualFold(cc, meta.CountryCode) {
						tz = meta.Timezone
						org = meta.Org
						cachedNodeType = meta.NodeType
						cachedNodeLabel = meta.NodeLabel
					}
				}
				guessed := false
				if tz == "" {
					var sure bool
					tz, sure = GuessExitTimezone(cc, traceValue(string(body), "colo"))
					guessed = !sure
				}
				info := buildExitInfo(ip, cc, tz, org, time.Since(start))
				if info.NodeType == "" && cachedNodeType != "" {
					info.NodeType = cachedNodeType
					info.NodeLabel = cachedNodeLabel
				}
				return probeStepResult{info: info, ok: true, guessedTZ: guessed && !info.Restricted}
			}
		}
	}
	return probeStepResult{}
}

// DomainTraceResult captures the detailed outcome of probing a target domain's
// Cloudflare /cdn-cgi/trace endpoint through a local proxy or Furci relay.
type DomainTraceResult struct {
	RawIP           string `json:"rawIp,omitempty"`
	Country         string `json:"country,omitempty"`
	Colo            string `json:"colo,omitempty"` // the Cloudflare data center reached
	Reachable       bool   `json:"reachable"`
	StatusCode      int    `json:"statusCode,omitempty"`
	ProxyStatusCode int    `json:"proxyStatusCode,omitempty"`
	BlockedByEdge   bool   `json:"blockedByEdge,omitempty"`
}

// ProbeDomainExitTraceDetailed queries traceURL via 127.0.0.1:port and distinguishes
// reachable traces, Cloudflare edge challenge/403 blocks, proxy CONNECT errors, and network failures.
func ProbeDomainExitTraceDetailed(ctx context.Context, port int, proto ProxyProtocol, traceURL string) DomainTraceResult {
	if ctx == nil {
		ctx = context.Background()
	}
	proxyURL, err := url.Parse(ProxyURL(port, proto))
	if err != nil {
		return DomainTraceResult{}
	}
	tlsTimeout := 4500 * time.Millisecond
	hdrTimeout := 5000 * time.Millisecond
	clientTimeout := 6000 * time.Millisecond
	if IsGuardRelayPort(port) {
		b := probeTimeouts(port)
		tlsTimeout = b.tlsHandshake
		hdrTimeout = b.responseHeader
		clientTimeout = b.responseHeader + time.Second
	}
	var proxyStatus atomic.Int32
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: hdrTimeout,
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
			if resp != nil && resp.StatusCode != http.StatusOK {
				proxyStatus.Store(int32(resp.StatusCode))
			}
			return nil
		},
	}
	defer tr.CloseIdleConnections()
	if IsGuardRelayPort(port) {
		tr.ProxyConnectHeader = http.Header{probeHeader: {probeToken}}
	}
	res := fetchDomainTrace(ctx, &http.Client{Transport: tr, Timeout: clientTimeout}, traceURL)
	if !res.Reachable && res.StatusCode == 0 {
		if code := int(proxyStatus.Load()); code != 0 {
			res.ProxyStatusCode = code
		}
	}
	return res
}

// ProbeDomainExitTraceViaEndpoint queries traceURL through an explicit HTTP or SOCKS5
// LocalProxyEndpoint (loopback or LAN host) and returns the parsed DomainTraceResult.
func ProbeDomainExitTraceViaEndpoint(ctx context.Context, ep LocalProxyEndpoint, traceURL string) DomainTraceResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if ep.Port <= 0 || ep.Port > 65535 || strings.TrimSpace(traceURL) == "" {
		return DomainTraceResult{}
	}
	host := normalizeProxyHost(ep.Host)
	scheme := "http"
	if ep.Proto == ProtoSOCKS5 || strings.EqualFold(string(ep.Proto), "socks5h") {
		scheme = "socks5h"
	}
	proxyURL, err := url.Parse(scheme + "://" + net.JoinHostPort(host, strconv.Itoa(ep.Port)))
	if err != nil {
		return DomainTraceResult{}
	}
	var proxyStatus atomic.Int32
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 6500 * time.Millisecond,
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, resp *http.Response) error {
			if resp != nil && resp.StatusCode != http.StatusOK {
				proxyStatus.Store(int32(resp.StatusCode))
			}
			return nil
		},
	}
	defer tr.CloseIdleConnections()
	res := fetchDomainTrace(ctx, &http.Client{Transport: tr, Timeout: 7500 * time.Millisecond}, traceURL)
	if !res.Reachable && res.StatusCode == 0 {
		if code := int(proxyStatus.Load()); code != 0 {
			res.ProxyStatusCode = code
		}
	}
	return res
}

// ProbeDomainExitTraceWithoutProxy queries traceURL as programs do that use no proxy. That is only for
// a computer whose virtual network card takes such connections to a node.
func ProbeDomainExitTraceWithoutProxy(ctx context.Context, traceURL string) DomainTraceResult {
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 4500 * time.Millisecond,
	}
	defer tr.CloseIdleConnections()
	return fetchDomainTrace(ctx, &http.Client{Transport: tr, Timeout: 5 * time.Second}, traceURL)
}

func isCloudflareEdgeResponse(resp *http.Response) bool {
	if resp == nil {
		return false
	}
	if resp.Header.Get("Cf-Ray") != "" || resp.Header.Get("Cf-Mitigated") != "" {
		return true
	}
	return strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare")
}

func fetchDomainTrace(ctx context.Context, client *http.Client, traceURL string) DomainTraceResult {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return DomainTraceResult{}
	}
	req.Header.Set("User-Agent", "curl/8.7.1")
	resp, err := client.Do(req)
	if err != nil {
		return DomainTraceResult{}
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	res := DomainTraceResult{StatusCode: resp.StatusCode}
	if resp.Header.Get("Cf-Mitigated") != "" {
		res.BlockedByEdge = true
		return res
	}
	if resp.StatusCode == http.StatusForbidden ||
		resp.StatusCode == http.StatusServiceUnavailable ||
		resp.StatusCode == http.StatusTooManyRequests {
		// On HTTPS responses (resp.TLS != nil) the TLS session reached the remote origin,
		// so 403/503/429 is an edge block. On plain HTTP responses, require Cloudflare headers
		// (or direct non-proxied origin) so local proxy error pages aren't misclassified as Cloudflare blocks.
		isProxied := false
		if tr, ok := client.Transport.(*http.Transport); ok && tr.Proxy != nil {
			isProxied = true
		}
		if resp.TLS != nil || isCloudflareEdgeResponse(resp) || (!isProxied && resp.Header.Get("X-Furci-Relay") == "") {
			res.BlockedByEdge = true
		}
		return res
	}
	if resp.StatusCode != http.StatusOK {
		return res
	}
	ip, loc := parseCdnCgiTrace(string(body))
	if ip == "" || loc == "" {
		return res
	}
	res.RawIP = ip
	res.Country = loc
	res.Colo = traceValue(string(body), "colo")
	res.Reachable = true
	return res
}

// ExitInfo returns the exit the trace tells of, and whether it does.
func (res DomainTraceResult) ExitInfo() (ExitInfo, bool) {
	if !res.Reachable {
		return ExitInfo{}, false
	}
	tz, _ := GuessExitTimezone(res.Country, res.Colo)
	org := ""
	if meta, ok := lookupCachedIPMeta(res.RawIP, currentProbeTime()); ok && strings.EqualFold(res.Country, meta.CountryCode) {
		tz, org = meta.Timezone, meta.Org
	}
	return buildExitInfo(res.RawIP, res.Country, tz, org, 0), true
}

// ProbeDomainExitTrace checks the actual exit IP & country used when routing to a target domain's
// Cloudflare edge (/cdn-cgi/trace) via 127.0.0.1:port, detecting proxy split-routing mismatches.
func ProbeDomainExitTrace(ctx context.Context, port int, proto ProxyProtocol, traceURL string) (rawIP, country string, ok bool) {
	res := ProbeDomainExitTraceDetailed(ctx, port, proto, traceURL)
	return res.RawIP, res.Country, res.Reachable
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
	return traceValue(body, "ip"), strings.ToUpper(traceValue(body, "loc"))
}

// traceValue returns the value of key in the key=value lines of a Cloudflare trace, or "".
func traceValue(body, key string) string {
	value := ""
	for line := range strings.Lines(body) {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			value = strings.TrimSpace(v)
		}
	}
	return value
}
