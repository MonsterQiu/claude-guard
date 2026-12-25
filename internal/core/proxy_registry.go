package core

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ProxyProfile describes a probed local or system proxy endpoint and its capabilities.
type ProxyProfile struct {
	Host             string        `json:"host"`
	Port             int           `json:"port"`
	Proto            ProxyProtocol `json:"proto"`
	RequiresAuth     bool          `json:"requiresAuth,omitempty"`
	Optimistic200    bool          `json:"optimistic200,omitempty"`
	SelfLoop         bool          `json:"selfLoop,omitempty"`
	Source           string        `json:"source,omitempty"` // "system" | "custom" | "scan"
	tcpOpen          bool
	rejectedNonProxy bool
}

// Addr returns host:port with empty host normalized to 127.0.0.1.
func (p ProxyProfile) Addr() string {
	return net.JoinHostPort(normalizeProxyHost(p.Host), strconv.Itoa(p.Port))
}

// IsUsable reports whether this proxy can carry unauthenticated traffic without looping back to Furci.
func (p ProxyProfile) IsUsable() bool {
	if p.Port <= 0 || p.Port > 65535 || p.SelfLoop || p.RequiresAuth || p.rejectedNonProxy {
		return false
	}
	if p.Proto != ProtoUnknown {
		return true
	}
	// An OS-configured system or explicitly configured custom proxy that accepts TCP
	// without failing as a non-proxy web server may silently drop loopback probes
	// (e.g. Clash REJECT-DROP on LAN). Keep it usable.
	return (p.Source == "system" || p.Source == "custom") && p.tcpOpen
}

// IsLoopback reports whether the proxy endpoint resides on a loopback address.
func (p ProxyProfile) IsLoopback() bool {
	return isLoopbackHost(p.Host)
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return true
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		h = strings.TrimSpace(h[1 : len(h)-1])
	}
	if idx := strings.IndexByte(h, '%'); idx >= 0 {
		h = h[:idx]
	}
	h = strings.TrimRight(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if ip, ok := parseAndNormalizeIP(h); ok {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

const (
	registryHitTTL        = 10 * time.Second
	registryEmptyTTL      = 3 * time.Second
	registryProbeBudget   = 280 * time.Millisecond
	fakeIPDNSProbeTimeout = 400 * time.Millisecond
	fakeIPDNSCacheTTL     = 5 * time.Second
)

// LocalProxyRegistry discovers, probes, ranks, and caches available local/system proxy endpoints.
type LocalProxyRegistry struct {
	mu          sync.Mutex
	excludePort int
	cachedKey   string
	cachedAt    time.Time
	cached      []ProxyProfile
}

// NewLocalProxyRegistry creates a LocalProxyRegistry excluding Furci's own relay port range
// and optionally an explicit excludePort (useful when a RelayServer binds an ephemeral port).
func NewLocalProxyRegistry(excludePort int) *LocalProxyRegistry {
	return &LocalProxyRegistry{excludePort: excludePort}
}

// SetExcludePort updates the self-port excluded from loopback discovery.
func (r *LocalProxyRegistry) SetExcludePort(port int) {
	r.mu.Lock()
	if r.excludePort != port {
		r.excludePort = port
		r.cachedAt = time.Time{}
		r.cached = nil
	}
	r.mu.Unlock()
}

// Invalidate clears the registry's cached discovery results and protocol cache.
func (r *LocalProxyRegistry) Invalidate() {
	r.mu.Lock()
	r.cachedAt = time.Time{}
	r.cached = nil
	r.cachedKey = ""
	r.mu.Unlock()
	InvalidateProxyProtocolCache()
}

// DiscoverPinned strictly probes ONLY 127.0.0.1:port without scanning CommonProxyPorts
// or merging OS system proxy endpoints. If the pinned port is down, self-looping, or a
// non-proxy HTTP server, returns nil (never fails over to other ports).
func (r *LocalProxyRegistry) DiscoverPinned(ctx context.Context, port int) []ProxyProfile {
	if ctx == nil {
		ctx = context.Background()
	}

	r.mu.Lock()
	excludePort := r.excludePort
	if port <= 0 || port > 65535 || IsGuardRelayPort(port) || (excludePort > 0 && port == excludePort) {
		r.mu.Unlock()
		return nil
	}
	cacheKey := fmt.Sprintf("pinned:127.0.0.1:%d", port)
	if !r.cachedAt.IsZero() && r.cachedKey == cacheKey {
		ttl := registryHitTTL
		if len(r.cached) == 0 {
			ttl = registryEmptyTTL
		}
		if time.Since(r.cachedAt) < ttl {
			out := slices.Clone(r.cached)
			r.mu.Unlock()
			return out
		}
	}
	r.mu.Unlock()

	probeCtx, cancel := context.WithTimeout(ctx, registryProbeBudget)
	defer cancel()

	closedTarget := ephemeralClosedAddr()
	prof := probeProxyEndpointCached(probeCtx, "127.0.0.1", port, closedTarget)
	prof.Source = "custom"

	var profiles []ProxyProfile
	if !prof.SelfLoop && !prof.rejectedNonProxy && (prof.Proto != ProtoUnknown || prof.tcpOpen) {
		profiles = []ProxyProfile{prof}
	}

	r.mu.Lock()
	r.cached = slices.Clone(profiles)
	r.cachedKey = cacheKey
	r.cachedAt = time.Now()
	r.mu.Unlock()

	return profiles
}

// Discover concurrently probes system proxy endpoints (preserving non-loopback hosts),
// customPort, and CommonProxyPorts within <300ms, filters out SelfLoop and non-proxy dev servers,
// preserves source priority (custom > system > scan) while preferring HTTP/Mixed over pure SOCKS5
// within the same source tier, and caches results until TTL or Invalidate().
func (r *LocalProxyRegistry) Discover(ctx context.Context, sysEndpoints []LocalProxyEndpoint, customPort int) []ProxyProfile {
	if ctx == nil {
		ctx = context.Background()
	}

	r.mu.Lock()
	excludePort := r.excludePort
	candidates := buildRegistryCandidates(sysEndpoints, customPort, excludePort)
	cacheKey := registryCandidatesKey(candidates)
	if !r.cachedAt.IsZero() && r.cachedKey == cacheKey {
		ttl := registryHitTTL
		if len(r.cached) == 0 {
			ttl = registryEmptyTTL
		}
		if time.Since(r.cachedAt) < ttl {
			out := slices.Clone(r.cached)
			r.mu.Unlock()
			return out
		}
	}
	r.mu.Unlock()

	if len(candidates) == 0 {
		return nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, registryProbeBudget)
	defer cancel()

	closedTarget := ephemeralClosedAddr()

	type indexedProfile struct {
		idx     int
		profile ProxyProfile
	}
	results := make(chan indexedProfile, len(candidates))
	for i, ep := range candidates {
		go func(idx int, cand LocalProxyEndpoint) {
			prof := probeProxyEndpointCached(probeCtx, cand.Host, cand.Port, closedTarget)
			prof.Source = cand.Source
			results <- indexedProfile{idx: idx, profile: prof}
		}(i, ep)
	}

	collected := make([]indexedProfile, 0, len(candidates))
	for range candidates {
		res := <-results
		if res.profile.SelfLoop || res.profile.rejectedNonProxy {
			continue
		}
		if res.profile.Proto == ProtoUnknown && !((res.profile.Source == "system" || res.profile.Source == "custom") && res.profile.tcpOpen) {
			continue
		}
		collected = append(collected, res)
	}

	slices.SortFunc(collected, func(a, b indexedProfile) int {
		// 1. Usable (no auth required) before RequiresAuth.
		if a.profile.RequiresAuth != b.profile.RequiresAuth {
			if !a.profile.RequiresAuth {
				return -1
			}
			return 1
		}
		// 2. Source priority: custom > system > scan so an explicit custom or system
		// proxy (even pure SOCKS5) is never beaten by a lower-priority scanned HTTP port.
		if c := cmp.Compare(proxySourceRank(a.profile.Source), proxySourceRank(b.profile.Source)); c != 0 {
			return c
		}
		// 3. Within the same source tier, prefer HTTP / Mixed over pure SOCKS5
		// (e.g. v2rayN 10809 before 10808, Surge 6152 before 6153).
		aHTTP := a.profile.Proto.SupportsHTTP()
		bHTTP := b.profile.Proto.SupportsHTTP()
		if aHTTP != bHTTP {
			if aHTTP {
				return -1
			}
			return 1
		}
		// 4. Preserve deterministic candidate order.
		return cmp.Compare(a.idx, b.idx)
	})

	profiles := make([]ProxyProfile, len(collected))
	for i, item := range collected {
		profiles[i] = item.profile
	}

	r.mu.Lock()
	r.cached = slices.Clone(profiles)
	r.cachedKey = cacheKey
	r.cachedAt = time.Now()
	r.mu.Unlock()

	return profiles
}

func proxySourceRank(src string) int {
	switch strings.ToLower(strings.TrimSpace(src)) {
	case "custom":
		return 0
	case "system":
		return 1
	case "scan":
		return 2
	default:
		return 3
	}
}

func buildRegistryCandidates(sysEndpoints []LocalProxyEndpoint, customPort, excludePort int) []LocalProxyEndpoint {
	var out []LocalProxyEndpoint
	seen := make(map[string]struct{})

	add := func(host string, port int, proto ProxyProtocol, source string) {
		if port <= 0 || port > 65535 {
			return
		}
		host = normalizeProxyHost(host)
		if isLoopbackHost(host) && (IsGuardRelayPort(port) || (excludePort > 0 && port == excludePort)) {
			return
		}
		key := strings.ToLower(host) + ":" + strconv.Itoa(port)
		if _, dup := seen[key]; dup {
			return
		}
		seen[key] = struct{}{}
		out = append(out, LocalProxyEndpoint{
			Host:   host,
			Port:   port,
			Proto:  proto,
			Source: source,
		})
	}

	if customPort > 0 {
		add("127.0.0.1", customPort, ProtoUnknown, "custom")
	}
	for _, ep := range sysEndpoints {
		src := strings.TrimSpace(ep.Source)
		if src == "" {
			src = "system"
		}
		add(ep.Host, ep.Port, ep.Proto, src)
	}
	for _, p := range CommonProxyPorts {
		add("127.0.0.1", p, ProtoUnknown, "scan")
	}
	return out
}

func registryCandidatesKey(cands []LocalProxyEndpoint) string {
	var b strings.Builder
	for i, c := range cands {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strings.ToLower(c.Host))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(c.Port))
		b.WriteByte('|')
		b.WriteString(c.Source)
	}
	return b.String()
}

var (
	fakeIPCacheMu   sync.RWMutex
	fakeIPCachedVal bool
	fakeIPCachedAt  time.Time
	fakeIPLookupFn  func(ctx context.Context, host string) ([]net.IPAddr, error)
)

// InvalidateFakeIPCache clears the cached DetectFakeIPDNS result.
func InvalidateFakeIPCache() {
	fakeIPCacheMu.Lock()
	fakeIPCachedAt = time.Time{}
	fakeIPCacheMu.Unlock()
}

// DetectFakeIPDNS probes two random RFC 2606 ".invalid" subdomains via the OS resolver.
// Compliant DNS always returns NXDOMAIN for ".invalid"; if either resolves to an IP address,
// a Fake-IP DNS interceptor (198.18.0.0/15, fc00::/18, or custom ranges) is active.
func DetectFakeIPDNS(ctx context.Context) bool {
	if ctx == nil {
		ctx = context.Background()
	}

	fakeIPCacheMu.RLock()
	lookup := fakeIPLookupFn
	cachedAt := fakeIPCachedAt
	cachedVal := fakeIPCachedVal
	fakeIPCacheMu.RUnlock()

	if lookup == nil && !cachedAt.IsZero() && time.Since(cachedAt) < fakeIPDNSCacheTTL {
		return cachedVal
	}
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}

	probeCtx, cancel := context.WithTimeout(ctx, fakeIPDNSProbeTimeout)
	defer cancel()

	d1 := randomInvalidDomain()
	d2 := randomInvalidDomain()

	resCh := make(chan bool, 2)
	check := func(domain string) {
		addrs, err := lookup(probeCtx, domain)
		if err != nil {
			resCh <- false
			return
		}
		for _, a := range addrs {
			if len(a.IP) > 0 && !a.IP.IsUnspecified() {
				resCh <- true
				return
			}
		}
		resCh <- false
	}

	go check(d1)
	go check(d2)

	detected := false
	for i := 0; i < 2; i++ {
		if <-resCh {
			detected = true
			cancel()
		}
	}

	fakeIPCacheMu.Lock()
	if fakeIPLookupFn == nil {
		fakeIPCachedVal = detected
		fakeIPCachedAt = time.Now()
	}
	fakeIPCacheMu.Unlock()

	return detected
}

func randomInvalidDomain() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("furci-%d.invalid", time.Now().UnixNano())
	}
	return "furci-" + hex.EncodeToString(b[:]) + ".invalid"
}
