package core

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// listen starts a loopback listener whose connections are served by handle.
func listen(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if handle != nil {
					handle(conn)
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort returns a loopback port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestFirstOpenPortKeepsPreferenceOrder(t *testing.T) {
	a, b, closed := listen(t, nil), listen(t, nil), closedPort(t)
	if p, ok := FirstOpenPort([]int{closed, b, a}, 300*time.Millisecond); !ok || p != b {
		t.Fatalf("got %d %v, want %d", p, ok, b)
	}
	if _, ok := FirstOpenPort([]int{closedPort(t), closedPort(t)}, 300*time.Millisecond); ok {
		t.Fatal("expected no open port")
	}
	if _, ok := FirstOpenPort(nil, 300*time.Millisecond); ok {
		t.Fatal("expected no open port for an empty list")
	}
}

func TestDetectProxyPort(t *testing.T) {
	sys, custom := listen(t, nil), listen(t, nil)

	cfg := DefaultConfig()
	cfg.CustomPort = custom
	if p, ok := DetectProxyPort(cfg, func() int { return sys }); !ok || p != sys {
		t.Fatalf("auto mode should prefer the system proxy port: got %d %v", p, ok)
	}
	if p, ok := DetectProxyPort(cfg, func() int { return 0 }); !ok || p != custom {
		t.Fatalf("auto mode should fall back to the custom port: got %d %v", p, ok)
	}

	closed := closedPort(t)
	cfg.AutoPort, cfg.CustomPort = false, closed
	if p, ok := DetectProxyPort(cfg, func() int { return sys }); ok || p != closed {
		t.Fatalf("manual mode must stick to its port: got %d %v", p, ok)
	}
}

func httpProxyReply(conn net.Conn) {
	_, _ = bufio.NewReader(conn).ReadString('\n')
	_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
}

func socksReply(conn net.Conn) {
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(conn, greeting); err == nil && greeting[0] == 0x05 {
		_, _ = conn.Write([]byte{0x05, 0x00})
	}
}

func TestDetectProxyProtocol(t *testing.T) {
	mixed := listen(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		first, err := r.Peek(1)
		if err != nil {
			return
		}
		if first[0] == 0x05 {
			_, _ = io.ReadFull(r, make([]byte, 3))
			_, _ = conn.Write([]byte{0x05, 0x00})
			return
		}
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
	})
	cases := []struct {
		name string
		port int
		want ProxyProtocol
	}{
		{"http", listen(t, httpProxyReply), ProtoHTTP},
		{"socks5", listen(t, socksReply), ProtoSOCKS5},
		{"mixed", mixed, ProtoMixed},
		{"silent", listen(t, func(conn net.Conn) { time.Sleep(2 * time.Second) }), ProtoUnknown},
		{"closed", closedPort(t), ProtoUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectProxyProtocol(tc.port); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	if !ProtoMixed.SupportsHTTP() || !ProtoUnknown.SupportsHTTP() || ProtoSOCKS5.SupportsHTTP() {
		t.Fatal("SupportsHTTP: only a SOCKS5-only port lacks HTTP")
	}
	if got := ProxyURL(1080, ProtoSOCKS5); got != "socks5h://127.0.0.1:1080" {
		t.Fatalf("ProxyURL socks5 = %q", got)
	}
	if got := ProxyURL(7890, ProtoMixed); got != "http://127.0.0.1:7890" {
		t.Fatalf("ProxyURL mixed = %q", got)
	}
}

func TestConfigCacheReloadsOnChange(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	var cache ConfigCache

	if cache.Get().Enabled {
		t.Fatal("missing config should read as the default (disabled)")
	}
	cfg := DefaultConfig()
	cfg.Enabled = true
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !cache.Get().Enabled {
		t.Fatal("cache should pick up the saved config")
	}

	cfg.Enabled = false
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// Make the change visible even on file systems with coarse timestamps.
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(filepath.Join(os.Getenv("FURCI_HOME"), "config.json"), later, later); err != nil {
		t.Fatal(err)
	}
	if cache.Get().Enabled {
		t.Fatal("cache should reload after the file changed")
	}
}

func newHTTPForwardProxy(t *testing.T) int {
	t.Helper()
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp, err := http.DefaultClient.Do(outReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vv := range resp.Header {
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(proxySrv.Close)
	return proxySrv.Listener.Addr().(*net.TCPAddr).Port
}

func TestProbeTraceURLOrderPrefersDomainBeforeRawIP(t *testing.T) {
	if len(probeTraceURLs) < 2 {
		t.Fatalf("expected at least 2 trace URLs, got %v", probeTraceURLs)
	}
	if probeTraceURLs[0] != "https://www.cloudflare.com/cdn-cgi/trace" {
		t.Fatalf("probeTraceURLs[0] = %q, want https://www.cloudflare.com/cdn-cgi/trace", probeTraceURLs[0])
	}
	if probeTraceURLs[1] != "https://1.1.1.1/cdn-cgi/trace" {
		t.Fatalf("probeTraceURLs[1] = %q, want https://1.1.1.1/cdn-cgi/trace", probeTraceURLs[1])
	}
}

func TestProbeIPInfo429Triggers30MinCooldown(t *testing.T) {
	resetProbeCacheForTest()
	t.Cleanup(resetProbeCacheForTest)

	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	setProbeNowForTest(func() time.Time { return now })

	var ipinfoHits, ipwhoHits atomic.Int32
	var ipinfoStatus atomic.Int32
	ipinfoStatus.Store(http.StatusTooManyRequests)

	geoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipinfo":
			ipinfoHits.Add(1)
			code := int(ipinfoStatus.Load())
			w.WriteHeader(code)
			if code == http.StatusOK {
				_, _ = io.WriteString(w, `{"ip":"203.0.113.10","country":"US","timezone":"America/New_York","org":"AS7018 AT&T Services, Inc."}`)
			} else {
				_, _ = io.WriteString(w, `{"error":"rate limit"}`)
			}
		case "/ipwho":
			ipwhoHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":true,"ip":"203.0.113.10","country_code":"US","connection":{"asn":7018,"org":"AT&T Services, Inc."},"timezone":{"id":"America/New_York"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer geoSrv.Close()

	origInfo, origWho := probeIPInfoURL, probeIPWhoURL
	probeIPInfoURL = geoSrv.URL + "/ipinfo"
	probeIPWhoURL = geoSrv.URL + "/ipwho"
	defer func() {
		probeIPInfoURL = origInfo
		probeIPWhoURL = origWho
	}()

	proxyPort := newHTTPForwardProxy(t)

	// 1st probe: ipinfo returns 429, sets 30-min cooldown, falls back to ipwho.
	info1 := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	if !info1.Reachable || info1.RawIP != "203.0.113.10" || info1.Timezone != "America/New_York" {
		t.Fatalf("1st probe unexpected result: %+v", info1)
	}
	if ipinfoHits.Load() != 1 || ipwhoHits.Load() != 1 {
		t.Fatalf("after 1st probe: ipinfoHits=%d ipwhoHits=%d, want 1 and 1", ipinfoHits.Load(), ipwhoHits.Load())
	}

	// Subsequent probes within 30 minutes skip ipinfo completely and hit ipwho directly.
	now = now.Add(10 * time.Minute)
	info2 := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	now = now.Add(19 * time.Minute)
	info3 := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	if !info2.Reachable || !info3.Reachable || info3.Timezone != "America/New_York" {
		t.Fatalf("cooldown probes failed: info2=%+v info3=%+v", info2, info3)
	}
	if ipinfoHits.Load() != 1 {
		t.Fatalf("ipinfo should be skipped during 30m cooldown: ipinfoHits=%d, want 1", ipinfoHits.Load())
	}
	if ipwhoHits.Load() != 3 {
		t.Fatalf("ipwho should handle cooldown probes directly: ipwhoHits=%d, want 3", ipwhoHits.Load())
	}

	// Once 30m cooldown expires, ipinfo is tried again.
	ipinfoStatus.Store(http.StatusOK)
	now = now.Add(2 * time.Minute) // total +31m
	info4 := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	if !info4.Reachable || ipinfoHits.Load() != 2 {
		t.Fatalf("expected ipinfo to be retried after 30m cooldown: ipinfoHits=%d info4=%+v", ipinfoHits.Load(), info4)
	}
}

func TestProbePerIPMetadataCacheEnrichesTraceFallback(t *testing.T) {
	resetProbeCacheForTest()
	t.Cleanup(resetProbeCacheForTest)

	now := time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)
	setProbeNowForTest(func() time.Time { return now })

	var failGeoAPIs atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipinfo":
			if failGeoAPIs.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = io.WriteString(w, `{"ip":"198.51.100.42","country":"US","timezone":"America/New_York","org":"AS7018 AT&T Services, Inc."}`)
		case "/ipwho":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/trace":
			_, _ = io.WriteString(w, "fl=29f1\nip=198.51.100.42\nloc=US\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	origInfo, origWho := probeIPInfoURL, probeIPWhoURL
	origTraces := append([]string(nil), probeTraceURLs...)
	probeIPInfoURL = srv.URL + "/ipinfo"
	probeIPWhoURL = srv.URL + "/ipwho"
	probeTraceURLs = []string{srv.URL + "/trace"}
	defer func() {
		probeIPInfoURL = origInfo
		probeIPWhoURL = origWho
		probeTraceURLs = origTraces
	}()

	proxyPort := newHTTPForwardProxy(t)

	// Warm the per-IP metadata cache via ipinfo.
	warm := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	if !warm.Reachable || warm.RawIP != "198.51.100.42" || warm.Timezone != "America/New_York" || warm.Org != "AS7018 AT&T Services, Inc." || warm.NodeLabel != "ISP 住宅" {
		t.Fatalf("warm probe unexpected: %+v", warm)
	}

	// Now both ipinfo and ipwho fail, forcing cdn-cgi/trace fallback.
	failGeoAPIs.Store(true)
	now = now.Add(2 * time.Hour)
	fallback := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	if !fallback.Reachable || fallback.RawIP != "198.51.100.42" {
		t.Fatalf("trace fallback unreachable: %+v", fallback)
	}
	if fallback.Timezone != "America/New_York" {
		t.Fatalf("trace fallback degraded timezone to %q, want cached America/New_York", fallback.Timezone)
	}
	if fallback.Org != "AS7018 AT&T Services, Inc." || fallback.NodeType != "isp" || fallback.NodeLabel != "ISP 住宅" {
		t.Fatalf("trace fallback lost cached ASN/ISP metadata: %+v", fallback)
	}

	// Fill 128 other entries to verify max-size eviction does not panic and bounds memory.
	for i := range ipMetaCacheMaxEntries + 10 {
		storeCachedIPMeta(ExitInfo{
			RawIP:       fmt.Sprintf("203.0.113.%d", i),
			CountryCode: "US",
			Timezone:    "America/Chicago",
			Org:         "AS701 Verizon",
		}, now.Add(time.Duration(i+1)*time.Second))
	}
	probeStateMu.RLock()
	cacheLen := len(probeMetaCache)
	probeStateMu.RUnlock()
	if cacheLen > ipMetaCacheMaxEntries {
		t.Fatalf("probeMetaCache len = %d, exceeds max %d", cacheLen, ipMetaCacheMaxEntries)
	}

	// Re-store 198.51.100.42 and advance beyond 6h TTL: trace fallback should revert to country default.
	storeCachedIPMeta(warm, now)
	now = now.Add(ipMetaCacheTTL + time.Minute)
	expired := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	if expired.Timezone != "America/Los_Angeles" || expired.Org != "" {
		t.Fatalf("expired cache entry should not be used: got %+v", expired)
	}
}

func TestProbeTimeoutsScaleForGuardRelayPort(t *testing.T) {
	local := probeTimeouts(7890)
	relay := probeTimeouts(RelayPortStart)
	if local.trace < local.responseHeader+500*time.Millisecond {
		t.Fatalf("local trace timeout %v must exceed responseHeader %v + 500ms", local.trace, local.responseHeader)
	}
	if local.ipinfo < local.responseHeader+500*time.Millisecond || local.ipwho < local.responseHeader+500*time.Millisecond {
		t.Fatalf("local ipinfo/ipwho step budgets (%+v) must exceed responseHeader + 500ms", local)
	}
	if relay.trace <= autoChainAttemptTimeout {
		t.Fatalf("2-hop relay trace timeout %v must exceed DialAuto chain timeout %v", relay.trace, autoChainAttemptTimeout)
	}
	if relay.trace < relay.responseHeader+500*time.Millisecond || relay.ipinfo < relay.responseHeader+500*time.Millisecond || relay.ipwho < relay.responseHeader+500*time.Millisecond {
		t.Fatalf("2-hop relay step timeouts (%+v) must exceed responseHeader + 500ms", relay)
	}
	if relay.ipwho < 5000*time.Millisecond || relay.ipwhoReserve < 3500*time.Millisecond {
		t.Fatalf("2-hop relay ipwho fallback budget too tight after ipinfo 429: %+v", relay)
	}
}

func newSOCKS5ForwardProxy(t *testing.T, hits *atomic.Int32) int {
	t.Helper()
	return listen(t, func(conn net.Conn) {
		var hdr [2]byte
		if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
			return
		}
		methods := make([]byte, int(hdr[1]))
		if _, err := io.ReadFull(conn, methods); err != nil {
			return
		}
		if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		var req [4]byte
		if _, err := io.ReadFull(conn, req[:]); err != nil || req[0] != 0x05 || req[1] != 0x01 {
			return
		}
		var host string
		switch req[3] {
		case 0x01:
			var ip [4]byte
			if _, err := io.ReadFull(conn, ip[:]); err != nil {
				return
			}
			host = net.IP(ip[:]).String()
		case 0x03:
			var l [1]byte
			if _, err := io.ReadFull(conn, l[:]); err != nil {
				return
			}
			dom := make([]byte, int(l[0]))
			if _, err := io.ReadFull(conn, dom); err != nil {
				return
			}
			host = string(dom)
		case 0x04:
			var ip [16]byte
			if _, err := io.ReadFull(conn, ip[:]); err != nil {
				return
			}
			host = net.IP(ip[:]).String()
		default:
			return
		}
		var portBuf [2]byte
		if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
			return
		}
		port := int(binary.BigEndian.Uint16(portBuf[:]))
		upstream, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 2*time.Second)
		if err != nil {
			_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		if hits != nil {
			hits.Add(1)
		}
		if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
			return
		}
		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(upstream, conn); done <- struct{}{} }()
		go func() { _, _ = io.Copy(conn, upstream); done <- struct{}{} }()
		<-done
	})
}

func TestProbeDomainExitTraceViaEndpoint(t *testing.T) {
	traceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/trace-us":
			_, _ = io.WriteString(w, "fl=29f1\nip=198.51.100.77\nloc=US\ncolo=SJC\n")
		case "/trace-jp":
			_, _ = io.WriteString(w, "fl=91a2\nip=203.0.113.88\nloc=JP\ncolo=NRT\n")
		case "/blocked":
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "blocked")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer traceSrv.Close()

	var httpHits atomic.Int32
	httpProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpHits.Add(1)
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		resp, err := http.DefaultClient.Do(outReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		for k, vals := range resp.Header {
			for _, v := range vals {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer httpProxy.Close()
	httpPort := httpProxy.Listener.Addr().(*net.TCPAddr).Port

	var socksHits atomic.Int32
	socksPort := newSOCKS5ForwardProxy(t, &socksHits)

	// 1. HTTP endpoint (explicit loopback host).
	resHTTP := ProbeDomainExitTraceViaEndpoint(context.Background(), LocalProxyEndpoint{
		Host:  "127.0.0.1",
		Port:  httpPort,
		Proto: ProtoHTTP,
	}, traceSrv.URL+"/trace-us")
	if !resHTTP.Reachable || resHTTP.RawIP != "198.51.100.77" || resHTTP.Country != "US" || resHTTP.Colo != "SJC" || resHTTP.StatusCode != http.StatusOK {
		t.Fatalf("HTTP endpoint trace unexpected: %+v", resHTTP)
	}
	if httpHits.Load() != 1 {
		t.Fatalf("expected HTTP proxy to handle 1 request, got %d", httpHits.Load())
	}

	// 2. HTTP endpoint with empty host defaults to 127.0.0.1 and preserves edge-block detection.
	resBlocked := ProbeDomainExitTraceViaEndpoint(context.Background(), LocalProxyEndpoint{
		Port:  httpPort,
		Proto: ProtoHTTP,
	}, traceSrv.URL+"/blocked")
	if resBlocked.Reachable || !resBlocked.BlockedByEdge || resBlocked.StatusCode != http.StatusForbidden {
		t.Fatalf("expected BlockedByEdge=true status=403, got %+v", resBlocked)
	}

	// 3. SOCKS5 endpoint (uses socks5h scheme).
	resSOCKS := ProbeDomainExitTraceViaEndpoint(context.Background(), LocalProxyEndpoint{
		Host:  "127.0.0.1",
		Port:  socksPort,
		Proto: ProtoSOCKS5,
	}, traceSrv.URL+"/trace-jp")
	if !resSOCKS.Reachable || resSOCKS.RawIP != "203.0.113.88" || resSOCKS.Country != "JP" || resSOCKS.Colo != "NRT" || resSOCKS.StatusCode != http.StatusOK {
		t.Fatalf("SOCKS5 endpoint trace unexpected: %+v", resSOCKS)
	}
	if socksHits.Load() != 1 {
		t.Fatalf("expected SOCKS5 proxy to handle 1 tunnel, got %d", socksHits.Load())
	}

	// 4. Invalid / closed endpoints fail cleanly without panicking.
	if got := ProbeDomainExitTraceViaEndpoint(context.Background(), LocalProxyEndpoint{Host: "127.0.0.1", Port: 0, Proto: ProtoHTTP}, traceSrv.URL+"/trace-us"); got.Reachable {
		t.Fatalf("expected port 0 to fail: %+v", got)
	}
	if got := ProbeDomainExitTraceViaEndpoint(context.Background(), LocalProxyEndpoint{Host: "127.0.0.1", Port: closedPort(t), Proto: ProtoHTTP}, traceSrv.URL+"/trace-us"); got.Reachable {
		t.Fatalf("expected closed port to fail: %+v", got)
	}
}
