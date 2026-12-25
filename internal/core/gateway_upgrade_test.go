package core

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseProxyLineSlashInPasswordAndSOCKS5S(t *testing.T) {
	passSlash := "aB/cD/eF+12=="
	passSlashAt := "p/a@ss/99"

	cases := []struct {
		raw       string
		wantProto string
		wantHost  string
		wantPort  int
		wantUser  string
		wantPass  string
	}{
		{
			raw:       fmt.Sprintf("http://user1:%s@proxy.example.com:8080/", passSlash),
			wantProto: UpstreamProtoHTTP,
			wantHost:  "proxy.example.com",
			wantPort:  8080,
			wantUser:  "user1",
			wantPass:  passSlash,
		},
		{
			raw:       fmt.Sprintf("socks5s://tls_user:%s@tls.example.com:8443/path", passSlash),
			wantProto: UpstreamProtoSOCKS5S,
			wantHost:  "tls.example.com",
			wantPort:  8443,
			wantUser:  "tls_user",
			wantPass:  passSlash,
		},
		{
			raw:       fmt.Sprintf("socks5://u2:%s@192.0.2.10:1080/", passSlashAt),
			wantProto: UpstreamProtoSOCKS5,
			wantHost:  "192.0.2.10",
			wantPort:  1080,
			wantUser:  "u2",
			wantPass:  passSlashAt,
		},
		{
			raw:       fmt.Sprintf("198.51.100.5:10002:u3:%s", passSlashAt),
			wantProto: UpstreamProtoAuto,
			wantHost:  "198.51.100.5",
			wantPort:  10002,
			wantUser:  "u3",
			wantPass:  passSlashAt,
		},
		{
			raw:       fmt.Sprintf("[2001:db8::1]:1080:u4:%s", passSlash),
			wantProto: UpstreamProtoAuto,
			wantHost:  "2001:db8::1",
			wantPort:  1080,
			wantUser:  "u4",
			wantPass:  passSlash,
		},
		{
			raw:       "https://203.0.113.8:443/trailing/slash",
			wantProto: UpstreamProtoHTTPS,
			wantHost:  "203.0.113.8",
			wantPort:  443,
			wantUser:  "",
			wantPass:  "",
		},
	}

	for _, tc := range cases {
		u, err := ParseProxyLine(tc.raw)
		if err != nil {
			t.Fatalf("ParseProxyLine(%q) failed: %v", tc.raw, err)
		}
		if u.Protocol != tc.wantProto || u.Host != tc.wantHost || u.Port != tc.wantPort || u.Username != tc.wantUser || u.Password != tc.wantPass {
			t.Fatalf("ParseProxyLine(%q) = %+v, want proto=%q host=%q port=%d user=%q pass=%q",
				tc.raw, u, tc.wantProto, tc.wantHost, tc.wantPort, tc.wantUser, tc.wantPass)
		}
	}

	if !slices.Contains(ValidProtocols, UpstreamProtoSOCKS5S) || !IsValidProtocol("socks5s") {
		t.Fatalf("ValidProtocols missing socks5s: %v", ValidProtocols)
	}
	if IsValidProtocol("invalid_proto") {
		t.Fatal("IsValidProtocol should reject unknown protocol")
	}
}

func TestUpstreamSNIAndSPKIPinSealKeyAndSnapshotTypes(t *testing.T) {
	u1 := UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5S,
		Host:     "198.51.100.9",
		Port:     8443,
		Username: "alice",
		Password: "s/e/c/r/e/t",
		SNI:      "edge.example.com",
		SPKIPin:  "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		DialMode: DialAuto,
		Bundled:  true,
		Label:    "TLS专线",
	}
	u2 := u1
	u2.SNI = "other.example.com"
	if u1.Key() == u2.Key() {
		t.Fatal("UpstreamConfig.Key() must reflect SNI/SPKIPin changes")
	}
	if strings.Contains(u1.MaskedSummary(), "edge.example.com") || strings.Contains(u1.MaskedSummary(), "AAAA") {
		t.Fatalf("MaskedSummary leaked TLS fields: %q", u1.MaskedSummary())
	}

	sealed, err := SealBundledUpstream(u1)
	if err != nil {
		t.Fatalf("SealBundledUpstream failed: %v", err)
	}
	if sealed.SNI != "" || sealed.SPKIPin != "" || sealed.Host != "" {
		t.Fatalf("SealBundledUpstream left plaintext fields: %+v", sealed)
	}
	restored, err := UnsealUpstreamSecret(sealed.SealedSecret)
	if err != nil {
		t.Fatalf("UnsealUpstreamSecret failed: %v", err)
	}
	if restored.SNI != u1.SNI || restored.SPKIPin != u1.SPKIPin || restored.Protocol != UpstreamProtoSOCKS5S {
		t.Fatalf("UnsealUpstreamSecret lost fields: %+v", restored)
	}

	// Verify additive StatusSnapshot JSON fields and LeakEnforcedByKernel constant.
	if LeakEnforcedByKernel == LeakUnverified || LeakEnforcedByKernel == LeakBlocked || LeakEnforcedByKernel == LeakOpen {
		t.Fatal("LeakEnforcedByKernel must be a distinct LeakCheck value")
	}
	snap := StatusSnapshot{
		ProxyAppName:            "Clash Verge",
		RoutePathSummary:        "本地代理 127.0.0.1:7897 (mixed)",
		RouteDiagReason:         "已连通",
		RouteDiagAction:         "无需操作",
		LastDialError:           "timeout",
		FreezeReason:            "none",
		WatchdogState:           "healthy",
		LeakEnforcedByKernel:    true,
		RouteConsistentVerified: true,
		ExitProbeWarning:        "slow",
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		`"proxyAppName":"Clash Verge"`,
		`"routePathSummary"`,
		`"routeDiagReason"`,
		`"routeDiagAction"`,
		`"lastDialError"`,
		`"freezeReason"`,
		`"watchdogState"`,
		`"leakEnforcedByKernel":true`,
		`"routeConsistentVerified":true`,
		`"exitProbeWarning"`,
	} {
		if !strings.Contains(string(raw), field) {
			t.Fatalf("StatusSnapshot JSON missing %s: %s", field, string(raw))
		}
	}
}

func TestClosedPortConnectProbeAndSOCKS5AuthDistinction(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	// Verify expanded CommonProxyPorts includes Hiddify 12334, NekoRay 2081, Surge 6153.
	for _, p := range []int{12334, 2081, 6153, 10809, 10808} {
		if !slices.Contains(CommonProxyPorts, p) {
			t.Fatalf("CommonProxyPorts missing %d: %v", p, CommonProxyPorts)
		}
	}

	// 1. Optimistic 200 proxy (like Clash/Mihomo): replies 200 then closes immediately.
	opt200Port := listen(t, func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	})
	profOpt := ProbeProxyEndpoint(context.Background(), "127.0.0.1", opt200Port)
	if profOpt.Proto != ProtoHTTP || !profOpt.Optimistic200 || profOpt.RequiresAuth || profOpt.SelfLoop {
		t.Fatalf("Optimistic200 probe mismatch: %+v", profOpt)
	}

	// 2. HTTP proxy requiring auth (407).
	authHTTPPort := listen(t, func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
	})
	profAuthHTTP := ProbeProxyEndpoint(context.Background(), "127.0.0.1", authHTTPPort)
	if profAuthHTTP.Proto != ProtoHTTP || !profAuthHTTP.RequiresAuth || profAuthHTTP.IsUsable() {
		t.Fatalf("407 HTTP proxy mismatch: %+v", profAuthHTTP)
	}
	if got := DetectProxyProtocol(authHTTPPort); got != ProtoUnknown {
		t.Fatalf("DetectProxyProtocol on 407 port = %q, want ProtoUnknown", got)
	}

	// 3. Eager HTTP proxy (403/502/503).
	eagerPort := listen(t, func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
	})
	profEager := ProbeProxyEndpoint(context.Background(), "127.0.0.1", eagerPort)
	if profEager.Proto != ProtoHTTP || profEager.Optimistic200 || profEager.RequiresAuth {
		t.Fatalf("eager 403 proxy mismatch: %+v", profEager)
	}

	// 4. Non-proxy dev servers (404, 405, 400, 302, 200 HTML) must ALL be rejected!
	for _, tc := range []struct {
		name, reply string
	}{
		{"404", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"},
		{"405", "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n"},
		{"400", "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"},
		{"302", "HTTP/1.1 302 Found\r\nLocation: /login\r\nContent-Length: 0\r\n\r\n"},
		{"html200", "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>"},
	} {
		t.Run("devserver_"+tc.name, func(t *testing.T) {
			port := listen(t, func(c net.Conn) {
				_, _ = bufio.NewReader(c).ReadString('\n')
				_, _ = io.WriteString(c, tc.reply)
			})
			prof := ProbeProxyEndpoint(context.Background(), "127.0.0.1", port)
			if prof.Proto != ProtoUnknown || prof.IsUsable() {
				t.Fatalf("dev server %s misclassified as proxy: %+v", tc.name, prof)
			}
		})
	}

	// 5. SOCKS5 requiring auth ({0x05, 0x02, 0x00, 0x02} -> {0x05, 0x02}) must mark RequiresAuth=true!
	var sawTwoMethods atomic.Bool
	authSocksPort := listen(t, func(c net.Conn) {
		var buf [4]byte
		if _, err := io.ReadFull(c, buf[:]); err == nil {
			if buf == [4]byte{0x05, 0x02, 0x00, 0x02} {
				sawTwoMethods.Store(true)
			}
			_, _ = c.Write([]byte{0x05, 0x02})
		}
	})
	profAuthSocks := ProbeProxyEndpoint(context.Background(), "127.0.0.1", authSocksPort)
	if !sawTwoMethods.Load() {
		t.Fatal("SOCKS5 probe did not send {0x05, 0x02, 0x00, 0x02}")
	}
	if profAuthSocks.Proto != ProtoSOCKS5 || !profAuthSocks.RequiresAuth || profAuthSocks.IsUsable() {
		t.Fatalf("SOCKS5 auth port mismatch: %+v", profAuthSocks)
	}
	if got := DetectProxyProtocol(authSocksPort); got != ProtoUnknown {
		t.Fatalf("DetectProxyProtocol on auth-required SOCKS5 = %q, want ProtoUnknown", got)
	}

	// 6. SelfLoop detection via X-Furci-Relay header on a real RelayServer!
	relay := NewRelayServer(UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "127.0.0.1", Port: closedPort(t), DialMode: DialDirect}, nil, WithAllowClaudeOnly(true))
	rPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()
	profSelf := ProbeProxyEndpoint(context.Background(), "127.0.0.1", rPort)
	if !profSelf.SelfLoop || profSelf.IsUsable() {
		t.Fatalf("RelayServer not detected as SelfLoop: %+v", profSelf)
	}
	if got := DetectProxyProtocol(rPort); got != ProtoUnknown {
		t.Fatalf("DetectProxyProtocol on RelayServer = %q, want ProtoUnknown", got)
	}

	// 7. Per-endpoint cache avoids re-probing until InvalidateProxyProtocolCache().
	var hits atomic.Int32
	cachedPort := listen(t, func(c net.Conn) {
		hits.Add(1)
		httpProxyReply(c)
	})
	_ = DetectProxyProtocol(cachedPort)
	h1 := hits.Load()
	_ = DetectProxyProtocol(cachedPort)
	if hits.Load() != h1 {
		t.Fatalf("expected protocol cache hit without re-probing: hits %d -> %d", h1, hits.Load())
	}
	InvalidateProxyProtocolCache()
	_ = DetectProxyProtocol(cachedPort)
	if hits.Load() <= h1 {
		t.Fatal("expected InvalidateProxyProtocolCache to trigger fresh probe")
	}
}

func TestLocalProxyRegistryDiscoveryRankingAndFakeIPDNS(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	devPort := listen(t, func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
	})
	socksPort := listen(t, socksReply)
	httpPort := listen(t, httpProxyReply)
	relay := NewLocalGatewayRelay(nil, nil)
	rPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	reg := NewLocalProxyRegistry(0) // intentionally do not pass rPort to verify X-Furci-Relay SelfLoop filter!
	start := time.Now()
	profiles := reg.Discover(context.Background(), []LocalProxyEndpoint{
		{Host: "127.0.0.1", Port: rPort, Source: "system"},
		{Host: "127.0.0.1", Port: devPort, Source: "system"},
		{Host: "127.0.0.1", Port: socksPort, Source: "system"},
		{Host: "127.0.0.1", Port: httpPort, Source: "system"},
	}, 0)
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond {
		t.Fatalf("Discover took %v, want fast concurrent discovery", elapsed)
	}

	if len(profiles) != 2 {
		t.Fatalf("expected 2 valid proxies (dev server & SelfLoop filtered out), got %+v", profiles)
	}
	// HTTP must be ranked ahead of pure SOCKS5 even though SOCKS5 appeared earlier in sysEndpoints!
	if profiles[0].Port != httpPort || profiles[0].Proto != ProtoHTTP {
		t.Fatalf("expected HTTP port %d first, got %+v", httpPort, profiles[0])
	}
	if profiles[1].Port != socksPort || profiles[1].Proto != ProtoSOCKS5 {
		t.Fatalf("expected SOCKS5 port %d second, got %+v", socksPort, profiles[1])
	}

	// Verify DetectFakeIPDNS catches IPv4 Fake-IP, IPv6 fc00::/18, and custom Fake-IP ranges.
	origLookup := fakeIPLookupFn
	t.Cleanup(func() {
		fakeIPCacheMu.Lock()
		fakeIPLookupFn = origLookup
		fakeIPCacheMu.Unlock()
		InvalidateFakeIPCache()
	})

	fakeIPCacheMu.Lock()
	fakeIPLookupFn = func(_ context.Context, host string) ([]net.IPAddr, error) {
		if !strings.HasSuffix(host, ".invalid") {
			t.Errorf("expected .invalid domain, got %q", host)
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	fakeIPCacheMu.Unlock()
	if DetectFakeIPDNS(context.Background()) {
		t.Fatal("DetectFakeIPDNS should return false on NXDOMAIN")
	}

	for _, ipStr := range []string{"198.18.0.55", "fc00::1234", "28.0.0.9"} {
		fakeIPCacheMu.Lock()
		fakeIPLookupFn = func(_ context.Context, _ string) ([]net.IPAddr, error) {
			return []net.IPAddr{{IP: net.ParseIP(ipStr)}}, nil
		}
		fakeIPCacheMu.Unlock()
		if !DetectFakeIPDNS(context.Background()) {
			t.Fatalf("DetectFakeIPDNS failed to detect %s", ipStr)
		}
	}

	// Verify IPv6 fc00::/18 Fake-IP check alongside IPv4 198.18.0.0/15.
	if !isFakeIPAddr(net.ParseIP("fc00::1")) || !isFakeIPAddr(net.ParseIP("fc00:3fff::1")) {
		t.Fatal("isFakeIPAddr should match fc00::/18")
	}
	if isFakeIPAddr(net.ParseIP("fc00:4000::1")) || isFakeIPAddr(net.ParseIP("fd00::1")) {
		t.Fatal("isFakeIPAddr matched address outside fc00::/18")
	}
}

func TestDirectDNSResolverWireAndJSONAndWindowsByteOrder(t *testing.T) {
	// Verify Windows IPv4 IP_UNICAST_IF big-endian network byte order encoding.
	encoded := encodeWindowsIPv4UnicastIF(0x0000000c) // interface index 12
	var mem [4]byte
	binary.LittleEndian.PutUint32(mem[:], encoded)
	if mem != [4]byte{0x00, 0x00, 0x00, 0x0c} {
		t.Fatalf("encodeWindowsIPv4UnicastIF(12) memory bytes = %x, want 0000000c", mem)
	}

	// Build a minimal RFC 1035 DNS A response matching a query packet.
	buildWireResp := func(query []byte, ip4 [4]byte, ttl uint32) []byte {
		resp := make([]byte, 0, len(query)+16)
		resp = append(resp, query[0], query[1]) // ID
		resp = append(resp, 0x81, 0x80)         // QR=1, RD=1, RA=1, RCODE=0
		resp = append(resp, 0x00, 0x01)         // QDCOUNT=1
		resp = append(resp, 0x00, 0x01)         // ANCOUNT=1
		resp = append(resp, 0x00, 0x00, 0x00, 0x00)
		resp = append(resp, query[12:]...) // Question section
		// Answer: compressed pointer 0xC00C -> offset 12, TYPE=A(1), CLASS=IN(1), TTL, RDLEN=4, IP
		resp = append(resp, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01)
		var ttlB [4]byte
		binary.BigEndian.PutUint32(ttlB[:], ttl)
		resp = append(resp, ttlB[:]...)
		resp = append(resp, 0x00, 0x04)
		resp = append(resp, ip4[:]...)
		return resp
	}

	var wireHits atomic.Int32
	wireSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wireHits.Add(1)
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(buildWireResp(q, [4]byte{198, 51, 100, 77}, 120))
	}))
	defer wireSrv.Close()

	res := NewDirectDNSResolver(wireSrv.URL)
	res.dialFn = (&net.Dialer{}).DialContext

	// IP literal must bypass network completely.
	ips, err := res.ResolveHost(context.Background(), "203.0.113.5")
	if err != nil || len(ips) != 1 || ips[0].String() != "203.0.113.5" || wireHits.Load() != 0 {
		t.Fatalf("IP literal resolution failed: ips=%v err=%v hits=%d", ips, err, wireHits.Load())
	}

	// Domain resolves via RFC 8484 wire format and caches.
	ips, err = res.ResolveHost(context.Background(), "gate.isp.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.77" {
		t.Fatalf("wire DoH resolve failed: ips=%v err=%v", ips, err)
	}
	ips2, err := res.ResolveHost(context.Background(), "gate.isp.example")
	if err != nil || len(ips2) != 1 || wireHits.Load() != 1 {
		t.Fatalf("expected cached DoH hit: hits=%d ips=%v err=%v", wireHits.Load(), ips2, err)
	}

	// Verify JSON DoH fallback when server responds 415 to wire POST.
	jsonSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"type":1,"TTL":90,"data":"203.0.113.88"}]}`)
	}))
	defer jsonSrv.Close()

	resJSON := NewDirectDNSResolver(jsonSrv.URL)
	resJSON.dialFn = (&net.Dialer{}).DialContext
	jIPs, err := resJSON.ResolveHost(context.Background(), "json.isp.example")
	if err != nil || len(jIPs) != 1 || jIPs[0].String() != "203.0.113.88" {
		t.Fatalf("JSON DoH fallback failed: ips=%v err=%v", jIPs, err)
	}
}

func TestProbeStaggeredConcurrencyAuthFastFailAndDomainTraceDetailed(t *testing.T) {
	resetProbeCacheForTest()
	t.Cleanup(resetProbeCacheForTest)

	origStagger := probeStaggerDelay
	probeStaggerDelay = 80 * time.Millisecond
	t.Cleanup(func() { probeStaggerDelay = origStagger })

	// 1. Hanging ipinfo must be overtaken by staggered ipwho in ~80ms instead of waiting full ipinfo timeout!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipinfo":
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		case "/ipwho":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":true,"ip":"198.51.100.21","country_code":"US","connection":{"asn":7018,"org":"AT&T"},"timezone":{"id":"America/Chicago"}}`)
		case "/trace-ok":
			_, _ = io.WriteString(w, "fl=1\nip=198.51.100.21\nloc=US\n")
		case "/trace-403":
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "challenge")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	origInfo, origWho := probeIPInfoURL, probeIPWhoURL
	origTraces := append([]string(nil), probeTraceURLs...)
	probeIPInfoURL = srv.URL + "/ipinfo"
	probeIPWhoURL = srv.URL + "/ipwho"
	probeTraceURLs = []string{srv.URL + "/trace-ok"}
	defer func() {
		probeIPInfoURL = origInfo
		probeIPWhoURL = origWho
		probeTraceURLs = origTraces
	}()

	proxyPort := newHTTPForwardProxy(t)
	start := time.Now()
	info := probeExit(context.Background(), proxyPort, ProtoHTTP, true)
	elapsed := time.Since(start)
	if !info.Reachable || info.RawIP != "198.51.100.21" || info.Timezone != "America/Chicago" {
		t.Fatalf("staggered probe unexpected result: %+v", info)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("staggered probe took %v, expected <1.2s", elapsed)
	}

	// 2. Auth error (407 / X-Furci-Auth-Error) must fail fast on the FIRST step without 4x amplification!
	probeStaggerDelay = 10 * time.Second // a busy machine takes its time to answer, which is no reason for a second request here
	var authHits atomic.Int32
	authProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHits.Add(1)
		w.Header().Set("X-Furci-Relay", "1")
		w.Header().Set("X-Furci-Auth-Error", "1")
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer authProxy.Close()
	authPort := authProxy.Listener.Addr().(*net.TCPAddr).Port

	authRes := probeExit(context.Background(), authPort, ProtoHTTP, true)
	if authRes.Reachable || !strings.Contains(authRes.Message, "认证失败") {
		t.Fatalf("expected fast auth error, got %+v", authRes)
	}
	if hits := authHits.Load(); hits != 1 {
		t.Fatalf("auth error amplified probes: got %d requests, want 1", hits)
	}

	// 3. ProbeDomainExitTraceDetailed distinguishes 200 vs 403 edge block vs network error.
	okRes := ProbeDomainExitTraceDetailed(context.Background(), proxyPort, ProtoHTTP, srv.URL+"/trace-ok")
	if !okRes.Reachable || okRes.RawIP != "198.51.100.21" || okRes.Country != "US" || okRes.BlockedByEdge || okRes.StatusCode != 200 {
		t.Fatalf("unexpected detailed trace ok: %+v", okRes)
	}
	blockedRes := ProbeDomainExitTraceDetailed(context.Background(), proxyPort, ProtoHTTP, srv.URL+"/trace-403")
	if blockedRes.Reachable || !blockedRes.BlockedByEdge || blockedRes.StatusCode != http.StatusForbidden {
		t.Fatalf("expected BlockedByEdge=true for 403 challenge, got %+v", blockedRes)
	}
}

func TestLocalGatewayRelayBridgesSOCKS5AndSkipsBadPorts(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	// Target plain HTTP server (non-Claude domain to verify AllowClaudeOnly defaults to false).
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "LOCAL_GATEWAY_SOCKS5_OK")
	}))
	defer target.Close()

	// Pure SOCKS5 no-auth local proxy (simulating v2rayN :10808 / Surge :6153).
	var httpRejectedOnSocks atomic.Int32
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	go func() {
		for {
			c, err := socksLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var hdr [2]byte
				if _, err := io.ReadFull(conn, hdr[:]); err != nil {
					return
				}
				if hdr[0] != 0x05 {
					httpRejectedOnSocks.Add(1)
					return
				}
				methods := make([]byte, hdr[1])
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				_, _ = conn.Write([]byte{0x05, 0x00}) // no auth

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					var ip4 [4]byte
					_, _ = io.ReadFull(conn, ip4[:])
					host = net.IP(ip4[:]).String()
				case 0x03:
					var dl [1]byte
					_, _ = io.ReadFull(conn, dl[:])
					db := make([]byte, dl[0])
					_, _ = io.ReadFull(conn, db)
					host = string(db)
				}
				var pb [2]byte
				_, _ = io.ReadFull(conn, pb[:])
				port := binary.BigEndian.Uint16(pb[:])
				dialAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
				if dialAddr == "nonclaude.example:80" {
					dialAddr = strings.TrimPrefix(target.URL, "http://")
				}
				dst, err := net.Dial("tcp", dialAddr)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer dst.Close()
				_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
				go func() { _, _ = io.Copy(dst, conn) }()
				_, _ = io.Copy(conn, dst)
			}(c)
		}
	}()
	socksPort := socksLn.Addr().(*net.TCPAddr).Port

	// Dev server port that should be skipped automatically.
	devPort := listen(t, func(c net.Conn) {
		_, _ = bufio.NewReader(c).ReadString('\n')
		_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
	})
	deadPort := closedPort(t)

	gateway := NewLocalGatewayRelay(
		func() []LocalProxyEndpoint {
			return []LocalProxyEndpoint{
				{Host: "127.0.0.1", Port: deadPort, Source: "system"},
				{Host: "127.0.0.1", Port: devPort, Source: "system"},
				{Host: "127.0.0.1", Port: socksPort, Source: "system"},
			}
		},
		nil,
	)
	if gateway.AllowClaudeOnly() {
		t.Fatal("BackendLocalAuto must default AllowClaudeOnly to false")
	}
	if gateway.BackendMode() != BackendLocalAuto {
		t.Fatalf("BackendMode = %q, want %q", gateway.BackendMode(), BackendLocalAuto)
	}
	gwPort, err := gateway.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", gwPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}
	resp, err := client.Get("http://nonclaude.example/")
	if err != nil {
		t.Fatalf("GET via LocalGatewayRelay->SOCKS5 failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "LOCAL_GATEWAY_SOCKS5_OK" {
		t.Fatalf("unexpected body %q", body)
	}

	// Verify health snapshot populated ActiveLocalPort, LastDialOKAt, and LastUpstreamRxAt!
	snap := gateway.HealthSnapshot()
	if snap.ActiveLocalPort != socksPort || snap.LastDialOKAt.IsZero() || snap.LastUpstreamRxAt.IsZero() {
		t.Fatalf("unexpected health snapshot: %+v", snap)
	}
	if snap.ConsecDialFails != 0 || snap.ZeroByteTunnels != 0 {
		t.Fatalf("expected clean counters: %+v", snap)
	}
	// Because LocalProxyRegistry probed socksPort once, subsequent dials must speak SOCKS5 on byte 0.
	before := httpRejectedOnSocks.Load()
	resp2, err := client.Get("http://nonclaude.example/")
	if err != nil {
		t.Fatalf("2nd GET failed: %v", err)
	}
	_, _ = io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if httpRejectedOnSocks.Load() != before {
		t.Fatalf("expected zero HTTP CONNECT attempts on cached SOCKS5 port: before=%d after=%d", before, httpRejectedOnSocks.Load())
	}
}

func TestRelayPlainHTTPWebSocketUpgradeAndStreamingFlush(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	// 1. Streaming SSE server: sends chunk 1, waits for gate, sends chunk 2.
	chunk2Gate := make(chan struct{})
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: chunk1\n\n")
		if fl != nil {
			fl.Flush()
		}
		<-chunk2Gate
		_, _ = io.WriteString(w, "data: chunk2\n\n")
		if fl != nil {
			fl.Flush()
		}
	}))
	defer sseSrv.Close()

	// 2. Raw WebSocket echo server verifying Upgrade: websocket & Connection: Upgrade headers.
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()
	go func() {
		for {
			c, err := wsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
					_, _ = io.WriteString(conn, "HTTP/1.1 400 Missing Upgrade\r\n\r\n")
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				line, err := br.ReadString('\n')
				if err == nil {
					_, _ = io.WriteString(conn, "ECHO:"+line)
				}
			}(c)
		}
	}()

	// Simple direct HTTP CONNECT upstream proxy rewriting synthetic hostnames to local test servers.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go serveMockHTTPConnectProxyRewrite(upLn, "", "", map[string]string{
		"sse.example:80": strings.TrimPrefix(sseSrv.URL, "http://"),
		"ws.example:80":  wsLn.Addr().String(),
	})

	relay := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upLn.Addr().(*net.TCPAddr).Port,
		DialMode: DialDirect,
	}, nil, WithAllowClaudeOnly(false))
	rPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	// Test SSE immediate flush BEFORE chunk2Gate closes.
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", rPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   4 * time.Second,
	}
	resp, err := client.Get("http://sse.example/")
	if err != nil {
		t.Fatalf("SSE GET failed: %v", err)
	}
	br := bufio.NewReader(resp.Body)
	line1, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(line1) != "data: chunk1" {
		close(chunk2Gate)
		_ = resp.Body.Close()
		t.Fatalf("expected immediate flushed chunk1, got %q err=%v", line1, err)
	}
	close(chunk2Gate)
	rest, _ := io.ReadAll(br)
	_ = resp.Body.Close()
	if !strings.Contains(string(rest), "data: chunk2") {
		t.Fatalf("expected chunk2 after gate, got %q", string(rest))
	}

	// Test plain HTTP WebSocket Upgrade through proxy.
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = io.WriteString(conn,
		"GET http://ws.example/mcp HTTP/1.1\r\nHost: ws.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
	)
	if err != nil {
		t.Fatal(err)
	}
	wsReader := bufio.NewReader(conn)
	statusLine, err := wsReader.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		hdrLine, err := wsReader.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if hdrLine == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "PING_MCP\n")
	echoLine, err := wsReader.ReadString('\n')
	if err != nil || strings.TrimSpace(echoLine) != "ECHO:PING_MCP" {
		t.Fatalf("expected ECHO:PING_MCP over tunneled WebSocket, got %q err=%v", echoLine, err)
	}
}

func TestRelaySoftBlockCloseAllTunnelsAndZeroByteTelemetry(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	// Echo/hold target server for testing CloseAllTunnels and ZeroByteTunnels.
	var dropSilent atomic.Bool
	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if dropSilent.Load() {
					buf := make([]byte, 64)
					_, _ = conn.Read(buf)
					return // close with 0 bytes returned!
				}
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go serveMockHTTPConnectProxyRewrite(upLn, "", "", map[string]string{
		"tunnel.example:443": targetLn.Addr().String(),
	})

	relay := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upLn.Addr().(*net.TCPAddr).Port,
		DialMode: DialDirect,
	}, nil, WithAllowClaudeOnly(false))
	rPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	// 1. Open long-lived CONNECT tunnel and verify CloseAllTunnels severs it immediately.
	c1, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.Close()
	tAddr := "tunnel.example:443"
	_, _ = io.WriteString(c1, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tAddr, tAddr))
	br1 := bufio.NewReader(c1)
	resp1, err := http.ReadResponse(br1, &http.Request{Method: http.MethodConnect})
	if err != nil || resp1.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp1, err)
	}
	if resp1.Header.Get("X-Furci-Relay") != "1" {
		t.Fatalf("expected X-Furci-Relay header on 200 CONNECT, got %v", resp1.Header)
	}
	_, _ = io.WriteString(c1, "HELLO_LONG_LIVED_TUNNEL")
	buf := make([]byte, 23)
	if _, err := io.ReadFull(br1, buf); err != nil {
		t.Fatalf("echo read failed: %v", err)
	}

	relay.CloseAllTunnels()
	_ = c1.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	var b [1]byte
	if _, err := br1.Read(b[:]); err == nil {
		t.Fatal("expected active tunnel to be closed after CloseAllTunnels()")
	}

	// 2. SoftBlocked rejects new CONNECT with 503 + X-Furci-Relay.
	relay.SetSoftBlocked(true, "restricted region")
	if !relay.HealthSnapshot().SoftBlocked {
		t.Fatal("expected SoftBlocked=true in HealthSnapshot")
	}
	c2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c2, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tAddr, tAddr))
	resp503, err := http.ReadResponse(bufio.NewReader(c2), &http.Request{Method: http.MethodConnect})
	_ = c2.Close()
	if err != nil || resp503.StatusCode != http.StatusServiceUnavailable || resp503.Header.Get("X-Furci-Relay") != "1" {
		t.Fatalf("expected 503 + X-Furci-Relay when SoftBlocked, got resp=%v err=%v", resp503, err)
	}
	relay.SetSoftBlocked(false, "")

	// 3. ZeroByteTunnels increments when client sends >=16 bytes and upstream closes with 0 bytes.
	dropSilent.Store(true)
	for range 2 {
		c3, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c3, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tAddr, tAddr))
		br3 := bufio.NewReader(c3)
		r3, err := http.ReadResponse(br3, &http.Request{Method: http.MethodConnect})
		if err != nil || r3.StatusCode != http.StatusOK {
			_ = c3.Close()
			t.Fatalf("zero-byte test CONNECT failed: %v %v", r3, err)
		}
		_, _ = io.WriteString(c3, "CLIENT_HELLO_16_PLUS_BYTES_PAYLOAD")
		_, _ = io.ReadAll(br3)
		_ = c3.Close()
	}
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) && relay.HealthSnapshot().ZeroByteTunnels < 2 {
		time.Sleep(10 * time.Millisecond)
	}
	if zb := relay.HealthSnapshot().ZeroByteTunnels; zb < 2 {
		t.Fatalf("expected ZeroByteTunnels >= 2, got %d", zb)
	}
}

func TestRelayForgetLocalProxyExponentialBackoffAndAuthShortCircuit(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	r := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "gate.isp.example",
		Port:     10002,
		DialMode: DialAuto,
	}, nil)

	// Verify exponential backoff steps: 15s -> 30s -> 60s -> 120s -> 120s.
	wantSteps := []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second, 120 * time.Second, 120 * time.Second}
	for i, want := range wantSteps {
		r.noteChainRoute(false, false)
		if got := r.autoChainRetryInterval(); got != want {
			t.Fatalf("fail #%d backoff = %v, want %v", i+1, got, want)
		}
	}

	// Populate state and verify ForgetLocalProxy resets everything.
	r.mu.Lock()
	r.backupChainFailedAt = time.Now()
	r.backupChainFailCount = 3
	r.chainDetectedProto = UpstreamProtoHTTP
	r.backupChainDetectedProto = UpstreamProtoSOCKS5
	r.primaryFailures = 2
	r.mu.Unlock()

	r.ForgetLocalProxy()

	r.mu.RLock()
	if !r.chainFailedAt.IsZero() || !r.backupChainFailedAt.IsZero() ||
		r.chainFailCount != 0 || r.backupChainFailCount != 0 ||
		r.chainDetectedProto != "" || r.backupChainDetectedProto != "" ||
		r.primaryFailures != 0 {
		t.Fatalf("ForgetLocalProxy left stale state: chainFailed=%v bakFailed=%v fails=%d/%d protos=%q/%q priFails=%d",
			r.chainFailedAt, r.backupChainFailedAt, r.chainFailCount, r.backupChainFailCount,
			r.chainDetectedProto, r.backupChainDetectedProto, r.primaryFailures)
	}
	r.mu.RUnlock()

	// Auth error on RouteChain must short-circuit without dialing direct or setting chainFailedAt.
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })
	InvalidateProxyProtocolCache()

	authUpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer authUpLn.Close()
	go func() {
		for {
			c, err := authUpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			}(c)
		}
	}()

	proxy := startFakeMixedPort(t, authUpLn.Addr().String(), "forward")
	var directHits atomic.Int32
	rAuth := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "gate.isp.example",
		Port:     10002,
		Username: "bad",
		Password: "bad",
		DialMode: DialAuto,
	}, func() int { return proxy.port })
	rAuth.dialDirectFn = func(ctx context.Context, addr string) (net.Conn, error) {
		directHits.Add(1)
		return nil, errors.New("should not dial direct on 407")
	}

	_, err = rAuth.DialUpstream(context.Background(), "tcp", "claude.ai:443")
	if !errors.Is(err, errHTTPProxyAuth) {
		t.Fatalf("expected errHTTPProxyAuth, got %v", err)
	}
	if directHits.Load() != 0 {
		t.Fatalf("auth error should short-circuit without dialing direct, got %d hits", directHits.Load())
	}
	rAuth.mu.RLock()
	failedAt := rAuth.chainFailedAt
	rAuth.mu.RUnlock()
	if !failedAt.IsZero() {
		t.Fatal("upstream 407 auth error must not penalize local proxy chainFailedAt")
	}
}

func TestRelaySOCKS5SAndHTTPSWithSPKIPinAndAutoNegotiate(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	// Generate an in-memory self-signed ECDSA TLS certificate for testing SNI & SPKIPin.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tls-gate.example"},
		DNSNames:     []string{"tls-gate.example"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spkiSum := sha256.Sum256(leafCert.RawSubjectPublicKeyInfo)
	goodPin := "sha256/" + base64.StdEncoding.EncodeToString(spkiSum[:])
	badPin := "sha256/" + base64.StdEncoding.EncodeToString(make([]byte, 32))

	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(leafCert)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "TLS_SOCKS5S_OK")
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	user, pass := "u_tls", "p/tls/123"
	socks5sLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer socks5sLn.Close()
	go serveMockSOCKS5(socks5sLn, user, pass)
	socks5sPort := socks5sLn.Addr().(*net.TCPAddr).Port

	// 1. Explicit socks5s:// with IP-literal host + matching SPKIPin succeeds.
	rPinOK := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5S,
		Host:     "127.0.0.1",
		Port:     socks5sPort,
		Username: user,
		Password: pass,
		SPKIPin:  goodPin,
		DialMode: DialDirect,
	}, nil)
	conn, err := rPinOK.DialUpstream(context.Background(), "tcp", targetAddr)
	if err != nil {
		t.Fatalf("socks5s with valid SPKIPin failed: %v", err)
	}
	_ = conn.Close()

	// 2. Explicit socks5s:// with mismatched SPKIPin MUST fail TLS verification.
	rPinBad := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5S,
		Host:     "127.0.0.1",
		Port:     socks5sPort,
		Username: user,
		Password: pass,
		SPKIPin:  badPin,
		DialMode: DialDirect,
	}, nil)
	if c, err := rPinBad.DialUpstream(context.Background(), "tcp", targetAddr); err == nil {
		_ = c.Close()
		t.Fatal("expected mismatched SPKIPin to fail TLS handshake")
	}

	// 3. Auto-negotiation with SNI + SPKIPin detects socks5s automatically!
	rAuto := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "127.0.0.1",
		Port:     socks5sPort,
		Username: user,
		Password: pass,
		SNI:      "tls-gate.example",
		SPKIPin:  goodPin,
		DialMode: DialDirect,
	}, nil)
	rAuto.tlsRootCAs = caPool
	cAuto, err := rAuto.DialUpstream(context.Background(), "tcp", targetAddr)
	if err != nil {
		t.Fatalf("auto-negotiate socks5s failed: %v", err)
	}
	_ = cAuto.Close()
	if got := rAuto.loadCachedProto(false, 0); got != UpstreamProtoSOCKS5S {
		t.Fatalf("expected cached proto %q, got %q", UpstreamProtoSOCKS5S, got)
	}
}

func TestRelayRouteDirectBypassWithDirectDNSResolver(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "BYPASS_OK")
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go serveMockHTTPConnectProxy(upLn, "", "")

	// Mock JSON DoH returning 198.51.100.99 for fakeip-gate.example.
	dohSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"type":1,"TTL":60,"data":"198.51.100.99"}]}`)
	}))
	defer dohSrv.Close()

	dnsRes := NewDirectDNSResolver(dohSrv.URL)
	dnsRes.dialFn = (&net.Dialer{}).DialContext

	var bypassDialedAddr string
	var mu sync.Mutex
	r := NewRelayServer(
		UpstreamConfig{
			Protocol: UpstreamProtoHTTP,
			Host:     "fakeip-gate.example",
			Port:     10002,
			DialMode: DialDirect,
		},
		nil,
		WithDirectDNSResolver(dnsRes),
	)
	r.lookupIPFn = func(_ context.Context, _ string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("198.18.0.5")}}, nil // Fake-IP on OS DNS!
	}
	r.dialDirectFn = func(_ context.Context, _ string) (net.Conn, error) {
		return nil, errors.New("TUN blackhole")
	}
	r.dialBypassFn = func(ctx context.Context, addr string) (net.Conn, error) {
		mu.Lock()
		bypassDialedAddr = addr
		mu.Unlock()
		return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
	}

	conn, err := r.DialUpstream(context.Background(), "tcp", targetAddr)
	if err != nil {
		t.Fatalf("RouteDirectBypass fallback failed: %v", err)
	}
	_ = conn.Close()

	mu.Lock()
	gotAddr := bypassDialedAddr
	mu.Unlock()
	if gotAddr != "198.51.100.99:10002" {
		t.Fatalf("expected DirectDNSResolver real IP 198.51.100.99:10002, got %q", gotAddr)
	}
	if sum := r.HealthSnapshot().ActiveRouteSummary; !strings.Contains(sum, "物理网卡") {
		t.Fatalf("expected ActiveRouteSummary to report physical bypass, got %q", sum)
	}
}

func TestEvaluateUpstreamPoolWithTunPropagatesTunActive(t *testing.T) {
	origExitFn := poolProbeExitFn
	origPurityFn := poolProbePurityFn
	t.Cleanup(func() {
		poolProbeExitFn = origExitFn
		poolProbePurityFn = origPurityFn
	})

	var httpHits, socksHits atomic.Int32
	user, pass := "pool_u", "pool_p"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "POOL_TUN_OK")
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	// Dual-protocol upstream that rejects plaintext HTTP CONNECT (simulating TUN sniffer) and accepts SOCKS5.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				br := bufio.NewReader(conn)
				first, err := br.Peek(1)
				if err != nil {
					_ = conn.Close()
					return
				}
				if first[0] == 0x05 {
					socksHits.Add(1)
					serveMockSOCKS5Conn(&bufferedConn{Conn: conn, r: br}, user, pass, false, targetAddr)
					return
				}
				httpHits.Add(1)
				_ = conn.Close()
			}(c)
		}
	}()

	poolProbeExitFn = func(ctx context.Context, port int) ExitInfo {
		proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}, Timeout: 3 * time.Second}
		resp, err := client.Get("http://ipinfo.io/json")
		if err != nil {
			return ExitInfo{Reachable: false, Message: err.Error()}
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return ExitInfo{Reachable: true, RawIP: "198.51.100.33", CountryCode: "US", LatencyMillis: 50}
	}
	poolProbePurityFn = func(_ context.Context, _ int, _ ProxyProtocol, exit ExitInfo) PurityResult {
		return PurityResult{Checked: true, Score: 95, Grade: PurityGradeNative, IsNative: true}
	}

	candidates := []UpstreamConfig{{
		Protocol: UpstreamProtoAuto,
		Host:     "127.0.0.1",
		Port:     ln.Addr().(*net.TCPAddr).Port,
		Username: user,
		Password: pass,
		DialMode: DialDirect,
	}}
	sel, err := EvaluateUpstreamPoolWithTun(context.Background(), candidates, nil, nil, func() bool { return true })
	if err != nil || sel.PrimaryIndex != 0 {
		t.Fatalf("EvaluateUpstreamPoolWithTun failed: sel=%+v err=%v", sel, err)
	}
	if httpHits.Load() != 0 || socksHits.Load() == 0 {
		t.Fatalf("expected TUN-aware pool evaluation to negotiate SOCKS5 first: http=%d socks=%d", httpHits.Load(), socksHits.Load())
	}
}
