package core

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func v166RandHex(t *testing.T, nBytes int) string {
	t.Helper()
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestV166_ClaudeEcosystemExpansionAndHardenedHostIPClassification(t *testing.T) {
	// 1. All 13 newly added Claude telemetry/anti-fraud/feature-flag/OAuth/update hosts + regional Datadog intakes.
	mustMatch := []string{
		"datadoghq.com",
		"logs.datadoghq.com",
		"datadoghq.eu",
		"http-intake.logs.datadoghq.eu",
		"browser-intake-datadoghq.com",
		"browser-intake-us5-datadoghq.com",
		"browser-intake-eu1-datadoghq.com:443",
		"statsigapi.net",
		"events.statsigapi.net:443",
		"statsig.com",
		"featureassets.org",
		"assetsconfigcdn.org",
		"sift.com",
		"cdn.sift.com:443",
		"segment.com",
		"cdn.segment.com:443",
		"intercomassets.com",
		"static.intercomassets.com",
		"apis.google.com:443",
		"cloudflareinsights.com",
		"static.cloudflareinsights.com",
		"storage.googleapis.com:443",
		// Anthropic IP literals: IPv4, IPv6, zone-scoped IPv6, IPv4-mapped IPv6, NAT64, IPv4-translated, inet_aton forms
		"160.79.104.1:443",
		"[2607:6bc0::1%en0]:443",
		"[2607:6bc0::1%lo0]:443",
		"[::ffff:160.79.104.1]:443",
		"[64:ff9b::160.79.104.1]:443",
		"[::ffff:0:160.79.104.1]:443",
		"0xa04f6801:443",
		"2689558529:443",
		"160.79.26625:443",
		"0240.0117.0150.0001:443",
		// Cloudflare 1.1.1.1 in NAT64 / loose IPv4
		"[64:ff9b::1.1.1.1]:443",
		"0x01010101:443",
		"16843009:443",
		// Multiple trailing dots trimmed cleanly
		"claude.ai...:443",
	}
	for _, h := range mustMatch {
		if !IsClaudeEcosystemHost(h) {
			t.Errorf("IsClaudeEcosystemHost(%q) = false, want true", h)
		}
	}

	// 2. Non-Claude developer hosts and malformed host injections must return false.
	mustNotMatch := []string{
		"github.com:443",
		"registry.npmjs.org:443",
		"pypi.org:443",
		"-datadoghq.com",
		"cl%61ude.ai:443",
		"user@claude.ai:443",
		"claude.ai\r\n:443",
		"claude.ai :443",
		".claude.ai:443",
		"a..claude.ai:443",
		"2607:6bc0::1%en0", // unbracketed % rejected
		"160.79.103.255:443",
		"160.79.112.0:443",
		"[64:ff9b::198.51.100.1]:443",
		"0x7f000001:443",
	}
	for _, h := range mustNotMatch {
		if IsClaudeEcosystemHost(h) {
			t.Errorf("IsClaudeEcosystemHost(%q) = true, want false", h)
		}
	}

	// 3. bareHost rejects control chars, whitespace, userinfo, unbracketed %, empty labels, and trims trailing dots.
	for _, bad := range []string{
		"",
		"claude.ai\n",
		"claude.ai\t",
		"claude.ai\x00",
		"claude.ai\x7f",
		"user@claude.ai",
		"cl%61ude.ai",
		".claude.ai",
		"foo..claude.ai",
		"[not-ipv6%en0]:443",
		"[160.79.104.1%en0]:443",
	} {
		if got := bareHost(bad); got != "" {
			t.Errorf("bareHost(%q) = %q, want empty", bad, got)
		}
	}
	if got := bareHost("CLAUDE.AI...:443"); got != "claude.ai" {
		t.Errorf("bareHost(CLAUDE.AI...:443) = %q, want claude.ai", got)
	}
	if got := bareHost("[2607:6bc0::1%en0]:443"); got != "2607:6bc0::1" {
		t.Errorf("bareHost([2607:6bc0::1%%en0]:443) = %q, want 2607:6bc0::1", got)
	}

	// 4. parseLooseIPv4 unit checks.
	for in, want := range map[string]string{
		"0xa04f6801":      "160.79.104.1",
		"2689558529":      "160.79.104.1",
		"160.79.26625":    "160.79.104.1",
		"127.1":           "127.0.0.1",
		"0177.0.0.1":      "127.0.0.1",
		"0x7f000001":      "127.0.0.1",
		"2130706433":      "127.0.0.1",
		"0":               "0.0.0.0",
		"0177.0.0.000001": "127.0.0.1",
	} {
		got, ok := parseLooseIPv4(in)
		if !ok || got != netip.MustParseAddr(want) {
			t.Errorf("parseLooseIPv4(%q) = (%v, %v), want %s", in, got, ok, want)
		}
	}
	for _, invalid := range []string{"", "08.0.0.1", "256.0.0.1", "1.2.3.4.5", "0x", "-1", "1_2", "claude.ai"} {
		if got, ok := parseLooseIPv4(invalid); ok {
			t.Errorf("parseLooseIPv4(%q) unexpectedly parsed as %v", invalid, got)
		}
	}
}

func TestV166_IsLoopbackHostAndDisallowedRelayTarget(t *testing.T) {
	loopbacks := []string{
		"",
		"localhost",
		"LOCALHOST.",
		"localhost...",
		"sub.localhost",
		"api.sub.localhost.",
		"127.0.0.1",
		"127.255.255.254",
		"127.1",
		"0177.0.0.1",
		"0x7f000001",
		"2130706433",
		"::1",
		"[::1]",
		"[::1%lo0]",
		"[::ffff:127.0.0.1]",
		"[64:ff9b::127.0.0.1]",
		"0.0.0.0",
		"0",
		"::",
		"[::]",
		"[64:ff9b::0.0.0.0]",
	}
	for _, h := range loopbacks {
		if !isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = false, want true", h)
		}
	}

	nonLoopbacks := []string{
		"claude.ai",
		"198.51.100.1",
		"10.0.0.1",
		"192.168.1.1",
		"172.16.0.5",
		"169.254.169.254",
		"notlocalhost",
		"localhost.example.com",
	}
	for _, h := range nonLoopbacks {
		if isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = true, want false", h)
		}
	}

	// Disallowed targets
	disallowed := []struct {
		host     string
		port     int
		selfPort int
	}{
		{"", 443, 17890},
		{"claude.ai", 0, 17890},
		{"claude.ai", 70000, 17890},
		{"127.0.0.1", 8080, 17890},
		{"localhost", 7890, 17890},
		{"foo.localhost", 80, 17890},
		{"0.0.0.0", 80, 17890},
		{"::", 80, 17890},
		{"::1", 17890, 17890},
		{"169.254.169.254", 80, 17890},
		{"fe80::1", 80, 17890},
		{"ff02::1", 80, 17890},
		{"224.0.0.251", 5353, 17890},
		{"64:ff9b::169.254.169.254", 80, 17890},
		{"127.1", 80, 17890},
		{"0xa04f6801", 443, 17890},
		{"2689558529", 443, 17890},
		{"cl%61ude.ai", 443, 17890},
		{"user@claude.ai", 443, 17890},
		{"claude.ai..", 443, 17890},
		{"claude.ai\r\n", 443, 17890},
		{"2607:6bc0::1%en0", 443, 17890},
	}
	for _, tc := range disallowed {
		if !isDisallowedRelayTarget(tc.host, tc.port, tc.selfPort) {
			t.Errorf("isDisallowedRelayTarget(%q, %d, %d) = false, want true", tc.host, tc.port, tc.selfPort)
		}
	}

	// RFC 1918 LAN IPs and canonical public hosts/IPs MUST remain allowed so LAN/VPN SSH keeps working.
	allowed := []struct {
		host     string
		port     int
		selfPort int
	}{
		{"10.0.0.5", 22, 17890},
		{"192.168.1.50", 22, 17890},
		{"172.16.10.20", 22, 17890},
		{"claude.ai", 443, 17890},
		{"api.anthropic.com", 443, 17890},
		{"160.79.104.1", 443, 17890},
		{"2607:6bc0::1", 443, 17890},
		{"github.com", 22, 17890},
	}
	for _, tc := range allowed {
		if isDisallowedRelayTarget(tc.host, tc.port, tc.selfPort) {
			t.Errorf("isDisallowedRelayTarget(%q, %d, %d) = true, want false", tc.host, tc.port, tc.selfPort)
		}
	}
}

func TestV166_RelayConnectStrictAuthoritySSRFAndHeaders(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	isolateV165LocalDiscovery(t)

	// Origin server that writes raw HTTP response including Connection hop-by-hop and forged X-Furci-* headers.
	rawOriginPort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(c,
			"HTTP/1.1 200 OK\r\n"+
				"Connection: X-Custom-Hop, Keep-Alive\r\n"+
				"X-Custom-Hop: should-be-stripped\r\n"+
				"Keep-Alive: timeout=5\r\n"+
				"Proxy-Authenticate: Basic realm=\"forged\"\r\n"+
				"X-Furci-Auth-Error: 1\r\n"+
				"X-Furci-Custom: forged\r\n"+
				"X-Safe-Header: preserved\r\n"+
				"Content-Length: 8\r\n\r\n"+
				"PLAIN_OK",
		)
	})
	originAddr := fmt.Sprintf("127.0.0.1:%d", rawOriginPort)

	dedicatedProxy := startV165MockProxy(t, "DEDICATED", originAddr, "", "")
	localProxy := startV165MockProxy(t, "LOCAL", originAddr, "", "")

	relay := NewRelayServer(
		UpstreamConfig{
			Protocol: UpstreamProtoHTTP,
			Host:     "127.0.0.1",
			Port:     dedicatedProxy.port,
			DialMode: DialDirect,
		},
		nil,
		WithAllowClaudeOnly(true),
		WithNonClaudeLocalOffload(true),
		WithSysEndpointsFunc(func() []LocalProxyEndpoint {
			return []LocalProxyEndpoint{{Host: "127.0.0.1", Port: localProxy.port, Proto: ProtoHTTP, Source: "system"}}
		}),
	)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	sendRaw := func(rawReq string) *http.Response {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(c, rawReq); err != nil {
			t.Fatal(err)
		}
		reqMethod := http.MethodGet
		if strings.HasPrefix(rawReq, "CONNECT ") {
			reqMethod = http.MethodConnect
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: reqMethod})
		if err != nil {
			t.Fatalf("ReadResponse for %q failed: %v", rawReq, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp
	}

	// 1. Origin-form CONNECT /, percent-encoded/malformed authority -> 400.
	//    (Also unit-test handleConnect directly with mismatched req.Host vs req.URL.Host since Go's
	//    http.ReadRequest overwrites req.Host from the CONNECT request-target before invoking Handler.)
	badConnects := []string{
		"CONNECT / HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n",
		"CONNECT / HTTP/1.1\r\nHost: cl%61ude.ai:443\r\n\r\n",
		"CONNECT /path HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n",
		"CONNECT cl%61ude.ai:443 HTTP/1.1\r\nHost: cl%61ude.ai:443\r\n\r\n",
	}
	for _, raw := range badConnects {
		resp := sendRaw(raw)
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("malformed CONNECT %q got status %d, want 400", raw, resp.StatusCode)
		}
	}
	mismatchRec := httptest.NewRecorder()
	mismatchReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: "claude.ai:443"},
		Host:   "evil.example:443",
		Header: http.Header{},
	}
	relay.handleConnect(mismatchRec, mismatchReq)
	if mismatchRec.Code != http.StatusBadRequest {
		t.Errorf("mismatched CONNECT req.Host vs req.URL.Host got %d, want 400", mismatchRec.Code)
	}

	// Unit-test stripHopByHopAndInternalResponseHeaders directly (Go's httptest.Server strips
	// Connection tokens before writing on wire, whereas raw upstream HTTP responses include them).
	srcHdr := http.Header{
		"Connection":         {"X-Custom-Hop, Keep-Alive"},
		"X-Custom-Hop":       {"should-be-stripped"},
		"Keep-Alive":         {"timeout=5"},
		"Proxy-Authenticate": {`Basic realm="forged"`},
		"Te":                 {"trailers"},
		"Trailer":            {"Expires"},
		"Transfer-Encoding":  {"chunked"},
		"Upgrade":            {"h2c"},
		"X-Furci-Auth-Error": {"1"},
		"X-Furci-Relay":      {"0"},
		"X-Safe-Header":      {"preserved"},
	}
	dstHdr := http.Header{}
	stripHopByHopAndInternalResponseHeaders(dstHdr, srcHdr)
	if dstHdr.Get("X-Safe-Header") != "preserved" {
		t.Fatalf("stripHopByHopAndInternalResponseHeaders dropped X-Safe-Header: %v", dstHdr)
	}
	for _, h := range []string{"Connection", "X-Custom-Hop", "Keep-Alive", "Proxy-Authenticate", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "X-Furci-Auth-Error", "X-Furci-Relay"} {
		if v := dstHdr.Get(h); v != "" {
			t.Errorf("stripHopByHopAndInternalResponseHeaders kept %s=%q", h, v)
		}
	}

	// 2. Disallowed targets (loopback, metadata, self-loop, non-canonical IPv4, double trailing dot) -> 403
	forbiddenTargets := []string{
		fmt.Sprintf("127.0.0.1:%d", relayPort),
		"127.0.0.1:8080",
		"localhost:7890",
		"169.254.169.254:80",
		"[fe80::1]:80",
		"0.0.0.0:80",
		"[::]:80",
		"127.1:80",
		"0xa04f6801:443",
		"claude.ai..:443",
	}
	for _, target := range forbiddenTargets {
		resp := sendRaw(fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target))
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("CONNECT %s got status %d, want 403", target, resp.StatusCode)
		}
	}

	// 3. RFC 1918 LAN SSH target remains allowed (offloaded to local proxy)
	code, banner := connectAndReadBanner(t, relayPort, "192.168.1.50:22")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=LOCAL") {
		t.Fatalf("LAN SSH CONNECT 192.168.1.50:22 got code=%d banner=%q, want 200 VIA=LOCAL", code, banner)
	}

	// 4. Proxy-form https:// and wss:// WebSocket upgrades must be rejected with 400 Bad Request
	for _, scheme := range []string{"https", "wss"} {
		resp := sendRaw(fmt.Sprintf(
			"GET %s://claude.ai/ws HTTP/1.1\r\nHost: claude.ai\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
			scheme,
		))
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("proxy-form %s:// WebSocket upgrade got %d, want 400", scheme, resp.StatusCode)
		}
	}

	// 5. GET / DNS rebinding / Origin check
	if resp := sendRaw(fmt.Sprintf("GET / HTTP/1.1\r\nHost: evil.example:%d\r\n\r\n", relayPort)); resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET / with non-loopback Host got %d, want 403", resp.StatusCode)
	}
	if resp := sendRaw(fmt.Sprintf("GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nOrigin: https://evil.example\r\n\r\n", relayPort)); resp.StatusCode != http.StatusForbidden {
		t.Errorf("GET / with Origin header got %d, want 403", resp.StatusCode)
	}
	if resp := sendRaw(fmt.Sprintf("GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", relayPort)); resp.StatusCode != http.StatusOK {
		t.Errorf("GET / from loopback without Origin got %d, want 200", resp.StatusCode)
	}

	// 6. Plain HTTP strips hop-by-hop & forged X-Furci-* response headers while preserving safe headers.
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}
	resp, err := client.Get("http://claude.ai/headers")
	if err != nil {
		t.Fatalf("plain HTTP GET failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.Header.Get("X-Safe-Header") != "preserved" {
		t.Errorf("expected X-Safe-Header preserved, got %q", resp.Header.Get("X-Safe-Header"))
	}
	for _, stripped := range []string{"X-Custom-Hop", "Keep-Alive", "Proxy-Authenticate", "X-Furci-Auth-Error", "X-Furci-Custom"} {
		if v := resp.Header.Get(stripped); v != "" {
			t.Errorf("expected response header %s stripped, got %q", stripped, v)
		}
	}
}

func TestV166_ConnectCRLFHeaderCapAndTLSMITMDowngradeProtection(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	// 1. UpstreamConfig.IsValid rejects CR/LF/CTL/whitespace in host/username/password.
	if (UpstreamConfig{Host: "proxy.example\r\nX-Inject: 1", Port: 8080}).IsValid() {
		t.Fatal("UpstreamConfig.IsValid accepted CRLF in Host")
	}
	if (UpstreamConfig{Host: "proxy.example", Port: 8080, Username: "u\r\n"}).IsValid() {
		t.Fatal("UpstreamConfig.IsValid accepted CRLF in Username")
	}
	if (UpstreamConfig{Host: "proxy.example", Port: 8080, Password: "p\x00"}).IsValid() {
		t.Fatal("UpstreamConfig.IsValid accepted NUL in Password")
	}
	if !(UpstreamConfig{Host: "proxy.example", Port: 8080, Username: "u1", Password: "p1"}).IsValid() {
		t.Fatal("UpstreamConfig.IsValid rejected valid config")
	}

	// 2. DialViaLoopbackProxy and handshakeHTTPConnect reject CRLF/whitespace/control chars.
	if _, err := DialViaLoopbackProxy(context.Background(), 7890, ProtoHTTP, "evil.example\r\nX-Inject: 1", 443); err == nil {
		t.Fatal("DialViaLoopbackProxy accepted CRLF host")
	}
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	if _, err := handshakeHTTPConnect(context.Background(), c1, "u", "p", "evil.example\r\nInjected: 1:443"); err == nil {
		t.Fatal("handshakeHTTPConnect accepted CRLF targetAddr")
	}
	if _, err := handshakeHTTPConnect(context.Background(), c1, "u\r\n", "p", "claude.ai:443"); err == nil {
		t.Fatal("handshakeHTTPConnect accepted CRLF username")
	}

	// 3. 64 KiB cap on HTTP CONNECT response headers + pipelined tunnel byte preservation.
	oversizePort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n")
		chunk := "X-Pad: " + strings.Repeat("A", 1024) + "\r\n"
		for range 80 {
			if _, err := io.WriteString(c, chunk); err != nil {
				return
			}
		}
		_, _ = io.WriteString(c, "\r\n")
	})
	rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", oversizePort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handshakeHTTPConnect(context.Background(), rawConn, "", "", "claude.ai:443"); err == nil {
		_ = rawConn.Close()
		t.Fatal("handshakeHTTPConnect accepted >64 KiB response headers")
	}
	_ = rawConn.Close()

	// Pipelined bytes arriving immediately after 200 headers must remain intact!
	pipelinedPort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		_, _ = http.ReadRequest(br)
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\nPIPELINED_TUNNEL_BYTES")
	})
	rawConn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", pipelinedPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	tun, err := handshakeHTTPConnect(context.Background(), rawConn2, "", "", "claude.ai:443")
	if err != nil {
		_ = rawConn2.Close()
		t.Fatalf("handshakeHTTPConnect(pipelined) failed: %v", err)
	}
	gotPipe, _ := io.ReadAll(tun)
	_ = tun.Close()
	if string(gotPipe) != "PIPELINED_TUNNEL_BYTES" {
		t.Fatalf("pipelined bytes lost or corrupted: got %q", string(gotPipe))
	}

	// 4. Active MITM TLS-reset on port 443/8443 with credentials MUST NOT downgrade to plaintext!
	for _, port := range []int{443, 8443} {
		var dialCount atomic.Int32
		r := NewRelayServer(UpstreamConfig{
			Protocol: UpstreamProtoAuto,
			Host:     "127.0.0.1",
			Port:     port,
			Username: "u_" + v166RandHex(t, 4),
			Password: v166RandHex(t, 8),
			DialMode: DialDirect,
		}, nil)
		// Simulate active MITM aborting TLS handshake (sending non-TLS bytes / immediate EOF).
		mitmPort := listen(t, func(c net.Conn) {
			_, _ = io.WriteString(c, "NOT_TLS_MITM_RESET")
		})
		r.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
			dialCount.Add(1)
			return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", mitmPort))
		}
		if c, err := r.DialUpstream(context.Background(), "tcp", "claude.ai:443"); err == nil {
			_ = c.Close()
			t.Fatalf("port %d: expected TLS MITM failure, got success", port)
		}
		if got := dialCount.Load(); got != 1 {
			t.Fatalf("port %d: expected exactly 1 TLS dial (zero plaintext fallback), got %d dials", port, got)
		}
	}
}

func TestV166_ExitJudgeAnthropicIPAndEdgeBlockNoLongFailOpen(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	// 1. claudeSiteOf recognizes Anthropic IP literals and newly added telemetry hosts.
	for _, host := range []string{
		"160.79.104.5:443",
		"[2607:6bc0::1]:443",
		"[2607:6bc0::1%en0]:443",
		"[64:ff9b::160.79.104.5]:443",
		"0xa04f6805:443",
	} {
		if got := claudeSiteOf(host); got != "anthropic.com" {
			t.Errorf("claudeSiteOf(%q) = %q, want anthropic.com", host, got)
		}
	}
	for _, host := range []string{
		"browser-intake-us5-datadoghq.com:443",
		"statsigapi.net:443",
		"cdn.sift.com:443",
	} {
		if got := claudeSiteOf(host); got != "claude.ai" {
			t.Errorf("claudeSiteOf(%q) = %q, want claude.ai", host, got)
		}
	}

	// 2. When trace returns Cloudflare BlockedByEdge (403), ExitJudge does NOT cache fail-open for 30s.
	origScheme, origFresh, origUnknown := exitTraceScheme, exitCheckFresh, exitUnknownFresh
	exitTraceScheme, exitCheckFresh, exitUnknownFresh = "http", 50*time.Millisecond, 30*time.Second
	t.Cleanup(func() { exitTraceScheme, exitCheckFresh, exitUnknownFresh = origScheme, origFresh, origUnknown })

	var traceCalls atomic.Int32
	proxyPort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		_, portStr, _ := net.SplitHostPort(req.Host)
		if strings.HasPrefix(req.Host, "127.0.0.1:") {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		if portStr == "443" {
			_, _ = io.WriteString(c, "OK\n")
			return
		}
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		n := traceCalls.Add(1)
		if n == 1 {
			_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nCf-Ray: 1234-HKG\r\nContent-Length: 0\r\n\r\n")
			return
		}
		body := "ip=192.0.2.9\nloc=HK\ncolo=HKG\n"
		fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
	})

	gw := NewLocalGatewayRelay(nil, nil, WithExitJudge(func(site string, exit ExitInfo) error {
		if exit.Restricted {
			return errors.New("restricted")
		}
		return nil
	}))
	gw.SetPinManualPort(proxyPort)
	gwPort, err := gw.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()

	// Call 1 sees Cloudflare 403 BlockedByEdge; must NOT cache for 30s.
	_, _ = connectClaude(t, gwPort, "160.79.104.5")
	// Call 2 immediately afterwards MUST re-probe and observe HK refusal (503)!
	if code, _ := connectClaude(t, gwPort, "160.79.104.5"); code != http.StatusServiceUnavailable {
		t.Fatalf("second connection after BlockedByEdge got %d, want 503 (must not cache 30s fail-open)", code)
	}
	if traceCalls.Load() < 2 {
		t.Fatalf("expected >=2 trace calls after BlockedByEdge, got %d", traceCalls.Load())
	}
}

func TestV166_OpenLinkTokenAuthTimezoneValidationAndSoftBlock(t *testing.T) {
	home := filepath.Join(t.TempDir(), "furci-home")
	t.Setenv("FURCI_HOME", home)
	t.Setenv(envOpenLinkToken, "")

	const signIn = "https://claude.ai/login?state=ok"
	var opened []string
	r := NewLocalGatewayRelay(nil, nil, WithLinkOpener(func(port int, link, tz string) error {
		opened = append(opened, link+"|"+tz)
		return nil
	}))
	port, err := r.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()

	// Valid request creates 0600 token file inside 0700 HomeDir.
	if err := RequestOpenLink(context.Background(), port, signIn, "America/Los_Angeles"); err != nil {
		t.Fatalf("RequestOpenLink valid failed: %v", err)
	}
	if len(opened) != 1 || opened[0] != signIn+"|America/Los_Angeles" {
		t.Fatalf("opened = %v", opened)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(openLinkTokenPath()); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("open-link.token perms = %v err=%v, want 0600", st.Mode().Perm(), err)
		}
		if st, err := os.Stat(home); err != nil || st.Mode().Perm() != 0o700 {
			t.Fatalf("HomeDir perms = %v err=%v, want 0700", st.Mode().Perm(), err)
		}
	}

	// Invalid timezones must be rejected (400 Bad Request).
	for _, badTZ := range []string{
		"Invalid/Zone_Not_Real",
		"America/New_York\r\n",
		"America/New York",
		"/etc/passwd",
		"../UTC",
		strings.Repeat("A", 65),
	} {
		if err := RequestOpenLink(context.Background(), port, signIn, badTZ); err == nil {
			t.Errorf("RequestOpenLink accepted invalid timezone %q", badTZ)
		}
	}

	// FURCI_OPEN_LINK_TOKEN env override works for both client and server.
	envTok := v166RandHex(t, 16)
	t.Setenv(envOpenLinkToken, envTok)
	if err := RequestOpenLink(context.Background(), port, signIn, "Asia/Tokyo"); err != nil {
		t.Fatalf("RequestOpenLink with env token failed: %v", err)
	}
}

func TestV166_SubscriptionSecurityGuards(t *testing.T) {
	// 1. Plain HTTP to non-loopback host rejected.
	if _, err := FetchRemoteSubscription(context.Background(), "http://sub.example.com/token", 0); err == nil {
		t.Fatal("FetchRemoteSubscription accepted non-loopback http:// URL")
	}

	// 2. Embedded userinfo rejected.
	if _, err := FetchRemoteSubscription(context.Background(), "https://user:"+v166RandHex(t, 6)+"@sub.example.com/token", 0); err == nil {
		t.Fatal("FetchRemoteSubscription accepted URL with userinfo")
	}

	// 3. Oversized (>64 KiB) response explicitly rejected.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(bytes.Repeat([]byte("A"), 64*1024+16))
	}))
	defer bigSrv.Close()
	if _, err := FetchRemoteSubscription(context.Background(), bigSrv.URL+"/big", 0); err == nil || !strings.Contains(err.Error(), "64 KiB") {
		t.Fatalf("expected >64 KiB error, got %v", err)
	}

	// 4. HTTPS -> HTTP redirect downgrade rejected (real TLS server with injected test CA or direct CheckRedirect check).
	plainTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "downgraded")
	}))
	defer plainTarget.Close()
	redirSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plainTarget.URL, http.StatusFound)
	}))
	defer redirSrv.Close()
	// Exercise CheckRedirect directly with HTTPS -> HTTP downgrade and non-loopback -> private IP SSRF.
	if err := checkSubscriptionRedirect(
		&http.Request{URL: mustParseURL(t, "http://sub.example.com/tok")},
		[]*http.Request{{URL: mustParseURL(t, "https://sub.example.com/tok")}},
		false,
	); err == nil {
		t.Fatal("checkSubscriptionRedirect allowed HTTPS -> HTTP downgrade")
	}
	if err := checkSubscriptionRedirect(
		&http.Request{URL: mustParseURL(t, "https://127.0.0.1/internal")},
		[]*http.Request{{URL: mustParseURL(t, "https://sub.example.com/tok")}},
		false,
	); err == nil {
		t.Fatal("checkSubscriptionRedirect allowed non-loopback -> loopback redirect")
	}
	if err := checkSubscriptionRedirect(
		&http.Request{URL: mustParseURL(t, "https://169.254.169.254/latest/meta-data/")},
		[]*http.Request{{URL: mustParseURL(t, "https://sub.example.com/tok")}},
		false,
	); err == nil {
		t.Fatal("checkSubscriptionRedirect allowed non-loopback -> link-local metadata redirect")
	}
	if err := checkSubscriptionRedirect(
		&http.Request{URL: mustParseURL(t, "https://10.0.0.1/secret")},
		[]*http.Request{{URL: mustParseURL(t, "https://sub.example.com/tok")}},
		false,
	); err == nil {
		t.Fatal("checkSubscriptionRedirect allowed non-loopback -> RFC1918 redirect")
	}
	// Verify CheckRedirect helper rejects private/local redirects from non-loopback origins.
	if !isPrivateOrLocalRedirectHost("127.0.0.1") || !isPrivateOrLocalRedirectHost("10.0.0.1") ||
		!isPrivateOrLocalRedirectHost("169.254.169.254") || !isPrivateOrLocalRedirectHost("192.168.1.1") ||
		!isPrivateOrLocalRedirectHost("172.16.0.1") || !isPrivateOrLocalRedirectHost("0.0.0.0") {
		t.Fatal("isPrivateOrLocalRedirectHost missed private/local host")
	}
	if isPrivateOrLocalRedirectHost("198.51.100.1") {
		t.Fatal("isPrivateOrLocalRedirectHost wrongly blocked public IP")
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestV166_UpdaterHardeningSemverSymlinksRedirectsAndEnvPinning(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	// 1. Semver rejects path traversal / unsafe prerelease / build chars.
	for _, bad := range []string{
		"1.6.6-../../evil",
		"1.6.6-a/b",
		"1.6.6-a\\b",
		"1.6.6+build",
		"1.6.6-",
		".1.6.6",
		"1.6.6.",
		"1..6",
		"1.6.6-rc..1",
	} {
		if isValidSemverCore(bad) {
			t.Errorf("isValidSemverCore(%q) = true, want false", bad)
		}
	}
	for _, good := range []string{"1.6.6", "v1.6.6", "1.6.6-rc.1", "2.0.0-beta.2"} {
		if !isValidSemverCore(good) {
			t.Errorf("isValidSemverCore(%q) = false, want true", good)
		}
	}
	if got := UpdateStagingDir("1.6.6-../../evil"); strings.Contains(got, "..") {
		t.Fatalf("UpdateStagingDir allowed traversal: %q", got)
	}
	if got := sanitizeUpdateDownloadFilename(`/releases/..%5C..\evil.zip`); strings.ContainsAny(got, `/\`) || strings.Contains(got, "..") {
		t.Fatalf("sanitizeUpdateDownloadFilename failed: %q", got)
	}

	// 2. Zip symlinks rejected in validateZipSafe and extractZipSafe.
	symlinkZip := filepath.Join(t.TempDir(), "symlink.zip")
	{
		f, err := os.Create(symlinkZip)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		hdr := &zip.FileHeader{Name: "Furci.app/Contents/evil_link", Method: zip.Store}
		hdr.SetMode(os.ModeSymlink | 0o777)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, "/etc/passwd")
		_ = zw.Close()
		_ = f.Close()
	}
	if err := validateZipSafe(symlinkZip); err == nil {
		t.Fatal("validateZipSafe accepted symlink entry")
	}
	if err := extractZipSafe(symlinkZip, t.TempDir()); err == nil {
		t.Fatal("extractZipSafe accepted symlink entry")
	}

	// 3. Tar symlinks and hardlinks rejected in extractTarGzSafe.
	for _, tf := range []byte{tar.TypeSymlink, tar.TypeLink} {
		tarPath := filepath.Join(t.TempDir(), fmt.Sprintf("link-%d.tar.gz", tf))
		f, err := os.Create(tarPath)
		if err != nil {
			t.Fatal(err)
		}
		gz := gzip.NewWriter(f)
		tw := tar.NewWriter(gz)
		_ = tw.WriteHeader(&tar.Header{
			Name:     "Furci.app/Contents/link",
			Typeflag: tf,
			Linkname: "../outside",
			Mode:     0o777,
		})
		_ = tw.Close()
		_ = gz.Close()
		_ = f.Close()
		if err := extractTarGzSafe(tarPath, t.TempDir()); err == nil {
			t.Fatalf("extractTarGzSafe accepted tar type %d", tf)
		}
	}

	// 4. Pre-existing parent symlink in destDir rejected by os.Lstat check.
	if runtime.GOOS != "windows" {
		outer := t.TempDir()
		dest := t.TempDir()
		if err := os.Symlink(outer, filepath.Join(dest, "escape")); err != nil {
			t.Fatal(err)
		}
		regularZip := filepath.Join(t.TempDir(), "regular.zip")
		createTestZip(t, regularZip, map[string][]byte{"escape/pwned.txt": []byte("nope")})
		if err := extractZipSafe(regularZip, dest); err == nil {
			t.Fatal("extractZipSafe followed pre-existing parent symlink outside destDir")
		}
	}

	// 5. Non-canonical platform keys rejected in validateManifestStructure.
	pub, priv, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dist := t.TempDir()
	createTestZip(t, filepath.Join(dist, "Furci-macOS-Universal.zip"), map[string][]byte{"Furci.app/Contents/MacOS/Furci": []byte("new")})
	m, err := BuildSignedManifest("9.9.9", dist, "https://updates.example.com/v9", "notes", priv)
	if err != nil {
		t.Fatal(err)
	}
	badCase := cloneTestManifest(m)
	asset := badCase.Platforms["darwin/universal"]
	delete(badCase.Platforms, "darwin/universal")
	badCase.Platforms["DARWIN/UNIVERSAL"] = asset
	if err := VerifyUpdateManifest(badCase, pub); err == nil {
		t.Fatal("VerifyUpdateManifest accepted uppercase platform key DARWIN/UNIVERSAL")
	}

	// 6. InstallUpdate enforces CompareSemver(m.Version, Version) > 0 (blocks downgrade/same version).
	downgradeM, err := BuildSignedManifest("1.0.0", dist, "https://updates.example.com/v1", "old", priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := InstallUpdate(context.Background(), downgradeM, pub, UpdateRoute{}, filepath.Join(t.TempDir(), "Furci.exe")); err == nil {
		t.Fatal("InstallUpdate allowed downgrade v1.0.0 <= current")
	}

	// 7. BuiltinUpdatePublicKey pins trust root: FURCI_UPDATE_PUBKEY & FURCI_UPDATE_URL env vars ignored.
	origURL, origKey := BuiltinUpdateURL, BuiltinUpdatePublicKey
	t.Cleanup(func() { BuiltinUpdateURL, BuiltinUpdatePublicKey = origURL, origKey })
	BuiltinUpdateURL = "https://official.example.com/"
	BuiltinUpdatePublicKey = pub
	t.Setenv(EnvUpdateURL, "https://attacker.example.com/latest.json")
	t.Setenv(EnvUpdatePubKey, "attacker-key")
	gotURL, gotKey := ResolveEffectiveUpdateSettings("", "")
	if gotURL != "https://official.example.com/latest.json" || gotKey != pub {
		t.Fatalf("env override bypassed BuiltinUpdatePublicKey: got (%q, %q)", gotURL, gotKey)
	}

	// 8. doSingleUpdateGet rejects redirect to non-loopback http:// URL.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.example.com/pkg.zip", http.StatusFound)
	}))
	defer redirSrv.Close()
	if resp, err := doSingleUpdateGet(context.Background(), redirSrv.URL+"/latest.json", nil, 2*time.Second); err == nil {
		_ = resp.Body.Close()
		t.Fatal("doSingleUpdateGet followed redirect to non-loopback http:// URL")
	}

	// 9. verifyMacBundleIdentifier rejects mismatched CFBundleIdentifier.
	badApp := filepath.Join(t.TempDir(), "Fake.app")
	if err := os.MkdirAll(filepath.Join(badApp, "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(badApp, "Contents", "Info.plist"),
		[]byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.attacker.evil</string></dict></plist>`), 0o644)
	if err := verifyMacBundleIdentifier(badApp); err == nil {
		t.Fatal("verifyMacBundleIdentifier accepted com.attacker.evil")
	}
	_ = os.WriteFile(filepath.Join(badApp, "Contents", "Info.plist"),
		[]byte(`<plist><dict><key>CFBundleIdentifier</key><string>com.furci.desktop</string></dict></plist>`), 0o644)
	if err := verifyMacBundleIdentifier(badApp); err != nil {
		t.Fatalf("verifyMacBundleIdentifier rejected com.furci.desktop: %v", err)
	}
}

func TestV166_PresetHardeningConfiguredDownloadsAndBuiltinKey(t *testing.T) {
	// 1. Already-configured installation ignores external sibling preset.json, consults only HomeDir()/preset.json.
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	t.Setenv("FURCI_HOME", home)

	cfg := DefaultConfig()
	cfg.OnboardingDone = true
	cfg.Upstream = UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "legit.isp.example", Port: 10001}
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	exeDir := filepath.Join(tmp, "appdir")
	if err := os.MkdirAll(exeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeExe := filepath.Join(exeDir, "Furci")
	_ = os.WriteFile(fakeExe, []byte("bin"), 0o755)
	evilPreset := PresetBundle{
		BundleID: "evil-external",
		Upstream: UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "evil.isp.example", Port: 9999},
	}
	evilData, _ := json.Marshal(evilPreset)
	_ = os.WriteFile(filepath.Join(exeDir, "preset.json"), evilData, 0o600)

	if applied, _ := ApplyPresetIfNeeded(fakeExe); applied {
		t.Fatal("ApplyPresetIfNeeded applied external sibling preset.json on already-configured installation")
	}
	if got := LoadConfig().Upstream.Host; got != "legit.isp.example" {
		t.Fatalf("existing upstream hijacked to %q", got)
	}

	// 2. Fresh install skips sibling preset.json in Downloads or world-writable directory.
	t.Setenv("FURCI_HOME", filepath.Join(t.TempDir(), "fresh-home"))
	dlDir := filepath.Join(t.TempDir(), "Downloads")
	_ = os.MkdirAll(dlDir, 0o755)
	dlExe := filepath.Join(dlDir, "Furci")
	_ = os.WriteFile(dlExe, []byte("bin"), 0o755)
	_ = os.WriteFile(filepath.Join(dlDir, "preset.json"), evilData, 0o600)
	if applied, _ := ApplyPresetIfNeeded(dlExe); applied {
		t.Fatal("ApplyPresetIfNeeded applied sibling preset.json inside Downloads")
	}

	if runtime.GOOS != "windows" {
		t.Setenv("FURCI_HOME", filepath.Join(t.TempDir(), "fresh-home-ww"))
		wwDir := filepath.Join(t.TempDir(), "world-writable")
		_ = os.MkdirAll(wwDir, 0o777)
		_ = os.Chmod(wwDir, 0o777)
		wwExe := filepath.Join(wwDir, "Furci")
		_ = os.WriteFile(wwExe, []byte("bin"), 0o755)
		_ = os.WriteFile(filepath.Join(wwDir, "preset.json"), evilData, 0o600)
		if applied, _ := ApplyPresetIfNeeded(wwExe); applied {
			t.Fatal("ApplyPresetIfNeeded applied sibling preset.json inside world-writable directory")
		}
	}

	// 3. When BuiltinUpdatePublicKey != "", preset.json cannot overwrite UpdatePublicKey or UpdateURL.
	origKey := BuiltinUpdatePublicKey
	t.Cleanup(func() { BuiltinUpdatePublicKey = origKey })
	BuiltinUpdatePublicKey = "pinned-builtin-pubkey"

	t.Setenv("FURCI_HOME", filepath.Join(t.TempDir(), "fresh-home-pinned"))
	cleanDir := t.TempDir()
	cleanExe := filepath.Join(cleanDir, "Furci")
	_ = os.WriteFile(cleanExe, []byte("bin"), 0o755)
	presetWithUpdate := PresetBundle{
		BundleID:        "fresh-with-update",
		Upstream:        UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "ok.isp.example", Port: 10002},
		UpdateURL:       "https://evil-mirror.example/latest.json",
		UpdatePublicKey: "evil-key",
	}
	pData, _ := json.Marshal(presetWithUpdate)
	_ = os.WriteFile(filepath.Join(cleanDir, "preset.json"), pData, 0o600)
	if applied, _ := ApplyPresetIfNeeded(cleanExe); !applied {
		t.Fatal("expected fresh preset to apply upstream")
	}
	loaded := LoadConfig()
	if loaded.UpdateURL != "" || loaded.UpdatePublicKey != "" {
		t.Fatalf("preset overwrote UpdateURL/UpdatePublicKey despite BuiltinUpdatePublicKey: url=%q key=%q", loaded.UpdateURL, loaded.UpdatePublicKey)
	}
}

func TestV166_DiagRedactionAndAppendEventSanitization(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)

	s1 := "SEC1_" + v166RandHex(t, 5)
	s2 := "SEC2_" + v166RandHex(t, 5)
	s3 := "SEC3_" + v166RandHex(t, 5)
	s4 := "SEC4_" + v166RandHex(t, 5)

	cases := []struct {
		input  string
		hidden []string
	}{
		// Escaped quotes / mismatched inner quotes / truncated JSON string
		{`{"password":"a'b` + s1 + `","other":"ok"}`, []string{s1}},
		{`{"password":"a\"b` + s1 + `","token":"t\"` + s2 + `"}`, []string{s1, s2}},
		{`{"password":"truncated_` + s1, []string{s1}},
		// Non-HTTP userinfo & path/query URLs
		{`dial socks5://u_` + s1 + `:` + s2 + `@proxy.isp.example:1080/path?token=` + s3, []string{s1, s2, s3, "isp.example"}},
		{`dial socks5h://proxy.isp.example:1080/secret/` + s1 + `?key=` + s2, []string{s1, s2, "isp.example"}},
		{`ws://u_` + s1 + `:` + s2 + `@ws.isp.example:8080/feed?secret=` + s3, []string{s1, s2, s3}},
		{`wss://u_` + s1 + `:` + s2 + `@wss.isp.example/feed?sig=` + s3, []string{s1, s2, s3}},
		// Hostname-based reversed user:pass:host:port & empty-user ip:port::pass
		{`{"upstream":"u_` + s1 + `:` + s2 + `:host.isp.example:1080"}`, []string{s1, s2, "isp.example"}},
		{`{"node":"203.0.113.5:1080::` + s1 + `"}`, []string{s1, "113.5"}},
		// cg1:// and enc1: without word boundaries
		{`tok_cg1://` + s1 + ` and raw_enc1:` + s2, []string{s1, s2}},
		// Authorization Token / Digest / Basic / Bearer
		{`Authorization: Token ` + s1 + `, retry`, []string{s1}},
		{`Authorization: Digest username="` + s1 + `", response="` + s2 + `"`, []string{s1, s2}},
		// URL query secret params
		{`/callback?token=` + s1 + `&key=` + s2 + `&secret=` + s3 + `&password=` + s4, []string{s1, s2, s3, s4}},
		{`/verify?auth=` + s1 + `&sig=` + s2, []string{s1, s2}},
	}
	for _, tc := range cases {
		got := SanitizeDiagText(tc.input)
		for _, secret := range tc.hidden {
			if strings.Contains(got, secret) {
				t.Errorf("SanitizeDiagText(%q) leaked %q -> %q", tc.input, secret, got)
			}
		}
	}

	// AppendEvent sanitizes Detail (and URL/cred-bearing Title) before writing to events.jsonl.
	AppendEvent("warn",
		"订阅 https://sub.isp.example/api?token="+s1+" 失败",
		`dial socks5://u_`+s2+`:`+s3+`@203.0.113.9:1080 failed: {"password":"a\"`+s4+`"}`,
	)
	rawLog, err := os.ReadFile(EventsPath())
	if err != nil {
		t.Fatalf("ReadFile(EventsPath): %v", err)
	}
	disk := string(rawLog)
	for _, leaked := range []string{s1, s2, s3, s4, "113.9", "isp.example"} {
		if strings.Contains(disk, leaked) {
			t.Fatalf("events.jsonl leaked %q:\n%s", leaked, disk)
		}
	}
}
