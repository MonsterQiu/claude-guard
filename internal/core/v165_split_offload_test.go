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
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// v165MockProxy is a test HTTP CONNECT proxy that records requested targets, optionally
// returns HTTP 502 for refused targets, and bridges accepted tunnels to a fixed backend
// or writes a tagged banner + echoes client bytes.
type v165MockProxy struct {
	ln           net.Listener
	port         int
	tag          string
	httpBackend  string
	wsBackend    string
	refusePrefix string

	mu      sync.Mutex
	targets []string
	hits    atomic.Int32
}

func startV165MockProxy(t *testing.T, tag, httpBackend, wsBackend, refusePrefix string) *v165MockProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	p := &v165MockProxy{
		ln:           ln,
		port:         ln.Addr().(*net.TCPAddr).Port,
		tag:          tag,
		httpBackend:  httpBackend,
		wsBackend:    wsBackend,
		refusePrefix: refusePrefix,
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serveConn(c)
		}
	}()
	return p
}

func (p *v165MockProxy) closeListener() {
	_ = p.ln.Close()
}

func (p *v165MockProxy) recordTarget(target string) {
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
	p.hits.Add(1)
}

func (p *v165MockProxy) serveConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	target := req.Host
	// LocalProxyRegistry probes a closed ephemeral 127.0.0.1:<port> to detect proxy capability.
	if strings.HasPrefix(target, "127.0.0.1:") {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.recordTarget(target)

	if p.refusePrefix != "" && strings.HasPrefix(strings.ToLower(target), strings.ToLower(p.refusePrefix)) {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}

	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}

	// Route plain HTTP / WebSocket requests to the test backends when port 80 is targeted.
	host, portStr, _ := net.SplitHostPort(target)
	if portStr == "80" {
		dstAddr := p.httpBackend
		if strings.HasPrefix(strings.ToLower(host), "ws.") && p.wsBackend != "" {
			dstAddr = p.wsBackend
		}
		if dstAddr != "" {
			dst, err := net.DialTimeout("tcp", dstAddr, 2*time.Second)
			if err != nil {
				return
			}
			defer dst.Close()
			go func() {
				_, _ = br.WriteTo(dst)
				if cw, ok := dst.(closeWriter); ok {
					_ = cw.CloseWrite()
				}
			}()
			_, _ = io.Copy(c, dst)
			return
		}
	}

	// For raw CONNECT tunnels (HTTPS/443, SSH/22, IPv6), emit a deterministic tag banner and echo.
	_, _ = fmt.Fprintf(c, "VIA=%s TARGET=%s\n", p.tag, target)
	_, _ = io.Copy(c, br)
}

func isolateV165LocalDiscovery(t *testing.T) {
	t.Helper()
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	InvalidateProxyProtocolCache()
	t.Cleanup(func() {
		CommonProxyPorts = origPorts
		InvalidateProxyProtocolCache()
	})
}

func connectAndReadBanner(t *testing.T, relayPort int, target string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay :%d failed: %v", relayPort, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))

	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		t.Fatalf("write CONNECT %s failed: %v", target, err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT %s response failed: %v", target, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, ""
	}
	line, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read tunnel banner for %s failed: %v", target, err)
	}
	return resp.StatusCode, strings.TrimSpace(line)
}

func TestV165_IsClaudeEcosystemHostCIDRsAndIPEcho(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	allowed := []string{
		"1.1.1.1",
		"1.1.1.1:443",
		"160.79.104.0",
		"160.79.104.10:443",
		"160.79.111.255:443",
		"::ffff:160.79.104.10",
		"[2607:6bc0::1]:443",
		"2607:6bc0::1",
		"2607:6bc0:ffff::1",
		"https://[2607:6bc0::1]:443/v1/messages",
		"ipify.org",
		"api.ipify.org:443",
		"ifconfig.me",
		"ifconfig.me:443",
		"icanhazip.com",
		"ipv4.icanhazip.com:443",
		"ident.me",
		"v4.ident.me",
		"ipecho.net",
		"checkip.amazonaws.com:443",
		"ipip.net",
		"myip.ipip.net:443",
		"webshare.io",
		"ipv4.webshare.io:443",
		"ip.sb",
		"api.ip.sb:443",
		"ifconfig.co",
		"myip.com",
		"api.myip.com:443",
	}
	for _, host := range allowed {
		if !IsClaudeEcosystemHost(host) {
			t.Errorf("IsClaudeEcosystemHost(%q) = false, want true", host)
		}
	}

	notAllowed := []string{
		"160.79.103.255:443",
		"160.79.112.0:443",
		"[2607:6bc1::1]:443",
		"198.51.100.20:22",
		"8.8.8.8:443",
		"github.com:443",
		"registry.npmjs.org:443",
		"evilipify.org",
		"ipify.org.example.com",
		"notwebshare.io",
	}
	for _, host := range notAllowed {
		if IsClaudeEcosystemHost(host) {
			t.Errorf("IsClaudeEcosystemHost(%q) = true, want false", host)
		}
	}
}

func TestV165_ClaudeEcosystemAndIPEchoNeverOffloadToLocalProxy(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	isolateV165LocalDiscovery(t)

	dedHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "HTTP_VIA=DEDICATED HOST="+r.Host)
	}))
	defer dedHTTP.Close()
	dedHTTPAddr := strings.TrimPrefix(dedHTTP.URL, "http://")

	locHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "HTTP_VIA=LOCAL HOST="+r.Host)
	}))
	defer locHTTP.Close()
	locHTTPAddr := strings.TrimPrefix(locHTTP.URL, "http://")

	dedicatedProxy := startV165MockProxy(t, "DEDICATED", dedHTTPAddr, "", "")
	localProxy := startV165MockProxy(t, "LOCAL", locHTTPAddr, "", "")

	meter := NewTrafficMeter()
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
		WithTrafficMeter(meter),
	)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	connectTargets := []string{
		"claude.ai:443",
		"api.anthropic.com:443",
		"160.79.104.10:443",
		"[2607:6bc0::1]:443",
		"api.ipify.org:443",
		"ifconfig.me:443",
		"ipv4.webshare.io:443",
	}
	for _, target := range connectTargets {
		code, banner := connectAndReadBanner(t, relayPort, target)
		if code != http.StatusOK {
			t.Fatalf("CONNECT %s status = %d, want 200", target, code)
		}
		if !strings.Contains(banner, "VIA=DEDICATED") {
			t.Fatalf("CONNECT %s routed to %q, must stay on DEDICATED IP", target, banner)
		}
	}

	// Plain HTTP IP-echo checks must also stay strictly on Dedicated IP.
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	for _, rawURL := range []string{"http://api.ipify.org/", "http://ifconfig.me/ip", "http://ipv4.webshare.io/"} {
		resp, err := client.Get(rawURL)
		if err != nil {
			t.Fatalf("GET %s failed: %v", rawURL, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "HTTP_VIA=DEDICATED") {
			t.Fatalf("GET %s got status=%d body=%q, want 200 via DEDICATED", rawURL, resp.StatusCode, string(body))
		}
	}

	if got := localProxy.hits.Load(); got != 0 {
		t.Fatalf("local proxy received %d hits for Claude/CIDR/IP-echo hosts, want 0", got)
	}
	wantTotal := int32(len(connectTargets) + 3)
	if got := dedicatedProxy.hits.Load(); got != wantTotal {
		t.Fatalf("dedicated proxy received %d hits, want %d", got, wantTotal)
	}
	stats := meter.Stats()
	if stats.AllowedReqs != int64(wantTotal) || stats.BlockedReqs != 0 || stats.TodayBytes <= 0 {
		t.Fatalf("unexpected Dedicated IP meter stats: %+v", stats)
	}
}

func TestV165_NonClaudeOffloadAllProtocolsAndZeroStateMutation(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	isolateV165LocalDiscovery(t)

	dedHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "HTTP_VIA=DEDICATED")
	}))
	defer dedHTTP.Close()
	dedHTTPAddr := strings.TrimPrefix(dedHTTP.URL, "http://")

	locHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "HTTP_VIA=LOCAL PATH="+r.URL.Path)
	}))
	defer locHTTP.Close()
	locHTTPAddr := strings.TrimPrefix(locHTTP.URL, "http://")

	wsEchoPort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
			_, _ = io.WriteString(c, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Test-Via: LOCAL_WS\r\n\r\n")
		_, _ = io.Copy(c, br)
	})
	wsBackendAddr := fmt.Sprintf("127.0.0.1:%d", wsEchoPort)

	dedicatedProxy := startV165MockProxy(t, "DEDICATED", dedHTTPAddr, "", "")
	backupProxy := startV165MockProxy(t, "BACKUP", dedHTTPAddr, "", "")
	localProxy := startV165MockProxy(t, "LOCAL", locHTTPAddr, wsBackendAddr, "refused.nonclaude.example")

	meter := NewTrafficMeter()
	relay := NewRelayServer(
		UpstreamConfig{
			Protocol: UpstreamProtoHTTP,
			Host:     "127.0.0.1",
			Port:     dedicatedProxy.port,
			DialMode: DialDirect,
		},
		nil,
		WithBackupUpstream(UpstreamConfig{
			Protocol: UpstreamProtoHTTP,
			Host:     "127.0.0.1",
			Port:     backupProxy.port,
			DialMode: DialDirect,
		}),
		WithAllowClaudeOnly(true),
		WithNonClaudeLocalOffload(true),
		WithSysEndpointsFunc(func() []LocalProxyEndpoint {
			return []LocalProxyEndpoint{{Host: "127.0.0.1", Port: localProxy.port, Proto: ProtoHTTP, Source: "system"}}
		}),
		WithTrafficMeter(meter),
	)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	if !relay.NonClaudeLocalOffload() {
		t.Fatal("NonClaudeLocalOffload() = false, want true")
	}

	// Establish a clean baseline on Dedicated IP with one Claude request.
	code, banner := connectAndReadBanner(t, relayPort, "claude.ai:443")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=DEDICATED") {
		t.Fatalf("baseline Claude CONNECT failed: code=%d banner=%q", code, banner)
	}
	waitFor(t, "baseline tunnel teardown", func() bool { return relay.activeTunnels.Load() == 0 })

	baseStats := meter.Stats()
	baseHealth := relay.HealthSnapshot()
	baseChainPort := relay.LastChainPort()
	if baseStats.AllowedReqs != 1 || baseStats.BlockedReqs != 0 || baseStats.TodayBytes <= 0 {
		t.Fatalf("unexpected baseline meter stats: %+v", baseStats)
	}

	// 1. Non-Claude HTTPS CONNECT -> offloaded to local proxy.
	code, banner = connectAndReadBanner(t, relayPort, "github.com:443")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=LOCAL TARGET=github.com:443") {
		t.Fatalf("non-Claude HTTPS CONNECT got code=%d banner=%q, want 200 via LOCAL", code, banner)
	}

	// 2. Non-Claude TCP port 22 -> offloaded to local proxy.
	sshConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = sshConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = io.WriteString(sshConn, "CONNECT 198.51.100.20:22 HTTP/1.1\r\nHost: 198.51.100.20:22\r\n\r\n")
	sshBR := bufio.NewReader(sshConn)
	sshResp, err := http.ReadResponse(sshBR, &http.Request{Method: http.MethodConnect})
	if err != nil || sshResp.StatusCode != http.StatusOK {
		_ = sshConn.Close()
		t.Fatalf("TCP:22 CONNECT failed: resp=%v err=%v", sshResp, err)
	}
	sshBanner, err := sshBR.ReadString('\n')
	if err != nil || !strings.Contains(sshBanner, "VIA=LOCAL TARGET=198.51.100.20:22") {
		_ = sshConn.Close()
		t.Fatalf("TCP:22 banner = %q (err=%v), want VIA=LOCAL", sshBanner, err)
	}
	sshPayload := "SSH-2.0-" + randomFixtureVal(t) + "\n"
	_, _ = io.WriteString(sshConn, sshPayload)
	sshEcho, err := sshBR.ReadString('\n')
	_ = sshConn.Close()
	if err != nil || sshEcho != sshPayload {
		t.Fatalf("TCP:22 echo = %q (err=%v), want %q", sshEcho, err, sshPayload)
	}

	// 3. Non-Claude plain HTTP -> offloaded to local proxy.
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
	resp, err := httpClient.Get("http://nonclaude.example/v165-check")
	if err != nil {
		t.Fatalf("non-Claude plain HTTP failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "HTTP_VIA=LOCAL PATH=/v165-check" {
		t.Fatalf("non-Claude plain HTTP got status=%d body=%q", resp.StatusCode, string(body))
	}

	// 4. Non-Claude WebSocket upgrade -> offloaded to local proxy.
	wsConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = wsConn.SetDeadline(time.Now().Add(4 * time.Second))
	wsNonce := randomFixtureVal(t)
	_, _ = fmt.Fprintf(wsConn,
		"GET http://ws.nonclaude.example/stream HTTP/1.1\r\nHost: ws.nonclaude.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		wsNonce,
	)
	wsBR := bufio.NewReader(wsConn)
	wsResp, err := http.ReadResponse(wsBR, &http.Request{Method: http.MethodGet})
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols || wsResp.Header.Get("X-Test-Via") != "LOCAL_WS" {
		_ = wsConn.Close()
		t.Fatalf("non-Claude WebSocket upgrade failed: resp=%+v err=%v", wsResp, err)
	}
	wsMsg := "WS_FRAME_" + randomFixtureVal(t) + "\n"
	_, _ = io.WriteString(wsConn, wsMsg)
	wsEcho, err := wsBR.ReadString('\n')
	_ = wsConn.Close()
	if err != nil || wsEcho != wsMsg {
		t.Fatalf("non-Claude WebSocket echo = %q (err=%v), want %q", wsEcho, err, wsMsg)
	}

	// 5. Local proxy reachable but returns site error (502): MUST return 502 without falling back
	// to Dedicated IP and without mutating Dedicated IP health/meter (both AllowClaudeOnly=true and false).
	for _, allowOnly := range []bool{true, false} {
		relay.SetAllowClaudeOnly(allowOnly)
		code, _ = connectAndReadBanner(t, relayPort, "refused.nonclaude.example:443")
		if code != http.StatusBadGateway {
			t.Fatalf("local proxy site error (AllowClaudeOnly=%v) CONNECT status = %d, want 502", allowOnly, code)
		}
		refResp, err := httpClient.Get("http://refused.nonclaude.example/fail")
		if err != nil {
			t.Fatalf("local proxy site error plain HTTP transport err: %v", err)
		}
		_ = refResp.Body.Close()
		if refResp.StatusCode != http.StatusBadGateway {
			t.Fatalf("local proxy site error (AllowClaudeOnly=%v) plain HTTP status = %d, want 502", allowOnly, refResp.StatusCode)
		}
	}
	relay.SetAllowClaudeOnly(true)

	waitFor(t, "offloaded tunnels teardown", func() bool { return relay.activeTunnels.Load() == 0 })

	// Assert ZERO mutation to Dedicated IP hits, TrafficMeter, ActiveRoute, LastChainPort, or Claude primary failure state.
	if got := dedicatedProxy.hits.Load(); got != 1 {
		t.Fatalf("dedicated proxy hits changed from 1 to %d during non-Claude offload", got)
	}
	if got := backupProxy.hits.Load(); got != 0 {
		t.Fatalf("backup proxy hits = %d, want 0", got)
	}
	afterStats := meter.Stats()
	if afterStats.TodayBytes != baseStats.TodayBytes ||
		afterStats.TotalBytes != baseStats.TotalBytes ||
		afterStats.AllowedReqs != baseStats.AllowedReqs ||
		afterStats.BlockedReqs != baseStats.BlockedReqs {
		t.Fatalf("TrafficMeter mutated by non-Claude offload: before=%+v after=%+v", baseStats, afterStats)
	}
	afterHealth := relay.HealthSnapshot()
	if afterHealth.ActiveRouteSummary != baseHealth.ActiveRouteSummary ||
		afterHealth.RouteGeneration != baseHealth.RouteGeneration ||
		afterHealth.LastDialErr != baseHealth.LastDialErr ||
		afterHealth.ConsecDialFails != baseHealth.ConsecDialFails ||
		afterHealth.ZeroByteTunnels != baseHealth.ZeroByteTunnels ||
		afterHealth.ActiveLocalPort != baseHealth.ActiveLocalPort ||
		afterHealth.ActiveLocalHost != baseHealth.ActiveLocalHost {
		t.Fatalf("RelayHealthSnapshot mutated by non-Claude offload: before=%+v after=%+v", baseHealth, afterHealth)
	}
	if got := relay.LastChainPort(); got != baseChainPort {
		t.Fatalf("LastChainPort mutated from %d to %d", baseChainPort, got)
	}
	relay.mu.RLock()
	priFails := relay.primaryFailures
	usingBak := relay.usingBackup
	relay.mu.RUnlock()
	if priFails != 0 || usingBak {
		t.Fatalf("Claude primary failure state mutated: primaryFailures=%d usingBackup=%v", priFails, usingBak)
	}

	// 6. Fail-Closed SoftBlock MUST still reject non-Claude traffic with HTTP 503 even with offload enabled.
	relay.SetSoftBlocked(true, "restricted region")
	code, _ = connectAndReadBanner(t, relayPort, "github.com:443")
	if code != http.StatusServiceUnavailable {
		t.Fatalf("SoftBlocked non-Claude CONNECT status = %d, want 503", code)
	}
	sbResp, err := httpClient.Get("http://nonclaude.example/blocked")
	if err != nil {
		t.Fatalf("SoftBlocked non-Claude plain HTTP err: %v", err)
	}
	_ = sbResp.Body.Close()
	if sbResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("SoftBlocked non-Claude plain HTTP status = %d, want 503", sbResp.StatusCode)
	}
	relay.SetSoftBlocked(false, "")

	// 7. SetNonClaudeLocalOffload(false) restores strict AllowClaudeOnly 403 blocking.
	relay.SetNonClaudeLocalOffload(false)
	if relay.NonClaudeLocalOffload() {
		t.Fatal("NonClaudeLocalOffload() = true after SetNonClaudeLocalOffload(false)")
	}
	code, _ = connectAndReadBanner(t, relayPort, "github.com:443")
	if code != http.StatusForbidden {
		t.Fatalf("CONNECT with offload disabled + AllowClaudeOnly status = %d, want 403", code)
	}
	if meter.Stats().BlockedReqs != 1 {
		t.Fatalf("expected BlockedReqs=1 after disabling offload, got %d", meter.Stats().BlockedReqs)
	}
}

func TestV165_OffloadNoLocalProxyBehavior(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	isolateV165LocalDiscovery(t)

	dedHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "HTTP_VIA=DEDICATED PATH="+r.URL.Path)
	}))
	defer dedHTTP.Close()
	dedHTTPAddr := strings.TrimPrefix(dedHTTP.URL, "http://")

	wsPort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Test-Via: DEDICATED_WS\r\n\r\n")
		_, _ = io.Copy(c, br)
	})
	wsAddr := fmt.Sprintf("127.0.0.1:%d", wsPort)

	dedicatedProxy := startV165MockProxy(t, "DEDICATED", dedHTTPAddr, wsAddr, "")
	meter := NewTrafficMeter()

	var sysEPFunc atomic.Value
	sysEPFunc.Store(func() []LocalProxyEndpoint { return nil })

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
			return sysEPFunc.Load().(func() []LocalProxyEndpoint)()
		}),
		WithTrafficMeter(meter),
	)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}

	// Case A: No local proxy + AllowClaudeOnly=true -> HTTP 403 + RecordBlocked(), zero Dedicated IP hits.
	code, _ := connectAndReadBanner(t, relayPort, "github.com:443")
	if code != http.StatusForbidden {
		t.Fatalf("no local proxy + AllowClaudeOnly CONNECT status = %d, want 403", code)
	}
	code, _ = connectAndReadBanner(t, relayPort, "198.51.100.20:22")
	if code != http.StatusForbidden {
		t.Fatalf("no local proxy + AllowClaudeOnly TCP:22 status = %d, want 403", code)
	}
	pResp, err := httpClient.Get("http://nonclaude.example/blocked")
	if err != nil {
		t.Fatalf("no local proxy plain HTTP error: %v", err)
	}
	pBody, _ := io.ReadAll(pResp.Body)
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusForbidden || !strings.Contains(string(pBody), "AllowClaudeOnly") {
		t.Fatalf("no local proxy plain HTTP got status=%d body=%q, want 403 AllowClaudeOnly", pResp.StatusCode, string(pBody))
	}

	wsConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = wsConn.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = io.WriteString(wsConn, "GET http://ws.nonclaude.example/ws HTTP/1.1\r\nHost: ws.nonclaude.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	wsResp, err := http.ReadResponse(bufio.NewReader(wsConn), &http.Request{Method: http.MethodGet})
	_ = wsConn.Close()
	if err != nil || wsResp.StatusCode != http.StatusForbidden {
		t.Fatalf("no local proxy WS got resp=%v err=%v, want 403", wsResp, err)
	}

	if dedicatedProxy.hits.Load() != 0 {
		t.Fatalf("dedicated proxy received %d hits under AllowClaudeOnly=true with no local proxy, want 0", dedicatedProxy.hits.Load())
	}
	if got := meter.Stats().BlockedReqs; got != 4 {
		t.Fatalf("BlockedReqs = %d, want 4", got)
	}

	// Self-loop guard: if sysEndpointsFn points at Furci's own relay port, it must NEVER loop back.
	sysEPFunc.Store(func() []LocalProxyEndpoint {
		return []LocalProxyEndpoint{{Host: "127.0.0.1", Port: relayPort, Proto: ProtoHTTP, Source: "system"}}
	})
	relay.ForgetLocalProxy()
	code, _ = connectAndReadBanner(t, relayPort, "selfloop.nonclaude.example:443")
	if code != http.StatusForbidden {
		t.Fatalf("self-loop endpoint returned status=%d, want 403 (ignored self port)", code)
	}
	sysEPFunc.Store(func() []LocalProxyEndpoint { return nil })
	relay.ForgetLocalProxy()

	// Case B: No local proxy + AllowClaudeOnly=false -> falls back to Dedicated Static IP (never direct).
	relay.SetAllowClaudeOnly(false)

	code, banner := connectAndReadBanner(t, relayPort, "github.com:443")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=DEDICATED TARGET=github.com:443") {
		t.Fatalf("fallback CONNECT got code=%d banner=%q, want 200 VIA=DEDICATED", code, banner)
	}

	fbResp, err := httpClient.Get("http://nonclaude.example/fallback")
	if err != nil {
		t.Fatalf("fallback plain HTTP failed: %v", err)
	}
	fbBody, _ := io.ReadAll(fbResp.Body)
	_ = fbResp.Body.Close()
	if fbResp.StatusCode != http.StatusOK || string(fbBody) != "HTTP_VIA=DEDICATED PATH=/fallback" {
		t.Fatalf("fallback plain HTTP got status=%d body=%q", fbResp.StatusCode, string(fbBody))
	}

	wsConn2, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = wsConn2.SetDeadline(time.Now().Add(4 * time.Second))
	_, _ = io.WriteString(wsConn2, "GET http://ws.nonclaude.example/ws HTTP/1.1\r\nHost: ws.nonclaude.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	wsBR2 := bufio.NewReader(wsConn2)
	wsResp2, err := http.ReadResponse(wsBR2, &http.Request{Method: http.MethodGet})
	if err != nil || wsResp2.StatusCode != http.StatusSwitchingProtocols || wsResp2.Header.Get("X-Test-Via") != "DEDICATED_WS" {
		_ = wsConn2.Close()
		t.Fatalf("fallback WS failed: resp=%+v err=%v", wsResp2, err)
	}
	_ = wsConn2.Close()

	if got := dedicatedProxy.hits.Load(); got != 3 {
		t.Fatalf("dedicated proxy fallback hits = %d, want 3", got)
	}
	fbStats := meter.Stats()
	if fbStats.AllowedReqs != 3 || fbStats.TodayBytes <= 0 {
		t.Fatalf("fallback Dedicated IP traffic was not metered: %+v", fbStats)
	}

	// Case C: Local proxy was cached while up, then dies (proxyDownError) -> treated as !hadLocalProxy.
	transientLocal := startV165MockProxy(t, "TRANSIENT_LOCAL", "", "", "")
	sysEPFunc.Store(func() []LocalProxyEndpoint {
		return []LocalProxyEndpoint{{Host: "127.0.0.1", Port: transientLocal.port, Proto: ProtoHTTP, Source: "system"}}
	})
	relay.ForgetLocalProxy()

	code, banner = connectAndReadBanner(t, relayPort, "transient.nonclaude.example:443")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=TRANSIENT_LOCAL") {
		t.Fatalf("warm cache offload failed: code=%d banner=%q", code, banner)
	}

	// Kill the local proxy while its profile is still cached in r.registry.
	transientLocal.closeListener()
	relay.SetAllowClaudeOnly(true)
	code, _ = connectAndReadBanner(t, relayPort, "after-death.nonclaude.example:443")
	if code != http.StatusForbidden {
		t.Fatalf("dead local proxy + AllowClaudeOnly status = %d, want 403", code)
	}
	relay.SetAllowClaudeOnly(false)
	code, banner = connectAndReadBanner(t, relayPort, "after-death.nonclaude.example:443")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=DEDICATED") {
		t.Fatalf("dead local proxy + !AllowClaudeOnly got code=%d banner=%q, want 200 VIA=DEDICATED", code, banner)
	}
}

func startV165MockSOCKS5Proxy(t *testing.T, tag string) int {
	t.Helper()
	return listen(t, func(c net.Conn) {
		var greet [2]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil || greet[0] != 0x05 {
			return
		}
		methods := make([]byte, int(greet[1]))
		if _, err := io.ReadFull(c, methods); err != nil {
			return
		}
		// Reply no-auth (0x00).
		if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
		var reqHdr [4]byte
		if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
			return
		}
		var host string
		switch reqHdr[3] {
		case 0x01:
			var ip4 [4]byte
			if _, err := io.ReadFull(c, ip4[:]); err != nil {
				return
			}
			host = net.IP(ip4[:]).String()
		case 0x03:
			var dlen [1]byte
			if _, err := io.ReadFull(c, dlen[:]); err != nil {
				return
			}
			dom := make([]byte, int(dlen[0]))
			if _, err := io.ReadFull(c, dom); err != nil {
				return
			}
			host = string(dom)
		case 0x04:
			var ip6 [16]byte
			if _, err := io.ReadFull(c, ip6[:]); err != nil {
				return
			}
			host = net.IP(ip6[:]).String()
		default:
			return
		}
		var portBuf [2]byte
		if _, err := io.ReadFull(c, portBuf[:]); err != nil {
			return
		}
		portNum := int(binary.BigEndian.Uint16(portBuf[:]))
		target := net.JoinHostPort(host, fmt.Sprintf("%d", portNum))

		// Success reply bound to 127.0.0.1:0.
		if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
			return
		}
		_, _ = fmt.Fprintf(c, "SOCKS5_VIA=%s TARGET=%s\n", tag, target)
		_, _ = io.Copy(c, c)
	})
}

func TestV165_DialViaLoopbackProxy(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	isolateV165LocalDiscovery(t)

	// 1. Loopback target dials directly without touching proxyPort (even if proxyPort is closed/0).
	localEchoPort := listen(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "DIRECT_LOOPBACK\n")
		_, _ = io.Copy(c, c)
	})
	closed := closedPort(t)
	for _, host := range []string{"127.0.0.1", "localhost"} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := DialViaLoopbackProxy(ctx, closed, ProtoHTTP, host, localEchoPort)
		cancel()
		if err != nil {
			t.Fatalf("DialViaLoopbackProxy loopback %s failed: %v", host, err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "DIRECT_LOOPBACK" {
			_ = conn.Close()
			t.Fatalf("loopback %s banner = %q (err=%v), want DIRECT_LOOPBACK", host, line, err)
		}
		msg := "ping-" + randomFixtureVal(t) + "\n"
		_, _ = io.WriteString(conn, msg)
		got, err := br.ReadString('\n')
		_ = conn.Close()
		if err != nil || got != msg {
			t.Fatalf("loopback %s echo = %q (err=%v), want %q", host, got, err, msg)
		}
	}

	// 2. HTTP CONNECT (explicit ProtoHTTP and empty/unknown proto defaulting to ProtoHTTP).
	httpProxy := startV165MockProxy(t, "HTTP_PROXY", "", "", "")
	for _, proto := range []ProxyProtocol{ProtoHTTP, ProtoUnknown} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := DialViaLoopbackProxy(ctx, httpProxy.port, proto, "git.example.test", 22)
		cancel()
		if err != nil {
			t.Fatalf("DialViaLoopbackProxy HTTP (proto=%q) failed: %v", proto, err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || strings.TrimSpace(line) != "VIA=HTTP_PROXY TARGET=git.example.test:22" {
			_ = conn.Close()
			t.Fatalf("HTTP CONNECT (proto=%q) banner = %q (err=%v)", proto, line, err)
		}
		msg := "ssh-" + randomFixtureVal(t) + "\n"
		_, _ = io.WriteString(conn, msg)
		got, err := br.ReadString('\n')
		_ = conn.Close()
		if err != nil || got != msg {
			t.Fatalf("HTTP CONNECT echo = %q (err=%v), want %q", got, err, msg)
		}
	}

	// 3. SOCKS5 CONNECT (domain and IPv4).
	socksPort := startV165MockSOCKS5Proxy(t, "SOCKS5_PROXY")
	for _, targetHost := range []string{"ssh.example.test", "198.51.100.20"} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, err := DialViaLoopbackProxy(ctx, socksPort, ProtoSOCKS5, targetHost, 22)
		cancel()
		if err != nil {
			t.Fatalf("DialViaLoopbackProxy SOCKS5 (%s) failed: %v", targetHost, err)
		}
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		want := fmt.Sprintf("SOCKS5_VIA=SOCKS5_PROXY TARGET=%s:22", targetHost)
		if err != nil || strings.TrimSpace(line) != want {
			_ = conn.Close()
			t.Fatalf("SOCKS5 banner = %q (err=%v), want %q", line, err, want)
		}
		msg := "socks-" + randomFixtureVal(t) + "\n"
		_, _ = io.WriteString(conn, msg)
		got, err := br.ReadString('\n')
		_ = conn.Close()
		if err != nil || got != msg {
			t.Fatalf("SOCKS5 echo = %q (err=%v), want %q", got, err, msg)
		}
	}

	// 4. End-to-end: DialViaLoopbackProxy into RelayServer (port 22) offloads cleanly to local proxy.
	dedicatedProxy := startV165MockProxy(t, "DEDICATED", "", "", "")
	localProxy := startV165MockProxy(t, "LOCAL_SSH", "", "", "")
	meter := NewTrafficMeter()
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
		WithTrafficMeter(meter),
	)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	e2eConn, err := DialViaLoopbackProxy(ctx, relayPort, ProtoHTTP, "198.51.100.20", 22)
	cancel()
	if err != nil {
		t.Fatalf("DialViaLoopbackProxy -> RelayServer failed: %v", err)
	}
	_ = e2eConn.SetDeadline(time.Now().Add(3 * time.Second))
	e2eBR := bufio.NewReader(e2eConn)
	line, err := e2eBR.ReadString('\n')
	_ = e2eConn.Close()
	if err != nil || strings.TrimSpace(line) != "VIA=LOCAL_SSH TARGET=198.51.100.20:22" {
		t.Fatalf("E2E SSH offload banner = %q (err=%v), want VIA=LOCAL_SSH", line, err)
	}
	if dedicatedProxy.hits.Load() != 0 || meter.Stats().TodayBytes != 0 || meter.Stats().AllowedReqs != 0 {
		t.Fatalf("E2E SSH offload touched Dedicated IP or meter: dedHits=%d stats=%+v", dedicatedProxy.hits.Load(), meter.Stats())
	}

	// 5. Validation errors for invalid inputs.
	if c, err := DialViaLoopbackProxy(context.Background(), 0, ProtoHTTP, "git.example.test", 22); err == nil {
		_ = c.Close()
		t.Fatal("expected error for proxyPort=0")
	}
	if c, err := DialViaLoopbackProxy(context.Background(), 70000, ProtoHTTP, "git.example.test", 22); err == nil {
		_ = c.Close()
		t.Fatal("expected error for proxyPort=70000")
	}
	if c, err := DialViaLoopbackProxy(context.Background(), httpProxy.port, ProtoHTTP, "git.example.test", 0); err == nil {
		_ = c.Close()
		t.Fatal("expected error for targetPort=0")
	}
	if c, err := DialViaLoopbackProxy(context.Background(), httpProxy.port, ProtoHTTP, "", 22); err == nil {
		_ = c.Close()
		t.Fatal("expected error for empty targetHost")
	}
}
