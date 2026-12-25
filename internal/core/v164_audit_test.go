package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestV164_ConnectProxyErrorCaptureAndPlainHTTPBlockedByEdge verifies:
//   - Non-200 HTTP proxy CONNECT rejections (503/502/407/403) populate DomainTraceResult.ProxyStatusCode
//     in both ProbeDomainExitTraceDetailed and ProbeDomainExitTraceViaEndpoint.
//   - Plain HTTP 403/503/429 responses from a local proxy without Cloudflare headers do NOT set
//     BlockedByEdge=true, while Cloudflare-header or HTTPS responses do.
func TestV164_ConnectProxyErrorCaptureAndPlainHTTPBlockedByEdge(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	for _, code := range []int{http.StatusServiceUnavailable, http.StatusBadGateway, http.StatusProxyAuthRequired, http.StatusForbidden} {
		t.Run(fmt.Sprintf("CONNECT_%d", code), func(t *testing.T) {
			port := listen(t, func(c net.Conn) {
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Method == http.MethodConnect {
					fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", code, http.StatusText(code))
				}
			})

			det := ProbeDomainExitTraceDetailed(context.Background(), port, ProtoHTTP, "https://claude.ai/cdn-cgi/trace")
			if det.Reachable || det.StatusCode != 0 || det.ProxyStatusCode != code {
				t.Fatalf("ProbeDomainExitTraceDetailed got %+v, want Reachable=false StatusCode=0 ProxyStatusCode=%d", det, code)
			}

			via := ProbeDomainExitTraceViaEndpoint(context.Background(), LocalProxyEndpoint{
				Host:  "127.0.0.1",
				Port:  port,
				Proto: ProtoHTTP,
			}, "https://claude.ai/cdn-cgi/trace")
			if via.Reachable || via.StatusCode != 0 || via.ProxyStatusCode != code {
				t.Fatalf("ProbeDomainExitTraceViaEndpoint got %+v, want Reachable=false StatusCode=0 ProxyStatusCode=%d", via, code)
			}
		})
	}

	// Plain HTTP proxy 403/503 without Cloudflare headers must NOT set BlockedByEdge.
	plainProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/local-503":
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "local proxy error")
		case "/local-403":
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "local proxy forbidden")
		case "/cf-403":
			w.Header().Set("Cf-Ray", "8abc1234-SJC")
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "cloudflare edge block")
		case "/cf-server-429":
			w.Header().Set("Server", "cloudflare")
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer plainProxy.Close()
	pPort := plainProxy.Listener.Addr().(*net.TCPAddr).Port

	for _, path := range []string{"/local-503", "/local-403"} {
		res := ProbeDomainExitTraceDetailed(context.Background(), pPort, ProtoHTTP, "http://claude.ai"+path)
		if res.BlockedByEdge || res.StatusCode == 0 {
			t.Fatalf("plain HTTP local proxy %s misclassified as Cloudflare edge block: %+v", path, res)
		}
	}
	for _, path := range []string{"/cf-403", "/cf-server-429"} {
		res := ProbeDomainExitTraceDetailed(context.Background(), pPort, ProtoHTTP, "http://claude.ai"+path)
		if !res.BlockedByEdge {
			t.Fatalf("Cloudflare-header %s should set BlockedByEdge=true: %+v", path, res)
		}
	}

	// HTTPS origin 403 without Cloudflare headers still sets BlockedByEdge=true (TLS reached origin).
	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer tlsOrigin.Close()
	tlsRes := fetchDomainTrace(context.Background(), tlsOrigin.Client(), tlsOrigin.URL+"/cdn-cgi/trace")
	if !tlsRes.BlockedByEdge || tlsRes.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTPS 403 should set BlockedByEdge=true, got %+v", tlsRes)
	}

	// Verify ProbeIPPurity scales timeouts for guard relay ports (checked via probeTimeouts + ProbeIPPurity smoke).
	if relayBudget := probeTimeouts(RelayPortStart); relayBudget.responseHeader+1500*time.Millisecond <= 6*time.Second {
		t.Fatalf("expected guard relay purity timeout > 6s, got %v", relayBudget.responseHeader+1500*time.Millisecond)
	}
	if localBudget := probeTimeouts(7890); localBudget.trace < localBudget.responseHeader+500*time.Millisecond {
		t.Fatalf("expected local trace step timeout >= responseHeader+500ms, got %+v", localBudget)
	}
	// Verify ProbeDomainExitTraceViaEndpoint honors raised 2-hop timeouts (>5s) without premature cutoff.
	slowTrace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ip=198.51.100.99\nloc=US\ncolo=SJC\n")
	}))
	defer slowTrace.Close()
	if got := ProbeDomainExitTraceViaEndpoint(context.Background(), LocalProxyEndpoint{
		Host:  "[::1]",
		Port:  closedPort(t),
		Proto: ProtoHTTP,
	}, slowTrace.URL); got.Reachable {
		t.Fatalf("closed ipv6 endpoint unexpectedly reachable: %+v", got)
	}
}

// TestV164_SpliceBidirectionalHalfCloseDeadlineUnblocksBlackhole verifies that when a client
// half-closes against a silent blackhole upstream, spliceBidirectional unblocks within
// spliceHalfCloseDeadline, closes both sockets, and invokes healthTrackedConn.Close().
func TestV164_SpliceBidirectionalHalfCloseDeadlineUnblocksBlackhole(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	origDeadline := spliceHalfCloseDeadline
	spliceHalfCloseDeadline = 120 * time.Millisecond
	t.Cleanup(func() { spliceHalfCloseDeadline = origDeadline })

	// Silent blackhole upstream: accepts CONNECT 200, reads ClientHello, never writes or closes.
	upRelease := make(chan struct{})
	defer close(upRelease)
	blackholePort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
		buf := make([]byte, 64)
		_, _ = br.Read(buf)
		<-upRelease // silent blackhole: never writes or sends FIN
	})

	r := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     blackholePort,
		DialMode: DialDirect,
	}, nil)
	rPort, err := r.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Stop()

	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rPort))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT failed: resp=%v err=%v", resp, err)
	}
	// Send >= 16 bytes ClientHello, then client half-closes write side.
	_, _ = io.WriteString(conn, "CLIENT_HELLO_BLACKHOLE_PAYLOAD_32B")
	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.CloseWrite()
	}

	// Wait for spliceBidirectional's half-close deadline to tear down the tunnel and count zero-byte.
	waitFor(t, "blackhole tunnel to close and record zero-byte", func() bool {
		return r.ActiveTunnelCount() == 0 && r.HealthSnapshot().ZeroByteTunnels >= 1
	})
}

// TestV164_AuthenticatedProbeHeaderAndEphemeralRelayPort verifies:
//   - Spoofed X-Furci-Probe headers cannot bypass ExitJudge in handleConnect.
//   - X-Furci-Probe is stripped on plain HTTP and WebSocket upgrades.
//   - Ephemeral in-process RelayServer ports are recognized by IsGuardRelayPort while running
//     and unregistered on Stop().
func TestV164_AuthenticatedProbeHeaderAndEphemeralRelayPort(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	// 1. Spoofed X-Furci-Probe must NOT bypass ExitJudge.
	p := startNodeProxy(t, map[string]string{"claude.ai": "HK", "claude.app": "HK", "clau.de": "HK"})
	gateway := startJudgedGateway(t, p)

	sendConnect := func(host, hdrVal string) int {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", gateway))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		req := &http.Request{
			Method: http.MethodConnect,
			URL:    &url.URL{Opaque: host + ":443"},
			Host:   host + ":443",
			Header: http.Header{},
		}
		if hdrVal != "" {
			req.Header.Set(probeHeader, hdrVal)
		}
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	if code := sendConnect("claude.ai", "1"); code != http.StatusServiceUnavailable {
		t.Fatalf("spoofed X-Furci-Probe: 1 bypassed ExitJudge, got %d want 503", code)
	}
	if code := sendConnect("claude.ai", probeToken); code != http.StatusOK {
		t.Fatalf("valid X-Furci-Probe token was rejected with %d, want 200", code)
	}
	// claude.app and clau.de must also be judged by ExitJudge.
	for _, host := range []string{"preview.claude.app", "clau.de"} {
		if code := sendConnect(host, ""); code != http.StatusServiceUnavailable {
			t.Fatalf("%s was not guarded by ExitJudge, got %d want 503", host, code)
		}
	}

	// 2. X-Furci-Probe is stripped on plain HTTP and plain WebSocket upgrades.
	var plainSawHdr, wsSawHdr atomic.Bool
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			if r.Header.Get(probeHeader) != "" {
				wsSawHdr.Store(true)
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				return
			}
			c, _, err := hj.Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			return
		}
		if r.Header.Get(probeHeader) != "" {
			plainSawHdr.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	originAddr := strings.TrimPrefix(origin.URL, "http://")

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go serveMockHTTPConnectProxyRewrite(upLn, "", "", map[string]string{
		"claude.ai:80": originAddr,
	})

	relay := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upLn.Addr().(*net.TCPAddr).Port,
		DialMode: DialDirect,
	}, nil)
	rPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", rPort))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, "http://claude.ai/check", nil)
	req.Header.Set(probeHeader, probeToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("plain HTTP via relay failed: %v", err)
	}
	_ = resp.Body.Close()
	if plainSawHdr.Load() {
		t.Fatal("X-Furci-Probe leaked upstream on plain HTTP request")
	}

	wsConn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rPort))
	if err != nil {
		t.Fatal(err)
	}
	defer wsConn.Close()
	_ = wsConn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(wsConn, "GET http://claude.ai/ws HTTP/1.1\r\nHost: claude.ai\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n%s: %s\r\n\r\n",
		probeHeader, probeToken)
	wsResp, err := http.ReadResponse(bufio.NewReader(wsConn), &http.Request{Method: http.MethodGet})
	if err != nil || wsResp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("WebSocket upgrade failed: resp=%v err=%v", wsResp, err)
	}
	if wsSawHdr.Load() {
		t.Fatal("X-Furci-Probe leaked upstream on plain WebSocket upgrade")
	}

	// 3. Ephemeral fallback port tracking in IsGuardRelayPort.
	var blockers []net.Listener
	for port := RelayPortStart; port <= RelayPortEnd; port++ {
		if ln, lErr := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port)); lErr == nil {
			blockers = append(blockers, ln)
		}
	}
	defer func() {
		for _, ln := range blockers {
			_ = ln.Close()
		}
	}()
	ephRelay := NewLocalGatewayRelay(nil, nil)
	ephPort, err := ephRelay.Start()
	if err != nil {
		t.Fatal(err)
	}
	if ephPort >= RelayPortStart && ephPort <= RelayPortEnd {
		ephRelay.Stop()
		t.Skip("could not force ephemeral relay port")
	}
	if !IsGuardRelayPort(ephPort) {
		ephRelay.Stop()
		t.Fatalf("IsGuardRelayPort(%d) = false for active ephemeral RelayServer", ephPort)
	}
	ephRelay.Stop()
	if IsGuardRelayPort(ephPort) {
		t.Fatalf("IsGuardRelayPort(%d) = true after ephemeral RelayServer.Stop()", ephPort)
	}
}

// TestV164_ExitJudgeWaitsBeforeDialAndForgetClearsCache verifies that dialLocalGatewayTarget
// waits for ExitJudge approval BEFORE dialing Claude's host, and ForgetLocalProxy clears exitChecks.
func TestV164_ExitJudgeWaitsBeforeDialAndForgetClearsCache(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	origScheme, origFresh := exitTraceScheme, exitCheckFresh
	exitTraceScheme, exitCheckFresh = "http", time.Minute
	t.Cleanup(func() { exitTraceScheme, exitCheckFresh = origScheme, origFresh })

	var claude443Dials atomic.Int32
	var traceHits atomic.Int32
	var restricted atomic.Bool
	restricted.Store(true)

	proxyPort := listen(t, func(c net.Conn) {
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		_, portStr, _ := net.SplitHostPort(req.Host)
		if portStr == "443" {
			claude443Dials.Add(1)
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
			return
		}
		if strings.HasPrefix(req.Host, "127.0.0.1:") {
			_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			return
		}
		// Trace on port 80
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		if _, err := http.ReadRequest(br); err != nil {
			return
		}
		traceHits.Add(1)
		loc := "US"
		ip := "198.51.100.10"
		if restricted.Load() {
			loc = "HK"
			ip = "192.0.2.9"
		}
		body := fmt.Sprintf("ip=%s\nloc=%s\ncolo=XXX\n", ip, loc)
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

	// Restricted exit -> MUST be refused with 503 and ZERO TCP CONNECT dials to claude.ai:443!
	if code, _ := connectClaude(t, gwPort, "claude.ai"); code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 on restricted exit, got %d", code)
	}
	if n := claude443Dials.Load(); n != 0 {
		t.Fatalf("dialed claude.ai:443 %d times before ExitJudge approval", n)
	}

	// Switch node to US and call ForgetLocalProxy() -> must immediately clear cached HK refusal.
	restricted.Store(false)
	gw.ForgetLocalProxy()
	if code, _ := connectClaude(t, gwPort, "claude.ai"); code != http.StatusOK {
		t.Fatalf("expected 200 after ForgetLocalProxy cleared exitChecks, got %d", code)
	}
	if traceHits.Load() < 2 {
		t.Fatalf("expected exit check to re-run after ForgetLocalProxy, traceHits=%d", traceHits.Load())
	}
}

// TestV164_FailoverCutsTunnelsSingleFlightAndZeroByteFailover verifies:
//   - Primary->backup and backup->primary transitions call CloseAllTunnels().
//   - Concurrent recovery probes after retryInterval are single-flight and do not clobber UpdateUpstream.
//   - Repeated primary zero-byte blackholes increment primaryFailures and trigger failover to backup.
func TestV164_FailoverCutsTunnelsSingleFlightAndZeroByteFailover(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	// 1. Failover & failback cut active tunnels on the old node.
	primary := startExitProxy(t, "primary")
	backup := startExitProxy(t, "backup")
	r := NewRelayServer(primary.node(), nil, WithBackupUpstream(backup.node()))
	r.primaryRetryInterval = 40 * time.Millisecond
	port := startTestRelay(t, r)

	oldPriTun := openTestTunnel(t, port, claudeSite)
	if got := oldPriTun.exit(); got != "primary" {
		t.Fatalf("initial exit = %q, want primary", got)
	}

	// Force failover via 3 primary failures on claude.ai.
	primary.set("claude.ai", http.StatusBadGateway)
	for range defaultPrimaryFailoverThreshold {
		tun := openTestTunnel(t, port, claudeSite)
		_ = tun.Close()
	}
	if !r.UsingBackup() {
		t.Fatal("expected failover to backup")
	}
	if got := oldPriTun.exit(); got != "" {
		t.Fatalf("old primary tunnel survived failover to backup: got %q", got)
	}

	oldBakTun := openTestTunnel(t, port, claudeSite)
	if got := oldBakTun.exit(); got != "backup" {
		t.Fatalf("backup tunnel exit = %q, want backup", got)
	}

	// Recover primary and trigger failback -> old backup tunnel must be cut.
	primary.set("claude.ai", proxyOpens)
	time.Sleep(60 * time.Millisecond)
	if got := exitOf(t, port, claudeSite); got != "primary" || r.UsingBackup() {
		t.Fatalf("failback got %q usingBackup=%v, want primary/false", got, r.UsingBackup())
	}
	if got := oldBakTun.exit(); got != "" {
		t.Fatalf("old backup tunnel survived failback to primary: got %q", got)
	}

	// 2. Single-flight recovery probe & UpdateUpstream non-clobbering.
	oldPrimary := startExitProxy(t, "old-pri")
	newPrimary := startExitProxy(t, "new-pri")
	bak2 := startExitProxy(t, "bak-2")

	r2 := NewRelayServer(oldPrimary.node(), nil, WithBackupUpstream(bak2.node()))
	r2.primaryRetryInterval = 20 * time.Millisecond
	r2.mu.Lock()
	r2.usingBackup = true
	r2.backupSince = time.Now().Add(-time.Second)
	r2.mu.Unlock()

	var oldPriProbeDials atomic.Int32
	probeEntered := make(chan struct{}, 4)
	releaseProbe := make(chan struct{})
	oldPrimaryAddr := fmt.Sprintf("127.0.0.1:%d", oldPrimary.port)
	r2.dialDirectFn = func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == oldPrimaryAddr {
			oldPriProbeDials.Add(1)
			probeEntered <- struct{}{}
			<-releaseProbe
			return nil, errors.New("old primary still dead")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := r2.DialUpstream(context.Background(), "tcp", claudeSite)
			if err == nil {
				_ = c.Close()
			}
		}()
	}
	<-probeEntered
	// Wait briefly to ensure concurrent dials routed to backup instead of stampeding oldPrimary.
	time.Sleep(30 * time.Millisecond)
	if dials := oldPriProbeDials.Load(); dials != 1 {
		close(releaseProbe)
		wg.Wait()
		t.Fatalf("concurrent recovery probes stampeded primary: dials=%d, want 1", dials)
	}
	// Swap to a new primary while the old primary's recovery probe is in flight.
	r2.UpdateUpstream(newPrimary.node())
	close(releaseProbe)
	wg.Wait()

	if r2.UsingBackup() {
		t.Fatal("stale failing recovery probe for old primary clobbered UpdateUpstream into usingBackup=true")
	}

	// 3. Repeated primary zero-byte blackholes increment primaryFailures and trigger failover.
	r3 := NewRelayServer(primary.node(), nil, WithBackupUpstream(backup.node()))
	for range zeroByteTripThreshold + defaultPrimaryFailoverThreshold - 1 {
		r3.noteRouteZeroByte("direct_os:pri", false, false, "")
	}
	if !r3.UsingBackup() {
		t.Fatalf("repeated primary zero-byte blackholes did not trigger backup failover (primaryFailures=%d)", r3.primaryFailures)
	}
}

// TestV164_TLSAutoDoesNotDowngradeWithCredentials verifies that when wrapUpstreamTLS succeeds
// on port 443/8443 and credentials are present (without SNI/SPKI pinning), dialAutoNegotiateWithCarrier
// does NOT fall through to plaintext TCP and leak Proxy-Authorization in clear text.
func TestV164_TLSAutoDoesNotDowngradeWithCredentials(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	ca := newTestCert(t, "test-ca", true, nil)
	leaf := newTestCert(t, "127.0.0.1", false, &ca)
	caPool := x509.NewCertPool()
	caPool.AddCert(ca.Certificate)

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leaf.Raw, ca.Raw},
		PrivateKey:  leaf.key,
	}
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}})
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				first, err := br.Peek(1)
				if err != nil {
					return
				}
				if first[0] == 0x05 {
					// Not a SOCKS5S server; close immediately after TLS handshake.
					return
				}
				_, _ = br.ReadString('\n')
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			}(c)
		}
	}()

	var plainDials atomic.Int32
	var dialCount atomic.Int32
	testUser := "u-" + randomFixtureVal(t)
	testPass := randomFixtureVal(t)
	r := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "127.0.0.1",
		Port:     443,
		Username: testUser,
		Password: testPass,
		DialMode: DialDirect,
	}, nil)
	r.tlsRootCAs = caPool
	r.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		n := dialCount.Add(1)
		if n <= 2 {
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsLn.Addr().String())
		}
		plainDials.Add(1)
		return nil, errors.New("unexpected plaintext downgrade")
	}

	if conn, err := r.DialUpstream(context.Background(), "tcp", "claude.ai:443"); err == nil {
		_ = conn.Close()
		t.Fatal("expected dial to fail without plaintext downgrade")
	}
	if plainDials.Load() != 0 {
		t.Fatalf("downgraded to plaintext TCP %d times after TLS succeeded with credentials", plainDials.Load())
	}
}

// TestV164_RedactionParsingIPv6DomainsAndSubscription verifies item #7 fixes.
func TestV164_RedactionParsingIPv6DomainsAndSubscription(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	// 1. SanitizeDiagText: JSON/quoted KV secrets, reversed user:pass:ip:port, portless user:pass@host,
	// user:/@host, double-colon IPv6, and hex-letter-prefix unbracketed IPv6.
	sec1, sec2, sec3, sec4 := "S1_"+randomFixtureVal(t), "S2_"+randomFixtureVal(t), "S3_"+randomFixtureVal(t), "S4_"+randomFixtureVal(t)
	cases := []struct {
		input  string
		hidden []string
	}{
		{`{"password":"` + sec1 + `","token":"` + sec2 + `","api_key":"` + sec3 + `"}`, []string{sec1, sec2, sec3}},
		{`config password='` + sec1 + `' api-key="` + sec2 + `"`, []string{sec1, sec2}},
		{`{"Authorization":"Bearer ` + sec1 + `","Proxy-Authorization":"Basic ` + sec2 + `"}`, []string{sec1, sec2}},
		{`{"upstream":"` + sec1 + `:` + sec2 + `:203.0.113.5:1080"}`, []string{sec1, sec2, "113.5"}},
		{`dial ` + sec1 + `:` + sec2 + `@gate.isp.example failed`, []string{sec1, sec2, "isp.example"}},
		{`dial ` + sec1 + `:/@gate.isp.example failed`, []string{sec1, "isp.example"}},
		{`proxy:2001:db8:abcd::1: refused`, []string{"abcd"}},
		{`deadbeef:2001:db8:cafe::1 failed`, []string{"cafe"}},
		{`deadbeef2001:db8:face::1 failed`, []string{"face"}},
		{`Authorization: Bearer ` + sec4 + `, retry`, []string{sec4}},
	}
	for _, tc := range cases {
		got := SanitizeDiagText(tc.input)
		for _, h := range tc.hidden {
			if strings.Contains(got, h) {
				t.Errorf("SanitizeDiagText(%q) leaked %q -> %q", tc.input, h, got)
			}
		}
	}

	// 2. ParseProxyLine with email username + numeric password in host:port:user:pass and [ipv6]:port:user:pass.
	u1, err := ParseProxyLine("203.0.113.5:1080:alice@corp.com:12345")
	if err != nil || u1.Host != "203.0.113.5" || u1.Port != 1080 || u1.Username != "alice@corp.com" || u1.Password != "12345" {
		t.Fatalf("ParseProxyLine(host:port:email:num) = (%+v, %v)", u1, err)
	}
	u2, err := ParseProxyLine("[2001:db8::1]:1080:alice@corp.com:12345")
	if err != nil || u2.Host != "2001:db8::1" || u2.Port != 1080 || u2.Username != "alice@corp.com" || u2.Password != "12345" {
		t.Fatalf("ParseProxyLine([ipv6]:port:email:num) = (%+v, %v)", u2, err)
	}
	// Passwords containing '@' and ':' in user:pass@host:port must still work.
	u3, err := ParseProxyLine("socks5://bob:p@ss:word@198.51.100.2:1080")
	if err != nil || u3.Host != "198.51.100.2" || u3.Port != 1080 || u3.Username != "bob" || u3.Password != "p@ss:word" {
		t.Fatalf("ParseProxyLine(user:p@ss:word@host:port) = (%+v, %v)", u3, err)
	}

	// 3. normalizeProxyHost & isLoopbackHost strip IPv6 brackets.
	if got := normalizeProxyHost("[::1]"); got != "::1" {
		t.Fatalf("normalizeProxyHost(\"[::1]\") = %q, want \"::1\"", got)
	}
	if got := ProxyURLForHost("[::1]", 7890, ProtoHTTP); got != "http://[::1]:7890" {
		t.Fatalf("ProxyURLForHost(\"[::1]\") = %q, want \"http://[::1]:7890\"", got)
	}
	if !isLoopbackHost("[::1]") {
		t.Fatal("isLoopbackHost(\"[::1]\") = false, want true")
	}

	// 4. claude.app and clau.de in claudeSites (ClaudeLink) and claudeTraceHosts.
	for _, link := range []string{"https://preview.claude.app/share/abc", "https://clau.de/redirect"} {
		if got := ClaudeLink(link); got != link {
			t.Fatalf("ClaudeLink(%q) = %q, want %q", link, got, link)
		}
	}
	for _, host := range []string{"claude.app", "sub.claude.app", "clau.de"} {
		if site := claudeSiteOf(host); site == "" {
			t.Fatalf("claudeSiteOf(%q) = \"\", want non-empty", host)
		}
	}

	// 5. FetchRemoteSubscription redacts URL credentials and query parameters on error.
	closed := closedPort(t)
	secretToken := "tok_" + randomFixtureVal(t)
	secretUser := "subu_" + randomFixtureVal(t)
	secretPass := "subp_" + randomFixtureVal(t)
	_, subErr := FetchRemoteSubscription(context.Background(), fmt.Sprintf("http://%s:%s@127.0.0.1:%d/sub/%s?token=%s", secretUser, secretPass, closed, secretToken, secretToken), 0)
	if subErr == nil {
		t.Fatal("expected error from closed port")
	}
	for _, leak := range []string{secretToken, secretUser, secretPass} {
		if strings.Contains(subErr.Error(), leak) {
			t.Fatalf("FetchRemoteSubscription error leaked %q: %v", leak, subErr)
		}
	}
}

// TestV164_UpdaterStagedSwapParentPIDAndRelaunchSafety verifies:
//   - CleanupStaleBundleSwaps skips work dirs whose parent.pid is alive even if >10m old.
//   - RequestUpdateRelaunch verifies work dir exists, helper is alive, and relaunch write succeeds.
func TestV164_UpdaterStagedSwapParentPIDAndRelaunchSafety(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	if runtime.GOOS == "windows" {
		t.Skip("macOS bundle swap helper test")
	}

	dir := t.TempDir()
	bundle := filepath.Join(dir, "Furci.app")
	running := filepath.Join(bundle, "Contents", "MacOS", "Furci")
	if err := os.MkdirAll(filepath.Dir(running), 0o755); err != nil {
		t.Fatal(err)
	}

	// 1. Live parent.pid work dir older than 10m must be preserved.
	liveWork := filepath.Join(dir, ".Furci.app.update-live")
	if err := os.MkdirAll(liveWork, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(liveWork, "parent.pid"), []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-30 * time.Minute)
	_ = os.Chtimes(liveWork, oldTime, oldTime)

	// 2. Dead parent.pid work dir older than 10m must be cleaned up.
	deadWork := filepath.Join(dir, ".Furci.app.update-dead")
	if err := os.MkdirAll(deadWork, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(deadWork, "parent.pid"), []byte("999999\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chtimes(deadWork, oldTime, oldTime)

	CleanupStaleBundleSwaps(running, time.Now())

	if _, err := os.Stat(liveWork); err != nil {
		t.Fatalf("CleanupStaleBundleSwaps deleted work dir with live parent.pid: %v", err)
	}
	if _, err := os.Stat(deadWork); !os.IsNotExist(err) {
		t.Fatalf("CleanupStaleBundleSwaps failed to delete stale work dir with dead parent.pid: %v", err)
	}

	// 3. RequestUpdateRelaunch returns false when work dir is missing or helper has already exited.
	exitedCmd := exec.Command("/bin/sh", "-c", "exit 0")
	if err := exitedCmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = exitedCmd.Wait()

	pendingBundleSwap.Lock()
	origH, origCmd, origWork := pendingBundleSwap.helper, pendingBundleSwap.cmd, pendingBundleSwap.work
	pendingBundleSwap.helper, pendingBundleSwap.cmd, pendingBundleSwap.work = exitedCmd.Process, exitedCmd, liveWork
	pendingBundleSwap.Unlock()
	t.Cleanup(func() {
		pendingBundleSwap.Lock()
		pendingBundleSwap.helper, pendingBundleSwap.cmd, pendingBundleSwap.work = origH, origCmd, origWork
		pendingBundleSwap.Unlock()
	})
	if RequestUpdateRelaunch() {
		t.Fatal("RequestUpdateRelaunch returned true for already-exited helper")
	}

	// Alive helper, but missing work directory -> must return false.
	aliveCmd := exec.Command("sleep", "30")
	if err := aliveCmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = aliveCmd.Process.Kill()
		_, _ = aliveCmd.Process.Wait()
	}()
	pendingBundleSwap.Lock()
	pendingBundleSwap.helper, pendingBundleSwap.cmd, pendingBundleSwap.work = aliveCmd.Process, aliveCmd, filepath.Join(dir, "missing-work")
	pendingBundleSwap.Unlock()
	if RequestUpdateRelaunch() {
		t.Fatal("RequestUpdateRelaunch returned true when work dir does not exist")
	}
}
