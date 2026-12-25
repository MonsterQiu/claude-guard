package platform

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"furci/internal/core"
)

type gatewayTestAdapter struct {
	stubAdapter
	mu              sync.Mutex
	sysProxies      []OSProxyCandidate
	proxyAppName    string
	tunIface        string
	tunActive       bool
	kernelWFP       bool
	appRunning      bool
	unprotected     bool
	freezes         int
	thaws           int
	launches        int
	lastLaunchPort  int
	lastLaunchProxy string
	lastLaunchTZ    string
	lastExecPort    int
	lastExecTZ      string
	lastExecKeep    bool
	execCalls       int
	netCh           chan struct{}
}

func (a *gatewayTestAdapter) DetectSystemProxies() []OSProxyCandidate {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]OSProxyCandidate, len(a.sysProxies))
	copy(out, a.sysProxies)
	return out
}

func (a *gatewayTestAdapter) DetectSystemProxyPort() int {
	return firstLoopbackProxyPort(a.DetectSystemProxies())
}

func (a *gatewayTestAdapter) DetectLocalProxyAppName(int) string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proxyAppName
}

func (a *gatewayTestAdapter) IsKernelWFPActive() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.kernelWFP
}

func (a *gatewayTestAdapter) DetectTunInterface() (string, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.tunIface, a.tunActive
}

func (a *gatewayTestAdapter) FindClaudeDesktopApp() string { return "/Applications/Claude.app" }
func (a *gatewayTestAdapter) FindRealClaudeCLI(string) string {
	return "/usr/local/bin/claude"
}
func (a *gatewayTestAdapter) IsClaudeDesktopRunning() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.appRunning
}
func (a *gatewayTestAdapter) IsClaudeDesktopUnprotected() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.unprotected
}
func (a *gatewayTestAdapter) InspectClaudeDesktop(string, int, string) ClaudeDesktopRunState {
	return ClaudeDesktopRunState{MainRunning: false}
}
func (a *gatewayTestAdapter) FreezeClaudeDesktop() bool {
	a.mu.Lock()
	a.freezes++
	a.mu.Unlock()
	return true
}
func (a *gatewayTestAdapter) ThawClaudeDesktop() bool {
	a.mu.Lock()
	a.thaws++
	a.mu.Unlock()
	return true
}
func (a *gatewayTestAdapter) LaunchClaudeDesktopSafe(_ string, port int, proxyURL, tz string, _ bool) error {
	a.mu.Lock()
	a.launches++
	a.lastLaunchPort = port
	a.lastLaunchProxy = proxyURL
	a.lastLaunchTZ = tz
	a.mu.Unlock()
	return nil
}
func (a *gatewayTestAdapter) ExecProtectedClaudeCLI(_ string, _ []string, proxyPort int, effectiveTZ string, _ bool, keepAlive bool) int {
	a.mu.Lock()
	a.execCalls++
	a.lastExecPort = proxyPort
	a.lastExecTZ = effectiveTZ
	a.lastExecKeep = keepAlive
	a.mu.Unlock()
	return 0
}
func (a *gatewayTestAdapter) WatchNetworkChanges(ctx context.Context, ch chan<- struct{}) {
	a.mu.Lock()
	src := a.netCh
	a.mu.Unlock()
	if src == nil {
		<-ctx.Done()
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-src:
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}
}
func (a *gatewayTestAdapter) TestDirectLeakBlocked(context.Context, int) (core.LeakCheck, string) {
	return core.LeakUnverified, "未启用 WFP 内核拦截"
}
func (a *gatewayTestAdapter) TestIPv6LeakBlocked(context.Context) (core.LeakCheck, string) {
	return core.LeakUnverified, "未启用 WFP 内核拦截"
}

// startMockHTTPConnectProxy starts a lightweight loopback HTTP CONNECT proxy for tests.
func startMockHTTPConnectProxy(t *testing.T) (port int, hits *atomic.Int32) {
	t.Helper()
	return startMockHTTPConnectProxyRewrite(t, nil)
}

func startMockHTTPConnectProxyRewrite(t *testing.T, rewrite map[string]string) (port int, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodConnect {
				http.Error(w, "connect only", http.StatusMethodNotAllowed)
				return
			}
			hits.Add(1)
			target := req.Host
			if mapped, ok := rewrite[target]; ok {
				target = mapped
			}
			up, err := net.DialTimeout("tcp", target, 2*time.Second)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = up.Close()
				return
			}
			cc, buf, err := hj.Hijack()
			if err != nil {
				_ = up.Close()
				return
			}
			_, _ = cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			if buf != nil && buf.Reader.Buffered() > 0 {
				b := make([]byte, buf.Reader.Buffered())
				n, _ := buf.Read(b)
				if n > 0 {
					_, _ = up.Write(b[:n])
				}
			}
			var wg sync.WaitGroup
			wg.Add(2)
			pipe := func(dst, src net.Conn) {
				defer wg.Done()
				_, _ = io.Copy(dst, src)
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}
			go pipe(up, cc)
			go pipe(cc, up)
			wg.Wait()
			_ = cc.Close()
			_ = up.Close()
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().(*net.TCPAddr).Port, hits
}

// startMockPureSOCKS5Proxy starts a pure RFC 1928 SOCKS5 (no-auth) proxy that rejects HTTP CONNECT.
func startMockPureSOCKS5Proxy(t *testing.T) (port int, hits *atomic.Int32) {
	t.Helper()
	return startMockPureSOCKS5ProxyRewrite(t, nil)
}

func startMockPureSOCKS5ProxyRewrite(t *testing.T, rewrite map[string]string) (port int, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				if hdr[0] != 0x05 {
					// Not SOCKS5 (e.g. HTTP CONNECT probe): reject cleanly.
					return
				}
				methods := make([]byte, int(hdr[1]))
				if _, err := io.ReadFull(conn, methods); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				req := make([]byte, 4)
				if _, err := io.ReadFull(conn, req); err != nil {
					return
				}
				if req[0] != 0x05 || req[1] != 0x01 {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					ip := make([]byte, 4)
					if _, err := io.ReadFull(conn, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				case 0x03:
					l := make([]byte, 1)
					if _, err := io.ReadFull(conn, l); err != nil {
						return
					}
					dom := make([]byte, int(l[0]))
					if _, err := io.ReadFull(conn, dom); err != nil {
						return
					}
					host = string(dom)
				case 0x04:
					ip := make([]byte, 16)
					if _, err := io.ReadFull(conn, ip); err != nil {
						return
					}
					host = net.IP(ip).String()
				default:
					return
				}
				pb := make([]byte, 2)
				if _, err := io.ReadFull(conn, pb); err != nil {
					return
				}
				targetPort := int(binary.BigEndian.Uint16(pb))
				hits.Add(1)
				dialTarget := net.JoinHostPort(host, fmt.Sprintf("%d", targetPort))
				if mapped, ok := rewrite[dialTarget]; ok {
					dialTarget = mapped
				}
				up, err := net.DialTimeout("tcp", dialTarget, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
					return
				}
				_ = conn.SetDeadline(time.Time{})
				var wg sync.WaitGroup
				wg.Add(2)
				pipe := func(dst, src net.Conn) {
					defer wg.Done()
					_, _ = io.Copy(dst, src)
				}
				go pipe(up, conn)
				go pipe(conn, up)
				wg.Wait()
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port, hits
}

// startEchoTarget starts a TCP server that greets with "HELLO\n" and echoes incoming bytes.
func startEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("HELLO\n"))
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String()
}

type bufferedTestConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedTestConn) Read(p []byte) (int, error) {
	return c.r.Read(p)
}

func dialHTTPConnect(proxyPort int, target string) (net.Conn, int, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", proxyPort), 2*time.Second)
	if err != nil {
		return nil, 0, err
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, resp.StatusCode, nil
	}
	_ = conn.SetDeadline(time.Time{})
	if br.Buffered() > 0 {
		return &bufferedTestConn{Conn: conn, r: br}, resp.StatusCode, nil
	}
	return conn, resp.StatusCode, nil
}

func TestUnifiedGatewayZeroRestartChannelSwitchAndAllowClaudeOnlyRedLine(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	echoAddr := startEchoTarget(t)
	echoTarget := "echo.example:443"
	echoRewrite := map[string]string{echoTarget: echoAddr}
	localProxyPort, localHits := startMockHTTPConnectProxyRewrite(t, echoRewrite)
	upstreamProxyPort, upHits := startMockHTTPConnectProxyRewrite(t, echoRewrite)

	adp := &gatewayTestAdapter{
		sysProxies:   []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		proxyAppName: "Clash Verge",
	}
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = true
	cfg.AllowClaudeOnly = true
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upstreamProxyPort,
		DialMode: core.DialDirect,
	}
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{Reachable: true, RawIP: "198.51.100.10", MaskedIP: "198.51.*.*", CountryCode: "US", CountryName: "美国", Protocol: core.ProtoHTTP}
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.10"}
		},
	}
	defer ctrl.Shutdown()

	// 1. Start in ChannelLocal: unified gateway listens on 17890..17899 in BackendLocalAuto with AllowClaudeOnly=false.
	gwPort, err := ctrl.ensureRelayRunning(core.LoadConfig())
	if err != nil {
		t.Fatalf("ensureRelayRunning(ChannelLocal): %v", err)
	}
	if !core.IsGuardRelayPort(gwPort) {
		t.Fatalf("expected guard relay port, got %d", gwPort)
	}
	origRelayPtr := ctrl.relay
	if origRelayPtr.BackendMode() != core.BackendLocalAuto {
		t.Fatalf("expected BackendLocalAuto, got %q", origRelayPtr.BackendMode())
	}
	if origRelayPtr.AllowClaudeOnly() {
		t.Fatal("RED LINE VIOLATION: AllowClaudeOnly must be false in ChannelLocal")
	}

	// Direct loopback target MUST be rejected by RelayServer SSRF protection (v1.6.6).
	if _, lbCode, err := dialHTTPConnect(gwPort, echoAddr); err != nil || lbCode != http.StatusForbidden {
		t.Fatalf("RelayServer must reject loopback CONNECT %q with 403, got code=%d err=%v", echoAddr, lbCode, err)
	}

	// Non-Claude domain (echo.example:443) MUST pass in ChannelLocal (WebFetch/git/npm/MCP safe).
	conn, code, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || code != http.StatusOK {
		t.Fatalf("ChannelLocal must allow non-Claude target, got code=%d err=%v", code, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 6)
	_, _ = io.ReadFull(conn, buf)
	_ = conn.Close()
	if string(buf) != "HELLO\n" || localHits.Load() == 0 {
		t.Fatalf("expected traffic via local proxy (hits=%d), got %q", localHits.Load(), string(buf))
	}

	// Updating allowClaudeOnly policy while in ChannelLocal MUST NOT enable blocking on the live gateway.
	_, err = ctrl.UpdateGuardPolicy(context.Background(), "allowClaudeOnly", true)
	if err != nil {
		t.Fatalf("UpdateGuardPolicy: %v", err)
	}
	if origRelayPtr.AllowClaudeOnly() {
		t.Fatal("RED LINE VIOLATION: UpdateGuardPolicy must not enable AllowClaudeOnly while in ChannelLocal")
	}

	// 2. Zero-restart switch ChannelLocal -> ChannelUpstream: SAME listener & pointer!
	snapUp, err := ctrl.SetChannelMode(context.Background(), core.ChannelUpstream)
	if err != nil {
		t.Fatalf("SetChannelMode(ChannelUpstream): %v", err)
	}
	if ctrl.relay != origRelayPtr || ctrl.relay.Port() != gwPort {
		t.Fatalf("ChannelLocal -> ChannelUpstream must keep same relay listener without restart (port %d -> %d)", gwPort, ctrl.relay.Port())
	}
	if ctrl.relay.BackendMode() != core.BackendUpstream || !ctrl.relay.AllowClaudeOnly() {
		t.Fatalf("expected BackendUpstream + AllowClaudeOnly=true, got mode=%q allowOnly=%v", ctrl.relay.BackendMode(), ctrl.relay.AllowClaudeOnly())
	}
	if snapUp.ProxyPort != gwPort || !snapUp.RelayActive {
		t.Fatalf("expected ProxyPort=%d RelayActive=true, got %+v", gwPort, snapUp)
	}

	// Non-Claude domain offloads to the running local proxy in ChannelUpstream (v1.6.5 smart split)
	// without hitting the Dedicated IP upstream even while AllowClaudeOnly=true.
	localHitsBeforeOffload := localHits.Load()
	connOffload, codeOffload, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || codeOffload != http.StatusOK {
		t.Fatalf("ChannelUpstream with running local proxy must offload non-Claude target, got code=%d err=%v", codeOffload, err)
	}
	_ = connOffload.Close()
	if localHits.Load() <= localHitsBeforeOffload || upHits.Load() != 0 {
		t.Fatalf("expected non-Claude offload to local proxy only (localHits %d->%d, upHits=%d)", localHitsBeforeOffload, localHits.Load(), upHits.Load())
	}

	// Once no local proxy is available, non-Claude domain is blocked with 403 when AllowClaudeOnly=true.
	adp.mu.Lock()
	adp.sysProxies = nil
	adp.mu.Unlock()
	ctrl.forgetLocalProxies()

	_, codeBlocked, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || codeBlocked != http.StatusForbidden {
		t.Fatalf("ChannelUpstream with AllowClaudeOnly=true and no local proxy must block non-Claude target with 403, got code=%d err=%v", codeBlocked, err)
	}

	// Disable AllowClaudeOnly in ChannelUpstream (with no local proxy) -> traffic routes to upstreamProxyPort!
	_, err = ctrl.UpdateGuardPolicy(context.Background(), "allowClaudeOnly", false)
	if err != nil {
		t.Fatal(err)
	}
	conn2, code2, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || code2 != http.StatusOK {
		t.Fatalf("ChannelUpstream with AllowClaudeOnly=false should forward to upstream, got code=%d err=%v", code2, err)
	}
	_ = conn2.Close()
	if upHits.Load() == 0 {
		t.Fatal("expected traffic to hit upstreamProxyPort")
	}

	// Restore local proxy before switching back to ChannelLocal.
	adp.mu.Lock()
	adp.sysProxies = []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}}
	adp.mu.Unlock()
	ctrl.forgetLocalProxies()

	// 3. Zero-restart switch ChannelUpstream -> ChannelLocal: SAME listener & pointer, AllowClaudeOnly forced back to false!
	cfg = core.LoadConfig()
	cfg.AllowClaudeOnly = true
	_ = core.SaveConfig(cfg)
	_, err = ctrl.SetChannelMode(context.Background(), core.ChannelLocal)
	if err != nil {
		t.Fatalf("SetChannelMode(ChannelLocal): %v", err)
	}
	if ctrl.relay != origRelayPtr || ctrl.relay.Port() != gwPort {
		t.Fatal("ChannelUpstream -> ChannelLocal must hot-switch without stopping relay")
	}
	if ctrl.relay.BackendMode() != core.BackendLocalAuto || ctrl.relay.AllowClaudeOnly() {
		t.Fatalf("expected BackendLocalAuto + AllowClaudeOnly=false, got mode=%q allowOnly=%v", ctrl.relay.BackendMode(), ctrl.relay.AllowClaudeOnly())
	}

	// 4. When local proxy stops in ChannelLocal, resolveActiveChannelPort must accurately report open=false
	// even though the unified gateway listener is still alive.
	adp.mu.Lock()
	adp.sysProxies = nil
	adp.mu.Unlock()
	ctrl.forgetLocalProxies()
	_, openNow := ctrl.resolveActiveChannelPort(core.LoadConfig())
	if openNow {
		t.Fatal("expected resolveActiveChannelPort to report open=false when no local proxy is reachable")
	}
}

func TestPureSOCKS5GatewayAndCLIFallback(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	echoAddr := startEchoTarget(t)
	echoTarget := "echo.example:443"
	socksPort, socksHits := startMockPureSOCKS5ProxyRewrite(t, map[string]string{echoTarget: echoAddr})

	adp := &gatewayTestAdapter{
		sysProxies:   []OSProxyCandidate{{Host: "127.0.0.1", Port: socksPort, Scheme: "socks5"}},
		proxyAppName: "v2rayN",
	}

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	// Part A: Unified gateway transparently bridges HTTP CONNECT -> pure SOCKS5!
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
	}
	gwPort, err := ctrl.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatalf("ensureRelayRunning: %v", err)
	}
	conn, code, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || code != http.StatusOK {
		ctrl.Shutdown()
		t.Fatalf("unified gateway must bridge HTTP CONNECT over pure SOCKS5, got code=%d err=%v", code, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 6)
	_, _ = io.ReadFull(conn, buf)
	_ = conn.Close()
	if string(buf) != "HELLO\n" || socksHits.Load() == 0 {
		ctrl.Shutdown()
		t.Fatalf("expected echoed HELLO via SOCKS5 (hits=%d), got %q", socksHits.Load(), string(buf))
	}
	ctrl.Shutdown()

	// Part B: CLI SPOF fallback when Furci GUI is NOT running (relay.json cleared).
	// Pure SOCKS5 must NOT be rejected with exit 78; instead runProtectedBinary spawns an in-process local gateway.
	origProbe := cliProbeExitFn
	cliProbeExitFn = func(_ context.Context, p int) core.ExitInfo {
		return core.ExitInfo{
			Reachable:   true,
			CountryCode: "JP",
			CountryName: "日本",
			Timezone:    "Asia/Tokyo",
			MaskedIP:    "203.0.*.*",
			Protocol:    core.ProtoHTTP,
			Message:     "出口地区受支持",
		}
	}
	t.Cleanup(func() { cliProbeExitFn = origProbe })

	cliCtrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{}
		},
	}
	exitCode := cliCtrl.runProtectedBinary("/bin/echo", []string{"hi"}, false)
	if exitCode != 0 {
		t.Fatalf("pure SOCKS5 CLI must succeed via in-process local gateway, got exit code %d", exitCode)
	}
	if !adp.lastExecKeep || !core.IsGuardRelayPort(adp.lastExecPort) {
		t.Fatalf("expected CLI pure SOCKS5 to use in-process guard relay (keepAlive=true), got port=%d keep=%v", adp.lastExecPort, adp.lastExecKeep)
	}

	// Part C: with an HTTP/Mixed proxy, too, the CLI has a gateway of its own when the GUI is NOT running,
	// which checks the exit of every new connection.
	httpPort, _ := startMockHTTPConnectProxy(t)
	adp.mu.Lock()
	adp.sysProxies = []OSProxyCandidate{{Host: "127.0.0.1", Port: httpPort, Scheme: "http"}}
	adp.mu.Unlock()
	cliCtrl.forgetLocalProxies()
	core.ClearVerifiedExit()

	exitCode = cliCtrl.runProtectedBinary("/bin/echo", []string{"hi"}, false)
	if exitCode != 0 {
		t.Fatalf("HTTP local proxy CLI failed with %d", exitCode)
	}
	if !adp.lastExecKeep || adp.lastExecPort == httpPort {
		t.Fatalf("expected a gateway in front of the HTTP local proxy :%d, got port=%d keep=%v", httpPort, adp.lastExecPort, adp.lastExecKeep)
	}
}

func TestWatchdogFourStatesSettlingDegradedRestrictedCloseAllTunnels(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	echoAddr := startEchoTarget(t)
	echoTarget := "echo.example:443"
	localProxyPort, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{echoTarget: echoAddr})

	adp := &gatewayTestAdapter{
		sysProxies: []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		appRunning: true,
	}
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = true
	cfg.BlockRestrictedRegions = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var probeCountryRes, probeExitRes core.ExitInfo

	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		nowFn:         func() time.Time { return now },
		countryProbeFn: func(context.Context, int) core.ExitInfo {
			return probeCountryRes
		},
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return probeExitRes
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.1"}
		},
	}
	defer ctrl.Shutdown()

	gwPort, err := ctrl.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Settling grace window (6s): !channelHealthy and probe timeouts MUST NOT count strikes, degrade, or freeze.
	ctrl.enterSettling(now)
	if ctrl.getWatchdogState() != WatchdogSettling {
		t.Fatalf("expected settling state, got %q", ctrl.getWatchdogState())
	}
	strikes := 0
	probeCountryRes = core.ExitInfo{Reachable: false, Message: "transient timeout"}
	probeExitRes = probeCountryRes
	now = now.Add(3 * time.Second) // still within 6s settling window
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, gwPort, false, true, &strikes)
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, gwPort, true, true, &strikes)
	if strikes != 0 || ctrl.isFrozen() || ctrl.isWatchdogDegraded() || ctrl.getWatchdogState() != WatchdogSettling {
		t.Fatalf("settling window must suppress strikes/degrade/freeze: strikes=%d state=%q frozen=%v", strikes, ctrl.getWatchdogState(), ctrl.isFrozen())
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); blocked {
		t.Fatal("settling must not soft-block gateway")
	}

	// 2. After 6s settling window expires, non-restricted outage enters Degraded (Fail-Closed 503, NO SIGSTOP freeze!).
	now = now.Add(4 * time.Second) // +7s > 6s
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, gwPort, false, true, &strikes)
	if ctrl.getWatchdogState() != WatchdogDegraded || ctrl.isFrozen() || adp.freezes != 0 {
		t.Fatalf("expected Degraded without SIGSTOP: state=%q frozen=%v freezes=%d", ctrl.getWatchdogState(), ctrl.isFrozen(), adp.freezes)
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); !blocked {
		t.Fatal("Degraded must enable relay SoftBlocked")
	}
	// Live CONNECT to gateway must immediately return 503 Service Unavailable.
	_, statusCode, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || statusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 while Degraded, got status=%d err=%v", statusCode, err)
	}

	// Verify serveBypassProbeProxy still tunnels through the soft-blocked relay for recovery probes!
	bypassPort, cleanupBypass, err := serveBypassProbeProxy(ctrl.relay)
	if err != nil {
		t.Fatalf("serveBypassProbeProxy: %v", err)
	}
	bypassConn, bypassCode, bypassErr := dialHTTPConnect(bypassPort, echoTarget)
	cleanupBypass()
	if bypassErr != nil || bypassCode != http.StatusOK {
		t.Fatalf("bypass probe proxy must succeed while relay is soft-blocked: code=%d err=%v", bypassCode, bypassErr)
	}
	_ = bypassConn.Close()

	// Degraded fast-recheck interval must be 5s.
	if got := watchdogProbeInterval(cfg, WatchdogDegraded, core.RelayHealthSnapshot{}, true, now); got != 5*time.Second {
		t.Fatalf("Degraded probe interval = %v, want 5s", got)
	}

	// Recovery from Degraded clears SoftBlocked and returns to Healthy.
	probeCountryRes = core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", RawIP: "198.51.100.1", Protocol: core.ProtoHTTP}
	probeExitRes = probeCountryRes
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, gwPort, true, true, &strikes)
	if ctrl.getWatchdogState() != WatchdogHealthy {
		t.Fatalf("expected Healthy after recovery, got %q", ctrl.getWatchdogState())
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); blocked {
		t.Fatal("expected SoftBlocked cleared on recovery")
	}

	// 3. Confirmed Restricted region MUST immediately call SetSoftBlocked + CloseAllTunnels + FreezeClaudeDesktop!
	liveTunnel, liveCode, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || liveCode != http.StatusOK {
		t.Fatalf("failed to establish live tunnel before restricted test: code=%d err=%v", liveCode, err)
	}
	defer liveTunnel.Close()
	// Drain initial "HELLO\n" so the tunnel is active and idle awaiting server bytes.
	_ = liveTunnel.SetReadDeadline(time.Now().Add(2 * time.Second))
	helloBuf := make([]byte, 6)
	if _, err := io.ReadFull(liveTunnel, helloBuf); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	_ = liveTunnel.SetReadDeadline(time.Time{})

	// Even if settling were active, confirmed Restricted MUST hard-cut immediately!
	ctrl.enterSettling(now)
	probeCountryRes = core.ExitInfo{
		Reachable:   true,
		CountryCode: "HK",
		CountryName: "中国香港",
		RawIP:       "203.0.113.8",
		Restricted:  true,
		Message:     "高危受限地区：中国香港 (HK)",
	}
	probeExitRes = probeCountryRes
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, gwPort, true, true, &strikes)

	if !ctrl.isFrozen() || ctrl.getWatchdogState() != WatchdogFrozen || adp.freezes != 1 {
		t.Fatalf("restricted exit must immediately freeze: frozen=%v state=%q freezes=%d", ctrl.isFrozen(), ctrl.getWatchdogState(), adp.freezes)
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); !blocked {
		t.Fatal("restricted exit must soft-block gateway")
	}
	// Verify the previously established long-lived tunnel was severed by CloseAllTunnels().
	_ = liveTunnel.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	one := make([]byte, 1)
	if _, err := liveTunnel.Read(one); err == nil {
		t.Fatal("expected live tunnel to be immediately closed by CloseAllTunnels()")
	}
}

func TestWatchdogUpstreamPassiveAntiFalseFreezeVsLocalRedLine(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	echoAddr := startEchoTarget(t)
	upstreamPort, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{
		"claude.ai:443": echoAddr,
	})

	adp := &gatewayTestAdapter{
		sysProxies: []OSProxyCandidate{{Host: "127.0.0.1", Port: upstreamPort, Scheme: "http"}},
		appRunning: true,
	}

	// 1. Verify interval policy: ChannelUpstream relaxes to 120s when active rx < 30s & RouteGen unchanged;
	// ChannelLocal STRICTLY keeps 30s regardless of active traffic!
	now := time.Now()
	activeHealth := core.RelayHealthSnapshot{
		LastUpstreamRxAt: now.Add(-5 * time.Second),
		ConsecDialFails:  0,
		RouteGeneration:  3,
	}
	upCfg := core.DefaultConfig()
	upCfg.Enabled = true
	upCfg.ChannelMode = core.ChannelUpstream
	upCfg.AllowClaudeOnly = false
	upCfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upstreamPort,
		DialMode: core.DialDirect,
	}
	localCfg := upCfg
	localCfg.ChannelMode = core.ChannelLocal

	if got := watchdogProbeInterval(upCfg, WatchdogHealthy, activeHealth, true, now); got != 120*time.Second {
		t.Fatalf("ChannelUpstream active rx interval = %v, want 120s", got)
	}
	if got := watchdogProbeInterval(upCfg, WatchdogHealthy, activeHealth, false, now); got != 30*time.Second {
		t.Fatalf("ChannelUpstream changed routeGen interval = %v, want 30s", got)
	}
	if got := watchdogProbeInterval(localCfg, WatchdogHealthy, activeHealth, true, now); got != 30*time.Second {
		t.Fatalf("RED LINE VIOLATION: ChannelLocal must keep 30s country check even with active rx, got %v", got)
	}

	// 2. End-to-end passive health telemetry check via real relay traffic:
	if err := core.SaveConfig(upCfg); err != nil {
		t.Fatal(err)
	}
	timeoutExit := core.ExitInfo{Reachable: false, Message: "external probe timed out"}
	ctrl := &Controller{
		adapter:        adp,
		selfExe:        "furci",
		profileRelays:  make(map[string]*core.RelayServer),
		countryProbeFn: func(context.Context, int) core.ExitInfo { return timeoutExit },
		probeExitFn:    func(context.Context, int) core.ExitInfo { return timeoutExit },
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US"}
		},
	}
	defer ctrl.Shutdown()

	gwPort, err := ctrl.ensureRelayRunning(upCfg)
	if err != nil {
		t.Fatal(err)
	}

	// Pump real Claude bytes through the upstream gateway so relay.HealthSnapshot().LastUpstreamRxAt is fresh (<15s).
	conn, code, err := dialHTTPConnect(gwPort, "claude.ai:443")
	if err != nil || code != http.StatusOK {
		t.Fatalf("dial upstream gateway: code=%d err=%v", code, err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 6)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	h := ctrl.relay.HealthSnapshot()
	if h.LastUpstreamRxAt.IsZero() || h.ConsecDialFails != 0 {
		t.Fatalf("expected fresh LastUpstreamRxAt and 0 dial fails, got %+v", h)
	}

	// In ChannelUpstream: 4 consecutive external probe timeouts while LastUpstreamRxAt < 15s MUST NOT freeze/degrade!
	strikes := 0
	for i := 0; i < 4; i++ {
		ctrl.evaluateWatchdogProbe(context.Background(), upCfg, gwPort, true, true, &strikes)
	}
	if ctrl.isFrozen() || ctrl.isWatchdogDegraded() || adp.freezes != 0 || strikes != 0 {
		t.Fatalf("ChannelUpstream active rx must suppress probe-timeout freeze/degrade: frozen=%v degraded=%v freezes=%d strikes=%d",
			ctrl.isFrozen(), ctrl.isWatchdogDegraded(), adp.freezes, strikes)
	}
	ctrl.mu.RLock()
	softWarn := ctrl.watchdogSoftWarn
	ctrl.mu.RUnlock()
	if softWarn == "" {
		t.Fatal("expected soft warning recorded when suppressing ChannelUpstream probe timeout")
	}

	// Switch to ChannelLocal with the EXACT same fresh LastUpstreamRxAt: MUST NOT suppress!
	if err := core.SaveConfig(localCfg); err != nil {
		t.Fatal(err)
	}
	_, _ = ctrl.ensureRelayRunning(localCfg)
	// Pump bytes through local gateway too so LastUpstreamRxAt is guaranteed <15s.
	conn2, code2, err := dialHTTPConnect(gwPort, "claude.ai:443")
	if err != nil || code2 != http.StatusOK {
		t.Fatalf("dial local gateway: code=%d err=%v", code2, err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(conn2, buf); err != nil {
		t.Fatal(err)
	}
	_ = conn2.Close()

	strikes = 0
	for i := 0; i < 3; i++ {
		ctrl.evaluateWatchdogProbe(context.Background(), localCfg, gwPort, true, true, &strikes)
	}
	if !ctrl.isWatchdogDegraded() {
		t.Fatalf("RED LINE VIOLATION: ChannelLocal must NOT suppress consecutive probe failures via active traffic (state=%q)", ctrl.getWatchdogState())
	}
}

func TestThreeStateClaudeSplitRoutingAndTimezoneAlignment(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	port := listenLoopback(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = port
	cfg.TimezoneMode = core.TimezoneAuto
	cfg.BlockRestrictedRegions = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)
	var traceRes core.DomainTraceResult
	var traceCalls atomic.Int32
	usMainExit := core.ExitInfo{
		Reachable:   true,
		RawIP:       "198.51.100.42",
		MaskedIP:    "198.51.*.*",
		CountryCode: "US",
		CountryName: "美国",
		Timezone:    "America/Los_Angeles",
		NodeLabel:   "ISP 住宅",
		Protocol:    core.ProtoHTTP,
		Message:     "出口地区受支持",
	}

	adp := &gatewayTestAdapter{proxyAppName: "Shadowrocket"}
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		nowFn:         func() time.Time { return now },
		probeExitFn:   func(context.Context, int) core.ExitInfo { return usMainExit },
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			traceCalls.Add(1)
			return traceRes
		},
	}
	defer ctrl.Shutdown()

	// State 2: Main exit is US, but claude.ai split-routes to compliant JP -> align country & TZ to JP / Asia/Tokyo!
	traceRes = core.DomainTraceResult{Reachable: true, Country: "JP", RawIP: "203.0.113.55", StatusCode: 200}
	snap := ctrl.RefreshStatus(context.Background())
	if !snap.ExitReachable || snap.ExitRestricted || !snap.RouteConsistentVerified || snap.ExitProbeWarning != "" {
		t.Fatalf("unexpected compliant split-route snapshot: %+v", snap)
	}
	if snap.ExitCountry != "JP" || snap.EffectiveTimezone != "Asia/Tokyo" {
		t.Fatalf("expected country/TZ aligned to claude.ai JP/Asia/Tokyo, got country=%q tz=%q", snap.ExitCountry, snap.EffectiveTimezone)
	}
	if snap.ExitIP != "203.0.113.55" || snap.ExitNodeLabel != "" {
		t.Fatalf("expected the exit of claude.ai, got address %q (%q)", snap.ExitIP, snap.ExitNodeLabel)
	}
	// Cached for a moment on RefreshStatus: an immediate second refresh does not ask claude.ai again.
	callsAfterFirst := traceCalls.Load()
	now = now.Add(20 * time.Second)
	_ = ctrl.RefreshStatus(context.Background())
	if traceCalls.Load() != callsAfterFirst {
		t.Fatalf("expected claude.ai trace cached within 30 s: calls %d -> %d", callsAfterFirst, traceCalls.Load())
	}
	now = now.Add(20 * time.Second)
	_ = ctrl.RefreshStatus(context.Background())
	if traceCalls.Load() == callsAfterFirst {
		t.Fatal("claude.ai was not asked again after 40 s, though the node may have changed")
	}
	// OpenClaudeDesktop aligns launch TZ to Asia/Tokyo.
	if err := ctrl.OpenClaudeDesktop(context.Background()); err != nil {
		t.Fatalf("OpenClaudeDesktop failed: %v", err)
	}
	if adp.lastLaunchTZ != "Asia/Tokyo" {
		t.Fatalf("expected OpenClaudeDesktop to pass aligned TZ Asia/Tokyo, got %q", adp.lastLaunchTZ)
	}
	// RunSelfTest aligns TZ and marks RouteConsistent=true.
	stRes := ctrl.RunSelfTest(context.Background())
	if !stRes.RouteConsistent || !stRes.ProxyPassOK || stRes.ExitCountry != "JP" || stRes.EffectiveTimezone != "Asia/Tokyo" {
		t.Fatalf("RunSelfTest split-route alignment mismatch: %+v", stRes)
	}

	// State 3: claude.ai returns 403 BlockedByEdge while main exit is compliant US ->
	// NEVER falsely mark RouteConsistent=true, NEVER falsely block/freeze, set RouteConsistentVerified=false & warning.
	ctrl.clearClaudeTraceCache()
	traceRes = core.DomainTraceResult{Reachable: false, StatusCode: 403, BlockedByEdge: true}
	snapWarn := ctrl.RefreshStatus(context.Background())
	if !snapWarn.ExitReachable || snapWarn.ExitRestricted {
		t.Fatalf("edge 403 must not falsely block compliant exit: %+v", snapWarn)
	}
	if snapWarn.RouteConsistentVerified || !strings.Contains(snapWarn.ExitProbeWarning, "未能核验") {
		t.Fatalf("expected RouteConsistentVerified=false and unverified warning, got verified=%v warn=%q", snapWarn.RouteConsistentVerified, snapWarn.ExitProbeWarning)
	}
	stWarn := ctrl.RunSelfTest(context.Background())
	if stWarn.RouteConsistent || !stWarn.ProxyPassOK || !strings.Contains(stWarn.RouteDetail, "未能核验") {
		t.Fatalf("RunSelfTest must NOT falsely mark RouteConsistent=true on edge 403: %+v", stWarn)
	}
	if err := ctrl.OpenClaudeDesktop(context.Background()); err != nil {
		t.Fatalf("OpenClaudeDesktop must not falsely block on edge 403: %v", err)
	}

	// State 1: Main exit is US, but claude.ai routes to restricted HK -> HARD BLOCK everywhere!
	ctrl.clearClaudeTraceCache()
	traceRes = core.DomainTraceResult{Reachable: true, Country: "HK", RawIP: "203.0.113.99", StatusCode: 200}
	snapBlocked := ctrl.RefreshStatus(context.Background())
	if !snapBlocked.ExitRestricted || snapBlocked.ExitCountry != "HK" {
		t.Fatalf("HK claude.ai split-route must hard-block: %+v", snapBlocked)
	}
	if err := ctrl.OpenClaudeDesktop(context.Background()); err == nil {
		t.Fatal("OpenClaudeDesktop must hard-block when claude.ai routes to HK")
	}
	stBlocked := ctrl.RunSelfTest(context.Background())
	if stBlocked.ProxyPassOK || stBlocked.RouteConsistent || !stBlocked.ExitRestricted {
		t.Fatalf("RunSelfTest must hard-block HK split-route: %+v", stBlocked)
	}
}

func TestStatusSnapshotDiagnosticsAndWFPHonestSelfTest(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	localProxyPort, _ := startMockHTTPConnectProxy(t)

	adp := &gatewayTestAdapter{
		sysProxies: []OSProxyCandidate{
			{Host: "10.10.0.5", Port: 8080, Scheme: "http"},
			{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"},
		},
		proxyAppName: "Clash Verge",
		kernelWFP:    true,
	}

	// Verify systemProxyEndpoints preserves non-loopback host + scheme mapping.
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{
				Reachable:   true,
				RawIP:       "198.51.100.77",
				MaskedIP:    "198.51.*.*",
				CountryCode: "US",
				CountryName: "美国",
				Timezone:    "America/Los_Angeles",
				Protocol:    core.ProtoHTTP,
				Message:     "出口地区受支持",
			}
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.77"}
		},
	}
	defer ctrl.Shutdown()

	eps := ctrl.systemProxyEndpoints()
	if len(eps) != 2 || eps[0].Host != "10.10.0.5" || eps[0].Port != 8080 || eps[0].Proto != core.ProtoHTTP {
		t.Fatalf("systemProxyEndpoints mismatch: %+v", eps)
	}

	// Switch to loopback local proxy for RefreshStatus + RunSelfTest diagnostics verification.
	adp.mu.Lock()
	adp.sysProxies = []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}}
	adp.mu.Unlock()

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	snap := ctrl.RefreshStatus(context.Background())
	if snap.ProxyAppName != "Clash Verge" {
		t.Fatalf("ProxyAppName = %q, want Clash Verge", snap.ProxyAppName)
	}
	wantPath := fmt.Sprintf("经 Clash Verge (:%d) 转发", localProxyPort)
	if snap.RoutePathSummary != wantPath {
		t.Fatalf("RoutePathSummary = %q, want %q", snap.RoutePathSummary, wantPath)
	}
	if !snap.LeakEnforcedByKernel {
		t.Fatal("expected LeakEnforcedByKernel=true when IsKernelWFPActive() is true")
	}
	if !snap.RouteConsistentVerified {
		t.Fatal("expected RouteConsistentVerified=true")
	}

	// Honest WFP Self-Test: when IsKernelWFPActive() is true, Direct & IPv6 checks pass with WFP detail.
	selfTest := ctrl.RunSelfTest(context.Background())
	if !selfTest.DirectLeakBlocked || !selfTest.DirectVerified || !selfTest.IPv6LeakBlocked || !selfTest.IPv6Verified {
		t.Fatalf("WFP active must mark Direct & IPv6 verified+blocked: %+v", selfTest)
	}
	if !strings.Contains(selfTest.DirectDetail, "Windows WFP 内核防火墙已生效") {
		t.Fatalf("expected WFP detail in DirectDetail, got %q", selfTest.DirectDetail)
	}

	// Upstream unconfigured -> clear RouteDiagReason + RouteDiagAction="config".
	cfg.ChannelMode = core.ChannelUpstream
	cfg.Upstream = core.UpstreamConfig{}
	_ = core.SaveConfig(cfg)
	snapUnconf := ctrl.RefreshStatus(context.Background())
	if snapUnconf.RouteDiagReason == "" || snapUnconf.RouteDiagAction != "config" {
		t.Fatalf("expected config diagnostic for unconfigured upstream, got reason=%q action=%q", snapUnconf.RouteDiagReason, snapUnconf.RouteDiagAction)
	}

	// Frozen state exposes FreezeReason + WatchdogState="frozen".
	ctrl.markFrozen("受限区 HK 急停")
	snapFrozen := ctrl.RefreshStatus(context.Background())
	if snapFrozen.FreezeReason != "受限区 HK 急停" || snapFrozen.WatchdogState != WatchdogFrozen {
		t.Fatalf("expected FreezeReason + WatchdogState=frozen, got reason=%q state=%q", snapFrozen.FreezeReason, snapFrozen.WatchdogState)
	}
}

func TestWatchdogPureLocalPortModeAndNetworkEventAsyncRefresh(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	localProxyPort, _ := startMockHTTPConnectProxy(t)
	netCh := make(chan struct{}, 2)

	// Pure local port mode: NO TUN, NO OS system proxy (sysProxies == nil, tunActive == false).
	adp := &gatewayTestAdapter{
		sysProxies:   nil,
		tunActive:    false,
		appRunning:   true,
		proxyAppName: "Shadowrocket",
		netCh:        netCh,
	}
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = localProxyPort
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var updateCount atomic.Int32
	usExit := core.ExitInfo{
		Reachable:   true,
		RawIP:       "198.51.100.88",
		MaskedIP:    "198.51.*.*",
		CountryCode: "US",
		CountryName: "美国",
		Timezone:    "America/Los_Angeles",
		Protocol:    core.ProtoHTTP,
		Message:     "出口地区受支持",
	}

	ctrl := &Controller{
		adapter:        adp,
		selfExe:        "furci",
		profileRelays:  make(map[string]*core.RelayServer),
		countryProbeFn: func(context.Context, int) core.ExitInfo { return usExit },
		probeExitFn:    func(context.Context, int) core.ExitInfo { return usExit },
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.88"}
		},
	}
	ctrl.SetOnUpdate(func(core.StatusSnapshot) {
		updateCount.Add(1)
	})
	defer ctrl.Shutdown()

	if _, err := ctrl.ensureRelayRunning(cfg); err != nil {
		t.Fatal(err)
	}
	ctrl.ensureWatchdogRunning()

	// Fire a network event -> must enter Settling immediately, then debounce 1500ms,
	// run checkNow(true) in pure port mode without freezing, and trigger async RefreshStatus.
	netCh <- struct{}{}
	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) && ctrl.getWatchdogState() != WatchdogSettling {
		time.Sleep(20 * time.Millisecond)
	}
	if ctrl.getWatchdogState() != WatchdogSettling {
		t.Fatalf("expected WatchdogSettling on net event, got %q", ctrl.getWatchdogState())
	}

	// Wait past the 1500ms debounce for checkNow(true) + async RefreshStatus to fire.
	deadline = time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(deadline) && updateCount.Load() == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	if updateCount.Load() == 0 {
		t.Fatal("expected async UI RefreshStatus after network change debounce")
	}
	if ctrl.isFrozen() || adp.freezes != 0 || ctrl.isWatchdogDegraded() {
		t.Fatalf("pure port mode (!tun && sysPort==0) must NOT false-freeze or degrade: frozen=%v freezes=%d state=%q",
			ctrl.isFrozen(), adp.freezes, ctrl.getWatchdogState())
	}
}

func TestUpstreamRoutePathSummaryDirectAndChained(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	echoAddr := startEchoTarget(t)
	upstreamPort, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{
		"claude.ai:443": echoAddr,
	})

	// Start a mock local proxy that maps synthetic non-loopback upstream host "upstream.test.invalid"
	// to our local mock upstream proxy so RelayServer exercises the real RouteChain path.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	chainSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodConnect {
				http.Error(w, "connect only", http.StatusMethodNotAllowed)
				return
			}
			dialTarget := req.Host
			if strings.HasPrefix(dialTarget, "upstream.test.invalid:") {
				dialTarget = fmt.Sprintf("127.0.0.1:%d", upstreamPort)
			}
			up, dErr := net.DialTimeout("tcp", dialTarget, 2*time.Second)
			if dErr != nil {
				http.Error(w, dErr.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = up.Close()
				return
			}
			cc, buf, hErr := hj.Hijack()
			if hErr != nil {
				_ = up.Close()
				return
			}
			_, _ = cc.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			if buf != nil && buf.Reader.Buffered() > 0 {
				b := make([]byte, buf.Reader.Buffered())
				n, _ := buf.Read(b)
				if n > 0 {
					_, _ = up.Write(b[:n])
				}
			}
			var wg sync.WaitGroup
			wg.Add(2)
			pipe := func(dst, src net.Conn) {
				defer wg.Done()
				_, _ = io.Copy(dst, src)
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}
			go pipe(up, cc)
			go pipe(cc, up)
			wg.Wait()
			_ = cc.Close()
			_ = up.Close()
		}),
	}
	go func() { _ = chainSrv.Serve(ln) }()
	t.Cleanup(func() {
		_ = chainSrv.Close()
		_ = ln.Close()
	})
	localProxyPort := ln.Addr().(*net.TCPAddr).Port

	// 1. Chained upstream route: Shadowrocket (:localProxyPort) -> upstream.test.invalid
	adp := &gatewayTestAdapter{
		sysProxies:   []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		proxyAppName: "Shadowrocket",
	}
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelUpstream
	cfg.AllowClaudeOnly = false
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "upstream.test.invalid",
		Port:     upstreamPort,
		DialMode: core.DialChain,
	}
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{Reachable: true, RawIP: "198.51.100.24", MaskedIP: "198.51.*.*", CountryCode: "US", CountryName: "美国", Protocol: core.ProtoHTTP}
		},
	}
	defer ctrl.Shutdown()

	gwPort, err := ctrl.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}
	conn, code, err := dialHTTPConnect(gwPort, "claude.ai:443")
	if err != nil || code != http.StatusOK {
		t.Fatalf("chained upstream dial failed: code=%d err=%v", code, err)
	}
	_ = conn.Close()

	snapChain := ctrl.RefreshStatus(context.Background())
	wantChain := fmt.Sprintf("经 Shadowrocket (:%d) 借道", localProxyPort)
	if snapChain.RoutePathSummary != wantChain {
		t.Fatalf("chained RoutePathSummary = %q, want %q", snapChain.RoutePathSummary, wantChain)
	}

	// 2. Direct upstream route: DialDirect -> "直连专属 IP"
	cfg.Upstream.Host = "127.0.0.1"
	cfg.Upstream.DialMode = core.DialDirect
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	_, _ = ctrl.ensureRelayRunning(cfg)
	conn2, code2, err := dialHTTPConnect(gwPort, "claude.ai:443")
	if err != nil || code2 != http.StatusOK {
		t.Fatalf("direct upstream dial failed: code=%d err=%v", code2, err)
	}
	_ = conn2.Close()

	snapDirect := ctrl.RefreshStatus(context.Background())
	if snapDirect.RoutePathSummary != "直连专属 IP" {
		t.Fatalf("direct RoutePathSummary = %q, want 直连专属 IP", snapDirect.RoutePathSummary)
	}
}

func TestGatewaySoftBlockClearedOnSettlingAndStep4Recovery(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	echoAddr := startEchoTarget(t)
	echoTarget := "echo.example:443"
	localProxyPort, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{echoTarget: echoAddr})
	adp := &gatewayTestAdapter{
		sysProxies: []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		appRunning: true,
	}
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	usExit := exitIn("US", "198.51.100.10")
	ctrl := &Controller{
		adapter:        adp,
		selfExe:        "furci",
		profileRelays:  make(map[string]*core.RelayServer),
		nowFn:          func() time.Time { return now },
		countryProbeFn: func(context.Context, int) core.ExitInfo { return usExit },
		probeExitFn:    func(context.Context, int) core.ExitInfo { return usExit },
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.10"}
		},
	}
	defer ctrl.Shutdown()

	gwPort, err := ctrl.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Simulate P0-1 deadlock sequence: Degraded (softBlocked=true) -> network event enters Settling ->
	// probe succeeds in step 4 -> Healthy MUST clear relay.softBlocked!
	strikes := 0
	ctrl.enterDegraded(context.Background(), "simulated outage")
	if blocked, _ := ctrl.relay.IsSoftBlocked(); !blocked {
		t.Fatal("expected relay softBlocked=true in Degraded")
	}
	ctrl.enterSettling(now)
	if ctrl.getWatchdogState() != WatchdogSettling {
		t.Fatalf("expected WatchdogSettling, got %q", ctrl.getWatchdogState())
	}
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, gwPort, true, true, &strikes)
	if ctrl.getWatchdogState() != WatchdogHealthy {
		t.Fatalf("expected WatchdogHealthy after step-4 recovery, got %q", ctrl.getWatchdogState())
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); blocked {
		t.Fatal("P0-1 regression: relay remained softBlocked=true after transitioning to WatchdogHealthy in step 4")
	}
	conn, code, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || code != http.StatusOK {
		t.Fatalf("gateway must forward traffic after step-4 recovery, got code=%d err=%v", code, err)
	}
	_ = conn.Close()

	// Also verify settling expiration with probeDue=false clears softBlocked.
	ctrl.enterDegraded(context.Background(), "simulated outage 2")
	ctrl.enterSettling(now)
	now = now.Add(watchdogSettlingWindow + time.Second)
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, gwPort, true, false, &strikes)
	if ctrl.getWatchdogState() != WatchdogHealthy {
		t.Fatalf("expected WatchdogHealthy after settling expired, got %q", ctrl.getWatchdogState())
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); blocked {
		t.Fatal("P0-1 regression: relay remained softBlocked=true after settling expiration")
	}

	// Also verify RefreshStatus settling expiration clears softBlocked.
	ctrl.enterDegraded(context.Background(), "simulated outage 3")
	ctrl.enterSettling(now)
	now = now.Add(watchdogSettlingWindow + time.Second)
	_ = ctrl.RefreshStatus(context.Background())
	if blocked, _ := ctrl.relay.IsSoftBlocked(); blocked {
		t.Fatal("P0-1 regression: RefreshStatus settling expiry left relay softBlocked=true")
	}
}

func TestBareLaunchUnreachableExitTakesOverRelayOrFreezes(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	localProxyPort, _ := startMockHTTPConnectProxy(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.GuardDesktopLaunch = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = localProxyPort
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	unreachable := core.ExitInfo{Reachable: false, Message: "代理节点超时不可达"}

	// Case A: Local Fail-Closed relay is running -> take over & relaunch Claude pointing to soft-blocked relay!
	adpRelay := &gatewayTestAdapter{
		sysProxies:  []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		appRunning:  true,
		unprotected: true,
	}
	ctrlRelay := &Controller{
		adapter:       adpRelay,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn:   func(context.Context, int) core.ExitInfo { return unreachable },
	}
	defer ctrlRelay.Shutdown()
	gwPort, err := ctrlRelay.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}

	handled := ctrlRelay.handleBareDesktopLaunch(context.Background(), cfg, gwPort, true, detectedLocalProxy{Host: "127.0.0.1", Port: localProxyPort, Open: true})
	if !handled {
		t.Fatal("expected handleBareDesktopLaunch to handle unreachable-exit bare launch")
	}
	if adpRelay.launches != 1 || adpRelay.lastLaunchPort != gwPort {
		t.Fatalf("expected relaunch onto Fail-Closed relay port %d, got launches=%d port=%d", gwPort, adpRelay.launches, adpRelay.lastLaunchPort)
	}
	if blocked, _ := ctrlRelay.relay.IsSoftBlocked(); !blocked {
		t.Fatal("expected relay soft-blocked Fail-Closed after unreachable-exit bare-launch takeover")
	}
	if ctrlRelay.getWatchdogState() != WatchdogDegraded {
		t.Fatalf("expected WatchdogDegraded after Fail-Closed relay takeover, got %q", ctrlRelay.getWatchdogState())
	}

	// Case B: No local relay running -> must freeze Claude Desktop instead of leaving it unprotected!
	adpFreeze := &gatewayTestAdapter{
		sysProxies:  []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		appRunning:  true,
		unprotected: true,
	}
	ctrlFreeze := &Controller{
		adapter:       adpFreeze,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn:   func(context.Context, int) core.ExitInfo { return unreachable },
	}
	defer ctrlFreeze.Shutdown()

	handled = ctrlFreeze.handleBareDesktopLaunch(context.Background(), cfg, localProxyPort, true, detectedLocalProxy{Host: "127.0.0.1", Port: localProxyPort, Open: true})
	if !handled || adpFreeze.freezes != 1 || !ctrlFreeze.isFrozen() {
		t.Fatalf("expected freeze when no local relay runs: handled=%v freezes=%d frozen=%v", handled, adpFreeze.freezes, ctrlFreeze.isFrozen())
	}
}

type protectIDEFirewallAdapter struct {
	gatewayTestAdapter
	firewallCalls int
}

func (a *protectIDEFirewallAdapter) EnableKernelFirewall(_ []string, _ int) bool {
	a.mu.Lock()
	a.firewallCalls++
	a.mu.Unlock()
	return true
}

func TestUpdateGuardPolicyProtectIDERefreshesKernelFirewall(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ProtectIDEExtensions = false
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	adp := &protectIDEFirewallAdapter{}
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn:   func(context.Context, int) core.ExitInfo { return core.ExitInfo{} },
	}
	defer ctrl.Shutdown()

	if _, err := ctrl.UpdateGuardPolicy(context.Background(), "protectIDE", true); err != nil {
		t.Fatal(err)
	}
	adp.mu.Lock()
	callsAfterOn := adp.firewallCalls
	adp.mu.Unlock()
	if callsAfterOn != 1 {
		t.Fatalf("expected EnableKernelFirewall called once when toggling protectIDE on, got %d", callsAfterOn)
	}

	if _, err := ctrl.UpdateGuardPolicy(context.Background(), "protectIDE", false); err != nil {
		t.Fatal(err)
	}
	adp.mu.Lock()
	callsAfterOff := adp.firewallCalls
	adp.mu.Unlock()
	if callsAfterOff != 2 {
		t.Fatalf("expected EnableKernelFirewall called again when toggling protectIDE off to drop removed IDE paths, got %d", callsAfterOff)
	}
}

type isolatedProfileMockAdapter struct {
	gatewayTestAdapter
	launched     bool
	lastDir      string
	lastPort     int
	lastProxyURL string
}

func (a *isolatedProfileMockAdapter) LaunchIsolatedClaudeDesktopSafe(_ string, userDataDir string, proxyPort int, proxyURL string, _ string, _ bool) error {
	a.mu.Lock()
	a.launched = true
	a.lastDir = userDataDir
	a.lastPort = proxyPort
	a.lastProxyURL = proxyURL
	a.mu.Unlock()
	return nil
}

func TestLaunchProfileDelegatesToAdapterIsolatedLauncher(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	localProxyPort, _ := startMockHTTPConnectProxy(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = localProxyPort
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	list, err := core.UpsertProfile(core.AccountProfile{
		ID:          "work",
		Name:        "工作号",
		ChannelMode: core.ProfileChannelDefault,
	})
	if err != nil || len(list) == 0 {
		t.Fatalf("UpsertProfile failed: %v", err)
	}

	adp := &isolatedProfileMockAdapter{
		gatewayTestAdapter: gatewayTestAdapter{
			sysProxies: []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		},
	}
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return exitIn("US", "198.51.100.33")
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.33"}
		},
	}
	defer ctrl.Shutdown()

	if err := ctrl.LaunchProfile(context.Background(), "work"); err != nil {
		t.Fatalf("LaunchProfile failed: %v", err)
	}
	if !adp.launched || adp.lastDir != core.ProfileDataDir("work") || !core.IsGuardRelayPort(adp.lastPort) {
		t.Fatalf("expected isolated launcher called with profile dir and relay port, got launched=%v dir=%q port=%d url=%q",
			adp.launched, adp.lastDir, adp.lastPort, adp.lastProxyURL)
	}
}
