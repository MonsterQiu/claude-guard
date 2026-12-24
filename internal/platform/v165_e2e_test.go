package platform

import (
	"bufio"
	"context"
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

type v165E2EMockProxy struct {
	ln   net.Listener
	port int
	tag  string

	mu      sync.Mutex
	targets []string
	hits    atomic.Int32
}

func startV165E2EMockProxy(t *testing.T, tag string) *v165E2EMockProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock proxy %s: %v", tag, err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	p := &v165E2EMockProxy{
		ln:   ln,
		port: ln.Addr().(*net.TCPAddr).Port,
		tag:  tag,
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

func (p *v165E2EMockProxy) close() {
	_ = p.ln.Close()
}

func (p *v165E2EMockProxy) serveConn(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	target := req.Host
	// LocalProxyRegistry probes an unused 127.0.0.1:<port> to detect HTTP CONNECT capability.
	if strings.HasPrefix(target, "127.0.0.1:") {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.mu.Lock()
	p.targets = append(p.targets, target)
	p.mu.Unlock()
	p.hits.Add(1)

	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	_, _ = fmt.Fprintf(c, "VIA=%s TARGET=%s\n", p.tag, target)
	_, _ = io.Copy(c, br)
}

func isolateV165PlatformDiscovery(t *testing.T) {
	t.Helper()
	origPorts := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	core.InvalidateProxyProtocolCache()
	t.Cleanup(func() {
		core.CommonProxyPorts = origPorts
		core.InvalidateProxyProtocolCache()
	})
}

func v165ConnectBanner(t *testing.T, relayPort int, target string) (int, string) {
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

func waitV165RelayIdle(t *testing.T, r *core.RelayServer) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r.ActiveTunnelCount() == 0 {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("relay still has %d active tunnels after wait", r.ActiveTunnelCount())
}

func TestV165_E2E_ControllerChannelUpstreamSmartSplitAndFailClosed(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("APPDATA", fakeHome)
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	isolateV165PlatformDiscovery(t)

	dedicatedProxy := startV165E2EMockProxy(t, "DEDICATED")
	localProxy := startV165E2EMockProxy(t, "LOCAL")

	adapter := &gatewayTestAdapter{
		sysProxies: []OSProxyCandidate{
			{Host: "127.0.0.1", Port: localProxy.port, Scheme: "http"},
		},
	}

	ctrl := NewController("/tmp/furci-test-bin", nil)
	ctrl.adapter = adapter
	ctrl.probeExitFn = func(_ context.Context, _ int) core.ExitInfo {
		return core.ExitInfo{
			Reachable:   true,
			RawIP:       "198.51.100.1",
			MaskedIP:    "198.51.100.x",
			CountryCode: "US",
			CountryName: "美国",
			Protocol:    core.ProtoHTTP,
		}
	}
	t.Cleanup(func() {
		ctrl.stopRelay()
		ctrl.stopAllProfileRelays()
	})

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelUpstream
	cfg.AllowClaudeOnly = true
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     dedicatedProxy.port,
		DialMode: core.DialDirect,
	}
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	relayPort, err := ctrl.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatalf("ensureRelayRunning failed: %v", err)
	}
	ctrl.mu.RLock()
	relay := ctrl.relay
	ctrl.mu.RUnlock()
	if relay == nil {
		t.Fatal("expected controller relay to be running")
	}
	if !relay.NonClaudeLocalOffload() {
		t.Fatal("expected NonClaudeLocalOffload=true in ChannelUpstream")
	}
	meter := core.NewTrafficMeter()
	relay.SetTrafficMeter(meter)

	// 1. Claude ecosystem hosts, Anthropic CIDR IP literals, and IP-echo checks go ONLY via Dedicated IP.
	claudeTargets := []string{
		"claude.ai:443",
		"api.anthropic.com:443",
		"160.79.104.10:443",
		"api.ipify.org:443",
	}
	for _, target := range claudeTargets {
		code, banner := v165ConnectBanner(t, relayPort, target)
		if code != http.StatusOK {
			t.Fatalf("Claude target %s status = %d, want 200", target, code)
		}
		if !strings.Contains(banner, "VIA=DEDICATED TARGET="+target) {
			t.Fatalf("Claude target %s routed to %q, must stay on DEDICATED", target, banner)
		}
	}
	waitV165RelayIdle(t, relay)

	if got := dedicatedProxy.hits.Load(); got != int32(len(claudeTargets)) {
		t.Fatalf("dedicated proxy hits = %d, want %d", got, len(claudeTargets))
	}
	if got := localProxy.hits.Load(); got != 0 {
		t.Fatalf("local proxy received %d hits for Claude targets, want 0", got)
	}

	baseStats := meter.Stats()
	if baseStats.AllowedReqs != int64(len(claudeTargets)) || baseStats.BlockedReqs != 0 || baseStats.TodayBytes <= 0 {
		t.Fatalf("unexpected baseline Dedicated IP meter stats: %+v", baseStats)
	}
	baseHealth := relay.HealthSnapshot()
	if baseHealth.ConsecDialFails != 0 || baseHealth.LastClaudeRxAt.IsZero() {
		t.Fatalf("unexpected baseline relay health: %+v", baseHealth)
	}

	// 2. Non-Claude HTTPS & TCP SSH offload via mock Local Proxy (even with AllowClaudeOnly=true),
	//    without mutating Dedicated IP TrafficMeter or Claude health telemetry.
	offloadTargets := []string{
		"card.sisyphusx.com:443",
		"198.51.100.20:22",
	}
	for _, target := range offloadTargets {
		code, banner := v165ConnectBanner(t, relayPort, target)
		if code != http.StatusOK {
			t.Fatalf("offload target %s status = %d, want 200", target, code)
		}
		if !strings.Contains(banner, "VIA=LOCAL TARGET="+target) {
			t.Fatalf("offload target %s routed to %q, want VIA=LOCAL", target, banner)
		}
	}
	waitV165RelayIdle(t, relay)

	if got := localProxy.hits.Load(); got != int32(len(offloadTargets)) {
		t.Fatalf("local proxy hits = %d, want %d", got, len(offloadTargets))
	}
	if got := dedicatedProxy.hits.Load(); got != int32(len(claudeTargets)) {
		t.Fatalf("dedicated proxy hits changed during offload: got %d, want %d", got, len(claudeTargets))
	}
	afterOffloadStats := meter.Stats()
	if afterOffloadStats != baseStats {
		t.Fatalf("offload mutated Dedicated IP TrafficMeter: before=%+v after=%+v", baseStats, afterOffloadStats)
	}
	afterOffloadHealth := relay.HealthSnapshot()
	if afterOffloadHealth != baseHealth {
		t.Fatalf("offload mutated Claude relay health: before=%+v after=%+v", baseHealth, afterOffloadHealth)
	}

	// 3. Shut down mock Local Proxy -> fail-closed when AllowClaudeOnly=true (HTTP 403, never direct).
	localProxy.close()

	for _, target := range offloadTargets {
		code, _ := v165ConnectBanner(t, relayPort, target)
		if code != http.StatusForbidden {
			t.Fatalf("local proxy down + AllowClaudeOnly=true target %s status = %d, want 403", target, code)
		}
	}
	if got := dedicatedProxy.hits.Load(); got != int32(len(claudeTargets)) {
		t.Fatalf("dedicated proxy hits changed while AllowClaudeOnly=true blocked: got %d, want %d", got, len(claudeTargets))
	}
	blockedStats := meter.Stats()
	if blockedStats.BlockedReqs != int64(len(offloadTargets)) {
		t.Fatalf("BlockedReqs = %d, want %d", blockedStats.BlockedReqs, len(offloadTargets))
	}

	// 4. Disable AllowClaudeOnly -> falls back to mock Dedicated IP (never direct).
	if _, err := ctrl.UpdateGuardPolicy(context.Background(), "allowClaudeOnly", false); err != nil {
		t.Fatalf("UpdateGuardPolicy(allowClaudeOnly=false) failed: %v", err)
	}
	for _, target := range offloadTargets {
		code, banner := v165ConnectBanner(t, relayPort, target)
		if code != http.StatusOK {
			t.Fatalf("local proxy down + AllowClaudeOnly=false target %s status = %d, want 200", target, code)
		}
		if !strings.Contains(banner, "VIA=DEDICATED TARGET="+target) {
			t.Fatalf("fallback target %s routed to %q, want VIA=DEDICATED", target, banner)
		}
	}
	waitV165RelayIdle(t, relay)

	wantDedicatedTotal := int32(len(claudeTargets) + len(offloadTargets))
	if got := dedicatedProxy.hits.Load(); got != wantDedicatedTotal {
		t.Fatalf("dedicated proxy hits after fallback = %d, want %d", got, wantDedicatedTotal)
	}
	fallbackStats := meter.Stats()
	if fallbackStats.AllowedReqs != int64(wantDedicatedTotal) || fallbackStats.TodayBytes <= baseStats.TodayBytes {
		t.Fatalf("expected Dedicated IP fallback to be metered: before=%+v after=%+v", baseStats, fallbackStats)
	}
}

type v165CLIExecAdapter struct {
	gatewayTestAdapter
	onExec func(proxyPort int) int
}

func (a *v165CLIExecAdapter) ExecProtectedClaudeCLI(_ string, _ []string, proxyPort int, _ string, _ bool, _ bool) int {
	if a.onExec != nil {
		return a.onExec(proxyPort)
	}
	return 0
}

func TestV165_ControllerOffloadWiringModeSwitchProfileAndCLIShim(t *testing.T) {
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("USERPROFILE", fakeHome)
	t.Setenv("APPDATA", fakeHome)
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	isolateV165PlatformDiscovery(t)

	dedicatedProxy := startV165E2EMockProxy(t, "DEDICATED")
	profileDedicated := startV165E2EMockProxy(t, "PROFILE_DED")
	localProxy := startV165E2EMockProxy(t, "LOCAL")

	adapter := &gatewayTestAdapter{
		sysProxies: []OSProxyCandidate{
			{Host: "127.0.0.1", Port: localProxy.port, Scheme: "http"},
		},
	}

	ctrl := NewController("/tmp/furci-test-bin", nil)
	ctrl.adapter = adapter
	ctrl.probeExitFn = func(_ context.Context, _ int) core.ExitInfo {
		return core.ExitInfo{Reachable: true, RawIP: "198.51.100.2", MaskedIP: "198.51.100.x", CountryCode: "US", CountryName: "美国", Protocol: core.ProtoHTTP}
	}
	t.Cleanup(func() {
		ctrl.stopRelay()
		ctrl.stopAllProfileRelays()
	})

	// 1. ChannelUpstream -> ChannelLocal -> ChannelUpstream reuse toggles NonClaudeLocalOffload cleanly.
	cfg := core.DefaultConfig()
	cfg.ChannelMode = core.ChannelUpstream
	cfg.AllowClaudeOnly = true
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     dedicatedProxy.port,
		DialMode: core.DialDirect,
	}
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	if _, err := ctrl.ensureRelayRunning(cfg); err != nil {
		t.Fatalf("ensureRelayRunning(upstream) failed: %v", err)
	}
	if !ctrl.relay.NonClaudeLocalOffload() {
		t.Fatal("expected NonClaudeLocalOffload=true on initial ChannelUpstream relay")
	}

	localCfg := cfg
	localCfg.ChannelMode = core.ChannelLocal
	if _, err := ctrl.ensureRelayRunning(localCfg); err != nil {
		t.Fatalf("ensureRelayRunning(local) failed: %v", err)
	}
	if ctrl.relay.NonClaudeLocalOffload() {
		t.Fatal("expected NonClaudeLocalOffload=false when reusing relay in BackendLocalAuto")
	}

	if _, err := ctrl.ensureRelayRunning(cfg); err != nil {
		t.Fatalf("ensureRelayRunning(upstream reuse) failed: %v", err)
	}
	if !ctrl.relay.NonClaudeLocalOffload() {
		t.Fatal("expected NonClaudeLocalOffload=true when reusing relay back in BackendUpstream")
	}

	// Empty upstream on SetChannelMode(ChannelUpstream) disables offload so nothing routes unexpectedly.
	emptyCfg := cfg
	emptyCfg.ChannelMode = core.ChannelLocal
	emptyCfg.Upstream = core.UpstreamConfig{}
	if err := core.SaveConfig(emptyCfg); err != nil {
		t.Fatalf("SaveConfig(empty) failed: %v", err)
	}
	if _, err := ctrl.SetChannelMode(context.Background(), core.ChannelUpstream); err != nil {
		t.Fatalf("SetChannelMode(upstream, empty) failed: %v", err)
	}
	if ctrl.relay.NonClaudeLocalOffload() {
		t.Fatal("expected NonClaudeLocalOffload=false when switching to empty upstream")
	}

	// Probe-only relays constructed without WithNonClaudeLocalOffload keep offload disabled.
	probeRelay := core.NewRelayServer(cfg.Upstream, adapter.DetectSystemProxyPort, core.WithAllowClaudeOnly(true))
	if probeRelay.NonClaudeLocalOffload() {
		t.Fatal("expected probe-only relay NonClaudeLocalOffload=false by default")
	}

	// 2. Profile relay enables NonClaudeLocalOffload on create and reuse, and splits traffic cleanly.
	profUp := core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     profileDedicated.port,
		DialMode: core.DialDirect,
	}
	profPort, err := ctrl.ensureProfileRelay("acct-a", profUp, true)
	if err != nil {
		t.Fatalf("ensureProfileRelay create failed: %v", err)
	}
	if !ctrl.profileRelays["acct-a"].NonClaudeLocalOffload() {
		t.Fatal("expected profile relay NonClaudeLocalOffload=true on create")
	}
	ctrl.profileRelays["acct-a"].SetNonClaudeLocalOffload(false)
	if _, err := ctrl.ensureProfileRelay("acct-a", profUp, true); err != nil {
		t.Fatalf("ensureProfileRelay reuse failed: %v", err)
	}
	if !ctrl.profileRelays["acct-a"].NonClaudeLocalOffload() {
		t.Fatal("expected profile relay NonClaudeLocalOffload=true on reuse")
	}

	code, banner := v165ConnectBanner(t, profPort, "claude.ai:443")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=PROFILE_DED") {
		t.Fatalf("profile relay Claude request got code=%d banner=%q, want VIA=PROFILE_DED", code, banner)
	}
	code, banner = v165ConnectBanner(t, profPort, "card.sisyphusx.com:443")
	if code != http.StatusOK || !strings.Contains(banner, "VIA=LOCAL") {
		t.Fatalf("profile relay non-Claude request got code=%d banner=%q, want VIA=LOCAL", code, banner)
	}

	// Stop main controller relay so RunCLIShim starts its own inProcRelay in ChannelUpstream mode.
	ctrl.stopRelay()

	// 3. RunCLIShim inProcRelay wires WithNonClaudeLocalOffload(true).
	origCLIProbe := cliProbeExitFn
	cliProbeExitFn = func(_ context.Context, _ int) core.ExitInfo {
		return core.ExitInfo{
			Reachable:   true,
			RawIP:       "198.51.100.3",
			MaskedIP:    "198.51.100.x",
			CountryCode: "US",
			CountryName: "美国",
			Protocol:    core.ProtoHTTP,
		}
	}
	t.Cleanup(func() { cliProbeExitFn = origCLIProbe })

	cfg.Enabled = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig(enabled) failed: %v", err)
	}

	var execRan bool
	cliAdapter := &v165CLIExecAdapter{
		gatewayTestAdapter: gatewayTestAdapter{
			sysProxies: []OSProxyCandidate{
				{Host: "127.0.0.1", Port: localProxy.port, Scheme: "http"},
			},
		},
		onExec: func(proxyPort int) int {
			execRan = true
			c1, b1 := v165ConnectBanner(t, proxyPort, "api.anthropic.com:443")
			if c1 != http.StatusOK || !strings.Contains(b1, "VIA=DEDICATED") {
				t.Errorf("inProcRelay Claude CONNECT got code=%d banner=%q, want VIA=DEDICATED", c1, b1)
				return 1
			}
			c2, b2 := v165ConnectBanner(t, proxyPort, "card.sisyphusx.com:443")
			if c2 != http.StatusOK || !strings.Contains(b2, "VIA=LOCAL") {
				t.Errorf("inProcRelay non-Claude CONNECT got code=%d banner=%q, want VIA=LOCAL", c2, b2)
				return 1
			}
			return 0
		},
	}

	cliCtrl := NewCLIController("/tmp/furci-test-bin")
	cliCtrl.adapter = cliAdapter
	exitCode := cliCtrl.RunCLIShim([]string{"-p", "hi"})
	if !execRan || exitCode != 0 {
		t.Fatalf("RunCLIShim inProcRelay test failed: execRan=%v exitCode=%d", execRan, exitCode)
	}
}
