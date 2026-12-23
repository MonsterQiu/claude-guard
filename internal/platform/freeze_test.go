package platform

import (
	"context"
	"net"
	"testing"
	"time"

	"furci/internal/core"
)

// thawCounter is an Adapter that counts thaws; any other call panics.
type thawCounter struct {
	Adapter
	thaws int
}

func (a *thawCounter) ThawClaudeDesktop() bool {
	a.thaws++
	return true
}

// mockWatchdogAdapter implements the Adapter methods exercised by RefreshStatus and evaluateWatchdogProbe.
type mockWatchdogAdapter struct {
	Adapter
	freezes int
	thaws   int
}

func (m *mockWatchdogAdapter) DetectSystemProxyPort() int              { return 0 }
func (m *mockWatchdogAdapter) DetectSystemProxies() []OSProxyCandidate { return nil }
func (m *mockWatchdogAdapter) DetectLocalProxyAppName(int) string      { return "" }
func (m *mockWatchdogAdapter) IsKernelWFPActive() bool                 { return false }
func (m *mockWatchdogAdapter) DetectTunInterface() (string, bool)      { return "", false }
func (m *mockWatchdogAdapter) KernelLockMode() string                  { return "test-lock" }
func (m *mockWatchdogAdapter) FindRealClaudeCLI(string) string         { return "/usr/local/bin/claude" }
func (m *mockWatchdogAdapter) FindClaudeDesktopApp() string            { return "/Applications/Claude.app" }
func (m *mockWatchdogAdapter) IsClaudeDesktopRunning() bool            { return true }
func (m *mockWatchdogAdapter) IDEWrapperPath() string                  { return "" }
func (m *mockWatchdogAdapter) IsAutoStartEnabled() bool                { return false }
func (m *mockWatchdogAdapter) IsKernelAutoTaskInstalled() bool         { return false }
func (m *mockWatchdogAdapter) ElevationAvailable() bool                { return false }
func (m *mockWatchdogAdapter) DisableKernelFirewall()                  {}
func (m *mockWatchdogAdapter) FreezeClaudeDesktop() bool               { m.freezes++; return true }
func (m *mockWatchdogAdapter) ThawClaudeDesktop() bool                 { m.thaws++; return true }

// TestRecoverFreezeLeftByACrash checks what a guard starting after a crash
// does with Claude Desktop frozen by its predecessor: thaw it when protection
// is off, and take the freeze over (no blind thaw) when it is on.
func TestRecoverFreezeLeftByACrash(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	// No freeze on record: nothing happens.
	a := &thawCounter{}
	c := &Controller{adapter: a}
	c.recoverFreeze(core.Config{Enabled: true})
	if a.thaws != 0 || c.frozen {
		t.Fatalf("without a record, nothing to recover: thaws=%d frozen=%v", a.thaws, c.frozen)
	}

	// Protection on: the new guard owns the freeze, and the watchdog thaws later.
	core.MarkClaudeFrozen("代理断开急停")
	a = &thawCounter{}
	c = &Controller{adapter: a}
	c.recoverFreeze(core.Config{Enabled: true})
	if a.thaws != 0 || !c.frozen || c.freezeReason != "代理断开急停" {
		t.Fatalf("protection on must take the freeze over: thaws=%d frozen=%v reason=%q", a.thaws, c.frozen, c.freezeReason)
	}
	if _, ok := core.ClaudeFrozenMark(); !ok {
		t.Fatal("the record stays until the watchdog thaws Claude")
	}

	// Protection off: thaw at once and clear the record.
	a = &thawCounter{}
	c = &Controller{adapter: a}
	c.recoverFreeze(core.Config{Enabled: false})
	if a.thaws != 1 || c.frozen {
		t.Fatalf("protection off must thaw Claude: thaws=%d frozen=%v", a.thaws, c.frozen)
	}
	if _, ok := core.ClaudeFrozenMark(); ok {
		t.Fatal("thawing must clear the record")
	}
}

func listenLoopback(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().(*net.TCPAddr).Port
}

func TestWatchdogExitDebounceAndRestrictedImmediateFreeze(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	port := listenLoopback(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = port
	cfg.BlockRestrictedRegions = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	usExit := core.ExitInfo{
		Reachable:   true,
		RawIP:       "198.51.100.42",
		MaskedIP:    "198.51.*.*",
		CountryCode: "US",
		CountryName: "美国",
		Timezone:    "America/New_York",
		Org:         "AS7018 AT&T Services, Inc.",
		NodeType:    "isp",
		NodeLabel:   "ISP 住宅",
		Message:     "出口地区受支持",
	}
	hkExit := core.ExitInfo{
		Reachable:   true,
		RawIP:       "203.0.113.10",
		MaskedIP:    "203.0.*.*",
		CountryCode: "HK",
		CountryName: "中国香港",
		Restricted:  true,
		Message:     "高危受限地区：中国香港 (HK)",
	}
	timeoutExit := core.ExitInfo{
		Reachable: false,
		Message:   "代理通道不可用或无法连通海外网络",
	}

	var countryProbeResult, fullProbeResult core.ExitInfo
	var fullRetryCalls int

	adapter := &mockWatchdogAdapter{}
	var notices []string
	ctrl := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		notify:        func(title, _ string) { notices = append(notices, title) },
		countryProbeFn: func(context.Context, int) core.ExitInfo {
			return countryProbeResult
		},
		probeExitFn: func(context.Context, int) core.ExitInfo {
			fullRetryCalls++
			return fullProbeResult
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.42"}
		},
	}
	defer ctrl.Shutdown()

	ctx := context.Background()
	strikes := 2

	// (a) Restricted region (HK) freezes immediately on strike 1 and resets consecutiveProbeFails.
	countryProbeResult = hkExit
	fullProbeResult = hkExit
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes)
	if !ctrl.isFrozen() || adapter.freezes != 1 || strikes != 0 {
		t.Fatalf("HK restricted exit must freeze on strike 1 and reset counter: frozen=%v freezes=%d strikes=%d", ctrl.isFrozen(), adapter.freezes, strikes)
	}

	// Compliant US exit thaws Claude cleanly and clears soft-block.
	countryProbeResult = usExit
	fullProbeResult = usExit
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes)
	if ctrl.isFrozen() || adapter.thaws != 1 || ctrl.getWatchdogState() != WatchdogHealthy {
		t.Fatalf("expected compliant exit to thaw Claude: frozen=%v thaws=%d state=%q", ctrl.isFrozen(), adapter.thaws, ctrl.getWatchdogState())
	}

	// (b) 1 or 2 transient !Reachable probes while channelHealthy do NOT freeze or degrade; recovery resets counter.
	fullRetryCalls = 0
	countryProbeResult = timeoutExit
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes)
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes)
	if ctrl.isFrozen() || ctrl.isWatchdogDegraded() || adapter.freezes != 1 || strikes != 2 || fullRetryCalls != 0 {
		t.Fatalf("strikes 1-2 must not freeze/degrade or retry: frozen=%v degraded=%v freezes=%d strikes=%d retries=%d", ctrl.isFrozen(), ctrl.isWatchdogDegraded(), adapter.freezes, strikes, fullRetryCalls)
	}

	// Recovery on next probe resets strikes to 0.
	countryProbeResult = usExit
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes)
	if strikes != 0 || ctrl.isFrozen() {
		t.Fatalf("compliant probe must reset strikes to 0: strikes=%d frozen=%v", strikes, ctrl.isFrozen())
	}

	// Config signature change also resets strikes to 0.
	strikes = 2
	prevSig := watchdogCfgSignature(cfg)
	cfgChanged := cfg
	cfgChanged.CustomPort = port + 1
	syncWatchdogCfgSig(prevSig, watchdogCfgSignature(cfgChanged), &strikes)
	if strikes != 0 {
		t.Fatalf("config signature change must reset strikes to 0, got %d", strikes)
	}

	// (d) 3rd strike retry succeeding avoids freezing/degrading and resets strikes to 0.
	countryProbeResult = timeoutExit
	fullProbeResult = usExit
	fullRetryCalls = 0
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes) // strike 1
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes) // strike 2
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes) // strike 3 -> immediate retry succeeds
	if ctrl.isFrozen() || ctrl.isWatchdogDegraded() || adapter.freezes != 1 || strikes != 0 || fullRetryCalls != 1 {
		t.Fatalf("3rd strike retry recovery failed: frozen=%v degraded=%v freezes=%d strikes=%d retries=%d", ctrl.isFrozen(), ctrl.isWatchdogDegraded(), adapter.freezes, strikes, fullRetryCalls)
	}

	// (c) With unified gateway active, 3 consecutive !Reachable probes + failed retry enter Degraded (Fail-Closed soft-block without SIGSTOP).
	countryProbeResult = timeoutExit
	fullProbeResult = timeoutExit
	fullRetryCalls = 0
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes) // strike 1
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes) // strike 2
	if ctrl.isFrozen() || ctrl.isWatchdogDegraded() {
		t.Fatal("must not freeze or degrade before strike 3")
	}
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes) // strike 3 + failed retry -> Degraded
	if ctrl.isFrozen() || !ctrl.isWatchdogDegraded() || adapter.freezes != 1 || fullRetryCalls < 1 {
		t.Fatalf("with gateway, 3 failed probes must enter Degraded without SIGSTOP: frozen=%v degraded=%v freezes=%d retries=%d", ctrl.isFrozen(), ctrl.isWatchdogDegraded(), adapter.freezes, fullRetryCalls)
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); !blocked {
		t.Fatal("Degraded state must set gateway soft-block Fail-Closed")
	}

	// Compliant probe recovers Degraded -> Healthy and clears gateway soft-block.
	countryProbeResult = usExit
	fullProbeResult = usExit
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, true, true, &strikes)
	if ctrl.isWatchdogDegraded() || ctrl.getWatchdogState() != WatchdogHealthy {
		t.Fatalf("expected recovery from Degraded -> Healthy, got state=%q", ctrl.getWatchdogState())
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); blocked {
		t.Fatal("recovery from Degraded must clear gateway soft-block")
	}

	// !channelHealthy with gateway enters Degraded immediately without SIGSTOP; without gateway falls back to Freeze.
	strikes = 1
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, false, false, &strikes)
	if ctrl.isFrozen() || !ctrl.isWatchdogDegraded() || adapter.freezes != 1 || strikes != 0 {
		t.Fatalf("!channelHealthy with gateway must enter Degraded without SIGSTOP: frozen=%v degraded=%v freezes=%d strikes=%d", ctrl.isFrozen(), ctrl.isWatchdogDegraded(), adapter.freezes, strikes)
	}
	ctrl.stopRelay()
	ctrl.setWatchdogState(WatchdogHealthy, "")
	strikes = 1
	ctrl.evaluateWatchdogProbe(ctx, cfg, port, false, false, &strikes)
	if !ctrl.isFrozen() || adapter.freezes != 2 || strikes != 0 {
		t.Fatalf("!channelHealthy without gateway must freeze immediately on 1st check: frozen=%v freezes=%d strikes=%d", ctrl.isFrozen(), adapter.freezes, strikes)
	}
}

func TestRefreshStatusTransientSpikeSmoothing(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	port := listenLoopback(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = port
	cfg.TimezoneMode = core.TimezoneAuto
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "198.51.100.1",
		Port:     10000,
		Username: "user-a",
		Password: "pw-a",
		DialMode: core.DialChain,
	}
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 2, 14, 0, 0, 0, time.UTC)
	var currentExit core.ExitInfo

	ctrl := &Controller{
		adapter:       &mockWatchdogAdapter{},
		profileRelays: map[string]*core.RelayServer{},
		nowFn:         func() time.Time { return now },
		probeExitFn:   func(context.Context, int) core.ExitInfo { return currentExit },
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.42"}
		},
	}
	defer ctrl.Shutdown()

	goodExit := core.ExitInfo{
		Reachable:   true,
		RawIP:       "198.51.100.42",
		MaskedIP:    "198.51.*.*",
		CountryCode: "US",
		CountryName: "美国",
		Timezone:    "America/New_York",
		Org:         "AS7018 AT&T Services, Inc.",
		NodeType:    "isp",
		NodeLabel:   "ISP 住宅",
		Message:     "出口地区受支持",
		Protocol:    core.ProtoHTTP,
	}
	unreachableExit := core.ExitInfo{
		Reachable: false,
		Message:   "代理通道不可用或无法连通海外网络",
		Protocol:  core.ProtoHTTP,
	}

	// 1. Healthy compliant probe records lastGoodExit.
	currentExit = goodExit
	snap1 := ctrl.RefreshStatus(context.Background())
	if !snap1.ExitReachable || snap1.ExitIP != "198.51.100.42" || snap1.EffectiveTimezone != "America/New_York" || snap1.ExitNodeLabel != "ISP 住宅" {
		t.Fatalf("initial healthy RefreshStatus unexpected: %+v", snap1)
	}

	// 2. Transient timeout within 90s on the same upstream/port reuses lastGoodExit without UI flicker.
	currentExit = unreachableExit
	now = now.Add(35 * time.Second)
	snap2 := ctrl.RefreshStatus(context.Background())
	if !snap2.ExitReachable || snap2.ExitIP != "198.51.100.42" || snap2.EffectiveTimezone != "America/New_York" || snap2.ExitNodeLabel != "ISP 住宅" {
		t.Fatalf("expected 90s smoothing to preserve compliant US/New_York exit, got %+v", snap2)
	}

	// 3. After >90s elapsed, persistent failure surfaces unreachable normally.
	now = now.Add(60 * time.Second) // total +95s > 90s
	snap3 := ctrl.RefreshStatus(context.Background())
	if snap3.ExitReachable {
		t.Fatalf("expected >90s outage to surface unreachable, got %+v", snap3)
	}

	// 4. Re-seed good exit, then edit Upstream.Key() within 90s: new invalid upstream reports unreachable immediately.
	currentExit = goodExit
	now = now.Add(5 * time.Second)
	_ = ctrl.RefreshStatus(context.Background())

	cfg.Upstream.Host = "203.0.113.99"
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	currentExit = unreachableExit
	now = now.Add(5 * time.Second)
	snap4 := ctrl.RefreshStatus(context.Background())
	if snap4.ExitReachable {
		t.Fatalf("expected changed upstream key to bypass smoothing and report unreachable immediately, got %+v", snap4)
	}
}

func TestWatchdogThawProbeThrottlingAndRelayBudgets(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	if got := watchdogCountryProbeTimeout(core.RelayPortStart); got != 8*time.Second {
		t.Fatalf("relay country probe timeout = %v, want 8s", got)
	}
	if got := watchdogRetryProbeTimeout(core.RelayPortStart); got != 12*time.Second {
		t.Fatalf("relay retry probe timeout = %v, want 12s", got)
	}
	if got := fullExitProbeTimeout(core.RelayPortStart); got != 12*time.Second {
		t.Fatalf("relay full exit probe timeout = %v, want 12s", got)
	}
	if got := watchdogCountryProbeTimeout(7890); got != 6*time.Second {
		t.Fatalf("local country probe timeout = %v, want 6s", got)
	}

	base := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	// Frozen thaw probes throttle to 10s on normal ticks, but run immediately on full network events.
	if watchdogProbeDue(true, false, base, base.Add(2*time.Second)) {
		t.Fatal("frozen thaw probe should be throttled at +2s")
	}
	if !watchdogProbeDue(true, false, base, base.Add(watchdogThawProbeInterval)) {
		t.Fatal("frozen thaw probe should fire once thaw interval elapses")
	}
	if !watchdogProbeDue(true, true, base, base.Add(1*time.Second)) {
		t.Fatal("frozen thaw probe must run immediately on full network change event")
	}
	// Normal probes throttle to 30s.
	if watchdogProbeDue(false, false, base, base.Add(15*time.Second)) {
		t.Fatal("normal probe should stay throttled at +15s")
	}
	if !watchdogProbeDue(false, false, base, base.Add(watchdogNormalProbeInterval)) {
		t.Fatal("normal probe should fire at +30s")
	}

	port := listenLoopback(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = port
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var countryCalls int
	adapter := &mockWatchdogAdapter{}
	ctrl := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		countryProbeFn: func(context.Context, int) core.ExitInfo {
			countryCalls++
			return core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", RawIP: "198.51.100.42"}
		},
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", RawIP: "198.51.100.42"}
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.42"}
		},
	}
	defer ctrl.Shutdown()
	ctrl.markFrozen("测试冻结")

	strikes := 0
	// Throttled tick (probeDue == false) while frozen must not hit outbound network.
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, port, true, false, &strikes)
	if countryCalls != 0 || !ctrl.isFrozen() {
		t.Fatalf("throttled frozen tick must skip probe: countryCalls=%d frozen=%v", countryCalls, ctrl.isFrozen())
	}

	// Due tick (probeDue == true) probes and thaws immediately.
	ctrl.evaluateWatchdogProbe(context.Background(), cfg, port, true, true, &strikes)
	if countryCalls != 1 || ctrl.isFrozen() || adapter.thaws != 1 {
		t.Fatalf("due frozen tick must probe and thaw: countryCalls=%d frozen=%v thaws=%d", countryCalls, ctrl.isFrozen(), adapter.thaws)
	}
}

func TestShutdownPreservesDesktopFreezeOnUpdateRestart(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	// Update restart while frozen MUST preserve ClaudeFrozenMark and skip ThawClaudeDesktop().
	adpUpdate := &mockWatchdogAdapter{}
	ctrlUpdate := &Controller{adapter: adpUpdate, profileRelays: map[string]*core.RelayServer{}}
	ctrlUpdate.markFrozen("受限区急停")
	ctrlUpdate.RestartIntoUpdate()
	ctrlUpdate.Shutdown()
	if adpUpdate.thaws != 0 {
		t.Fatalf("P1-6 regression: update restart must not thaw frozen Claude Desktop, thaws=%d", adpUpdate.thaws)
	}
	if reason, ok := core.ClaudeFrozenMark(); !ok || reason != "受限区急停" {
		t.Fatalf("P1-6 regression: update restart must preserve ClaudeFrozenMark, ok=%v reason=%q", ok, reason)
	}

	// Normal Shutdown (not update restart) MUST thaw and clear ClaudeFrozenMark.
	adpQuit := &mockWatchdogAdapter{}
	ctrlQuit := &Controller{adapter: adpQuit, profileRelays: map[string]*core.RelayServer{}}
	ctrlQuit.markFrozen("受限区急停")
	ctrlQuit.Shutdown()
	if adpQuit.thaws != 1 {
		t.Fatalf("normal Shutdown must thaw Claude Desktop, thaws=%d", adpQuit.thaws)
	}
	if _, ok := core.ClaudeFrozenMark(); ok {
		t.Fatal("normal Shutdown must clear ClaudeFrozenMark")
	}
}

func TestStopWatchdogJoinsLoopAndCancelledCtxNeverFreezes(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	port := listenLoopback(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = port
	cfg.BlockRestrictedRegions = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	adp := &mockWatchdogAdapter{}
	ctrl := &Controller{
		adapter:       adp,
		profileRelays: map[string]*core.RelayServer{},
	}

	// Cancelled context before freezeOnWatchdogExit must never freeze or mark frozen.
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	ctrl.freezeOnWatchdogExit(cancelledCtx, exitIn("HK", "203.0.113.10"))
	if adp.freezes != 0 || ctrl.isFrozen() {
		t.Fatalf("cancelled ctx must not freeze Claude Desktop: freezes=%d frozen=%v", adp.freezes, ctrl.isFrozen())
	}

	// ensureWatchdogRunning + stopWatchdog cleanly joins watchdogLoop without leaving watchdogDone open.
	ctrl.adapter = &gatewayTestAdapter{appRunning: false}
	ctrl.ensureWatchdogRunning()
	ctrl.mu.RLock()
	done := ctrl.watchdogDone
	ctrl.mu.RUnlock()
	if done == nil {
		t.Fatal("expected watchdogDone channel created")
	}
	ctrl.stopWatchdog()
	select {
	case <-done:
	default:
		t.Fatal("stopWatchdog returned before watchdogLoop exited")
	}
}
