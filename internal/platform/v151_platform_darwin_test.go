//go:build darwin

package platform

import (
	"context"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"furci/internal/core"
)

func TestV151WatchdogSettlingExpiryWithoutDesktop(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advanceNow := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	netCh := make(chan struct{}, 2)
	adp := &gatewayTestAdapter{
		appRunning: false, // Claude Desktop is NOT running
		netCh:      netCh,
	}

	var updates atomic.Int32
	var lastSnapMu sync.Mutex
	var lastSnap core.StatusSnapshot

	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		nowFn:         getNow,
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{Reachable: false, Message: "offline"}
		},
		countryProbeFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{Reachable: false, Message: "offline"}
		},
	}
	ctrl.SetOnUpdate(func(s core.StatusSnapshot) {
		lastSnapMu.Lock()
		lastSnap = s
		lastSnapMu.Unlock()
		updates.Add(1)
	})
	defer ctrl.Shutdown()

	// 1. RefreshStatus must resolve expired WatchdogSettling -> WatchdogHealthy cleanly.
	ctrl.mu.Lock()
	ctrl.watchdogState = WatchdogSettling
	ctrl.settlingUntil = getNow().Add(watchdogSettlingWindow)
	ctrl.freezeReason = "stale freeze reason"
	ctrl.mu.Unlock()

	snapMid := ctrl.RefreshStatus(context.Background())
	if snapMid.WatchdogState != WatchdogSettling {
		t.Fatalf("expected WatchdogSettling before deadline, got %q", snapMid.WatchdogState)
	}

	advanceNow(watchdogSettlingWindow + time.Second)
	snapExpired := ctrl.RefreshStatus(context.Background())
	if snapExpired.WatchdogState != WatchdogHealthy || snapExpired.FreezeReason != "" {
		t.Fatalf("expected RefreshStatus to resolve expired settling -> healthy and clear freezeReason, got state=%q reason=%q",
			snapExpired.WatchdogState, snapExpired.FreezeReason)
	}

	// 2. watchdogLoop must NOT get stuck in WatchdogSettling when Desktop is closed:
	// once settlingUntil passes, watchdogLoop must transition back to WatchdogHealthy and refresh UI.
	updates.Store(0)
	ctrl.enterSettling(getNow())
	if ctrl.getWatchdogState() != WatchdogSettling {
		t.Fatalf("expected WatchdogSettling, got %q", ctrl.getWatchdogState())
	}
	ctrl.ensureWatchdogRunning()
	advanceNow(watchdogSettlingWindow + 2*time.Second)

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if ctrl.getWatchdogState() == WatchdogHealthy && updates.Load() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if ctrl.getWatchdogState() != WatchdogHealthy {
		t.Fatalf("watchdogLoop left WatchdogSettling stuck when Desktop closed: state=%q", ctrl.getWatchdogState())
	}
	if updates.Load() == 0 {
		t.Fatal("expected watchdogLoop to trigger UI refresh when WatchdogSettling expired while idle")
	}
	lastSnapMu.Lock()
	gotState := lastSnap.WatchdogState
	lastSnapMu.Unlock()
	if gotState != WatchdogHealthy {
		t.Fatalf("expected refreshed snapshot WatchdogState=healthy, got %q", gotState)
	}
}

func TestV151WatchdogMonitorsActiveCLIIDETrafficWithoutDesktop(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	echoAddr := startEchoTarget(t)
	echoTarget := "echo.example:443"
	localProxyPort, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{echoTarget: echoAddr})

	// Claude Desktop is CLOSED, only CLI/IDE uses the unified gateway!
	adp := &gatewayTestAdapter{
		sysProxies: []OSProxyCandidate{{Host: "127.0.0.1", Port: localProxyPort, Scheme: "http"}},
		appRunning: false,
	}
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = true
	cfg.BlockRestrictedRegions = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var countryProbes atomic.Int32
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		countryProbeFn: func(context.Context, int) core.ExitInfo {
			countryProbes.Add(1)
			return core.ExitInfo{
				Reachable:   true,
				CountryCode: "HK",
				CountryName: "中国香港",
				RawIP:       "203.0.113.77",
				Restricted:  true,
				Message:     "高危受限地区：中国香港 (HK)",
			}
		},
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{
				Reachable:   true,
				CountryCode: "HK",
				CountryName: "中国香港",
				RawIP:       "203.0.113.77",
				Restricted:  true,
				Message:     "高危受限地区：中国香港 (HK)",
			}
		},
	}
	defer ctrl.Shutdown()

	gwPort, err := ctrl.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}

	// Open a live CLI/IDE tunnel through the gateway.
	tunnel, code, err := dialHTTPConnect(gwPort, echoTarget)
	if err != nil || code != http.StatusOK {
		t.Fatalf("failed to dial gateway tunnel: code=%d err=%v", code, err)
	}
	defer tunnel.Close()
	_ = tunnel.SetReadDeadline(time.Now().Add(2 * time.Second))
	hello := make([]byte, 6)
	if _, err := io.ReadFull(tunnel, hello); err != nil {
		t.Fatalf("read greeting: %v", err)
	}
	_ = tunnel.SetReadDeadline(time.Time{})

	if !ctrl.hasActiveGatewayTraffic(time.Now()) {
		t.Fatal("expected hasActiveGatewayTraffic=true with open CLI/IDE tunnel")
	}

	// Start watchdogLoop: despite appRunning==false, active CLI/IDE traffic MUST trigger
	// periodic region-drift probe -> SetSoftBlocked + CloseAllTunnels!
	ctrl.ensureWatchdogRunning()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if blocked, _ := ctrl.relay.IsSoftBlocked(); blocked && countryProbes.Load() > 0 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if countryProbes.Load() == 0 {
		t.Fatal("expected watchdogLoop to probe exit when CLI/IDE gateway has active traffic")
	}
	if blocked, _ := ctrl.relay.IsSoftBlocked(); !blocked {
		t.Fatal("expected gateway SoftBlocked=true on restricted HK region during active CLI/IDE session")
	}

	// Active CLI/IDE tunnel must be severed immediately by CloseAllTunnels().
	_ = tunnel.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	buf := make([]byte, 1)
	if _, err := tunnel.Read(buf); err == nil {
		t.Fatal("expected active CLI/IDE tunnel to be closed by CloseAllTunnels() on restricted region")
	}
}

func TestV151BypassProbeZeroLoopbackConnect(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	// Start a mock upstream HTTP CONNECT proxy that records all requested CONNECT targets
	// and responds with 502 immediately (fast offline test, zero external traffic).
	var seenMu sync.Mutex
	var seenTargets []string
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mockUpstream := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seenMu.Lock()
			seenTargets = append(seenTargets, r.Host)
			seenMu.Unlock()
			http.Error(w, "offline mock", http.StatusBadGateway)
		}),
	}
	go func() { _ = mockUpstream.Serve(ln) }()
	t.Cleanup(func() {
		_ = mockUpstream.Close()
		_ = ln.Close()
	})
	upPort := ln.Addr().(*net.TCPAddr).Port

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelUpstream
	cfg.AllowClaudeOnly = false
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upPort,
		DialMode: core.DialDirect,
	}
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{
		adapter:       &gatewayTestAdapter{},
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
	}
	defer ctrl.Shutdown()

	gwPort, err := ctrl.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// Soft-block the relay so probeCountry & probeExit route through serveBypassProbeProxy.
	ctrl.relay.SetSoftBlocked(true, "test degraded")

	ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
	_ = ctrl.probeCountry(ctx1, gwPort)
	cancel1()

	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	_ = ctrl.probeExit(ctx2, gwPort)
	cancel2()

	seenMu.Lock()
	targets := append([]string(nil), seenTargets...)
	seenMu.Unlock()

	if len(targets) == 0 {
		t.Fatal("expected bypass probe to attempt at least one upstream CONNECT target")
	}
	for _, tgt := range targets {
		if strings.HasPrefix(tgt, "127.0.0.1:") || strings.HasPrefix(tgt, "localhost:") || strings.HasPrefix(tgt, "[::1]:") {
			t.Fatalf("bypass probe leaked loopback protocol-detection CONNECT %q through upstream relay! all targets=%v", tgt, targets)
		}
	}
}

func TestV151FreezeReasonClearingAndManualPortPinningAndSelfTestStaleClear(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })
	core.InvalidateProxyProtocolCache()

	// 1. P1 #8: stale freezeReason cleared on WatchdogHealthy even when c.frozen == false.
	adp := &gatewayTestAdapter{kernelWFP: false}
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", RawIP: "198.51.100.1", Protocol: core.ProtoHTTP}
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.1"}
		},
	}
	defer ctrl.Shutdown()

	ctrl.setWatchdogState(WatchdogFrozen, "首次受限区 HK 切断")
	ctrl.setWatchdogState(WatchdogFrozen, "第二次受限区 CN 切断")
	ctrl.mu.RLock()
	reasonAfterUpdate := ctrl.freezeReason
	ctrl.mu.RUnlock()
	if reasonAfterUpdate != "第二次受限区 CN 切断" {
		t.Fatalf("expected WatchdogFrozen reason to update, got %q", reasonAfterUpdate)
	}
	ctrl.setWatchdogState(WatchdogHealthy, "")
	ctrl.mu.RLock()
	reasonAfterHealthy := ctrl.freezeReason
	ctrl.mu.RUnlock()
	if reasonAfterHealthy != "" {
		t.Fatalf("expected WatchdogHealthy to clear freezeReason even when frozen==false, got %q", reasonAfterHealthy)
	}

	// 2. P2 #11: buildRoutePathSummary matches "物理网卡" for RouteDirectBypass.
	upCfg := core.DefaultConfig()
	upCfg.ChannelMode = core.ChannelUpstream
	upCfg.Upstream = core.UpstreamConfig{Host: "198.51.100.10", Port: 10001}
	gotBypass := buildRoutePathSummary(upCfg, core.ExitInfo{Reachable: true}, detectedLocalProxy{}, core.RelayHealthSnapshot{
		ActiveRouteSummary: "直连 (物理网卡)",
	}, 0, false, "")
	if gotBypass != "经物理网卡旁路直连专属 IP" {
		t.Fatalf("buildRoutePathSummary(物理网卡) = %q, want %q", gotBypass, "经物理网卡旁路直连专属 IP")
	}

	// 3. P2 #12: evaluateWatchdogProbe returns false when skipped during inSettling && !channelHealthy.
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	ctrl.nowFn = func() time.Time { return now }
	ctrl.enterSettling(now)
	strikes := 0
	if probed := ctrl.evaluateWatchdogProbe(context.Background(), upCfg, 17890, false, true, &strikes); probed {
		t.Fatal("expected evaluateWatchdogProbe to return probed=false during inSettling && !channelHealthy")
	}

	// 4. P1 #5: Manual port pinning must return ONLY pinned custom port (never append OS system proxy).
	echoAddr := startEchoTarget(t)
	echoTarget := "echo.example:443"
	sysProxyPort, sysHits := startMockHTTPConnectProxyRewrite(t, map[string]string{echoTarget: echoAddr})
	// Grab an unused closed port for manual pin.
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	adp.mu.Lock()
	adp.sysProxies = []OSProxyCandidate{{Host: "127.0.0.1", Port: sysProxyPort, Scheme: "http"}}
	adp.mu.Unlock()

	localCfg := core.DefaultConfig()
	localCfg.Enabled = true
	localCfg.ChannelMode = core.ChannelLocal
	localCfg.AutoPort = false
	localCfg.CustomPort = closedPort
	if err := core.SaveConfig(localCfg); err != nil {
		t.Fatal(err)
	}

	eps := ctrl.gatewaySysEndpoints()
	if len(eps) != 1 || eps[0].Port != closedPort {
		t.Fatalf("pinned manual port must return ONLY [127.0.0.1:%d], got %+v", closedPort, eps)
	}

	gwPort, err := ctrl.ensureRelayRunning(localCfg)
	if err != nil {
		t.Fatal(err)
	}
	_, code, _ := dialHTTPConnect(gwPort, echoTarget)
	if code == http.StatusOK || sysHits.Load() > 0 {
		t.Fatalf("pinned manual port :%d is closed; gateway MUST NOT fall back to OS sys proxy :%d (code=%d sysHits=%d)",
			closedPort, sysProxyPort, code, sysHits.Load())
	}

	// 5. P2 #20 & #15: RunSelfTest must clear stale LeakEnforcedByKernel & ExitProbeWarning.
	localCfg.AutoPort = true
	if err := core.SaveConfig(localCfg); err != nil {
		t.Fatal(err)
	}
	ctrl.forgetLocalProxies()
	_, _ = ctrl.ensureRelayRunning(localCfg)

	ctrl.mu.Lock()
	ctrl.lastSnapshot.LeakEnforcedByKernel = true
	ctrl.lastSnapshot.ExitProbeWarning = claudeSplitUnverifiedWarning
	ctrl.mu.Unlock()

	res := ctrl.RunSelfTest(context.Background())
	if !res.ProxyPassOK || !res.RouteConsistent {
		t.Fatalf("expected self test pass & RouteConsistent=true, got %+v", res)
	}
	snap := ctrl.LastSnapshot()
	if snap.LeakEnforcedByKernel {
		t.Fatal("expected RunSelfTest to reset stale LeakEnforcedByKernel=false when WFP is inactive")
	}
	if snap.ExitProbeWarning != "" {
		t.Fatalf("expected RunSelfTest to clear stale ExitProbeWarning when RouteConsistent=true, got %q", snap.ExitProbeWarning)
	}
}

func TestV151DarwinLaunchAgentPlistAndEphemeralPathSafety(t *testing.T) {
	// 1. Plist contains AbandonProcessGroup=true and safely XML-escapes special chars.
	trickyExe := `/Applications/Furci & "Friends" <v1>.app/Contents/MacOS/Furci`
	plist, err := renderDarwinLaunchAgentPlist(darwinLaunchAgentLabel, trickyExe)
	if err != nil {
		t.Fatalf("renderDarwinLaunchAgentPlist failed: %v", err)
	}
	if !strings.Contains(plist, "<key>AbandonProcessGroup</key>\n  <true/>") {
		t.Fatalf("LaunchAgent plist missing AbandonProcessGroup=true:\n%s", plist)
	}
	if !strings.Contains(plist, "Furci &amp; &#34;Friends&#34; &lt;v1&gt;.app") {
		t.Fatalf("LaunchAgent plist did not XML-escape executable path:\n%s", plist)
	}
	// Verify rendered XML parses cleanly.
	var parsed any
	if err := xml.Unmarshal([]byte(plist), &parsed); err != nil {
		t.Fatalf("rendered plist is not valid XML: %v\n%s", err, plist)
	}

	// 2. Ephemeral AppTranslocation and /Volumes paths are rejected when canonical app is missing.
	missingCanonical := filepath.Join(t.TempDir(), "Missing.app", "Contents", "MacOS", "Furci")
	for _, ephem := range []string{
		"/private/var/folders/xx/abc/T/AppTranslocation/1234-5678/d/Furci.app/Contents/MacOS/Furci",
		"/Volumes/Furci Installer/Furci.app/Contents/MacOS/Furci",
	} {
		if _, err := resolveDarwinAutoStartExe(ephem, missingCanonical); err == nil {
			t.Fatalf("expected error for ephemeral path %q when canonical app missing", ephem)
		}
	}

	// 3. When canonical app exists and is executable, ephemeral path resolves to canonical path.
	canonicalDir := filepath.Join(t.TempDir(), "Furci.app", "Contents", "MacOS")
	if err := os.MkdirAll(canonicalDir, 0o755); err != nil {
		t.Fatal(err)
	}
	canonicalExe := filepath.Join(canonicalDir, "Furci")
	if err := os.WriteFile(canonicalExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	got, err := resolveDarwinAutoStartExe(
		"/private/var/folders/xx/abc/T/AppTranslocation/1234-5678/d/Furci.app/Contents/MacOS/Furci",
		canonicalExe,
	)
	if err != nil || got != canonicalExe {
		t.Fatalf("expected fallback to canonicalExe %q, got %q err=%v", canonicalExe, got, err)
	}
}

func TestV151DarwinWatchRoutesImmediateSockaddrsFlush(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	events := make(chan string, 4)
	go consumeDarwinRouteStream(ctx, pr, 400*time.Millisecond, func(ev string) {
		events <- ev
	})

	// Send a single authentic macOS TUN default route block (CLONING flag, NO trailing blank line,
	// pipe stays OPEN — must flush IMMEDIATELY once the sockaddr values line arrives, well before 400ms!).
	start := time.Now()
	_, err := io.WriteString(pw, strings.Join([]string{
		"got message of size 192 on Mon Dec  7 13:00:00 2026",
		"RTM_ADD: Add Route: len 192, pid: 512, seq 1, errno 0, flags:<UP,DONE,CLONING,STATIC,GLOBAL>",
		"locks:  inits:",
		"sockaddrs: <DST,GATEWAY,NETMASK,IFP>",
		" default utun6 default utun6",
	}, "\n")+"\n")
	if err != nil {
		t.Fatal(err)
	}

	select {
	case ev := <-events:
		elapsed := time.Since(start)
		if elapsed > 200*time.Millisecond {
			t.Fatalf("expected immediate flush after sockaddrs values line (<200ms), took %v", elapsed)
		}
		if !strings.Contains(ev, "utun6") || !strings.Contains(ev, "CLONING") {
			t.Fatalf("flushed block missing expected route details: %q", ev)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("consumeDarwinRouteStream stalled instead of flushing immediately on sockaddrs:")
	}

	// Send an RTM_IFINFO block without sockaddrs and no blank line -> flushes cleanly via trailing timer.
	_, err = io.WriteString(pw, strings.Join([]string{
		"got message of size 184 on Mon Dec  7 13:00:01 2026",
		"RTM_IFINFO: iface status change: len 184, if# 14, flags:<UP,POINTTOPOINT,RUNNING,MULTICAST>",
	}, "\n")+"\n")
	if err != nil {
		t.Fatal(err)
	}

	select {
	case ev := <-events:
		if !strings.Contains(ev, "RTM_IFINFO") {
			t.Fatalf("expected RTM_IFINFO block, got %q", ev)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("consumeDarwinRouteStream stalled on trailing RTM_IFINFO message without blank line")
	}
}

func TestV151DarwinCLIShimQuotingUnclosedMarkerAndNodeManagerDiscovery(t *testing.T) {
	// 1. POSIX single-quote escaping protects $, backticks, spaces, and single quotes.
	quoted := shellSingleQuote(`/Users/a$USER/o'reilly/` + "`id`" + `/furci-core`)
	wantQuoted := `'/Users/a$USER/o'\''reilly/` + "`id`" + `/furci-core'`
	if quoted != wantQuoted {
		t.Fatalf("shellSingleQuote = %s, want %s", quoted, wantQuoted)
	}

	// 2. Unclosed `# >>> furci >>>` marker MUST NOT truncate the rest of user's .zshrc!
	unclosedRC := "# user header\nexport FOO=1\n# >>> furci >>>\nexport PATH=\"$HOME/.furci/bin:$PATH\"\nexport IMPORTANT_KEEP=yes\nalias ll='ls -la'\n"
	gotUnclosed, changed := stripFurciRCBlock(unclosedRC)
	if changed || gotUnclosed != unclosedRC {
		t.Fatalf("unclosed marker must not modify or truncate rc file: changed=%v got=%q", changed, gotUnclosed)
	}

	// 3. Properly closed marker removes ONLY the furci block.
	closedRC := "export FOO=1\n# >>> furci >>>\nexport PATH=\"$HOME/.furci/bin:$PATH\"\n# <<< furci <<<\nexport BAR=2\n"
	gotClosed, changed := stripFurciRCBlock(closedRC)
	if !changed || gotClosed != "export FOO=1\nexport BAR=2\n" {
		t.Fatalf("closed marker strip mismatch: changed=%v got=%q", changed, gotClosed)
	}

	// 4. FindRealClaudeCLI candidates include npm-global, volta, asdf, mise, and newest nvm/fnm first.
	fakeHome := t.TempDir()
	for _, rel := range []string{
		".nvm/versions/node/v20.18.0/bin/claude",
		".nvm/versions/node/v22.2.0/bin/claude",
		".nvm/versions/node/v22.14.0/bin/claude",
		".local/share/fnm/node-versions/v18.19.0/installation/bin/claude",
		".local/share/fnm/node-versions/v22.11.0/installation/bin/claude",
	} {
		p := filepath.Join(fakeHome, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	cands := darwinClaudeCLICandidates("", fakeHome, filepath.Join(fakeHome, ".furci", "bin"))
	for _, mustInclude := range []string{
		filepath.Join(fakeHome, ".npm-global", "bin", "claude"),
		filepath.Join(fakeHome, ".volta", "bin", "claude"),
		filepath.Join(fakeHome, ".asdf", "shims", "claude"),
		filepath.Join(fakeHome, ".local", "share", "mise", "shims", "claude"),
	} {
		if !slices.Contains(cands, mustInclude) {
			t.Fatalf("darwinClaudeCLICandidates missing %q", mustInclude)
		}
	}

	idx2214 := slices.Index(cands, filepath.Join(fakeHome, ".nvm", "versions", "node", "v22.14.0", "bin", "claude"))
	idx2202 := slices.Index(cands, filepath.Join(fakeHome, ".nvm", "versions", "node", "v22.2.0", "bin", "claude"))
	idx2018 := slices.Index(cands, filepath.Join(fakeHome, ".nvm", "versions", "node", "v20.18.0", "bin", "claude"))
	if idx2214 < 0 || idx2202 < 0 || idx2018 < 0 || !(idx2214 < idx2202 && idx2202 < idx2018) {
		t.Fatalf("expected nvm candidates ordered newest semver first (v22.14.0 < v22.2.0 < v20.18.0), got indices %d, %d, %d",
			idx2214, idx2202, idx2018)
	}
	idxFnm22 := slices.Index(cands, filepath.Join(fakeHome, ".local", "share", "fnm", "node-versions", "v22.11.0", "installation", "bin", "claude"))
	idxFnm18 := slices.Index(cands, filepath.Join(fakeHome, ".local", "share", "fnm", "node-versions", "v18.19.0", "installation", "bin", "claude"))
	if idxFnm22 < 0 || idxFnm18 < 0 || !(idxFnm22 < idxFnm18) {
		t.Fatalf("expected fnm candidates ordered newest semver first, got indices %d, %d", idxFnm22, idxFnm18)
	}
}

func TestV151DarwinClaudePIDStrictMatchingAndMainOnlyTerminationAndLaunchGuard(t *testing.T) {
	ps := strings.Join([]string{
		"1001 1 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:7890",
		"1002 1001 /Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer) --type=renderer",
		"2001 1 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891",
		"2002 2001 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=utility",
		"3001 1 vim /Applications/Claude.app/Contents/Info.plist",
		"3002 1 /usr/bin/vim /Applications/Claude.app/Contents/MacOS/Claude",
		"3003 1 /bin/zsh -c \"rg /Claude.app/Contents/ /tmp\"",
	}, "\n")

	// 1. Strict executable matching excludes vim/zsh/rg lines mentioning /Claude.app/Contents/.
	allClaude := parseDarwinClaudeDesktopPIDs(ps, 9999, "")
	// Note: parseDarwinClaudeDesktopPIDs parses `pid command` (where line[len(fields[0]):] starts with ppid if 3 cols;
	// test with standard `ps -ax -o pid=,command=` 2-column output).
	ps2Col := strings.Join([]string{
		"1001 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:7890",
		"1002 /Applications/Claude.app/Contents/Frameworks/Claude Helper (Renderer).app/Contents/MacOS/Claude Helper (Renderer) --type=renderer",
		"2001 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891",
		"3001 vim /Applications/Claude.app/Contents/Info.plist",
		"3002 /usr/bin/vim /Applications/Claude.app/Contents/MacOS/Claude",
		"3003 /bin/zsh -c \"rg /Claude.app/Contents/ /tmp\"",
	}, "\n")
	allClaude = parseDarwinClaudeDesktopPIDs(ps2Col, 9999, "")
	if !slices.Equal(allClaude, []int{1001, 1002, 2001}) {
		t.Fatalf("parseDarwinClaudeDesktopPIDs = %v, want [1001 1002 2001] (must reject vim/zsh)", allClaude)
	}

	// 2. TerminateMainClaudeDesktop terminates ONLY main tree [1001 1002], leaving isolated [2001 2002] untouched!
	var killed []int
	mainAlive := true
	d := &darwinAdapter{
		psOutputFn: func() (string, error) {
			if mainAlive {
				return ps, nil
			}
			return strings.Join([]string{
				"2001 1 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891",
				"2002 2001 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=utility",
			}, "\n"), nil
		},
		killPIDsFn: func(pids []int) {
			killed = append(killed, pids...)
			mainAlive = false
		},
	}
	if !d.TerminateMainClaudeDesktop("/Applications/Claude.app", 17890, "http://127.0.0.1:17890") {
		t.Fatal("expected TerminateMainClaudeDesktop to succeed")
	}
	if !slices.Equal(killed, []int{1001, 1002}) {
		t.Fatalf("expected only main tree [1001 1002] terminated (preserving isolated 2001/2002), got %v", killed)
	}

	// 3. launchClaudeDesktop aborts with an explicit error if main unprotected process refused to exit.
	openCalled := false
	dStubborn := &darwinAdapter{
		launchWaitBudget: 80 * time.Millisecond,
		psOutputFn: func() (string, error) {
			return "4001 1 /Applications/Claude.app/Contents/MacOS/Claude", nil
		},
		killPIDsFn: func([]int) {}, // simulate process surviving termination
		openCmdFn: func([]string) ([]byte, error) {
			openCalled = true
			return nil, nil
		},
	}
	err := dStubborn.LaunchClaudeDesktopSafe("/Applications/Claude.app", 17890, "http://127.0.0.1:17890", "", false)
	if err == nil || openCalled {
		t.Fatalf("expected explicit error and NO open call when unprotected main process refuses to exit: err=%v openCalled=%v", err, openCalled)
	}

	// 4. launchClaudeDesktop readiness check must verify MainRunning (NOT false-positive when only isolated profile runs).
	dIsoOnly := &darwinAdapter{
		launchWaitBudget: 80 * time.Millisecond,
		psOutputFn: func() (string, error) {
			return "2001 1 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891", nil
		},
		openCmdFn: func([]string) ([]byte, error) { return nil, nil },
	}
	err = dIsoOnly.LaunchClaudeDesktopSafe("/Applications/Claude.app", 17890, "http://127.0.0.1:17890", "", false)
	if err == nil || !strings.Contains(err.Error(), "未能启动") {
		t.Fatalf("expected launch failure when only isolated profile runs and main never starts, got %v", err)
	}
}

type ideExecMockAdapter struct {
	gatewayTestAdapter
	ideExecCalls   int
	lastIDEProto   core.ProxyProtocol
	passthroughCnt int
	lastPassBin    string
	findCLIPath    string
}

func (m *ideExecMockAdapter) FindRealClaudeCLI(string) string {
	if m.findCLIPath != "" {
		return m.findCLIPath
	}
	return m.gatewayTestAdapter.FindRealClaudeCLI("")
}

func (m *ideExecMockAdapter) ExecProtectedClaudeIDEWithProto(_ string, _ []string, proxyPort int, proto core.ProxyProtocol, _ string, _ bool, _ bool) int {
	m.ideExecCalls++
	m.lastExecPort = proxyPort
	m.lastIDEProto = proto
	return 0
}

func (m *ideExecMockAdapter) ExecPassthroughClaudeIDE(realClaude string, _ []string) int {
	m.passthroughCnt++
	m.lastPassBin = realClaude
	return 0
}

func TestV151RunIDEWrapperUsesOptionalIDEExecutor(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origCommon := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	t.Cleanup(func() { core.CommonProxyPorts = origCommon })

	httpPort, _ := startMockHTTPConnectProxy(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = httpPort
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	origProbe := cliProbeExitFn
	cliProbeExitFn = func(_ context.Context, _ int) core.ExitInfo {
		return core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", Protocol: core.ProtoHTTP}
	}
	t.Cleanup(func() { cliProbeExitFn = origProbe })

	adp := &ideExecMockAdapter{}
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{}
		},
	}
	defer ctrl.Shutdown()

	// It gets a gateway in front of the proxy, as the app is not running.
	rc := ctrl.RunIDEWrapper([]string{"/usr/local/bin/claude", "--stdio"})
	if rc != 0 || adp.ideExecCalls != 1 || adp.lastExecPort == httpPort || adp.lastIDEProto != core.ProtoHTTP {
		t.Fatalf("expected RunIDEWrapper to dispatch to ExecProtectedClaudeIDEWithProto: rc=%d calls=%d port=%d proto=%q",
			rc, adp.ideExecCalls, adp.lastExecPort, adp.lastIDEProto)
	}

	// P2 #3: When protection is OFF, RunIDEWrapper dispatches to optional idePassthroughExecutor.
	cfg.Enabled = false
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	rcPass := ctrl.RunIDEWrapper([]string{"/usr/local/bin/claude", "--stdio"})
	if rcPass != 0 || adp.passthroughCnt != 1 || adp.lastPassBin != "/usr/local/bin/claude" {
		t.Fatalf("expected RunIDEWrapper passthrough via ExecPassthroughClaudeIDE: rc=%d cnt=%d bin=%q",
			rcPass, adp.passthroughCnt, adp.lastPassBin)
	}
}

func TestV151SelfExecForkBombGuard(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Also test a symlink pointing to our own executable.
	symlinkSelf := filepath.Join(t.TempDir(), "claude-self-link")
	if err := os.Symlink(selfExe, symlinkSelf); err != nil {
		t.Fatal(err)
	}

	adp := &ideExecMockAdapter{findCLIPath: symlinkSelf}
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       selfExe,
		profileRelays: make(map[string]*core.RelayServer),
	}
	defer ctrl.Shutdown()

	if rc := ctrl.RunCLIShim([]string{"--version"}); rc == 0 {
		t.Fatalf("expected RunCLIShim to reject self-exec symlink, got exit code %d", rc)
	}
	if rc := ctrl.RunIDEWrapper([]string{selfExe, "--stdio"}); rc == 0 {
		t.Fatalf("expected RunIDEWrapper to reject direct self-exec, got exit code %d", rc)
	}
	if rc := ctrl.RunIDEWrapper([]string{symlinkSelf, "--stdio"}); rc == 0 {
		t.Fatalf("expected RunIDEWrapper to reject symlink self-exec, got exit code %d", rc)
	}
	if adp.execCalls != 0 || adp.ideExecCalls != 0 || adp.passthroughCnt != 0 {
		t.Fatalf("self-exec guard must block before invoking any exec hook: exec=%d ide=%d pass=%d",
			adp.execCalls, adp.ideExecCalls, adp.passthroughCnt)
	}
}

func TestV151DarwinSignalForwardingTTYPolicyAndPosixExitCode(t *testing.T) {
	// P1 #9: Suppress SIGINT forwarding ONLY on TTY; forward SIGINT on non-TTY/IDE pipes.
	if shouldForwardDarwinChildSignal(syscall.SIGINT, true) {
		t.Fatal("expected SIGINT NOT forwarded when stdin is a real TTY")
	}
	if !shouldForwardDarwinChildSignal(syscall.SIGINT, false) {
		t.Fatal("expected SIGINT forwarded when stdin is non-TTY (IDE/pipe mode)")
	}
	if !shouldForwardDarwinChildSignal(syscall.SIGTERM, true) || !shouldForwardDarwinChildSignal(syscall.SIGHUP, true) {
		t.Fatal("expected SIGTERM/SIGHUP always forwarded")
	}

	// P2 #5: Child killed by signal must return POSIX 128 + signal number (e.g. 143 for SIGTERM).
	cmd := exec.Command("/bin/sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		_ = cmd.Process.Kill()
		t.Fatal(err)
	}
	err := cmd.Wait()
	if got := darwinWaitExitCode(err); got != 128+int(syscall.SIGTERM) {
		t.Fatalf("darwinWaitExitCode(SIGTERM) = %d, want %d", got, 128+int(syscall.SIGTERM))
	}
}

func TestV151DarwinWatchRoutesPipeCancelNoRace(t *testing.T) {
	d := &darwinAdapter{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.watchRoutes(ctx, func() {})
	}()
	time.Sleep(80 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("watchRoutes did not exit promptly after context cancellation")
	}
}
