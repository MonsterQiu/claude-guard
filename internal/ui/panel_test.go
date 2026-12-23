package uiapp

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"furci/internal/core"
)

func sampleSnapshot() core.StatusSnapshot {
	return core.StatusSnapshot{
		Version: core.Version, Platform: "darwin", Enabled: true, WatchdogActive: true,
		ProxyPort: 7890, ProxyPortOpen: true, ProxyProtocol: "mixed", AutoPort: true,
		TunInterface: "utun5", TunActive: true, ExitReachable: true, ExitIP: "198.51.100.24", ExitIPMasked: "198.51.*.*",
		ExitCountry: "US", ExitCountryName: "美国", ExitNodeType: "isp", ExitNodeLabel: "ISP 住宅",
		ExitLatencyMs: 128, TimezoneMode: core.TimezoneAuto, EffectiveTimezone: "America/Los_Angeles",
		LocaleAlign: true, GuardDesktopLaunch: true, ProtectIDEExtensions: true, FastTerminalLaunch: true, AllowClaudeOnly: true,
		TodayTrafficBytes: 12_400_000, TotalTrafficBytes: 420_000_000, BlockedDomainCount: 5,
		ProtectedIDEs: []string{"Cursor", "VS Code"}, StatusNote: "出口地区受支持",
		ClaudeCLIPath: "/usr/local/bin/claude", ClaudeAppPath: "/Applications/Claude.app",
		ClaudeAppInstalled: true, ClaudeAppRunning: true, UpdatedAt: "19:18:00",
	}
}

// TestRenderEveryPage builds and paints every page (including Profiles, Bundled/Expiry states, Purity & Modals)
// in both appearances and several protection states, catching layout panics and nil dereferences.
func TestRenderEveryPage(t *testing.T) {
	on := sampleSnapshot()
	off := on
	off.Enabled, off.ProxyPortOpen, off.ExitReachable = false, false, false
	blocked := on
	blocked.ProxyPortOpen, blocked.ExitReachable, blocked.TunActive = false, false, false
	frozen := on
	frozen.ClaudeAppFrozen = true
	socks := on
	socks.ProxyProtocol = "socks5"
	socks.Platform = "windows"
	socks.ElevationAvailable = true // the Windows elevation + task rows
	socks.KernelAutoTask = true
	upstream := on
	upstream.ChannelMode = core.ChannelUpstream
	upstream.UpstreamConfigured = true
	upstream.UpstreamSummary = "美西原生独享 · 预置加密节点"
	upstream.BackupConfigured = true
	upstream.PoolCount = 3
	upstream.UpdateURL = "https://updates.furci.example/latest.json"
	upstream.UpdateAvailableVersion = "1.5.0"
	upstream.ExpiresAt = "2026-12-01"
	upstream.DaysRemaining = 2
	upstream.ExpiryStatus = core.ExpiryStatusSoon
	upstream.SubscriptionURL = "https://sub.isp.example/v1/token"
	upstream.RelayActive, upstream.RelayPort, upstream.LocalChainPort = true, 17890, 7890

	expired := upstream
	expired.ExpiresAt = "2026-10-01"
	expired.DaysRemaining = -12
	expired.ExpiryStatus = core.ExpiryStatusExpired
	expired.UsingBackupIP = true

	// The page header's update button: downloading, then ready.
	downloading := upstream
	downloading.UpdateBusy, downloading.UpdateStatus = true, "正在下载 v1.5.0…"
	ready := upstream
	ready.UpdateAvailableVersion, ready.UpdateReadyVersion = "", "1.5.0"
	ready.UpdateNotes = "· 修复：FlClash 连不上节点时自动改走直连"
	ready.UpdateStatus = "已下载并通过签名校验，重启后生效"

	sampleProfiles := []core.AccountProfile{
		{
			ID:           "prof-main01",
			Name:         "主力账号",
			ChannelMode:  core.ProfileChannelUpstream,
			Upstream:     core.UpstreamConfig{Host: "us-west.isp.example", Port: 10002, Label: "美西独享", Bundled: true},
			TimezoneMode: "America/Los_Angeles",
			CreatedAt:    "2026-11-20 10:00",
			LastUsedAt:   "2026-11-29 19:00",
		},
		{
			ID:           "prof-work02",
			Name:         "工作账号",
			ChannelMode:  core.ProfileChannelDefault,
			TimezoneMode: core.TimezoneAuto,
			CreatedAt:    "2026-11-25 14:00",
		},
	}

	purityNative := &core.PurityResult{
		Checked:      true,
		Score:        96,
		Grade:        core.PurityGradeNative,
		IsNative:     true,
		NativeDetail: "双源地理库一致 (US)",
		ASNType:      "isp",
		LatencyMs:    118,
		JitterMs:     8,
		Summary:      "原生住宅 · 优 (96/100)",
	}
	purityHosting := &core.PurityResult{
		Checked:      true,
		Score:        58,
		Grade:        core.PurityGradeHosting,
		IsNative:     false,
		NativeDetail: "数据中心 ASN",
		ASNType:      "hosting",
		LatencyMs:    180,
		JitterMs:     45,
		Summary:      "公共机房 · 一般 (58/100)",
	}

	tests := []*core.SelfTestResult{
		nil,
		{
			DirectLeakBlocked: true, DirectVerified: true, IPv6LeakBlocked: true, IPv6Verified: true,
			ProxyPassOK: true, RouteConsistent: true,
			DirectDetail: "ok", IPv6Detail: "ok", ProxyDetail: "ok", RouteDetail: "ok",
			Purity: purityNative,
		},
		{
			DirectVerified: false, IPv6Verified: false, ProxyPassOK: true, RouteConsistent: true,
			DirectDetail: "未验证", IPv6Detail: "未验证", ProxyDetail: "ok", RouteDetail: "ok",
			Purity: purityHosting,
		},
		{
			DirectVerified: true, DirectLeakBlocked: false, ExitRestricted: true, RouteConsistent: false,
			DirectDetail: "leak", ProxyDetail: "受限", RouteDetail: "mismatch",
		},
	}
	events := [][3]string{{"19:12:04", "ok", "已开启"}, {"19:14:37", "warn", "断开"}, {"19:16:02", "err", "失败"}}

	render := func(pv Preview) {
		t.Helper()
		pv.Feedback, pv.Tone, pv.Events = "状态", 2, events
		if b := RenderPreview(pv).Bounds(); b.Dx() != PanelWidth*2 || b.Dy() != PanelHeight*2 {
			t.Fatalf("%s: unexpected size %v", pv.Page, b)
		}
	}
	for _, page := range []string{pageOverview, pageNetwork, pageProfiles, pageGuard, pageDiag, pageSystem} {
		for _, snap := range []core.StatusSnapshot{on, off, blocked, frozen, socks, upstream, expired, downloading, ready} {
			for _, dark := range []bool{false, true} {
				render(Preview{Snap: snap, Page: page, Dark: dark, Profiles: sampleProfiles})
			}
		}
	}
	for _, dark := range []bool{false, true} {
		render(Preview{Snap: upstream, Page: pageProfiles, Dark: dark, Profiles: nil})
		render(Preview{Snap: upstream, Page: pageProfiles, Dark: dark, Profiles: sampleProfiles, OpenProfileModal: true})
		render(Preview{Snap: upstream, Page: pageNetwork, Dark: dark, OpenUpstreamModal: true, BundledUpstream: false})
		render(Preview{Snap: upstream, Page: pageNetwork, Dark: dark, OpenUpstreamModal: true, BundledUpstream: true, AdvancedOpen: true})
		render(Preview{Snap: upstream, Page: pageOverview, Dark: dark, ConfirmRestartClaude: true})
	}
	for _, test := range tests {
		for _, dark := range []bool{false, true} {
			render(Preview{Snap: upstream, Page: pageDiag, Dark: dark, Test: test, History: []core.SelfTestRecord{
				{Time: "2026-12-01 10:00", Passed: 5, Total: 5, Worst: "ok", Country: "US", LatencyMs: 118, PurityScore: 96},
				{Time: "bad", Passed: 3, Total: 5, Worst: "bad"},
			}})
		}
	}
	for _, snap := range []core.StatusSnapshot{on, off, socks} {
		render(Preview{Snap: snap, Page: pageNetwork, PortMode: 1})
	}

	// Verify minimum window bounds (720x520) across all pages, dark/light themes, and expanded modals.
	renderMin := func(pv Preview) {
		t.Helper()
		pv.Width, pv.Height = minPanelWidth, minPanelHeight
		pv.Feedback, pv.Tone, pv.Events = "节点池择优完成", 1, events
		if b := RenderPreview(pv).Bounds(); b.Dx() != minPanelWidth*2 || b.Dy() != minPanelHeight*2 {
			t.Fatalf("%s min-window: unexpected size %v", pv.Page, b)
		}
	}
	for _, dark := range []bool{false, true} {
		for _, page := range []string{pageOverview, pageNetwork, pageProfiles, pageGuard, pageDiag, pageSystem} {
			renderMin(Preview{Snap: upstream, Page: page, Dark: dark, Profiles: sampleProfiles})
			renderMin(Preview{Snap: socks, Page: page, Dark: dark, Profiles: sampleProfiles})
			renderMin(Preview{Snap: ready, Page: page, Dark: dark, Profiles: sampleProfiles})
		}
		renderMin(Preview{
			Snap:              upstream,
			Page:              pageNetwork,
			Dark:              dark,
			OpenUpstreamModal: true,
			BundledUpstream:   true,
			AdvancedOpen:      true,
			PoolDraftLines:    "us-west-1.isp.example:10002 # 美西1\nus-west-2.isp.example:10002 # 美西2",
		})
		renderMin(Preview{Snap: upstream, Page: pageProfiles, Dark: dark, Profiles: sampleProfiles, OpenProfileModal: true})
	}
}

// A newer release shows in the page header (headerUpdateButton); the System
// page's line names it, since the header acts on it.
func TestUpdateButtonAndSummary(t *testing.T) {
	cases := []struct {
		name       string
		snap       core.StatusSnapshot
		label      string
		actionable bool
		summary    string
	}{
		{"none", core.StatusSnapshot{UpdateStatus: "已是最新版本（12-02 09:30 检查）"},
			"", false, "已是最新版本（12-02 09:30 检查）"},
		{"available", core.StatusSnapshot{UpdateAvailableVersion: "1.5.0", UpdateStatus: "已通过签名校验（12-02 09:30 检查）"},
			"更新到 v1.5.0", true, "新版本 v1.5.0 · 已通过签名校验（12-02 09:30 检查）"},
		{"downloading", core.StatusSnapshot{UpdateAvailableVersion: "1.5.0", UpdateBusy: true, UpdateStatus: "正在下载 v1.5.0…"},
			"正在下载 v1.5.0…", false, "正在下载 v1.5.0…"},
		{"checking", core.StatusSnapshot{UpdateAvailableVersion: "1.5.0", UpdateBusy: true, UpdateStatus: "正在检查更新…"},
			"正在检查更新…", false, "新版本 v1.5.0 · 正在检查更新…"},
		{"download failed", core.StatusSnapshot{UpdateAvailableVersion: "1.5.0", UpdateStatus: "更新下载失败：timeout"},
			"更新到 v1.5.0", true, "新版本 v1.5.0 · 更新下载失败：timeout"},
		{"ready", core.StatusSnapshot{UpdateReadyVersion: "1.5.0", UpdateStatus: "已下载并通过签名校验，重启后生效"},
			"重启并更新 v1.5.0", true, "新版本 v1.5.0 · 已下载并通过签名校验，重启后生效"},
	}
	for _, tc := range cases {
		d := &DesktopUI{snap: tc.snap}
		if label, actionable := d.updateButtonLabel(); label != tc.label || actionable != tc.actionable {
			t.Errorf("%s: button %q actionable=%v, want %q actionable=%v", tc.name, label, actionable, tc.label, tc.actionable)
		}
		if got := d.updateSummary(); got != tc.summary {
			t.Errorf("%s: summary %q, want %q", tc.name, got, tc.summary)
		}
	}
}

func TestBundledUpstreamDraftNeverExposesCredentials(t *testing.T) {
	var nonce [8]byte
	_, _ = rand.Read(nonce[:])
	dynCred := hex.EncodeToString(nonce[:])

	cfg := core.DefaultConfig()
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoSOCKS5,
		Host:     "us-west.isp.example",
		Port:     10002,
		Username: "u-" + dynCred[:6],
		Password: dynCred,
		Label:    "美西原生独享",
		Bundled:  true,
	}
	cfg.UpstreamPool = []core.UpstreamConfig{
		cfg.Upstream,
		{
			Protocol: core.UpstreamProtoSOCKS5,
			Host:     "us-west-bak.isp.example",
			Port:     10003,
			Username: "u2-" + dynCred[:6],
			Password: "pw-" + dynCred,
			Label:    "美西原生备选",
			Bundled:  true,
		},
	}
	d := &DesktopUI{}
	d.loadUpstreamDraft(cfg)
	if !d.upBundled {
		t.Fatal("expected upBundled=true")
	}
	if d.upHost != "" || d.upPort != "" || d.upUser != "" || d.upPass != "" || d.upPoolLines != "" {
		t.Fatalf("bundled upstream/pool must never pre-fill raw host/port/user/pass, got host=%q port=%q user=%q pass=%q pool=%q",
			d.upHost, d.upPort, d.upUser, d.upPass, d.upPoolLines)
	}
	if !d.upPoolConfigured || d.upPoolCount != 2 {
		t.Fatalf("expected upPoolConfigured=true upPoolCount=2, got %v / %d", d.upPoolConfigured, d.upPoolCount)
	}
	if d.upLabel != "美西原生独享" {
		t.Fatalf("expected label preserved, got %q", d.upLabel)
	}
}

func TestEventLogRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)

	d := &DesktopUI{}
	d.logEvent(toneGood, "已开启防直连保护")
	d.logEvent(toneBad, "多行\n消息\t带制表符")

	loaded := loadEventLog()
	if len(loaded) != 2 {
		t.Fatalf("expected 2 events, got %d", len(loaded))
	}
	if loaded[0].tone != toneGood || loaded[0].text != "已开启防直连保护" {
		t.Fatalf("unexpected first event %+v", loaded[0])
	}
	if loaded[1].tone != toneBad || strings.ContainsAny(loaded[1].text, "\n\t") {
		t.Fatalf("unexpected second event %+v", loaded[1])
	}
}

func TestEventLogDoesNotRecreateHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "gone")
	t.Setenv("FURCI_HOME", home)

	(&DesktopUI{}).logEvent(toneNeutral, "已还原全部终端配置并清除本地数据")
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("logging after uninstall must not recreate %s", home)
	}
}

func TestEventLogTrims(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	line := strings.Repeat("x", 1000) + "\n"
	if err := os.WriteFile(eventLogPath(), []byte(strings.Repeat("2026-11-28 19:18:00\tOK\t"+line, 300)), 0o600); err != nil {
		t.Fatal(err)
	}
	(&DesktopUI{}).logEvent(toneGood, "trigger trim")
	if st, err := os.Stat(eventLogPath()); err != nil || st.Size() > eventLogMax {
		t.Fatalf("log not trimmed: %v %v", st.Size(), err)
	}
	if got := loadEventLog(); len(got) == 0 || got[len(got)-1].text != "trigger trim" {
		t.Fatal("newest event lost after trimming")
	}
}

func TestCheckItemsVerdicts(t *testing.T) {
	verdicts := func(res *core.SelfTestResult) map[string]tone {
		d := &DesktopUI{lastTest: res}
		got := map[string]tone{}
		for _, it := range d.checkItems() {
			got[it.name] = it.tone
		}
		return got
	}

	if items := (&DesktopUI{}).checkItems(); items != nil {
		t.Fatalf("no test run must list no checks, got %v", items)
	}

	pass := verdicts(&core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true, IPv6Verified: true, IPv6LeakBlocked: true,
		ProxyPassOK: true, RouteConsistent: true,
		DirectDetail: "ok", IPv6Detail: "ok", ProxyDetail: "ok", RouteDetail: "ok",
		Purity: &core.PurityResult{Checked: true, Score: 96, Grade: core.PurityGradeNative},
	})
	if len(pass) != 5 {
		t.Fatalf("expected 5 checks, got %v", pass)
	}
	for name, tn := range pass {
		if tn != toneGood {
			t.Fatalf("%s: expected pass, got %v", name, tn)
		}
	}

	// macOS: the kernel stops only the Claude in a terminal, and the report says so.
	mac := &DesktopUI{snap: core.StatusSnapshot{Platform: "darwin"}, lastTest: &core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true, IPv6Verified: true, IPv6LeakBlocked: true, ProxyPassOK: true, RouteConsistent: true,
		DirectDetail: "ok", IPv6Detail: "ok", ProxyDetail: "ok", RouteDetail: "ok", DesktopDetail: "why",
	}}
	for covered, want := range map[bool]struct {
		row    checkItem
		tone   tone
		report string
	}{
		false: {checkItem{name: "Claude 桌面端", result: "更新时会直连", detail: "why", tone: toneWarn}, toneWarn, "桌面端更新时会直连"},
		true:  {checkItem{name: "Claude 桌面端", result: "更新也走代理", detail: "why", tone: toneGood}, toneGood, "自检通过，终端的直连已阻断"},
	} {
		mac.lastTest.DesktopCovered = covered
		items := mac.checkItems()
		if items[0].name != "IPv4 直连阻断（终端）" || items[1].name != "IPv6 直连阻断（终端）" || items[2] != want.row {
			t.Errorf("covered: %v, the checks are %+v", covered, items[:3])
		}
		if tn, text := mac.selfTestReport(*mac.lastTest); tn != want.tone || !strings.Contains(text, want.report) {
			t.Errorf("covered: %v, reported as %v %q", covered, tn, text)
		}
	}

	// Unverified drills warn, never pass; a leak fails; an inconsistent route fails.
	mixed := verdicts(&core.SelfTestResult{
		DirectVerified: false, IPv6Verified: true, IPv6LeakBlocked: false,
		ProxyPassOK: false, ExitRestricted: true, RouteConsistent: false,
		DirectDetail: "未验证", IPv6Detail: "leak", ProxyDetail: "受限", RouteDetail: "mismatch",
	})
	want := map[string]tone{
		"IPv4 直连阻断": toneWarn, "IPv6 直连阻断": toneBad, "代理出口": toneBad,
		"分流一致性": toneBad, "IP 纯净度": toneWarn,
	}
	for name, tn := range want {
		if mixed[name] != tn {
			t.Fatalf("%s: expected %v, got %v (all: %v)", name, tn, mixed[name], mixed)
		}
	}

	// Detected risk flags on an otherwise high-scoring node surface as toneWarn on Diagnostics.
	riskWarn := verdicts(&core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true, IPv6Verified: true, IPv6LeakBlocked: true,
		ProxyPassOK: true, RouteConsistent: true,
		DirectDetail: "ok", IPv6Detail: "ok", ProxyDetail: "ok", RouteDetail: "ok",
		Purity: &core.PurityResult{
			Checked:      true,
			Score:        78,
			Grade:        core.PurityGradeNative,
			NativeDetail: "家庭住宅 IP · 检测到风险标记：代理",
			RiskFlags:    []string{"代理"},
		},
	})
	if riskWarn["IP 纯净度"] != toneWarn {
		t.Fatalf("expected risk-flagged purity to warn, got %v", riskWarn["IP 纯净度"])
	}
}

func TestFullExitIPDisplayInTilesAndTray(t *testing.T) {
	snap := sampleSnapshot()
	snap.ExitIP = "198.51.100.127"
	snap.ExitIPMasked = "198.51.*.*"
	d := &DesktopUI{snap: snap}

	val, capStr, tn := d.exitTile()
	if val != "美国" || tn != toneGood || !strings.Contains(capStr, "198.51.100.127") || strings.Contains(capStr, "*.*") {
		t.Fatalf("exitTile must show full unmasked IP, got val=%q cap=%q tn=%v", val, capStr, tn)
	}
	if got := d.trayStatusLine(); got != "Furci：保护中 · 美国 (198.51.100.127)" {
		t.Fatalf("unexpected trayStatusLine: %q", got)
	}

	d.snap.ChannelMode = core.ChannelUpstream
	if got := d.trayStatusLine(); got != "Furci：专属IP · 美国 (198.51.100.127)" {
		t.Fatalf("unexpected upstream trayStatusLine: %q", got)
	}

	// Fallback to ExitIPMasked only when ExitIP is empty
	d.snap.ExitIP = ""
	if got := d.trayStatusLine(); got != "Furci：专属IP · 美国 (198.51.*.*)" {
		t.Fatalf("expected fallback to ExitIPMasked when ExitIP empty, got %q", got)
	}
}

func TestOnboardingShowsOnlyBeforeSetup(t *testing.T) {
	fresh := sampleSnapshot()
	fresh.Enabled, fresh.UpstreamConfigured = false, false
	cases := []struct {
		name string
		edit func(*core.StatusSnapshot)
		done bool
		want bool
	}{
		{"fresh install", func(*core.StatusSnapshot) {}, false, true},
		{"node configured", func(s *core.StatusSnapshot) { s.UpstreamConfigured = true }, false, false},
		{"protection on", func(s *core.StatusSnapshot) { s.Enabled = true }, false, false},
		{"finished before", func(s *core.StatusSnapshot) { s.OnboardingDone = true }, false, false},
		{"skipped in this run", func(*core.StatusSnapshot) {}, true, false},
	}
	for _, tc := range cases {
		snap := fresh
		tc.edit(&snap)
		d := &DesktopUI{snap: snap, obDone: tc.done}
		if got := d.showOnboarding(); got != tc.want {
			t.Errorf("%s: showOnboarding() = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestReadableProxyRouteDiagAndWatchdogStates(t *testing.T) {
	// Readable proxy name & route path in channelTile, trayStatusLine, primarySubtitle.
	snap := sampleSnapshot()
	snap.ProxyAppName = "Clash Verge"
	snap.RoutePathSummary = "经 Clash Verge (:7897) 转发"
	d := &DesktopUI{snap: snap}

	val, capStr, tn := d.channelTile()
	if val != "Clash Verge" || capStr != "经 Clash Verge (:7897) 转发" || tn != toneGood {
		t.Fatalf("unexpected local channelTile: val=%q cap=%q tn=%v", val, capStr, tn)
	}
	if got := d.trayStatusLine(); !strings.Contains(got, "Clash Verge") || !strings.Contains(got, "198.51.100.24") {
		t.Fatalf("expected ProxyAppName in trayStatusLine, got %q", got)
	}
	if sub := d.primarySubtitle(); sub != "当前路径：经 Clash Verge (:7897) 转发" {
		t.Fatalf("unexpected primarySubtitle: %q", sub)
	}

	// Upstream mode with ProxyAppName fallback when RoutePathSummary empty.
	upSnap := sampleSnapshot()
	upSnap.ChannelMode = core.ChannelUpstream
	upSnap.UpstreamConfigured = true
	upSnap.RelayActive = true
	upSnap.LocalChainPort = 7890
	upSnap.ProxyAppName = "Shadowrocket"
	dUp := &DesktopUI{snap: upSnap}
	val, capStr, tn = dUp.channelTile()
	if val != "专属 IP" || capStr != "借道 Shadowrocket (:7890)" || tn != toneGood {
		t.Fatalf("unexpected upstream channelTile: val=%q cap=%q tn=%v", val, capStr, tn)
	}

	// Watchdog states: settling / degraded / frozen.
	wsCases := []struct {
		state     string
		wantTone  tone
		wantTitle string
		wantBadge string
	}{
		{"settling", toneWarn, "网络切换过渡中", "网络切换过渡中"},
		{"degraded", toneWarn, "通道暂不可用 · 网关已暂停新连", "通道暂不可用 · 网关已暂停新连"},
		{"frozen", toneBad, "已急停暂停 Claude", "已急停暂停 Claude"},
	}
	for _, tc := range wsCases {
		s := sampleSnapshot()
		s.WatchdogState = tc.state
		du := &DesktopUI{snap: s}
		gotTone, _, gotTitle := du.statusTone()
		if gotTone != tc.wantTone || gotTitle != tc.wantTitle {
			t.Errorf("WatchdogState=%q statusTone=(%v, %q), want (%v, %q)", tc.state, gotTone, gotTitle, tc.wantTone, tc.wantTitle)
		}
		bTone, bText := du.watchdogBadge()
		if bTone != tc.wantTone || bText != tc.wantBadge {
			t.Errorf("WatchdogState=%q watchdogBadge=(%v, %q), want (%v, %q)", tc.state, bTone, bText, tc.wantTone, tc.wantBadge)
		}
	}

	// Diagnostic notice derivation & action mapping.
	diagSnap := sampleSnapshot()
	diagSnap.ExitReachable = false
	diagSnap.WatchdogState = "degraded"
	diagSnap.RouteDiagReason = "已找到 Clash Verge (:7897)，但当前所选节点无法访问外网"
	diagSnap.RouteDiagAction = "refresh"
	diagSnap.LastDialError = "dial tcp 127.0.0.1:7897: i/o timeout"
	dDiag := &DesktopUI{snap: diagSnap}
	ok, dTone, reason, tip, actLabel, actKind := dDiag.routeDiagBannerState()
	if !ok || dTone != toneWarn || reason != diagSnap.RouteDiagReason || !strings.Contains(tip, "i/o timeout") || actLabel != "刷新重测" || actKind != "refresh" {
		t.Fatalf("unexpected diag banner state: ok=%v tn=%v reason=%q tip=%q act=(%q,%q)", ok, dTone, reason, tip, actLabel, actKind)
	}

	// Config / selftest / none actions.
	dDiag.snap.RouteDiagAction = "configure_upstream"
	if _, _, _, _, lbl, kind := dDiag.routeDiagBannerState(); lbl != "配置节点" || kind != "config" {
		t.Fatalf("expected config action, got (%q, %q)", lbl, kind)
	}
	dDiag.snap.RouteDiagAction = "selftest"
	if _, _, _, _, lbl, kind := dDiag.routeDiagBannerState(); lbl != "运行自检" || kind != "selftest" {
		t.Fatalf("expected selftest action, got (%q, %q)", lbl, kind)
	}
	dDiag.snap.FreezeReason = "出口漂移至受限地区 (CN)"
	if ok, dTone, reason, _, _, _ := dDiag.routeDiagBannerState(); !ok || dTone != toneBad || reason != "出口漂移至受限地区 (CN)" {
		t.Fatalf("expected FreezeReason to surface as toneBad, got ok=%v tn=%v reason=%q", ok, dTone, reason)
	}

	// Render overview & network pages with diag banner in light/dark & normal/min bounds.
	diagRenderSnap := sampleSnapshot()
	diagRenderSnap.ProxyAppName = "Clash Verge"
	diagRenderSnap.RoutePathSummary = "经 Clash Verge (:7897) 转发"
	diagRenderSnap.WatchdogState = "degraded"
	diagRenderSnap.RouteDiagReason = "专属 IP 账号或密码验证失败"
	diagRenderSnap.RouteDiagAction = "config"
	for _, dark := range []bool{false, true} {
		for _, page := range []string{pageOverview, pageNetwork, pageGuard} {
			if b := RenderPreview(Preview{Snap: diagRenderSnap, Page: page, Dark: dark}).Bounds(); b.Dx() != PanelWidth*2 {
				t.Fatalf("%s normal render failed: %v", page, b)
			}
			if b := RenderPreview(Preview{Snap: diagRenderSnap, Page: page, Dark: dark, Width: minPanelWidth, Height: minPanelHeight}).Bounds(); b.Dx() != minPanelWidth*2 {
				t.Fatalf("%s min render failed: %v", page, b)
			}
		}
	}
}

func TestHonestKernelWFPAndUnverifiedSplitRouting(t *testing.T) {
	// Windows WFP active: LeakEnforcedByKernel + DirectVerified && DirectLeakBlocked => toneGood "内核规则已生效 (WFP)".
	wfpSnap := sampleSnapshot()
	wfpSnap.Platform = "windows"
	wfpSnap.LeakEnforcedByKernel = true
	wfpSnap.ClaudeCLIPath = `C:\Users\demo\AppData\Roaming\npm\claude.cmd`
	if !isWindowsNpmClaudeCLI(wfpSnap) {
		t.Fatal("expected Windows npm claude.cmd to be detected")
	}
	wfpRes := &core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true,
		IPv6Verified: true, IPv6LeakBlocked: true,
		ProxyPassOK: true, RouteConsistent: true,
		DirectDetail: "Windows WFP 内核防火墙已生效", IPv6Detail: "Windows WFP 内核防火墙已生效",
		ProxyDetail: "ok", RouteDetail: "ok",
	}
	dWFP := &DesktopUI{snap: wfpSnap, lastTest: wfpRes}
	items := dWFP.checkItems()
	foundV4, foundV6 := false, false
	for _, it := range items {
		if it.name == "IPv4 直连阻断" {
			foundV4 = true
			if it.tone != toneGood || it.result != "内核规则已生效 (WFP)" {
				t.Fatalf("expected WFP IPv4 toneGood/内核规则已生效 (WFP), got %+v", it)
			}
		}
		if it.name == "IPv6 直连阻断" {
			foundV6 = true
			if it.tone != toneGood || it.result != "内核规则已生效 (WFP)" {
				t.Fatalf("expected WFP IPv6 toneGood/内核规则已生效 (WFP), got %+v", it)
			}
		}
	}
	if !foundV4 || !foundV6 {
		t.Fatalf("missing IPv4/IPv6 items: %+v", items)
	}
	if got := dWFP.navAlert(pageDiag); got != toneNeutral {
		t.Fatalf("WFP pass must clear sidebar diag alert, got %v", got)
	}

	// Unverified split-routing under the real platform contract (RouteConsistent: false + ExitProbeWarning)
	// must warn (toneWarn / "未能核验") across checkItems, navAlert, selfTestReport, and history — NEVER toneBad!
	t.Setenv("FURCI_HOME", t.TempDir())
	unvSnap := sampleSnapshot()
	unvSnap.RouteConsistentVerified = false
	unvSnap.ExitProbeWarning = "未能核验 claude.ai 独立分流（边缘受限或超时）"
	unvRes := &core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true,
		ProxyPassOK: true, RouteConsistent: false,
		DirectDetail: "ok", ProxyDetail: "ok", RouteDetail: "未能核验 claude.ai 独立分流（边缘受限或超时）",
	}
	dUnv := &DesktopUI{snap: unvSnap, lastTest: unvRes}
	for _, it := range dUnv.checkItems() {
		if it.name == "分流一致性" && (it.tone != toneWarn || it.result != "未能核验") {
			t.Fatalf("expected unverified split-routing toneWarn/未能核验, got %+v", it)
		}
	}
	if got := dUnv.navAlert(pageDiag); got != toneWarn {
		t.Fatalf("expected navAlert(pageDiag)=toneWarn for unverified route, got %v", got)
	}
	if tn, _ := dUnv.selfTestReport(*unvRes); tn != toneWarn {
		t.Fatalf("expected selfTestReport=toneWarn for unverified route, got %v", tn)
	}
	dUnv.recordSelfTest(*unvRes)
	if len(dUnv.history) == 0 || dUnv.history[0].Worst != "warn" {
		t.Fatalf("expected history Worst=\"warn\" for unverified route, got %+v", dUnv.history)
	}

	// Unverified split-routing via RouteDetail containing "未能核验" with RouteConsistent: false even if snapshot warning is empty.
	dDetail := &DesktopUI{
		snap: sampleSnapshot(),
		lastTest: &core.SelfTestResult{
			DirectVerified: true, DirectLeakBlocked: true,
			ProxyPassOK: true, RouteConsistent: false,
			DirectDetail: "ok", ProxyDetail: "ok", RouteDetail: "未能核验 claude.ai 分流出口",
		},
	}
	for _, it := range dDetail.checkItems() {
		if it.name == "分流一致性" && (it.tone != toneWarn || it.result != "未能核验") {
			t.Fatalf("expected RouteDetail '未能核验' with RouteConsistent:false to yield toneWarn, got %+v", it)
		}
	}
	if got := dDetail.navAlert(pageDiag); got != toneWarn {
		t.Fatalf("expected navAlert(pageDiag)=toneWarn for RouteDetail unverified, got %v", got)
	}
	if tn, _ := dDetail.selfTestReport(*dDetail.lastTest); tn != toneWarn {
		t.Fatalf("expected selfTestReport=toneWarn for RouteDetail unverified, got %v", tn)
	}

	// Proxy-off real platform contract (ProxyPassOK: false, ExitRestricted: false, RouteConsistent: false)
	// must warn ("待确认") rather than falsely alerting red ("不一致").
	proxyOffRes := &core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true,
		ProxyPassOK: false, ExitRestricted: false, RouteConsistent: false,
		DirectDetail: "ok", ProxyDetail: "当前未开启代理通道", RouteDetail: "代理未开启，跳过分流路由核验",
	}
	dProxyOff := &DesktopUI{snap: sampleSnapshot(), lastTest: proxyOffRes}
	for _, it := range dProxyOff.checkItems() {
		if it.name == "分流一致性" && (it.tone != toneWarn || it.result != "待确认") {
			t.Fatalf("expected proxy-off route check to yield toneWarn/待确认, got %+v", it)
		}
	}
	if got := dProxyOff.navAlert(pageDiag); got != toneWarn {
		t.Fatalf("expected navAlert(pageDiag)=toneWarn for proxy-off, got %v", got)
	}
	if tn, _ := dProxyOff.selfTestReport(*proxyOffRes); tn != toneWarn {
		t.Fatalf("expected selfTestReport=toneWarn for proxy-off, got %v", tn)
	}
	dProxyOff.recordSelfTest(*proxyOffRes)
	if len(dProxyOff.history) == 0 || dProxyOff.history[0].Worst != "warn" {
		t.Fatalf("expected history Worst=\"warn\" for proxy-off, got %+v", dProxyOff.history)
	}

	// Real split-routing mismatch (ExitRestricted: true, RouteConsistent: false) must STILL alert red (toneBad / "不一致").
	mismatchRes := &core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true,
		ProxyPassOK: false, ExitRestricted: true, RouteConsistent: false,
		DirectDetail: "ok", ProxyDetail: "分流异常：claude.ai 落在香港", RouteDetail: "分流异常：claude.ai 落在香港",
	}
	dMismatch := &DesktopUI{snap: unvSnap, lastTest: mismatchRes} // even with stale ExitProbeWarning on snap!
	for _, it := range dMismatch.checkItems() {
		if it.name == "分流一致性" && (it.tone != toneBad || it.result != "不一致") {
			t.Fatalf("expected real restricted split mismatch to yield toneBad/不一致, got %+v", it)
		}
	}
	if got := dMismatch.navAlert(pageDiag); got != toneBad {
		t.Fatalf("expected navAlert(pageDiag)=toneBad for restricted mismatch, got %v", got)
	}
	if tn, _ := dMismatch.selfTestReport(*mismatchRes); tn != toneBad {
		t.Fatalf("expected selfTestReport=toneBad for restricted mismatch, got %v", tn)
	}

	// Render diagnostics & guard pages with Windows WFP + npm claude.cmd.
	for _, dark := range []bool{false, true} {
		RenderPreview(Preview{Snap: wfpSnap, Page: pageGuard, Dark: dark})
		RenderPreview(Preview{Snap: wfpSnap, Page: pageDiag, Dark: dark, Test: wfpRes})
		RenderPreview(Preview{Snap: unvSnap, Page: pageDiag, Dark: dark, Test: unvRes, Width: minPanelWidth, Height: minPanelHeight})
	}
}

func TestConfirmQuitWithClaudeAndOnboardingLocalProxy(t *testing.T) {
	// Quit confirmation only triggers when Enabled && ClaudeAppRunning.
	s := sampleSnapshot()
	s.Enabled, s.ClaudeAppRunning = true, true
	if !(&DesktopUI{snap: s}).ShouldConfirmQuit() {
		t.Fatal("expected ShouldConfirmQuit=true when Enabled && ClaudeAppRunning")
	}
	s.ClaudeAppRunning = false
	if (&DesktopUI{snap: s}).ShouldConfirmQuit() {
		t.Fatal("expected ShouldConfirmQuit=false when ClaudeAppRunning=false")
	}
	s.Enabled, s.ClaudeAppRunning = false, true
	if (&DesktopUI{snap: s}).ShouldConfirmQuit() {
		t.Fatal("expected ShouldConfirmQuit=false when Enabled=false")
	}

	// Render quit confirmation dialog in light & dark and min bounds.
	s.Enabled, s.ClaudeAppRunning = true, true
	for _, dark := range []bool{false, true} {
		RenderPreview(Preview{Snap: s, Page: pageOverview, Dark: dark, ConfirmQuitWithClaude: true})
		RenderPreview(Preview{Snap: s, Page: pageOverview, Dark: dark, ConfirmQuitWithClaude: true, Width: minPanelWidth, Height: minPanelHeight})
	}

	// Dual-track onboarding with healthy detected local proxy.
	obSnap := sampleSnapshot()
	obSnap.Enabled = false
	obSnap.UpstreamConfigured = false
	obSnap.OnboardingDone = false
	obSnap.ProxyPortOpen = true
	obSnap.ExitReachable = true
	obSnap.ExitRestricted = false
	obSnap.ProxyAppName = "Clash Verge"
	dOb := &DesktopUI{snap: obSnap}
	if !dOb.showOnboarding() {
		t.Fatal("expected showOnboarding=true")
	}
	if !dOb.hasHealthyLocalProxy() {
		t.Fatal("expected hasHealthyLocalProxy=true")
	}
	if got := dOb.onboardingLocalButtonLabel(); got != "用 Clash Verge 开启保护" {
		t.Fatalf("unexpected local onboarding CTA: %q", got)
	}
	dOb.snap.ProxyAppName = ""
	if got := dOb.onboardingLocalButtonLabel(); got != "用本地代理开启保护" {
		t.Fatalf("unexpected fallback local onboarding CTA: %q", got)
	}
	dOb.triggerOnboardingLocalEnable()
	if !dOb.obDone || !dOb.switchOn || dOb.channelSeg != 0 {
		t.Fatalf("triggerOnboardingLocalEnable should finish onboarding in local mode, got obDone=%v switchOn=%v chan=%d",
			dOb.obDone, dOb.switchOn, dOb.channelSeg)
	}

	for _, dark := range []bool{false, true} {
		RenderPreview(Preview{Snap: obSnap, Page: pageOverview, Dark: dark})
		RenderPreview(Preview{Snap: obSnap, Page: pageOverview, Dark: dark, Width: minPanelWidth, Height: minPanelHeight})
	}
}

func TestSOCKS5SRoundTripAndDialModePreservation(t *testing.T) {
	// 1. socks5s round-trip via loadUpstreamDraft & selectedProtoMode.
	cfg := core.DefaultConfig()
	cfg.Upstream = core.UpstreamConfig{
		Protocol: core.UpstreamProtoSOCKS5S,
		Host:     "tls-proxy.example.com",
		Port:     8443,
		Username: "u",
		Password: "p",
		DialMode: core.DialDirect,
	}
	d := &DesktopUI{}
	d.loadUpstreamDraft(cfg)
	if got := d.selectedProtoMode(); got != core.UpstreamProtoSOCKS5S {
		t.Fatalf("loadUpstreamDraft -> selectedProtoMode() = %q, want %q", got, core.UpstreamProtoSOCKS5S)
	}
	if d.upDialDirty {
		t.Fatal("loadUpstreamDraft must reset upDialDirty to false")
	}

	// 2. applyParsedUpstream with socks5s:// line.
	parsed, err := core.ParseProxyLine("socks5s://alice:secret@s5s.example.com:9443")
	if err != nil {
		t.Fatalf("ParseProxyLine(socks5s) failed: %v", err)
	}
	d2 := &DesktopUI{}
	d2.applyParsedUpstream(parsed)
	if got := d2.selectedProtoMode(); got != core.UpstreamProtoSOCKS5S {
		t.Fatalf("applyParsedUpstream -> selectedProtoMode() = %q, want %q", got, core.UpstreamProtoSOCKS5S)
	}

	// 3. Bundled activation token DialMode must NOT be silently overwritten when upDialDirty==false.
	tok, err := core.EncodeActivationToken(core.TokenPayload{
		Label: "直连专线",
		Upstream: core.UpstreamConfig{
			Protocol: core.UpstreamProtoSOCKS5S,
			Host:     "direct.isp.example",
			Port:     8443,
			Username: "u",
			Password: "p",
			DialMode: core.DialDirect,
		},
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatalf("EncodeActivationToken failed: %v", err)
	}
	dTok := &DesktopUI{upDialSeg: 1, upDialDirty: false, upQuickLine: tok} // stale DialChain in UI, not dirty
	uBuilt, err := dTok.buildUpstreamFromDraft()
	if err != nil {
		t.Fatalf("buildUpstreamFromDraft(token) failed: %v", err)
	}
	if uBuilt.DialMode != core.DialDirect {
		t.Fatalf("bundled token DialMode was silently overwritten: got %q, want %q", uBuilt.DialMode, core.DialDirect)
	}
	// When user explicitly changes dial mode in advanced options (upDialDirty==true), override applies.
	dTok.upDialDirty = true
	dTok.upDialSeg = 1 // DialChain
	uOverride, err := dTok.buildUpstreamFromDraft()
	if err != nil {
		t.Fatalf("buildUpstreamFromDraft(override) failed: %v", err)
	}
	if uOverride.DialMode != core.DialChain {
		t.Fatalf("explicit upDialDirty override did not apply: got %q, want %q", uOverride.DialMode, core.DialChain)
	}

	// 4. A plain pool line has no DialMode of its own and gets the one the editor shows, while an
	// activation code in the pool must NOT have its DialMode silently overwritten.
	dPool := &DesktopUI{upDialSeg: 2, upDialDirty: false} // shows DialDirect, not touched by the user
	pool, err := dPool.parsePoolDraft("node1.isp.example:10002:u:p\n" + tok)
	if err != nil {
		t.Fatalf("parsePoolDraft failed: %v", err)
	}
	if len(pool) != 2 {
		t.Fatalf("expected 2 pool entries, got %d", len(pool))
	}
	if pool[0].DialMode != core.DialDirect {
		t.Fatalf("plain pool node saved with DialMode %q, but the editor shows %q", pool[0].DialMode, core.DialDirect)
	}
	if pool[1].DialMode != core.DialDirect {
		t.Fatalf("bundled pool node DialMode silently overwritten: got %q, want %q", pool[1].DialMode, core.DialDirect)
	}
	// When user explicitly changes dial mode in advanced options, non-bundled pool node updates while bundled stays intact.
	dPool.upDialDirty = true
	dPool.upDialSeg = 1 // DialChain
	pool2, err := dPool.parsePoolDraft("node1.isp.example:10002:u:p\n" + tok)
	if err != nil {
		t.Fatalf("parsePoolDraft(dirty) failed: %v", err)
	}
	if pool2[0].DialMode != core.DialChain {
		t.Fatalf("expected explicit dirty override on plain pool node, got %q", pool2[0].DialMode)
	}
	if pool2[1].DialMode != core.DialDirect {
		t.Fatalf("bundled pool node must preserve its sealed DialMode, got %q", pool2[1].DialMode)
	}
}

// The editor's dial mode is for every plain node in it, not only the primary one.
func TestEditorDialModeAppliesToBackupAndPool(t *testing.T) {
	const line = "node2.isp.example:10003:u:p"
	plain, err := core.ParseProxyLine(line)
	if err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{core.DialAuto, core.DialChain, core.DialDirect} {
		d := &DesktopUI{}
		d.loadUpstreamDraft(core.Config{Upstream: core.UpstreamConfig{Host: "node1.isp.example", Port: 10002, DialMode: mode}})
		if got := d.dialModeFor(plain); got != mode {
			t.Errorf("the editor shows %q, a plain backup node is saved with %q", mode, got)
		}
		pool, err := d.parsePoolDraft(line + "\nnode3.isp.example:10004")
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range pool {
			if u.DialMode != mode {
				t.Errorf("the editor shows %q, pool node %s is saved with %q", mode, u.Host, u.DialMode)
			}
		}
		sealed := core.UpstreamConfig{Host: "node4.isp.example", Port: 10005, DialMode: core.DialDirect, Bundled: true}
		if got := d.dialModeFor(sealed); got != core.DialDirect {
			t.Errorf("the editor shows %q and turned the mode of an activation code from %q into %q", mode, core.DialDirect, got)
		}
	}

	saved := []core.UpstreamConfig{
		{Host: "a.example", Port: 1, DialMode: core.DialAuto},
		{Host: "b.example", Port: 2, DialMode: core.DialDirect, Bundled: true},
		{Host: "c.example", Port: 3, DialMode: core.DialChain},
	}
	got, changed := withDialMode(saved, core.DialChain)
	if !changed || got[0].DialMode != core.DialChain || got[1].DialMode != core.DialDirect || got[2].DialMode != core.DialChain {
		t.Errorf("withDialMode = %+v, changed %v", got, changed)
	}
	if saved[0].DialMode != core.DialAuto {
		t.Error("withDialMode changed the nodes it was given")
	}
	if _, changed := withDialMode(got, core.DialChain); changed {
		t.Error("withDialMode reports a change where there is none")
	}
}

func TestDisplayLocalProxyPortNeverExposesGuardRelay(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	cases := []struct {
		name string
		snap core.StatusSnapshot
		want int
	}{
		{
			name: "relay port with real local chain port",
			snap: core.StatusSnapshot{ProxyPort: 17890, LocalChainPort: 7897},
			want: 7897,
		},
		{
			name: "relay port with no local chain port",
			snap: core.StatusSnapshot{ProxyPort: 17890, LocalChainPort: 0},
			want: 0,
		},
		{
			name: "both in guard relay range",
			snap: core.StatusSnapshot{ProxyPort: 17895, LocalChainPort: 17890},
			want: 0,
		},
		{
			name: "plain local proxy port",
			snap: core.StatusSnapshot{ProxyPort: 7890, LocalChainPort: 0},
			want: 7890,
		},
		{
			name: "prefers LocalChainPort when both non-relay",
			snap: core.StatusSnapshot{ProxyPort: 7890, LocalChainPort: 7897},
			want: 7897,
		},
	}
	for _, tc := range cases {
		if got := displayLocalProxyPort(tc.snap); got != tc.want {
			t.Fatalf("%s: displayLocalProxyPort() = %d, want %d", tc.name, got, tc.want)
		}
	}

	// applySnapshot must never write 17890 into portInput when in auto local mode.
	d := &DesktopUI{portInput: "7890"}
	snapWithChain := sampleSnapshot()
	snapWithChain.ChannelMode = core.ChannelLocal
	snapWithChain.AutoPort = true
	snapWithChain.ProxyPort = 17890
	snapWithChain.LocalChainPort = 7897
	d.applySnapshot(snapWithChain)
	if d.portInput != "7897" {
		t.Fatalf("applySnapshot portInput = %q, want %q", d.portInput, "7897")
	}

	snapRelayOnly := sampleSnapshot()
	snapRelayOnly.ChannelMode = core.ChannelLocal
	snapRelayOnly.AutoPort = true
	snapRelayOnly.ProxyPort = 17890
	snapRelayOnly.LocalChainPort = 0
	d.applySnapshot(snapRelayOnly)
	if d.portInput != "7897" {
		t.Fatalf("applySnapshot must not overwrite portInput with guard relay port 17890, got %q", d.portInput)
	}
}

func TestRouteCheckCompletedPassNotOverriddenByLiveWarning(t *testing.T) {
	liveWarnSnap := sampleSnapshot()
	liveWarnSnap.RouteConsistentVerified = false
	liveWarnSnap.ExitProbeWarning = "未能核验 claude.ai 独立分流（边缘超时）"

	passRes := &core.SelfTestResult{
		DirectVerified: true, DirectLeakBlocked: true,
		IPv6Verified: true, IPv6LeakBlocked: true,
		ProxyPassOK: true, RouteConsistent: true,
		DirectDetail: "ok", IPv6Detail: "ok", ProxyDetail: "ok", RouteDetail: "ok",
	}
	d := &DesktopUI{snap: liveWarnSnap, lastTest: passRes}
	if d.routeCheckUnverified(passRes) {
		t.Fatal("completed passing self-test (RouteConsistent=true) must not be marked unverified by live ExitProbeWarning")
	}
	if label, tn := d.routeCheckVerdict(passRes); label != "通过" || tn != toneGood {
		t.Fatalf("routeCheckVerdict() = (%q, %v), want (\"通过\", toneGood)", label, tn)
	}
	for _, it := range d.checkItems() {
		if it.name == "分流一致性" && (it.result != "通过" || it.tone != toneGood) {
			t.Fatalf("checkItems 分流一致性 = %+v, want 通过/toneGood", it)
		}
	}
	if got := d.navAlert(pageDiag); got != toneNeutral {
		t.Fatalf("navAlert(pageDiag) = %v, want toneNeutral", got)
	}
	if tn, _ := d.selfTestReport(*passRes); tn != toneGood {
		t.Fatalf("selfTestReport() tone = %v, want toneGood", tn)
	}
}

func TestGuardDesktopTakeoverTextByOS(t *testing.T) {
	winLabel, winTip := guardDesktopTakeoverText("windows")
	if strings.Contains(winLabel, "Dock") || strings.Contains(winTip, "Dock") {
		t.Fatalf("Windows takeover wording must not mention Dock: %q / %q", winLabel, winTip)
	}
	if !strings.Contains(winLabel, "开始菜单") || !strings.Contains(winTip, "开始菜单") {
		t.Fatalf("Windows takeover wording should mention 开始菜单: %q / %q", winLabel, winTip)
	}

	macLabel, macTip := guardDesktopTakeoverText("darwin")
	if !strings.Contains(macLabel, "Dock") || !strings.Contains(macTip, "Dock") {
		t.Fatalf("macOS takeover wording should mention Dock: %q / %q", macLabel, macTip)
	}
}

func TestRestartToUpdateConfirmsWhenClaudeRunning(t *testing.T) {
	s := sampleSnapshot()
	s.Enabled = true
	s.ClaudeAppRunning = true
	s.UpdateReadyVersion = "1.5.1"

	d := &DesktopUI{snap: s}
	if !d.ShouldConfirmQuit() {
		t.Fatal("expected ShouldConfirmQuit() == true")
	}
	d.triggerRestartToUpdate()
	if !d.confirmRestartUpdate {
		t.Fatal("triggerRestartToUpdate must open confirmation dialog when Claude is actively running")
	}
	if d.IsQuitting() {
		t.Fatal("triggerRestartToUpdate must not mark quitting before user confirms")
	}
	if !d.hasOpenModal() {
		t.Fatal("hasOpenModal() must report true while confirmRestartUpdate is open")
	}

	for _, dark := range []bool{false, true} {
		RenderPreview(Preview{Snap: s, Page: pageOverview, Dark: dark, ConfirmRestartUpdate: true})
		RenderPreview(Preview{Snap: s, Page: pageOverview, Dark: dark, ConfirmRestartUpdate: true, Width: minPanelWidth, Height: minPanelHeight})
	}
}

func TestCheckItemsClaudeDuetVerdicts(t *testing.T) {
	baseRes := func(status, detail string) *core.SelfTestResult {
		return &core.SelfTestResult{
			DirectVerified: true, DirectLeakBlocked: true,
			IPv6Verified: true, IPv6LeakBlocked: true,
			ProxyPassOK: true, RouteConsistent: true,
			DirectDetail: "ok", IPv6Detail: "ok", ProxyDetail: "ok", RouteDetail: "ok",
			DesktopDetail: "desktop ok", DesktopCovered: true,
			DuetStatus: status, DuetDetail: detail,
		}
	}

	// Hidden when DuetDetail is empty, regardless of DuetStatus.
	for _, st := range []string{"", core.DuetStatusMatched, core.DuetStatusUnprotected} {
		d := &DesktopUI{snap: sampleSnapshot(), lastTest: baseRes(st, "")}
		for _, it := range d.checkItems() {
			if it.name == "Claude Duet" {
				t.Fatalf("DuetStatus=%q with empty DuetDetail must hide Claude Duet row, got %+v", st, it)
			}
		}
	}

	cases := []struct {
		name       string
		status     string
		detail     string
		wantResult string
		wantTone   tone
	}{
		{"matched", core.DuetStatusMatched, "经系统代理 :7890 → 美国 (198.51.100.89)，与 Furci 出口一致", "同 IP 一致", toneGood},
		{"mismatch", core.DuetStatusMismatch, "串 IP 风险：经系统代理 :7890 出口为 日本 (198.51.100.2)，但 Furci 主出口是 美国 (198.51.100.89)", "串 IP 风险", toneWarn},
		{"fallback", core.DuetStatusFallback, "经自动代理（PAC）:7890 → 美国 (198.51.100.89)，与 Furci 出口一致；但代理一连不上节点，macOS 就会让它改用真实 IP 直连", "断线时会直连", toneWarn},
		{"restricted", core.DuetStatusRestricted, "经系统代理 :7890 出口位于受限区：中国香港 (203.0.113.10)", "受限地区", toneBad},
		{"unprotected", core.DuetStatusUnprotected, "Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连", "可能直连", toneBad},
		{"unverified", core.DuetStatusUnverified, "Claude Duet 当前经虚拟网卡路由，无系统代理端口可供 Furci 核验同 IP", "未能核验", toneWarn},
		{"unknown default", "other", "未知核验状态", "未能核验", toneWarn},
	}

	snap := sampleSnapshot()
	for _, tc := range cases {
		res := baseRes(tc.status, tc.detail)
		d := &DesktopUI{snap: snap, lastTest: res}
		items := d.checkItems()

		deskIdx, duetIdx := -1, -1
		for i, it := range items {
			switch it.name {
			case "Claude 桌面端":
				deskIdx = i
			case "Claude Duet":
				duetIdx = i
			}
		}
		if deskIdx < 0 || duetIdx != deskIdx+1 {
			t.Fatalf("%s: expected Claude Duet immediately after Claude 桌面端, got deskIdx=%d duetIdx=%d items=%+v", tc.name, deskIdx, duetIdx, items)
		}
		got := items[duetIdx]
		if got.result != tc.wantResult || got.tone != tc.wantTone || got.detail != tc.detail {
			t.Fatalf("%s: got %+v, want result=%q tone=%v detail=%q", tc.name, got, tc.wantResult, tc.wantTone, tc.detail)
		}

		// Ensure diagnostics page renders cleanly with every Duet state in light & dark modes.
		for _, dark := range []bool{false, true} {
			if b := RenderPreview(Preview{Snap: snap, Page: pageDiag, Dark: dark, Test: res}).Bounds(); b.Dx() != PanelWidth*2 {
				t.Fatalf("%s dark=%v render failed: %v", tc.name, dark, b)
			}
		}
	}
}

// Review of v1.6.1, finding 14: the self-test passed although Claude Duet goes online directly.
func TestV162_SelfTestReportsDuet(t *testing.T) {
	good := core.SelfTestResult{DirectVerified: true, DirectLeakBlocked: true, IPv6LeakBlocked: true, IPv6Verified: true, RouteConsistent: true, ProxyPassOK: true}
	for status, want := range map[string]struct {
		tone tone
		text string
	}{
		"":                         {toneGood, "自检通过"},
		core.DuetStatusMatched:     {toneGood, "自检通过"},
		core.DuetStatusMismatch:    {toneWarn, "Claude Duet 用的是另一个 IP"},
		core.DuetStatusFallback:    {toneWarn, "代理断线时 Claude Duet 会直连"},
		core.DuetStatusUnverified:  {toneWarn, "没能核对 Claude Duet 的出口"},
		core.DuetStatusRestricted:  {toneBad, "Claude Duet 的出口在受限地区"},
		core.DuetStatusUnprotected: {toneBad, "Claude Duet 没走代理"},
	} {
		res := good
		res.DuetStatus = status
		d := &DesktopUI{snap: core.StatusSnapshot{Platform: "darwin"}}
		if tn, text := d.selfTestReport(res); tn != want.tone || !strings.Contains(text, want.text) {
			t.Errorf("%q: %v %q", status, tn, text)
		}
	}
	// What is worse comes first.
	leak := good
	leak.DirectLeakBlocked, leak.DuetStatus = false, core.DuetStatusMismatch
	if tn, text := (&DesktopUI{}).selfTestReport(leak); tn != toneBad || !strings.Contains(text, "自检未通过") {
		t.Errorf("%v %q", tn, text)
	}
}

// Finding 4: quitting lets a stopped Claude Duet go on, so the user has to know. A restart into an
// update does not.
func TestV162_QuitWarnsOfAStoppedDuet(t *testing.T) {
	for _, tc := range []struct {
		cutOff  string
		stopped bool
		restart bool
		want    []string
		not     string
	}{
		{"", true, false, []string{"Claude Duet 正被 Furci 暂停", "真实 IP", "强制退出"}, "断网"},
		{"Claude 桌面端", true, false, []string{"Claude 桌面端正在通过 Furci 联网", "Claude Duet 正被 Furci 暂停"}, "几秒"},
		{"Claude 桌面端", false, false, []string{"退出后会立即断网"}, "Duet"},
		{"Claude 桌面端", true, true, []string{"断网几秒"}, "Duet"},
	} {
		d := &DesktopUI{cutOff: tc.cutOff, duetStopped: tc.stopped}
		got := d.quitWarning(tc.restart)
		for _, part := range tc.want {
			if !strings.Contains(got, part) {
				t.Errorf("%+v: %q", tc, got)
			}
		}
		if strings.Contains(got, tc.not) {
			t.Errorf("%+v: %q", tc, got)
		}
	}
	mac := core.StatusSnapshot{Platform: "darwin", Enabled: true}
	for _, dark := range []bool{false, true} {
		RenderPreview(Preview{Snap: mac, Page: pageOverview, Dark: dark, ConfirmQuitWithClaude: true, DuetStopped: true, Width: minPanelWidth, Height: minPanelHeight})
	}
}
