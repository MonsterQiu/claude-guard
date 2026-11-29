package uiapp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"claude-guard-desktop/internal/core"
)

func sampleSnapshot() core.StatusSnapshot {
	return core.StatusSnapshot{
		Version: core.Version, Platform: "darwin", Enabled: true, WatchdogActive: true,
		ProxyPort: 7890, ProxyPortOpen: true, ProxyProtocol: "mixed", AutoPort: true,
		TunInterface: "utun5", TunActive: true, ExitReachable: true, ExitIPMasked: "179.253.*.*",
		ExitCountry: "US", ExitCountryName: "美国", ExitNodeType: "isp", ExitNodeLabel: "ISP 住宅",
		ExitLatencyMs: 128, TimezoneMode: core.TimezoneAuto, EffectiveTimezone: "America/Los_Angeles",
		LocaleAlign: true, GuardDesktopLaunch: true, ProtectIDEExtensions: true,
		ProtectedIDEs: []string{"Cursor", "VS Code"}, StatusNote: "出口地区受支持",
		ClaudeCLIPath: "/usr/local/bin/claude", ClaudeAppPath: "/Applications/Claude.app",
		ClaudeAppInstalled: true, ClaudeAppRunning: true, UpdatedAt: "19:18:00",
	}
}

// TestRenderEveryPage builds and paints every page (including Dedicated IP mode & modal)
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
	upstream := on
	upstream.ChannelMode = core.ChannelUpstream
	upstream.UpstreamConfigured = true
	upstream.UpstreamSummary = "美西原生 ISP · us-west.isp.example:10002"
	upstream.RelayActive, upstream.RelayPort, upstream.LocalChainPort = true, 17890, 7890

	tests := []*core.SelfTestResult{
		nil,
		{DirectLeakBlocked: true, DirectVerified: true, IPv6LeakBlocked: true, IPv6Verified: true, ProxyPassOK: true, RouteConsistent: true, DirectDetail: "ok", IPv6Detail: "ok", ProxyDetail: "ok", RouteDetail: "ok"},
		{DirectVerified: false, IPv6Verified: false, RouteConsistent: true, DirectDetail: "未验证", IPv6Detail: "未验证", ProxyDetail: "当前未开启代理软件"},
		{DirectVerified: true, DirectLeakBlocked: false, ExitRestricted: true, RouteConsistent: false, DirectDetail: "leak", ProxyDetail: "受限", RouteDetail: "mismatch"},
	}
	events := [][3]string{{"19:12:04", "ok", "已开启"}, {"19:14:37", "warn", "断开"}, {"19:16:02", "err", "失败"}}

	render := func(pv Preview) {
		t.Helper()
		pv.Feedback, pv.Tone, pv.Events = "状态", 2, events
		if b := RenderPreview(pv).Bounds(); b.Dx() != PanelWidth*2 || b.Dy() != PanelHeight*2 {
			t.Fatalf("%s: unexpected size %v", pv.Page, b)
		}
	}
	for _, page := range []string{pageOverview, pageNetwork, pageGuard, pageDiag, pageSystem} {
		for _, snap := range []core.StatusSnapshot{on, off, blocked, frozen, socks, upstream} {
			for _, dark := range []bool{false, true} {
				render(Preview{Snap: snap, Page: page, Dark: dark})
			}
		}
	}
	for _, dark := range []bool{false, true} {
		render(Preview{Snap: upstream, Page: pageNetwork, Dark: dark, OpenUpstreamModal: true})
	}
	for _, test := range tests {
		render(Preview{Snap: on, Page: pageDiag, Test: test})
	}
	for _, snap := range []core.StatusSnapshot{on, off, socks} {
		render(Preview{Snap: snap, Page: pageNetwork, PortMode: 1})
	}
}

func TestEventLogRoundTrip(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", home)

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
	t.Setenv("CLAUDE_GUARD_HOME", home)

	(&DesktopUI{}).logEvent(toneNeutral, "已还原全部终端配置并清除本地数据")
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("logging after uninstall must not recreate %s", home)
	}
}

func TestEventLogTrims(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", home)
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
