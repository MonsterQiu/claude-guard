package uiapp

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"furci/internal/core"
	"furci/internal/platform"
)

// updateStates are the snapshots with the update button's labels, "" for the one without it.
func updateStates() map[string]core.StatusSnapshot {
	none, available, downloading, ready := sampleSnapshot(), sampleSnapshot(), sampleSnapshot(), sampleSnapshot()
	available.UpdateAvailableVersion = "1.10.10"
	downloading.UpdateAvailableVersion, downloading.UpdateBusy, downloading.UpdateStatus = "1.10.10", true, "正在下载 v1.10.10…"
	ready.UpdateReadyVersion = "1.10.10"
	return map[string]core.StatusSnapshot{"": none, "更新到 v1.10.10": available, "正在下载 v1.10.10…": downloading, "重启并更新 v1.10.10": ready}
}

// Every button for Claude Duet opens its web version in the protected browser, whatever else there is to
// open there.
func TestV163_DuetButtonsOpenTheWebVersion(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	opened := make(chan string, 4)
	real := openBrowser
	t.Cleanup(func() { openBrowser = real })
	openBrowser = func(_ *platform.Controller, _ context.Context, link string) (string, error) {
		opened <- link
		return "Chrome", nil
	}
	want := func(from string) {
		t.Helper()
		select {
		case link := <-opened:
			if link != "https://claude.ai/duet" {
				t.Errorf("%s: opened %q", from, link)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: opened nothing", from)
		}
	}
	click := func(from string, d *DesktopUI, height int) {
		t.Helper()
		win := ui.NewTester(d.View, minPanelWidth, height)
		if err := win.Click("打开 Duet"); err != nil {
			t.Fatalf("%s: %v", from, err)
		}
		want(from)
		if !d.busy {
			t.Errorf("%s: nothing keeps the user from opening it twice", from)
		}
		win.Frame()
		_ = win.Click("打开 Duet")
		d.triggerOpenDuet()
	}
	for label, snap := range updateStates() {
		click("overview, "+label, &DesktopUI{page: pageOverview, snap: snap, hasSnap: true}, minPanelHeight)
	}
	for _, os := range []string{"darwin", "windows"} {
		snap := sampleSnapshot()
		snap.Platform, snap.BrowserName = os, "Chrome"
		click("防护, "+os, &DesktopUI{page: pageGuard, snap: snap, hasSnap: true}, 1100)
	}
	d := &DesktopUI{snap: sampleSnapshot(), hasSnap: true}
	for _, it := range d.buildTrayMenu().Items() {
		if strings.HasPrefix(it.Label, "打开 Duet") {
			it.Click(it, nil)
		}
	}
	want("tray")
	select {
	case link := <-opened:
		t.Errorf("opened %q once more", link)
	case <-time.After(50 * time.Millisecond):
	}
}

// The smallest window has room for all the buttons of the overview.
func TestV163_OverviewButtonsFit(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	const titleEnd, right = sidebarWidth + 28 + 40, minPanelWidth - 28
	for update, snap := range updateStates() {
		d := &DesktopUI{page: pageOverview, snap: snap, hasSnap: true}
		win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
		labels := []string{update, "刷新 (" + modKey() + "R)", "登录 / 网页版", "打开 Duet", "打开 Claude"}
		end := float32(titleEnd)
		for _, label := range labels {
			if label == "" {
				continue
			}
			r, ok := win.Find(label)
			if !ok {
				t.Fatalf("%q: there is no %q", update, label)
			}
			if r.X < end+8 {
				t.Errorf("%q: %q begins at %v, %v after what is before it", update, label, r.X, r.X-end)
			}
			end = r.X + r.W
		}
		if end > right {
			t.Errorf("%q: the last button ends at %v, past %v", update, end, right)
		}
	}
}

// The diagnostics page cut an explanation after two lines, and with it what the user can do about it.
func TestV163_ProblemsAreExplainedInFull(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	const lineHeight = textSmall * 1.4
	for _, detail := range []string{
		"Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连。请在代理软件里打开「系统代理」或「虚拟网卡」，或者点「打开 Duet」用网页版",
		"系统代理的忽略名单里有 api.anthropic.com，Claude Duet 会用本机真实 IP 直连。请在「系统设置 → 网络 → 详细信息 → 代理」里把它从忽略名单中删掉，或在代理软件里打开「虚拟网卡」",
		"串 IP 风险：经系统代理 192.168.100.100:17890 出口为 澳大利亚 (2001:db8:1111:2222:3333:4444:5555:6666)，但 Furci 走的是专属 IP 阿联酋 (2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff)。Claude Duet 用不上专属 IP；想用同一个 IP，请点 Furci 的「打开 Duet」，改用网页版",
	} {
		res := &core.SelfTestResult{DirectVerified: true, DirectLeakBlocked: true, ProxyPassOK: true, RouteConsistent: true,
			DuetStatus: core.DuetStatusUnprotected, DuetDetail: detail}
		d := &DesktopUI{page: pageDiag, snap: sampleSnapshot(), hasSnap: true, lastTest: res}
		win := ui.NewTester(d.View, minPanelWidth, 900)
		r, ok := win.Find(detail)
		if !ok {
			t.Fatalf("not shown: %s; there is %q", detail, win.Texts())
		}
		if lines := r.H / lineHeight; lines < 2.5 || lines > maxProblemLines-0.5 { // one that is cut has them all
			t.Errorf("%.1f lines for: %s", lines, detail)
		}
	}
}
