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

// Without the app, every button for Claude Duet opens its web version in the protected browser, whatever
// else there is to open there.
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
		if strings.HasPrefix(it.Label, "打开 Duet") && !it.Hidden {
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
		"Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连。请在代理软件里打开「系统代理」或「虚拟网卡」，或者在 Furci 的「防护」页改用 Duet 网页版",
		"系统代理的忽略名单里有 api.anthropic.com，Claude Duet 会用本机真实 IP 直连。请在「系统设置 → 网络 → 详细信息 → 代理」里把它从忽略名单中删掉，或在代理软件里打开「虚拟网卡」",
		"串 IP 风险：经系统代理 192.168.100.100:17890 出口为 澳大利亚 (2001:db8:1111:2222:3333:4444:5555:6666)，但 Furci 走的是专属 IP 阿联酋 (2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff)。Claude Duet 用不上专属 IP；想用同一个 IP，请在 Furci 的「防护」页改用 Duet 网页版",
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

// Regression test: upstreamModal with testResultCard shown at 720x520 (and 720x640) must never
// collapse the scroll viewport or squish form input fields to H=0.
func TestV164_UpstreamModalFieldsVisibleWithTestResultCard(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	testRes := &core.UpstreamTestResult{
		OK:      true,
		Problem: "节点延迟略高，可正常使用",
		Fix:     "如感到卡顿，可切换其他美国住宅节点",
		Exit: core.ExitInfo{
			Reachable:     true,
			CountryCode:   "US",
			CountryName:   "美国",
			MaskedIP:      "203.0.113.*",
			NodeLabel:     "家庭住宅",
			LatencyMillis: 245,
		},
		Purity: core.PurityResult{
			Checked:      true,
			Score:        88,
			Grade:        "纯净",
			NativeDetail: "原生 ISP 段，无高风险标记",
		},
	}
	for _, size := range [][2]int{{minPanelWidth, minPanelHeight}, {minPanelWidth, PanelHeight}} {
		d := &DesktopUI{
			page:              pageNetwork,
			snap:              sampleSnapshot(),
			hasSnap:           true,
			showUpstreamModal: true,
			upBundled:         true,
			upLabel:           "美西原生",
			upHost:            "us-west.isp.example",
			upPort:            "10002",
			upUser:            "demo",
			upTest:            testRes,
			modalFeedback:     "测试已完成",
			modalLevel:        1,
		}
		win := ui.NewTester(d.View, size[0], size[1])
		for _, fieldLabel := range []string{"备注", "地址", "账号", "密码"} {
			r, ok := win.Find(fieldLabel)
			if !ok {
				t.Fatalf("%dx%d: field label %q not found in upstreamModal", size[0], size[1], fieldLabel)
			}
			if r.H <= 0 {
				t.Fatalf("%dx%d: field label %q collapsed to height %v", size[0], size[1], fieldLabel, r.H)
			}
		}
		for _, inputName := range []string{"节点备注", "代理主机", "代理端口", "代理账号", "代理密码"} {
			r, ok := win.Find(inputName)
			if !ok {
				t.Fatalf("%dx%d: input %q not found in upstreamModal", size[0], size[1], inputName)
			}
			if r.H <= 0 {
				t.Fatalf("%dx%d: input %q collapsed to height %v", size[0], size[1], inputName, r.H)
			}
		}
	}
}

// Regression test: quit and update-restart confirmation dialogs must not stack or corrupt each
// other's cutOff text, and Cmd+Q must be suppressed while a modal is open.
func TestV164_QuitAndUpdateRestartModalIsolation(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	s := sampleSnapshot()
	s.Enabled = true
	s.ClaudeAppRunning = true
	s.UpdateReadyVersion = "1.6.4"

	// 1. While confirmRestartUpdate is open, requestQuit must not stack confirmQuitWithClaude or overwrite restartCutOff.
	d := &DesktopUI{snap: s, hasSnap: true}
	d.triggerRestartToUpdate()
	if !d.confirmRestartUpdate || d.restartCutOff == "" {
		t.Fatalf("expected confirmRestartUpdate open with restartCutOff, got modal=%v cutOff=%q", d.confirmRestartUpdate, d.restartCutOff)
	}
	wantRestartCutOff := d.restartCutOff
	d.snap.ClaudeAppRunning = false // even if Claude closes meanwhile, must not immediately quit behind open restart dialog
	d.requestQuit()
	if d.confirmQuitWithClaude || d.IsQuitting() {
		t.Fatalf("requestQuit interfered with open confirmRestartUpdate: confirmQuit=%v quitting=%v", d.confirmQuitWithClaude, d.IsQuitting())
	}
	if d.restartCutOff != wantRestartCutOff {
		t.Fatalf("restartCutOff clobbered: got %q, want %q", d.restartCutOff, wantRestartCutOff)
	}

	// 2. While confirmQuitWithClaude is open, triggerRestartToUpdate must not stack confirmRestartUpdate or bypass the modal.
	d2 := &DesktopUI{snap: s, hasSnap: true}
	d2.requestQuit()
	if !d2.confirmQuitWithClaude || d2.cutOff == "" {
		t.Fatalf("expected confirmQuitWithClaude open, got modal=%v cutOff=%q", d2.confirmQuitWithClaude, d2.cutOff)
	}
	wantQuitCutOff := d2.cutOff
	d2.snap.ClaudeAppRunning = false
	d2.triggerRestartToUpdate()
	if d2.confirmRestartUpdate || d2.IsQuitting() {
		t.Fatalf("triggerRestartToUpdate bypassed open confirmQuitWithClaude: confirmRestart=%v quitting=%v", d2.confirmRestartUpdate, d2.IsQuitting())
	}
	if d2.cutOff != wantQuitCutOff {
		t.Fatalf("quit cutOff clobbered: got %q, want %q", d2.cutOff, wantQuitCutOff)
	}

	// 3. Restart warning when only Claude Duet is stopped explains Duet stays paused.
	d3 := &DesktopUI{restartDuetStopped: true}
	if msg := d3.quitWarning(true); !strings.Contains(msg, "Claude Duet") || !strings.Contains(msg, "保持暂停") {
		t.Fatalf("unexpected restart warning for stopped Duet: %q", msg)
	}
}
