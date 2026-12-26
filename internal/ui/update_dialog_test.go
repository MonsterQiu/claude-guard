package uiapp

import (
	"archive/zip"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"furci/internal/core"
	"furci/internal/platform"
)

func TestUpdateButtonReviewsBeforeDownload(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	s := sampleSnapshot()
	s.UpdateAvailableVersion = "9.9.9"
	s.UpdateNotes = "修复更新提示。\r\n\r\n" + strings.Repeat("这一行很长，用来验证小窗口中的更新说明可以滚动。\n", 35)
	d := &DesktopUI{page: pageSystem, snap: s, hasSnap: true}
	win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
	for _, dismiss := range []string{"稍后再说", "关闭", "Escape"} {
		if err := win.Click("更新到 v9.9.9"); err != nil {
			t.Fatal(err)
		}
		win.Advance(time.Second)
		if !d.hasOpenModal() || d.busy || d.IsQuitting() || !win.HasText("下载更新") || !win.HasText("修复更新提示。") {
			t.Fatal("expected readable notes and a pending download decision")
		}
		if dismiss == "稍后再说" {
			notes := strings.TrimSpace(strings.ReplaceAll(s.UpdateNotes, "\r\n", "\n"))
			before, found := win.Find(notes)
			action, visible := win.Find("下载更新")
			win.Scroll(minPanelWidth/2, minPanelHeight/2, 0, 140)
			after, scrolled := win.Find(notes)
			fixed, ok := win.Find("下载更新")
			if !found || !scrolled || after.Y >= before.Y || !visible || !ok || action.Y != fixed.Y {
				t.Fatalf("notes must scroll independently of the buttons: %v -> %v, action %v -> %v", before, after, action, fixed)
			}
		}
		if dismiss == "Escape" {
			win.Key(0, ui.KeyEscape)
		} else if err := win.Click(dismiss); err != nil {
			t.Fatal(err)
		}
		win.Advance(time.Second)
		if d.hasOpenModal() || d.busy || d.IsQuitting() || d.snap.UpdateAvailableVersion != "9.9.9" {
			t.Fatalf("%s should only dismiss the dialog", dismiss)
		}
	}
}

func TestRestartReviewEvenWhenIdle(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	s := sampleSnapshot()
	s.ClaudeAppRunning = false
	s.UpdateReadyVersion, s.UpdateNotes = "9.9.9", "  \n"
	d := &DesktopUI{page: pageOverview, snap: s, hasSnap: true}
	win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
	win.SetDark(true)
	if err := win.Click("重启并更新 v9.9.9"); err != nil {
		t.Fatal(err)
	}
	win.Advance(time.Second)
	if !d.confirmRestartUpdate || d.IsQuitting() || !win.HasText("此版本暂未提供更新说明") || win.HasText("正在通过 Furci 联网") {
		t.Fatal("an idle restart needs a decision and a fallback for empty notes")
	}
	d.snap.ClaudeAppRunning = true
	if err := win.Click("重启并更新"); err != nil {
		t.Fatal(err)
	}
	win.Advance(time.Second)
	if d.IsQuitting() || !d.confirmRestartUpdate || !win.HasText("正在跑的任务可能中断") {
		t.Fatal("a newly active Claude must be warned about before restart")
	}
	if err := win.Click("稍后再说"); err != nil || d.hasOpenModal() || d.IsQuitting() {
		t.Fatalf("restart was not deferred: %v", err)
	}
}

func TestUpdateReviewCannotSilentlySwitchRelease(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	s := sampleSnapshot()
	s.UpdateAvailableVersion, s.UpdateNotes = "9.9.9", "第一版说明"
	d := &DesktopUI{page: pageSystem, snap: s, hasSnap: true}
	d.openUpdateReview()
	win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
	d.snap.UpdateAvailableVersion, d.snap.UpdateNotes = "9.9.10", "第二版说明"
	win.Frame()
	win.Advance(time.Second)
	_ = win.Click("下载更新")
	if !d.hasOpenModal() || !win.HasText("第一版说明") || win.HasText("第二版说明") || !win.HasText("更新状态已变化") || d.busy {
		t.Fatal("a changed release must require another review")
	}
}

func TestTrayUpdateReviewAndPausedDuet(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	s := sampleSnapshot()
	s.ClaudeAppRunning = false
	s.UpdateAvailableVersion, s.UpdateNotes = "9.9.9", "托盘更新说明"
	d := &DesktopUI{page: pageSystem, snap: s, hasSnap: true}
	item := d.trayUpdateItem()
	if item.Hidden || item.Disabled || item.Label != "更新到 v9.9.9" {
		t.Fatal("tray must offer the available release")
	}
	item.Click(item, nil)
	d.requestQuit()
	win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
	if !d.confirmDownloadUpdate || !win.HasText("托盘更新说明") || d.IsQuitting() || d.confirmQuitWithClaude {
		t.Fatal("the tray must open the review without allowing a competing quit dialog")
	}
	win.Key(0, ui.KeyEscape)
	d.snap.UpdateAvailableVersion, d.snap.UpdateReadyVersion = "", "9.9.9"
	item = d.trayUpdateItem()
	item.Click(item, nil)
	d.restartDuetStopped = true
	win.Frame()
	win.Advance(time.Second)
	if !d.confirmRestartUpdate || d.IsQuitting() || !win.HasText("保持暂停") || !win.HasText("托盘更新说明") {
		t.Fatal("the restart review must keep the paused Duet warning")
	}
}

func TestReleaseHistoryOffline(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	entries := releaseHistory()
	if len(entries) < 2 || entries[0].version != core.Version {
		t.Fatal("the running release must be the first embedded entry")
	}
	for i, entry := range entries {
		if entry.notes == "" || i > 0 && core.CompareSemver(entries[i-1].version, entry.version) <= 0 {
			t.Fatalf("empty or out-of-order entry %q", entry.version)
		}
	}
	d := &DesktopUI{page: pageSystem, snap: sampleSnapshot(), hasSnap: true}
	win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
	win.SetDark(true)
	if err := win.Click("更新日志"); err != nil {
		t.Fatal(err)
	}
	win.Advance(time.Second)
	d.requestQuit()
	if !d.showUpdateHistory || d.IsQuitting() || !win.HasText("Furci v"+core.Version) || !win.HasText("当前版本") {
		t.Fatal("expected offline history, without a competing quit dialog")
	}
	if err := win.Click("v1.6.6"); err != nil {
		t.Fatal(err)
	}
	win.Advance(time.Second)
	if !win.HasText("Furci v1.6.6") || !win.HasText("全链路防漏") {
		t.Fatal("selection did not update the release text")
	}
	const title = "全链路防漏、沙盒隔离、Windows 内核守护与更新安全加固"
	before, found := win.Find(title)
	list, visible := win.Find("v1.6.6")
	win.Scroll(420, 260, 0, 165)
	after, ok := win.Find(title)
	fixed, listed := win.Find("v1.6.6")
	if !found || !visible || !ok || !listed || after.Y >= before.Y || list.Y != fixed.Y {
		t.Fatal("history text must scroll independently of the version list")
	}
	win.Key(0, ui.KeyEscape)
	win.Advance(time.Second)
	if d.hasOpenModal() || d.IsQuitting() {
		t.Fatal("Escape must close only the history")
	}
}

func TestUpdateReviewLayoutAndPhases(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	s := sampleSnapshot()
	s.UpdateAvailableVersion, s.UpdateManifestID = "9.9.9", "signed-1"
	s.UpdateNotes = "v9.9.9：新功能\n\n新增：\n- 说明一\n\n修复：\n" + strings.Repeat("- 说明二\n", 45)
	s.UpdateDetail = core.UpdateDetail{Target: "darwin/universal", Size: 10 << 20, PublishedAt: "2026-01-01T10:00:00Z"}
	d := &DesktopUI{page: pageOverview, snap: s, hasSnap: true}
	d.openUpdateReview()
	win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
	win.Advance(time.Second)
	if !win.HasText("10.0 MB") || !win.HasText("发布") || !win.HasText("说明一") || !win.HasText("修复") {
		t.Fatal("signed metadata or categorized notes missing")
	}
	var end float32
	for _, label := range []string{"跳过此版本", "明天提醒", "稍后再说", "下载更新"} {
		r, ok := win.Find(label)
		if !ok || r.X < end || r.X+r.W > minPanelWidth || r.Y < 0 || r.Y+r.H > minPanelHeight {
			t.Fatalf("clipped or overlapping action %q: %v", label, r)
		}
		end = r.X + r.W
	}
	d.snap.UpdateBusy = true
	d.snap.UpdateDetail.Phase = core.UpdateDownloading
	d.portInput = "unfinished"
	progress := d.snap
	progress.UpdateProgressOnly = true
	progress.UpdateDetail.Received, progress.UpdateDetail.BytesPerSecond = 5<<20, 2<<20
	d.applySnapshot(progress)
	win.SetDark(true)
	win.Frame()
	win.Advance(time.Second)
	if !win.HasText("5.0 MB / 10.0 MB") || !win.HasText("2.0 MB/s") || !win.HasText("50%") || d.portInput != "unfinished" {
		t.Fatal("transfer must update live without resetting form input")
	}
	if err := win.Click("后台下载"); err != nil {
		t.Fatal(err)
	}
	win.Advance(time.Second)
	tray := d.trayUpdateItem()
	if d.hasOpenModal() || tray.Hidden || tray.Disabled || tray.Label != "正在下载 50%" {
		t.Fatal("the tray must allow re-opening a background download")
	}
	tray.Click(tray, nil)
	win.Frame()
	win.Advance(time.Second)
	if !d.confirmDownloadUpdate || !win.HasText("取消下载") {
		t.Fatal("missing transfer actions")
	}
	d.snap.UpdateDetail.Phase = core.UpdatePreparing
	win.Frame()
	if win.HasText("取消下载") || !win.HasText("正在校验并准备更新") {
		t.Fatal("verification must not offer cancellation")
	}
	d.snap.UpdateBusy = false
	d.snap.UpdateDetail.Phase = core.UpdateManual
	win.Frame()
	if !win.HasText("打开所在文件夹") || win.HasText("跳过此版本") {
		t.Fatal("missing manual installation action")
	}
	d.snap.UpdateDetail.Phase = ""
	d.snap.UpdateReadyVersion, d.snap.UpdateAvailableVersion = "9.9.9", ""
	d.snap.UpdateManifestID = "signed-2"
	win.Frame()
	if d.confirmRestartUpdate || !win.HasText("更新状态已变化") {
		t.Fatal("same version and notes do not authorize a different package")
	}
}

// Exercise the user-facing controls against a signed loopback feed. Only the OS
// event queue and the executable being replaced are local stand-ins.
func TestUpdateDialogSignedDownload(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("FURCI_HOME", filepath.Join(home, "state"))
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv(core.EnvUpdateURL, "")
	t.Setenv(core.EnvUpdatePubKey, "")
	exe := filepath.Join(home, "Furci.exe")
	if err := os.WriteFile(exe, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	dist := t.TempDir()
	for _, name := range []string{"Furci-Windows-x64.zip", "Furci-macOS-Universal.zip"} {
		f, err := os.Create(filepath.Join(dist, name))
		if err != nil {
			t.Fatal(err)
		}
		z := zip.NewWriter(f)
		part, err := z.Create("Furci.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = part.Write([]byte("verified")); err != nil {
			t.Fatal(err)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		if err = f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	pub, priv, err := core.GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	var manifest atomic.Pointer[core.UpdateManifest]
	var downloads atomic.Int32
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			_ = json.NewEncoder(w).Encode(manifest.Load())
			return
		}
		path := filepath.Join(dist, filepath.Base(r.URL.Path))
		switch downloads.Add(1) {
		case 1:
			data, err := os.ReadFile(path)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write(data[:len(data)/2])
			w.(http.Flusher).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case 2:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		default:
			http.ServeFile(w, r, path)
		}
	}))
	defer srv.Close()
	defer close(release)
	m, err := core.BuildSignedManifest("9.9.9", dist, srv.URL, "v9.9.9：本地测试\n\n新增：\n- 查看下载进度", priv)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Store(&m)
	cfg := core.DefaultConfig()
	cfg.AutoPort, cfg.CustomPort = false, 1
	cfg.UpdateURL, cfg.UpdatePublicKey = srv.URL+"/latest.json", pub
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	ctrl := platform.NewController(exe, nil)
	d := NewDesktopUI(ctrl, false)
	d.page = pageSystem
	d.applySnapshot(ctrl.RefreshStatus(t.Context()))
	queue := make(chan func(), 64)
	d.postUI = func(fn func()) { queue <- fn }
	ctrl.SetOnUpdate(d.receiveSnapshot)
	win := ui.NewTester(d.View, minPanelWidth, minPanelHeight)
	click := func(label string) {
		t.Helper()
		if err := win.Click(label); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		win.Advance(time.Second)
	}
	wait := func(label string, ready func() bool) {
		t.Helper()
		timeout := time.After(5 * time.Second)
		for d.busy || !ready() {
			select {
			case fn := <-queue:
				fn()
				win.Frame()
			case <-timeout:
				t.Fatalf("%s: busy %v, status %q, error %q", label, d.busy, d.snap.UpdateStatus, d.updateError)
			}
		}
		win.Advance(time.Second)
	}
	for _, label := range []string{"跳过此版本", "明天提醒", "下载更新"} {
		click("检查更新")
		wait("review", func() bool { return d.confirmDownloadUpdate })
		if !win.HasText("查看下载进度") || downloads.Load() != 0 {
			t.Fatal("must show the actual signed notes before downloading")
		}
		click(label)
		if label != "下载更新" {
			wait(label, func() bool { return !d.hasOpenModal() && d.snap.UpdateAvailableVersion == "" })
		}
	}
	wait("partial", func() bool { return d.snap.UpdateDetail.Received > 0 })
	click("后台下载")
	if d.hasOpenModal() || !d.snap.UpdateBusy {
		t.Fatal("backgrounding a download canceled it")
	}
	label, _ := d.updateButtonLabel()
	click(label)
	click("取消下载")
	wait("cancel", func() bool { return d.snap.UpdateDetail.Phase == core.UpdateCanceled && !d.snap.UpdateBusy })
	if data, err := os.ReadFile(exe); err != nil || string(data) != "old" {
		t.Fatal("cancel modified the executable")
	}
	click("重新下载")
	wait("failure", func() bool { return d.snap.UpdateDetail.Phase == core.UpdateFailed && !d.snap.UpdateBusy })
	if !win.HasText("503") {
		t.Fatal("missing the failure reason")
	}
	click("重试下载")
	wait("restart decision", func() bool { return d.confirmRestartUpdate })
	if data, err := os.ReadFile(exe); err != nil || string(data) != "verified" || downloads.Load() != 3 || !win.HasText("查看下载进度") || d.IsQuitting() {
		t.Fatal("expected a verified install and a separate restart decision")
	}
	click("稍后再说")
	if d.hasOpenModal() || d.IsQuitting() || d.snap.UpdateReadyVersion != "9.9.9" {
		t.Fatal("deferring must keep the ready update")
	}
}
