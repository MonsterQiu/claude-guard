package uiapp

import (
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"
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
