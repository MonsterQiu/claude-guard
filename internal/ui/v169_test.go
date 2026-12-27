package uiapp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"furci/internal/platform"
)

// Where Claude Duet's app is installed, its buttons open that. The web version keeps a button of its own.
func TestV169_DuetButtonsOpenTheApp(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	opened := make(chan string, 4)
	realBrowser, realApp := openBrowser, openDuetApp
	t.Cleanup(func() { openBrowser, openDuetApp = realBrowser, realApp })
	openBrowser = func(_ *platform.Controller, _ context.Context, link string) (string, error) {
		opened <- link
		return "Chrome", nil
	}
	openDuetApp = func(*platform.Controller, context.Context) (bool, error) {
		opened <- "app"
		return true, errors.New("not opened")
	}
	want := func(from, what string) {
		t.Helper()
		select {
		case got := <-opened:
			if got != what {
				t.Errorf("%s: opened %q, want %q", from, got, what)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: opened nothing", from)
		}
	}
	snap := sampleSnapshot()
	snap.Platform, snap.BrowserName, snap.DuetAppInstalled = "darwin", "Chrome", true

	for _, tc := range []struct {
		page   string
		button string
		height int
		want   string
	}{
		{pageOverview, "打开 Duet", minPanelHeight, "app"},
		{pageGuard, "打开 Duet", 1100, "app"},
		{pageGuard, "网页版", 1100, platform.DuetWebURL},
	} {
		d := &DesktopUI{page: tc.page, snap: snap, hasSnap: true}
		if err := ui.NewTester(d.View, minPanelWidth, tc.height).Click(tc.button); err != nil {
			t.Fatalf("page %s, %s: %v", tc.page, tc.button, err)
		}
		want(tc.button, tc.want)
	}

	var labels []string
	d := &DesktopUI{snap: snap, hasSnap: true}
	for _, it := range d.buildTrayMenu().Items() {
		if strings.HasPrefix(it.Label, "打开 Duet") && !it.Hidden {
			labels = append(labels, it.Label)
		}
	}
	if len(labels) != 2 || labels[0] != "打开 Duet" || labels[1] != "打开 Duet（网页版）" {
		t.Errorf("the tray offers %q", labels)
	}

	// The app is there for those who have no browser that can be protected, too.
	snap.BrowserName = ""
	win := ui.NewTester((&DesktopUI{page: pageGuard, snap: snap, hasSnap: true}).View, minPanelWidth, 1100)
	if _, ok := win.Find("网页版"); ok {
		t.Error("the web version is offered without a browser for it")
	}
	if err := win.Click("打开 Duet"); err != nil {
		t.Fatal(err)
	}
	want("without a browser", "app")
}
