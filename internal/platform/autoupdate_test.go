package platform

import (
	"archive/zip"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"furci/internal/core"
)

// updateFeed serves a signed release of version whose packages each hold Furci.exe, under
// every platform's name, so that the .exe target of these tests updates on every OS. It counts
// package downloads; fail makes the manifest answer 500.
type updateFeed struct {
	srv          *httptest.Server
	pub          string
	downloads    atomic.Int32
	fail         atomic.Bool // the manifest answers 500
	failPackages atomic.Bool // the packages answer 404
}

func newUpdateFeed(t *testing.T, version string) *updateFeed {
	t.Helper()
	pub, priv, err := core.GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dist := t.TempDir()
	for _, name := range []string{"Furci-Windows-x64.zip", "Furci-macOS-Universal.zip"} {
		f, err := os.Create(filepath.Join(dist, name))
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		w, _ := zw.Create("Furci.exe")
		_, _ = w.Write([]byte("exe-" + version))
		_ = zw.Close()
		_ = f.Close()
	}
	feed := &updateFeed{pub: pub}
	var manifest core.UpdateManifest
	feed.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			if feed.fail.Load() {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(manifest)
			return
		}
		feed.downloads.Add(1)
		if feed.failPackages.Load() {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(dist, filepath.Base(r.URL.Path)))
	}))
	t.Cleanup(feed.srv.Close)
	m, err := core.BuildSignedManifest(version, dist, feed.srv.URL, "· 修复若干问题", priv)
	if err != nil {
		t.Fatal(err)
	}
	manifest = m
	return feed
}

// updateRig is a controller updating the .exe it pretends to run from, recording its
// notifications and the snapshots it hands the UI.
type updateRig struct {
	ctrl *Controller
	exe  string

	mu      sync.Mutex
	notices []string
	snap    core.StatusSnapshot
}

func newUpdateRig(t *testing.T) *updateRig {
	t.Helper()
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv(core.EnvUpdateURL, "")
	t.Setenv(core.EnvUpdatePubKey, "")
	rig := &updateRig{exe: filepath.Join(t.TempDir(), "Furci.exe")}
	if err := os.WriteFile(rig.exe, []byte("exe-old"), 0o755); err != nil {
		t.Fatal(err)
	}
	rig.ctrl = &Controller{
		adapter:       noSystemProxy{},
		selfExe:       rig.exe,
		profileRelays: map[string]*core.RelayServer{},
		lastSnapshot:  core.StatusSnapshot{Version: core.Version},
		notify: func(title, _ string) {
			rig.mu.Lock()
			rig.notices = append(rig.notices, title)
			rig.mu.Unlock()
		},
	}
	rig.ctrl.SetOnUpdate(func(s core.StatusSnapshot) {
		rig.mu.Lock()
		rig.snap = s
		rig.mu.Unlock()
	})
	return rig
}

func (r *updateRig) state() (notices []string, snap core.StatusSnapshot, exe string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	data, _ := os.ReadFile(r.exe)
	return append([]string(nil), r.notices...), r.snap, string(data)
}

func TestAutoUpdate_InstallsOnceAndAnnouncesOnce(t *testing.T) {
	rig := newUpdateRig(t)
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}

	if next := rig.ctrl.autoUpdateOnce(context.Background()); next != updateCheckEvery {
		t.Fatalf("next check in %v, want %v", next, updateCheckEvery)
	}
	notices, snap, exe := rig.state()
	if exe != "exe-9.9.9" || feed.downloads.Load() != 1 {
		t.Fatalf("exe = %q after %d downloads", exe, feed.downloads.Load())
	}
	if rig.ctrl.UpdateReady() != "9.9.9" || snap.UpdateReadyVersion != "9.9.9" || snap.UpdateAvailableVersion != "" ||
		snap.UpdateBusy || !snap.UpdateConfigured || !snap.AutoUpdate || snap.UpdateNotes == "" {
		t.Fatalf("snapshot after the install: %+v", snap)
	}
	if len(notices) != 1 || notices[0] != "Furci 新版本已就绪" {
		t.Fatalf("notifications = %q", notices)
	}

	// The next check finds the release installed: no download, no second notification.
	rig.ctrl.autoUpdateOnce(context.Background())
	if notices, _, _ := rig.state(); feed.downloads.Load() != 1 || len(notices) != 1 {
		t.Fatalf("second check: %d downloads, notifications %q", feed.downloads.Load(), notices)
	}
}

func TestAutoUpdate_OffAnnouncesAndWaitsForTheUser(t *testing.T) {
	rig := newUpdateRig(t)
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	cfg := core.LoadConfig()
	cfg.SetAutoUpdate(false)
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	rig.ctrl.autoUpdateOnce(context.Background())
	rig.ctrl.autoUpdateOnce(context.Background())
	notices, snap, exe := rig.state()
	if feed.downloads.Load() != 0 || exe != "exe-old" {
		t.Fatalf("automatic updates off, yet %d downloads and exe %q", feed.downloads.Load(), exe)
	}
	if len(notices) != 1 || notices[0] != "发现 Furci 新版本 v9.9.9" {
		t.Fatalf("notifications = %q", notices)
	}
	if snap.UpdateAvailableVersion != "9.9.9" || snap.AutoUpdate || snap.UpdateReadyVersion != "" {
		t.Fatalf("snapshot: %+v", snap)
	}

	summary, err := rig.ctrl.ApplyAppUpdate(context.Background())
	if err != nil || !strings.Contains(summary, "9.9.9") {
		t.Fatalf("ApplyAppUpdate = (%q, %v)", summary, err)
	}
	notices, snap, exe = rig.state()
	if exe != "exe-9.9.9" || snap.UpdateReadyVersion != "9.9.9" || snap.UpdateAvailableVersion != "" {
		t.Fatalf("after the manual download: exe %q, snapshot %+v", exe, snap)
	}
	// Announcing the release earlier does not keep its "ready" notification back.
	if len(notices) != 2 || notices[1] != "Furci 新版本已就绪" {
		t.Fatalf("notifications = %q", notices)
	}
}

func TestStartAppUpdateDownload_RunsInTheBackground(t *testing.T) {
	rig := newUpdateRig(t)
	if err := rig.ctrl.StartAppUpdateDownload(); err == nil {
		t.Fatal("a download started without an update source")
	}
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	if err := rig.ctrl.StartAppUpdateDownload(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for rig.ctrl.UpdateReady() != "9.9.9" {
		if time.Now().After(deadline) {
			_, snap, _ := rig.state()
			t.Fatalf("background download never finished: %+v", snap)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, _, exe := rig.state(); exe != "exe-9.9.9" {
		t.Fatalf("exe = %q", exe)
	}
}

func TestAutoUpdate_FailingDownloadLoggedOnce(t *testing.T) {
	rig := newUpdateRig(t)
	feed := newUpdateFeed(t, "9.9.9")
	feed.failPackages.Store(true)
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if next := rig.ctrl.autoUpdateOnce(context.Background()); next != updateRetryAfter {
			t.Fatalf("failed download: next check in %v, want %v", next, updateRetryAfter)
		}
	}
	logged := 0
	for _, ev := range core.LoadEvents() {
		if ev.Title == "更新下载失败" {
			logged++
		}
	}
	_, snap, exe := rig.state()
	if logged != 1 || feed.downloads.Load() != 3 || exe != "exe-old" || !strings.HasPrefix(snap.UpdateStatus, "更新下载失败") {
		t.Fatalf("%d failure events after %d downloads, exe %q, status %q", logged, feed.downloads.Load(), exe, snap.UpdateStatus)
	}
}

func TestAutoUpdate_UnconfiguredAndFailedChecks(t *testing.T) {
	rig := newUpdateRig(t)
	if next := rig.ctrl.autoUpdateOnce(context.Background()); next != updateCheckEvery {
		t.Fatalf("unconfigured: next check in %v", next)
	}
	rig.ctrl.publishUpdate()
	if _, snap, _ := rig.state(); snap.UpdateConfigured || snap.UpdateStatus != "未配置更新源，无法自动更新" {
		t.Fatalf("unconfigured snapshot: %+v", snap)
	}

	feed := newUpdateFeed(t, "9.9.9")
	feed.fail.Store(true)
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	if next := rig.ctrl.autoUpdateOnce(context.Background()); next != updateRetryAfter {
		t.Fatalf("failed check: next check in %v, want %v", next, updateRetryAfter)
	}
	if _, snap, _ := rig.state(); !strings.HasPrefix(snap.UpdateStatus, "检查更新失败") || snap.UpdateBusy {
		t.Fatalf("failed check snapshot: %+v", snap)
	}
}

func TestUpdateLoop_KickChecksNow(t *testing.T) {
	rig := newUpdateRig(t)
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	rig.ctrl.startUpdateLoop()
	defer rig.ctrl.stopUpdateLoop()
	rig.ctrl.kickUpdates() // instead of waiting for the first check, minutes after start

	deadline := time.Now().Add(15 * time.Second)
	for rig.ctrl.UpdateReady() != "9.9.9" {
		if time.Now().After(deadline) {
			_, snap, _ := rig.state()
			t.Fatalf("no update installed after a kick: %+v", snap)
		}
		time.Sleep(20 * time.Millisecond)
	}
	<-rig.ctrl.stopUpdateLoop()
	rig.ctrl.kickUpdates() // a stopped loop ignores kicks
}

func TestUpdateRoute_LocalProxyThenDedicatedIP(t *testing.T) {
	rig := newUpdateRig(t)
	open, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	cfg := core.DefaultConfig()
	cfg.AutoPort, cfg.CustomPort = false, closedPort // no local proxy, whatever this machine runs
	cfg.ChannelMode = core.ChannelUpstream
	cfg.Upstream = core.UpstreamConfig{Protocol: "http", Host: "198.51.100.7", Port: 8080, Username: "u", Password: "p", DialMode: core.DialDirect}
	rig.ctrl.relay = core.NewRelayServer(cfg.Upstream, nil, core.WithAllowClaudeOnly(true))

	if r := rig.ctrl.updateRoute(cfg); r.Dial == nil || r.LocalProxyPort != 0 {
		t.Fatalf("no local proxy, dedicated IP in use: route %+v, want the dedicated IP", r)
	}

	withProxy := cfg
	withProxy.CustomPort = open.Addr().(*net.TCPAddr).Port
	if r := rig.ctrl.updateRoute(withProxy); r.LocalProxyPort != withProxy.CustomPort || r.Dial != nil {
		t.Fatalf("local proxy open: route %+v, want the local proxy", r)
	}

	local := cfg
	local.ChannelMode = core.ChannelLocal
	if r := rig.ctrl.updateRoute(local); r.Dial != nil || r.LocalProxyPort != 0 {
		t.Fatalf("local channel, no proxy: route %+v, want direct", r)
	}
}

func TestStartAppUpdateDownload_DoubleClickGuardAndStopUpdateLoopWait(t *testing.T) {
	rig := newUpdateRig(t)
	pub, priv, err := core.GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	manifestStarted := make(chan struct{}, 4)
	releaseManifest := make(chan struct{})
	var reqCount atomic.Int32
	var manifest core.UpdateManifest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			reqCount.Add(1)
			select {
			case manifestStarted <- struct{}{}:
			default:
			}
			select {
			case <-releaseManifest:
			case <-r.Context().Done():
				return
			}
			_ = json.NewEncoder(w).Encode(manifest)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)

	dist := t.TempDir()
	for _, name := range []string{"Furci-Windows-x64.zip", "Furci-macOS-Universal.zip"} {
		f, err := os.Create(filepath.Join(dist, name))
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		w, _ := zw.Create("Furci.exe")
		_, _ = w.Write([]byte("exe-9.9.9"))
		_ = zw.Close()
		_ = f.Close()
	}
	manifest, err = core.BuildSignedManifest("9.9.9", dist, srv.URL, "notes", priv)
	if err != nil {
		t.Fatal(err)
	}
	if err := rig.ctrl.SaveUpdateSettings(srv.URL, pub); err != nil {
		t.Fatal(err)
	}

	if err := rig.ctrl.StartAppUpdateDownload(); err != nil {
		t.Fatalf("first StartAppUpdateDownload failed: %v", err)
	}
	// Immediate double-click while checking must be rejected with errUpdateBusy.
	if err := rig.ctrl.StartAppUpdateDownload(); err != errUpdateBusy {
		t.Fatalf("second StartAppUpdateDownload = %v, want %v", err, errUpdateBusy)
	}
	select {
	case <-manifestStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("manual update download did not start manifest request")
	}
	if reqCount.Load() != 1 {
		t.Fatalf("expected 1 manifest request after double-click, got %d", reqCount.Load())
	}

	// stopUpdateLoop must cancel and wait for the manually started download goroutine.
	stopped := rig.ctrl.stopUpdateLoop()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		close(releaseManifest)
		t.Fatal("stopUpdateLoop did not cancel and join StartAppUpdateDownload goroutine")
	}
	close(releaseManifest)
}
