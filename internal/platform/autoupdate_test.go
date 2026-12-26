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
	srv            *httptest.Server
	pub            string
	downloads      atomic.Int32
	fail           atomic.Bool // the manifest answers 500
	failPackages   atomic.Bool // the packages answer 404
	pausePackage   atomic.Bool // wait for cancellation after a partial response
	pauseManifest  atomic.Bool
	corruptPackage atomic.Bool
	publish        func(version, notes string)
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
	var manifest atomic.Pointer[core.UpdateManifest]
	feed.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			if feed.pauseManifest.Load() {
				<-r.Context().Done()
				return
			}
			if feed.fail.Load() {
				http.Error(w, "boom", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(manifest.Load())
			return
		}
		feed.downloads.Add(1)
		if feed.failPackages.Load() {
			http.NotFound(w, r)
			return
		}
		path := filepath.Join(dist, filepath.Base(r.URL.Path))
		if feed.pausePackage.Load() || feed.corruptPackage.Load() {
			data, err := os.ReadFile(path)
			if err != nil {
				http.NotFound(w, r)
				return
			}
			if feed.pausePackage.Load() {
				_, _ = w.Write(data[:len(data)/2])
				w.(http.Flusher).Flush()
				<-r.Context().Done()
				return
			}
			data[0] ^= 1
			_, _ = w.Write(data)
			return
		}
		http.ServeFile(w, r, path)
	}))
	t.Cleanup(feed.srv.Close)
	feed.publish = func(version, notes string) {
		t.Helper()
		m, err := core.BuildSignedManifest(version, dist, feed.srv.URL, notes, priv)
		if err != nil {
			t.Fatal(err)
		}
		manifest.Store(&m)
	}
	feed.publish(version, "· 修复若干问题")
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

func TestUpdateDefaultOnlyNotifies(t *testing.T) {
	rig := newUpdateRig(t)
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	rig.ctrl.autoUpdateOnce(context.Background())
	notices, snap, exe := rig.state()
	if feed.downloads.Load() != 0 || exe != "exe-old" || snap.AutoUpdate || len(notices) != 1 ||
		snap.UpdateAvailableVersion != "9.9.9" || snap.UpdateNotes != "· 修复若干问题" {
		t.Fatalf("default must offer notes before downloading, got %d downloads, version %q", feed.downloads.Load(), snap.UpdateAvailableVersion)
	}
}

func enableAutoUpdate(t *testing.T) {
	t.Helper()
	cfg := core.LoadConfig()
	cfg.SetAutoUpdate(true)
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestManualUpdateCheckDoesNotScheduleDownload(t *testing.T) {
	rig := newUpdateRig(t)
	enableAutoUpdate(t)
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	rig.ctrl.updateKick = make(chan struct{}, 1)
	res, err := rig.ctrl.CheckAppUpdate(context.Background())
	if err != nil || !res.Available || !res.Verified || res.Notes != "· 修复若干问题" {
		t.Fatalf("manual check did not return the signed notes: %v", err)
	}
	if len(rig.ctrl.updateKick) != 0 || feed.downloads.Load() != 0 {
		t.Fatal("manual check started a download before confirmation")
	}
	rig.ctrl.autoUpdateOnce(context.Background())
	if feed.downloads.Load() != 0 || !core.LoadConfig().AutoUpdateEnabled() {
		t.Fatal("a scheduled check bypassed the decision or overwrote the user's setting")
	}
}

func TestAutoUpdate_InstallsOnceAndAnnouncesOnce(t *testing.T) {
	rig := newUpdateRig(t)
	enableAutoUpdate(t)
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
	if err := rig.ctrl.StartAppUpdateDownload(""); err == nil {
		t.Fatal("a download started without an update source")
	}
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.ctrl.CheckAppUpdate(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, reviewed, _ := rig.state()
	if reviewed.UpdateManifestID == "" || feed.downloads.Load() != 0 {
		t.Fatal("expected a signed offer and no download until confirmation")
	}
	if err := rig.ctrl.StartAppUpdateDownload("different"); err == nil {
		t.Fatal("accepted an unreviewed release")
	}
	if err := rig.ctrl.StartAppUpdateDownload(reviewed.UpdateManifestID); err != nil {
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
	if _, _, exe := rig.state(); exe != "exe-9.9.9" || feed.downloads.Load() != 1 {
		t.Fatalf("exe = %q, downloads = %d", exe, feed.downloads.Load())
	}
	// The file is in place before the final UI callback returns. Join it before
	// starting the next check, which must still reject overlapping operations.
	if ready := rig.waitForUpdate(t, "", false); ready.UpdateReadyVersion != "9.9.9" || ready.UpdateNotes != reviewed.UpdateNotes {
		t.Fatal("the completed download did not publish the reviewed release")
	}
	feed.publish("9.9.10", "另一版的说明")
	if _, err := rig.ctrl.CheckAppUpdate(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, s, _ := rig.state(); s.UpdateReadyVersion != "9.9.9" || s.UpdateNotes != reviewed.UpdateNotes {
		t.Fatal("restart would show another release's notes")
	}
}

func TestConfirmedDownloadRejectsChangedSignedNotes(t *testing.T) {
	rig := newUpdateRig(t)
	feed := newUpdateFeed(t, "9.9.9")
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	if _, err := rig.ctrl.CheckAppUpdate(context.Background()); err != nil {
		t.Fatal(err)
	}
	_, reviewed, _ := rig.state()
	feed.publish("9.9.9", "替换后的说明")
	if err := rig.ctrl.StartAppUpdateDownload(reviewed.UpdateManifestID); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		notices, s, exe := rig.state()
		if len(notices) > 0 {
			if s.UpdateBusy || !strings.Contains(s.UpdateStatus, "重新查看") || s.UpdateNotes != "替换后的说明" ||
				s.UpdateManifestID == reviewed.UpdateManifestID || feed.downloads.Load() != 0 || exe != "exe-old" {
				t.Fatal("the changed release must be offered again without downloading or installing it")
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("no changed-release notice")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestAutoUpdate_FailingDownloadLoggedOnce(t *testing.T) {
	rig := newUpdateRig(t)
	enableAutoUpdate(t)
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
	enableAutoUpdate(t)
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
	var reviewed atomic.Bool
	var manifest core.UpdateManifest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			if !reviewed.Load() {
				_ = json.NewEncoder(w).Encode(manifest)
				return
			}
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

	if _, err := rig.ctrl.CheckAppUpdate(context.Background()); err != nil {
		t.Fatal(err)
	}
	reviewed.Store(true)
	_, snap, _ := rig.state()
	if err := rig.ctrl.StartAppUpdateDownload(snap.UpdateManifestID); err != nil {
		t.Fatalf("first StartAppUpdateDownload failed: %v", err)
	}
	// Immediate double-click while checking must be rejected with errUpdateBusy.
	if err := rig.ctrl.StartAppUpdateDownload(snap.UpdateManifestID); err != errUpdateBusy {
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

// Use a closed loopback port so local proxy discovery cannot affect the test feed.
func updateFixture(t *testing.T) (*updateRig, *updateFeed) {
	t.Helper()
	rig, feed := newUpdateRig(t), newUpdateFeed(t, "9.9.9")
	cfg := core.DefaultConfig()
	cfg.AutoPort, cfg.CustomPort = false, 1
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := rig.ctrl.SaveUpdateSettings(feed.srv.URL, feed.pub); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { <-rig.ctrl.stopUpdateLoop() })
	return rig, feed
}

func (r *updateRig) review(t *testing.T) core.StatusSnapshot {
	t.Helper()
	if res, err := r.ctrl.CheckAppUpdate(t.Context()); err != nil || !res.Available || !res.Verified {
		t.Fatalf("check: %v, available %t, verified %t", err, res.Available, res.Verified)
	}
	_, snap, _ := r.state()
	if snap.UpdateManifestID == "" || snap.UpdateDetail.Size <= 0 || snap.UpdateDetail.Target == "" || snap.UpdateDetail.PublishedAt == "" {
		t.Fatal("missing signed release metadata")
	}
	return snap
}

func (r *updateRig) waitForUpdate(t *testing.T, phase core.UpdatePhase, busy bool) core.StatusSnapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, snap, _ := r.state()
		if snap.UpdateBusy == busy && snap.UpdateDetail.Phase == phase && (phase != core.UpdateDownloading || snap.UpdateDetail.Received > 0) {
			if busy {
				return snap
			}
			r.ctrl.updateMu.Lock()
			r.ctrl.updateMu.Unlock()
			return snap
		}
		if time.Now().After(deadline) {
			t.Fatalf("waiting for phase %q, busy %v: phase %q, status %q", phase, busy, snap.UpdateDetail.Phase, snap.UpdateStatus)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestUpdateCancelAndRetry(t *testing.T) {
	for _, stage := range []string{"confirm", "download", "automatic", "shutdown"} {
		t.Run(stage, func(t *testing.T) {
			rig, feed := updateFixture(t)
			enableAutoUpdate(t)
			feed.pausePackage.Store(true)
			phase := core.UpdateDownloading
			if stage == "automatic" {
				rig.ctrl.startUpdateLoop()
				rig.ctrl.kickUpdates()
			} else {
				id := rig.review(t).UpdateManifestID
				if stage == "confirm" {
					phase = core.UpdateConfirming
					feed.pauseManifest.Store(true)
				}
				if err := rig.ctrl.StartAppUpdateDownload(id); err != nil {
					t.Fatal(err)
				}
			}
			s := rig.waitForUpdate(t, phase, true)
			info := s.UpdateDetail
			if phase == core.UpdateDownloading && (info.Received != info.Size/2 || info.BytesPerSecond <= 0 || !s.UpdateProgressOnly) {
				t.Fatalf("expected half the signed size and a transfer rate, got %+v", info)
			}
			if rig.ctrl.SaveUpdateSettings("", "") != errUpdateBusy || rig.ctrl.DeferAppUpdate(s.UpdateManifestID, false) != errUpdateBusy {
				t.Fatal("a preference change interrupted a transfer")
			}
			if rig.ctrl.CancelAppUpdate("stale") {
				t.Fatal("a stale dialog canceled another release")
			}
			if stage == "shutdown" {
				select {
				case <-rig.ctrl.stopUpdateLoop():
				case <-time.After(5 * time.Second):
					t.Fatal("shutdown did not join the transfer")
				}
			} else {
				if !rig.ctrl.CancelAppUpdate(s.UpdateManifestID) || rig.ctrl.CancelAppUpdate(s.UpdateManifestID) {
					t.Fatal("expected cancellation exactly once")
				}
				canceled := rig.waitForUpdate(t, core.UpdateCanceled, false)
				if canceled.UpdateDetail.Received != 0 || canceled.UpdateDetail.BytesPerSecond != 0 {
					t.Fatal("canceled transfer retained progress")
				}
			}
			files, err := os.ReadDir(core.UpdateStagingDir("9.9.9"))
			if (err != nil && !os.IsNotExist(err)) || len(files) != 0 {
				t.Fatal("cancellation left a package or partial file")
			}
			notices, after, exe := rig.state()
			if after.UpdateReadyVersion != "" || after.UpdateBusy || exe != "exe-old" || len(notices) != 0 || len(core.LoadEvents()) > 0 {
				t.Fatalf("a canceled update had side effects: %q, %q", after.UpdateStatus, notices)
			}
			if stage == "shutdown" {
				return
			}
			feed.pausePackage.Store(false)
			feed.pauseManifest.Store(false)
			before := feed.downloads.Load()
			rig.ctrl.autoUpdateOnce(t.Context())
			if notices, _, _ := rig.state(); len(notices) != 0 || feed.downloads.Load() != before {
				t.Fatal("a scheduled check restarted a canceled download or notified again")
			}
			if err := rig.ctrl.StartAppUpdateDownload(s.UpdateManifestID); err != nil {
				t.Fatal(err)
			}
			ready := rig.waitForUpdate(t, "", false)
			if _, _, exe := rig.state(); ready.UpdateReadyVersion != "9.9.9" || ready.UpdateManifestID != s.UpdateManifestID || exe != "exe-9.9.9" || feed.downloads.Load() != before+1 {
				t.Fatal("retry did not install the approved release exactly once")
			}
		})
	}
}

func TestUpdateFailureRetryRevalidatesManifest(t *testing.T) {
	rig, feed := updateFixture(t)
	id := rig.review(t).UpdateManifestID
	feed.failPackages.Store(true)
	if err := rig.ctrl.StartAppUpdateDownload(id); err != nil {
		t.Fatal(err)
	}
	failed := rig.waitForUpdate(t, core.UpdateFailed, false)
	if !strings.Contains(failed.UpdateStatus, "404") || failed.UpdateManifestID != id {
		t.Fatal("failed download lost the status or the release identity")
	}
	feed.failPackages.Store(false)
	feed.publish("9.9.9", "changed since review")
	if err := rig.ctrl.StartAppUpdateDownload(id); err != nil {
		t.Fatal(err)
	}
	changed := rig.waitForUpdate(t, "", false)
	if changed.UpdateManifestID == id || feed.downloads.Load() != 1 || !strings.Contains(changed.UpdateStatus, "重新查看") {
		t.Fatal("retry downloaded a changed offer")
	}
	feed.corruptPackage.Store(true)
	if err := rig.ctrl.StartAppUpdateDownload(changed.UpdateManifestID); err != nil {
		t.Fatal(err)
	}
	failed = rig.waitForUpdate(t, core.UpdateFailed, false)
	if _, _, exe := rig.state(); exe != "exe-old" || !strings.Contains(failed.UpdateStatus, "SHA-256") || failed.UpdateReadyVersion != "" {
		t.Fatal("corrupt package must fail verification after receiving all bytes")
	}
	feed.corruptPackage.Store(false)
	if err := rig.ctrl.StartAppUpdateDownload(changed.UpdateManifestID); err != nil {
		t.Fatal(err)
	}
	ready := rig.waitForUpdate(t, "", false)
	feed.publish("9.9.10", "later")
	enableAutoUpdate(t)
	rig.ctrl.autoUpdateOnce(t.Context())
	if _, snap, exe := rig.state(); exe != "exe-9.9.9" || snap.UpdateReadyVersion != "9.9.9" || ready.UpdateNotes != snap.UpdateNotes || snap.UpdateAvailableVersion != "" || snap.UpdateManifestID != changed.UpdateManifestID || feed.downloads.Load() != 3 {
		t.Fatal("an automatic check replaced the verified release pending restart")
	}
}

func TestUpdateReminderSkipPersistsAndManualCheckRestores(t *testing.T) {
	rig, feed := updateFixture(t)
	s := rig.review(t)
	if rig.ctrl.DeferAppUpdate("old", false) == nil {
		t.Fatal("accepted a stale skip request")
	}
	if err := rig.ctrl.DeferAppUpdate(s.UpdateManifestID, false); err != nil {
		t.Fatal(err)
	}
	if _, snap, _ := rig.state(); snap.UpdateAvailableVersion != "" || snap.UpdateManifestID != "" || !strings.Contains(snap.UpdateStatus, "已跳过") {
		t.Fatal("offer not hidden after skipping")
	}
	home := core.HomeDir()
	next := newUpdateRig(t)
	t.Setenv("FURCI_HOME", home)
	enableAutoUpdate(t)
	feed.publish("9.9.9", "same version, new notes")
	next.ctrl.autoUpdateOnce(t.Context())
	if notices, snap, exe := next.state(); snap.UpdateAvailableVersion != "" || exe != "exe-old" || len(notices) != 0 || feed.downloads.Load() != 0 {
		t.Fatal("skipped version returned after restarting")
	}
	if manual := next.review(t); manual.UpdateAvailableVersion != "9.9.9" || feed.downloads.Load() != 0 {
		t.Fatal("the manual check must restore a skipped version without downloading")
	}
	feed.publish("9.9.10", "new version")
	next.ctrl.autoUpdateOnce(t.Context())
	if next.ctrl.UpdateReady() != "9.9.10" || feed.downloads.Load() != 1 {
		t.Fatal("skipping one release also skipped a newer release")
	}
}

func TestUpdateReminderTomorrowAndDue(t *testing.T) {
	zone := time.FixedZone("SGT", 8*3600)
	for _, day := range []string{"2026-12-31", "2028-02-28", "2026-04-30"} {
		now, err := time.ParseInLocation("2006-01-02 15:04", day+" 23:59", zone)
		if err != nil {
			t.Fatal(err)
		}
		want := now.Add(time.Minute + 9*time.Hour)
		if got := tomorrowMorning(now); got != want {
			t.Fatalf("tomorrow = %v, want %v", got, want)
		}
	}
	rig, feed := updateFixture(t)
	enableAutoUpdate(t)
	s := rig.review(t)
	if err := rig.ctrl.DeferAppUpdate(s.UpdateManifestID, true); err != nil {
		t.Fatal(err)
	}
	r := readReminder()
	if r.Version != "9.9.9" || r.Until != tomorrowMorning(time.Now()).Unix() {
		t.Fatal("wrong persisted reminder")
	}
	rig.ctrl.autoUpdateOnce(t.Context())
	if notices, snap, _ := rig.state(); len(notices) > 0 || snap.UpdateAvailableVersion != "" || feed.downloads.Load() != 0 {
		t.Fatal("reminded before the selected time")
	}
	for _, delta := range []time.Duration{time.Minute, -time.Minute} {
		r.Until = time.Now().Add(delta).Unix()
		data, _ := json.Marshal(r)
		if err := core.WriteFileAtomic(reminderFile(), data, 0600); err != nil {
			t.Fatal(err)
		}
		if delta > 0 {
			if delay := nextUpdateDelay(updateCheckEvery); delay > time.Minute || delay <= 0 {
				t.Fatal("a periodic check would miss the reminder")
			}
		}
	}
	rig.ctrl.autoUpdateOnce(t.Context())
	rig.ctrl.autoUpdateOnce(t.Context())
	if notices, snap, exe := rig.state(); len(notices) != 1 || snap.UpdateAvailableVersion != r.Version || snap.UpdateManifestID != s.UpdateManifestID || feed.downloads.Load() != 0 || exe != "exe-old" || readReminder().Version != "" {
		t.Fatal("a due reminder should offer once and wait for confirmation")
	}
}

func TestUpdateManualFileRechecked(t *testing.T) {
	rig, feed := updateFixture(t)
	rig.ctrl.selfExe = filepath.Join(t.TempDir(), "furci")
	if _, err := rig.ctrl.ApplyAppUpdate(t.Context()); err != nil {
		t.Fatal(err)
	}
	manual := rig.review(t)
	info := manual.UpdateDetail
	if info.Phase != core.UpdateManual || !core.MatchesUpdateFile(info.ManualPath, info.Size, info.ManualSHA256) {
		t.Fatal("no verified file for manual installation")
	}
	raw, _ := json.Marshal(manual)
	if strings.Contains(string(raw), filepath.Base(info.ManualPath)) || strings.Contains(string(raw), info.ManualSHA256) {
		t.Fatal("local file details leaked to the CLI")
	}
	if err := os.WriteFile(info.ManualPath, make([]byte, info.Size), 0600); err != nil {
		t.Fatal(err)
	}
	if checked := rig.review(t); checked.UpdateDetail.Phase != "" || checked.UpdateDetail.ManualPath != "" || feed.downloads.Load() != 1 {
		t.Fatal("a replaced package inherited the verified badge")
	}
}
