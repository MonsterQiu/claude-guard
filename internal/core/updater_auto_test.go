package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestResolveEffectiveUpdateSettings_BuiltinKeyWins(t *testing.T) {
	t.Setenv(EnvUpdateURL, "")
	t.Setenv(EnvUpdatePubKey, "")
	oldURL, oldKey := BuiltinUpdateURL, BuiltinUpdatePublicKey
	t.Cleanup(func() { BuiltinUpdateURL, BuiltinUpdatePublicKey = oldURL, oldKey })
	BuiltinUpdateURL, BuiltinUpdatePublicKey = "https://dl.example.com/cg/", "builtin-key"

	// A mirror in the config is used, but never a key from it (an activation code can set both).
	gotURL, gotKey := ResolveEffectiveUpdateSettings("https://mirror.example.com/latest.json", "config-key")
	if gotURL != "https://mirror.example.com/latest.json" || gotKey != "builtin-key" {
		t.Fatalf("with config = (%q, %q), want the mirror and the built-in key", gotURL, gotKey)
	}
	gotURL, gotKey = ResolveEffectiveUpdateSettings("", "")
	if gotURL != "https://dl.example.com/cg/latest.json" || gotKey != "builtin-key" {
		t.Fatalf("built-in only = (%q, %q)", gotURL, gotKey)
	}

	// Builds without a key (development, v1.4.x) take the config's.
	BuiltinUpdatePublicKey = ""
	if _, gotKey = ResolveEffectiveUpdateSettings("", "config-key"); gotKey != "config-key" {
		t.Fatalf("keyless build key = %q, want the config's", gotKey)
	}
}

// signedFeed serves a manifest of version for the packages in dist, signed with priv.
func signedFeed(t *testing.T, version, dist, priv string) *httptest.Server {
	t.Helper()
	var manifest UpdateManifest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/latest.json" {
			_ = json.NewEncoder(w).Encode(manifest)
			return
		}
		http.ServeFile(w, r, filepath.Join(dist, filepath.Base(r.URL.Path)))
	}))
	t.Cleanup(srv.Close)
	m, err := BuildSignedManifest(version, dist, srv.URL, "notes", priv)
	if err != nil {
		t.Fatal(err)
	}
	manifest = m
	return srv
}

// everyPlatformDist is a release directory holding the same .exe package under each platform's
// name, so that a feed of it offers an update on whatever OS the test runs, and whichever
// package that OS picks installs into an .exe.
func everyPlatformDist(t *testing.T, exeContent string) string {
	t.Helper()
	dist := t.TempDir()
	for _, name := range []string{"Furci-Windows-x64.zip", "Furci-macOS-Universal.zip"} {
		createTestZip(t, filepath.Join(dist, name), map[string][]byte{"Furci.exe": []byte(exeContent)})
	}
	return dist
}

func TestCheckForUpdate_RefusesWithoutPublicKey(t *testing.T) {
	_, priv, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv := signedFeed(t, "9.9.9", everyPlatformDist(t, "v9"), priv)

	res, m, err := CheckForUpdate(context.Background(), srv.URL+"/latest.json", "1.0.0", "", UpdateRoute{})
	if !errors.Is(err, ErrUpdateKeyMissing) || res.Available || m != nil {
		t.Fatalf("CheckForUpdate without a key = (%+v, %v, %v), want ErrUpdateKeyMissing", res, m, err)
	}
}

func TestInstallUpdate_ChecksSignaturesAndRemovesDownload(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	pub, priv, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv := signedFeed(t, "9.9.9", everyPlatformDist(t, "exe-v9"), priv)
	_, m, err := CheckForUpdate(context.Background(), srv.URL+"/latest.json", "1.0.0", pub, UpdateRoute{})
	if err != nil || m == nil {
		t.Fatalf("CheckForUpdate: %v", err)
	}

	exe := filepath.Join(t.TempDir(), "Furci.exe")
	if err := os.WriteFile(exe, []byte("exe-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := InstallUpdate(context.Background(), *m, otherPub, UpdateRoute{}, exe); err == nil {
		t.Fatal("InstallUpdate accepted a manifest that the given key did not sign")
	}
	if _, err := InstallUpdate(context.Background(), *m, "", UpdateRoute{}, exe); !errors.Is(err, ErrUpdateKeyMissing) {
		t.Fatalf("InstallUpdate without a key: %v", err)
	}

	res, err := InstallUpdate(context.Background(), *m, pub, UpdateRoute{}, exe)
	if err != nil || !res.Applied || res.StagedPath != "" {
		t.Fatalf("InstallUpdate = (%+v, %v)", res, err)
	}
	if got, _ := os.ReadFile(exe); string(got) != "exe-v9" {
		t.Fatalf("exe = %q after the update", got)
	}
	if _, err := os.Stat(UpdateStagingDir("9.9.9")); !os.IsNotExist(err) {
		t.Fatalf("the download of an installed update is left behind: %v", err)
	}
}

func TestCleanupUpdateDownloads(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	updates := filepath.Join(home, "updates")
	for _, name := range []string{"v1.4.1", "v1.4.2", "v1.5.0", "junk"} {
		if err := os.MkdirAll(filepath.Join(updates, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(updates, name, "pkg.zip"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(updates, ".cg-update-1.part"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	CleanupUpdateDownloads("1.4.2")
	entries, _ := os.ReadDir(updates)
	if len(entries) != 1 || entries[0].Name() != "v1.5.0" {
		t.Fatalf("after cleanup at 1.4.2: %v, want only v1.5.0 (not installed yet)", entries)
	}
	CleanupUpdateDownloads("1.5.0")
	if _, err := os.Stat(updates); !os.IsNotExist(err) {
		t.Fatalf("the empty updates directory stays: %v", err)
	}
}

func TestNoteRunningVersion(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	steps := []struct{ run, wantPrev string }{
		{"1.4.2", ""},      // first start: nothing to compare with
		{"1.4.2", ""},      // same version again
		{"1.5.0", "1.4.2"}, // updated
		{"1.4.9", ""},      // an older build started by hand is no update
		{"v1.5.1", "1.4.9"},
	}
	for _, s := range steps {
		if got := NoteRunningVersion(s.run); got != s.wantPrev {
			t.Fatalf("NoteRunningVersion(%q) = %q, want %q", s.run, got, s.wantPrev)
		}
	}

	gone := filepath.Join(t.TempDir(), "uninstalled")
	t.Setenv("FURCI_HOME", gone)
	NoteRunningVersion("1.5.0")
	if _, err := os.Stat(gone); !os.IsNotExist(err) {
		t.Fatalf("NoteRunningVersion recreated the removed state directory: %v", err)
	}
}

// runSwapHelper runs the macOS swap helper for an app process that exits after a moment and
// returns what the fake opener was called with ("" when it was not).
func runSwapHelper(t *testing.T, target, newApp, work string, relaunch bool) string {
	t.Helper()
	opened := filepath.Join(t.TempDir(), "opened")
	opener := filepath.Join(t.TempDir(), "opener.sh")
	if err := os.WriteFile(opener, []byte("#!/bin/sh\nprintf '%s' \"$1\" > '"+opened+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	app := exec.Command("sleep", "0.3")
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	if err := startBundleSwapHelper(app.Process.Pid, target, newApp, work, opener); err != nil {
		t.Fatal(err)
	}
	if relaunch && !RequestUpdateRelaunch() {
		t.Fatal("RequestUpdateRelaunch found no staged update")
	}
	_ = app.Wait() // reaped, the app's pid is gone for kill -0

	pendingBundleSwap.Lock()
	helper := pendingBundleSwap.helper
	pendingBundleSwap.helper, pendingBundleSwap.work = nil, ""
	pendingBundleSwap.Unlock()
	done := make(chan struct{})
	go func() { _, _ = helper.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = helper.Kill()
		t.Fatal("the swap helper did not finish")
	}
	got, _ := os.ReadFile(opened)
	return string(got)
}

func writeVersionFile(t *testing.T, app, v string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(app, "Contents"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "Contents", "v"), []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBundleSwapHelper_SwapsAndReopens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the swap helper is the macOS /bin/sh script")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "Furci.app")
	work := filepath.Join(dir, ".Furci.app.update-1")
	newApp := filepath.Join(work, "unpacked", "Furci.app")
	writeVersionFile(t, target, "old")
	writeVersionFile(t, newApp, "new")

	if opened := runSwapHelper(t, target, newApp, work, true); opened != target {
		t.Fatalf("opener got %q, want %q", opened, target)
	}
	if got, _ := os.ReadFile(filepath.Join(target, "Contents", "v")); string(got) != "new" {
		t.Fatalf("bundle holds %q after the swap", got)
	}
	// macOS lets only the new version delete the old one, once they are notarized.
	if got, _ := os.ReadFile(filepath.Join(work, "old", "Contents", "v")); string(got) != "old" {
		t.Fatalf("the helper touched the old version: it holds %q", got)
	}
	running := filepath.Join(target, "Contents", "MacOS", "Furci")
	inProgress := filepath.Join(dir, ".Furci.app.update-2")
	if err := os.Mkdir(inProgress, 0o755); err != nil {
		t.Fatal(err)
	}
	CleanupStaleBundleSwaps(running, time.Now())
	if _, err := os.Stat(work); !os.IsNotExist(err) {
		t.Fatalf("the replaced version is still there after the new one started: %v", err)
	}
	if _, err := os.Stat(inProgress); err != nil {
		t.Fatalf("the work directory of an update being staged is gone: %v", err)
	}
}

func TestBundleSwapHelper_FailedSwapKeepsOldAppAndNoRelaunchUnlessAsked(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the swap helper is the macOS /bin/sh script")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "Furci.app")
	work := filepath.Join(dir, ".Furci.app.update-2")
	writeVersionFile(t, target, "old")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(work, "unpacked", "Furci.app") // the new bundle is gone

	if opened := runSwapHelper(t, target, missing, work, false); opened != "" {
		t.Fatalf("opener called with %q without a relaunch request", opened)
	}
	if got, _ := os.ReadFile(filepath.Join(target, "Contents", "v")); string(got) != "old" {
		t.Fatalf("a failed swap left %q in place of the old bundle", got)
	}
}

func TestStartBundleSwapHelper_ReplacesEarlierHelper(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the swap helper is the macOS /bin/sh script")
	}
	dir := t.TempDir()
	app := exec.Command("sleep", "30")
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = app.Process.Kill(); _ = app.Wait() })
	work1, work2 := filepath.Join(dir, "w1"), filepath.Join(dir, "w2")
	for _, w := range []string{work1, work2} {
		if err := os.MkdirAll(w, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(dir, "Furci.app")
	if err := startBundleSwapHelper(app.Process.Pid, target, filepath.Join(work1, "new.app"), work1, "/bin/true"); err != nil {
		t.Fatal(err)
	}
	if err := startBundleSwapHelper(app.Process.Pid, target, filepath.Join(work2, "new.app"), work2, "/bin/true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		pendingBundleSwap.Lock()
		h := pendingBundleSwap.helper
		pendingBundleSwap.helper, pendingBundleSwap.work = nil, ""
		pendingBundleSwap.Unlock()
		if h != nil {
			_ = h.Kill()
			_, _ = h.Wait()
		}
	})
	if _, err := os.Stat(work1); !os.IsNotExist(err) {
		t.Fatalf("the replaced update's work directory stays: %v", err)
	}
	if !RequestUpdateRelaunch() {
		t.Fatal("no staged update after the second one")
	}
	if _, err := os.Stat(filepath.Join(work2, "relaunch")); err != nil {
		t.Fatalf("relaunch request not written to the current update: %v", err)
	}
	if strings.Contains(work1, work2) {
		t.Fatal("test directories overlap")
	}
}

// A user without a local proxy checks for updates through the dedicated IP, past the relay's
// Claude-only domain lock, which still turns other apps' requests for the update host away.
func TestUpdateRoute_DedicatedIPPastClaudeOnlyLock(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	pub, priv, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv := signedFeed(t, "9.9.9", everyPlatformDist(t, "v9"), priv)

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = upLn.Close() })
	var connects atomic.Int32
	counted := &countingListener{Listener: upLn, accepted: &connects}
	go serveMockHTTPConnectProxy(counted, "buyer", "secret")
	relay := NewRelayServer(UpstreamConfig{
		Protocol: "http",
		Host:     "127.0.0.1",
		Port:     upLn.Addr().(*net.TCPAddr).Port,
		Username: "buyer",
		Password: "secret",
		DialMode: DialDirect,
	}, nil, WithAllowClaudeOnly(true))
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(relay.Stop)

	// Another app, through the relay: the update host is not a Claude domain.
	relayURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	other := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(relayURL)}, Timeout: 5 * time.Second}
	if resp, err := other.Get(srv.URL + "/latest.json"); err == nil {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Fatal("the Claude-only relay let another app reach the update host")
		}
	}
	before := connects.Load()

	res, m, err := CheckForUpdate(context.Background(), srv.URL+"/latest.json", "1.0.0", pub, UpdateRoute{Dial: relay.DialUpstream})
	if err != nil || !res.Available || m == nil {
		t.Fatalf("CheckForUpdate through the dedicated IP = (%+v, %v)", res, err)
	}
	if connects.Load() <= before {
		t.Fatal("the check did not go through the dedicated IP")
	}
}

// When the dedicated IP fails, the request goes directly.
func TestUpdateRoute_FailingDialFallsBackToDirect(t *testing.T) {
	pub, priv, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	srv := signedFeed(t, "9.9.9", everyPlatformDist(t, "v9"), priv)

	var dials atomic.Int32
	failing := func(context.Context, string, string) (net.Conn, error) {
		dials.Add(1)
		return nil, errors.New("dedicated IP down")
	}
	res, _, err := CheckForUpdate(context.Background(), srv.URL+"/latest.json", "1.0.0", pub, UpdateRoute{Dial: failing})
	if err != nil || !res.Available || dials.Load() == 0 {
		t.Fatalf("fallback after a failed dial = (%+v, %v) after %d dials", res, err, dials.Load())
	}
}

// countingListener counts the connections a mock proxy accepts.
type countingListener struct {
	net.Listener
	accepted *atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return c, err
}

func TestUpdateProgressWaitsForResponseEnd(t *testing.T) {
	// This server writes the expected bytes but never finishes the chunked
	// response. While waiting for EOF the download must still be cancelable.
	const version = "9.9.9"
	t.Setenv("FURCI_HOME", t.TempDir())
	pub, priv, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dist := everyPlatformDist(t, "new")
	finalChunk := make(chan struct{})
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, err := os.ReadFile(filepath.Join(dist, filepath.Base(r.URL.Path)))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(data[:1])
		w.(http.Flusher).Flush()
		<-finalChunk
		_, _ = w.Write(data[1:])
		w.(http.Flusher).Flush()
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	defer srv.Close()
	defer close(stop)
	m, err := BuildSignedManifest(version, dist, srv.URL, "notes", priv)
	if err != nil {
		t.Fatal(err)
	}
	_, asset, ok := ResolvePlatformAsset(m, runtime.GOOS, runtime.GOARCH)
	if !ok {
		t.Fatal("missing test asset")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	received := make(chan int64, 8)
	done := make(chan error, 1)
	exe := filepath.Join(t.TempDir(), "Furci.exe")
	if err := os.WriteFile(exe, []byte("old"), 0755); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, err := InstallUpdateWithProgress(ctx, m, pub, UpdateRoute{}, exe, func(n int64) { received <- n })
		done <- err
	}()
	select {
	case n := <-received:
		close(finalChunk)
		if n != 1 {
			t.Fatalf("first chunk length %d", n)
		}
	case <-time.After(5 * time.Second):
		close(finalChunk)
		t.Fatal("no initial progress")
	}
	// Wait for the temporary file itself to contain all bytes before checking
	// the progress callback. Avoid reliance on scheduler timing or throughput.
	deadline := time.Now().Add(5 * time.Second)
	for {
		parts, _ := filepath.Glob(filepath.Join(UpdateStagingDir(version), "*.part"))
		if len(parts) == 1 {
			if st, err := os.Stat(parts[0]); err == nil && st.Size() == asset.Size {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("final bytes did not reach disk")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("cancel result %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("download did not stop")
	}
	if len(received) != 0 {
		t.Fatal("reached verification before the response ended")
	}
	if data, _ := os.ReadFile(exe); string(data) != "old" {
		t.Fatal("cancellation replaced the executable")
	}
	if files, err := os.ReadDir(UpdateStagingDir(version)); err != nil || len(files) > 0 {
		t.Fatal("canceled download was not cleaned up")
	}
}
