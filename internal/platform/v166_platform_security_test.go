package platform

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"furci/internal/core"
)

func TestV166WFPStagedPathsAndTaskXMLVerification(t *testing.T) {
	if got := stagedWFPDirFrom(""); got != `C:\ProgramData\Furci` {
		t.Fatalf("stagedWFPDirFrom(\"\") = %q, want C:\\ProgramData\\Furci", got)
	}
	if got := stagedWFPHelperExePathFrom(""); got != `C:\ProgramData\Furci\bin\furci-wfp.exe` {
		t.Fatalf("stagedWFPHelperExePathFrom(\"\") = %q", got)
	}
	if got := stagedWFPHelperExePathFrom(`D:/ProgramData/`); got != `D:\ProgramData\Furci\bin\furci-wfp.exe` {
		t.Fatalf("stagedWFPHelperExePathFrom(D:/ProgramData/) = %q", got)
	}
	if got := stagedWFPDirFrom(`\\evil\share`); got != `C:\ProgramData\Furci` {
		t.Fatalf("stagedWFPDirFrom(UNC) = %q, want fallback C:\\ProgramData\\Furci", got)
	}

	staged := `C:\ProgramData\Furci\bin\furci-wfp.exe`
	doc, err := BuildWFPScheduledTaskXML(staged, "S-1-5-21-1000-1001")
	if err != nil {
		t.Fatalf("BuildWFPScheduledTaskXML: %v", err)
	}
	if !isExpectedWFPTaskCommand([]byte(doc), staged) {
		t.Fatal("isExpectedWFPTaskCommand rejected UTF-8 XML pointing to staged helper")
	}
	if !isExpectedWFPTaskCommand(EncodeTaskXMLUTF16LE(doc), staged) {
		t.Fatal("isExpectedWFPTaskCommand rejected UTF-16LE XML pointing to staged helper")
	}
	if isExpectedWFPTaskCommand([]byte(doc), `C:\Users\alice\Downloads\furci.exe`) {
		t.Fatal("isExpectedWFPTaskCommand falsely matched different binary path")
	}
	userDoc, err := BuildWFPScheduledTaskXML(`C:\Users\alice\Downloads\furci.exe`, "S-1-5-21-1000-1001")
	if err != nil {
		t.Fatalf("BuildWFPScheduledTaskXML(user): %v", err)
	}
	if isExpectedWFPTaskCommand([]byte(userDoc), staged) {
		t.Fatal("isExpectedWFPTaskCommand must reject user-writable legacy task command when staged helper is expected")
	}
}

func TestV166WFPAllowedResolvedBasenameAndDesiredFileSafety(t *testing.T) {
	for _, okPath := range []string{
		`C:\Users\alice\AppData\Local\AnthropicClaude\app-1.0\Claude.exe`,
		`C:\Users\alice\.local\bin\claude.exe`,
		`C:\Users\alice\AppData\Local\AnthropicClaude\Update.exe`,
		`C:\Users\alice\AppData\Local\AnthropicClaude\Updater.exe`,
		`C:\Users\alice\AppData\Local\AnthropicClaude\Squirrel.exe`,
	} {
		if !isAllowedWFPResolvedBasename(okPath) {
			t.Errorf("isAllowedWFPResolvedBasename(%q) = false, want true", okPath)
		}
	}
	for _, badPath := range []string{
		`C:\Windows\System32\svchost.exe`,
		`C:\Windows\System32\cmd.exe`,
		`C:\Users\alice\evil.dll`,
		`\\192.0.2.1\share\claude.exe`,
	} {
		if isAllowedWFPResolvedBasename(badPath) {
			t.Errorf("isAllowedWFPResolvedBasename(%q) = true, want false", badPath)
		}
	}

	// readWFPDesiredFile must reject oversized (> 4 KiB) files and symlinks.
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)
	oversized := `{"enabled":true,"binaryVersion":"` + strings.Repeat("a", maxWFPDesiredFileBytes) + `"}`
	if err := os.WriteFile(WFPDesiredStatePath(), []byte(oversized), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := LoadWFPDesiredState(); ok {
		t.Fatal("LoadWFPDesiredState must reject files exceeding 4 KiB")
	}

	if runtime.GOOS != "windows" {
		target := filepath.Join(t.TempDir(), "real.json")
		if err := os.WriteFile(target, []byte(`{"enabled":true}`), 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(WFPDesiredStatePath())
		if err := os.Symlink(target, WFPDesiredStatePath()); err != nil {
			t.Fatal(err)
		}
		if _, ok := LoadWFPDesiredState(); ok {
			t.Fatal("LoadWFPDesiredState must reject symlinked wfp_desired.json")
		}
		var cache wfpDesiredCache
		if _, ok := cache.Get(); ok {
			t.Fatal("wfpDesiredCache.Get must reject symlinked wfp_desired.json")
		}
	}
}

func TestV166WatchdogShutdownJoinsAsyncRefreshBeforeClosingRelay(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	refreshEntered := make(chan struct{}, 1)
	allowRefreshExit := make(chan struct{})
	var refreshFinished atomic.Bool

	ctrl := &Controller{
		adapter:       &stubAdapter{},
		selfExe:       "/tmp/fake-furci",
		profileRelays: make(map[string]*core.RelayServer),
		onUpdate: func(_ core.StatusSnapshot) {
			select {
			case refreshEntered <- struct{}{}:
			default:
			}
			<-allowRefreshExit
			refreshFinished.Store(true)
		},
	}

	ctrl.ensureWatchdogRunning()
	// Wait briefly until watchdogLoop registers watchdogRefreshCh so triggerWatchdogRefresh
	// dispatches to the async refresh goroutine rather than running RefreshStatus inline.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		ctrl.mu.RLock()
		ready := ctrl.watchdogRefreshCh != nil
		ctrl.mu.RUnlock()
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	ctrl.triggerWatchdogRefresh(context.Background())

	select {
	case <-refreshEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for async watchdog RefreshStatus goroutine to start")
	}

	shutdownDone := make(chan struct{})
	go func() {
		ctrl.Shutdown()
		close(shutdownDone)
	}()

	// While RefreshStatus is still blocked inside onUpdate, Shutdown() MUST wait and NOT return.
	select {
	case <-shutdownDone:
		t.Fatal("Shutdown returned before async watchdog RefreshStatus goroutine finished")
	case <-time.After(120 * time.Millisecond):
	}

	close(allowRefreshExit)
	select {
	case <-shutdownDone:
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not complete after async RefreshStatus unblocked")
	}
	if !refreshFinished.Load() {
		t.Fatal("Shutdown completed without joining async RefreshStatus goroutine")
	}
}
