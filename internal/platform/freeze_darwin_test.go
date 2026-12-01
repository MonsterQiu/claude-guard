//go:build darwin

package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"claude-guard-desktop/internal/core"
)

func darwinProcStopped(t *testing.T, pid int) bool {
	t.Helper()
	out, err := exec.Command("/bin/ps", "-o", "state=", "-p", itoa(pid)).Output()
	if err != nil {
		t.Fatalf("ps state for pid %d failed: %v", pid, err)
	}
	st := strings.TrimSpace(string(out))
	if st == "" || strings.HasPrefix(st, "Z") {
		t.Fatalf("pid %d unexpectedly exited or became zombie (state=%q)", pid, st)
	}
	return strings.HasPrefix(st, "T")
}

func itoa(v int) string {
	var buf [20]byte
	i := len(buf)
	for v >= 10 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	i--
	buf[i] = byte('0' + v)
	return string(buf[i:])
}

func waitDarwinProcStopped(t *testing.T, pid int, wantStopped bool) {
	t.Helper()
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if darwinProcStopped(t, pid) == wantStopped {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("pid %d stopped=%v did not reach wantStopped=%v", pid, darwinProcStopped(t, pid), wantStopped)
}

// TestRealDarwinFreezeCrashAndRestartAutoUnfreeze runs a real macOS process
// freeze -> simulated Guard crash -> restart recovery verification against an
// isolated child binary in a temp CLAUDE_GUARD_HOME (never touching ~/.claude-guard
// or any real /Applications/Claude.app).
func TestRealDarwinFreezeCrashAndRestartAutoUnfreeze(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	t.Setenv("CLAUDE_GUARD_SKIP_RC", "1")
	if err := os.MkdirAll(core.HomeDir(), 0o700); err != nil {
		t.Fatal(err)
	}

	fakeAppDir := filepath.Join(t.TempDir(), "IsolatedClaudeTest.app", "Contents", "MacOS")
	if err := os.MkdirAll(fakeAppDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(fakeAppDir, "claude-sleep-probe")
	if err := os.Symlink("/bin/sleep", fakeBin); err != nil {
		t.Fatal(err)
	}

	child := exec.Command(fakeBin, "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid
	reaped := false
	defer func() {
		if !reaped {
			_ = syscall.Kill(pid, syscall.SIGCONT)
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()

	waitDarwinProcStopped(t, pid, false)

	adapter := &darwinAdapter{pidPattern: regexp.QuoteMeta(fakeBin)}

	// 1. Guard #1 freezes the child (SIGSTOP + ~/.claude-guard/frozen) and crashes.
	guard1 := &Controller{adapter: adapter}
	if !guard1.adapter.FreezeClaudeDesktop() {
		t.Fatal("darwinAdapter.FreezeClaudeDesktop did not freeze isolated child")
	}
	guard1.markFrozen("代理断开急停")
	waitDarwinProcStopped(t, pid, true)
	if reason, ok := core.ClaudeFrozenMark(); !ok || reason != "代理断开急停" {
		t.Fatalf("expected freeze state file on disk, got ok=%v reason=%q", ok, reason)
	}

	// Simulate Guard #1 crash (drop guard1 without Shutdown) and restart Guard #2 with protection ON:
	// Guard #2 must adopt the freeze WITHOUT blindly unfreezing (zero leak window), then thaw once cleared.
	guard2 := &Controller{adapter: adapter}
	guard2.recoverFreeze(core.Config{Enabled: true})
	if !guard2.frozen || guard2.freezeReason != "代理断开急停" {
		t.Fatalf("guard2 with Enabled=true must take over freeze: frozen=%v reason=%q", guard2.frozen, guard2.freezeReason)
	}
	waitDarwinProcStopped(t, pid, true)
	if !guard2.adapter.ThawClaudeDesktop() {
		t.Fatal("darwinAdapter.ThawClaudeDesktop failed to send SIGCONT")
	}
	guard2.clearFrozen()
	waitDarwinProcStopped(t, pid, false)
	if _, ok := core.ClaudeFrozenMark(); ok {
		t.Fatal("clearFrozen must delete frozen state file")
	}

	// 2. Freeze again, simulate crash, and restart Guard #3 with protection OFF:
	// Guard #3 must immediately SIGCONT-unfreeze the child and remove the freeze mark.
	if !guard2.adapter.FreezeClaudeDesktop() {
		t.Fatal("second FreezeClaudeDesktop failed")
	}
	guard2.markFrozen("无代理裸开急停")
	waitDarwinProcStopped(t, pid, true)

	guard3 := &Controller{adapter: adapter}
	guard3.recoverFreeze(core.Config{Enabled: false})
	if guard3.frozen {
		t.Fatal("guard3 with Enabled=false must clear frozen state after auto-unfreeze")
	}
	if _, ok := core.ClaudeFrozenMark(); ok {
		t.Fatal("guard3 with Enabled=false must remove frozen state file")
	}
	waitDarwinProcStopped(t, pid, false)

	// Confirm the unfrozen child responds cleanly to SIGTERM without hanging.
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM to unfrozen child failed: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	select {
	case <-done:
		reaped = true
	case <-time.After(2 * time.Second):
		t.Fatal("unfrozen child process hung instead of exiting cleanly on SIGTERM")
	}
}
