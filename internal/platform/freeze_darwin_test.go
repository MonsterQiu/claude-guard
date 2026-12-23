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

	"furci/internal/core"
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
// isolated child binary in a temp FURCI_HOME (never touching ~/.furci
// or any real /Applications/Claude.app).
func TestRealDarwinFreezeCrashAndRestartAutoUnfreeze(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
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

	// 1. Guard #1 freezes the child (SIGSTOP + ~/.furci/frozen) and crashes.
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

func TestDarwinFreezeExcludesNonBundleChildAndCopyExecutableUniqueTmp(t *testing.T) {
	// 1. P1-5: FreezeClaudeDesktop with isolated profile running MUST intersect MainTreePIDs
	// with /Claude.app/Contents/ bundle executables so non-bundle MCP servers/child tools
	// are never sent SIGSTOP (and stranded because ThawClaudeDesktop only scans bundle PIDs).
	child := exec.Command("/bin/sleep", "30")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	mcpPID := child.Process.Pid
	defer func() {
		_ = syscall.Kill(mcpPID, syscall.SIGCONT)
		_ = child.Process.Kill()
		_ = child.Wait()
	}()
	waitDarwinProcStopped(t, mcpPID, false)

	d := &darwinAdapter{
		psOutputFn: func() (string, error) {
			return strings.Join([]string{
				"999001 1 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890",
				itoa(mcpPID) + " 999001 /usr/local/bin/node /Users/demo/mcp-server/index.js",
				"999002 1 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891",
			}, "\n"), nil
		},
	}
	_ = d.FreezeClaudeDesktop()
	waitDarwinProcStopped(t, mcpPID, false)

	// 2. P0-3: scanUnprotected with ppid exempts ELECTRON_RUN_AS_NODE child of protected Claude.
	dChild := &darwinAdapter{
		psOutputFn: func() (string, error) {
			return strings.Join([]string{
				"5001 1 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890",
				"5002 5001 /Applications/Claude.app/Contents/MacOS/Claude /tmp/worker.js",
			}, "\n"), nil
		},
	}
	unprot, scanned := dChild.scanUnprotected()
	if !scanned || unprot {
		t.Fatalf("scanUnprotected must exempt protected child PID: unprot=%v scanned=%v", unprot, scanned)
	}

	// 3. P1-9: LaunchIsolatedClaudeDesktopSafe terminates a running profile on a different proxy port
	// before relaunching on the new port.
	var killed []int
	var openCalls [][]string
	terminated := false
	profileDir := filepath.Join(t.TempDir(), "profile-work")
	dProf := &darwinAdapter{
		psOutputFn: func() (string, error) {
			if !terminated {
				return strings.Join([]string{
					"7001 1 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=" + profileDir + " --proxy-server=http://127.0.0.1:7890",
					"7002 7001 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=renderer",
					"8001 1 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890",
				}, "\n"), nil
			}
			return "8001 1 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890", nil
		},
		killPIDsFn: func(pids []int) {
			killed = append(killed, pids...)
			terminated = true
		},
		openCmdFn: func(args []string) ([]byte, error) {
			openCalls = append(openCalls, append([]string(nil), args...))
			return nil, nil
		},
	}
	if err := dProf.LaunchIsolatedClaudeDesktopSafe("/Applications/Claude.app", profileDir, 17891, "http://127.0.0.1:17891", "America/Los_Angeles", true); err != nil {
		t.Fatalf("LaunchIsolatedClaudeDesktopSafe failed: %v", err)
	}
	if len(killed) != 2 || killed[0] != 7001 || killed[1] != 7002 {
		t.Fatalf("expected stale-port profile tree [7001 7002] terminated (leaving main 8001 untouched), got %v", killed)
	}
	if len(openCalls) != 1 {
		t.Fatalf("expected 1 open call after terminating stale-port profile, got %d", len(openCalls))
	}

	// 4. P1-9: copyExecutable uses unique temp files and replaces dst atomically even if dst+".tmp" exists.
	tmpDir := t.TempDir()
	src := filepath.Join(tmpDir, "src-bin")
	dst := filepath.Join(tmpDir, "furci-core")
	fixedTmp := dst + ".tmp"
	if err := os.WriteFile(src, []byte("new-binary-bytes"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fixedTmp, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyExecutable(src, dst); err != nil {
		t.Fatalf("copyExecutable failed: %v", err)
	}
	gotDst, err := os.ReadFile(dst)
	if err != nil || string(gotDst) != "new-binary-bytes" {
		t.Fatalf("copyExecutable dst mismatch: %q err=%v", string(gotDst), err)
	}
	gotFixed, err := os.ReadFile(fixedTmp)
	if err != nil || string(gotFixed) != "untouched" {
		t.Fatalf("copyExecutable must not collide with fixed dst+.tmp: %q err=%v", string(gotFixed), err)
	}
}
