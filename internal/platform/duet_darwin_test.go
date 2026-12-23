//go:build darwin

package platform

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParseDarwinClaudeDuetPIDs(t *testing.T) {
	ps := strings.Join([]string{
		"1 /Applications/Claude Duet.app/Contents/MacOS/Aibo",
		"1001 /Applications/Claude Duet.app/Contents/MacOS/Aibo",
		"1002 /Applications/Claude Duet.app/Contents/MacOS/Aibo -psn_0_99123",
		"1003 /Users/demo/Applications/Claude Duet.app/Contents/MacOS/Aibo --launch-mode=tray",
		"1004 /Users/John Doe/Applications/Claude Duet.app/Contents/MacOS/Aibo",
		"1005 /Applications/Claude Duet.app/Contents/Helpers/AiboHelper --daemon",
		"1006 /Applications/Claude Duet.app/Contents/Helpers/Claude Duet Helper.app/Contents/MacOS/Claude Duet Helper --type=utility",
		"9999 /Applications/Claude Duet.app/Contents/MacOS/Aibo",
		"2001 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890",
		"2002 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=renderer",
		"2003 /Applications/Claude.app/Contents/Helpers/chrome_crashpad_handler",
		"3001 vim /Applications/Claude Duet.app/Contents/MacOS/Aibo",
		"3002 /usr/bin/vim /Applications/Claude Duet.app/Contents/MacOS/Aibo",
		"3003 rg /Claude Duet.app/Contents/MacOS/Aibo",
		"3004 /opt/homebrew/bin/rg /Claude Duet.app/Contents/Helpers/",
		"3005 /usr/bin/grep -rn /Claude Duet.app/Contents/MacOS/Aibo /tmp",
		`3006 /bin/zsh -c "rg '/Claude Duet.app/Contents/MacOS/Aibo' /tmp"`,
		"3007 /bin/sh -c /Applications/Claude Duet.app/Contents/MacOS/Aibo",
		"3008 /Applications/Claude Duet.app/Contents/MacOS/AiboExtra",
		"3009 /Applications/Claude Duet.app/Contents/Resources/Aibo",
		"3010 /Applications/Claude Duet.app/Contents/Helpers/",
		"3011 /Applications/Claude Duet.app/Contents/Helpers/ --flag",
	}, "\n")

	got := parseDarwinClaudeDuetPIDs(ps, 9999, "")
	want := []int{1001, 1002, 1003, 1004, 1005, 1006}
	if !slices.Equal(got, want) {
		t.Fatalf("parseDarwinClaudeDuetPIDs = %v, want %v", got, want)
	}

	// Override regex matches only the targeted command line and rejects invalid patterns safely.
	gotOverride := parseDarwinClaudeDuetPIDs(ps, 9999, `AiboHelper`)
	if !slices.Equal(gotOverride, []int{1005}) {
		t.Fatalf("override pattern got %v, want [1005]", gotOverride)
	}
	if gotInvalid := parseDarwinClaudeDuetPIDs(ps, 9999, `[unclosed`); gotInvalid != nil {
		t.Fatalf("invalid override regex must return nil, got %v", gotInvalid)
	}
}

func TestDarwinFindClaudeDuetAppHookAndRunningPSHook(t *testing.T) {
	dCustom := &darwinAdapter{
		duetAppPathFn: func() string { return "/tmp/Mock/Claude Duet.app" },
	}
	if got := dCustom.FindClaudeDuetApp(); got != "/tmp/Mock/Claude Duet.app" {
		t.Fatalf("FindClaudeDuetApp with hook = %q, want /tmp/Mock/Claude Duet.app", got)
	}

	dEmpty := &darwinAdapter{
		duetAppPathFn: func() string { return "" },
	}
	if got := dEmpty.FindClaudeDuetApp(); got != "" {
		t.Fatalf("FindClaudeDuetApp with empty hook = %q, want empty", got)
	}

	dRunning := &darwinAdapter{
		psOutputFn: func() (string, error) {
			return "4201 /Applications/Claude Duet.app/Contents/MacOS/Aibo\n", nil
		},
	}
	if !dRunning.IsClaudeDuetRunning() {
		t.Fatal("expected IsClaudeDuetRunning=true for mocked Aibo process")
	}

	dNotRunning := &darwinAdapter{
		psOutputFn: func() (string, error) {
			return "4202 /Applications/Claude.app/Contents/MacOS/Claude\n4203 /usr/bin/vim /Applications/Claude Duet.app/Contents/MacOS/Aibo\n", nil
		},
	}
	if dNotRunning.IsClaudeDuetRunning() {
		t.Fatal("expected IsClaudeDuetRunning=false when only Claude.app and vim exist")
	}
}

// TestRealDarwinClaudeDuetFreezeAndThawIsolatedChild exercises real SIGSTOP / SIGCONT
// strictly against an isolated temp-dir symlink to /bin/sleep via duetPIDPattern,
// never touching any real /Applications/Claude Duet.app process.
func TestRealDarwinClaudeDuetFreezeAndThawIsolatedChild(t *testing.T) {
	fakeAppDir := filepath.Join(t.TempDir(), "IsolatedClaudeDuetTest.app", "Contents", "MacOS")
	if err := os.MkdirAll(fakeAppDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeBin := filepath.Join(fakeAppDir, "duet-sleep-probe")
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

	adapter := &darwinAdapter{duetPIDPattern: regexp.QuoteMeta(fakeBin)}
	if !adapter.IsClaudeDuetRunning() {
		t.Fatal("expected IsClaudeDuetRunning=true for isolated child")
	}

	if !adapter.FreezeClaudeDuet() {
		t.Fatal("FreezeClaudeDuet returned false for isolated child")
	}
	waitDarwinProcStopped(t, pid, true)

	if !adapter.ThawClaudeDuet() {
		t.Fatal("ThawClaudeDuet returned false for isolated child")
	}
	waitDarwinProcStopped(t, pid, false)

	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		t.Fatalf("SIGTERM to thawed child failed: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	select {
	case <-done:
		reaped = true
	case <-time.After(2 * time.Second):
		t.Fatal("thawed child process hung instead of exiting cleanly on SIGTERM")
	}

	if adapter.IsClaudeDuetRunning() {
		t.Fatal("expected IsClaudeDuetRunning=false after child exited")
	}
	if adapter.FreezeClaudeDuet() {
		t.Fatal("expected FreezeClaudeDuet=false when no target process exists")
	}
	if adapter.ThawClaudeDuet() {
		t.Fatal("expected ThawClaudeDuet=false when no target process exists")
	}
}
