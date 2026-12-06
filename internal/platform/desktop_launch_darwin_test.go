//go:build darwin

package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDarwinLaunchClaudeDesktopSafeFocusesExistingAndVerifiesFreshLaunch(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	const appPath = "/Applications/Claude.app"

	t.Run("already protected on same port activates window without duplicate args", func(t *testing.T) {
		var openCalls [][]string
		d := &darwinAdapter{
			psOutputFn: func() (string, error) {
				return "51234 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890 --proxy-bypass-list=localhost;127.0.0.1;[::1]", nil
			},
			openCmdFn: func(args []string) ([]byte, error) {
				openCalls = append(openCalls, append([]string(nil), args...))
				return nil, nil
			},
		}
		err := d.LaunchClaudeDesktopSafe(appPath, 17890, "http://127.0.0.1:17890", "America/Los_Angeles", true)
		if err != nil {
			t.Fatalf("LaunchClaudeDesktopSafe failed: %v", err)
		}
		if len(openCalls) != 1 || !slices.Equal(openCalls[0], []string{"-a", appPath}) {
			t.Fatalf("expected single plain `open -a %s` call, got %v", appPath, openCalls)
		}
	})

	t.Run("fresh launch passes bypass list and waits for running process", func(t *testing.T) {
		var openCalls [][]string
		var polls atomic.Int32
		d := &darwinAdapter{
			launchWaitBudget: 120 * time.Millisecond,
			psOutputFn: func() (string, error) {
				return "", nil
			},
			openCmdFn: func(args []string) ([]byte, error) {
				openCalls = append(openCalls, append([]string(nil), args...))
				return nil, nil
			},
			runningCheckFn: func() bool {
				return polls.Add(1) >= 2
			},
		}
		err := d.LaunchClaudeDesktopSafe(appPath, 17890, "http://127.0.0.1:17890", "America/Los_Angeles", true)
		if err != nil {
			t.Fatalf("fresh LaunchClaudeDesktopSafe failed: %v", err)
		}
		if len(openCalls) != 1 {
			t.Fatalf("expected 1 open call, got %d", len(openCalls))
		}
		got := openCalls[0]
		if !slices.Contains(got, "--proxy-server=http://127.0.0.1:17890") ||
			!slices.Contains(got, "--proxy-bypass-list=localhost;127.0.0.1;[::1]") ||
			!slices.Contains(got, "--force-webrtc-ip-handling-policy=disable_non_proxied_udp") {
			t.Fatalf("missing expected proxy/webrtc flags in %v", got)
		}
	})

	t.Run("port change restarts main instance while keeping isolated profile untouched", func(t *testing.T) {
		var killed []int
		var openCalls [][]string
		restarted := false
		d := &darwinAdapter{
			launchWaitBudget: 90 * time.Millisecond,
			psOutputFn: func() (string, error) {
				if !restarted {
					return strings.Join([]string{
						"41001 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:7890",
						"41002 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/tmp/prof1 --proxy-server=http://127.0.0.1:17891",
					}, "\n"), nil
				}
				return "41002 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/tmp/prof1 --proxy-server=http://127.0.0.1:17891", nil
			},
			killPIDsFn: func(pids []int) {
				killed = append(killed, pids...)
				restarted = true
			},
			openCmdFn: func(args []string) ([]byte, error) {
				openCalls = append(openCalls, append([]string(nil), args...))
				return nil, nil
			},
			runningCheckFn: func() bool { return true },
		}
		if err := d.LaunchClaudeDesktopSafe(appPath, 17890, "http://127.0.0.1:17890", "America/New_York", true); err != nil {
			t.Fatalf("restart LaunchClaudeDesktopSafe failed: %v", err)
		}
		if !slices.Equal(killed, []int{41001}) {
			t.Fatalf("expected only main PID 41001 terminated, got %v", killed)
		}
		if len(openCalls) != 1 || openCalls[0][0] != "-n" {
			t.Fatalf("expected `-n` when isolated profile is already running, got %v", openCalls)
		}
	})

	t.Run("RestartClaudeDesktopSafe restarts even when proxy port matches (e.g. TZ/locale change)", func(t *testing.T) {
		var killed []int
		var openCalls [][]string
		restarted := false
		d := &darwinAdapter{
			launchWaitBudget: 90 * time.Millisecond,
			psOutputFn: func() (string, error) {
				if !restarted {
					return "51234 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890", nil
				}
				return "", nil
			},
			killPIDsFn: func(pids []int) {
				killed = append(killed, pids...)
				restarted = true
			},
			openCmdFn: func(args []string) ([]byte, error) {
				openCalls = append(openCalls, append([]string(nil), args...))
				return nil, nil
			},
			runningCheckFn: func() bool { return true },
		}
		if err := d.RestartClaudeDesktopSafe(appPath, 17890, "http://127.0.0.1:17890", "Asia/Tokyo", false); err != nil {
			t.Fatalf("RestartClaudeDesktopSafe failed: %v", err)
		}
		if !slices.Equal(killed, []int{51234}) {
			t.Fatalf("expected PID 51234 terminated on forced restart, got %v", killed)
		}
		if len(openCalls) != 1 || !slices.Contains(openCalls[0], "TZ=Asia/Tokyo") {
			t.Fatalf("expected fresh launch with TZ=Asia/Tokyo, got %v", openCalls)
		}
	})

	t.Run("returns clear error when OS refuses launch or process never starts", func(t *testing.T) {
		d := &darwinAdapter{
			launchWaitBudget: 80 * time.Millisecond,
			psOutputFn:       func() (string, error) { return "", nil },
			openCmdFn:        func([]string) ([]byte, error) { return nil, nil },
			runningCheckFn:   func() bool { return false },
		}
		err := d.LaunchClaudeDesktopSafe(appPath, 17890, "http://127.0.0.1:17890", "", false)
		if err == nil || !strings.Contains(err.Error(), "未能启动") {
			t.Fatalf("expected clear non-start error, got %v", err)
		}
	})

	t.Run("returns clear error when process exits immediately after launch", func(t *testing.T) {
		var calls atomic.Int32
		d := &darwinAdapter{
			launchWaitBudget: 90 * time.Millisecond,
			psOutputFn:       func() (string, error) { return "", nil },
			openCmdFn:        func([]string) ([]byte, error) { return nil, nil },
			runningCheckFn: func() bool {
				return calls.Add(1) == 1
			},
		}
		err := d.LaunchClaudeDesktopSafe(appPath, 17890, "http://127.0.0.1:17890", "", false)
		if err == nil || !strings.Contains(err.Error(), "立即退出") {
			t.Fatalf("expected immediate-exit error, got %v", err)
		}
	})

	t.Run("propagates open command failure", func(t *testing.T) {
		d := &darwinAdapter{
			psOutputFn: func() (string, error) { return "", nil },
			openCmdFn: func([]string) ([]byte, error) {
				return []byte("LSOpenURLsWithRole() failed with error -10810"), errors.New("exit status 1")
			},
		}
		err := d.LaunchClaudeDesktopSafe(appPath, 17890, "http://127.0.0.1:17890", "", false)
		if err == nil || !strings.Contains(err.Error(), "LSOpenURLsWithRole") {
			t.Fatalf("expected open failure detail in error, got %v", err)
		}
	})
}

func TestRealDarwinAppBundleOpenAndFocusIsolation(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	tmp := t.TempDir()
	srcFile := filepath.Join(tmp, "fakeapp.go")
	src := `package main
import (
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)
func main() {
	if out := os.Getenv("FAKE_CLAUDE_LOG"); out != "" {
		f, err := os.OpenFile(out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = f.WriteString(strings.Join(os.Args[1:], " ") + "\n")
			_ = f.Close()
		}
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-sig:
	case <-time.After(15 * time.Second):
	}
}
`
	if err := os.WriteFile(srcFile, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}

	appDir := filepath.Join(tmp, "CGLaunchProbe.app")
	macOSDir := filepath.Join(appDir, "Contents", "MacOS")
	if err := os.MkdirAll(macOSDir, 0o755); err != nil {
		t.Fatal(err)
	}
	exePath := filepath.Join(macOSDir, "CGLaunchProbe")
	buildCmd := exec.Command("go", "build", "-o", exePath, srcFile)
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build fake app failed: %v (%s)", err, string(out))
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.furci.launchprobe.test</string>
  <key>CFBundleExecutable</key><string>CGLaunchProbe</string>
  <key>CFBundleName</key><string>CGLaunchProbe</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>LSUIElement</key><true/>
</dict></plist>
`
	if err := os.WriteFile(filepath.Join(appDir, "Contents", "Info.plist"), []byte(plist), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/usr/bin/codesign", "--force", "--deep", "-s", "-", appDir).CombinedOutput(); err != nil {
		t.Fatalf("codesign fake app failed: %v (%s)", err, string(out))
	}

	d := &darwinAdapter{}
	t.Cleanup(func() {
		st := d.inspectClaudeDesktopState(appDir, 17890, "http://127.0.0.1:17890")
		for _, pid := range st.MainPIDs {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
	})

	if err := d.LaunchClaudeDesktopSafe(appDir, 17890, "http://127.0.0.1:17890", "America/Los_Angeles", true); err != nil {
		if strings.Contains(err.Error(), "LSOpenURLsWithRole") {
			t.Skipf("LaunchServices GUI session unavailable in headless environment: %v", err)
		}
		t.Fatalf("first LaunchClaudeDesktopSafe on real Mach-O bundle failed: %v", err)
	}

	st1 := d.inspectClaudeDesktopState(appDir, 17890, "http://127.0.0.1:17890")
	if !st1.MainRunning || !st1.SameProxy || len(st1.MainPIDs) != 1 {
		t.Fatalf("expected 1 running same-proxy instance after fresh launch, got %+v", st1)
	}

	// Second call on the same proxy port must keep the exact same PID alive and focus cleanly.
	if err := d.LaunchClaudeDesktopSafe(appDir, 17890, "http://127.0.0.1:17890", "America/Los_Angeles", true); err != nil {
		t.Fatalf("second LaunchClaudeDesktopSafe (focus existing) failed: %v", err)
	}
	st2 := d.inspectClaudeDesktopState(appDir, 17890, "http://127.0.0.1:17890")
	if !slices.Equal(st1.MainPIDs, st2.MainPIDs) {
		t.Fatalf("expected existing PID %v preserved on same-port focus, got %v", st1.MainPIDs, st2.MainPIDs)
	}
}
