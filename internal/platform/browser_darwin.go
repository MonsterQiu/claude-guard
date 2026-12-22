//go:build darwin

package platform

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var _ browserAdapter = (*darwinAdapter)(nil)

func (d *darwinAdapter) FindBrowser() Browser { return findBrowser(browserPath, proxyByPolicy) }

func browserPath(k knownBrowser) string {
	home, _ := os.UserHomeDir()
	return installedAt(k.app, "/Applications", filepath.Join(home, "Applications"))
}

var managedPreferences = "/Library/Managed Preferences"

// proxyByPolicy reports whether a policy sets the browser's proxy, as on a computer that a company
// manages. In both formats of these files the names of the settings are readable text.
func proxyByPolicy(k knownBrowser) bool {
	for _, dir := range []string{managedPreferences, filepath.Join(managedPreferences, os.Getenv("USER"))} {
		data, err := os.ReadFile(filepath.Join(dir, k.bundleID+".plist"))
		if err == nil && bytes.Contains(data, []byte("Proxy")) {
			return true
		}
	}
	return false
}

// RunningBrowser finds the browser by its lock on the directory, a link to the computer's name and
// the process.
func (d *darwinAdapter) RunningBrowser(dataDir string) (int, string) {
	lock, err := os.Readlink(filepath.Join(dataDir, "SingletonLock"))
	if err != nil {
		return 0, ""
	}
	pid, err := strconv.Atoi(lock[strings.LastIndexByte(lock, '-')+1:])
	if err != nil || pid <= 1 {
		return 0, ""
	}
	out, err := exec.Command("/bin/ps", "-ww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	cmdline := strings.TrimSpace(string(out))
	if err != nil || !strings.Contains(cmdline, "--user-data-dir="+dataDir) {
		return 0, "" // the lock was left behind, and another program has the number now
	}
	return pid, cmdline
}

func (d *darwinAdapter) StartBrowser(b Browser, args []string, effectiveTZ string) error {
	open := []string{"-n", "-a", b.Path}
	if effectiveTZ != "" {
		open = append(open, "--env", "TZ="+effectiveTZ)
	}
	open = append(open, "--args")
	if out, err := d.runOpen(append(open, args...)); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("%w (%s)", err, msg)
		}
		return err
	}
	return nil
}

func (d *darwinAdapter) QuitBrowser(pid int, force bool) bool {
	ended := func(wait time.Duration) bool {
		for deadline := time.Now().Add(wait); ; time.Sleep(50 * time.Millisecond) {
			if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
				return true
			}
			if time.Now().After(deadline) {
				return false
			}
		}
	}
	_ = syscall.Kill(pid, syscall.SIGTERM) // it saves its state and ends
	if ended(5 * time.Second) {
		return true
	}
	if !force {
		return false
	}
	_ = syscall.Kill(pid, syscall.SIGKILL)
	return ended(2 * time.Second)
}
