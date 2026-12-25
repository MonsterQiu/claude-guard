//go:build darwin

package platform

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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
	_, cmdline := commandLine(pid)
	if !strings.Contains(cmdline, "--user-data-dir="+dataDir) {
		return 0, "" // the lock was left behind, and another program has the number now
	}
	return pid, cmdline
}

// commandLine returns the program and the command line of a process of this user.
func commandLine(pid int) (path, args string) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) < 4 {
		return "", ""
	}
	argc := int(binary.LittleEndian.Uint32(raw))
	exe, rest, _ := bytes.Cut(raw[4:], []byte{0})
	list := bytes.SplitN(bytes.TrimLeft(rest, "\x00"), []byte{0}, argc+1) // the environment follows
	return string(exe), string(bytes.Join(list[:min(argc, len(list))], []byte(" ")))
}

func (d *darwinAdapter) StartBrowser(b Browser, args []string, effectiveTZ string, localeAlign bool) error {
	open := []string{"-n", "-a", b.Path}
	if effectiveTZ != "" {
		open = append(open, "--env", "TZ="+effectiveTZ)
	}
	if localeAlign {
		open = append(open, "--env", "LANG=en_US.UTF-8", "--env", "LC_TIME=en_US.UTF-8")
	}
	open = append(append(open, "--args"), args...)
	openFn := d.openCmdFn
	ended := make(chan error, 1)
	go func(fn func([]string) ([]byte, error)) {
		var out []byte
		var err error
		if fn != nil {
			out, err = fn(open)
		} else {
			out, err = exec.Command("/usr/bin/open", open...).CombinedOutput()
		}
		if msg := strings.TrimSpace(string(out)); err != nil && msg != "" {
			err = fmt.Errorf("%w (%s)", err, msg)
		}
		ended <- err
	}(openFn)
	select {
	case err := <-ended:
		return err
	case <-time.After(browserStartTime):
		// An app from the internet that was never opened: macOS asks the user about it, and open waits
		// for the answer. With a yes, the page opens after all.
		return errors.New("macOS 在问要不要打开它的话，点「打开」就行")
	}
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

// openAsUsual opens a page as if Furci was not there.
func openAsUsual(link string) int {
	cleanURL, err := validateExternalHTTPURL(link)
	if err != nil {
		return 1
	}
	if err := browserExecCommand("/usr/bin/open", "--", cleanURL).Run(); err != nil {
		return 1
	}
	return 0
}
