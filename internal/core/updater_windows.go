//go:build windows

package core

import (
	"errors"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"
)

const (
	winErrAccessDenied     = 5  // ERROR_ACCESS_DENIED
	winErrSharingViolation = 32 // ERROR_SHARING_VIOLATION
	winErrLockViolation    = 33 // ERROR_LOCK_VIOLATION
)

func detachSwapCmd(*exec.Cmd) {}

func isTransientRenameError(err error) bool {
	if err == nil {
		return false
	}
	var sysErr syscall.Errno
	if errors.As(err, &sysErr) {
		switch uint32(sysErr) {
		case winErrAccessDenied, winErrSharingViolation, winErrLockViolation:
			return true
		}
	}
	var winErr windows.Errno
	if errors.As(err, &winErr) {
		switch uint32(winErr) {
		case winErrAccessDenied, winErrSharingViolation, winErrLockViolation:
			return true
		}
	}
	return false
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return true
	}
	const stillActive = 259 // STILL_ACTIVE
	return code == stillActive
}

func isChildExited(pid int) bool {
	return !isProcessAlive(pid)
}
