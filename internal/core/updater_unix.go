//go:build !windows

package core

import (
	"os/exec"
	"syscall"
)

// detachSwapCmd puts the post-exit bundle swap helper into its own session so
// macOS LaunchAgent / process-group teardown cannot kill it mid-swap.
func detachSwapCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func isTransientRenameError(error) bool {
	return false
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// isChildExited reports whether a child process spawned by this process has exited (non-blocking).
func isChildExited(pid int) bool {
	if pid <= 0 {
		return true
	}
	var status syscall.WaitStatus
	wpid, err := syscall.Wait4(pid, &status, syscall.WNOHANG, nil)
	if wpid == pid {
		return true
	}
	if err == syscall.ECHILD {
		return !isProcessAlive(pid)
	}
	return false
}
