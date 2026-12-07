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
