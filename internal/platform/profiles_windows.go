//go:build windows

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func (w *windowsAdapter) inspectClaudeProfileState(userDataDir string, proxyPort int, proxyURL string) ClaudeProfileRunState {
	table, err := w.claudeProcessTable()
	if err != nil {
		return ClaudeProfileRunState{}
	}
	return parseWindowsClaudeProfileRunState(table, os.Getpid(), nil, userDataDir, proxyPort, proxyURL)
}

func (w *windowsAdapter) LaunchIsolatedClaudeDesktopSafe(appPath string, userDataDir string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	appPath = strings.TrimSpace(appPath)
	userDataDir = strings.TrimSpace(userDataDir)
	proxyURL = strings.TrimSpace(proxyURL)
	if appPath == "" {
		return fmt.Errorf("未找到 Claude 桌面客户端路径")
	}
	if userDataDir == "" {
		return fmt.Errorf("分身数据目录路径无效")
	}
	if proxyURL == "" {
		return fmt.Errorf("代理通道地址不能为空")
	}
	if err := os.MkdirAll(userDataDir, 0o700); err != nil {
		return err
	}

	if proxyPort <= 0 {
		proxyPort = extractLoopbackPort(proxyURL)
	}
	state := w.inspectClaudeProfileState(userDataDir, proxyPort, proxyURL)
	if state.Running && state.SameProxy {
		pids := state.PIDs
		if len(pids) == 0 {
			pids = state.TreePIDs
		}
		if focusWindowsForPIDs(pids) {
			return nil
		}
	}
	if state.Running && !state.SameProxy {
		targets := state.TreePIDs
		if len(targets) == 0 {
			targets = state.PIDs
		}
		exited := w.terminatePIDsAndWait(targets)
		post := w.inspectClaudeProfileState(userDataDir, proxyPort, proxyURL)
		if !exited || post.Running {
			return fmt.Errorf("无法关闭使用旧代理端口的分身进程，已取消启动以避免流量停留在旧端口")
		}
	}

	env := buildWinProtectedEnvForURL(proxyPort, proxyURL, effectiveTZ, localeAlign)
	cmd := exec.Command(appPath, claudeDesktopChromiumArgs(proxyURL, userDataDir)...)
	cmd.Env = env
	return startAndCheckEarlyExit(cmd)
}

// LaunchIsolatedClaudeDesktop spawns an isolated Claude Desktop instance on Windows
// bound to userDataDir, proxyURL, DNS/WebRTC leak-prevention flags, and buildWinProtectedEnv.
// If an isolated instance for userDataDir is already running on a different --proxy-server=, it is
// terminated cleanly before relaunching on proxyURL.
func LaunchIsolatedClaudeDesktop(appPath string, userDataDir string, proxyURL string, effectiveTZ string, localeAlign bool) error {
	w := &windowsAdapter{}
	return w.LaunchIsolatedClaudeDesktopSafe(appPath, userDataDir, extractLoopbackPort(proxyURL), proxyURL, effectiveTZ, localeAlign)
}
