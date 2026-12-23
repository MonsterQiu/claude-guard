//go:build darwin

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func (d *darwinAdapter) inspectClaudeProfileState(appPath string, userDataDir string, proxyPort int, proxyURL string) ClaudeProfileRunState {
	var raw string
	if d.psOutputFn != nil {
		out, err := d.psOutputFn()
		if err != nil {
			return ClaudeProfileRunState{}
		}
		raw = out
	} else {
		out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,ppid=,command=").Output()
		if err != nil {
			return ClaudeProfileRunState{}
		}
		raw = string(out)
	}
	return parseDarwinClaudeProfileRunState(raw, os.Getpid(), darwinBundleMatchSubstrings(appPath), userDataDir, proxyPort, proxyURL)
}

func (d *darwinAdapter) LaunchIsolatedClaudeDesktopSafe(appPath string, userDataDir string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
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
	state := d.inspectClaudeProfileState(appPath, userDataDir, proxyPort, proxyURL)
	if state.Running && !state.SameProxy {
		targets := state.TreePIDs
		if len(targets) == 0 {
			targets = state.PIDs
		}
		d.terminatePIDsAndWait(targets)
		post := d.inspectClaudeProfileState(appPath, userDataDir, proxyPort, proxyURL)
		if post.Running {
			return fmt.Errorf("无法关闭使用旧代理端口的分身进程，已取消启动以避免流量停留在旧端口")
		}
	}

	openArgs := darwinOpenClaudeArgs(appPath, proxyURL, userDataDir, effectiveTZ, localeAlign, true)
	if out, err := d.runOpen(openArgs); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("启动分身失败: %w (%s)", err, msg)
		}
		return err
	}
	return nil
}

// LaunchIsolatedClaudeDesktop spawns a brand-new, storage-isolated Claude Desktop instance (-n)
// bound to userDataDir, proxyURL, DNS/WebRTC leak-prevention flags, and aligned timezone/locale env.
// If an isolated instance for userDataDir is already running on a different --proxy-server=, it is
// terminated cleanly before relaunching on proxyURL.
func LaunchIsolatedClaudeDesktop(appPath string, userDataDir string, proxyURL string, effectiveTZ string, localeAlign bool) error {
	d := &darwinAdapter{}
	return d.LaunchIsolatedClaudeDesktopSafe(appPath, userDataDir, extractLoopbackPort(proxyURL), proxyURL, effectiveTZ, localeAlign)
}
