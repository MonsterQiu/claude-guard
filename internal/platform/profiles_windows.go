//go:build windows

package platform

import (
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// LaunchIsolatedClaudeDesktop spawns an isolated Claude Desktop instance on Windows
// bound to userDataDir, proxyURL, DNS/WebRTC leak-prevention flags, and buildWinProtectedEnv.
func LaunchIsolatedClaudeDesktop(appPath string, userDataDir string, proxyURL string, effectiveTZ string, localeAlign bool) error {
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

	proxyPort := extractLoopbackPort(proxyURL)
	env := buildWinProtectedEnvForURL(proxyPort, proxyURL, effectiveTZ, localeAlign)

	cmd := exec.Command(appPath, claudeDesktopChromiumArgs(proxyURL, userDataDir)...)
	cmd.Env = env
	return startAndCheckEarlyExit(cmd)
}

func extractLoopbackPort(proxyURL string) int {
	u, err := url.Parse(proxyURL)
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
}
