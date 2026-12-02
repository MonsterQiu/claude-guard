//go:build darwin

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// LaunchIsolatedClaudeDesktop spawns a brand-new, storage-isolated Claude Desktop instance (-n)
// bound to userDataDir, proxyURL, DNS/WebRTC leak-prevention flags, and aligned timezone/locale env.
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

	openArgs := darwinOpenClaudeArgs(appPath, proxyURL, userDataDir, effectiveTZ, localeAlign, true)
	if out, err := exec.Command("/usr/bin/open", openArgs...).CombinedOutput(); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("启动分身失败: %w (%s)", err, msg)
		}
		return err
	}
	return nil
}
