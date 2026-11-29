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

	openArgs := []string{
		"-n",
		"-a", appPath,
		"--env", "HTTP_PROXY=" + proxyURL,
		"--env", "HTTPS_PROXY=" + proxyURL,
		"--env", "ALL_PROXY=" + proxyURL,
		"--env", "NO_PROXY=localhost,127.0.0.1,::1",
	}
	if effectiveTZ != "" {
		openArgs = append(openArgs, "--env", "TZ="+effectiveTZ)
	}
	if localeAlign {
		openArgs = append(openArgs, "--env", "LANG=en_US.UTF-8", "--env", "LC_TIME=en_US.UTF-8")
	}
	openArgs = append(openArgs,
		"--args",
		"--user-data-dir="+userDataDir,
		"--proxy-server="+proxyURL,
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	)

	cmd := exec.Command("/usr/bin/open", openArgs...)
	return cmd.Run()
}
