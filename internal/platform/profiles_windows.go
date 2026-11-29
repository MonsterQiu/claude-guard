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
	var env []string
	if proxyPort > 0 && strings.EqualFold(proxyURL, fmt.Sprintf("http://127.0.0.1:%d", proxyPort)) {
		env = buildWinProtectedEnv(proxyPort, effectiveTZ, localeAlign)
	} else {
		env = buildWinProtectedEnv(0, effectiveTZ, localeAlign)
		env = append(env,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"all_proxy="+proxyURL,
			"NO_PROXY=localhost,127.0.0.1,::1",
			"no_proxy=localhost,127.0.0.1,::1",
		)
	}

	cmd := exec.Command(appPath,
		"--user-data-dir="+userDataDir,
		"--proxy-server="+proxyURL,
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	)
	cmd.Env = env
	return cmd.Start()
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
