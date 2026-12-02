package platform

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	// desktopProxyBypassFlag bypasses loopback traffic while letting Chromium/Electron
	// resolve all external hostnames remotely over the HTTP/SOCKS5 proxy without
	// triggering Claude Desktop 18.19841.1+'s CLI switch blocklist.
	desktopProxyBypassFlag = "--proxy-bypass-list=localhost;127.0.0.1;[::1]"
	desktopWebRTCFlag      = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
)

// claudeDesktopChromiumArgs builds the Electron/Chromium CLI flags passed to
// Claude.app / Claude.exe for main or isolated (--user-data-dir) launches.
func claudeDesktopChromiumArgs(proxyURL string, userDataDir string) []string {
	var args []string
	if dir := strings.TrimSpace(userDataDir); dir != "" {
		args = append(args, "--user-data-dir="+dir)
	}
	args = append(args,
		"--proxy-server="+strings.TrimSpace(proxyURL),
		desktopProxyBypassFlag,
		desktopWebRTCFlag,
	)
	return args
}

// darwinOpenClaudeArgs builds the /usr/bin/open arguments for launching a fresh
// or isolated (-n) Claude.app instance on macOS.
func darwinOpenClaudeArgs(appPath string, proxyURL string, userDataDir string, effectiveTZ string, localeAlign bool, newInstance bool) []string {
	proxyURL = strings.TrimSpace(proxyURL)
	var openArgs []string
	if newInstance {
		openArgs = append(openArgs, "-n")
	}
	openArgs = append(openArgs,
		"-a", appPath,
		"--env", "HTTP_PROXY="+proxyURL,
		"--env", "HTTPS_PROXY="+proxyURL,
		"--env", "ALL_PROXY="+proxyURL,
		"--env", "NO_PROXY=localhost,127.0.0.1,::1",
	)
	if effectiveTZ != "" {
		openArgs = append(openArgs, "--env", "TZ="+effectiveTZ)
	}
	if localeAlign {
		openArgs = append(openArgs, "--env", "LANG=en_US.UTF-8", "--env", "LC_TIME=en_US.UTF-8")
	}
	openArgs = append(openArgs, "--args")
	openArgs = append(openArgs, claudeDesktopChromiumArgs(proxyURL, userDataDir)...)
	return openArgs
}

type darwinClaudeRunState struct {
	mainRunning     bool
	sameProxy       bool
	isolatedRunning bool
	mainPIDs        []int
}

func parseDarwinClaudeRunState(psOutput string, selfPID int, matchSubstrings []string, proxyPort int, proxyURL string) darwinClaudeRunState {
	var st darwinClaudeRunState
	allMatch := true
	for _, line := range strings.Split(psOutput, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		cmdStr := strings.TrimSpace(line[len(fields[0]):])
		matched := false
		for _, sub := range matchSubstrings {
			if sub != "" && strings.Contains(cmdStr, sub) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if strings.Contains(cmdStr, "--type=") || strings.Contains(cmdStr, "crashpad") {
			continue
		}
		if strings.Contains(cmdStr, "--user-data-dir=") {
			st.isolatedRunning = true
			continue
		}
		st.mainRunning = true
		st.mainPIDs = append(st.mainPIDs, pid)
		if !proxyServerMatches(extractProxyServerArg(cmdStr), proxyPort, proxyURL) {
			allMatch = false
		}
	}
	if st.mainRunning && allMatch {
		st.sameProxy = true
	}
	return st
}

func extractProxyServerArg(cmdStr string) string {
	for _, field := range strings.Fields(cmdStr) {
		if val, ok := strings.CutPrefix(field, "--proxy-server="); ok {
			return strings.Trim(val, `"'`)
		}
	}
	return ""
}

func proxyServerMatches(val string, proxyPort int, proxyURL string) bool {
	val = strings.TrimSpace(val)
	if val == "" {
		return false
	}
	if target := strings.TrimSpace(proxyURL); target != "" && strings.EqualFold(val, target) {
		return true
	}
	if proxyPort > 0 {
		for _, cand := range []string{
			fmt.Sprintf("http://127.0.0.1:%d", proxyPort),
			fmt.Sprintf("socks5h://127.0.0.1:%d", proxyPort),
			fmt.Sprintf("socks5://127.0.0.1:%d", proxyPort),
			fmt.Sprintf("127.0.0.1:%d", proxyPort),
		} {
			if strings.EqualFold(val, cand) {
				return true
			}
		}
	}
	return false
}
