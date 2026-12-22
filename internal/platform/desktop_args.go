package platform

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	// desktopProxyBypassFlag bypasses loopback traffic while letting Chromium/Electron
	// resolve all external hostnames remotely over the HTTP/SOCKS5 proxy without
	// triggering Claude Desktop 18.19841.1+'s CLI switch blocklist.
	desktopProxyBypassFlag = "--proxy-bypass-list=localhost;127.0.0.1;[::1]"
	// desktopWebRTCFlag is meant to keep WebRTC from sending UDP past the proxy. Claude 19.39161 does
	// not know it: asked for a WebRTC connection, its page learned the real address. On Windows the
	// kernel filters stop that, on macOS nothing does.
	desktopWebRTCFlag = "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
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
		"--env", "http_proxy="+proxyURL,
		"--env", "https_proxy="+proxyURL,
		"--env", "all_proxy="+proxyURL,
		"--env", "no_proxy=localhost,127.0.0.1,::1",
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

// ClaudeDesktopRunState summarizes currently running main and isolated Claude Desktop
// processes across macOS and Windows so the controller can decide whether to activate,
// confirm a restart, or launch fresh without touching isolated profile windows.
type ClaudeDesktopRunState struct {
	MainRunning     bool
	SameProxy       bool
	Unprotected     bool
	IsolatedRunning bool
	MainPIDs        []int
	MainTreePIDs    []int
	CurrentProxy    string
}

func isDarwinBundleExecutableMatch(cmdStr, sub string) bool {
	if sub == "" || !strings.HasPrefix(cmdStr, "/") {
		return false
	}
	idx := strings.Index(cmdStr, sub)
	if idx < 0 {
		return false
	}
	prefix := cmdStr[:idx]
	if strings.HasSuffix(prefix, " ") || strings.HasSuffix(prefix, "\t") ||
		strings.Contains(prefix, " /") || strings.Contains(prefix, " -") ||
		strings.ContainsAny(prefix, `"'`+";|") {
		return false
	}
	return true
}

func parseDarwinClaudeRunState(psOutput string, selfPID int, matchSubstrings []string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	type darwinProc struct {
		pid  int
		ppid int
		cmd  string
	}

	var procs []darwinProc
	for _, rawLine := range strings.Split(psOutput, "\n") {
		line := strings.TrimSpace(rawLine)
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
		rest := strings.TrimSpace(line[len(fields[0]):])
		ppid := 0
		cmdStr := rest
		if len(fields) >= 3 && isAllDigits(fields[1]) {
			if p, pErr := strconv.Atoi(fields[1]); pErr == nil && p >= 0 {
				ppid = p
				cmdStr = strings.TrimSpace(rest[len(fields[1]):])
			}
		}
		if cmdStr == "" {
			continue
		}
		procs = append(procs, darwinProc{pid: pid, ppid: ppid, cmd: cmdStr})
	}

	var st ClaudeDesktopRunState
	allMatch := true
	isolatedRoots := make(map[int]bool)
	mainSet := make(map[int]bool)

	for _, p := range procs {
		matched := false
		for _, sub := range matchSubstrings {
			if isDarwinBundleExecutableMatch(p.cmd, sub) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		if strings.Contains(p.cmd, "--type=") || strings.Contains(p.cmd, "crashpad") {
			continue
		}
		if strings.Contains(p.cmd, "--user-data-dir=") {
			st.IsolatedRunning = true
			isolatedRoots[p.pid] = true
			continue
		}
		st.MainRunning = true
		st.MainPIDs = append(st.MainPIDs, p.pid)
		mainSet[p.pid] = true
		proxyArg := extractProxyServerArg(p.cmd)
		if proxyArg == "" {
			st.Unprotected = true
			allMatch = false
			continue
		}
		if st.CurrentProxy == "" {
			st.CurrentProxy = proxyArg
		}
		if !proxyServerMatches(proxyArg, proxyPort, proxyURL) {
			allMatch = false
			st.CurrentProxy = proxyArg
		}
	}

	if st.MainRunning {
		slices.Sort(st.MainPIDs)
		if allMatch {
			st.SameProxy = true
		}
		treeSet := make(map[int]bool, len(mainSet))
		for pid := range mainSet {
			treeSet[pid] = true
		}
		changed := true
		for changed {
			changed = false
			for _, p := range procs {
				if treeSet[p.pid] || isolatedRoots[p.pid] {
					continue
				}
				if p.ppid > 0 && treeSet[p.ppid] {
					treeSet[p.pid] = true
					changed = true
				}
			}
		}
		st.MainTreePIDs = make([]int, 0, len(treeSet))
		for pid := range treeSet {
			st.MainTreePIDs = append(st.MainTreePIDs, pid)
		}
		slices.Sort(st.MainTreePIDs)
	}
	return st
}

// squirrelHookRe finds the flag that Claude's updater starts a version of it with to have that set
// itself up or tidy up, and end. Meanwhile the Claude in use goes on.
var squirrelHookRe = regexp.MustCompile(`--squirrel-(install|updated|obsolete|uninstall)\b`)

// parseWindowsClaudeRunState parses tab-separated `ProcessId\tParentProcessId\tCommandLine`
// lines from PowerShell Win32_Process for Anthropic Claude.exe instances.
// When verifiedPIDs is non-nil, only PIDs present in that set are considered.
func parseWindowsClaudeRunState(cimOutput string, selfPID int, verifiedPIDs map[int]bool, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	type winProc struct {
		pid  int
		ppid int
		cmd  string
	}

	var procs []winProc
	for _, rawLine := range strings.Split(cimOutput, "\n") {
		line := strings.Trim(rawLine, " \r") // a command line that cannot be read leaves a tab at the end
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		var pid, ppid int
		var cmdStr string
		if len(parts) == 3 {
			var err error
			pid, err = strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil || pid <= 1 || pid == selfPID {
				continue
			}
			ppid, _ = strconv.Atoi(strings.TrimSpace(parts[1]))
			cmdStr = strings.TrimSpace(parts[2])
		} else if len(parts) == 2 {
			var err error
			pid, err = strconv.Atoi(strings.TrimSpace(parts[0]))
			if err != nil || pid <= 1 || pid == selfPID {
				continue
			}
			cmdStr = strings.TrimSpace(parts[1])
		} else {
			continue
		}
		if verifiedPIDs != nil && !verifiedPIDs[pid] {
			continue
		}
		if cmdStr == "" {
			continue
		}
		procs = append(procs, winProc{pid: pid, ppid: ppid, cmd: cmdStr})
	}

	var st ClaudeDesktopRunState
	allMatch := true
	isolatedRoots := make(map[int]bool)
	mainSet := make(map[int]bool)

	for _, p := range procs {
		lower := strings.ToLower(p.cmd)
		if strings.Contains(lower, "--type=") || strings.Contains(lower, "crashpad") || squirrelHookRe.MatchString(lower) {
			continue
		}
		if strings.Contains(lower, "--user-data-dir=") {
			st.IsolatedRunning = true
			isolatedRoots[p.pid] = true
			continue
		}
		st.MainRunning = true
		st.MainPIDs = append(st.MainPIDs, p.pid)
		mainSet[p.pid] = true
		proxyArg := extractProxyServerArg(p.cmd)
		if proxyArg == "" {
			st.Unprotected = true
			allMatch = false
			continue
		}
		if st.CurrentProxy == "" {
			st.CurrentProxy = proxyArg
		}
		if !proxyServerMatches(proxyArg, proxyPort, proxyURL) {
			allMatch = false
			st.CurrentProxy = proxyArg
		}
	}

	if st.MainRunning {
		slices.Sort(st.MainPIDs)
		if allMatch {
			st.SameProxy = true
		}
		treeSet := make(map[int]bool, len(mainSet))
		for pid := range mainSet {
			treeSet[pid] = true
		}
		// Include descendant helper/renderer processes belonging to main Claude instances,
		// while excluding isolated (--user-data-dir) profile subtrees.
		changed := true
		for changed {
			changed = false
			for _, p := range procs {
				if treeSet[p.pid] || isolatedRoots[p.pid] {
					continue
				}
				if p.ppid > 0 && treeSet[p.ppid] {
					treeSet[p.pid] = true
					changed = true
				}
			}
		}
		st.MainTreePIDs = make([]int, 0, len(treeSet))
		for pid := range treeSet {
			st.MainTreePIDs = append(st.MainTreePIDs, pid)
		}
		slices.Sort(st.MainTreePIDs)
	}
	return st
}

func extractProxyServerArg(cmdStr string) string {
	for _, field := range strings.Fields(cmdStr) {
		trimmed := strings.Trim(field, `"'`)
		if val, ok := strings.CutPrefix(trimmed, "--proxy-server="); ok {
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
