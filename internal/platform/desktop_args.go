package platform

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"furci/internal/core"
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
	after := cmdStr[idx+len(sub):]
	if strings.HasSuffix(sub, "/") {
		return after != "" && after[0] != ' ' && after[0] != '\t'
	}
	return after == "" || after[0] == ' ' || after[0] == '\t'
}

type darwinPSProc struct {
	pid  int
	ppid int
	cmd  string
}

func parseDarwinPSProcs(psOutput string, selfPID int) []darwinPSProc {
	var procs []darwinPSProc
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
		procs = append(procs, darwinPSProc{pid: pid, ppid: ppid, cmd: cmdStr})
	}
	return procs
}

func matchesDarwinBundleAny(cmdStr string, matchSubstrings []string) bool {
	for _, sub := range matchSubstrings {
		if isDarwinBundleExecutableMatch(cmdStr, sub) {
			return true
		}
	}
	return false
}

func parseDarwinClaudeRunState(psOutput string, selfPID int, matchSubstrings []string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	procs := parseDarwinPSProcs(psOutput, selfPID)

	protectedTree := make(map[int]bool)
	for _, p := range procs {
		if !matchesDarwinBundleAny(p.cmd, matchSubstrings) {
			continue
		}
		if strings.Contains(p.cmd, "--type=") || strings.Contains(p.cmd, "crashpad") {
			continue
		}
		if proxyArg := extractProxyServerArg(p.cmd); proxyArg != "" && isProtectedProxyServerArg(proxyArg, proxyPort, proxyURL) {
			protectedTree[p.pid] = true
		}
	}
	if len(protectedTree) > 0 {
		changed := true
		for changed {
			changed = false
			for _, p := range procs {
				if protectedTree[p.pid] {
					continue
				}
				if p.ppid > 0 && protectedTree[p.ppid] {
					protectedTree[p.pid] = true
					changed = true
				}
			}
		}
	}

	var st ClaudeDesktopRunState
	allMatch := true
	isolatedRoots := make(map[int]bool)
	mainSet := make(map[int]bool)

	for _, p := range procs {
		if !matchesDarwinBundleAny(p.cmd, matchSubstrings) {
			continue
		}
		if strings.Contains(p.cmd, "--type=") || strings.Contains(p.cmd, "crashpad") {
			continue
		}
		proxyArg := extractProxyServerArg(p.cmd)
		if strings.Contains(p.cmd, "--user-data-dir=") {
			if proxyArg != "" && isProtectedIsolatedProxyServerArg(proxyArg, proxyPort, proxyURL) {
				st.IsolatedRunning = true
				isolatedRoots[p.pid] = true
				continue
			}
			// A Claude Desktop instance launched with --user-data-dir= without a valid
			// Furci relay --proxy-server= (127.0.0.1:<port> / localhost:<port>) is unprotected
			// and must NOT bypass detection.
			st.MainRunning = true
			st.MainPIDs = append(st.MainPIDs, p.pid)
			mainSet[p.pid] = true
			st.Unprotected = true
			allMatch = false
			if proxyArg != "" {
				st.CurrentProxy = proxyArg
			}
			continue
		}
		// Exempt descendant child processes of protected Claude Desktop instances
		// (e.g. ELECTRON_RUN_AS_NODE=1 workers) from being flagged unprotected.
		if proxyArg == "" && p.ppid > 0 && protectedTree[p.ppid] {
			continue
		}
		st.MainRunning = true
		st.MainPIDs = append(st.MainPIDs, p.pid)
		mainSet[p.pid] = true
		if proxyArg == "" {
			st.Unprotected = true
			allMatch = false
			continue
		}
		if st.CurrentProxy == "" {
			st.CurrentProxy = proxyArg
		}
		if !isProtectedProxyServerArg(proxyArg, proxyPort, proxyURL) {
			st.Unprotected = true
			allMatch = false
			st.CurrentProxy = proxyArg
			continue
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

type winCIMProc struct {
	pid  int
	ppid int
	cmd  string
}

func parseWindowsCIMProcs(cimOutput string, selfPID int, verifiedPIDs map[int]bool) []winCIMProc {
	var procs []winCIMProc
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
		procs = append(procs, winCIMProc{pid: pid, ppid: ppid, cmd: cmdStr})
	}
	return procs
}

// parseWindowsClaudeRunState parses tab-separated `ProcessId\tParentProcessId\tCommandLine`
// lines from PowerShell Win32_Process for Anthropic Claude.exe instances.
// When verifiedPIDs is non-nil, only PIDs present in that set are considered.
func parseWindowsClaudeRunState(cimOutput string, selfPID int, verifiedPIDs map[int]bool, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	procs := parseWindowsCIMProcs(cimOutput, selfPID, verifiedPIDs)

	protectedTree := make(map[int]bool)
	for _, p := range procs {
		lower := strings.ToLower(p.cmd)
		if strings.Contains(lower, "--type=") || strings.Contains(lower, "crashpad") || squirrelHookRe.MatchString(lower) {
			continue
		}
		if proxyArg := extractProxyServerArg(p.cmd); proxyArg != "" && isProtectedProxyServerArg(proxyArg, proxyPort, proxyURL) {
			protectedTree[p.pid] = true
		}
	}
	if len(protectedTree) > 0 {
		changed := true
		for changed {
			changed = false
			for _, p := range procs {
				if protectedTree[p.pid] {
					continue
				}
				if p.ppid > 0 && protectedTree[p.ppid] {
					protectedTree[p.pid] = true
					changed = true
				}
			}
		}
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
		proxyArg := extractProxyServerArg(p.cmd)
		if strings.Contains(lower, "--user-data-dir=") {
			if proxyArg != "" && isProtectedIsolatedProxyServerArg(proxyArg, proxyPort, proxyURL) {
				st.IsolatedRunning = true
				isolatedRoots[p.pid] = true
				continue
			}
			// A Claude Desktop instance launched with --user-data-dir= without a valid
			// Furci relay --proxy-server= (127.0.0.1:<port> / localhost:<port>) is unprotected
			// and must NOT bypass detection.
			st.MainRunning = true
			st.MainPIDs = append(st.MainPIDs, p.pid)
			mainSet[p.pid] = true
			st.Unprotected = true
			allMatch = false
			if proxyArg != "" {
				st.CurrentProxy = proxyArg
			}
			continue
		}
		// Exempt descendant child processes of protected Claude Desktop instances
		// (e.g. ELECTRON_RUN_AS_NODE=1 workers) from being flagged unprotected.
		if proxyArg == "" && p.ppid > 0 && protectedTree[p.ppid] {
			continue
		}
		st.MainRunning = true
		st.MainPIDs = append(st.MainPIDs, p.pid)
		mainSet[p.pid] = true
		if proxyArg == "" {
			st.Unprotected = true
			allMatch = false
			continue
		}
		if st.CurrentProxy == "" {
			st.CurrentProxy = proxyArg
		}
		if !isProtectedProxyServerArg(proxyArg, proxyPort, proxyURL) {
			st.Unprotected = true
			allMatch = false
			st.CurrentProxy = proxyArg
			continue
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

// ClaudeProfileRunState summarizes currently running isolated Claude Desktop
// processes for a specific --user-data-dir profile directory.
type ClaudeProfileRunState struct {
	Running      bool
	SameProxy    bool
	PIDs         []int
	TreePIDs     []int
	CurrentProxy string
}

func extractUserDataDirArg(cmdStr string) string {
	const prefix = "--user-data-dir="
	lower := strings.ToLower(cmdStr)
	searchFrom := 0
	for {
		rel := strings.Index(lower[searchFrom:], prefix)
		if rel < 0 {
			return ""
		}
		idx := searchFrom + rel
		if idx > 0 {
			prev := cmdStr[idx-1]
			if prev != ' ' && prev != '\t' && prev != '"' && prev != '\'' {
				searchFrom = idx + len(prefix)
				continue
			}
		}
		var quoteChar byte
		if idx > 0 && (cmdStr[idx-1] == '"' || cmdStr[idx-1] == '\'') {
			quoteChar = cmdStr[idx-1]
		}
		rest := cmdStr[idx+len(prefix):]
		if quoteChar == 0 && len(rest) > 0 && (rest[0] == '"' || rest[0] == '\'') {
			quoteChar = rest[0]
			rest = rest[1:]
		}
		if quoteChar != 0 {
			if end := strings.IndexByte(rest, quoteChar); end >= 0 {
				return strings.TrimSpace(rest[:end])
			}
			return strings.TrimSpace(rest)
		}
		end := len(rest)
		for _, sep := range []string{" --", "\t--"} {
			if pos := strings.Index(rest, sep); pos >= 0 && pos < end {
				end = pos
			}
		}
		return strings.TrimSpace(rest[:end])
	}
}

func normalizeUserDataDirForCompare(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func sameUserDataDir(a, b string, caseInsensitive bool) bool {
	na := normalizeUserDataDirForCompare(a)
	nb := normalizeUserDataDirForCompare(b)
	if na == "" || nb == "" {
		return false
	}
	eq := func(x, y string) bool {
		if caseInsensitive {
			return strings.EqualFold(x, y)
		}
		return x == y
	}
	if eq(na, nb) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	if errA == nil && errB == nil && ra != "" && rb != "" {
		return eq(normalizeUserDataDirForCompare(ra), normalizeUserDataDirForCompare(rb))
	}
	return false
}

func parseDarwinClaudeProfileRunState(psOutput string, selfPID int, matchSubstrings []string, userDataDir string, proxyPort int, proxyURL string) ClaudeProfileRunState {
	if strings.TrimSpace(userDataDir) == "" {
		return ClaudeProfileRunState{}
	}
	procs := parseDarwinPSProcs(psOutput, selfPID)
	var st ClaudeProfileRunState
	allMatch := true
	rootSet := make(map[int]bool)

	for _, p := range procs {
		if !matchesDarwinBundleAny(p.cmd, matchSubstrings) {
			continue
		}
		if strings.Contains(p.cmd, "--type=") || strings.Contains(p.cmd, "crashpad") {
			continue
		}
		dir := extractUserDataDirArg(p.cmd)
		if !sameUserDataDir(dir, userDataDir, false) {
			continue
		}
		st.Running = true
		st.PIDs = append(st.PIDs, p.pid)
		rootSet[p.pid] = true
		proxyArg := extractProxyServerArg(p.cmd)
		if proxyArg == "" {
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

	if st.Running {
		slices.Sort(st.PIDs)
		st.SameProxy = allMatch
		treeSet := make(map[int]bool, len(rootSet))
		for pid := range rootSet {
			treeSet[pid] = true
		}
		changed := true
		for changed {
			changed = false
			for _, p := range procs {
				if treeSet[p.pid] {
					continue
				}
				if p.ppid > 0 && treeSet[p.ppid] {
					treeSet[p.pid] = true
					changed = true
				}
			}
		}
		st.TreePIDs = make([]int, 0, len(treeSet))
		for pid := range treeSet {
			st.TreePIDs = append(st.TreePIDs, pid)
		}
		slices.Sort(st.TreePIDs)
	}
	return st
}

func parseWindowsClaudeProfileRunState(cimOutput string, selfPID int, verifiedPIDs map[int]bool, userDataDir string, proxyPort int, proxyURL string) ClaudeProfileRunState {
	if strings.TrimSpace(userDataDir) == "" {
		return ClaudeProfileRunState{}
	}
	procs := parseWindowsCIMProcs(cimOutput, selfPID, verifiedPIDs)
	var st ClaudeProfileRunState
	allMatch := true
	rootSet := make(map[int]bool)

	for _, p := range procs {
		lower := strings.ToLower(p.cmd)
		if strings.Contains(lower, "--type=") || strings.Contains(lower, "crashpad") || squirrelHookRe.MatchString(lower) {
			continue
		}
		dir := extractUserDataDirArg(p.cmd)
		if !sameUserDataDir(dir, userDataDir, true) {
			continue
		}
		st.Running = true
		st.PIDs = append(st.PIDs, p.pid)
		rootSet[p.pid] = true
		proxyArg := extractProxyServerArg(p.cmd)
		if proxyArg == "" {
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

	if st.Running {
		slices.Sort(st.PIDs)
		st.SameProxy = allMatch
		treeSet := make(map[int]bool, len(rootSet))
		for pid := range rootSet {
			treeSet[pid] = true
		}
		changed := true
		for changed {
			changed = false
			for _, p := range procs {
				if treeSet[p.pid] {
					continue
				}
				if p.ppid > 0 && treeSet[p.ppid] {
					treeSet[p.pid] = true
					changed = true
				}
			}
		}
		st.TreePIDs = make([]int, 0, len(treeSet))
		for pid := range treeSet {
			st.TreePIDs = append(st.TreePIDs, pid)
		}
		slices.Sort(st.TreePIDs)
	}
	return st
}

func extractLoopbackPort(proxyURL string) int {
	u, err := url.Parse(strings.TrimSpace(proxyURL))
	if err != nil {
		return 0
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p <= 0 || p > 65535 {
		return 0
	}
	return p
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
			fmt.Sprintf("http://localhost:%d", proxyPort),
			fmt.Sprintf("socks5h://localhost:%d", proxyPort),
			fmt.Sprintf("socks5://localhost:%d", proxyPort),
			fmt.Sprintf("localhost:%d", proxyPort),
		} {
			if strings.EqualFold(val, cand) {
				return true
			}
		}
	}
	return false
}

func parseLoopbackProxyServerPort(val string) (int, bool) {
	val = strings.TrimSpace(val)
	if val == "" {
		return 0, false
	}
	raw := val
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return 0, false
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	switch scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return 0, false
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host != "127.0.0.1" && host != "localhost" {
		return 0, false
	}
	p, err := strconv.Atoi(u.Port())
	if err != nil || p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}

// isProtectedProxyServerArg reports whether a --proxy-server= value points to a valid
// loopback proxy (127.0.0.1:<port> or localhost:<port>), rather than `direct://` or an
// arbitrary external/spoofed host. When proxyPort/proxyURL are provided, matching them
// is also accepted.
func isProtectedProxyServerArg(val string, proxyPort int, proxyURL string) bool {
	val = strings.TrimSpace(val)
	if val == "" {
		return false
	}
	if proxyServerMatches(val, proxyPort, proxyURL) {
		return true
	}
	_, ok := parseLoopbackProxyServerPort(val)
	return ok
}

// isProtectedIsolatedProxyServerArg reports whether a `--user-data-dir=...` Claude Desktop
// instance carries a `--proxy-server=` pointing to Furci's active relay (`127.0.0.1:<port>`
// or `localhost:<port>`, either matching the requested proxyPort/proxyURL or in Furci's
// dedicated/active guard relay port set). Arbitrary non-Furci ports (e.g. direct:// or :7890)
// or missing --proxy-server= fail closed as unprotected.
func isProtectedIsolatedProxyServerArg(val string, proxyPort int, proxyURL string) bool {
	val = strings.TrimSpace(val)
	if val == "" {
		return false
	}
	if proxyServerMatches(val, proxyPort, proxyURL) {
		return true
	}
	p, ok := parseLoopbackProxyServerPort(val)
	if !ok {
		return false
	}
	return core.IsGuardRelayPort(p)
}
