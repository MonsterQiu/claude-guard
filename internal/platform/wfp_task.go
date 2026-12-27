package platform

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"furci/internal/core"
)

const (
	// WFPTaskName is the Windows Task Scheduler task registered at user logon
	// to hold dynamic WFP kernel anti-leak filters without repeated UAC prompts.
	WFPTaskName = "FurciWFPHelper"

	// TaskName aliases WFPTaskName for callers referencing TaskName directly.
	TaskName = WFPTaskName

	// WFP FWP_UINT8 filter weights MUST stay strictly within 0..15; any weight >=16
	// causes FwpmFilterAdd0 to fail with FWP_E_INVALID_WEIGHT.
	wfpWeightMaxValid       = 15
	wfpWeightSpecificRule   = 15
	wfpWeightLoopbackPermit = 12
	wfpWeightCatchAllBlock  = 10

	// maxWFPDesiredFileBytes bounds reads of user-writable wfp_desired.json from elevated helpers.
	maxWFPDesiredFileBytes = 4 << 10
)

// stagedWFPDirFrom returns the Admin-protected ProgramData staging directory for
// the elevated Windows WFP scheduled-task helper (C:\ProgramData\Furci by default).
func stagedWFPDirFrom(programData string) string {
	pd := strings.TrimSpace(programData)
	if pd == "" {
		pd = `C:\ProgramData`
	}
	clean, err := cleanWindowsPath(pd)
	if err != nil {
		clean = `C:\ProgramData`
	}
	return strings.TrimRight(clean, `\`) + `\Furci`
}

func stagedWFPDir() string {
	return stagedWFPDirFrom(os.Getenv("ProgramData"))
}

func stagedWFPHelperExePathFrom(programData string) string {
	return stagedWFPDirFrom(programData) + `\bin\furci-wfp.exe`
}

func stagedWFPHelperExePath() string {
	return stagedWFPHelperExePathFrom(os.Getenv("ProgramData"))
}

// isAllowedWFPResolvedBasename reports whether a symlink/reparse-resolved final executable
// basename is an allowed Claude Desktop / CLI / updater binary for WFP filter attachment.
func isAllowedWFPResolvedBasename(finalPath string) bool {
	clean, err := ValidateWindowsTaskExePath(finalPath)
	if err != nil {
		return false
	}
	idx := strings.LastIndexByte(clean, '\\')
	base := clean
	if idx >= 0 {
		base = clean[idx+1:]
	}
	switch strings.ToLower(base) {
	case "claude.exe", "update.exe", "updater.exe", "squirrel.exe":
		return true
	default:
		return false
	}
}

// parseScheduledTaskCommand extracts and normalizes the <Actions><Exec><Command> path
// from `schtasks /Query /TN FurciWFPHelper /XML` output.
func parseScheduledTaskCommand(xmlData []byte) (string, bool) {
	raw := decodeTaskXMLBytes(xmlData)
	dec := xml.NewDecoder(strings.NewReader(raw))
	dec.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	var doc struct {
		Actions struct {
			Exec struct {
				Command string `xml:"Command"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := dec.Decode(&doc); err != nil {
		return "", false
	}
	cmd := strings.TrimSpace(doc.Actions.Exec.Command)
	cmd = strings.Trim(cmd, `"`)
	clean, err := ValidateWindowsTaskExePath(cmd)
	if err != nil {
		return "", false
	}
	return clean, true
}

func decodeTaskXMLBytes(data []byte) string {
	if len(data) >= 2 && data[0] == 0xFF && data[1] == 0xFE {
		n := (len(data) - 2) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(data[2+i*2:])
		}
		return string(utf16.Decode(u16))
	}
	if len(data) >= 2 && data[0] == 0xFE && data[1] == 0xFF {
		n := (len(data) - 2) / 2
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.BigEndian.Uint16(data[2+i*2:])
		}
		return string(utf16.Decode(u16))
	}
	return string(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
}

func isExpectedWFPTaskCommand(taskXML []byte, expectedExe string) bool {
	cmd, ok := parseScheduledTaskCommand(taskXML)
	if !ok {
		return false
	}
	want, err := ValidateWindowsTaskExePath(expectedExe)
	if err != nil {
		return false
	}
	return strings.EqualFold(cmd, want)
}

// ValidateWindowsTaskExePath validates and normalizes a Windows local-drive .exe path
// in an OS-independent way so XML generation and tests behave identically on macOS and Windows.
func ValidateWindowsTaskExePath(raw string) (string, error) {
	clean, err := cleanWindowsPath(raw)
	if err != nil {
		return "", err
	}
	base := clean[strings.LastIndexByte(clean, '\\')+1:]
	if len(base) <= 4 || !strings.EqualFold(base[len(base)-4:], ".exe") {
		return "", fmt.Errorf("计划任务目标必须是 .exe 可执行程序")
	}
	return clean, nil
}

// cleanWindowsPath normalizes the path of a file on a local drive, and rejects any other.
func cleanWindowsPath(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if len(s) < 7 {
		return "", fmt.Errorf("可执行文件路径无效")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == '"' || s[i] == '<' || s[i] == '>' || s[i] == '|' || s[i] == '*' || s[i] == '?' {
			return "", fmt.Errorf("可执行文件路径包含非法字符")
		}
	}
	if strings.HasPrefix(s, `\\`) || strings.HasPrefix(s, `//`) {
		return "", fmt.Errorf("拒绝使用网络共享 (UNC) 路径注册高权限计划任务")
	}
	drive := s[0]
	if !((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) || s[1] != ':' || (s[2] != '\\' && s[2] != '/') {
		return "", fmt.Errorf("必须使用本地磁盘绝对路径")
	}

	normalized := strings.ReplaceAll(s[2:], "/", `\`)
	parts := strings.Split(normalized, `\`)
	var stack []string
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(stack) == 0 {
				return "", fmt.Errorf("可执行文件路径越界")
			}
			stack = stack[:len(stack)-1]
		default:
			if strings.ContainsRune(part, ':') {
				return "", fmt.Errorf("可执行文件路径包含非法冒号")
			}
			stack = append(stack, part)
		}
	}
	if len(stack) == 0 {
		return "", fmt.Errorf("可执行文件路径缺少文件名")
	}
	driveUpper := strings.ToUpper(string(drive))
	return driveUpper + `:\` + strings.Join(stack, `\`), nil
}

// ValidateWindowsClaudeExePaths filters candidate paths down to deduplicated, normalized
// Windows local-drive Claude.exe / claude.exe binaries and Claude Desktop's updater (rejecting UNC,
// relative, .cmd, and non-Claude binaries).
func ValidateWindowsClaudeExePaths(paths []string) []string {
	var out []string
	seen := make(map[string]bool, len(paths))
	for _, raw := range paths {
		clean, err := ValidateWindowsTaskExePath(raw)
		if err != nil {
			continue
		}
		idx := strings.LastIndexByte(clean, '\\')
		base := clean
		if idx >= 0 {
			base = clean[idx+1:]
		}
		key := strings.ToLower(clean)
		if !strings.EqualFold(base, "claude.exe") && !strings.HasSuffix(key, `\anthropicclaude\update.exe`) {
			continue
		}
		if !seen[key] {
			seen[key] = true
			out = append(out, clean)
		}
	}
	return out
}

// claudeDesktopUpdater returns the updater of Claude Desktop, "" if there is none. Claude starts it
// half a minute after its own start and every few hours. It heeds neither the proxy that Claude was
// started with nor the proxy variables: it tells api.anthropic.com the id of this device, and fetches
// new versions, past the gateway.
func claudeDesktopUpdater(localAppData string) string {
	path := filepath.Join(localAppData, "AnthropicClaude", "Update.exe")
	if localAppData == "" || !statDesktopCandidate(path) {
		return ""
	}
	return path
}

// isAnthropicDesktopImagePath reports whether a Windows full executable path belongs
// to an Anthropic Claude Desktop installation (stub, Squirrel app-*, Velopack current,
// Program Files, or WindowsApps MSIX package), excluding CLI installs such as
// %LOCALAPPDATA%\Programs\claude\claude.exe and embedded MSIX claude-code CLI binaries.
func isAnthropicDesktopImagePath(fullPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fullPath), "/", `\`))
	if !strings.HasSuffix(norm, `\claude.exe`) {
		return false
	}
	if strings.Contains(norm, `\claude-code\`) {
		return false
	}
	return strings.Contains(norm, `\anthropicclaude\`) ||
		strings.Contains(norm, `\program files\claude\claude.exe`) ||
		strings.Contains(norm, `\program files (x86)\claude\claude.exe`) ||
		(strings.Contains(norm, `\windowsapps\`) && strings.Contains(norm, `claude`)) ||
		strings.Contains(norm, `\packages\claude_`)
}

func parseVersionParts(dirName string) []int {
	s := strings.ToLower(strings.TrimSpace(dirName))
	if strings.HasPrefix(s, "app-") {
		s = strings.TrimPrefix(s, "app-")
	} else if strings.HasPrefix(s, "claude_") {
		s = strings.TrimPrefix(s, "claude_")
		if idx := strings.IndexByte(s, '_'); idx >= 0 {
			s = s[:idx]
		}
	}
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	if s == "" {
		return nil
	}
	segs := strings.Split(s, ".")
	out := make([]int, 0, len(segs))
	for _, seg := range segs {
		n, err := strconv.Atoi(seg)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	return out
}

func extractCandidateVersionParts(p string) []int {
	dir := filepath.Base(filepath.Dir(p))
	if parts := parseVersionParts(dir); len(parts) > 0 {
		return parts
	}
	parent := filepath.Base(filepath.Dir(filepath.Dir(p)))
	if parts := parseVersionParts(parent); len(parts) > 0 {
		return parts
	}
	return nil
}

func compareAppExeDesc(a, b string) bool {
	pa := extractCandidateVersionParts(a)
	pb := extractCandidateVersionParts(b)
	if len(pa) > 0 && len(pb) > 0 {
		maxLen := len(pa)
		if len(pb) > maxLen {
			maxLen = len(pb)
		}
		for i := 0; i < maxLen; i++ {
			va, vb := 0, 0
			if i < len(pa) {
				va = pa[i]
			}
			if i < len(pb) {
				vb = pb[i]
			}
			if va != vb {
				return va > vb
			}
		}
	}
	return strings.ToLower(a) > strings.ToLower(b)
}

func statDesktopCandidate(c string) bool {
	if st, err := os.Stat(c); err == nil && !st.IsDir() {
		return true
	}
	// WindowsApps execution aliases are IO_REPARSE_TAG_APPEXECLINK reparse points.
	norm := strings.ToLower(strings.ReplaceAll(c, "/", `\`))
	if strings.Contains(norm, `\microsoft\windowsapps\`) {
		if st, err := os.Lstat(c); err == nil && !st.IsDir() {
			return true
		}
	}
	return false
}

// collectAnthropicClaudeDesktopCandidates discovers installed and running Anthropic
// Claude Desktop executables across Velopack current/, Squirrel app-*/ versioned
// directories (preferred ahead of the Squirrel stub), Program Files, MSIX / Store
// WindowsApps locations, and running process image paths.
func collectAnthropicClaudeDesktopCandidates(localAppData, progFiles string, runningPaths []string) []string {
	return collectAnthropicClaudeDesktopCandidatesWithMSIX(localAppData, progFiles, runningPaths, nil)
}

// collectAnthropicClaudeDesktopCandidatesWithMSIX extends desktop discovery with
// MSIX package paths resolved from HKCU's AppModel repository registry.
func collectAnthropicClaudeDesktopCandidatesWithMSIX(localAppData, progFiles string, runningPaths, msixPaths []string) []string {
	const claudeExe = "[Cc]laude.exe" // it goes by either name, and filepath.Glob minds the case
	var raw []string
	if lad := strings.TrimSpace(localAppData); lad != "" {
		base := filepath.Join(lad, "AnthropicClaude")
		// Prefer real versioned binaries (Velopack current\Claude.exe and newest
		// Squirrel app-*\Claude.exe) ahead of the Squirrel launcher stub so launching
		// avoids the stub PID handoff race.
		raw = append(raw, filepath.Join(base, "current", "Claude.exe"))
		if matches, err := filepath.Glob(filepath.Join(base, "app-*", claudeExe)); err == nil && len(matches) > 0 {
			sort.Slice(matches, func(i, j int) bool {
				return compareAppExeDesc(matches[i], matches[j])
			})
			raw = append(raw, matches...)
		}
		raw = append(raw, filepath.Join(base, "Claude.exe"))
	}
	if pf := strings.TrimSpace(progFiles); pf != "" {
		raw = append(raw, filepath.Join(pf, "Claude", "Claude.exe"))
	}

	// Real MSIX package root binaries (from HKCU AppModel registry or ProgramFiles\WindowsApps)
	// come ahead of %LOCALAPPDATA%\Microsoft\WindowsApps execution aliases so WFP FwpmGetAppId
	// and direct process launches resolve the actual package executable whenever available.
	var msixReal []string
	for _, mp := range msixPaths {
		if mp = strings.TrimSpace(mp); mp != "" && isAnthropicDesktopImagePath(mp) {
			msixReal = append(msixReal, mp)
		}
	}
	if pf := strings.TrimSpace(progFiles); pf != "" {
		for _, pattern := range []string{
			filepath.Join(pf, "WindowsApps", "Claude_*", "app", claudeExe),
			filepath.Join(pf, "WindowsApps", "Claude_*", claudeExe),
		} {
			if matches, err := filepath.Glob(pattern); err == nil && len(matches) > 0 {
				msixReal = append(msixReal, matches...)
			}
		}
	}
	if len(msixReal) > 1 {
		sort.SliceStable(msixReal, func(i, j int) bool {
			return compareAppExeDesc(msixReal[i], msixReal[j])
		})
	}
	raw = append(raw, msixReal...)

	if lad := strings.TrimSpace(localAppData); lad != "" {
		winApps := filepath.Join(lad, "Microsoft", "WindowsApps")
		if matches, err := filepath.Glob(filepath.Join(winApps, "Claude_*", claudeExe)); err == nil && len(matches) > 0 {
			sort.Slice(matches, func(i, j int) bool {
				return compareAppExeDesc(matches[i], matches[j])
			})
			raw = append(raw, matches...)
		}
		raw = append(raw, filepath.Join(winApps, "Claude.exe"))
	}

	for _, rp := range runningPaths {
		if rp = strings.TrimSpace(rp); rp != "" && isAnthropicDesktopImagePath(rp) {
			raw = append(raw, rp)
		}
	}

	var out []string
	seen := make(map[string]bool, len(raw))
	for _, c := range raw {
		if !statDesktopCandidate(c) {
			continue
		}
		key := strings.ToLower(filepath.Clean(c))
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	return out
}

func xmlEscapeString(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// BuildWFPScheduledTaskXML builds a Task Scheduler 1.2 XML definition (UTF-16 header)
// scoped to userSIDOrName at logon with HighestAvailable privileges and quoted command path
// running `"<exePath>" __wfp-daemon`.
func BuildWFPScheduledTaskXML(exePath string, userSIDOrName string) (string, error) {
	cleanExe, err := ValidateWindowsTaskExePath(exePath)
	if err != nil {
		return "", err
	}
	user := strings.TrimSpace(userSIDOrName)
	if user == "" {
		return "", fmt.Errorf("计划任务用户标识不能为空")
	}
	for _, r := range user {
		if r < 0x20 {
			return "", fmt.Errorf("计划任务用户标识包含控制字符")
		}
	}

	escapedUser, err := xmlEscapeString(user)
	if err != nil {
		return "", err
	}
	// Quote the executable path inside <Command> to prevent CWE-428 unquoted path issues on spaces.
	escapedCmd, err := xmlEscapeString(`"` + cleanExe + `"`)
	if err != nil {
		return "", err
	}

	const tpl = `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>Furci dynamic WFP anti-leak helper</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>%s</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>%s</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>true</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>%s</Command>
      <Arguments>__wfp-daemon</Arguments>
    </Exec>
  </Actions>
</Task>
`
	return fmt.Sprintf(tpl, escapedUser, escapedUser, escapedCmd), nil
}

// EncodeTaskXMLUTF16LE encodes a Task Scheduler XML string as UTF-16LE with BOM (0xFF 0xFE),
// which Windows schtasks.exe /Create /XML expects for encoding="UTF-16" task files.
func EncodeTaskXMLUTF16LE(xmlDoc string) []byte {
	normalized := strings.ReplaceAll(xmlDoc, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\n", "\r\n")
	u16 := utf16.Encode([]rune(normalized))
	out := make([]byte, 2+len(u16)*2)
	out[0] = 0xFF
	out[1] = 0xFE
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(out[2+i*2:], v)
	}
	return out
}

func schtasksCreateArgs(xmlPath string) []string {
	return []string{"/Create", "/TN", WFPTaskName, "/XML", xmlPath, "/F"}
}

func schtasksDeleteArgs() []string {
	return []string{"/Delete", "/TN", WFPTaskName, "/F"}
}

func schtasksQueryArgs() []string {
	return []string{"/Query", "/TN", WFPTaskName}
}

func schtasksQueryXMLArgs() []string {
	return []string{"/Query", "/TN", WFPTaskName, "/XML"}
}

func schtasksRunArgs() []string {
	return []string{"/Run", "/TN", WFPTaskName}
}

// WFPDesiredState communicates desired dynamic WFP filter state from the unelevated
// Furci app to the elevated logon __wfp-daemon helper via ~/.furci/wfp_desired.json.
type WFPDesiredState struct {
	Enabled         bool     `json:"enabled"`
	ClaudePaths     []string `json:"claudePaths,omitempty"`
	UninstallTask   bool     `json:"uninstallTask,omitempty"`
	BinaryVersion   string   `json:"binaryVersion,omitempty"`
	UpdatedAtUnixMs int64    `json:"updatedAtUnixMs"`
}

// wfpDaemonAction captures the control-loop decision for RunWFPDaemon in a pure,
// cross-platform testable way.
type wfpDaemonAction int

const (
	wfpDaemonDrop wfpDaemonAction = iota
	wfpDaemonEnforce
	wfpDaemonExitUninstall
	wfpDaemonExitVersionMismatch
)

// wfpDaemonVersion is the version by which a daemon that runs exe decides whether to make way for
// another Furci, "" for never. The logon task runs a copy of Furci that only an administrator can
// replace, so it stays what it was while Furci updates itself, and nothing would take its place.
func wfpDaemonVersion(exe, stagedExe, version string) string {
	if strings.EqualFold(strings.TrimSpace(exe), stagedExe) {
		return ""
	}
	return version
}

func decideWFPDaemonAction(homeExists, sawHomeDir bool, desired WFPDesiredState, hasDesired bool, cfgEnabled bool, daemonVersion string) wfpDaemonAction {
	if !homeExists && sawHomeDir {
		return wfpDaemonExitUninstall
	}
	if hasDesired && desired.UninstallTask {
		return wfpDaemonExitUninstall
	}
	if hasDesired && desired.BinaryVersion != "" && daemonVersion != "" && desired.BinaryVersion != daemonVersion {
		return wfpDaemonExitVersionMismatch
	}
	wantEnabled := homeExists && cfgEnabled
	if hasDesired {
		wantEnabled = homeExists && desired.Enabled
	}
	if wantEnabled {
		return wfpDaemonEnforce
	}
	return wfpDaemonDrop
}

// isStartupApprovedDisabled reports whether a Windows Explorer StartupApproved\Run
// binary value marks the entry disabled (first byte odd, e.g. 0x03 or 0x07).
func isStartupApprovedDisabled(raw []byte) bool {
	return len(raw) > 0 && (raw[0]&1) == 1
}

// buildWinProxyEnvEntries emits lowercase proxy variables first and uppercase LAST
// so Go's os/exec.dedupEnvCase(true, ...) on Windows retains standard uppercase
// HTTP_PROXY, HTTPS_PROXY, ALL_PROXY, and NO_PROXY keys.
func buildWinProxyEnvEntries(proxyURL string) []string {
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" {
		return nil
	}
	return []string{
		"http_proxy=" + proxyURL,
		"https_proxy=" + proxyURL,
		"all_proxy=" + proxyURL,
		"no_proxy=localhost,127.0.0.1,::1",
		"HTTP_PROXY=" + proxyURL,
		"HTTPS_PROXY=" + proxyURL,
		"ALL_PROXY=" + proxyURL,
		"NO_PROXY=localhost,127.0.0.1,::1",
	}
}

// WFPDesiredStatePath returns ~/.furci/wfp_desired.json (respecting FURCI_HOME).
func WFPDesiredStatePath() string {
	return filepath.Join(core.HomeDir(), "wfp_desired.json")
}

// SaveWFPDesiredState atomically writes wfp_desired.json with mode 0600 if HomeDir() exists.
// It never recreates ~/.furci if missing.
func SaveWFPDesiredState(st WFPDesiredState) error {
	dir := core.HomeDir()
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		return nil
	}
	st.ClaudePaths = ValidateWindowsClaudeExePaths(st.ClaudePaths)
	st.BinaryVersion = strings.TrimSpace(st.BinaryVersion)
	st.UpdatedAtUnixMs = time.Now().UnixMilli()
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return core.WriteFileAtomic(WFPDesiredStatePath(), data, 0o600)
}

// readWFPDesiredFile reads wfp_desired.json safely: rejects symlinks/reparse points via
// os.Lstat and caps reads to maxWFPDesiredFileBytes (4 KiB) via io.LimitReader so an
// unelevated user cannot trick the elevated __wfp-daemon into reading arbitrary files or OOMing.
func readWFPDesiredFile(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular or symlink wfp desired state file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxWFPDesiredFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxWFPDesiredFileBytes {
		return nil, fmt.Errorf("wfp desired state file exceeds %d bytes", maxWFPDesiredFileBytes)
	}
	return data, nil
}

// LoadWFPDesiredState reads wfp_desired.json if present and valid.
func LoadWFPDesiredState() (WFPDesiredState, bool) {
	var st WFPDesiredState
	data, err := readWFPDesiredFile(WFPDesiredStatePath())
	if err != nil {
		return st, false
	}
	if json.Unmarshal(data, &st) != nil {
		return WFPDesiredState{}, false
	}
	st.ClaudePaths = ValidateWindowsClaudeExePaths(st.ClaudePaths)
	return st, true
}

// wfpDesiredCache caches wfp_desired.json by mtime+size so __wfp-daemon polls cost a single stat.
type wfpDesiredCache struct {
	mu    sync.Mutex
	valid bool
	mod   time.Time
	size  int64
	st    WFPDesiredState
	ok    bool
}

func (c *wfpDesiredCache) Get() (WFPDesiredState, bool) {
	info, err := os.Lstat(WFPDesiredStatePath())
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		c.valid = false
		c.st = WFPDesiredState{}
		c.ok = false
		return WFPDesiredState{}, false
	}
	if c.valid && info.ModTime().Equal(c.mod) && info.Size() == c.size {
		return c.st, c.ok
	}
	st, ok := LoadWFPDesiredState()
	if !ok {
		c.valid = false
		c.st = WFPDesiredState{}
		c.ok = false
		return WFPDesiredState{}, false
	}
	c.st, c.ok, c.mod, c.size, c.valid = st, true, info.ModTime(), info.Size(), true
	return st, true
}

// resolveWFPEnforcePaths computes the deduplicated Windows Claude executable paths
// to enforce in WFP. When a fresh enabled wfp_desired.json state is present, its
// ClaudePaths replace any earlier seed list (allowing removed IDE paths to drop
// cleanly) while still merging newly discovered paths (such as Squirrel app-* updates).
func resolveWFPEnforcePaths(seed []string, desired WFPDesiredState, hasDesired bool, discovered []string) []string {
	var candidates []string
	if hasDesired && desired.Enabled {
		candidates = append(candidates, desired.ClaudePaths...)
		candidates = append(candidates, discovered...)
	} else {
		candidates = append(candidates, seed...)
		candidates = append(candidates, discovered...)
	}
	return ValidateWindowsClaudeExePaths(candidates)
}

// presentWFPPaths leaves out the programs that are not there. Windows takes a filter only for one that
// is, and openDynamicWFP puts up all of them or none, so that a Claude which has updated itself and
// removed its last version would go without any.
func presentWFPPaths(paths []string, exists func(string) bool) []string {
	var present []string
	for _, p := range paths {
		if exists(p) {
			present = append(present, p)
		}
	}
	return present
}

// wfpMount is what the filters that are up were put up for.
type wfpMount struct {
	wanted string          // the signature of all programs to name
	named  map[string]bool // those of them that were there, and are named
}

func newWFPMount(wanted, present []string) wfpMount {
	m := wfpMount{wanted: wfpPathsSignature(wanted), named: make(map[string]bool, len(present))}
	for _, p := range present {
		m.named[strings.ToLower(p)] = true
	}
	return m
}

// outdated reports whether the filters have to be put up anew: other programs are to be named, or one
// has come to be there that was not. One that is gone is no reason. A filter goes by the path, so it
// still holds for what an update puts there next.
func (m wfpMount) outdated(wanted, present []string) bool {
	if wfpPathsSignature(wanted) != m.wanted {
		return true
	}
	for _, p := range present {
		if !m.named[strings.ToLower(p)] {
			return true
		}
	}
	return false
}

func wfpPathsSignature(paths []string) string {
	if len(paths) == 0 {
		return ""
	}
	norm := make([]string, len(paths))
	for i, p := range paths {
		norm[i] = strings.ToLower(p)
	}
	sort.Strings(norm)
	return strings.Join(norm, "|")
}
