package platform

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"fmt"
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
)

// ValidateWindowsTaskExePath validates and normalizes a Windows local-drive .exe path
// in an OS-independent way so XML generation and tests behave identically on macOS and Windows.
func ValidateWindowsTaskExePath(raw string) (string, error) {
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
	base := stack[len(stack)-1]
	if len(base) <= 4 || !strings.EqualFold(base[len(base)-4:], ".exe") {
		return "", fmt.Errorf("计划任务目标必须是 .exe 可执行程序")
	}
	driveUpper := strings.ToUpper(string(drive))
	return driveUpper + `:\` + strings.Join(stack, `\`), nil
}

// ValidateWindowsClaudeExePaths filters candidate paths down to deduplicated, normalized
// Windows local-drive Claude.exe / claude.exe binaries (rejecting UNC, relative, .cmd, and non-Claude binaries).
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
		if !strings.EqualFold(base, "claude.exe") {
			continue
		}
		key := strings.ToLower(clean)
		if !seen[key] {
			seen[key] = true
			out = append(out, clean)
		}
	}
	return out
}

// isAnthropicDesktopImagePath reports whether a Windows full executable path belongs
// to an Anthropic Claude Desktop installation (stub, Squirrel app-*, Velopack current,
// Program Files, or WindowsApps MSIX package).
func isAnthropicDesktopImagePath(fullPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(fullPath), "/", `\`))
	if !strings.HasSuffix(norm, `\claude.exe`) {
		return false
	}
	return strings.Contains(norm, `\anthropicclaude\`) ||
		strings.Contains(norm, `\claude\claude.exe`) ||
		(strings.Contains(norm, `\windowsapps\`) && strings.Contains(norm, `claude`))
}

func parseVersionParts(dirName string) []int {
	s := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(dirName)), "app-")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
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

func compareAppExeDesc(a, b string) bool {
	pa := parseVersionParts(filepath.Base(filepath.Dir(a)))
	pb := parseVersionParts(filepath.Base(filepath.Dir(b)))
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

// collectAnthropicClaudeDesktopCandidates discovers installed and running Anthropic
// Claude Desktop executables across the Squirrel stub, Velopack current/, Squirrel
// app-*/ versioned directories, Program Files, and running process image paths.
// Results exist on disk and are deduplicated case-insensitively with primary launch
// candidates first.
func collectAnthropicClaudeDesktopCandidates(localAppData, progFiles string, runningPaths []string) []string {
	var raw []string
	if lad := strings.TrimSpace(localAppData); lad != "" {
		base := filepath.Join(lad, "AnthropicClaude")
		raw = append(raw,
			filepath.Join(base, "Claude.exe"),
			filepath.Join(base, "current", "Claude.exe"),
		)
		if matches, err := filepath.Glob(filepath.Join(base, "app-*", "Claude.exe")); err == nil && len(matches) > 0 {
			sort.Slice(matches, func(i, j int) bool {
				return compareAppExeDesc(matches[i], matches[j])
			})
			raw = append(raw, matches...)
		}
	}
	if pf := strings.TrimSpace(progFiles); pf != "" {
		raw = append(raw, filepath.Join(pf, "Claude", "Claude.exe"))
	}
	for _, rp := range runningPaths {
		if rp = strings.TrimSpace(rp); rp != "" && isAnthropicDesktopImagePath(rp) {
			raw = append(raw, rp)
		}
	}

	var out []string
	seen := make(map[string]bool, len(raw))
	for _, c := range raw {
		st, err := os.Stat(c)
		if err != nil || st.IsDir() {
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

func schtasksRunArgs() []string {
	return []string{"/Run", "/TN", WFPTaskName}
}

// WFPDesiredState communicates desired dynamic WFP filter state from the unelevated
// Furci app to the elevated logon __wfp-daemon helper via ~/.furci/wfp_desired.json.
type WFPDesiredState struct {
	Enabled         bool     `json:"enabled"`
	ClaudePaths     []string `json:"claudePaths,omitempty"`
	UninstallTask   bool     `json:"uninstallTask,omitempty"`
	UpdatedAtUnixMs int64    `json:"updatedAtUnixMs"`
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
	st.UpdatedAtUnixMs = time.Now().UnixMilli()
	data, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".wfp-desired-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, WFPDesiredStatePath()); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// LoadWFPDesiredState reads wfp_desired.json if present and valid.
func LoadWFPDesiredState() (WFPDesiredState, bool) {
	var st WFPDesiredState
	data, err := os.ReadFile(WFPDesiredStatePath())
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
	info, err := os.Stat(WFPDesiredStatePath())
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.valid = false
		c.st = WFPDesiredState{}
		c.ok = false
		return WFPDesiredState{}, false
	}
	if c.valid && info.ModTime().Equal(c.mod) && info.Size() == c.size {
		return c.st, c.ok
	}
	st, ok := LoadWFPDesiredState()
	c.st, c.ok, c.mod, c.size, c.valid = st, ok, info.ModTime(), info.Size(), true
	return st, ok
}
