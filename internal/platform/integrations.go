package platform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"furci/internal/core"
)

const ideWrapperSettingKey = "claudeCode.claudeProcessWrapper"

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

type ideTarget struct {
	Name        string
	SettingsDir string
}

func discoverIDETargets() []ideTarget {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		if custom := os.Getenv("FURCI_TEST_IDE_ROOT"); custom != "" {
			return []ideTarget{
				{Name: "VS Code", SettingsDir: filepath.Join(custom, "Code", "User")},
				{Name: "Code - Insiders", SettingsDir: filepath.Join(custom, "Code - Insiders", "User")},
				{Name: "Cursor", SettingsDir: filepath.Join(custom, "Cursor", "User")},
				{Name: "Windsurf", SettingsDir: filepath.Join(custom, "Windsurf", "User")},
				{Name: "Antigravity", SettingsDir: filepath.Join(custom, "Antigravity", "User")},
			}
		}
		return nil
	}

	var base string
	if runtime.GOOS == "windows" {
		base = os.Getenv("APPDATA")
	} else {
		home, _ := os.UserHomeDir()
		if home != "" {
			base = filepath.Join(home, "Library", "Application Support")
		}
	}
	if base == "" {
		return nil
	}

	return []ideTarget{
		{Name: "VS Code", SettingsDir: filepath.Join(base, "Code", "User")},
		{Name: "Code - Insiders", SettingsDir: filepath.Join(base, "Code - Insiders", "User")},
		{Name: "Cursor", SettingsDir: filepath.Join(base, "Cursor", "User")},
		{Name: "Windsurf", SettingsDir: filepath.Join(base, "Windsurf", "User")},
		{Name: "Antigravity", SettingsDir: filepath.Join(base, "Antigravity", "User")},
	}
}

// SyncIDEWrapperSettings installs or removes claudeCode.claudeProcessWrapper across installed IDEs
// (VS Code, Code - Insiders, Cursor, Windsurf, Antigravity) without clobbering existing user settings,
// JSONC comments, or CRLF line endings.
func SyncIDEWrapperSettings(enable bool, wrapperPath string) []string {
	targets := discoverIDETargets()
	var active []string
	for _, t := range targets {
		st, err := os.Stat(t.SettingsDir)
		if err != nil || !st.IsDir() {
			continue
		}
		settingsFile := filepath.Join(t.SettingsDir, "settings.json")
		if enable && wrapperPath != "" {
			if upsertIDEWrapperKey(settingsFile, wrapperPath) == nil {
				active = append(active, t.Name)
			}
		} else {
			_ = removeIDEWrapperKey(settingsFile, wrapperPath)
		}
	}
	return active
}

// UpgradeLegacyIDEWrapperSettings migrates any IDE settings.json still pointing to the legacy
// Windows `claude-ide-wrapper.cmd` shim over to the new `claude-ide-wrapper.exe` wrapper
// without modifying unprotected IDEs.
func UpgradeLegacyIDEWrapperSettings(wrapperPath string) []string {
	if wrapperPath == "" || !strings.HasSuffix(strings.ToLower(normalizeIDEWrapperPath(wrapperPath)), "claude-ide-wrapper.exe") {
		return nil
	}
	if st, err := os.Stat(wrapperPath); err != nil || st.IsDir() {
		return nil
	}
	var upgraded []string
	for _, t := range discoverIDETargets() {
		settingsFile := filepath.Join(t.SettingsDir, "settings.json")
		data, err := os.ReadFile(settingsFile)
		if err != nil {
			continue
		}
		cur, ok := readIDEWrapperSetting(data)
		if !ok || !isLegacyWindowsIDEWrapper(cur, wrapperPath) {
			continue
		}
		if upsertIDEWrapperKey(settingsFile, wrapperPath) == nil {
			upgraded = append(upgraded, t.Name)
		}
	}
	return upgraded
}

// DetectProtectedIDEs inspects installed IDE settings.json files and reports which ones point to wrapperPath
// (including legacy Windows `claude-ide-wrapper.cmd` when wrapperPath is `claude-ide-wrapper.exe`).
func DetectProtectedIDEs(wrapperPath string) []string {
	if wrapperPath == "" {
		return nil
	}
	var active []string
	for _, t := range discoverIDETargets() {
		settingsFile := filepath.Join(t.SettingsDir, "settings.json")
		data, err := os.ReadFile(settingsFile)
		if err != nil {
			continue
		}
		val, ok := readIDEWrapperSetting(data)
		if ok && isFurciIDEWrapperMatch(val, wrapperPath) {
			active = append(active, t.Name)
		}
	}
	return active
}

func stripUTF8BOM(b []byte) ([]byte, bool) {
	if bytes.HasPrefix(b, utf8BOM) {
		return b[len(utf8BOM):], true
	}
	return b, false
}

func detectLineEnding(s string) string {
	if strings.Contains(s, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

func formatLineEndings(b []byte, eol string) []byte {
	if eol != "\r\n" {
		return b
	}
	normalized := bytes.ReplaceAll(b, []byte("\r\n"), []byte("\n"))
	return bytes.ReplaceAll(normalized, []byte("\n"), []byte("\r\n"))
}

func normalizeIDEWrapperPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	// Normalize both POSIX and Windows separators cleanly so cross-platform tests
	// and mixed slash styles compare reliably.
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	return strings.TrimSuffix(p, "/")
}

func isLegacyWindowsIDEWrapper(configured, want string) bool {
	normWant := normalizeIDEWrapperPath(want)
	if !strings.HasSuffix(strings.ToLower(normWant), "claude-ide-wrapper.exe") {
		return false
	}
	legacy := normWant[:len(normWant)-4] + ".cmd"
	return strings.EqualFold(normalizeIDEWrapperPath(configured), legacy)
}

func isFurciIDEWrapperMatch(configured, want string) bool {
	if strings.EqualFold(normalizeIDEWrapperPath(configured), normalizeIDEWrapperPath(want)) {
		return true
	}
	return isLegacyWindowsIDEWrapper(configured, want)
}

func isFurciOwnedIDEWrapper(configured, wrapperPath string) bool {
	norm := strings.ToLower(normalizeIDEWrapperPath(configured))
	if norm == "" {
		return false
	}
	if wrapperPath != "" && isFurciIDEWrapperMatch(configured, wrapperPath) {
		return true
	}
	for _, suffix := range []string{
		"/.furci/bin/claude-ide-wrapper",
		"/.furci/bin/claude-ide-wrapper.exe",
		"/.furci/bin/claude-ide-wrapper.cmd",
		"/.claude-guard/bin/claude-ide-wrapper",
		"/.claude-guard/bin/claude-ide-wrapper.exe",
		"/.claude-guard/bin/claude-ide-wrapper.cmd",
	} {
		if strings.HasSuffix(norm, suffix) {
			return true
		}
	}
	return false
}

func readIDEWrapperSetting(data []byte) (string, bool) {
	clean, _ := stripUTF8BOM(data)
	var m map[string]any
	if json.Unmarshal(clean, &m) == nil && m != nil {
		if v, ok := m[ideWrapperSettingKey].(string); ok {
			return v, true
		}
		return "", false
	}
	raw := string(clean)
	_, _, valStart, valEnd, ok := findJSONCTopLevelKey(raw, ideWrapperSettingKey)
	if !ok || valStart >= valEnd || raw[valStart] != '"' {
		return "", false
	}
	var v string
	if json.Unmarshal([]byte(raw[valStart:valEnd]), &v) != nil {
		return "", false
	}
	return v, true
}

func skipJSONCTrivia(s string, i int) int {
	n := len(s)
	for i < n {
		c := s[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			i++
			continue
		}
		if c == '/' && i+1 < n {
			if s[i+1] == '/' {
				i += 2
				for i < n && s[i] != '\n' {
					i++
				}
				continue
			}
			if s[i+1] == '*' {
				i += 2
				for i+1 < n && !(s[i] == '*' && s[i+1] == '/') {
					i++
				}
				if i+1 < n {
					i += 2
				} else {
					i = n
				}
				continue
			}
		}
		break
	}
	return i
}

func scanJSONString(s string, start int) (int, bool) {
	n := len(s)
	if start >= n || s[start] != '"' {
		return start, false
	}
	i := start + 1
	for i < n {
		switch s[i] {
		case '\\':
			i += 2
		case '"':
			return i + 1, true
		case '\n', '\r':
			return i, false
		default:
			i++
		}
	}
	return n, false
}

func scanJSONValue(s string, start int) (int, bool) {
	n := len(s)
	if start >= n {
		return start, false
	}
	switch s[start] {
	case '"':
		return scanJSONString(s, start)
	case '{', '[':
		depth := 0
		i := start
		for i < n {
			i = skipJSONCTrivia(s, i)
			if i >= n {
				return n, false
			}
			switch s[i] {
			case '"':
				end, ok := scanJSONString(s, i)
				if !ok {
					return end, false
				}
				i = end
			case '{', '[':
				depth++
				i++
			case '}', ']':
				depth--
				i++
				if depth == 0 {
					return i, true
				}
			default:
				i++
			}
		}
		return n, false
	default:
		i := start
		for i < n {
			c := s[i]
			if c == ',' || c == '}' || c == ']' || c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				break
			}
			if c == '/' && i+1 < n && (s[i+1] == '/' || s[i+1] == '*') {
				break
			}
			i++
		}
		return i, i > start
	}
}

func findJSONCRootOpenBrace(s string) int {
	i := skipJSONCTrivia(s, 0)
	if i < len(s) && s[i] == '{' {
		return i
	}
	return -1
}

func jsoncRootHasProperties(s string, openBrace int) bool {
	i := skipJSONCTrivia(s, openBrace+1)
	return i < len(s) && s[i] != '}'
}

type jsoncKeyMatch struct {
	entryStart int
	entryEnd   int
	valStart   int
	valEnd     int
}

func findAllJSONCTopLevelKeys(s, wantKey string) []jsoncKeyMatch {
	openBrace := findJSONCRootOpenBrace(s)
	if openBrace < 0 {
		return nil
	}
	depth := 1
	i := openBrace + 1
	n := len(s)
	var matches []jsoncKeyMatch
	for i < n && depth > 0 {
		i = skipJSONCTrivia(s, i)
		if i >= n {
			break
		}
		switch s[i] {
		case '{', '[':
			depth++
			i++
		case '}', ']':
			depth--
			i++
		case '"':
			strEnd, valid := scanJSONString(s, i)
			if !valid {
				return matches
			}
			if depth == 1 {
				colon := skipJSONCTrivia(s, strEnd)
				if colon < n && s[colon] == ':' {
					vStart := skipJSONCTrivia(s, colon+1)
					vEnd, vOK := scanJSONValue(s, vStart)
					if !vOK {
						return matches
					}
					var decoded string
					if json.Unmarshal([]byte(s[i:strEnd]), &decoded) == nil && decoded == wantKey {
						matches = append(matches, jsoncKeyMatch{
							entryStart: i,
							entryEnd:   vEnd,
							valStart:   vStart,
							valEnd:     vEnd,
						})
					}
					i = vEnd
					continue
				}
			}
			i = strEnd
		default:
			i++
		}
	}
	return matches
}

// findJSONCTopLevelKey returns the last top-level occurrence of wantKey in JSONC object s,
// matching JSON and VS Code last-key-wins semantics.
func findJSONCTopLevelKey(s, wantKey string) (entryStart, entryEnd, valStart, valEnd int, ok bool) {
	matches := findAllJSONCTopLevelKeys(s, wantKey)
	if len(matches) == 0 {
		return 0, 0, 0, 0, false
	}
	last := matches[len(matches)-1]
	return last.entryStart, last.entryEnd, last.valStart, last.valEnd, true
}

func settingsFilePerm(path string) os.FileMode {
	if info, err := os.Lstat(path); err == nil && info.Mode().IsRegular() {
		if perm := info.Mode().Perm(); perm != 0 {
			return perm
		}
	}
	return 0o600
}

func removeJSONCEntry(raw string, entryStart, entryEnd int) string {
	cutStart := entryStart
	for cutStart > 0 && (raw[cutStart-1] == ' ' || raw[cutStart-1] == '\t') {
		cutStart--
	}
	startsLine := cutStart == 0 || raw[cutStart-1] == '\n'

	afterTrivia := skipJSONCTrivia(raw, entryEnd)
	hasTrailingComma := afterTrivia < len(raw) && raw[afterTrivia] == ','
	interstitial := ""
	if hasTrailingComma {
		interstitial = raw[entryEnd:afterTrivia]
	}
	if hasTrailingComma && strings.TrimSpace(interstitial) != "" {
		// Preserve comments placed between the value and its trailing comma while
		// removing both the key/value entry and the comma so no dangling comma remains.
		preserved := strings.TrimRight(strings.TrimLeft(interstitial, " \t"), " \t")
		return raw[:entryStart] + preserved + raw[afterTrivia+1:]
	}

	cutEnd := entryEnd
	if hasTrailingComma {
		cutEnd = afterTrivia + 1
	}
	for cutEnd < len(raw) && (raw[cutEnd] == ' ' || raw[cutEnd] == '\t') {
		cutEnd++
	}

	if startsLine {
		if cutEnd < len(raw) && raw[cutEnd] == '\r' && cutEnd+1 < len(raw) && raw[cutEnd+1] == '\n' {
			cutEnd += 2
		} else if cutEnd < len(raw) && raw[cutEnd] == '\n' {
			cutEnd++
		} else {
			// Keep leading indentation when content (such as an inline comment) remains on this line.
			cutStart = entryStart
		}
	} else {
		cutStart = entryStart
		if !hasTrailingComma {
			prev := cutStart
			for prev > 0 && (raw[prev-1] == ' ' || raw[prev-1] == '\t') {
				prev--
			}
			if prev > 0 && raw[prev-1] == ',' {
				cutStart = prev - 1
			}
		}
	}

	return raw[:cutStart] + raw[cutEnd:]
}

func upsertIDEWrapperKey(settingsFile, wrapperPath string) error {
	perm := settingsFilePerm(settingsFile)
	data, err := os.ReadFile(settingsFile)
	if err != nil {
		// Create clean minimal settings.json inside existing User dir
		m := map[string]any{ideWrapperSettingKey: wrapperPath}
		out, _ := json.MarshalIndent(m, "", "  ")
		return core.WriteFileAtomic(settingsFile, append(out, '\n'), perm)
	}

	clean, hadBOM := stripUTF8BOM(data)
	eol := detectLineEnding(string(clean))

	trimmed := strings.TrimSpace(string(clean))
	if trimmed == "" || trimmed == "{}" {
		m := map[string]any{ideWrapperSettingKey: wrapperPath}
		out, _ := json.MarshalIndent(m, "", "  ")
		out = formatLineEndings(append(out, '\n'), eol)
		return core.WriteFileAtomic(settingsFile, out, perm)
	}

	// Fast path: valid strict JSON (after stripping any UTF-8 BOM)
	var m map[string]any
	if json.Unmarshal(clean, &m) == nil && m != nil {
		if cur, ok := m[ideWrapperSettingKey].(string); ok && cur == wrapperPath && !hadBOM && len(findAllJSONCTopLevelKeys(string(clean), ideWrapperSettingKey)) == 1 {
			return nil
		}
		m[ideWrapperSettingKey] = wrapperPath
		out, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		out = formatLineEndings(append(out, '\n'), eol)
		return core.WriteFileAtomic(settingsFile, out, perm)
	}

	// Comment-aware JSONC fallback (preserves user's // and /* */ comments, formatting, and CRLF)
	escapedVal, _ := json.Marshal(wrapperPath)
	kvPair := `"` + ideWrapperSettingKey + `": ` + string(escapedVal)
	kvLine := `  ` + kvPair
	raw := string(clean)

	if matches := findAllJSONCTopLevelKeys(raw, ideWrapperSettingKey); len(matches) > 0 {
		last := matches[len(matches)-1]
		updated := raw[:last.entryStart] + kvPair + raw[last.entryEnd:]
		for idx := len(matches) - 2; idx >= 0; idx-- {
			updated = removeJSONCEntry(updated, matches[idx].entryStart, matches[idx].entryEnd)
		}
		return core.WriteFileAtomic(settingsFile, []byte(updated), perm)
	}

	openBrace := findJSONCRootOpenBrace(raw)
	if openBrace < 0 {
		return fmt.Errorf("settings.json 缺少有效的根 JSON 对象: %s", settingsFile)
	}
	suffix := ""
	if jsoncRootHasProperties(raw, openBrace) {
		suffix = ","
	}
	updated := raw[:openBrace+1] + eol + kvLine + suffix + raw[openBrace+1:]
	return core.WriteFileAtomic(settingsFile, []byte(updated), perm)
}

func removeIDEWrapperKey(settingsFile, wrapperPath string) error {
	perm := settingsFilePerm(settingsFile)
	data, err := os.ReadFile(settingsFile)
	if err != nil {
		return nil
	}
	clean, _ := stripUTF8BOM(data)
	if !strings.Contains(string(clean), ideWrapperSettingKey) {
		return nil
	}
	cur, ok := readIDEWrapperSetting(clean)
	if !ok || !isFurciOwnedIDEWrapper(cur, wrapperPath) {
		return nil
	}
	eol := detectLineEnding(string(clean))

	var m map[string]any
	if json.Unmarshal(clean, &m) == nil && m != nil {
		if _, exists := m[ideWrapperSettingKey]; !exists {
			return nil
		}
		delete(m, ideWrapperSettingKey)
		out, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		out = formatLineEndings(append(out, '\n'), eol)
		return core.WriteFileAtomic(settingsFile, out, perm)
	}

	raw := string(clean)
	matches := findAllJSONCTopLevelKeys(raw, ideWrapperSettingKey)
	if len(matches) == 0 {
		return nil
	}
	cleaned := raw
	for idx := len(matches) - 1; idx >= 0; idx-- {
		cleaned = removeJSONCEntry(cleaned, matches[idx].entryStart, matches[idx].entryEnd)
	}
	return core.WriteFileAtomic(settingsFile, []byte(cleaned), perm)
}
