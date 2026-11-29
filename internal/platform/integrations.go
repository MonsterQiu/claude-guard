package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

const ideWrapperSettingKey = "claudeCode.claudeProcessWrapper"

type ideTarget struct {
	Name        string
	SettingsDir string
}

func discoverIDETargets() []ideTarget {
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		if custom := os.Getenv("CLAUDE_GUARD_TEST_IDE_ROOT"); custom != "" {
			return []ideTarget{
				{Name: "VS Code", SettingsDir: filepath.Join(custom, "Code", "User")},
				{Name: "Cursor", SettingsDir: filepath.Join(custom, "Cursor", "User")},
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
		{Name: "Cursor", SettingsDir: filepath.Join(base, "Cursor", "User")},
		{Name: "Windsurf", SettingsDir: filepath.Join(base, "Windsurf", "User")},
	}
}

// SyncIDEWrapperSettings installs or removes claudeCode.claudeProcessWrapper across installed IDEs
// (VS Code, Cursor, Windsurf) without clobbering existing user settings or JSONC comments.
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
			_ = removeIDEWrapperKey(settingsFile)
		}
	}
	return active
}

var (
	reWrapperExtract = regexp.MustCompile(`"claudeCode\.claudeProcessWrapper"\s*:\s*("(?:\\.|[^"\\])*")`)
	reWrapperLine    = regexp.MustCompile(`(?m)^\s*"claudeCode\.claudeProcessWrapper"\s*:\s*"(?:\\.|[^"\\])*"\s*,?\s*\r?\n?`)
)

// DetectProtectedIDEs inspects installed IDE settings.json files and reports which ones point to wrapperPath.
func DetectProtectedIDEs(wrapperPath string) []string {
	if wrapperPath == "" {
		return nil
	}
	var active []string
	cleanWant := filepath.Clean(wrapperPath)
	for _, t := range discoverIDETargets() {
		settingsFile := filepath.Join(t.SettingsDir, "settings.json")
		data, err := os.ReadFile(settingsFile)
		if err != nil {
			continue
		}
		var m map[string]any
		if json.Unmarshal(data, &m) == nil {
			if v, ok := m[ideWrapperSettingKey].(string); ok && strings.EqualFold(filepath.Clean(v), cleanWant) {
				active = append(active, t.Name)
				continue
			}
		} else if match := reWrapperExtract.FindSubmatch(data); len(match) == 2 {
			var v string
			if json.Unmarshal(match[1], &v) == nil && strings.EqualFold(filepath.Clean(v), cleanWant) {
				active = append(active, t.Name)
			}
		}
	}
	return active
}

func upsertIDEWrapperKey(settingsFile, wrapperPath string) error {
	data, err := os.ReadFile(settingsFile)
	if err != nil {
		// Create clean minimal settings.json inside existing User dir
		m := map[string]any{ideWrapperSettingKey: wrapperPath}
		out, _ := json.MarshalIndent(m, "", "  ")
		return os.WriteFile(settingsFile, append(out, '\n'), 0o644)
	}

	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "{}" {
		m := map[string]any{ideWrapperSettingKey: wrapperPath}
		out, _ := json.MarshalIndent(m, "", "  ")
		return os.WriteFile(settingsFile, append(out, '\n'), 0o644)
	}

	// Fast path: valid strict JSON
	var m map[string]any
	if json.Unmarshal(data, &m) == nil && m != nil {
		if cur, ok := m[ideWrapperSettingKey].(string); ok && cur == wrapperPath {
			return nil
		}
		m[ideWrapperSettingKey] = wrapperPath
		out, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(settingsFile, append(out, '\n'), 0o644)
	}

	// JSONC fallback (preserves user's // comments and formatting, and handles Windows backslash escaping)
	escapedVal, _ := json.Marshal(wrapperPath)
	kvLine := `  "` + ideWrapperSettingKey + `": ` + string(escapedVal)
	raw := string(data)
	if loc := reWrapperExtract.FindStringIndex(raw); loc != nil {
		updated := raw[:loc[0]] + `"` + ideWrapperSettingKey + `": ` + string(escapedVal) + raw[loc[1]:]
		return os.WriteFile(settingsFile, []byte(updated), 0o644)
	}

	openBrace := strings.IndexByte(raw, '{')
	if openBrace < 0 {
		return nil
	}
	updated := raw[:openBrace+1] + "\n" + kvLine + "," + raw[openBrace+1:]
	return os.WriteFile(settingsFile, []byte(updated), 0o644)
}

func removeIDEWrapperKey(settingsFile string) error {
	data, err := os.ReadFile(settingsFile)
	if err != nil {
		return nil
	}
	if !strings.Contains(string(data), ideWrapperSettingKey) {
		return nil
	}

	var m map[string]any
	if json.Unmarshal(data, &m) == nil && m != nil {
		delete(m, ideWrapperSettingKey)
		out, err := json.MarshalIndent(m, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(settingsFile, append(out, '\n'), 0o644)
	}

	cleaned := reWrapperLine.ReplaceAllString(string(data), "")
	return os.WriteFile(settingsFile, []byte(cleaned), 0o644)
}
