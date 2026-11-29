package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncIDEWrapperSettingsPreservesJSONAndJSONC(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CLAUDE_GUARD_SKIP_RC", "1")
	t.Setenv("CLAUDE_GUARD_TEST_IDE_ROOT", tmp)

	codeDir := filepath.Join(tmp, "Code", "User")
	cursorDir := filepath.Join(tmp, "Cursor", "User")
	_ = os.MkdirAll(codeDir, 0o755)
	_ = os.MkdirAll(cursorDir, 0o755)

	// 1. Standard JSON in VS Code
	_ = os.WriteFile(filepath.Join(codeDir, "settings.json"), []byte("{\n  \"editor.fontSize\": 14\n}\n"), 0o644)
	// 2. JSONC with // comments in Cursor
	jsoncContent := "{\n  // Keep user comment intact\n  \"workbench.colorTheme\": \"Default Dark+\",\n}\n"
	_ = os.WriteFile(filepath.Join(cursorDir, "settings.json"), []byte(jsoncContent), 0o644)

	wrapper := filepath.Join(tmp, "bin", "claude-ide-wrapper")
	active := SyncIDEWrapperSettings(true, wrapper)
	if len(active) != 2 {
		t.Fatalf("expected 2 active IDEs, got %v", active)
	}

	detected := DetectProtectedIDEs(wrapper)
	if len(detected) != 2 {
		t.Fatalf("expected 2 detected IDEs, got %v", detected)
	}

	cursorAfter, _ := os.ReadFile(filepath.Join(cursorDir, "settings.json"))
	if !strings.Contains(string(cursorAfter), "// Keep user comment intact") || !strings.Contains(string(cursorAfter), "claude-ide-wrapper") {
		t.Fatalf("JSONC comment or wrapper lost: %s", string(cursorAfter))
	}

	// Also verify Windows-style backslash paths in JSONC (escaped as \\ in JSON strings)
	winWrapper := `C:\Users\example\.claude-guard\bin\claude-ide-wrapper.cmd`
	SyncIDEWrapperSettings(true, winWrapper)
	if got := DetectProtectedIDEs(winWrapper); len(got) != 2 {
		t.Fatalf("expected 2 detected IDEs with Windows backslash path, got %v", got)
	}

	SyncIDEWrapperSettings(false, winWrapper)
	if got := DetectProtectedIDEs(winWrapper); len(got) != 0 {
		t.Fatalf("expected 0 detected IDEs after disable, got %v", got)
	}
	codeAfter, _ := os.ReadFile(filepath.Join(codeDir, "settings.json"))
	if !strings.Contains(string(codeAfter), `"editor.fontSize": 14`) || strings.Contains(string(codeAfter), "claudeProcessWrapper") {
		t.Fatalf("unexpected VS Code settings after cleanup: %s", string(codeAfter))
	}
}
