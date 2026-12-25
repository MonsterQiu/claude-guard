package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"furci/internal/core"
)

func TestSyncIDEWrapperSettingsPreservesJSONAndJSONC(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("FURCI_TEST_IDE_ROOT", tmp)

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
	winWrapper := `C:\Users\example\.furci\bin\claude-ide-wrapper.cmd`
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

func TestIDEWrapperSettingsBOMCRLFCommentsNewIDEsAndLegacyCmdMigration(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("FURCI_TEST_IDE_ROOT", tmp)

	codeDir := filepath.Join(tmp, "Code", "User")
	insidersDir := filepath.Join(tmp, "Code - Insiders", "User")
	antiDir := filepath.Join(tmp, "Antigravity", "User")
	cursorDir := filepath.Join(tmp, "Cursor", "User")
	for _, dir := range []string{codeDir, insidersDir, antiDir, cursorDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// 1. UTF-8 BOM + CRLF strict JSON in VS Code
	bomJSON := append([]byte{0xEF, 0xBB, 0xBF}, []byte("{\r\n  \"editor.tabSize\": 2\r\n}\r\n")...)
	if err := os.WriteFile(filepath.Join(codeDir, "settings.json"), bomJSON, 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Leading comments containing '{' AND commented-out wrapper in Code - Insiders
	commentedJSONC := "// header with { brace\r\n/* block { brace }\r\n   \"claudeCode.claudeProcessWrapper\": \"C:\\\\Users\\\\demo\\\\.furci\\\\bin\\\\claude-ide-wrapper.exe\"\r\n*/\r\n{\r\n  // \"claudeCode.claudeProcessWrapper\": \"C:\\\\Users\\\\demo\\\\.furci\\\\bin\\\\claude-ide-wrapper.exe\",\r\n  \"workbench.colorTheme\": \"Dark+\",\r\n}\r\n"
	if err := os.WriteFile(filepath.Join(insidersDir, "settings.json"), []byte(commentedJSONC), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3. Antigravity with legacy Windows .cmd wrapper
	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	legacyCmd := filepath.Join(binDir, "claude-ide-wrapper.cmd")
	newExe := filepath.Join(binDir, "claude-ide-wrapper.exe")
	escapedLegacyCmd := strings.ReplaceAll(legacyCmd, `\`, `\\`)
	antiSettings := "{\r\n  // Keep Antigravity comment\r\n  \"claudeCode.claudeProcessWrapper\": \"" + escapedLegacyCmd + "\",\r\n}\r\n"
	if err := os.WriteFile(filepath.Join(antiDir, "settings.json"), []byte(antiSettings), 0o644); err != nil {
		t.Fatal(err)
	}

	// 4. Cursor with ONLY a commented-out wrapper (must NOT be falsely detected as protected)
	escapedNewExe := strings.ReplaceAll(newExe, `\`, `\\`)
	cursorOnlyComment := "{\n  // \"claudeCode.claudeProcessWrapper\": \"" + escapedNewExe + "\"\n  \"editor.fontSize\": 13\n}\n"
	if err := os.WriteFile(filepath.Join(cursorDir, "settings.json"), []byte(cursorOnlyComment), 0o644); err != nil {
		t.Fatal(err)
	}

	// DetectProtectedIDEs must recognize ONLY Antigravity (via legacy .cmd), NOT commented-out Insiders/Cursor.
	detectedBefore := DetectProtectedIDEs(newExe)
	if len(detectedBefore) != 1 || detectedBefore[0] != "Antigravity" {
		t.Fatalf("expected only [Antigravity] detected before sync (ignoring comments), got %v", detectedBefore)
	}

	// P1 #2: UpgradeLegacyIDEWrapperSettings must NOT rewrite to a nonexistent .exe!
	if upgradedMissing := UpgradeLegacyIDEWrapperSettings(newExe); len(upgradedMissing) != 0 {
		t.Fatalf("expected 0 upgrades when target .exe does not exist on disk, got %v", upgradedMissing)
	}
	antiStillLegacy, _ := os.ReadFile(filepath.Join(antiDir, "settings.json"))
	if !strings.Contains(string(antiStillLegacy), `claude-ide-wrapper.cmd`) {
		t.Fatalf("Antigravity legacy .cmd should stay untouched when .exe is missing: %s", string(antiStillLegacy))
	}

	// Once claude-ide-wrapper.exe actually exists on disk, UpgradeLegacyIDEWrapperSettings migrates cleanly.
	if err := os.WriteFile(newExe, []byte("stub"), 0o755); err != nil {
		t.Fatal(err)
	}
	upgraded := UpgradeLegacyIDEWrapperSettings(newExe)
	if len(upgraded) != 1 || upgraded[0] != "Antigravity" {
		t.Fatalf("expected [Antigravity] upgraded from .cmd to .exe, got %v", upgraded)
	}
	antiRaw, _ := os.ReadFile(filepath.Join(antiDir, "settings.json"))
	if !strings.Contains(string(antiRaw), `claude-ide-wrapper.exe`) || strings.Contains(string(antiRaw), `claude-ide-wrapper.cmd`) {
		t.Fatalf("Antigravity legacy .cmd was not migrated cleanly: %s", string(antiRaw))
	}
	if !strings.Contains(string(antiRaw), "// Keep Antigravity comment") || !strings.Contains(string(antiRaw), "\r\n") {
		t.Fatalf("Antigravity migration lost comment or CRLF: %q", string(antiRaw))
	}

	// P2 #6: Malformed / comment-only settings.json (no root '{') must return an error and NOT be reported as active.
	windsurfDir := filepath.Join(tmp, "Windsurf", "User")
	if err := os.MkdirAll(windsurfDir, 0o755); err != nil {
		t.Fatal(err)
	}
	malformedSettings := filepath.Join(windsurfDir, "settings.json")
	if err := os.WriteFile(malformedSettings, []byte("// comment-only file without json object\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := upsertIDEWrapperKey(malformedSettings, newExe); err == nil {
		t.Fatal("expected upsertIDEWrapperKey to return error on comment-only settings.json without root '{'")
	}

	// Full sync across all 5 dirs: only the 4 valid IDEs must be reported active (NOT malformed Windsurf).
	active := SyncIDEWrapperSettings(true, newExe)
	if len(active) != 4 {
		t.Fatalf("expected 4 active IDEs (excluding malformed Windsurf), got %v", active)
	}
	detectedAfter := DetectProtectedIDEs(newExe)
	if len(detectedAfter) != 4 {
		t.Fatalf("expected 4 detected IDEs after sync, got %v", detectedAfter)
	}

	// VS Code BOM stripped & CRLF preserved
	codeRaw, _ := os.ReadFile(filepath.Join(codeDir, "settings.json"))
	if strings.HasPrefix(string(codeRaw), "\xef\xbb\xbf") {
		t.Fatalf("expected UTF-8 BOM stripped in VS Code settings.json")
	}
	if !strings.Contains(string(codeRaw), "\r\n") {
		t.Fatalf("expected CRLF preserved in VS Code settings.json: %q", string(codeRaw))
	}

	// Code - Insiders: wrapper must be inserted AFTER the real root '{', not inside leading comment '{'!
	insidersRaw, _ := os.ReadFile(filepath.Join(insidersDir, "settings.json"))
	insidersStr := string(insidersRaw)
	if !strings.Contains(insidersStr, "// header with { brace\r\n") {
		t.Fatalf("leading comment with '{' was corrupted: %q", insidersStr)
	}
	if !strings.Contains(insidersStr, "\r\n{\r\n  \"claudeCode.claudeProcessWrapper\":") {
		t.Fatalf("wrapper was not inserted after real root '{' with CRLF: %q", insidersStr)
	}

	// Removing wrapper must keep commented-out lines intact in Code - Insiders and Cursor
	SyncIDEWrapperSettings(false, newExe)
	if got := DetectProtectedIDEs(newExe); len(got) != 0 {
		t.Fatalf("expected 0 detected IDEs after disable, got %v", got)
	}
	cursorClean, _ := os.ReadFile(filepath.Join(cursorDir, "settings.json"))
	if !strings.Contains(string(cursorClean), `// "claudeCode.claudeProcessWrapper"`) {
		t.Fatalf("removeIDEWrapperKey unexpectedly deleted user comment: %q", string(cursorClean))
	}
}

func TestRemoveIDEWrapperKeyPreservesCustomWrappersAndBlockCommentBeforeComma(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("FURCI_TEST_IDE_ROOT", tmp)

	codeDir := filepath.Join(tmp, "Code", "User")
	cursorDir := filepath.Join(tmp, "Cursor", "User")
	for _, dir := range []string{codeDir, cursorDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	furciWrapper := filepath.Join(tmp, ".furci", "bin", "claude-ide-wrapper")
	escapedFurci := strings.ReplaceAll(furciWrapper, `\`, `\\`)

	// 1. Block comment between value and trailing comma must not leave a dangling comma.
	blockCommentJSONC := "{\n  // keep header\n  \"claudeCode.claudeProcessWrapper\": \"" + escapedFurci + "\" /* furci */,\n  \"editor.fontSize\": 14\n}\n"
	codeFile := filepath.Join(codeDir, "settings.json")
	if err := os.WriteFile(codeFile, []byte(blockCommentJSONC), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Non-Furci custom wrapper must NOT be removed when Furci disables IDE protection.
	customJSON := "{\n  \"claudeCode.claudeProcessWrapper\": \"/usr/local/bin/my-custom-claude-wrapper\",\n  \"editor.fontSize\": 15\n}\n"
	cursorFile := filepath.Join(cursorDir, "settings.json")
	if err := os.WriteFile(cursorFile, []byte(customJSON), 0o644); err != nil {
		t.Fatal(err)
	}

	SyncIDEWrapperSettings(false, furciWrapper)

	codeAfterBytes, err := os.ReadFile(codeFile)
	if err != nil {
		t.Fatal(err)
	}
	codeAfter := string(codeAfterBytes)
	if strings.Contains(codeAfter, "claudeProcessWrapper") {
		t.Fatalf("Furci wrapper was not removed: %s", codeAfter)
	}
	if strings.Contains(codeAfter, "/* furci */,") {
		t.Fatalf("dangling comma left after block comment: %s", codeAfter)
	}
	if !strings.Contains(codeAfter, "/* furci */") || !strings.Contains(codeAfter, `"editor.fontSize": 14`) {
		t.Fatalf("comment or sibling setting lost: %s", codeAfter)
	}

	cursorAfterBytes, err := os.ReadFile(cursorFile)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := readIDEWrapperSetting(cursorAfterBytes); !ok || got != "/usr/local/bin/my-custom-claude-wrapper" {
		t.Fatalf("non-Furci custom wrapper was modified or removed: ok=%v val=%q raw=%s", ok, got, string(cursorAfterBytes))
	}
}

func TestIDEWrapperJSONCDuplicateKeysLastKeyWinsAndAtomicPermissions(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("FURCI_TEST_IDE_ROOT", tmp)

	codeDir := filepath.Join(tmp, "Code", "User")
	cursorDir := filepath.Join(tmp, "Cursor", "User")
	windsurfDir := filepath.Join(tmp, "Windsurf", "User")
	for _, dir := range []string{codeDir, cursorDir, windsurfDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	furciWrapper := filepath.Join(tmp, ".furci", "bin", "claude-ide-wrapper")
	escapedFurci := strings.ReplaceAll(furciWrapper, `\`, `\\`)

	// 1. JSONC with duplicate keys where the LAST key is a custom non-Furci override:
	//    last-key-wins means DetectProtectedIDEs must NOT treat it as protected,
	//    and removeIDEWrapperKey must NOT clobber the user's effective custom wrapper.
	dupCustomLast := "{\n  // keep comment\n  \"claudeCode.claudeProcessWrapper\": \"" + escapedFurci + "\",\n  \"editor.fontSize\": 14,\n  \"claudeCode.claudeProcessWrapper\": \"/opt/custom/wrapper\"\n}\n"
	codeFile := filepath.Join(codeDir, "settings.json")
	if err := os.WriteFile(codeFile, []byte(dupCustomLast), 0o640); err != nil {
		t.Fatal(err)
	}
	if val, ok := readIDEWrapperSetting([]byte(dupCustomLast)); !ok || val != "/opt/custom/wrapper" {
		t.Fatalf("expected last-key-wins value /opt/custom/wrapper, got ok=%v val=%q", ok, val)
	}
	if got := DetectProtectedIDEs(furciWrapper); len(got) != 0 {
		t.Fatalf("expected 0 protected IDEs when last duplicate key is custom, got %v", got)
	}
	if err := removeIDEWrapperKey(codeFile, furciWrapper); err != nil {
		t.Fatal(err)
	}
	afterSkipRemove, _ := os.ReadFile(codeFile)
	if string(afterSkipRemove) != dupCustomLast {
		t.Fatalf("removeIDEWrapperKey should leave file untouched when last key is non-Furci: %s", string(afterSkipRemove))
	}

	// Upserting on duplicate-key JSONC must update the winning entry, deduplicate earlier ones,
	// keep comments, leave no temp files, and preserve existing file mode (0o640 on Unix).
	if err := upsertIDEWrapperKey(codeFile, furciWrapper); err != nil {
		t.Fatal(err)
	}
	afterUpsertBytes, err := os.ReadFile(codeFile)
	if err != nil {
		t.Fatal(err)
	}
	afterUpsert := string(afterUpsertBytes)
	if cnt := strings.Count(afterUpsert, `"`+ideWrapperSettingKey+`"`); cnt != 1 {
		t.Fatalf("expected deduplicated single key after upsert, got %d in:\n%s", cnt, afterUpsert)
	}
	if !strings.Contains(afterUpsert, "// keep comment") || !strings.Contains(afterUpsert, `"editor.fontSize": 14`) {
		t.Fatalf("comments or sibling settings lost during dedup upsert:\n%s", afterUpsert)
	}
	if got, ok := readIDEWrapperSetting(afterUpsertBytes); !ok || got != furciWrapper {
		t.Fatalf("unexpected wrapper value after dedup upsert: ok=%v got=%q", ok, got)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(codeFile)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o640 {
			t.Fatalf("expected existing mode 0640 preserved, got %04o", st.Mode().Perm())
		}
	}

	// 2. JSONC with duplicate Furci keys (and a stale first entry): removeIDEWrapperKey must remove ALL duplicates.
	dupFurciLast := "{\n  // header\n  \"claudeCode.claudeProcessWrapper\": \"/stale/first\",\n  \"workbench.colorTheme\": \"Dark\",\n  \"claudeCode.claudeProcessWrapper\": \"" + escapedFurci + "\"\n}\n"
	cursorFile := filepath.Join(cursorDir, "settings.json")
	if err := os.WriteFile(cursorFile, []byte(dupFurciLast), 0o600); err != nil {
		t.Fatal(err)
	}
	if val, ok := readIDEWrapperSetting([]byte(dupFurciLast)); !ok || val != furciWrapper {
		t.Fatalf("expected last-key-wins Furci wrapper, got ok=%v val=%q", ok, val)
	}
	if err := removeIDEWrapperKey(cursorFile, furciWrapper); err != nil {
		t.Fatal(err)
	}
	cursorAfterBytes, _ := os.ReadFile(cursorFile)
	cursorAfter := string(cursorAfterBytes)
	if strings.Contains(cursorAfter, ideWrapperSettingKey) {
		t.Fatalf("expected all duplicate wrapper keys removed, got:\n%s", cursorAfter)
	}
	if !strings.Contains(cursorAfter, "// header") || !strings.Contains(cursorAfter, `"workbench.colorTheme": "Dark"`) {
		t.Fatalf("expected comments and sibling key preserved:\n%s", cursorAfter)
	}

	// 3. Strict JSON with duplicate keys where last already matches wrapperPath must STILL deduplicate on upsert.
	dupStrict := "{\n  \"claudeCode.claudeProcessWrapper\": \"/stale\",\n  \"claudeCode.claudeProcessWrapper\": \"" + escapedFurci + "\"\n}\n"
	if err := os.WriteFile(cursorFile, []byte(dupStrict), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := upsertIDEWrapperKey(cursorFile, furciWrapper); err != nil {
		t.Fatal(err)
	}
	strictAfter, _ := os.ReadFile(cursorFile)
	if cnt := strings.Count(string(strictAfter), `"`+ideWrapperSettingKey+`"`); cnt != 1 {
		t.Fatalf("expected strict JSON duplicates deduplicated on upsert, got %d:\n%s", cnt, string(strictAfter))
	}

	// 4. Newly created settings.json must default to 0o600 and leave no temporary files in the directory.
	newFile := filepath.Join(windsurfDir, "settings.json")
	if err := upsertIDEWrapperKey(newFile, furciWrapper); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(newFile)
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("expected new settings.json mode 0600, got %04o", st.Mode().Perm())
		}
	}
	for _, dir := range []string{codeDir, cursorDir, windsurfDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() != "settings.json" {
				t.Fatalf("leftover temp file in %s: %s", dir, e.Name())
			}
		}
	}
}

func TestRunsSinceRejectsZeroStartTimeOnAccessDeniedPIDReuse(t *testing.T) {
	orig := processStartFn
	t.Cleanup(func() { processStartFn = orig })

	now := time.Now()
	processStartFn = func(int) (time.Time, bool) {
		return time.Time{}, true // simulates Windows ERROR_ACCESS_DENIED on reused SYSTEM/elevated PID
	}
	if runsSince(4242, now) {
		t.Fatal("runsSince must return false when process start time is unknown/zero (cannot verify PID was not reused)")
	}

	processStartFn = func(int) (time.Time, bool) {
		return now.Add(-2 * time.Second), true
	}
	if !runsSince(4242, now) {
		t.Fatal("runsSince must return true when verified process started before session note")
	}
}

type stubAdapter struct{}

func (stubAdapter) ElevationAvailable() bool                     { return false }
func (stubAdapter) StartElevatedFirewall(string, []string) error { return nil }
func (stubAdapter) IsKernelAutoTaskInstalled() bool              { return false }
func (stubAdapter) SetKernelAutoTask(bool) error                 { return nil }

func (stubAdapter) DetectSystemProxyPort() int              { return 0 }
func (stubAdapter) DetectSystemProxies() []OSProxyCandidate { return nil }
func (stubAdapter) DetectLocalProxyAppName(int) string      { return "" }
func (stubAdapter) IsKernelWFPActive() bool                 { return false }
func (stubAdapter) DetectTunInterface() (string, bool)      { return "", false }
func (stubAdapter) KernelLockMode() string                  { return "stub-lock" }
func (stubAdapter) FindRealClaudeCLI(string) string         { return "" }
func (stubAdapter) FindClaudeDesktopApp() string            { return "" }
func (stubAdapter) IsClaudeDesktopRunning() bool            { return false }
func (stubAdapter) IsClaudeDesktopUnprotected() bool        { return false }
func (stubAdapter) InspectClaudeDesktop(string, int, string) ClaudeDesktopRunState {
	return ClaudeDesktopRunState{}
}
func (stubAdapter) TerminateClaudeDesktop() bool            { return false }
func (stubAdapter) IDEWrapperPath() string                  { return "" }
func (stubAdapter) InstallCLIShim(string) error             { return nil }
func (stubAdapter) UninstallCLIShim() error                 { return nil }
func (stubAdapter) SetAutoStart(bool, string) error         { return nil }
func (stubAdapter) IsAutoStartEnabled() bool                { return false }
func (stubAdapter) EnableKernelFirewall([]string, int) bool { return false }
func (stubAdapter) DisableKernelFirewall()                  {}
func (stubAdapter) FreezeClaudeDesktop() bool               { return false }
func (stubAdapter) ThawClaudeDesktop() bool                 { return false }
func (stubAdapter) ExecProtectedClaudeCLI(string, []string, int, string, bool, bool) int {
	return 0
}
func (stubAdapter) LaunchClaudeDesktopSafe(string, int, string, string, bool) error  { return nil }
func (stubAdapter) RestartClaudeDesktopSafe(string, int, string, string, bool) error { return nil }
func (stubAdapter) WatchNetworkChanges(context.Context, chan<- struct{})             {}
func (stubAdapter) TestDirectLeakBlocked(context.Context, int) (core.LeakCheck, string) {
	return core.LeakBlocked, "blocked"
}
func (stubAdapter) TestIPv6LeakBlocked(context.Context) (core.LeakCheck, string) {
	return core.LeakBlocked, "blocked6"
}

func randHexToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func TestControllerActivationSubscriptionProfilesAndDiagReport(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	t.Setenv("FURCI_SKIP_RC", "1")

	dynA := randHexToken(8)
	dynB := randHexToken(8)
	dynSub := randHexToken(8)

	subToken, err := core.EncodeActivationToken(core.TokenPayload{
		Upstream: core.UpstreamConfig{
			Protocol: core.UpstreamProtoHTTP,
			Host:     "renewed.isp.example",
			Port:     10088,
			Username: "u-" + dynSub[:6],
			Password: dynSub,
			Label:    "美东续期节点",
			DialMode: core.DialDirect,
		},
		ExpiresAt:       "2027-06-30",
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":%q}`, subToken)
	}))
	defer subSrv.Close()

	initToken, err := core.EncodeActivationToken(core.TokenPayload{
		Upstream: core.UpstreamConfig{
			Protocol: core.UpstreamProtoSOCKS5,
			Host:     "primary.isp.example",
			Port:     10002,
			Username: "u-" + dynA[:6],
			Password: dynA,
			Label:    "美西原生独享",
			DialMode: core.DialDirect,
		},
		BackupUpstream: &core.UpstreamConfig{
			Protocol: core.UpstreamProtoSOCKS5,
			Host:     "198.51.100.25",
			Port:     10003,
			Username: "b-" + dynB[:6],
			Password: dynB,
		},
		ExpiresAt:       "2026-12-31",
		SubscriptionURL: subSrv.URL,
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{
		adapter:       stubAdapter{},
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
	}
	defer ctrl.Shutdown()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // immediate cancel so outbound exit probe skips network wait cleanly

	snap, err := ctrl.ImportActivationToken(ctx, initToken)
	if err != nil {
		t.Fatalf("ImportActivationToken failed: %v", err)
	}
	if snap.ChannelMode != core.ChannelUpstream || !snap.BackupConfigured || !snap.AllowClaudeOnly {
		t.Fatalf("unexpected snapshot after import: %+v", snap)
	}
	if snap.ExpiresAt != "2026-12-31" || snap.SubscriptionURL != subSrv.URL {
		t.Fatalf("unexpected expiry/sub fields: %+v", snap)
	}

	rawCfgBytes, err := os.ReadFile(core.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	rawCfg := string(rawCfgBytes)
	if !strings.Contains(rawCfg, "sealedSecret") {
		t.Fatalf("expected sealedSecret in config.json: %s", rawCfg)
	}
	for _, secret := range []string{dynA, dynB, "primary.isp.example", "198.51.100.25"} {
		if strings.Contains(rawCfg, secret) {
			t.Fatalf("config.json leaked secret %q: %s", secret, rawCfg)
		}
	}

	// Refresh remote subscription (use active ctx for localhost httptest, short timeout)
	snap2, err := ctrl.RefreshRemoteSubscription(context.Background())
	if err != nil {
		t.Fatalf("RefreshRemoteSubscription failed: %v", err)
	}
	if snap2.ExpiresAt != "2027-06-30" || !strings.Contains(snap2.UpstreamSummary, "美东续期节点") {
		t.Fatalf("subscription did not update snapshot: %+v", snap2)
	}
	if snap2.SubscriptionURL != subSrv.URL {
		t.Fatalf("expected SubscriptionURL preserved on refresh, got %q", snap2.SubscriptionURL)
	}

	// Profiles CRUD + bundled sealing in profiles.json
	dynProf := randHexToken(8)
	profs, err := ctrl.SaveProfile(core.AccountProfile{
		Name:        "工作号",
		ChannelMode: core.ProfileChannelUpstream,
		Upstream: core.UpstreamConfig{
			Host:     "prof.isp.example",
			Port:     10099,
			Username: "p-" + dynProf[:6],
			Password: dynProf,
			Label:    "工作号专属",
			Bundled:  true,
		},
		TimezoneMode: "America/New_York",
	})
	if err != nil || len(profs) != 1 {
		t.Fatalf("SaveProfile failed: len=%d err=%v", len(profs), err)
	}
	rawProfBytes, err := os.ReadFile(core.ProfilesPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawProfBytes), dynProf) || strings.Contains(string(rawProfBytes), "prof.isp.example") {
		t.Fatalf("profiles.json leaked bundled profile credentials: %s", string(rawProfBytes))
	}

	report := ctrl.BuildSupportReport()
	if !strings.Contains(report, "Furci 诊断摘要") {
		t.Fatalf("unexpected support report: %s", report)
	}
	for _, secret := range []string{dynA, dynB, dynSub, dynProf, "renewed.isp.example"} {
		if strings.Contains(report, secret) {
			t.Fatalf("support report leaked %q: %s", secret, report)
		}
	}

	profsAfter, err := ctrl.RemoveProfile(profs[0].ID)
	if err != nil || len(profsAfter) != 0 {
		t.Fatalf("RemoveProfile failed: len=%d err=%v", len(profsAfter), err)
	}
}

func TestUpstreamCandidateLocalProxyHintWhenUnchained(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	t.Setenv("FURCI_SKIP_RC", "1")

	origPorts := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	defer func() { core.CommonProxyPorts = origPorts }()

	ctrl := &Controller{
		adapter:       stubAdapter{},
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
	}
	defer ctrl.Shutdown()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	res, err := ctrl.TestUpstreamCandidate(ctx, core.UpstreamConfig{
		Protocol: core.UpstreamProtoAuto,
		Host:     "198.51.100.250", // RFC 5737 TEST-NET-2 non-routable overseas placeholder
		Port:     10002,
		DialMode: core.DialAuto,
	})
	if err != nil {
		t.Fatalf("TestUpstreamCandidate returned unexpected error: %v", err)
	}
	if res.OK || res.Exit.Reachable || res.ChainPort != 0 || res.LocalProxy != 0 {
		t.Fatalf("expected unreachable with no local proxy, got %+v", res)
	}
	// Where the network refuses the address at once (as in some sandboxes) rather than
	// letting the dial time out, the test says so instead.
	if res.Problem != "连不上节点，本机也没有打开代理软件" && res.Problem != "节点拒绝连接" {
		t.Fatalf("expected an actionable reason, got %q", res.Problem)
	}
	if res.Fix == "" {
		t.Fatal("expected a fix")
	}
}
