//go:build windows

package platform

import (
	"debug/pe"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

// Compile-time checks for cross-worker optional adapter contracts.
var (
	_ mainDesktopTerminator = (*windowsAdapter)(nil)
	_ ideWrapperExecutor    = (*windowsAdapter)(nil)
	_ cliProtoExecutor      = (*windowsAdapter)(nil)
	_ interface {
		ExecPassthroughClaudeIDE(string, []string) int
	} = (*windowsAdapter)(nil)
)

// TestV151WinFwpmSubLayer0Layout verifies exact Windows SDK fwpmtypes.h amd64 layout
// for FWPM_SUBLAYER0 before passing it to FwpmSubLayerAdd0.
func TestV151WinFwpmSubLayer0Layout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout checked for 64-bit Windows")
	}
	var sl fwpmSubLayer0
	if got := unsafe.Sizeof(sl); got != 72 {
		t.Fatalf("FWPM_SUBLAYER0 size = %d, want 72", got)
	}
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"subLayerKey", unsafe.Offsetof(sl.subLayerKey), 0},
		{"displayData", unsafe.Offsetof(sl.displayData), 16},
		{"flags", unsafe.Offsetof(sl.flags), 32},
		{"providerKey", unsafe.Offsetof(sl.providerKey), 40},
		{"providerData", unsafe.Offsetof(sl.providerData), 48},
		{"weight", unsafe.Offsetof(sl.weight), 64},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("FWPM_SUBLAYER0.%s offset = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestV151WinIDEWrapperAndHelperEvents(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)

	w := &windowsAdapter{}
	gotWrap := w.IDEWrapperPath()
	wantWrap := filepath.Join(tmp, "bin", "claude-ide-wrapper.exe")
	if !strings.EqualFold(gotWrap, wantWrap) {
		t.Fatalf("IDEWrapperPath() = %q, want %q", gotWrap, wantWrap)
	}
	if got := helperStopEventName(4242, ""); got != `Local\Furci-WFP-Stop-4242` {
		t.Fatalf("helperStopEventName(4242, empty) = %q", got)
	}
	if got := helperStopEventName(4242, "4242-99"); got != `Local\Furci-WFP-Stop-4242-4242-99` {
		t.Fatalf("helperStopEventName(4242, nonce) = %q", got)
	}
	if got := helperReadyEventName(4242, ""); got != `Local\Furci-WFP-Ready-4242` {
		t.Fatalf("helperReadyEventName(4242, empty) = %q", got)
	}
	if got := helperReadyEventName(4242, "4242-99"); got != `Local\Furci-WFP-Ready-4242-4242-99` {
		t.Fatalf("helperReadyEventName(4242, nonce) = %q", got)
	}
	if !isValidEventNonce("1234-99_ab") || isValidEventNonce("") || isValidEventNonce(`a\b`) {
		t.Fatal("isValidEventNonce validation mismatch")
	}
	if got := decodeWindowsACP([]byte("已成功创建计划任务")); got != "已成功创建计划任务" {
		t.Fatalf("decodeWindowsACP(UTF-8) = %q", got)
	}
}

func TestV151WinProtectedEnvUppercaseLast(t *testing.T) {
	t.Setenv("http_proxy", "http://stale:9999")
	t.Setenv("HTTP_PROXY", "http://stale:9999")

	env := buildWinProtectedEnvForURL(17890, "http://127.0.0.1:17890", "America/Los_Angeles", true)
	lastKey := make(map[string]string)
	lastVal := make(map[string]string)
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		u := strings.ToUpper(k)
		lastKey[u] = k
		lastVal[u] = v
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"} {
		if lastKey[k] != k || lastVal[k] != "http://127.0.0.1:17890" {
			t.Fatalf("%s resolved to (%q=%q), want uppercase http://127.0.0.1:17890", k, lastKey[k], lastVal[k])
		}
	}
	if lastKey["NO_PROXY"] != "NO_PROXY" || lastVal["NO_PROXY"] != "localhost,127.0.0.1,::1" {
		t.Fatalf("NO_PROXY resolved to (%q=%q)", lastKey["NO_PROXY"], lastVal["NO_PROXY"])
	}
	if lastVal["TZ"] != "America/Los_Angeles" {
		t.Fatalf("TZ = %q, want America/Los_Angeles", lastVal["TZ"])
	}
}

func TestV151WinInstallCLIShimNativeBinaries(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)
	t.Setenv("FURCI_SKIP_RC", "1")

	srcDir := t.TempDir()
	selfExe := filepath.Join(srcDir, "Furci.exe")
	guiPE, _ := buildMinimalSyntheticPE(t, true, pe.IMAGE_SUBSYSTEM_WINDOWS_GUI, 0x1234, 0)
	if err := os.WriteFile(selfExe, guiPE, 0o755); err != nil {
		t.Fatal(err)
	}

	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Seed stale artifacts to verify cleanup and legacy wrapper delegation.
	staleCmd := filepath.Join(binDir, "claude.cmd")
	staleOld := filepath.Join(binDir, ".claude.exe.old-9999")
	legacyWrap := filepath.Join(binDir, "claude-ide-wrapper.cmd")
	for _, f := range []string{staleCmd, staleOld, legacyWrap} {
		if err := os.WriteFile(f, []byte("legacy"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	w := &windowsAdapter{}
	if err := w.InstallCLIShim(selfExe); err != nil {
		t.Fatalf("InstallCLIShim: %v", err)
	}

	// Verify claude.exe and furci.exe are patched to CUI, while claude-ide-wrapper.exe stays GUI.
	for _, tc := range []struct {
		name string
		want uint16
	}{
		{"claude.exe", pe.IMAGE_SUBSYSTEM_WINDOWS_CUI},
		{"furci.exe", pe.IMAGE_SUBSYSTEM_WINDOWS_CUI},
		{"claude-ide-wrapper.exe", pe.IMAGE_SUBSYSTEM_WINDOWS_GUI},
	} {
		info, err := inspectPEFile(filepath.Join(binDir, tc.name))
		if err != nil {
			t.Fatalf("inspectPEFile(%s): %v", tc.name, err)
		}
		if info.Subsystem != tc.want {
			t.Fatalf("%s subsystem = %d, want %d", tc.name, info.Subsystem, tc.want)
		}
	}

	// Verify claude-ide-wrapper.exe is an independent copy (NOT hardlinked to Furci.exe)
	// so manual zip replacement of Furci.exe is never blocked while an IDE runs.
	selfInfo, err := os.Stat(selfExe)
	if err != nil {
		t.Fatal(err)
	}
	wrapInfo, err := os.Stat(filepath.Join(binDir, "claude-ide-wrapper.exe"))
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(selfInfo, wrapInfo) {
		t.Fatal("claude-ide-wrapper.exe must be an independent copy, not hardlinked to selfExe")
	}

	// Verify FindRealClaudeCLI ignores hardlink/alias of our own shim binary (fork-bomb guard).
	aliasDir := t.TempDir()
	realDir := t.TempDir()
	aliasLink := filepath.Join(aliasDir, "claude.exe")
	if err := os.Link(filepath.Join(binDir, "claude.exe"), aliasLink); err == nil {
		realClaude := filepath.Join(realDir, "claude.exe")
		if err := os.WriteFile(realClaude, []byte("real"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", aliasDir+string(os.PathListSeparator)+realDir)
		if got := w.FindRealClaudeCLI(binDir); !strings.EqualFold(got, realClaude) {
			t.Fatalf("FindRealClaudeCLI returned %q, want %q (must skip hardlinked self)", got, realClaude)
		}
	}

	// Verify POSIX Git Bash shim uses LF line endings.
	posixData, err := os.ReadFile(filepath.Join(binDir, "claude"))
	if err != nil {
		t.Fatalf("read POSIX claude shim: %v", err)
	}
	if string(posixData) != "#!/bin/sh\nexec \"$(dirname \"$0\")/claude.exe\" \"$@\"\n" {
		t.Fatalf("unexpected POSIX shim content: %q", string(posixData))
	}

	// Stale claude.cmd and .old-* removed; pre-existing claude-ide-wrapper.cmd updated to delegate.
	if _, err := os.Stat(staleCmd); !os.IsNotExist(err) {
		t.Fatal("stale claude.cmd should be removed")
	}
	if _, err := os.Stat(staleOld); !os.IsNotExist(err) {
		t.Fatal("stale .claude.exe.old-* should be removed")
	}
	wrapCmdData, err := os.ReadFile(legacyWrap)
	if err != nil {
		t.Fatalf("read legacy claude-ide-wrapper.cmd: %v", err)
	}
	if !strings.Contains(string(wrapCmdData), "claude-ide-wrapper.exe") {
		t.Fatalf("legacy claude-ide-wrapper.cmd should delegate to claude-ide-wrapper.exe, got %q", string(wrapCmdData))
	}
}
