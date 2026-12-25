//go:build windows

package platform

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"
)

// TestShellExecuteInfoLayout checks the Go struct against SHELLEXECUTEINFOW:
// ShellExecuteExW reads cbSize and the fields at C's offsets.
func TestShellExecuteInfoLayout(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) != 8 {
		t.Skip("layout checked for 64-bit Windows")
	}
	var sei shellExecuteInfo
	if got := unsafe.Sizeof(sei); got != 112 {
		t.Fatalf("SHELLEXECUTEINFOW is 112 bytes on x64, got %d", got)
	}
	if got := unsafe.Offsetof(sei.hProcess); got != 104 {
		t.Fatalf("hProcess is at offset 104 on x64, got %d", got)
	}
}

// TestRunWFPHolderRefusesBadLaunches checks the helper's exits that need no
// administrator rights: bad arguments, PID overflow, unsafe paths, and a guard that is already gone.
func TestRunWFPHolderRefusesBadLaunches(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{nil, 2},
		{[]string{"not-a-pid", `C:\Claude\claude.exe`}, 2},
		{[]string{"0", `C:\Claude\claude.exe`}, 2},
		{[]string{"4294967297", `C:\Claude\claude.exe`}, 2},                   // > uint32 max must not truncate
		{[]string{"4294967", `\\192.0.2.1\share\claude.exe`}, 2},              // UNC path rejected
		{[]string{"4294967", `C:\Windows\System32\svchost.exe`}, 2},           // non-Claude binary rejected
		{[]string{"4294967", `C:\Users\u\AppData\Roaming\npm\claude.cmd`}, 2}, // .cmd wrapper rejected
		{[]string{"--install-task", "", "4294967", `C:\Claude\claude.exe`}, 2},
		{[]string{"--install-task", "S-1-5-21-1000-1001", "0", `C:\Claude\claude.exe`}, 2},
		{[]string{"--nonce", "", "4294967", `C:\Claude\claude.exe`}, 2},
		{[]string{"--nonce", `bad\slash`, "4294967", `C:\Claude\claude.exe`}, 2},
		{[]string{"--unknown-flag", "4294967", `C:\Claude\claude.exe`}, 2},
		{[]string{"--nonce", "1234-99999", "4294967", `C:\Claude\claude.exe`}, 3}, // valid nonce, no such guard process
		{[]string{"4294967", `C:\Claude\claude.exe`}, 3},                          // no such guard process
	} {
		if got := RunWFPHolder(tc.args); got != tc.want {
			t.Errorf("RunWFPHolder(%q) = %d, want %d", tc.args, got, tc.want)
		}
	}
}

func TestRunWFPDaemonRefusesBadArguments(t *testing.T) {
	if code, handled := RunWFPDaemonIfRequested([]string{`C:\Furci\furci.exe`, "status"}); handled || code != 0 {
		t.Fatalf("RunWFPDaemonIfRequested(status) = (%d, %v), want (0, false)", code, handled)
	}
	if code, handled := RunWFPDaemonIfRequested([]string{`C:\Furci\furci.exe`, "__wfp-daemon", "--bad-flag"}); !handled || code != 2 {
		t.Fatalf("RunWFPDaemonIfRequested(--bad-flag) = (%d, %v), want (2, true)", code, handled)
	}
	for _, args := range [][]string{
		{"--unknown"},
		{"--install-task"},
		{"--install-task", "   "},
		{"--install-task", "S-1-5-21-1000", "extra"},
		{"--uninstall-task", "extra"},
	} {
		if got := RunWFPDaemon(args); got != 2 {
			t.Errorf("RunWFPDaemon(%q) = %d, want 2", args, got)
		}
	}
}

func TestV166WinSystemPathsCryptoNonceAndSymlinkVerification(t *testing.T) {
	nonce1, err := generateCryptoEventNonce()
	if err != nil {
		t.Fatalf("generateCryptoEventNonce: %v", err)
	}
	nonce2, err := generateCryptoEventNonce()
	if err != nil {
		t.Fatalf("generateCryptoEventNonce #2: %v", err)
	}
	if len(nonce1) != 32 || !isValidEventNonce(nonce1) || nonce1 == nonce2 {
		t.Fatalf("invalid crypto event nonces: %q vs %q", nonce1, nonce2)
	}

	schtasks := schtasksExePath()
	ps := powershellExePath()
	if !filepath.IsAbs(schtasks) || !strings.HasSuffix(strings.ToLower(schtasks), `\schtasks.exe`) {
		t.Fatalf("unexpected schtasksExePath: %q", schtasks)
	}
	if !filepath.IsAbs(ps) || !strings.HasSuffix(strings.ToLower(ps), `\windowspowershell\v1.0\powershell.exe`) {
		t.Fatalf("unexpected powershellExePath: %q", ps)
	}

	// Verify resolveAndVerifyWFPTargetPath accepts allowed basenames and rejects disallowed ones.
	dir := t.TempDir()
	allowedFile := filepath.Join(dir, "claude.exe")
	disallowedFile := filepath.Join(dir, "svchost.exe")
	for _, f := range []string{allowedFile, disallowedFile} {
		if err := os.WriteFile(f, []byte("MZ"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, ok := resolveAndVerifyWFPTargetPath(allowedFile); !ok || !strings.HasSuffix(strings.ToLower(got), `\claude.exe`) {
		t.Fatalf("resolveAndVerifyWFPTargetPath(claude.exe) = (%q, %v), want ok", got, ok)
	}
	if got, ok := resolveAndVerifyWFPTargetPath(disallowedFile); ok {
		t.Fatalf("resolveAndVerifyWFPTargetPath(svchost.exe) = (%q, true), want false", got)
	}
}
