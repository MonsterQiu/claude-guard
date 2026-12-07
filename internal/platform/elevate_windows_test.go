//go:build windows

package platform

import (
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
