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
		{[]string{"4294967", `C:\Claude\claude.exe`}, 3},                      // no such guard process
	} {
		if got := RunWFPHolder(tc.args); got != tc.want {
			t.Errorf("RunWFPHolder(%q) = %d, want %d", tc.args, got, tc.want)
		}
	}
}
