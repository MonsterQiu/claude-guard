//go:build windows

package platform

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The WFP kernel filters need administrator rights, which the guard usually
// runs without. Rather than run the whole guard elevated, which would start
// Claude Desktop elevated too, the guard asks Windows once (UAC) to start a
// small helper: itself with "__wfp-hold", which opens the filter engine,
// adds the filters and waits. The filters live as long as the helper, which
// ends when the guard exits, or when the guard sets the stop event, as
// protection is turned off.

var (
	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modShell32.NewProc("ShellExecuteExW")
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	swHide                = 0
	errorCancelled        = syscall.Errno(1223) // the user declined UAC
)

// shellExecuteInfo is SHELLEXECUTEINFOW; Go's alignment pads it as C does.
type shellExecuteInfo struct {
	cbSize         uint32
	fMask          uint32
	hwnd           uintptr
	lpVerb         *uint16
	lpFile         *uint16
	lpParameters   *uint16
	lpDirectory    *uint16
	nShow          int32
	hInstApp       uintptr
	lpIDList       uintptr
	lpClass        *uint16
	hkeyClass      uintptr
	dwHotKey       uint32
	hIconOrMonitor uintptr
	hProcess       windows.Handle
}

func helperStopEventName(guardPID int) string {
	return fmt.Sprintf(`Local\ClaudeGuard-WFP-Stop-%d`, guardPID)
}

// ElevationAvailable reports whether the guard runs without administrator
// rights and no elevated helper holds the WFP filters for it yet.
func (w *windowsAdapter) ElevationAvailable() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return !w.helperAliveLocked()
}

// StartElevatedFirewall asks Windows for administrator rights to start the
// helper that holds the WFP filters for claudePaths, and returns once the
// helper holds them, or failed or was declined.
func (w *windowsAdapter) StartElevatedFirewall(selfExe string, claudePaths []string) error {
	if len(claudePaths) == 0 {
		return fmt.Errorf("未找到 Claude 程序，无法设置内核拦截")
	}
	w.mu.Lock()
	alive := w.helperAliveLocked()
	w.mu.Unlock()
	if alive {
		return nil
	}

	guardPID := os.Getpid()
	stopName, _ := windows.UTF16PtrFromString(helperStopEventName(guardPID))
	stop, err := windows.CreateEvent(nil, 1, 0, stopName) // manual reset, not signaled
	if err != nil {
		return fmt.Errorf("无法创建内核拦截控制事件: %w", err)
	}
	_ = windows.ResetEvent(stop)

	args := []string{"__wfp-hold", strconv.Itoa(guardPID)}
	args = append(args, claudePaths...)
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(selfExe)
	params, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	sei := shellExecuteInfo{
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: params,
		nShow:        swHide,
	}
	sei.cbSize = uint32(unsafe.Sizeof(sei))
	if r1, _, e := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei))); r1 == 0 {
		_ = windows.CloseHandle(stop)
		if e == errorCancelled {
			return fmt.Errorf("已取消管理员授权")
		}
		return fmt.Errorf("无法以管理员身份启动内核拦截: %v", e)
	}
	if sei.hProcess == 0 {
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("无法以管理员身份启动内核拦截")
	}

	// The helper exits at once when it cannot add the filters; holding them,
	// it waits.
	if ev, _ := windows.WaitForSingleObject(sei.hProcess, 2000); ev != uint32(windows.WAIT_TIMEOUT) {
		var code uint32
		_ = windows.GetExitCodeProcess(sei.hProcess, &code)
		_ = windows.CloseHandle(sei.hProcess)
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("内核拦截未能启用（代码 %d）", code)
	}

	w.mu.Lock()
	w.stopHelperLocked()
	w.helper, w.helperStop = sei.hProcess, stop
	w.mu.Unlock()
	return nil
}

// helperAliveLocked reports whether the elevated helper still holds the filters.
func (w *windowsAdapter) helperAliveLocked() bool {
	if w.helper == 0 {
		return false
	}
	if ev, _ := windows.WaitForSingleObject(w.helper, 0); ev == uint32(windows.WAIT_TIMEOUT) {
		return true
	}
	w.closeHelperLocked()
	return false
}

// stopHelperLocked tells the helper to remove its filters and waits for it.
func (w *windowsAdapter) stopHelperLocked() {
	if w.helper == 0 {
		return
	}
	if w.helperStop != 0 {
		_ = windows.SetEvent(w.helperStop)
	}
	_, _ = windows.WaitForSingleObject(w.helper, 3000)
	w.closeHelperLocked()
}

func (w *windowsAdapter) closeHelperLocked() {
	if w.helper != 0 {
		_ = windows.CloseHandle(w.helper)
		w.helper = 0
	}
	if w.helperStop != 0 {
		_ = windows.CloseHandle(w.helperStop)
		w.helperStop = 0
	}
}

// RunWFPHolder is the elevated helper ("__wfp-hold <guard pid> <paths...>"):
// it adds the WFP filters for the paths and holds them until the guard
// exits or sets its stop event. Its exit code says why it could not.
func RunWFPHolder(args []string) int {
	if len(args) < 2 {
		return 2
	}
	guardPID, err := strconv.Atoi(args[0])
	if err != nil || guardPID <= 0 {
		return 2
	}
	guard, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(guardPID))
	if err != nil {
		return 3 // the guard is gone already
	}
	defer windows.CloseHandle(guard)

	stopName, _ := windows.UTF16PtrFromString(helperStopEventName(guardPID))
	stop, err := windows.OpenEvent(windows.SYNCHRONIZE, false, stopName)
	if err != nil {
		return 3
	}
	defer windows.CloseHandle(stop)

	engine, ok := openDynamicWFP(args[1:])
	if !ok {
		return 4
	}
	defer procFwpmEngineClose0.Call(engine)

	_, _ = windows.WaitForMultipleObjects([]windows.Handle{guard, stop}, false, windows.INFINITE)
	return 0
}
