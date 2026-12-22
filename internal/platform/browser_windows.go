//go:build windows

package platform

import (
	"errors"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

var (
	_ browserAdapter = (*windowsAdapter)(nil)

	procFindWindowEx = modUser32.NewProc("FindWindowExW")
	procPostMessage  = modUser32.NewProc("PostMessageW")
)

func (w *windowsAdapter) FindBrowser() Browser { return findBrowser(browserPath, proxyByPolicy) }

func browserPath(k knownBrowser) string {
	return installedAt(k.exe, os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("LOCALAPPDATA"))
}

// proxyByPolicy reports whether a policy sets the browser's proxy, as on a computer that a company
// manages.
func proxyByPolicy(k knownBrowser) bool {
	for _, root := range []registry.Key{registry.LOCAL_MACHINE, registry.CURRENT_USER} {
		key, err := registry.OpenKey(root, `SOFTWARE\Policies\`+k.exeKey, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		names, _ := key.ReadValueNames(-1)
		_ = key.Close()
		if slices.ContainsFunc(names, func(name string) bool { return strings.HasPrefix(strings.ToLower(name), "proxy") }) {
			return true
		}
	}
	return false
}

// RunningBrowser finds the browser by its hidden window, which is named after the directory. It is
// how a browser that is started finds the one to hand its page to.
func (w *windowsAdapter) RunningBrowser(dataDir string) (int, string) {
	class, _ := windows.UTF16PtrFromString("Chrome_MessageWindow")
	name, err := windows.UTF16PtrFromString(dataDir)
	if err != nil {
		return 0, ""
	}
	const messageOnly = ^uintptr(2) // HWND_MESSAGE, which is -3
	hwnd, _, _ := procFindWindowEx.Call(messageOnly, 0, uintptr(unsafe.Pointer(class)), uintptr(unsafe.Pointer(name)))
	if hwnd == 0 {
		return 0, ""
	}
	var pid uint32
	procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
	if pid == 0 {
		return 0, ""
	}
	cmdline, _ := processCommandLine(pid)
	return int(pid), cmdline
}

// StartBrowser leaves the time zone as it is: on Windows Chromium goes by the computer's alone.
func (w *windowsAdapter) StartBrowser(b Browser, args []string, _ string) error {
	cmd := exec.Command(b.Path, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}

func (w *windowsAdapter) QuitBrowser(pid int, force bool) bool {
	h, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER) // it has ended
	}
	defer windows.CloseHandle(h)
	ended := func(wait time.Duration) bool {
		event, _ := windows.WaitForSingleObject(h, uint32(wait.Milliseconds()))
		return event == windows.WAIT_OBJECT_0
	}
	const wmClose = 0x0010
	for _, hwnd := range windowsOfPIDs([]int{pid}) {
		procPostMessage.Call(hwnd, wmClose, 0, 0)
	}
	if ended(5 * time.Second) {
		return true
	}
	if !force {
		return false
	}
	_ = windows.TerminateProcess(h, 0)
	return ended(2 * time.Second)
}

// openAsUsual opens a page as if Furci was not there.
func openAsUsual(link string) int {
	if err := exec.Command("rundll32.exe", "url.dll,FileProtocolHandler", link).Start(); err != nil {
		return 1
	}
	return 0
}
