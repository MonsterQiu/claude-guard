//go:build windows

package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"

	"furci/internal/core"
)

// The WFP kernel filters need administrator rights, which the guard usually
// runs without. Rather than run the whole guard elevated, which would start
// Claude Desktop elevated too, the guard supports two safe elevated helper modes:
//   1. "__wfp-hold": single-session elevated helper tied to the current guard PID.
//   2. "__wfp-daemon": Windows Logon Scheduled Task ("FurciWFPHelper") running
//      silently in the user's interactive session with HighestAvailable privileges,
//      watching ~/.furci/config.json + Local\FurciWFPDesired to mount
//      dynamic WFP filters whenever Enabled == true and drop them immediately when
//      Enabled == false or uninstalled — eliminating repeated UAC prompts across reboots.

var (
	modShell32              = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW     = modShell32.NewProc("ShellExecuteExW")
	modKernel32Elevate      = windows.NewLazySystemDLL("kernel32.dll")
	procMultiByteToWideChar = modKernel32Elevate.NewProc("MultiByteToWideChar")
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	swHide                = 0
	errorCancelled        = syscall.Errno(1223) // the user declined UAC

	// Named kernel objects in the interactive user's session namespace ("Local\").
	WFPDesiredEventName = `Local\FurciWFPDesired`
	WFPActiveEventName  = `Local\FurciWFPActive`
	wfpDaemonMutexName  = `Local\FurciWFPDaemonMutex`

	// SDDL allowing Interactive Users (medium integrity) to signal WFPDesiredEventName,
	// while keeping WFPActiveEventName read-only (SYNCHRONIZE) to unelevated processes.
	sddlDesiredEvent = "D:(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)(A;;0x00100002;;;IU)S:(ML;;NW;;;ME)"
	sddlActiveEvent  = "D:(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)(A;;0x00100000;;;IU)S:(ML;;NW;;;ME)"

	// Protected DACL for C:\ProgramData\Furci and its bin\ staging dir:
	// SYSTEM and Builtin Administrators get Full Control; Authenticated Users get Read+Execute only.
	sddlStagedWFPDir = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;AU)"

	wfpTaskStatusCacheTTL = 5 * time.Second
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

func generateCryptoEventNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func isValidEventNonce(nonce string) bool {
	if len(nonce) == 0 || len(nonce) > 64 {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		ok := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-' || c == '_'
		if !ok {
			return false
		}
	}
	return true
}

func helperStopEventName(guardPID int, nonce string) string {
	if nonce == "" {
		return fmt.Sprintf(`Local\Furci-WFP-Stop-%d`, guardPID)
	}
	return fmt.Sprintf(`Local\Furci-WFP-Stop-%d-%s`, guardPID, nonce)
}

func helperReadyEventName(guardPID int, nonce string) string {
	if nonce == "" {
		return fmt.Sprintf(`Local\Furci-WFP-Ready-%d`, guardPID)
	}
	return fmt.Sprintf(`Local\Furci-WFP-Ready-%d-%s`, guardPID, nonce)
}

// decodeWindowsACP decodes non-UTF-8 console output (e.g. GBK/CP936 from localized
// schtasks.exe) to UTF-8 via Win32 MultiByteToWideChar(CP_ACP) with zero dependencies.
func decodeWindowsACP(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if utf8.Valid(data) {
		return string(data)
	}
	const cpACP = 0
	n, _, _ := procMultiByteToWideChar.Call(
		cpACP,
		0,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		0,
		0,
	)
	if n == 0 {
		return string(data)
	}
	wbuf := make([]uint16, n)
	m, _, _ := procMultiByteToWideChar.Call(
		cpACP,
		0,
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		uintptr(unsafe.Pointer(&wbuf[0])),
		n,
	)
	if m == 0 {
		return string(data)
	}
	return windows.UTF16ToString(wbuf[:m])
}

func isLocalDrivePath(p string) bool {
	_, err := ValidateWindowsTaskExePath(p)
	return err == nil
}

// validWFPExePaths filters candidate paths down to clean, local-drive absolute paths of
// Claude.exe / claude.exe and Claude Desktop's updater, rejecting UNC paths, relative paths, and .cmd scripts.
func validWFPExePaths(paths []string) []string {
	return ValidateWindowsClaudeExePaths(paths)
}

// claudeExeExists reports whether there is a program at path, as far as can be told.
func claudeExeExists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, os.ErrNotExist)
}

// wfpTakeover is the version that a running __wfp-daemon must have to go on, "" for any. See
// wfpDaemonVersion: the one of the logon task may be older than Furci. A task from before v1.6.6 runs
// Furci itself, out of a folder that any program can write to, and has to go.
func (w *windowsAdapter) wfpTakeover() string {
	if w.IsKernelAutoTaskInstalled() {
		return ""
	}
	return core.Version
}

func (w *windowsAdapter) setSelfExe(selfExe string) {
	w.mu.Lock()
	w.selfExe = strings.TrimSpace(selfExe)
	w.mu.Unlock()
}

func resolveWindowsSelfExe(hint string) string {
	if clean, err := ValidateWindowsTaskExePath(hint); err == nil {
		return clean
	}
	if exe, err := os.Executable(); err == nil {
		if clean, err := ValidateWindowsTaskExePath(exe); err == nil {
			return clean
		}
	}
	return ""
}

func currentWindowsUserPrincipal() string {
	if tok := windows.GetCurrentProcessToken(); tok != 0 {
		if tu, err := tok.GetTokenUser(); err == nil && tu != nil && tu.User.Sid != nil {
			if sid := strings.TrimSpace(tu.User.Sid.String()); sid != "" {
				return sid
			}
		}
	}
	user := strings.TrimSpace(os.Getenv("USERNAME"))
	domain := strings.TrimSpace(os.Getenv("USERDOMAIN"))
	if domain != "" && user != "" {
		return domain + `\` + user
	}
	return user
}

func windowsSystemDir() string {
	if sysDir, err := windows.GetSystemDirectory(); err == nil && strings.TrimSpace(sysDir) != "" {
		return filepath.Clean(sysDir)
	}
	return `C:\Windows\System32`
}

func schtasksExePath() string {
	return filepath.Join(windowsSystemDir(), "schtasks.exe")
}

func powershellExePath() string {
	return filepath.Join(windowsSystemDir(), "WindowsPowerShell", "v1.0", "powershell.exe")
}

func runSchtasksOutput(timeout time.Duration, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, schtasksExePath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(decodeWindowsACP(out))
		if msg != "" {
			return out, fmt.Errorf("%w (%s)", err, msg)
		}
		return out, err
	}
	return out, nil
}

func runSchtasks(timeout time.Duration, args ...string) error {
	_, err := runSchtasksOutput(timeout, args...)
	return err
}

// queryWFPScheduledTask checks whether FurciWFPHelper exists in Task Scheduler AND
// points to the Admin-protected staged helper binary C:\ProgramData\Furci\bin\furci-wfp.exe.
func queryWFPScheduledTask() bool {
	out, err := runSchtasksOutput(3*time.Second, schtasksQueryXMLArgs()...)
	if err != nil {
		return false
	}
	if isExpectedWFPTaskCommand(out, stagedWFPHelperExePath()) {
		return true
	}
	return false
}

func queryWFPScheduledTaskExists() bool {
	return runSchtasks(3*time.Second, schtasksQueryArgs()...) == nil
}

func lockDirectoryProtectedDACL(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(sddlStagedWFPDir)
	if err != nil || sd == nil {
		if err == nil {
			err = errors.New("empty staged dir security descriptor")
		}
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		if err == nil {
			err = errors.New("missing DACL in staged dir security descriptor")
		}
		return err
	}
	err = windows.SetNamedSecurityInfo(
		dir,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	)
	runtime.KeepAlive(sd)
	return err
}

func ensureStagedWFPDirs() (rootDir, binDir string, err error) {
	rootDir = stagedWFPDir()
	binDir = filepath.Join(rootDir, "bin")
	if err := os.MkdirAll(rootDir, 0o755); err != nil {
		return "", "", err
	}
	if err := lockDirectoryProtectedDACL(rootDir); err != nil {
		return "", "", fmt.Errorf("lock %s DACL: %w", rootDir, err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return "", "", err
	}
	if err := lockDirectoryProtectedDACL(binDir); err != nil {
		return "", "", fmt.Errorf("lock %s DACL: %w", binDir, err)
	}
	return rootDir, binDir, nil
}

func stageWFPHelperBinary(srcExe string) (string, error) {
	cleanSrc, err := ValidateWindowsTaskExePath(srcExe)
	if err != nil {
		return "", err
	}
	_, binDir, err := ensureStagedWFPDirs()
	if err != nil {
		return "", err
	}
	stagedExe := stagedWFPHelperExePath()
	oldExe := stagedExe + ".old"
	_ = os.Remove(oldExe)

	if strings.EqualFold(cleanSrc, stagedExe) {
		return stagedExe, nil
	}

	in, err := os.Open(cleanSrc)
	if err != nil {
		return "", err
	}
	defer in.Close()

	tmpExe := stagedExe + ".tmp"
	_ = os.Remove(tmpExe)
	out, err := os.OpenFile(tmpExe, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpExe)
		return "", err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmpExe)
		return "", err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmpExe)
		return "", err
	}

	// On Windows, overwriting a running .exe fails, whereas renaming the running .exe
	// aside to .old succeeds; the new binary then atomically takes its place.
	if err := os.Rename(tmpExe, stagedExe); err != nil {
		_ = os.Remove(oldExe)
		if rErr := os.Rename(stagedExe, oldExe); rErr != nil {
			_ = os.Remove(tmpExe)
			return "", fmt.Errorf("move running staged helper aside: %w", rErr)
		}
		if err2 := os.Rename(tmpExe, stagedExe); err2 != nil {
			_ = os.Rename(oldExe, stagedExe)
			_ = os.Remove(tmpExe)
			return "", fmt.Errorf("install staged helper binary: %w", err2)
		}
		_ = os.Remove(oldExe)
	}
	_ = lockDirectoryProtectedDACL(stagedExe)
	_ = os.Remove(oldExe)
	_ = binDir
	return stagedExe, nil
}

func removeStagedWFPHelperBinary() {
	stagedExe := stagedWFPHelperExePath()
	oldExe := stagedExe + ".old"
	_ = os.Remove(oldExe)
	if err := os.Remove(stagedExe); err != nil && !os.IsNotExist(err) {
		if os.Rename(stagedExe, oldExe) == nil {
			_ = os.Remove(oldExe)
		}
	}
}

// InstallWFPTaskFromElevated stages selfExe into the Admin-protected ProgramData directory,
// writes the Task Scheduler XML inside C:\ProgramData\Furci (never %TEMP%), and registers
// the FurciWFPHelper task pointing strictly at C:\ProgramData\Furci\bin\furci-wfp.exe.
func InstallWFPTaskFromElevated(exePath string, userSIDOrName string) error {
	rootDir, _, err := ensureStagedWFPDirs()
	if err != nil {
		return err
	}
	stagedExe, err := stageWFPHelperBinary(exePath)
	if err != nil {
		return err
	}
	xmlDoc, err := BuildWFPScheduledTaskXML(stagedExe, userSIDOrName)
	if err != nil {
		return err
	}
	nonce, err := generateCryptoEventNonce()
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(rootDir, "task-"+nonce+".xml")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath)

	if _, err := f.Write(EncodeTaskXMLUTF16LE(xmlDoc)); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return runSchtasks(8*time.Second, schtasksCreateArgs(tmpPath)...)
}

func installWFPScheduledTask(exePath string, userSIDOrName string) error {
	return InstallWFPTaskFromElevated(exePath, userSIDOrName)
}

func startWFPScheduledTask() error {
	return runSchtasks(5*time.Second, schtasksRunArgs()...)
}

// UninstallWFPTaskFromElevated removes the FurciWFPHelper scheduled task and cleans up
// the staged helper binary (renaming to .old if currently locked by a running daemon).
func UninstallWFPTaskFromElevated() error {
	var delErr error
	if queryWFPScheduledTaskExists() {
		delErr = runSchtasks(6*time.Second, schtasksDeleteArgs()...)
	}
	removeStagedWFPHelperBinary()
	return delErr
}

func deleteWFPScheduledTask() error {
	return UninstallWFPTaskFromElevated()
}

// isPrivilegedKernelObjectOwner verifies via GetSecurityInfo(OWNER_SECURITY_INFORMATION)
// that an already-existing kernel object handle is owned by Builtin Administrators or
// Local System (preventing low/medium-IL pre-creation object squatting).
func isPrivilegedKernelObjectOwner(h windows.Handle) bool {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil || sd == nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return false
	}
	adminSID, errA := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if errA == nil && adminSID != nil && windows.EqualSid(owner, adminSID) {
		runtime.KeepAlive(sd)
		return true
	}
	sysSID, errS := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if errS == nil && sysSID != nil && windows.EqualSid(owner, sysSID) {
		runtime.KeepAlive(sd)
		return true
	}
	runtime.KeepAlive(sd)
	return false
}

func createMutexWithSDDL(sddl string, initialOwner bool, name string) (windows.Handle, bool, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil || sd == nil {
		if err == nil {
			err = fmt.Errorf("empty security descriptor for %s", name)
		}
		return 0, false, err
	}
	var sa windows.SecurityAttributes
	sa.Length = uint32(unsafe.Sizeof(sa))
	sa.SecurityDescriptor = sd
	h, err := windows.CreateMutex(&sa, initialOwner, namePtr)
	runtime.KeepAlive(sd)
	if h != 0 && err == nil {
		return h, false, nil
	}
	if h != 0 && errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return h, true, nil
	}
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
	return 0, false, err
}

// createEventWithSDDL creates or opens a named Win32 event with an explicit SDDL
// security descriptor. It returns existed=true when ERROR_ALREADY_EXISTS occurred
// and never falls back to a nil SECURITY_ATTRIBUTES (which on elevated daemons would
// create a High-IL event inaccessible to the unelevated GUI).
func createEventWithSDDL(sddl string, manualReset uint32, initialState uint32, name string) (windows.Handle, bool, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil || sd == nil {
		if err == nil {
			err = fmt.Errorf("empty security descriptor for %s", name)
		}
		return 0, false, err
	}
	var sa windows.SecurityAttributes
	sa.Length = uint32(unsafe.Sizeof(sa))
	sa.SecurityDescriptor = sd
	h, err := windows.CreateEvent(&sa, manualReset, initialState, namePtr)
	runtime.KeepAlive(sd)
	if h != 0 && err == nil {
		return h, false, nil
	}
	if h != 0 && errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return h, true, nil
	}
	if h != 0 {
		_ = windows.CloseHandle(h)
	}
	return 0, false, err
}

func signalWFPDesiredEvent() {
	namePtr, err := windows.UTF16PtrFromString(WFPDesiredEventName)
	if err != nil {
		return
	}
	ev, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, namePtr)
	if err != nil {
		return
	}
	_ = windows.SetEvent(ev)
	_ = windows.CloseHandle(ev)
}

func isWFPDaemonActive() bool {
	return waitForWFPDaemonActive(0)
}

func waitForWFPDaemonActive(timeout time.Duration) bool {
	namePtr, err := windows.UTF16PtrFromString(WFPActiveEventName)
	if err != nil {
		return false
	}
	ev, err := windows.OpenEvent(windows.SYNCHRONIZE, false, namePtr)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(ev)
	ms := uint32(0)
	if timeout > 0 {
		ms = uint32(timeout.Milliseconds())
	}
	res, err := windows.WaitForSingleObject(ev, ms)
	return err == nil && res == uint32(windows.WAIT_OBJECT_0)
}

func waitForWFPDaemonInactive(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	for {
		if !isWFPDaemonActive() {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitForWFPDaemonExited polls until the prior __wfp-daemon has actually exited and
// closed its WFPActiveEventName handle (OpenEvent fails with ERROR_FILE_NOT_FOUND),
// rather than merely resetting the event while still holding the daemon mutex.
func waitForWFPDaemonExited(timeout time.Duration) bool {
	namePtr, err := windows.UTF16PtrFromString(WFPActiveEventName)
	if err != nil {
		return true
	}
	deadline := time.Now().Add(timeout)
	for {
		ev, err := windows.OpenEvent(windows.SYNCHRONIZE, false, namePtr)
		if err != nil {
			return errors.Is(err, windows.ERROR_FILE_NOT_FOUND)
		}
		_ = windows.CloseHandle(ev)
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// restartWFPDaemonWithRetry waits for any exiting prior daemon to close its handles,
// then retries Task Scheduler startup up to 3 times so IgnoreNew never drops takeover.
func restartWFPDaemonWithRetry() bool {
	waitForWFPDaemonExited(1500 * time.Millisecond)
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(150 * time.Millisecond)
		}
		_ = startWFPScheduledTask()
		if waitForWFPDaemonActive(800 * time.Millisecond) {
			return true
		}
	}
	return isWFPDaemonActive()
}

func (w *windowsAdapter) invalidateTaskCache() {
	w.taskMu.Lock()
	w.taskCheckedAt = time.Time{}
	w.taskMu.Unlock()
}

// IsKernelAutoTaskInstalled reports whether the Windows logon scheduled task
// ("FurciWFPHelper") is registered.
func (w *windowsAdapter) IsKernelAutoTaskInstalled() bool {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return core.LoadConfig().KernelAutoTask
	}
	w.taskMu.Lock()
	if !w.taskCheckedAt.IsZero() && time.Since(w.taskCheckedAt) < wfpTaskStatusCacheTTL {
		installed := w.taskInstalled
		w.taskMu.Unlock()
		return installed
	}
	w.taskMu.Unlock()

	installed := queryWFPScheduledTask()
	w.taskMu.Lock()
	w.taskInstalled = installed
	w.taskCheckedAt = time.Now()
	w.taskMu.Unlock()
	return installed
}

// discoverClaudePaths lists the Claude programs on this machine for the kernel filters to name: in
// the terminal, the desktop app with its updater and the editors, each also by its final path.
func (w *windowsAdapter) discoverClaudePaths() []string {
	var paths []string
	if cli := w.FindRealClaudeCLI(core.BinDir()); cli != "" {
		paths = append(paths, cli)
	}
	paths = append(paths, w.discoverClaudeDesktopExePaths()...)
	if updater := claudeDesktopUpdater(os.Getenv("LOCALAPPDATA")); updater != "" {
		paths = append(paths, updater)
	}
	paths = append(paths, ideClaudePaths(w.IDEWrapperPath())...)
	for _, p := range paths[:len(paths):len(paths)] {
		if final := finalWinPath(p); final != "" {
			paths = append(paths, final)
		}
	}
	return validWFPExePaths(paths)
}

func shellExecuteElevated(exePath string, args []string) (windows.Handle, error) {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = syscall.EscapeArg(a)
	}
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exePath)
	params, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	sei := shellExecuteInfo{
		fMask:        seeMaskNoCloseProcess | seeMaskNoAsync,
		lpVerb:       verb,
		lpFile:       file,
		lpParameters: params,
		nShow:        swHide,
	}
	sei.cbSize = uint32(unsafe.Sizeof(sei))
	r1, _, e := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
	runtime.KeepAlive(&sei)
	runtime.KeepAlive(verb)
	runtime.KeepAlive(file)
	runtime.KeepAlive(params)
	if r1 == 0 {
		if e == errorCancelled {
			return 0, fmt.Errorf("已取消管理员授权")
		}
		return 0, fmt.Errorf("无法以管理员身份启动内核拦截助手: %v", e)
	}
	if sei.hProcess == 0 {
		return 0, fmt.Errorf("无法以管理员身份启动内核拦截助手")
	}
	return sei.hProcess, nil
}

func runElevatedOneShot(exePath string, args []string, timeout time.Duration) error {
	proc, err := shellExecuteElevated(exePath, args)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(proc)

	ev, err := windows.WaitForSingleObject(proc, uint32(timeout.Milliseconds()))
	if err != nil || ev != uint32(windows.WAIT_OBJECT_0) {
		return fmt.Errorf("管理员操作超时")
	}
	var code uint32
	_ = windows.GetExitCodeProcess(proc, &code)
	if code != 0 {
		return fmt.Errorf("管理员计划任务配置失败（代码 %d）", code)
	}
	return nil
}

// SetKernelAutoTask installs or removes the Windows logon scheduled task ("FurciWFPHelper").
func (w *windowsAdapter) SetKernelAutoTask(enabled bool) error {
	defer w.invalidateTaskCache()
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}

	w.mu.Lock()
	selfHint := w.selfExe
	w.mu.Unlock()
	selfClean := resolveWindowsSelfExe(selfHint)

	if enabled {
		if selfClean == "" {
			return fmt.Errorf("当前程序路径无效，无法注册开机内核拦截计划任务")
		}
		userID := currentWindowsUserPrincipal()
		if userID == "" {
			return fmt.Errorf("无法识别当前登录的 Windows 用户标识")
		}
		cfg := core.LoadConfig()
		w.saveWFPDesired(WFPDesiredState{
			Enabled:       cfg.Enabled,
			ClaudePaths:   w.discoverClaudePaths(),
			UninstallTask: false,
			BinaryVersion: core.Version,
		})
		if windows.GetCurrentProcessToken().IsElevated() {
			if err := installWFPScheduledTask(selfClean, userID); err != nil {
				return fmt.Errorf("注册开机计划任务失败: %w", err)
			}
			_ = startWFPScheduledTask()
		} else {
			if err := runElevatedOneShot(selfClean, []string{"__wfp-daemon", "--install-task", userID}, 12*time.Second); err != nil {
				return err
			}
		}
		signalWFPDesiredEvent()
		if cfg.Enabled && waitForWFPDaemonActive(800*time.Millisecond) {
			w.mu.Lock()
			w.stopHelperLocked()
			w.mu.Unlock()
		}
		return nil
	}

	// Ask any running elevated __wfp-daemon to remove its own scheduled task and exit first
	// so disabling/uninstalling requires zero UAC prompt whenever the daemon is running.
	w.saveWFPDesired(WFPDesiredState{Enabled: false, UninstallTask: true})
	signalWFPDesiredEvent()

	deadline := time.Now().Add(1500 * time.Millisecond)
	for queryWFPScheduledTaskExists() && time.Now().Before(deadline) {
		time.Sleep(60 * time.Millisecond)
	}
	if !queryWFPScheduledTaskExists() {
		return nil
	}
	if deleteWFPScheduledTask() == nil && !queryWFPScheduledTaskExists() {
		return nil
	}
	if selfClean != "" && !windows.GetCurrentProcessToken().IsElevated() {
		return runElevatedOneShot(selfClean, []string{"__wfp-daemon", "--uninstall-task"}, 10*time.Second)
	}
	return fmt.Errorf("无法删除计划任务 %s", WFPTaskName)
}

// ElevationAvailable reports whether the guard runs without administrator
// rights and neither a session helper nor the logon daemon holds the WFP filters yet.
func (w *windowsAdapter) ElevationAvailable() bool {
	if windows.GetCurrentProcessToken().IsElevated() {
		return false
	}
	w.mu.Lock()
	alive := w.helperAliveLocked()
	w.mu.Unlock()
	if alive {
		return false
	}
	return !isWFPDaemonActive()
}

// RefreshKernelFirewallPaths implements kernelFirewallRefresher.
func (w *windowsAdapter) RefreshKernelFirewallPaths() {
	w.desiredMu.Lock()
	defer w.desiredMu.Unlock()
	st, ok := LoadWFPDesiredState()
	if !ok || !st.Enabled || st.UninstallTask {
		return
	}
	paths := presentWFPPaths(resolveWFPEnforcePaths(nil, st, true, w.discoverClaudePaths()), claudeExeExists)
	if len(paths) == 0 || wfpPathsSignature(paths) == wfpPathsSignature(st.ClaudePaths) {
		return
	}
	st.ClaudePaths = paths
	_ = SaveWFPDesiredState(st)
	signalWFPDesiredEvent()
}

// saveWFPDesired is SaveWFPDesiredState, but not while RefreshKernelFirewallPaths is at it.
func (w *windowsAdapter) saveWFPDesired(st WFPDesiredState) {
	w.desiredMu.Lock()
	defer w.desiredMu.Unlock()
	_ = SaveWFPDesiredState(st)
}

// StartElevatedFirewall asks Windows for administrator rights to start the
// helper that holds the WFP filters for claudePaths (and registers the logon
// scheduled task in the same single UAC elevation if AutoStart or KernelAutoTask
// is enabled), returning once the filters are held, or failed or was declined.
func (w *windowsAdapter) StartElevatedFirewall(selfExe string, claudePaths []string) error {
	w.elevateMu.Lock()
	defer w.elevateMu.Unlock()

	if selfExe != "" {
		w.setSelfExe(selfExe)
	}
	merged := append([]string{}, claudePaths...)
	merged = append(merged, w.discoverClaudePaths()...)
	exePaths := presentWFPPaths(validWFPExePaths(merged), claudeExeExists)
	if len(exePaths) == 0 {
		if isWindowsScript(w.FindRealClaudeCLI(core.BinDir())) {
			return errors.New(scriptCLINote)
		}
		return fmt.Errorf("未找到可挂载内核规则的 Claude.exe 程序")
	}
	selfClean, err := ValidateWindowsTaskExePath(selfExe)
	if err != nil {
		return fmt.Errorf("当前程序路径无效，无法启动内核拦截助手")
	}

	cfg := core.LoadConfig()
	w.saveWFPDesired(WFPDesiredState{
		Enabled:       true,
		ClaudePaths:   exePaths,
		UninstallTask: false,
		BinaryVersion: w.wfpTakeover(),
	})
	signalWFPDesiredEvent()

	if waitForWFPDaemonActive(250 * time.Millisecond) {
		return nil
	}

	w.mu.Lock()
	alive := w.helperAliveLocked()
	w.mu.Unlock()
	if alive {
		return nil
	}

	guardPID := os.Getpid()
	nonce, err := generateCryptoEventNonce()
	if err != nil {
		return fmt.Errorf("无法生成内核拦截会话随机数: %w", err)
	}

	// Use sddlDesiredEvent (SY + BA + IU + Medium IL) on the stop event so the unelevated
	// guard can signal teardown, and sddlActiveEvent (SY + BA full, IU SYNCHRONIZE only)
	// on the ready event so only elevated Administrators/SYSTEM can signal readiness.
	stop, stopExisted, err := createEventWithSDDL(sddlDesiredEvent, 1, 0, helperStopEventName(guardPID, nonce))
	if err != nil {
		return fmt.Errorf("无法创建内核拦截控制事件: %w", err)
	}
	if stopExisted {
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("内核拦截控制事件发生命名冲突")
	}
	_ = windows.ResetEvent(stop)

	readyEv, readyExisted, err := createEventWithSDDL(sddlActiveEvent, 1, 0, helperReadyEventName(guardPID, nonce))
	if err != nil {
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("无法创建内核拦截就绪事件: %w", err)
	}
	defer windows.CloseHandle(readyEv)
	if readyExisted {
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("内核拦截就绪事件发生命名冲突")
	}
	_ = windows.ResetEvent(readyEv)

	args := []string{"__wfp-hold", "--nonce", nonce}
	wantTask := cfg.AutoStart || cfg.KernelAutoTask
	if wantTask {
		if userID := currentWindowsUserPrincipal(); userID != "" {
			args = append(args, "--install-task", userID)
		}
	}
	args = append(args, strconv.Itoa(guardPID))
	args = append(args, exePaths...)

	proc, err := shellExecuteElevated(selfClean, args)
	if err != nil {
		_ = windows.CloseHandle(stop)
		return err
	}

	// Wait deterministically for either the helper's ready event (signaled right after
	// openDynamicWFP succeeds) or premature process exit instead of sleeping blindly.
	waitMs := uint32(5000)
	if wantTask {
		waitMs = 12000
	}
	ev, waitErr := windows.WaitForMultipleObjects([]windows.Handle{readyEv, proc}, false, waitMs)
	switch {
	case waitErr == nil && ev == uint32(windows.WAIT_OBJECT_0):
		// Verify helper is still alive holding the dynamic WFP session.
		if aliveCheck, _ := windows.WaitForSingleObject(proc, 0); aliveCheck != uint32(windows.WAIT_TIMEOUT) {
			var code uint32
			_ = windows.GetExitCodeProcess(proc, &code)
			_ = windows.CloseHandle(proc)
			_ = windows.CloseHandle(stop)
			return fmt.Errorf("内核拦截未能启用（代码 %d）", code)
		}
	case waitErr == nil && ev == uint32(windows.WAIT_OBJECT_0)+1:
		var code uint32
		_ = windows.GetExitCodeProcess(proc, &code)
		_ = windows.CloseHandle(proc)
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("内核拦截未能启用（代码 %d）", code)
	default:
		_ = windows.SetEvent(stop)
		_, _ = windows.WaitForSingleObject(proc, 500)
		_ = windows.CloseHandle(proc)
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("内核拦截助手启动超时")
	}

	if wantTask {
		w.invalidateTaskCache()
	}

	w.mu.Lock()
	w.stopHelperLocked()
	w.helper, w.helperStop = proc, stop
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

// RunWFPHolder is the elevated helper ("__wfp-hold [--nonce <id>] [--install-task <user>] <guard pid> <paths...>"):
// it optionally registers the logon scheduled task in the same single UAC elevation,
// adds the WFP filters for the paths, and holds them until the guard exits or sets its stop event.
func RunWFPHolder(args []string) int {
	if len(args) > 0 && args[0] == "__wfp-daemon" {
		return RunWFPDaemon(args[1:])
	}
	installUser := ""
	nonce := ""
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		switch args[0] {
		case "--install-task":
			if len(args) < 2 || strings.TrimSpace(args[1]) == "" {
				return 2
			}
			installUser = strings.TrimSpace(args[1])
			args = args[2:]
		case "--nonce":
			if len(args) < 2 || !isValidEventNonce(args[1]) {
				return 2
			}
			nonce = args[1]
			args = args[2:]
		default:
			return 2
		}
	}
	if len(args) < 2 {
		return 2
	}
	pid64, err := strconv.ParseUint(args[0], 10, 32)
	if err != nil || pid64 == 0 {
		return 2
	}
	exePaths := validWFPExePaths(args[1:])
	if len(exePaths) == 0 {
		return 2
	}
	guardPID := int(pid64)
	guard, err := windows.OpenProcess(windows.SYNCHRONIZE, false, uint32(pid64))
	if err != nil {
		return 3 // the guard is gone already
	}
	defer windows.CloseHandle(guard)

	stopName, _ := windows.UTF16PtrFromString(helperStopEventName(guardPID, nonce))
	stop, err := windows.OpenEvent(windows.SYNCHRONIZE, false, stopName)
	if err != nil {
		return 3
	}
	defer windows.CloseHandle(stop)

	if installUser != "" && os.Getenv("FURCI_SKIP_RC") != "1" {
		if selfExe := resolveWindowsSelfExe(""); selfExe != "" {
			_ = installWFPScheduledTask(selfExe, installUser)
		}
	}

	exePaths = presentWFPPaths(exePaths, claudeExeExists)
	engine, ok := openDynamicWFP(exePaths)
	if !ok {
		return 4
	}
	defer func() {
		if engine != 0 {
			procFwpmEngineClose0.Call(engine)
		}
	}()

	// Signal StartElevatedFirewall immediately once dynamic WFP rules are mounted.
	if readyName, err := windows.UTF16PtrFromString(helperReadyEventName(guardPID, nonce)); err == nil {
		if readyEv, err := windows.OpenEvent(windows.EVENT_MODIFY_STATE, false, readyName); err == nil {
			_ = windows.SetEvent(readyEv)
			_ = windows.CloseHandle(readyEv)
		}
	}

	adapter := &windowsAdapter{}
	var desiredCache wfpDesiredCache
	mount := newWFPMount(exePaths, exePaths)
	desiredEvName, _ := windows.UTF16PtrFromString(WFPDesiredEventName)
	desiredEv, _ := windows.OpenEvent(windows.SYNCHRONIZE, false, desiredEvName)
	if desiredEv != 0 {
		defer windows.CloseHandle(desiredEv)
	}
	handles := []windows.Handle{guard, stop}
	if desiredEv != 0 {
		handles = append(handles, desiredEv)
	}
	for {
		res, err := windows.WaitForMultipleObjects(handles, false, 5000)
		if err != nil {
			break
		}
		if res == uint32(windows.WAIT_OBJECT_0) || res == uint32(windows.WAIT_OBJECT_0)+1 {
			break
		}
		// Re-scan Claude paths on WFPDesiredEventName signal or every 5s so Squirrel app-*
		// updates and protectIDE policy updates take effect cleanly while the helper runs.
		desired, hasDesired := desiredCache.Get()
		curPaths := resolveWFPEnforcePaths(exePaths, desired, hasDesired, adapter.discoverClaudePaths())
		present := presentWFPPaths(curPaths, claudeExeExists)
		if len(present) == 0 || !mount.outdated(curPaths, present) {
			continue
		}
		// Open new dynamic WFP engine BEFORE closing the old handle so there is zero
		// unprotected gap and any transient error keeps the existing filters live.
		if newEng, ok := openDynamicWFP(present); ok {
			oldEng := engine
			engine = newEng
			mount = newWFPMount(curPaths, present)
			if oldEng != 0 {
				procFwpmEngineClose0.Call(oldEng)
			}
		}
	}
	return 0
}

// RunWFPDaemonIfRequested checks whether osArgs invokes "__wfp-daemon" and executes it.
func RunWFPDaemonIfRequested(osArgs []string) (int, bool) {
	if len(osArgs) > 1 && osArgs[1] == "__wfp-daemon" {
		return RunWFPDaemon(osArgs[2:]), true
	}
	return 0, false
}

// RunWFPDaemon implements the silent Windows logon WFP helper ("__wfp-daemon") as well as
// one-shot elevated task management ("__wfp-daemon --install-task <user>" / "--uninstall-task").
func RunWFPDaemon(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "--install-task":
			if len(args) != 2 || strings.TrimSpace(args[1]) == "" {
				return 2
			}
			selfExe := resolveWindowsSelfExe("")
			if selfExe == "" {
				return 2
			}
			if !windows.GetCurrentProcessToken().IsElevated() {
				return 4
			}
			if err := installWFPScheduledTask(selfExe, args[1]); err != nil {
				return 5
			}
			_ = startWFPScheduledTask()
			return 0
		case "--uninstall-task":
			if len(args) != 1 {
				return 2
			}
			if !windows.GetCurrentProcessToken().IsElevated() {
				return 4
			}
			if err := deleteWFPScheduledTask(); err != nil {
				return 5
			}
			signalWFPDesiredEvent()
			return 0
		default:
			return 2
		}
	}

	if !windows.GetCurrentProcessToken().IsElevated() {
		return 4
	}

	mtx, mtxExisted, err := createMutexWithSDDL(sddlActiveEvent, false, wfpDaemonMutexName)
	if err != nil {
		return 3
	}
	if mtxExisted {
		if !isPrivilegedKernelObjectOwner(mtx) {
			fmt.Fprintf(os.Stderr, "[furci/wfp] refusing squatted daemon mutex %s (non-admin owner)\n", wfpDaemonMutexName)
			_ = windows.CloseHandle(mtx)
			return 6
		}
		_ = windows.CloseHandle(mtx)
		return 0 // MultipleInstancesPolicy=IgnoreNew already satisfied by legitimate elevated daemon
	}
	defer windows.CloseHandle(mtx)

	desiredEv, desiredExisted, err := createEventWithSDDL(sddlDesiredEvent, 0, 0, WFPDesiredEventName)
	if err != nil {
		return 3
	}
	if desiredExisted && !isPrivilegedKernelObjectOwner(desiredEv) {
		fmt.Fprintf(os.Stderr, "[furci/wfp] refusing squatted desired event %s (non-admin owner)\n", WFPDesiredEventName)
		_ = windows.CloseHandle(desiredEv)
		return 6
	}
	defer windows.CloseHandle(desiredEv)

	activeEv, activeExisted, err := createEventWithSDDL(sddlActiveEvent, 1, 0, WFPActiveEventName)
	if err != nil {
		return 3
	}
	if activeExisted {
		if !isPrivilegedKernelObjectOwner(activeEv) {
			fmt.Fprintf(os.Stderr, "[furci/wfp] refusing squatted active event %s (non-admin owner)\n", WFPActiveEventName)
			_ = windows.CloseHandle(activeEv)
			return 6
		}
		_ = windows.ResetEvent(activeEv)
	}
	defer func() {
		_ = windows.ResetEvent(activeEv)
		_ = windows.CloseHandle(activeEv)
	}()

	adapter := &windowsAdapter{}
	var cfgCache core.ConfigCache
	var desiredCache wfpDesiredCache

	var engine uintptr
	var mount wfpMount
	sawHomeDir := false
	self, _ := os.Executable()
	ownVersion := wfpDaemonVersion(self, stagedWFPHelperExePath(), core.Version)

	dropFilters := func() {
		if engine != 0 {
			procFwpmEngineClose0.Call(engine)
			engine = 0
		}
		mount = wfpMount{}
		_ = windows.ResetEvent(activeEv)
	}
	defer dropFilters()

	for {
		homeSt, homeErr := os.Stat(core.HomeDir())
		homeExists := homeErr == nil && homeSt.IsDir()
		if homeExists {
			sawHomeDir = true
		}

		desired, hasDesired := desiredCache.Get()
		cfg := cfgCache.Get()
		action := decideWFPDaemonAction(homeExists, sawHomeDir, desired, hasDesired, cfg.Enabled, ownVersion)

		switch action {
		case wfpDaemonExitUninstall:
			dropFilters()
			// Never delete files inside user-writable %USERPROFILE%\.furci from a High-IL
			// process (prevents symlink/junction arbitrary-file-delete LPE).
			_ = UninstallWFPTaskFromElevated()
			return 0
		case wfpDaemonExitVersionMismatch:
			// Newer Furci binary requested takeover after auto-update: drop filters and
			// exit cleanly so the updated executable can start its daemon and unlock old binaries.
			// The staged helper of the logon task never gets here, see wfpDaemonVersion.
			dropFilters()
			return 0
		case wfpDaemonDrop:
			dropFilters()
		case wfpDaemonEnforce:
			exePaths := resolveWFPEnforcePaths(nil, desired, hasDesired, adapter.discoverClaudePaths())
			present := presentWFPPaths(exePaths, claudeExeExists)
			if len(exePaths) == 0 {
				dropFilters()
			} else if len(present) != 0 && (engine == 0 || mount.outdated(exePaths, present)) {
				// Open new dynamic WFP engine BEFORE closing the old handle so updates never
				// expose an unprotected gap and a transient failure preserves existing filters.
				if eng, ok := openDynamicWFP(present); ok {
					oldEng := engine
					engine = eng
					mount = newWFPMount(exePaths, present)
					if oldEng != 0 {
						procFwpmEngineClose0.Call(oldEng)
					}
					_ = windows.SetEvent(activeEv)
				}
			}
		}

		_, _ = windows.WaitForSingleObject(desiredEv, 1500)
	}
}
