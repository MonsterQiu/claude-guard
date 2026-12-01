//go:build windows

package platform

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"claude-guard-desktop/internal/core"
)

// The WFP kernel filters need administrator rights, which the guard usually
// runs without. Rather than run the whole guard elevated, which would start
// Claude Desktop elevated too, the guard supports two safe elevated helper modes:
//   1. "__wfp-hold": single-session elevated helper tied to the current guard PID.
//   2. "__wfp-daemon": Windows Logon Scheduled Task ("ClaudeGuardWFPHelper") running
//      silently in the user's interactive session with HighestAvailable privileges,
//      watching ~/.claude-guard/config.json + Local\ClaudeGuardWFPDesired to mount
//      dynamic WFP filters whenever Enabled == true and drop them immediately when
//      Enabled == false or uninstalled — eliminating repeated UAC prompts across reboots.

var (
	modShell32          = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteExW = modShell32.NewProc("ShellExecuteExW")
)

const (
	seeMaskNoCloseProcess = 0x00000040
	seeMaskNoAsync        = 0x00000100
	swHide                = 0
	errorCancelled        = syscall.Errno(1223) // the user declined UAC

	// Named kernel objects in the interactive user's session namespace ("Local\").
	WFPDesiredEventName = `Local\ClaudeGuardWFPDesired`
	WFPActiveEventName  = `Local\ClaudeGuardWFPActive`
	wfpDaemonMutexName  = `Local\ClaudeGuardWFPDaemonMutex`

	// SDDL allowing Interactive Users (medium integrity) to signal WFPDesiredEventName,
	// while keeping WFPActiveEventName read-only (SYNCHRONIZE) to unelevated processes.
	sddlDesiredEvent = "D:(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)(A;;0x00100002;;;IU)S:(ML;;NW;;;ME)"
	sddlActiveEvent  = "D:(A;;0x1f0003;;;SY)(A;;0x1f0003;;;BA)(A;;0x00100000;;;IU)S:(ML;;NW;;;ME)"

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

func helperStopEventName(guardPID int) string {
	return fmt.Sprintf(`Local\ClaudeGuard-WFP-Stop-%d`, guardPID)
}

func isLocalDrivePath(p string) bool {
	_, err := ValidateWindowsTaskExePath(p)
	return err == nil
}

// validWFPExePaths filters candidate paths down to clean, local-drive absolute
// Claude.exe / claude.exe paths, rejecting UNC paths, relative paths, and .cmd scripts.
func validWFPExePaths(paths []string) []string {
	return ValidateWindowsClaudeExePaths(paths)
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

func schtasksExePath() string {
	sysRoot := strings.TrimSpace(os.Getenv("SystemRoot"))
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	return filepath.Join(sysRoot, "System32", "schtasks.exe")
}

func runSchtasks(timeout time.Duration, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, schtasksExePath(), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return fmt.Errorf("%w (%s)", err, msg)
		}
		return err
	}
	return nil
}

func queryWFPScheduledTask() bool {
	return runSchtasks(3*time.Second, schtasksQueryArgs()...) == nil
}

func installWFPScheduledTask(exePath string, userSIDOrName string) error {
	xmlDoc, err := BuildWFPScheduledTaskXML(exePath, userSIDOrName)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "cg-wfp-task-*.xml")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

	if _, err := tmp.Write(EncodeTaskXMLUTF16LE(xmlDoc)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return runSchtasks(8*time.Second, schtasksCreateArgs(tmpPath)...)
}

func startWFPScheduledTask() error {
	return runSchtasks(5*time.Second, schtasksRunArgs()...)
}

func deleteWFPScheduledTask() error {
	if !queryWFPScheduledTask() {
		return nil
	}
	return runSchtasks(6*time.Second, schtasksDeleteArgs()...)
}

func createEventWithSDDL(sddl string, manualReset uint32, initialState uint32, name string) (windows.Handle, error) {
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	if sd, err := windows.SecurityDescriptorFromString(sddl); err == nil && sd != nil {
		var sa windows.SecurityAttributes
		sa.Length = uint32(unsafe.Sizeof(sa))
		sa.SecurityDescriptor = sd
		if h, err := windows.CreateEvent(&sa, manualReset, initialState, namePtr); err == nil {
			return h, nil
		}
	}
	return windows.CreateEvent(nil, manualReset, initialState, namePtr)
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

func (w *windowsAdapter) invalidateTaskCache() {
	w.taskMu.Lock()
	w.taskCheckedAt = time.Time{}
	w.taskMu.Unlock()
}

// IsKernelAutoTaskInstalled reports whether the Windows logon scheduled task
// ("ClaudeGuardWFPHelper") is registered.
func (w *windowsAdapter) IsKernelAutoTaskInstalled() bool {
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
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

func (w *windowsAdapter) discoverClaudePaths() []string {
	var paths []string
	if cli := w.FindRealClaudeCLI(core.BinDir()); cli != "" {
		paths = append(paths, cli)
	}
	if app := w.FindClaudeDesktopApp(); app != "" {
		paths = append(paths, app)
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
	if r1, _, e := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei))); r1 == 0 {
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

// SetKernelAutoTask installs or removes the Windows logon scheduled task ("ClaudeGuardWFPHelper").
func (w *windowsAdapter) SetKernelAutoTask(enabled bool) error {
	defer w.invalidateTaskCache()
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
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
		_ = SaveWFPDesiredState(WFPDesiredState{
			Enabled:       cfg.Enabled,
			ClaudePaths:   w.discoverClaudePaths(),
			UninstallTask: false,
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
	_ = SaveWFPDesiredState(WFPDesiredState{Enabled: false, UninstallTask: true})
	signalWFPDesiredEvent()

	deadline := time.Now().Add(1500 * time.Millisecond)
	for queryWFPScheduledTask() && time.Now().Before(deadline) {
		time.Sleep(60 * time.Millisecond)
	}
	if !queryWFPScheduledTask() {
		return nil
	}
	if deleteWFPScheduledTask() == nil && !queryWFPScheduledTask() {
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

// StartElevatedFirewall asks Windows for administrator rights to start the
// helper that holds the WFP filters for claudePaths (and registers the logon
// scheduled task in the same single UAC elevation if AutoStart or KernelAutoTask
// is enabled), returning once the filters are held, or failed or was declined.
func (w *windowsAdapter) StartElevatedFirewall(selfExe string, claudePaths []string) error {
	if selfExe != "" {
		w.setSelfExe(selfExe)
	}
	exePaths := validWFPExePaths(claudePaths)
	if len(exePaths) == 0 {
		return fmt.Errorf("未找到可挂载内核规则的 Claude.exe 程序")
	}
	selfClean, err := ValidateWindowsTaskExePath(selfExe)
	if err != nil {
		return fmt.Errorf("当前程序路径无效，无法启动内核拦截助手")
	}

	cfg := core.LoadConfig()
	_ = SaveWFPDesiredState(WFPDesiredState{
		Enabled:       true,
		ClaudePaths:   exePaths,
		UninstallTask: false,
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
	stopName, _ := windows.UTF16PtrFromString(helperStopEventName(guardPID))
	stop, err := windows.CreateEvent(nil, 1, 0, stopName) // manual reset, not signaled
	if err != nil {
		return fmt.Errorf("无法创建内核拦截控制事件: %w", err)
	}
	_ = windows.ResetEvent(stop)

	args := []string{"__wfp-hold"}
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

	// The helper exits at once when it cannot add the filters; holding them,
	// it waits (allow extra headroom if schtasks /Create also runs in this elevation).
	waitMs := uint32(2000)
	if wantTask {
		waitMs = 3500
	}
	if ev, _ := windows.WaitForSingleObject(proc, waitMs); ev != uint32(windows.WAIT_TIMEOUT) {
		var code uint32
		_ = windows.GetExitCodeProcess(proc, &code)
		_ = windows.CloseHandle(proc)
		_ = windows.CloseHandle(stop)
		return fmt.Errorf("内核拦截未能启用（代码 %d）", code)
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

// RunWFPHolder is the elevated helper ("__wfp-hold [--install-task <user>] <guard pid> <paths...>"):
// it optionally registers the logon scheduled task in the same single UAC elevation,
// adds the WFP filters for the paths, and holds them until the guard exits or sets its stop event.
func RunWFPHolder(args []string) int {
	if len(args) > 0 && args[0] == "__wfp-daemon" {
		return RunWFPDaemon(args[1:])
	}
	installUser := ""
	if len(args) >= 2 && args[0] == "--install-task" {
		installUser = strings.TrimSpace(args[1])
		if installUser == "" {
			return 2
		}
		args = args[2:]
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

	stopName, _ := windows.UTF16PtrFromString(helperStopEventName(guardPID))
	stop, err := windows.OpenEvent(windows.SYNCHRONIZE, false, stopName)
	if err != nil {
		return 3
	}
	defer windows.CloseHandle(stop)

	if installUser != "" && os.Getenv("CLAUDE_GUARD_SKIP_RC") != "1" {
		if selfExe := resolveWindowsSelfExe(""); selfExe != "" {
			_ = installWFPScheduledTask(selfExe, installUser)
		}
	}

	engine, ok := openDynamicWFP(exePaths)
	if !ok {
		return 4
	}
	defer procFwpmEngineClose0.Call(engine)

	_, _ = windows.WaitForMultipleObjects([]windows.Handle{guard, stop}, false, windows.INFINITE)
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

	mutexName, err := windows.UTF16PtrFromString(wfpDaemonMutexName)
	if err != nil {
		return 3
	}
	mtx, err := windows.CreateMutex(nil, false, mutexName)
	if err != nil {
		if err == windows.ERROR_ALREADY_EXISTS {
			if mtx != 0 {
				_ = windows.CloseHandle(mtx)
			}
			return 0 // MultipleInstancesPolicy=IgnoreNew already satisfied
		}
		return 3
	}
	defer windows.CloseHandle(mtx)

	desiredEv, err := createEventWithSDDL(sddlDesiredEvent, 0, 0, WFPDesiredEventName)
	if err != nil {
		return 3
	}
	defer windows.CloseHandle(desiredEv)

	activeEv, err := createEventWithSDDL(sddlActiveEvent, 1, 0, WFPActiveEventName)
	if err != nil {
		return 3
	}
	defer func() {
		_ = windows.ResetEvent(activeEv)
		_ = windows.CloseHandle(activeEv)
	}()

	adapter := &windowsAdapter{}
	var cfgCache core.ConfigCache
	var desiredCache wfpDesiredCache

	var engine uintptr
	var activeSig string
	sawHomeDir := false

	dropFilters := func() {
		if engine != 0 {
			procFwpmEngineClose0.Call(engine)
			engine = 0
		}
		activeSig = ""
		_ = windows.ResetEvent(activeEv)
	}
	defer dropFilters()

	for {
		homeSt, homeErr := os.Stat(core.HomeDir())
		homeExists := homeErr == nil && homeSt.IsDir()
		if homeExists {
			sawHomeDir = true
		} else if sawHomeDir {
			// ~/.claude-guard was removed by UninstallAll(): drop WFP filters, delete logon task, and exit.
			dropFilters()
			_ = deleteWFPScheduledTask()
			return 0
		}

		desired, hasDesired := desiredCache.Get()
		if hasDesired && desired.UninstallTask {
			dropFilters()
			_ = os.Remove(WFPDesiredStatePath())
			_ = deleteWFPScheduledTask()
			return 0
		}

		cfg := cfgCache.Get()
		wantEnabled := homeExists && cfg.Enabled

		if !wantEnabled {
			dropFilters()
		} else {
			candidates := append([]string{}, desired.ClaudePaths...)
			candidates = append(candidates, adapter.discoverClaudePaths()...)
			exePaths := validWFPExePaths(candidates)
			sig := strings.Join(exePaths, "|")
			if len(exePaths) == 0 {
				dropFilters()
			} else if engine == 0 || sig != activeSig {
				dropFilters()
				if eng, ok := openDynamicWFP(exePaths); ok {
					engine = eng
					activeSig = sig
					_ = windows.SetEvent(activeEv)
				}
			}
		}

		_, _ = windows.WaitForSingleObject(desiredEv, 1500)
	}
}
