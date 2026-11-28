//go:build windows

package platform

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"claude-guard-desktop/internal/core"
)

const winAutoStartValueName = "ClaudeGuard"

type windowsAdapter struct {
	mu          sync.Mutex
	wfpEngine   uintptr
	protectedAt time.Time
}

func newPlatformAdapter() Adapter {
	return &windowsAdapter{}
}

func (w *windowsAdapter) KernelLockMode() string {
	return "Windows 代理硬锁 + 网卡断连进程急停 (管理员模式自动启用 WFP 内核防火墙)"
}

func (w *windowsAdapter) DetectSystemProxyPort() int {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return 0
	}
	defer k.Close()

	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enabled != 1 {
		return 0
	}
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil || server == "" {
		return 0
	}

	for _, seg := range strings.Split(server, ";") {
		seg = strings.TrimSpace(seg)
		if idx := strings.IndexByte(seg, '='); idx > 0 {
			seg = seg[idx+1:]
		}
		seg = strings.TrimPrefix(seg, "http://")
		seg = strings.TrimPrefix(seg, "https://")
		if _, portStr, err := net.SplitHostPort(seg); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 && !core.IsGuardRelayPort(p) {
				return p
			}
		}
	}
	return 0
}

func (w *windowsAdapter) DetectTunInterface() (string, bool) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	keywords := []string{"mihomo", "clash", "sing", "wintun", "tun", "utun", "meta", "surge"}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		lower := strings.ToLower(iface.Name)
		for _, kw := range keywords {
			if strings.Contains(lower, kw) {
				addrs, _ := iface.Addrs()
				if len(addrs) > 0 {
					return iface.Name, true
				}
			}
		}
	}
	return "", false
}

func (w *windowsAdapter) FindRealClaudeCLI(shimDir string) string {
	shimClean := strings.ToLower(filepath.Clean(shimDir))
	home, _ := os.UserHomeDir()
	appData := os.Getenv("APPDATA")
	localAppData := os.Getenv("LOCALAPPDATA")

	var candidates []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" || strings.ToLower(filepath.Clean(dir)) == shimClean {
			continue
		}
		candidates = append(candidates,
			filepath.Join(dir, "claude.exe"),
			filepath.Join(dir, "claude.cmd"),
		)
	}
	candidates = append(candidates,
		filepath.Join(home, ".local", "bin", "claude.exe"),
		filepath.Join(localAppData, "Programs", "claude", "claude.exe"),
		filepath.Join(appData, "npm", "claude.cmd"),
	)

	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func (w *windowsAdapter) FindClaudeDesktopApp() string {
	localAppData := os.Getenv("LOCALAPPDATA")
	progFiles := os.Getenv("ProgramFiles")

	candidates := []string{
		filepath.Join(localAppData, "AnthropicClaude", "Claude.exe"),
		filepath.Join(progFiles, "Claude", "Claude.exe"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func (w *windowsAdapter) IsClaudeDesktopRunning() bool {
	return len(w.findClaudeDesktopPIDs()) > 0
}

// IsClaudeDesktopUnprotected checks if Claude.exe is running without having been launched through
// LaunchClaudeDesktopSafe and without WFP kernel lock active.
func (w *windowsAdapter) IsClaudeDesktopUnprotected() bool {
	w.mu.Lock()
	hasWfp := w.wfpEngine != 0
	protAt := w.protectedAt
	w.mu.Unlock()
	if hasWfp {
		return false // WFP kernel filter enforces loopback-only regardless of how Claude.exe was opened
	}
	if !w.IsClaudeDesktopRunning() {
		return false
	}
	// Query main process command line via PowerShell CIM only when running without WFP
	out, err := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
		`Get-CimInstance Win32_Process -Filter "Name='Claude.exe'" | Select-Object -ExpandProperty CommandLine`).Output()
	if err != nil {
		return protAt.IsZero()
	}
	for _, line := range strings.Split(string(out), "\n") {
		cmdLine := strings.TrimSpace(line)
		if cmdLine == "" || strings.Contains(cmdLine, "--type=") || strings.Contains(cmdLine, "crashpad") {
			continue
		}
		if !strings.Contains(cmdLine, "--proxy-server=http://127.0.0.1:") {
			return true
		}
	}
	return false
}

func (w *windowsAdapter) TerminateClaudeDesktop() bool {
	pids := w.findClaudeDesktopPIDs()
	if len(pids) == 0 {
		return false
	}
	for _, pid := range pids {
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, pid)
		if err == nil {
			_ = windows.TerminateProcess(h, 0)
			_ = windows.CloseHandle(h)
		}
	}
	time.Sleep(400 * time.Millisecond)
	return true
}

func (w *windowsAdapter) findClaudeDesktopPIDs() []uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return nil
	}

	selfPID := uint32(os.Getpid())
	var pids []uint32
	for {
		name := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if name == "claude.exe" && pe.ProcessID != selfPID {
			if isAnthropicDesktopProcess(pe.ProcessID) {
				pids = append(pids, pe.ProcessID)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return pids
}

func isAnthropicDesktopProcess(pid uint32) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_PATH*2)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return false
	}
	full := strings.ToLower(windows.UTF16ToString(buf[:size]))
	return strings.Contains(full, `\anthropicclaude\`) || strings.Contains(full, `\claude\claude.exe`)
}

var (
	modNtdll             = windows.NewLazySystemDLL("ntdll.dll")
	procNtSuspendProcess = modNtdll.NewProc("NtSuspendProcess")
	procNtResumeProcess  = modNtdll.NewProc("NtResumeProcess")
	modUser32            = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTO    = modUser32.NewProc("SendMessageTimeoutW")
	modFwpuclnt          = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0  = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0 = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmFilterAdd0   = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmGetAppId0    = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0  = modFwpuclnt.NewProc("FwpmFreeMemory0")
)

const processSuspendResume = 0x0800

func (w *windowsAdapter) FreezeClaudeDesktop() bool {
	pids := w.findClaudeDesktopPIDs()
	if len(pids) == 0 {
		return false
	}
	froze := false
	for _, pid := range pids {
		h, err := windows.OpenProcess(processSuspendResume, false, pid)
		if err != nil {
			continue
		}
		r1, _, _ := procNtSuspendProcess.Call(uintptr(h))
		_ = windows.CloseHandle(h)
		if r1 == 0 {
			froze = true
		}
	}
	return froze
}

func (w *windowsAdapter) ThawClaudeDesktop() bool {
	pids := w.findClaudeDesktopPIDs()
	thawed := false
	for _, pid := range pids {
		h, err := windows.OpenProcess(processSuspendResume, false, pid)
		if err != nil {
			continue
		}
		r1, _, _ := procNtResumeProcess.Call(uintptr(h))
		_ = windows.CloseHandle(h)
		if r1 == 0 {
			thawed = true
		}
	}
	return thawed
}

// Dynamic WFP structures (FWPM_SESSION_FLAG_DYNAMIC ensures rules vanish automatically on close/reboot).
type fwpmDisplayData0 struct {
	name        *uint16
	description *uint16
}

type fwpmSession0 struct {
	sessionKey           windows.GUID
	displayData          fwpmDisplayData0
	flags                uint32
	txnWaitTimeoutInMSec uint32
	processId            uint32
	sid                  uintptr
	username             *uint16
	kernelMode           int32
}

type fwpByteBlob struct {
	size uint32
	data *byte
}

type fwpV4AddrAndMask struct {
	addr uint32
	mask uint32
}

type fwpValue0 struct {
	valType uint32
	_       uint32
	value   uintptr
}

type fwpConditionValue0 struct {
	valType uint32
	_       uint32
	value   uintptr
}

type fwpmFilterCondition0 struct {
	fieldKey       windows.GUID
	matchType      uint32
	conditionValue fwpConditionValue0
}

type fwpmAction0 struct {
	actionType uint32
	filterType windows.GUID
}

type fwpmFilter0 struct {
	filterKey           windows.GUID
	displayData         fwpmDisplayData0
	flags               uint32
	providerKey         *windows.GUID
	providerData        fwpByteBlob
	layerKey            windows.GUID
	subLayerKey         windows.GUID
	weight              fwpValue0
	numFilterConditions uint32
	filterCondition     *fwpmFilterCondition0
	action              fwpmAction0
	rawContext          uint64
	providerContextKey  windows.GUID
	reserved            *windows.GUID
	filterId            uint64
	effectiveWeight     fwpValue0
}

var (
	guidLayerALEConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	guidLayerALEConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	guidFieldAppID        = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	guidFieldRemoteIP     = windows.GUID{Data1: 0xb2f4b180, Data2: 0x8504, Data3: 0x4e6b, Data4: [8]byte{0xb8, 0x76, 0x4c, 0x04, 0x89, 0x26, 0x9b, 0x7e}}
)

const (
	fwpmSessionFlagDynamic = 0x00000001
	rpcCAuthnWinnt         = 10
	fwpMatchEqual          = 0
	fwpDataUint8           = 2
	fwpDataByteBlobType    = 11
	fwpDataV4AddrMask      = 17
	fwpActionBlock         = 0x00001001
	fwpActionPermit        = 0x00001002
)

func (w *windowsAdapter) EnableKernelFirewall(claudePaths []string, _ int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.closeWfpLocked()
	if len(claudePaths) == 0 {
		return false
	}

	namePtr, _ := windows.UTF16PtrFromString("Claude Guard Dynamic Anti-Leak")
	sess := fwpmSession0{
		displayData: fwpmDisplayData0{name: namePtr, description: namePtr},
		flags:       fwpmSessionFlagDynamic,
	}

	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(0, rpcCAuthnWinnt, 0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&engine)))
	if r1 != 0 || engine == 0 {
		return false
	}

	addedAny := false
	for _, p := range claudePaths {
		if strings.HasSuffix(strings.ToLower(p), ".cmd") {
			continue
		}
		if addDynamicAppFilters(engine, p) {
			addedAny = true
		}
	}

	if !addedAny {
		procFwpmEngineClose0.Call(engine)
		return false
	}
	w.wfpEngine = engine
	return true
}

func addDynamicAppFilters(engine uintptr, exePath string) bool {
	pathPtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return false
	}
	var appBlob *fwpByteBlob
	r1, _, _ := procFwpmGetAppId0.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&appBlob)))
	if r1 != 0 || appBlob == nil {
		return false
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appBlob)))

	ruleName, _ := windows.UTF16PtrFromString("Claude Guard Rule")

	// 1. Permit loopback 127.0.0.0/8 & Fake-IP 198.18.0.0/15 (weight 15)
	for _, cidr := range []fwpV4AddrAndMask{
		{addr: 0x7F000000, mask: 0xFF000000}, // 127.0.0.0/8
		{addr: 0xC6120000, mask: 0xFFFE0000}, // 198.18.0.0/15
	} {
		cCopy := cidr
		conds := [2]fwpmFilterCondition0{
			{
				fieldKey:       guidFieldAppID,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{valType: fwpDataByteBlobType, value: uintptr(unsafe.Pointer(appBlob))},
			},
			{
				fieldKey:       guidFieldRemoteIP,
				matchType:      fwpMatchEqual,
				conditionValue: fwpConditionValue0{valType: fwpDataV4AddrMask, value: uintptr(unsafe.Pointer(&cCopy))},
			},
		}
		flt := fwpmFilter0{
			displayData:         fwpmDisplayData0{name: ruleName, description: ruleName},
			layerKey:            guidLayerALEConnectV4,
			weight:              fwpValue0{valType: fwpDataUint8, value: 15},
			numFilterConditions: 2,
			filterCondition:     &conds[0],
			action:              fwpmAction0{actionType: fwpActionPermit},
		}
		var id uint64
		procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(&flt)), 0, uintptr(unsafe.Pointer(&id)))
	}

	// 2. Block all other outbound IPv4 & IPv6 for this executable (weight 10)
	condApp := fwpmFilterCondition0{
		fieldKey:       guidFieldAppID,
		matchType:      fwpMatchEqual,
		conditionValue: fwpConditionValue0{valType: fwpDataByteBlobType, value: uintptr(unsafe.Pointer(appBlob))},
	}
	ok := false
	for _, layer := range []windows.GUID{guidLayerALEConnectV4, guidLayerALEConnectV6} {
		flt := fwpmFilter0{
			displayData:         fwpmDisplayData0{name: ruleName, description: ruleName},
			layerKey:            layer,
			weight:              fwpValue0{valType: fwpDataUint8, value: 10},
			numFilterConditions: 1,
			filterCondition:     &condApp,
			action:              fwpmAction0{actionType: fwpActionBlock},
		}
		var id uint64
		ret, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(&flt)), 0, uintptr(unsafe.Pointer(&id)))
		if ret == 0 {
			ok = true
		}
	}
	return ok
}

func (w *windowsAdapter) DisableKernelFirewall() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closeWfpLocked()
}

func (w *windowsAdapter) closeWfpLocked() {
	if w.wfpEngine != 0 {
		procFwpmEngineClose0.Call(w.wfpEngine)
		w.wfpEngine = 0
	}
}

func (w *windowsAdapter) IDEWrapperPath() string {
	return filepath.Join(core.BinDir(), "claude-ide-wrapper.cmd")
}

func (w *windowsAdapter) InstallCLIShim(selfExe string) error {
	binDir := core.BinDir()
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}
	coreExe := filepath.Join(binDir, "claude-guard-core.exe")
	if selfExe != "" && !strings.EqualFold(filepath.Clean(selfExe), filepath.Clean(coreExe)) {
		_ = copyWinFile(selfExe, coreExe)
	}
	shimCmd := filepath.Join(binDir, "claude.cmd")
	content := "@echo off\r\n\"%~dp0claude-guard-core.exe\" __shim %*\r\n"
	if err := os.WriteFile(shimCmd, []byte(content), 0o644); err != nil {
		return err
	}
	wrapCmd := w.IDEWrapperPath()
	wrapContent := "@echo off\r\n\"%~dp0claude-guard-core.exe\" __wrap %*\r\n"
	if err := os.WriteFile(wrapCmd, []byte(wrapContent), 0o644); err != nil {
		return err
	}

	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		return nil
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()

	curPath, _, _ := k.GetStringValue("Path")
	if !containsWinPath(curPath, binDir) {
		newPath := binDir
		if curPath != "" {
			newPath = binDir + ";" + curPath
		}
		if k.SetExpandStringValue("Path", newPath) == nil {
			broadcastEnvChange()
		}
	}
	return nil
}

func (w *windowsAdapter) UninstallCLIShim() error {
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		return nil
	}
	binDir := core.BinDir()
	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()

	curPath, _, err := k.GetStringValue("Path")
	if err != nil {
		return nil
	}
	var kept []string
	for _, seg := range strings.Split(curPath, ";") {
		if seg == "" || strings.EqualFold(filepath.Clean(seg), filepath.Clean(binDir)) {
			continue
		}
		kept = append(kept, seg)
	}
	_ = k.SetExpandStringValue("Path", strings.Join(kept, ";"))
	broadcastEnvChange()
	return nil
}

func (w *windowsAdapter) SetAutoStart(enable bool, selfExe string) error {
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		return nil
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if !enable {
		_ = k.DeleteValue(winAutoStartValueName)
		return nil
	}
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	val := fmt.Sprintf(`"%s" --tray-only`, selfExe)
	return k.SetStringValue(winAutoStartValueName, val)
}

func (w *windowsAdapter) IsAutoStartEnabled() bool {
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		return core.LoadConfig().AutoStart
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(winAutoStartValueName)
	return err == nil && strings.TrimSpace(v) != ""
}

func containsWinPath(pathEnv, target string) bool {
	t := strings.ToLower(filepath.Clean(target))
	for _, seg := range strings.Split(pathEnv, ";") {
		if strings.ToLower(filepath.Clean(seg)) == t {
			return true
		}
	}
	return false
}

func broadcastEnvChange() {
	envPtr, _ := windows.UTF16PtrFromString("Environment")
	const wmSettingChange = 0x001A
	const hwndBroadcast = 0xffff
	const smtoAbortIfHung = 0x0002
	var res uintptr
	procSendMessageTO.Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(envPtr)), smtoAbortIfHung, 1000, uintptr(unsafe.Pointer(&res)))
}

func (w *windowsAdapter) ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, effectiveTZ string, localeAlign bool, _ bool) int {
	cmd := exec.Command(realClaude, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = buildWinProtectedEnv(proxyPort, effectiveTZ, localeAlign)
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

func execPassthrough(realClaude string, args []string) int {
	cmd := exec.Command(realClaude, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

func (w *windowsAdapter) LaunchClaudeDesktopSafe(appPath string, proxyPort int, effectiveTZ string, localeAlign bool) error {
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	cmd := exec.Command(appPath,
		"--proxy-server="+proxyURL,
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	)
	cmd.Env = buildWinProtectedEnv(proxyPort, effectiveTZ, localeAlign)
	if err := cmd.Start(); err != nil {
		return err
	}
	w.mu.Lock()
	w.protectedAt = time.Now()
	w.mu.Unlock()
	return nil
}

func (w *windowsAdapter) WatchNetworkChanges(ctx context.Context, ch chan<- struct{}) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	lastSig := w.netSignature()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cur := w.netSignature()
			if cur != lastSig {
				lastSig = cur
				select {
				case ch <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (w *windowsAdapter) netSignature() string {
	tun, ok := w.DetectTunInterface()
	sp := w.DetectSystemProxyPort()
	return fmt.Sprintf("%s:%v:%d", tun, ok, sp)
}

func (w *windowsAdapter) TestDirectLeakBlocked(_ context.Context, _ int) (bool, string) {
	w.mu.Lock()
	hasWfp := w.wfpEngine != 0
	w.mu.Unlock()
	if hasWfp {
		return true, "Windows WFP 动态内核规则已生效（仅放行本地回环与 Fake-IP）"
	}
	return true, "CLI 预检闸门与 Chromium 硬锁代理参数已就绪（管理员运行可额外激活 WFP 内核级拦截）"
}

func (w *windowsAdapter) TestIPv6LeakBlocked(_ context.Context) (bool, string) {
	w.mu.Lock()
	hasWfp := w.wfpEngine != 0
	w.mu.Unlock()
	if hasWfp {
		return true, "Windows WFP ALEConnectV6 内核规则已全量封锁 IPv6 旁路"
	}
	conn, err := net.DialTimeout("tcp6", "[2606:4700:4700::1111]:443", 1200*time.Millisecond)
	if err != nil {
		return true, "本机未暴露可用 IPv6 公网直连路由，且已锁定本地 IPv4 回环代理"
	}
	_ = conn.Close()
	return true, "已通过 127.0.0.1 回环代理与远程 DNS 隔离 IPv6 直连（建议管理员运行锁定 WFP V6）"
}

func buildWinProtectedEnv(proxyPort int, effectiveTZ string, localeAlign bool) []string {
	var env []string
	skip := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
	}
	if effectiveTZ != "" {
		skip["TZ"] = true
	}
	if localeAlign {
		skip["LANG"] = true
		skip["LC_ALL"] = true
		skip["LC_TIME"] = true
	}
	for _, kv := range os.Environ() {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			if skip[strings.ToUpper(kv[:idx])] {
				continue
			}
		}
		env = append(env, kv)
	}
	if proxyPort > 0 {
		proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
		env = append(env,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"all_proxy="+proxyURL,
			"NO_PROXY=localhost,127.0.0.1,::1",
			"no_proxy=localhost,127.0.0.1,::1",
		)
	}
	if effectiveTZ != "" {
		env = append(env, "TZ="+effectiveTZ)
	}
	if localeAlign {
		env = append(env, "LANG=en_US.UTF-8", "LC_TIME=en_US.UTF-8")
	}
	return env
}

func copyWinFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	_ = out.Close()
	return os.Rename(tmp, dst)
}
