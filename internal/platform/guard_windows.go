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
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"furci/internal/core"
)

const winAutoStartValueName = "Furci"

type windowsAdapter struct {
	mu          sync.Mutex
	wfpEngine   uintptr
	protectedAt time.Time
	lastPort    int

	// The verdict of IsClaudeDesktopUnprotected for the Claude.exe
	// processes it last saw: reading their command lines starts PowerShell,
	// hundreds of milliseconds of CPU, which the watchdog would otherwise
	// pay every 2 seconds while Claude runs.
	unprotFor string
	unprotIs  bool

	// The elevated helper holding the WFP filters for an unelevated guard
	// (elevate_windows.go), and the event that tells it to stop.
	helper     windows.Handle
	helperStop windows.Handle

	selfExe string

	taskMu        sync.Mutex
	taskCheckedAt time.Time
	taskInstalled bool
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

// DetectTunInterface reports the adapter that carries the default route to 1.1.1.1
// and whether it is a proxy TUN, ignoring system tunnels such as Teredo / ISATAP / 6to4.
func (w *windowsAdapter) DetectTunInterface() (string, bool) {
	if name, desc, ok := defaultRouteAdapter(); ok {
		return name, looksLikeTun(name, desc)
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return "", false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || !looksLikeTun(iface.Name, "") {
			continue
		}
		if addrs, _ := iface.Addrs(); len(addrs) > 0 {
			return iface.Name, true
		}
	}
	return "", false
}

func defaultRouteAdapter() (name, desc string, ok bool) {
	var index uint32
	if err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: [4]byte{1, 1, 1, 1}}, &index); err != nil {
		return "", "", false
	}
	size := uint32(16 << 10)
	for attempt := 0; attempt < 3; attempt++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		flags := uint32(windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER)
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW {
			continue
		}
		if err != nil {
			return "", "", false
		}
		for a := first; a != nil; a = a.Next {
			if a.IfIndex == index {
				return windows.UTF16PtrToString(a.FriendlyName), windows.UTF16PtrToString(a.Description), true
			}
		}
		return "", "", false
	}
	return "", "", false
}

func looksLikeTun(name, desc string) bool {
	s := strings.ToLower(name + " " + desc)
	for _, system := range []string{"teredo", "isatap", "6to4", "ip-https", "loopback", "pseudo-interface"} {
		if strings.Contains(s, system) {
			return false
		}
	}
	for _, kw := range []string{"wintun", "mihomo", "clash", "sing-box", "singbox", "meta", "surge", "tun"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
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

func (w *windowsAdapter) IsClaudeDesktopUnprotected() bool {
	w.mu.Lock()
	hasWfp := w.wfpEngine != 0 || w.helperAliveLocked()
	protAt := w.protectedAt
	w.mu.Unlock()
	if hasWfp {
		return false
	}
	pids := w.findClaudeDesktopPIDs()
	if len(pids) == 0 {
		return false
	}
	slices.Sort(pids)
	key := fmt.Sprint(pids)
	w.mu.Lock()
	cached, hit := w.unprotIs, w.unprotFor == key
	w.mu.Unlock()
	if hit {
		return cached
	}

	out, err := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command",
		`Get-CimInstance Win32_Process -Filter "Name='Claude.exe'" | Select-Object -ExpandProperty CommandLine`).Output()
	if err != nil {
		return protAt.IsZero() // not cached: it follows protectedAt
	}
	unprotected := false
	for _, line := range strings.Split(string(out), "\n") {
		cmdLine := strings.TrimSpace(line)
		if cmdLine == "" || strings.Contains(cmdLine, "--type=") || strings.Contains(cmdLine, "crashpad") {
			continue
		}
		if !strings.Contains(cmdLine, "--proxy-server=") {
			unprotected = true
			break
		}
	}
	w.mu.Lock()
	w.unprotFor, w.unprotIs = key, unprotected
	w.mu.Unlock()
	return unprotected
}

func (w *windowsAdapter) TerminateClaudeDesktop() bool {
	pids := w.findClaudeDesktopPIDs()
	if len(pids) == 0 {
		return false
	}
	intPIDs := make([]int, 0, len(pids))
	for _, pid := range pids {
		intPIDs = append(intPIDs, int(pid))
	}
	w.terminatePIDsAndWait(intPIDs)
	return true
}

func (w *windowsAdapter) terminatePIDsAndWait(pids []int) {
	if len(pids) == 0 {
		return
	}
	targets := make(map[uint32]bool, len(pids))
	for _, pid := range pids {
		if pid <= 1 {
			continue
		}
		u := uint32(pid)
		targets[u] = true
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, u)
		if err == nil {
			_ = windows.TerminateProcess(h, 0)
			_ = windows.CloseHandle(h)
		}
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		alive := false
		for _, cur := range w.findClaudeDesktopPIDs() {
			if targets[cur] {
				alive = true
				break
			}
		}
		if !alive {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	w.mu.Lock()
	w.unprotFor = ""
	w.mu.Unlock()
}

func (w *windowsAdapter) InspectClaudeDesktop(_ string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	verified := w.findClaudeDesktopPIDs()
	if len(verified) == 0 {
		return ClaudeDesktopRunState{}
	}
	verifiedSet := make(map[int]bool, len(verified))
	for _, pid := range verified {
		verifiedSet[int(pid)] = true
	}

	psCmd := "Get-CimInstance Win32_Process -Filter \"Name='Claude.exe'\" | ForEach-Object { \"$($_.ProcessId)`t$($_.ParentProcessId)`t$($_.CommandLine)\" }"
	out, err := exec.Command("powershell.exe", "-NoProfile", "-WindowStyle", "Hidden", "-Command", psCmd).Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		st := parseWindowsClaudeRunState(string(out), os.Getpid(), verifiedSet, proxyPort, proxyURL)
		if st.MainRunning || st.IsolatedRunning {
			return st
		}
	}

	// Fallback when PowerShell CIM query is restricted: treat running Claude.exe processes
	// conservatively using the last Furci launch record so we never falsely report not-running.
	allPIDs := make([]int, 0, len(verified))
	for _, pid := range verified {
		allPIDs = append(allPIDs, int(pid))
	}
	slices.Sort(allPIDs)
	w.mu.Lock()
	protAt := w.protectedAt
	lastPort := w.lastPort
	w.mu.Unlock()

	st := ClaudeDesktopRunState{
		MainRunning:  true,
		MainPIDs:     allPIDs,
		MainTreePIDs: append([]int(nil), allPIDs...),
	}
	if protAt.IsZero() {
		st.Unprotected = true
	} else if lastPort > 0 && lastPort == proxyPort {
		st.SameProxy = true
	} else if lastPort > 0 {
		st.CurrentProxy = fmt.Sprintf("http://127.0.0.1:%d", lastPort)
	}
	return st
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
	exePaths := validWFPExePaths(claudePaths)
	_ = SaveWFPDesiredState(WFPDesiredState{
		Enabled:       true,
		ClaudePaths:   exePaths,
		UninstallTask: false,
	})
	signalWFPDesiredEvent()

	w.mu.Lock()
	w.closeWfpLocked()
	if engine, ok := openDynamicWFP(exePaths); ok {
		w.wfpEngine = engine
		selfExe := w.selfExe
		w.mu.Unlock()
		// When already elevated and AutoStart / KernelAutoTask is enabled, ensure
		// the logon task is registered with zero extra UAC prompts.
		if cfg := core.LoadConfig(); (cfg.AutoStart || cfg.KernelAutoTask) && os.Getenv("FURCI_SKIP_RC") != "1" && !w.IsKernelAutoTaskInstalled() {
			if exe := resolveWindowsSelfExe(selfExe); exe != "" {
				if uid := currentWindowsUserPrincipal(); uid != "" {
					if installWFPScheduledTask(exe, uid) == nil {
						w.invalidateTaskCache()
					}
				}
			}
		}
		return true
	}
	alive := w.helperAliveLocked()
	w.mu.Unlock()
	if alive {
		return true
	}
	// Unelevated, check whether the logon __wfp-daemon picked up wfp_desired.json
	// and holds the dynamic WFP filters on our behalf.
	return waitForWFPDaemonActive(250 * time.Millisecond)
}

// openDynamicWFP opens a dynamic WFP session and adds the anti-leak filters
// for each Claude executable; they last as long as the returned engine
// handle, which needs administrator rights to open.
func openDynamicWFP(claudePaths []string) (uintptr, bool) {
	if len(claudePaths) == 0 {
		return 0, false
	}
	namePtr, _ := windows.UTF16PtrFromString("Furci Dynamic Anti-Leak")
	sess := fwpmSession0{
		displayData: fwpmDisplayData0{name: namePtr, description: namePtr},
		flags:       fwpmSessionFlagDynamic,
	}

	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(0, rpcCAuthnWinnt, 0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&engine)))
	if r1 != 0 || engine == 0 {
		return 0, false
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
		return 0, false
	}
	return engine, true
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

	ruleName, _ := windows.UTF16PtrFromString("Furci Rule")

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
	if prev, ok := LoadWFPDesiredState(); ok && !prev.UninstallTask {
		prev.Enabled = core.LoadConfig().Enabled
		_ = SaveWFPDesiredState(prev)
	}
	signalWFPDesiredEvent()

	w.mu.Lock()
	w.closeWfpLocked()
	w.stopHelperLocked()
	w.mu.Unlock()

	if !core.LoadConfig().Enabled {
		waitForWFPDaemonInactive(200 * time.Millisecond)
	}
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
	coreExe := filepath.Join(binDir, "furci-core.exe")
	if selfExe != "" && !strings.EqualFold(filepath.Clean(selfExe), filepath.Clean(coreExe)) {
		_ = copyWinFile(selfExe, coreExe)
	}
	shimCmd := filepath.Join(binDir, "claude.cmd")
	content := "@echo off\r\n\"%~dp0furci-core.exe\" __shim %*\r\n"
	if err := os.WriteFile(shimCmd, []byte(content), 0o644); err != nil {
		return err
	}
	wrapCmd := w.IDEWrapperPath()
	wrapContent := "@echo off\r\n\"%~dp0furci-core.exe\" __wrap %*\r\n"
	if err := os.WriteFile(wrapCmd, []byte(wrapContent), 0o644); err != nil {
		return err
	}

	if os.Getenv("FURCI_SKIP_RC") == "1" {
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
	if os.Getenv("FURCI_SKIP_RC") == "1" {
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
	if selfExe != "" {
		w.setSelfExe(selfExe)
	}
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()

	if !enable {
		_ = k.DeleteValue(winAutoStartValueName)
		if !core.LoadConfig().KernelAutoTask && w.IsKernelAutoTaskInstalled() {
			_ = w.SetKernelAutoTask(false)
		}
		return nil
	}
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	val := fmt.Sprintf(`"%s" --tray-only`, selfExe)
	return k.SetStringValue(winAutoStartValueName, val)
}

func (w *windowsAdapter) IsAutoStartEnabled() bool {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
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

func (w *windowsAdapter) LaunchClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return w.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, false)
}

func (w *windowsAdapter) RestartClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return w.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, true)
}

func (w *windowsAdapter) launchClaudeDesktop(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool, forceRestart bool) error {
	state := w.InspectClaudeDesktop(appPath, proxyPort, proxyURL)
	if state.MainRunning && (!state.SameProxy || forceRestart) {
		if !state.IsolatedRunning {
			w.TerminateClaudeDesktop()
		} else {
			pids := state.MainTreePIDs
			if len(pids) == 0 {
				pids = state.MainPIDs
			}
			w.terminatePIDsAndWait(pids)
		}
	}

	cmd := exec.Command(appPath, claudeDesktopChromiumArgs(proxyURL, "")...)
	cmd.Env = buildWinProtectedEnv(proxyPort, effectiveTZ, localeAlign)
	if err := cmd.Start(); err != nil {
		return err
	}
	w.mu.Lock()
	w.protectedAt = time.Now()
	w.lastPort = proxyPort
	w.unprotFor = ""
	w.mu.Unlock()
	return nil
}

// WatchNetworkChanges subscribes to route/interface notifications (iphlpapi) and
// WinINet proxy registry notifications without polling, falling back to polling only on error.
func (w *windowsAdapter) WatchNetworkChanges(ctx context.Context, ch chan<- struct{}) {
	signalFn := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	unregister, err := registerNetChangeNotifications(signalFn)
	if err != nil {
		w.pollNetworkChanges(ctx, signalFn)
		return
	}
	defer unregister()
	go watchProxyRegistry(ctx, signalFn)
	<-ctx.Done()
}

func (w *windowsAdapter) pollNetworkChanges(ctx context.Context, signalFn func()) {
	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()

	lastSig := w.netSignature()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if cur := w.netSignature(); cur != lastSig {
				lastSig = cur
				signalFn()
			}
		}
	}
}

var (
	netNotifyMu      sync.Mutex
	netNotifyTargets = map[int]func(){}
	netNotifyNextID  int
	netNotifyOnce    sync.Once
	netNotifyCB      uintptr
)

func registerNetChangeNotifications(signalFn func()) (func(), error) {
	netNotifyOnce.Do(func() {
		netNotifyCB = windows.NewCallback(func(_, _, _ uintptr) uintptr {
			netNotifyMu.Lock()
			targets := make([]func(), 0, len(netNotifyTargets))
			for _, fn := range netNotifyTargets {
				targets = append(targets, fn)
			}
			netNotifyMu.Unlock()
			for _, fn := range targets {
				fn()
			}
			return 0
		})
	})

	netNotifyMu.Lock()
	id := netNotifyNextID
	netNotifyNextID++
	netNotifyTargets[id] = signalFn
	netNotifyMu.Unlock()
	remove := func() {
		netNotifyMu.Lock()
		delete(netNotifyTargets, id)
		netNotifyMu.Unlock()
	}

	var routeHandle, ifaceHandle windows.Handle
	if err := windows.NotifyRouteChange2(windows.AF_UNSPEC, netNotifyCB, nil, false, &routeHandle); err != nil {
		remove()
		return nil, err
	}
	if err := windows.NotifyIpInterfaceChange(windows.AF_UNSPEC, netNotifyCB, nil, false, &ifaceHandle); err != nil {
		_ = windows.CancelMibChangeNotify2(routeHandle)
		remove()
		return nil, err
	}
	return func() {
		_ = windows.CancelMibChangeNotify2(routeHandle)
		_ = windows.CancelMibChangeNotify2(ifaceHandle)
		remove()
	}, nil
}

func watchProxyRegistry(ctx context.Context, signalFn func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.NOTIFY|registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	ev, err := windows.CreateEvent(nil, 0, 0, nil)
	if err != nil {
		return
	}
	defer windows.CloseHandle(ev)

	const filter = windows.REG_NOTIFY_CHANGE_LAST_SET | windows.REG_NOTIFY_THREAD_AGNOSTIC
	for ctx.Err() == nil {
		if err := windows.RegNotifyChangeKeyValue(windows.Handle(k), false, filter, ev, true); err != nil {
			return
		}
		for {
			r, err := windows.WaitForSingleObject(ev, 1000)
			if ctx.Err() != nil || err != nil {
				return
			}
			if r == windows.WAIT_OBJECT_0 {
				signalFn()
				break
			}
		}
	}
}

func (w *windowsAdapter) netSignature() string {
	tun, ok := w.DetectTunInterface()
	sp := w.DetectSystemProxyPort()
	return fmt.Sprintf("%s:%v:%d", tun, ok, sp)
}

// TestDirectLeakBlocked honestly reports that WFP rules are scoped to Claude's executables
// so this process cannot run a traffic-level drill under them.
func (w *windowsAdapter) TestDirectLeakBlocked(_ context.Context, _ int) (core.LeakCheck, string) {
	w.mu.Lock()
	hasWfp := w.wfpEngine != 0 || w.helperAliveLocked()
	w.mu.Unlock()
	if !hasWfp && isWFPDaemonActive() {
		hasWfp = true
	}
	if hasWfp {
		return core.LeakUnverified, "WFP 内核规则已加载（仅放行本地回环与 Fake-IP），Windows 上无法在本进程做流量级验证"
	}
	return core.LeakUnverified, "未启用 WFP 内核拦截，仅依靠代理参数与启动预检，无法验证裸连阻断（以管理员身份运行可启用 WFP）"
}

func (w *windowsAdapter) TestIPv6LeakBlocked(_ context.Context) (core.LeakCheck, string) {
	w.mu.Lock()
	hasWfp := w.wfpEngine != 0 || w.helperAliveLocked()
	w.mu.Unlock()
	if !hasWfp && isWFPDaemonActive() {
		hasWfp = true
	}
	if hasWfp {
		return core.LeakUnverified, "WFP ALEConnectV6 内核规则已加载（全量封锁 Claude IPv6 出站），Windows 上无法在本进程做流量级验证"
	}
	return core.LeakUnverified, "未启用 WFP 内核拦截（以管理员身份运行可激活 ALEConnectV6 内核级封锁）"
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
