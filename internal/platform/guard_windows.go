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
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"furci/internal/core"
)

const (
	winAutoStartValueName = "Furci"
	winTunCacheTTL        = 2 * time.Second
)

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

	tunMu        sync.Mutex
	tunCheckedAt time.Time
	tunIface     string
	tunActive    bool
}

func newPlatformAdapter() Adapter {
	return &windowsAdapter{}
}

func (w *windowsAdapter) KernelLockMode() string {
	return "Windows 代理硬锁 + 网卡断连进程急停 (管理员模式自动启用 WFP 内核防火墙)"
}

// DetectSystemProxies reads WinINet ProxyEnable/ProxyServer from HKCU and returns
// ordered proxy candidates (http/https before socks5) preserving real non-loopback hosts.
func (w *windowsAdapter) DetectSystemProxies() []OSProxyCandidate {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Internet Settings`, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()

	enabled, _, err := k.GetIntegerValue("ProxyEnable")
	if err != nil || enabled != 1 {
		return nil
	}
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil || strings.TrimSpace(server) == "" {
		return nil
	}
	return parseWindowsProxyServer(server)
}

func (w *windowsAdapter) DetectSystemProxyPort() int {
	return firstLoopbackProxyPort(w.DetectSystemProxies())
}

// DetectLocalProxyAppName identifies the running local proxy client via Win32
// CreateToolhelp32Snapshot (zero administrator privileges, zero PowerShell spawn).
func (w *windowsAdapter) DetectLocalProxyAppName(port int) string {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(snap)

	var pe windows.ProcessEntry32
	pe.Size = uint32(unsafe.Sizeof(pe))
	if err := windows.Process32First(snap, &pe); err != nil {
		return ""
	}

	selfPID := uint32(os.Getpid())
	var names []string
	for {
		if pe.ProcessID != selfPID {
			if exe := strings.TrimSpace(windows.UTF16ToString(pe.ExeFile[:])); exe != "" {
				names = append(names, exe)
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return matchProxyAppNameFromProcessNames(names, port)
}

func (w *windowsAdapter) invalidateTunCache() {
	w.tunMu.Lock()
	w.tunCheckedAt = time.Time{}
	w.tunMu.Unlock()
}

// DetectTunInterface reports the adapter that carries the default route to 1.1.1.1
// and whether it is a proxy TUN, ignoring system tunnels and non-proxy VPNs.
func (w *windowsAdapter) DetectTunInterface() (string, bool) {
	w.tunMu.Lock()
	if !w.tunCheckedAt.IsZero() && time.Since(w.tunCheckedAt) < winTunCacheTTL {
		iface, active := w.tunIface, w.tunActive
		w.tunMu.Unlock()
		return iface, active
	}
	w.tunMu.Unlock()

	iface, active := detectWindowsTunInterfaceUncached()
	w.tunMu.Lock()
	w.tunIface = iface
	w.tunActive = active
	w.tunCheckedAt = time.Now()
	w.tunMu.Unlock()
	return iface, active
}

func detectWindowsTunInterfaceUncached() (string, bool) {
	if name, desc, ok := defaultRouteAdapter(); ok {
		return name, looksLikeTun(name, desc)
	}
	if name, ok := findActiveTunAdapterFallback(); ok {
		return name, true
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

func findActiveTunAdapterFallback() (string, bool) {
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
			return "", false
		}
		for a := first; a != nil; a = a.Next {
			if a.OperStatus != windows.IfOperStatusUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK || a.FirstUnicastAddress == nil {
				continue
			}
			name := windows.UTF16PtrToString(a.FriendlyName)
			desc := windows.UTF16PtrToString(a.Description)
			if looksLikeTun(name, desc) {
				return name, true
			}
		}
		return "", false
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
	return looksLikeWindowsTun(name, desc)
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

func (w *windowsAdapter) discoverClaudeDesktopExePaths() []string {
	return collectAnthropicClaudeDesktopCandidates(
		os.Getenv("LOCALAPPDATA"),
		os.Getenv("ProgramFiles"),
		w.findRunningClaudeDesktopExePaths(),
	)
}

func (w *windowsAdapter) FindClaudeDesktopApp() string {
	paths := w.discoverClaudeDesktopExePaths()
	if len(paths) > 0 {
		return paths[0]
	}
	return ""
}

func (w *windowsAdapter) IsClaudeDesktopRunning() bool {
	return len(w.findClaudeDesktopPIDs()) > 0
}

func (w *windowsAdapter) IsClaudeDesktopUnprotected() bool {
	// Always check running Claude.exe command lines for --proxy-server= even when WFP
	// is active so bare-launched Claude Desktop is detected and taken over cleanly.
	w.mu.Lock()
	protAt := w.protectedAt
	w.mu.Unlock()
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

func (w *windowsAdapter) findRunningClaudeDesktopExePaths() []string {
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
	var paths []string
	seen := make(map[string]bool)
	for {
		name := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if name == "claude.exe" && pe.ProcessID != selfPID {
			if full := queryProcessImagePath(pe.ProcessID); full != "" && isAnthropicDesktopImagePath(full) {
				key := strings.ToLower(full)
				if !seen[key] {
					seen[key] = true
					paths = append(paths, full)
				}
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return paths
}

func queryProcessImagePath(pid uint32) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_PATH*2)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return strings.TrimSpace(windows.UTF16ToString(buf[:size]))
}

func isAnthropicDesktopProcess(pid uint32) bool {
	full := queryProcessImagePath(pid)
	return full != "" && isAnthropicDesktopImagePath(full)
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

type fwpV6AddrAndMask struct {
	addr         [16]byte
	prefixLength uint8
}

// Compile-time layout assertions against Windows SDK fwptypes.h.
var (
	_ [8]byte  = [unsafe.Sizeof(fwpV4AddrAndMask{})]byte{}
	_ [17]byte = [unsafe.Sizeof(fwpV6AddrAndMask{})]byte{}
)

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
	// Anonymous union { UINT64 rawContext; GUID providerContextKey; } (16 bytes, 8-byte aligned).
	providerContext [2]uint64
	reserved        *windows.GUID
	filterId        uint64
	effectiveWeight fwpValue0
}

var (
	guidLayerALEConnectV4 = windows.GUID{Data1: 0xc38d57d1, Data2: 0x05a7, Data3: 0x4c33, Data4: [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
	guidLayerALEConnectV6 = windows.GUID{Data1: 0x4a72393b, Data2: 0x319f, Data3: 0x44bc, Data4: [8]byte{0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}
	guidFieldAppID        = windows.GUID{Data1: 0xd78e1e87, Data2: 0x8644, Data3: 0x4ea5, Data4: [8]byte{0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
	// FWPM_CONDITION_IP_REMOTE_ADDRESS ({b235ae9a-1d64-49b8-a44c-5ff3d9095045}) from Windows SDK fwpmu.h.
	guidFieldRemoteIP = windows.GUID{Data1: 0xb235ae9a, Data2: 0x1d64, Data3: 0x49b8, Data4: [8]byte{0xa4, 0x4c, 0x5f, 0xf3, 0xd9, 0x09, 0x50, 0x45}}
)

const (
	fwpmSessionFlagDynamic = 0x00000001
	rpcCAuthnWinnt         = 10
	fwpMatchEqual          = 0
	// Official FWP_DATA_TYPE enum values from Windows SDK fwptypes.h.
	fwpDataUint8        = 1
	fwpDataByteBlobType = 12
	fwpDataV4AddrMask   = 0x100
	fwpDataV6AddrMask   = 0x101
	fwpActionBlock      = 0x00001001
	fwpActionPermit     = 0x00001002
)

func (w *windowsAdapter) EnableKernelFirewall(claudePaths []string, _ int) bool {
	merged := append([]string{}, claudePaths...)
	merged = append(merged, w.discoverClaudePaths()...)
	exePaths := validWFPExePaths(merged)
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
		fmt.Fprintf(os.Stderr, "[furci/wfp] FwpmGetAppIdFromFileName0 failed (%s): 0x%x\n", exePath, r1)
		return false
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appBlob)))

	ruleName, _ := windows.UTF16PtrFromString("Furci Rule")

	addFilter := func(label string, flt *fwpmFilter0) bool {
		var id uint64
		ret, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(flt)), 0, uintptr(unsafe.Pointer(&id)))
		if ret != 0 {
			fmt.Fprintf(os.Stderr, "[furci/wfp] FwpmFilterAdd0 failed (%s, %s): 0x%x\n", label, exePath, ret)
			return false
		}
		return true
	}

	condApp := fwpmFilterCondition0{
		fieldKey:       guidFieldAppID,
		matchType:      fwpMatchEqual,
		conditionValue: fwpConditionValue0{valType: fwpDataByteBlobType, value: uintptr(unsafe.Pointer(appBlob))},
	}

	// IPv4: permit ONLY 127.0.0.0/8 loopback (weight 12) before catch-all block (weight 10).
	// 198.18.0.0/15 (Fake-IP) is intentionally excluded so TUN Fake-IP cannot bypass Furci's gateway.
	v4Loopback := fwpV4AddrAndMask{addr: 0x7F000000, mask: 0xFF000000} // 127.0.0.0/8
	v4PermitConds := [2]fwpmFilterCondition0{
		condApp,
		{
			fieldKey:       guidFieldRemoteIP,
			matchType:      fwpMatchEqual,
			conditionValue: fwpConditionValue0{valType: fwpDataV4AddrMask, value: uintptr(unsafe.Pointer(&v4Loopback))},
		},
	}
	v4Permit := fwpmFilter0{
		displayData:         fwpmDisplayData0{name: ruleName, description: ruleName},
		layerKey:            guidLayerALEConnectV4,
		weight:              fwpValue0{valType: fwpDataUint8, value: wfpWeightLoopbackPermit},
		numFilterConditions: 2,
		filterCondition:     &v4PermitConds[0],
		action:              fwpmAction0{actionType: fwpActionPermit},
	}
	v4OK := false
	if addFilter("v4-loopback-permit", &v4Permit) {
		v4Block := fwpmFilter0{
			displayData:         fwpmDisplayData0{name: ruleName, description: ruleName},
			layerKey:            guidLayerALEConnectV4,
			weight:              fwpValue0{valType: fwpDataUint8, value: wfpWeightCatchAllBlock},
			numFilterConditions: 1,
			filterCondition:     &condApp,
			action:              fwpmAction0{actionType: fwpActionBlock},
		}
		v4OK = addFilter("v4-catchall-block", &v4Block)
	}
	runtime.KeepAlive(&v4Loopback)
	runtime.KeepAlive(&v4PermitConds)

	// IPv6: permit ::1/128 loopback (weight 12) BEFORE catch-all IPv6 block (weight 10)
	// so local IPv6 OAuth/MCP callbacks work while all public IPv6 egress is blocked.
	v6Loopback := fwpV6AddrAndMask{
		addr:         [16]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1},
		prefixLength: 128,
	}
	v6PermitConds := [2]fwpmFilterCondition0{
		condApp,
		{
			fieldKey:       guidFieldRemoteIP,
			matchType:      fwpMatchEqual,
			conditionValue: fwpConditionValue0{valType: fwpDataV6AddrMask, value: uintptr(unsafe.Pointer(&v6Loopback))},
		},
	}
	v6Permit := fwpmFilter0{
		displayData:         fwpmDisplayData0{name: ruleName, description: ruleName},
		layerKey:            guidLayerALEConnectV6,
		weight:              fwpValue0{valType: fwpDataUint8, value: wfpWeightLoopbackPermit},
		numFilterConditions: 2,
		filterCondition:     &v6PermitConds[0],
		action:              fwpmAction0{actionType: fwpActionPermit},
	}
	if addFilter("v6-loopback-permit", &v6Permit) {
		v6Block := fwpmFilter0{
			displayData:         fwpmDisplayData0{name: ruleName, description: ruleName},
			layerKey:            guidLayerALEConnectV6,
			weight:              fwpValue0{valType: fwpDataUint8, value: wfpWeightCatchAllBlock},
			numFilterConditions: 1,
			filterCondition:     &condApp,
			action:              fwpmAction0{actionType: fwpActionBlock},
		}
		_ = addFilter("v6-catchall-block", &v6Block)
	}
	runtime.KeepAlive(&v6Loopback)
	runtime.KeepAlive(&v6PermitConds)
	runtime.KeepAlive(&condApp)
	runtime.KeepAlive(ruleName)

	return v4OK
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

func (w *windowsAdapter) ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int {
	return w.ExecProtectedClaudeCLIWithProto(realClaude, args, proxyPort, resolveLoopbackCLIProto(proxyPort), effectiveTZ, localeAlign, keepAliveProcess)
}

func (w *windowsAdapter) ExecProtectedClaudeCLIWithProto(realClaude string, args []string, proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool, _ bool) int {
	cmd := exec.Command(realClaude, args...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = buildWinProtectedEnvWithProto(proxyPort, proto, effectiveTZ, localeAlign)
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
	cmd.Env = buildWinProtectedEnvForURL(proxyPort, proxyURL, effectiveTZ, localeAlign)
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
		w.invalidateTunCache()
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

// IsWFPActive reports whether dynamic WFP filters are active in-process, held by the
// single-session elevated helper, or enforced by the logon __wfp-daemon (observed via
// the read-only Local\FurciWFPActive kernel event without calling FwpmFilterEnum0).
func (w *windowsAdapter) IsWFPActive() bool {
	w.mu.Lock()
	active := w.wfpEngine != 0 || w.helperAliveLocked()
	w.mu.Unlock()
	if active {
		return true
	}
	return isWFPDaemonActive()
}

// IsKernelWFPActive exposes Windows WFP kernel enforcement status for self-test reporting.
func (w *windowsAdapter) IsKernelWFPActive() bool {
	return w.IsWFPActive()
}

// TestDirectLeakBlocked reports whether dynamic WFP IPv4 rules are active without calling
// FwpmFilterEnum0 from the unelevated GUI (which would return ACCESS_DENIED).
func (w *windowsAdapter) TestDirectLeakBlocked(_ context.Context, _ int) (core.LeakCheck, string) {
	if w.IsKernelWFPActive() {
		return core.LeakUnverified, "Windows WFP 内核防火墙已生效（仅放行 127.0.0.0/8 本地回环，已封锁外部 IPv4 直连与 Fake-IP 旁路）"
	}
	return core.LeakUnverified, "未启用 WFP 内核拦截，仅依靠代理参数与启动预检，无法验证裸连阻断（以管理员身份运行可启用 WFP）"
}

func (w *windowsAdapter) TestIPv6LeakBlocked(_ context.Context) (core.LeakCheck, string) {
	if w.IsKernelWFPActive() {
		return core.LeakUnverified, "Windows WFP ALEConnectV6 内核防火墙已生效（仅放行 ::1 本地回环，已封锁公网 IPv6 直连）"
	}
	return core.LeakUnverified, "未启用 WFP 内核拦截（以管理员身份运行可激活 ALEConnectV6 内核级封锁）"
}

func buildWinProtectedEnv(proxyPort int, effectiveTZ string, localeAlign bool) []string {
	return buildWinProtectedEnvWithProto(proxyPort, resolveLoopbackCLIProto(proxyPort), effectiveTZ, localeAlign)
}

func buildWinProtectedEnvWithProto(proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool) []string {
	proxyURL := ""
	if proxyPort > 0 {
		proxyURL = core.ProxyURL(proxyPort, proto)
	}
	return buildWinProtectedEnvForURL(proxyPort, proxyURL, effectiveTZ, localeAlign)
}

func buildWinProtectedEnvForURL(proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) []string {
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
	proxyURL = strings.TrimSpace(proxyURL)
	if proxyURL == "" && proxyPort > 0 {
		proxyURL = core.ProxyURL(proxyPort, resolveLoopbackCLIProto(proxyPort))
	}
	if proxyURL != "" {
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
