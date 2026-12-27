//go:build windows

package platform

import (
	"context"
	"debug/pe"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"furci/internal/core"
)

const (
	winAutoStartValueName    = "Furci"
	winStartupApprovedRunKey = `Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run`
	winTunCacheTTL           = 2 * time.Second
	winPowerShellTimeout     = 4 * time.Second
	winClaudeCIMQuery        = `Get-CimInstance Win32_Process -Filter "Name='Claude.exe'" | ForEach-Object { "$($_.ProcessId)` + "`t" + `$($_.ParentProcessId)` + "`t" + `$($_.CommandLine)" }`
)

type windowsAdapter struct {
	mu            sync.Mutex
	wfpEngine     uintptr
	wfpMounted    wfpMount
	desiredMu     sync.Mutex // held while wfp_desired.json is written
	wfpRescanStop chan struct{}
	protectedAt   time.Time
	lastPort      int

	// The verdict of IsClaudeDesktopUnprotected for the Claude.exe
	// processes it last saw: where their command lines cannot be read
	// directly, that starts PowerShell, hundreds of milliseconds of CPU,
	// which the watchdog would otherwise pay every 2 seconds.
	unprotFor string
	unprotIs  bool

	// The elevated helper holding the WFP filters for an unelevated guard
	// (elevate_windows.go), and the event that tells it to stop.
	elevateMu  sync.Mutex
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

// FindRealClaudeCLI returns the claude the user installed, not Furci's shim for it: the program
// itself where the PATH only has a package manager's wrapper for it, see claudeBehind.
func (w *windowsAdapter) FindRealClaudeCLI(shimDir string) string {
	shimClean := strings.ToLower(filepath.Clean(shimDir))
	shimEval := ""
	if resolved, err := filepath.EvalSymlinks(shimDir); err == nil && resolved != "" {
		shimEval = strings.ToLower(filepath.Clean(resolved))
	}
	home, _ := os.UserHomeDir()
	appData := os.Getenv("APPDATA")
	localAppData := os.Getenv("LOCALAPPDATA")

	// Collect FileInfo handles for our own shims and running executable so 8.3 short
	// paths, NTFS junctions, symlinks, or hardlinks can never cause a recursive fork bomb.
	var selfInfos []os.FileInfo
	for _, selfPath := range []string{
		filepath.Join(shimDir, "claude.exe"),
		filepath.Join(core.BinDir(), "claude.exe"),
		filepath.Join(core.BinDir(), "furci.exe"),
	} {
		if fi, err := os.Stat(selfPath); err == nil && !fi.IsDir() {
			selfInfos = append(selfInfos, fi)
		}
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		if fi, err := os.Stat(exe); err == nil && !fi.IsDir() {
			selfInfos = append(selfInfos, fi)
		}
	}

	var candidates []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		cleanDir := strings.ToLower(filepath.Clean(dir))
		if cleanDir == shimClean || (shimEval != "" && cleanDir == shimEval) {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(dir); err == nil && resolved != "" {
			evalDir := strings.ToLower(filepath.Clean(resolved))
			if evalDir == shimClean || (shimEval != "" && evalDir == shimEval) {
				continue
			}
		}
		candidates = append(candidates,
			filepath.Join(dir, "claude.exe"),
			filepath.Join(dir, "claude.cmd"),
		)
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".local", "bin", "claude.exe"),
			filepath.Join(home, ".claude", "local", "claude.exe"),
		)
	}
	if localAppData != "" {
		candidates = append(candidates,
			filepath.Join(localAppData, "Programs", "claude", "claude.exe"),
		)
	}
	if appData != "" {
		candidates = append(candidates,
			filepath.Join(appData, "npm", "claude.cmd"),
		)
	}
	if localAppData != "" {
		candidates = append(candidates,
			filepath.Join(localAppData, "pnpm", "claude.cmd"),
		)
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".bun", "bin", "claude.exe"),
			filepath.Join(home, "scoop", "shims", "claude.exe"),
		)
	}

	usable := func(c string) bool {
		st, err := os.Stat(c)
		return err == nil && !st.IsDir() &&
			!slices.ContainsFunc(selfInfos, func(self os.FileInfo) bool { return os.SameFile(st, self) })
	}
	for _, c := range candidates {
		if !usable(c) {
			continue
		}
		if program := claudeBehind(c, readWinScript, isWinProgram); program != "" {
			if usable(program) {
				return program
			}
			continue // it leads back to Furci
		}
		return c
	}
	return ""
}

func discoverMSIXClaudeDesktopExePaths() []string {
	k, err := registry.OpenKey(
		registry.CURRENT_USER,
		`Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages`,
		registry.ENUMERATE_SUB_KEYS,
	)
	if err != nil {
		return nil
	}
	defer k.Close()

	names, err := k.ReadSubKeyNames(-1)
	if err != nil || len(names) == 0 {
		return nil
	}
	var out []string
	for _, name := range names {
		if !strings.HasPrefix(strings.ToLower(name), "claude_") {
			continue
		}
		sk, err := registry.OpenKey(k, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		root, _, err := sk.GetStringValue("PackageRootFolder")
		_ = sk.Close()
		root = strings.TrimSpace(root)
		if err != nil || root == "" {
			continue
		}
		out = append(out,
			filepath.Join(root, "app", "Claude.exe"),
			filepath.Join(root, "Claude.exe"),
		)
	}
	return out
}

func (w *windowsAdapter) discoverClaudeDesktopExePaths() []string {
	return collectAnthropicClaudeDesktopCandidatesWithMSIX(
		os.Getenv("LOCALAPPDATA"),
		os.Getenv("ProgramFiles"),
		w.findRunningClaudeDesktopExePaths(),
		discoverMSIXClaudeDesktopExePaths(),
	)
}

func runHiddenPowerShell(timeout time.Duration, script string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, powershellExePath(), "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.Output()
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

	table, _ := w.claudeProcessTable()
	st := parseWindowsClaudeRunState(table, os.Getpid(), nil, 0, "")
	if !st.MainRunning && !st.IsolatedRunning { // no command line could be read
		return protAt.IsZero() // not cached: it follows protectedAt
	}
	unprotected := st.Unprotected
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
	return w.terminatePIDsAndWait(intPIDs)
}

// TerminateMainClaudeDesktop stops only the main Claude Desktop process tree,
// preserving any running isolated (--user-data-dir) profile instances, and returns
// true only when all targeted main processes have actually exited.
func (w *windowsAdapter) TerminateMainClaudeDesktop(appPath string, proxyPort int, proxyURL string) bool {
	state := w.InspectClaudeDesktop(appPath, proxyPort, proxyURL)
	if !state.MainRunning {
		return false
	}
	var targetPIDs []int
	if !state.IsolatedRunning {
		for _, pid := range w.findClaudeDesktopPIDs() {
			targetPIDs = append(targetPIDs, int(pid))
		}
	} else {
		targetPIDs = state.MainTreePIDs
		if len(targetPIDs) == 0 {
			targetPIDs = state.MainPIDs
		}
	}
	if len(targetPIDs) == 0 {
		return false
	}
	exited := w.terminatePIDsAndWait(targetPIDs)
	post := w.InspectClaudeDesktop(appPath, proxyPort, proxyURL)
	return exited && !post.MainRunning
}

func (w *windowsAdapter) terminatePIDsAndWait(pids []int) bool {
	if len(pids) == 0 {
		return true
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
	alive := false
	deadline := time.Now().Add(1500 * time.Millisecond)
	for {
		alive = false
		for _, cur := range w.findClaudeDesktopPIDs() {
			if targets[cur] {
				alive = true
				break
			}
		}
		if !alive || !time.Now().Before(deadline) {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	w.mu.Lock()
	w.unprotFor = ""
	w.mu.Unlock()
	return !alive
}

func (w *windowsAdapter) InspectClaudeDesktop(_ string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	if table, err := w.claudeProcessTable(); err == nil {
		st := parseWindowsClaudeRunState(table, os.Getpid(), nil, proxyPort, proxyURL)
		if st.MainRunning || st.IsolatedRunning {
			return st
		}
	}
	verified := w.findClaudeDesktopPIDs()
	if len(verified) == 0 {
		return ClaudeDesktopRunState{}
	}

	// Fallback when no command line can be read: treat running Claude.exe processes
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

type winProcess struct {
	pid, parent uint32
}

// claudeDesktopProcesses lists the running processes of Claude Desktop, helpers included.
func claudeDesktopProcesses() []winProcess {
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
	var procs []winProcess
	for {
		name := strings.ToLower(windows.UTF16ToString(pe.ExeFile[:]))
		if name == "claude.exe" && pe.ProcessID != selfPID {
			if isAnthropicDesktopProcess(pe.ProcessID) {
				procs = append(procs, winProcess{pid: pe.ProcessID, parent: pe.ParentProcessID})
			}
		}
		if err := windows.Process32Next(snap, &pe); err != nil {
			break
		}
	}
	return procs
}

func (w *windowsAdapter) findClaudeDesktopPIDs() []uint32 {
	var pids []uint32
	for _, p := range claudeDesktopProcesses() {
		pids = append(pids, p.pid)
	}
	return pids
}

// claudeProcessTable returns the processes of Claude Desktop for parseWindowsClaudeRunState. Only
// if the command line of one cannot be read does it start PowerShell, which may take seconds.
func (w *windowsAdapter) claudeProcessTable() (string, error) {
	table, complete := readClaudeProcessTable()
	if complete {
		return table, nil
	}
	verified := make(map[int]bool)
	for _, pid := range w.findClaudeDesktopPIDs() {
		verified[int(pid)] = true
	}
	out, err := runHiddenPowerShell(winPowerShellTimeout, winClaudeCIMQuery)
	if err != nil {
		return "", err
	}
	var lines []string
	for line := range strings.Lines(string(out)) {
		pid, _, _ := strings.Cut(line, "\t")
		if n, err := strconv.Atoi(strings.TrimSpace(pid)); err == nil && verified[n] {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, ""), nil
}

// readClaudeProcessTable asks Windows itself, which takes no time worth mentioning, and reports
// whether it could read every command line.
func readClaudeProcessTable() (table string, complete bool) {
	var b strings.Builder
	for _, p := range claudeDesktopProcesses() {
		cmdline, err := processCommandLine(p.pid)
		if err != nil || strings.TrimSpace(cmdline) == "" {
			if _, running := processStart(int(p.pid)); !running {
				continue // it has ended meanwhile
			}
			return "", false
		}
		fmt.Fprintf(&b, "%d\t%d\t%s\n", p.pid, p.parent, strings.Join(strings.Fields(cmdline), " "))
	}
	return b.String(), true
}

func processCommandLine(pid uint32) (string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	size := uint32(4096)
	for {
		buf := make([]byte, size)
		var need uint32
		err := windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), size, &need)
		if err == nil {
			cmdline := (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
			runtime.KeepAlive(buf)
			return cmdline, nil
		}
		if need <= size || need > 1<<17 {
			return "", err
		}
		size = need
	}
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
	modNtdll                     = windows.NewLazySystemDLL("ntdll.dll")
	procNtSuspendProcess         = modNtdll.NewProc("NtSuspendProcess")
	procNtResumeProcess          = modNtdll.NewProc("NtResumeProcess")
	modUser32                    = windows.NewLazySystemDLL("user32.dll")
	procSendMessageTO            = modUser32.NewProc("SendMessageTimeoutW")
	procEnumWindows              = modUser32.NewProc("EnumWindows")
	procGetWindowThreadProcessId = modUser32.NewProc("GetWindowThreadProcessId")
	procIsWindowVisible          = modUser32.NewProc("IsWindowVisible")
	procIsIconic                 = modUser32.NewProc("IsIconic")
	procShowWindow               = modUser32.NewProc("ShowWindow")
	procSetForegroundWindow      = modUser32.NewProc("SetForegroundWindow")
	procGetWindowTextLength      = modUser32.NewProc("GetWindowTextLengthW")
	modFwpuclnt                  = windows.NewLazySystemDLL("fwpuclnt.dll")
	procFwpmEngineOpen0          = modFwpuclnt.NewProc("FwpmEngineOpen0")
	procFwpmEngineClose0         = modFwpuclnt.NewProc("FwpmEngineClose0")
	procFwpmSubLayerAdd0         = modFwpuclnt.NewProc("FwpmSubLayerAdd0")
	procFwpmFilterAdd0           = modFwpuclnt.NewProc("FwpmFilterAdd0")
	procFwpmGetAppId0            = modFwpuclnt.NewProc("FwpmGetAppIdFromFileName0")
	procFwpmFreeMemory0          = modFwpuclnt.NewProc("FwpmFreeMemory0")
)

const processSuspendResume = 0x0800

// FreezeClaudeDesktop suspends Claude Desktop, but not the isolated profile instances, which go
// online through relays of their own. It must not lose a moment: if it cannot tell them apart by
// what Windows says at once, it suspends all.
func (w *windowsAdapter) FreezeClaudeDesktop() bool {
	var pids []uint32
	table, complete := readClaudeProcessTable()
	if state := parseWindowsClaudeRunState(table, os.Getpid(), nil, 0, ""); complete && state.IsolatedRunning {
		for _, pid := range state.MainTreePIDs {
			pids = append(pids, uint32(pid))
		}
	} else {
		pids = w.findClaudeDesktopPIDs()
	}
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

type fwpmSubLayer0 struct {
	subLayerKey  windows.GUID
	displayData  fwpmDisplayData0
	flags        uint32
	providerKey  *windows.GUID
	providerData fwpByteBlob
	weight       uint16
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
	exePaths := presentWFPPaths(validWFPExePaths(merged), claudeExeExists)

	takeover := w.wfpTakeover()
	prev, hasPrev := LoadWFPDesiredState()
	versionChanged := takeover != "" && hasPrev && prev.BinaryVersion != "" && prev.BinaryVersion != takeover

	w.saveWFPDesired(WFPDesiredState{
		Enabled:       true,
		ClaudePaths:   exePaths,
		UninstallTask: false,
		BinaryVersion: takeover,
	})
	signalWFPDesiredEvent()

	w.mu.Lock()
	prevEngine := w.wfpEngine
	if engine, ok := openDynamicWFP(exePaths); ok {
		w.wfpEngine = engine
		w.wfpMounted = newWFPMount(exePaths, exePaths)
		if prevEngine != 0 {
			procFwpmEngineClose0.Call(prevEngine)
		}
		w.startInProcessWFPRescanLocked(exePaths)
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
	if prevEngine != 0 {
		w.mu.Unlock()
		return true
	}
	alive := w.helperAliveLocked()
	w.mu.Unlock()
	if alive {
		return true
	}
	// If a __wfp-daemon of an older Furci was running before auto-update, and not from the
	// staged copy, wait until it actually closes its kernel handles and exits (not merely
	// resets WFPActiveEventName).
	if versionChanged {
		waitForWFPDaemonExited(1000 * time.Millisecond)
		return false
	}
	// Unelevated, check whether the logon __wfp-daemon picked up wfp_desired.json
	// and holds the dynamic WFP filters on our behalf.
	if waitForWFPDaemonActive(250 * time.Millisecond) {
		return true
	}
	if w.IsKernelAutoTaskInstalled() {
		return restartWFPDaemonWithRetry()
	}
	return false
}

func (w *windowsAdapter) startInProcessWFPRescanLocked(basePaths []string) {
	if w.wfpRescanStop != nil {
		close(w.wfpRescanStop)
		w.wfpRescanStop = nil
	}
	stopCh := make(chan struct{})
	w.wfpRescanStop = stopCh
	seed := append([]string(nil), basePaths...)
	go func() {
		var desiredCache wfpDesiredCache
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				desired, hasDesired := desiredCache.Get()
				exePaths := resolveWFPEnforcePaths(seed, desired, hasDesired, w.discoverClaudePaths())
				present := presentWFPPaths(exePaths, claudeExeExists)
				if len(present) == 0 {
					continue
				}
				w.mu.Lock()
				if w.wfpRescanStop != stopCh || w.wfpEngine == 0 {
					w.mu.Unlock()
					return
				}
				if !w.wfpMounted.outdated(exePaths, present) {
					w.mu.Unlock()
					continue
				}
				// Open replacement WFP engine BEFORE closing the previous handle so
				// there is zero unprotected gap and a transient failure keeps the old filters live.
				prevEngine := w.wfpEngine
				if eng, ok := openDynamicWFP(present); ok {
					w.wfpEngine = eng
					w.wfpMounted = newWFPMount(exePaths, present)
					procFwpmEngineClose0.Call(prevEngine)
				}
				w.mu.Unlock()
			}
		}
	}()
}

// openDynamicWFP opens a dynamic WFP session, registers a fresh per-session dedicated
// high-priority sublayer (avoiding FWP_E_LIFETIME_MISMATCH across concurrent sessions),
// and adds the IPv4 + IPv6 anti-leak filters for each Claude executable.
func openDynamicWFP(claudePaths []string) (uintptr, bool) {
	if len(claudePaths) == 0 {
		return 0, false
	}
	subLayerKey, err := windows.GenerateGUID()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[furci/wfp] GenerateGUID failed: %v\n", err)
		return 0, false
	}
	namePtr, _ := windows.UTF16PtrFromString("Furci Dynamic Anti-Leak")
	sess := fwpmSession0{
		displayData: fwpmDisplayData0{name: namePtr, description: namePtr},
		flags:       fwpmSessionFlagDynamic,
	}

	var engine uintptr
	r1, _, _ := procFwpmEngineOpen0.Call(0, rpcCAuthnWinnt, 0, uintptr(unsafe.Pointer(&sess)), uintptr(unsafe.Pointer(&engine)))
	runtime.KeepAlive(&sess)
	runtime.KeepAlive(namePtr)
	if r1 != 0 || engine == 0 {
		return 0, false
	}

	subNamePtr, _ := windows.UTF16PtrFromString("Furci Anti-Leak Sublayer")
	subDescPtr, _ := windows.UTF16PtrFromString("Dedicated per-session Furci sublayer blocking non-loopback egress")
	subLayer := fwpmSubLayer0{
		subLayerKey: subLayerKey,
		displayData: fwpmDisplayData0{name: subNamePtr, description: subDescPtr},
		flags:       0,
		weight:      0xFFFF,
	}
	rSub, _, _ := procFwpmSubLayerAdd0.Call(engine, uintptr(unsafe.Pointer(&subLayer)), 0)
	runtime.KeepAlive(&subLayer)
	runtime.KeepAlive(subNamePtr)
	runtime.KeepAlive(subDescPtr)
	if rSub != 0 {
		fmt.Fprintf(os.Stderr, "[furci/wfp] FwpmSubLayerAdd0 failed: 0x%x\n", rSub)
		procFwpmEngineClose0.Call(engine)
		return 0, false
	}

	// Deduplicate valid target paths (excluding .cmd scripts) and require ALL of them
	// to mount cleanly before reporting WFP kernel lock active.
	validTargetPaths := make([]string, 0, len(claudePaths))
	seenTargets := make(map[string]bool, len(claudePaths))
	for _, p := range claudePaths {
		if strings.HasSuffix(strings.ToLower(p), ".cmd") {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(p))
		if key == "" || seenTargets[key] {
			continue
		}
		seenTargets[key] = true
		validTargetPaths = append(validTargetPaths, p)
	}
	if len(validTargetPaths) == 0 {
		procFwpmEngineClose0.Call(engine)
		return 0, false
	}

	addedAppIDs := 0
	for _, p := range validTargetPaths {
		if addDynamicAppFilters(engine, subLayerKey, p) {
			addedAppIDs++
		}
	}
	if addedAppIDs == 0 || addedAppIDs != len(validTargetPaths) {
		fmt.Fprintf(os.Stderr, "[furci/wfp] partial WFP filter mount (%d/%d targets succeeded); failing closed\n", addedAppIDs, len(validTargetPaths))
		procFwpmEngineClose0.Call(engine)
		return 0, false
	}
	return engine, true
}

// resolveAndVerifyWFPTargetPath opens exePath, resolves its final volume DOS path via
// GetFinalPathNameByHandle, and verifies that the resolved basename is still an allowed
// Claude executable (claude.exe / Update.exe / Updater.exe / Squirrel.exe) to block
// symlink/junction redirection onto arbitrary system binaries.
func resolveAndVerifyWFPTargetPath(exePath string) (string, bool) {
	namePtr, err := windows.UTF16PtrFromString(exePath)
	if err != nil {
		return "", false
	}
	h, err := windows.CreateFile(
		namePtr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return "", false
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_LONG_PATH)
	const volumeNameDOS = 0x0
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameDOS)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return "", false
	}
	finalRaw := strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`)
	cleanFinal, err := ValidateWindowsTaskExePath(finalRaw)
	if err != nil {
		return "", false
	}
	if !isAllowedWFPResolvedBasename(cleanFinal) {
		fmt.Fprintf(os.Stderr, "[furci/wfp] rejecting symlinked WFP target %s -> %s (disallowed basename)\n", exePath, cleanFinal)
		return "", false
	}
	return cleanFinal, true
}

func addDynamicAppFilters(engine uintptr, subLayerKey windows.GUID, exePath string) bool {
	verifiedPath, ok := resolveAndVerifyWFPTargetPath(exePath)
	if !ok {
		return false
	}
	pathPtr, err := windows.UTF16PtrFromString(verifiedPath)
	if err != nil {
		return false
	}
	var appBlob *fwpByteBlob
	r1, _, _ := procFwpmGetAppId0.Call(uintptr(unsafe.Pointer(pathPtr)), uintptr(unsafe.Pointer(&appBlob)))
	runtime.KeepAlive(pathPtr)
	if r1 != 0 || appBlob == nil {
		fmt.Fprintf(os.Stderr, "[furci/wfp] FwpmGetAppIdFromFileName0 failed (%s): 0x%x\n", verifiedPath, r1)
		return false
	}
	defer procFwpmFreeMemory0.Call(uintptr(unsafe.Pointer(&appBlob)))

	ruleName, _ := windows.UTF16PtrFromString("Furci Rule")

	addFilter := func(label string, flt *fwpmFilter0) bool {
		var id uint64
		ret, _, _ := procFwpmFilterAdd0.Call(engine, uintptr(unsafe.Pointer(flt)), 0, uintptr(unsafe.Pointer(&id)))
		runtime.KeepAlive(flt)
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
		subLayerKey:         subLayerKey,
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
			subLayerKey:         subLayerKey,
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
		subLayerKey:         subLayerKey,
		weight:              fwpValue0{valType: fwpDataUint8, value: wfpWeightLoopbackPermit},
		numFilterConditions: 2,
		filterCondition:     &v6PermitConds[0],
		action:              fwpmAction0{actionType: fwpActionPermit},
	}
	v6OK := false
	if addFilter("v6-loopback-permit", &v6Permit) {
		v6Block := fwpmFilter0{
			displayData:         fwpmDisplayData0{name: ruleName, description: ruleName},
			layerKey:            guidLayerALEConnectV6,
			subLayerKey:         subLayerKey,
			weight:              fwpValue0{valType: fwpDataUint8, value: wfpWeightCatchAllBlock},
			numFilterConditions: 1,
			filterCondition:     &condApp,
			action:              fwpmAction0{actionType: fwpActionBlock},
		}
		v6OK = addFilter("v6-catchall-block", &v6Block)
	}
	runtime.KeepAlive(&v6Loopback)
	runtime.KeepAlive(&v6PermitConds)
	runtime.KeepAlive(&condApp)
	runtime.KeepAlive(ruleName)

	return v4OK && v6OK
}

func (w *windowsAdapter) DisableKernelFirewall() {
	if prev, ok := LoadWFPDesiredState(); ok {
		if !prev.UninstallTask {
			prev.Enabled = false
			prev.BinaryVersion = w.wfpTakeover()
			w.saveWFPDesired(prev)
		}
	} else {
		w.saveWFPDesired(WFPDesiredState{
			Enabled:       false,
			BinaryVersion: w.wfpTakeover(),
		})
	}
	signalWFPDesiredEvent()

	w.mu.Lock()
	w.closeWfpLocked()
	w.stopHelperLocked()
	w.mu.Unlock()

	waitForWFPDaemonInactive(300 * time.Millisecond)
}

func (w *windowsAdapter) closeWfpLocked() {
	if w.wfpRescanStop != nil {
		close(w.wfpRescanStop)
		w.wfpRescanStop = nil
	}
	w.wfpMounted = wfpMount{}
	if w.wfpEngine != 0 {
		procFwpmEngineClose0.Call(w.wfpEngine)
		w.wfpEngine = 0
	}
}

func (w *windowsAdapter) IDEWrapperPath() string {
	return filepath.Join(core.BinDir(), "claude-ide-wrapper.exe")
}

func (w *windowsAdapter) InstallCLIShim(selfExe string) error {
	binDir := core.BinDir()
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}
	cleanupStaleOldBinaries(binDir)

	claudeExe := filepath.Join(binDir, "claude.exe")
	furciExe := filepath.Join(binDir, "furci.exe")
	wrapExe := w.IDEWrapperPath()

	if selfExe != "" {
		if err := installWinBinary(selfExe, claudeExe, true); err != nil {
			return err
		}
		if err := installWinHardlinkOrCopy(claudeExe, furciExe, true); err != nil {
			return err
		}
		// Install claude-ide-wrapper.exe as an independent copy (never hardlinked to
		// Furci.exe) so manual zip replacement of Furci.exe is not blocked while an IDE
		// holds claude-ide-wrapper.exe open.
		if err := installWinBinary(selfExe, wrapExe, false); err != nil {
			return err
		}
	}

	// Extensionless POSIX shim so Git Bash / MSYS2 resolves ~/.furci/bin/claude
	// ahead of any npm POSIX `claude` script without .cmd argument mangling.
	posixShim := filepath.Join(binDir, "claude")
	const posixContent = "#!/bin/sh\nexec \"$(dirname \"$0\")/claude.exe\" \"$@\"\n"
	if existing, err := os.ReadFile(posixShim); err != nil || string(existing) != posixContent {
		if err := os.WriteFile(posixShim, []byte(posixContent), 0o755); err != nil {
			return err
		}
	}

	// Remove stale claude.cmd so native claude.exe wins everywhere, and clean up
	// legacy furci-core.exe if unlocked.
	_ = os.Remove(filepath.Join(binDir, "claude.cmd"))
	_ = os.Remove(filepath.Join(binDir, "furci-core.exe"))

	// If a legacy claude-ide-wrapper.cmd already exists (from pre-v1.5.1 installs),
	// keep it as a thin delegating fallback to claude-ide-wrapper.exe until IDEs reload.
	legacyWrapCmd := filepath.Join(binDir, "claude-ide-wrapper.cmd")
	if st, err := os.Stat(legacyWrapCmd); err == nil && !st.IsDir() {
		const fallbackContent = "@echo off\r\n\"%~dp0claude-ide-wrapper.exe\" %*\r\n"
		_ = os.WriteFile(legacyWrapCmd, []byte(fallbackContent), 0o644)
	}

	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, `Environment`, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()

	curPath, _, err := k.GetStringValue("Path")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		// Never clobber an unreadable/unparseable user PATH value.
		return nil
	}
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
		if ak, aErr := registry.OpenKey(registry.CURRENT_USER, winStartupApprovedRunKey, registry.SET_VALUE); aErr == nil {
			_ = ak.DeleteValue(winAutoStartValueName)
			_ = ak.Close()
		}
		if !core.LoadConfig().KernelAutoTask && w.IsKernelAutoTaskInstalled() {
			_ = w.SetKernelAutoTask(false)
		}
		return nil
	}
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	val := fmt.Sprintf(`"%s" --tray-only`, selfExe)
	if err := k.SetStringValue(winAutoStartValueName, val); err != nil {
		return err
	}
	// Clear any Task Manager / Settings "StartupApproved" disabled override so
	// re-enabling auto-start actually takes effect at next logon.
	if ak, aErr := registry.OpenKey(registry.CURRENT_USER, winStartupApprovedRunKey, registry.QUERY_VALUE|registry.SET_VALUE); aErr == nil {
		if dErr := ak.DeleteValue(winAutoStartValueName); dErr != nil && !errors.Is(dErr, registry.ErrNotExist) {
			_ = ak.SetBinaryValue(winAutoStartValueName, []byte{0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
		}
		_ = ak.Close()
	}
	return nil
}

func (w *windowsAdapter) IsAutoStartEnabled() bool {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return core.LoadConfig().AutoStart
	}
	installed, switchedOff := autoStartState()
	return installed && !switchedOff
}

// AutoStartSwitchedOff reports whether the user switched Furci off among the startup apps in Task
// Manager or Settings. Windows records that beside Furci's own entry, which stays as it is.
func (w *windowsAdapter) AutoStartSwitchedOff() bool {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return false
	}
	installed, switchedOff := autoStartState()
	return installed && switchedOff
}

func autoStartState() (installed, switchedOff bool) {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE)
	if err != nil {
		return false, false
	}
	defer k.Close()
	v, _, err := k.GetStringValue(winAutoStartValueName)
	if err != nil || strings.TrimSpace(v) == "" {
		return false, false
	}
	if ak, aErr := registry.OpenKey(registry.CURRENT_USER, winStartupApprovedRunKey, registry.QUERY_VALUE); aErr == nil {
		raw, _, rErr := ak.GetBinaryValue(winAutoStartValueName)
		_ = ak.Close()
		switchedOff = rErr == nil && isStartupApprovedDisabled(raw)
	}
	return true, switchedOff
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
	cmd.Env = buildWinProtectedEnvWithProto(proxyPort, proto, effectiveTZ, localeAlign)
	return runInPlace(cmd)
}

// runInPlace runs Claude on this process's console and returns its exit code. Ctrl+C reaches every
// process on a console, and what it means is up to Claude, which may carry on: this process has to
// stay until Claude ends. Without it Claude would go on in the background of the shell's prompt,
// and without its relay if that is in this process.
func runInPlace(cmd *exec.Cmd) int {
	ignored := make(chan os.Signal, 1)
	signal.Notify(ignored, os.Interrupt) // on Windows signal.Ignore would not keep it from ending
	defer signal.Stop(ignored)

	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		fmt.Fprintf(os.Stderr, "⛔ [Furci] 启动 Claude Code 失败: %v\n", err)
		return 1
	}
	return 0
}

// ExecProtectedClaudeIDEWithProto launches the IDE-wrapped Claude binary with
// HideWindow=true so VS Code/Cursor/Windsurf/Antigravity never flash a black console window.
func (w *windowsAdapter) ExecProtectedClaudeIDEWithProto(realClaude string, args []string, proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool, _ bool) int {
	cmd := exec.Command(realClaude, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = buildWinProtectedEnvWithProto(proxyPort, proto, effectiveTZ, localeAlign)
	return runInPlace(cmd)
}

// ExecPassthroughClaudeIDE runs the IDE-wrapped Claude binary without proxy injection
// when protection is disabled, keeping HideWindow=true so IDEs never flash a console.
func (w *windowsAdapter) ExecPassthroughClaudeIDE(realClaude string, args []string) int {
	cmd := exec.Command(realClaude, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return runInPlace(cmd)
}

func execPassthrough(realClaude string, args []string) int {
	return runInPlace(exec.Command(realClaude, args...))
}

func (w *windowsAdapter) LaunchClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return w.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, false)
}

func (w *windowsAdapter) RestartClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return w.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, true)
}

var (
	enumWindowsMu    sync.Mutex
	enumWindowsOnce  sync.Once
	enumWindowsCB    uintptr
	enumWindowsPIDs  map[uint32]bool
	enumWindowsFound []uintptr
)

// windowsOfPIDs returns the windows of the processes that show, from front to back.
func windowsOfPIDs(pids []int) []uintptr {
	enumWindowsOnce.Do(func() {
		enumWindowsCB = windows.NewCallback(func(hwnd uintptr, _ uintptr) uintptr {
			var pid uint32
			procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
			if !enumWindowsPIDs[pid] {
				return 1
			}
			vis, _, _ := procIsWindowVisible.Call(hwnd)
			titled, _, _ := procGetWindowTextLength.Call(hwnd)
			if vis != 0 && titled != 0 {
				enumWindowsFound = append(enumWindowsFound, hwnd)
			}
			return 1
		})
	})

	enumWindowsMu.Lock()
	defer enumWindowsMu.Unlock()
	enumWindowsPIDs, enumWindowsFound = make(map[uint32]bool, len(pids)), nil
	for _, p := range pids {
		if p > 1 {
			enumWindowsPIDs[uint32(p)] = true
		}
	}
	if len(enumWindowsPIDs) > 0 {
		procEnumWindows.Call(enumWindowsCB, 0)
	}
	return enumWindowsFound
}

// focusWindowsForPIDs brings the window of one of the processes to the front, and reports whether
// that worked. Closed to the tray, Claude has none that shows.
func focusWindowsForPIDs(pids []int) bool {
	found := windowsOfPIDs(pids)
	if len(found) == 0 {
		return false
	}
	hwnd := found[0]
	const swRestore = 9
	if iconic, _, _ := procIsIconic.Call(hwnd); iconic != 0 {
		procShowWindow.Call(hwnd, swRestore)
	}
	ok, _, _ := procSetForegroundWindow.Call(hwnd)
	return ok != 0
}

func startAndCheckEarlyExit(cmd *exec.Cmd) error {
	if err := cmd.Start(); err != nil {
		return err
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()
	select {
	case err := <-waitCh:
		if err != nil {
			return fmt.Errorf("启动 Claude 桌面客户端失败: %w", err)
		}
	case <-time.After(400 * time.Millisecond):
		// Process is alive; background goroutine will reap its handle on exit.
	}
	return nil
}

func (w *windowsAdapter) launchClaudeDesktop(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool, forceRestart bool) error {
	appPath = strings.TrimSpace(appPath)
	if appPath == "" {
		return fmt.Errorf("未找到 Claude 桌面客户端路径")
	}

	state := w.InspectClaudeDesktop(appPath, proxyPort, proxyURL)
	if state.MainRunning && state.SameProxy && !forceRestart {
		pids := state.MainPIDs
		if len(pids) == 0 {
			pids = state.MainTreePIDs
		}
		if focusWindowsForPIDs(pids) {
			return nil
		}
		// Claude started a second time tells the one that runs to show its window, and exits.
	}
	if state.MainRunning && (!state.SameProxy || forceRestart) {
		var targetPIDs []int
		if !state.IsolatedRunning {
			for _, pid := range w.findClaudeDesktopPIDs() {
				targetPIDs = append(targetPIDs, int(pid))
			}
		} else {
			targetPIDs = state.MainTreePIDs
			if len(targetPIDs) == 0 {
				targetPIDs = state.MainPIDs
			}
		}
		exited := w.terminatePIDsAndWait(targetPIDs)
		post := w.InspectClaudeDesktop(appPath, proxyPort, proxyURL)
		if !exited || post.MainRunning {
			return fmt.Errorf("无法结束旧的 Claude 桌面进程（可能以管理员权限运行），已取消启动以避免未受保护实例残留")
		}
	}

	cmd := exec.Command(appPath, claudeDesktopChromiumArgs(proxyURL, "")...)
	cmd.Env = buildWinProtectedEnvForURL(proxyPort, proxyURL, effectiveTZ, localeAlign)
	if err := startAndCheckEarlyExit(cmd); err != nil {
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
		env = append(env, buildWinProxyEnvEntries(proxyURL)...)
	}
	if effectiveTZ != "" {
		env = append(env, "TZ="+effectiveTZ)
	}
	if localeAlign {
		env = append(env, "LANG=en_US.UTF-8", "LC_TIME=en_US.UTF-8")
	}
	return env
}

func cleanupStaleOldBinaries(binDir string) {
	entries, err := os.ReadDir(binDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if strings.HasPrefix(name, ".") && (strings.Contains(name, ".old-") || strings.HasPrefix(name, ".furci-bin-") || strings.Contains(name, ".link-")) {
			_ = os.Remove(filepath.Join(binDir, name))
		}
	}
}

func peSubsystemMatchesTarget(path string, target uint16, srcSigned bool) bool {
	info, err := inspectPEFile(path)
	if err != nil {
		return false
	}
	if info.Subsystem == target {
		return true
	}
	return srcSigned && info.Signed
}

func replaceWinBinaryAtomically(tmpPath, dst string) error {
	if err := os.Rename(tmpPath, dst); err == nil {
		return nil
	} else {
		// On Windows, replacing a currently running .exe fails with access/sharing
		// error, whereas moving the running .exe aside in the same directory succeeds.
		dir := filepath.Dir(dst)
		oldPath := filepath.Join(dir, fmt.Sprintf(".%s.old-%d-%d", filepath.Base(dst), os.Getpid(), time.Now().UnixNano()))
		if rErr := os.Rename(dst, oldPath); rErr == nil {
			if err2 := os.Rename(tmpPath, dst); err2 == nil {
				_ = os.Remove(oldPath)
				return nil
			}
			_ = os.Rename(oldPath, dst)
		}
		return err
	}
}

func installWinBinary(src, dst string, asConsole bool) error {
	if src == "" || dst == "" {
		return nil
	}
	if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
		return nil
	}
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}

	targetSubsys := uint16(pe.IMAGE_SUBSYSTEM_WINDOWS_GUI)
	if asConsole {
		targetSubsys = pe.IMAGE_SUBSYSTEM_WINDOWS_CUI
	}
	srcPE, srcPEErr := inspectPEFile(src)

	if dstInfo, err := os.Stat(dst); err == nil && !dstInfo.IsDir() {
		if dstInfo.Size() == srcInfo.Size() && dstInfo.ModTime().Equal(srcInfo.ModTime()) {
			if srcPEErr != nil || peSubsystemMatchesTarget(dst, targetSubsys, srcPE.Signed) {
				return nil
			}
		}
	}

	binDir := filepath.Dir(dst)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp, err := os.CreateTemp(binDir, ".furci-bin-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if srcPEErr == nil && !srcPE.Signed && srcPE.Subsystem != targetSubsys &&
		(srcPE.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI || srcPE.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_CUI) {
		var patch [6]byte
		patch[4] = byte(targetSubsys)
		patch[5] = byte(targetSubsys >> 8)
		if _, err := tmp.WriteAt(patch[:], srcPE.CheckSumOffset); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := tmp.Chmod(0o755); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chtimes(tmpPath, srcInfo.ModTime(), srcInfo.ModTime())
	if err := replaceWinBinaryAtomically(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func installWinHardlinkOrCopy(src, dst string, asConsole bool) error {
	if src == "" || dst == "" {
		return nil
	}
	if strings.EqualFold(filepath.Clean(src), filepath.Clean(dst)) {
		return nil
	}
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	targetSubsys := uint16(pe.IMAGE_SUBSYSTEM_WINDOWS_GUI)
	if asConsole {
		targetSubsys = pe.IMAGE_SUBSYSTEM_WINDOWS_CUI
	}
	srcPE, srcPEErr := inspectPEFile(src)
	if srcPEErr == nil && !srcPE.Signed && srcPE.Subsystem != targetSubsys {
		return installWinBinary(src, dst, asConsole)
	}
	if dstInfo, err := os.Stat(dst); err == nil && os.SameFile(srcInfo, dstInfo) {
		return nil
	}

	binDir := filepath.Dir(dst)
	tmpLink := filepath.Join(binDir, fmt.Sprintf(".%s.link-%d-%d", filepath.Base(dst), os.Getpid(), time.Now().UnixNano()))
	if err := os.Link(src, tmpLink); err == nil {
		if rErr := replaceWinBinaryAtomically(tmpLink, dst); rErr == nil {
			return nil
		}
		_ = os.Remove(tmpLink)
	}
	return installWinBinary(src, dst, asConsole)
}
