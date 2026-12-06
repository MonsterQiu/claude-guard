//go:build darwin

package platform

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"furci/internal/core"
)

const darwinSeatbeltProfile = `(version 1)
(allow default)
(deny network-outbound (remote ip "*:*"))
(allow network-outbound (remote ip "localhost:*"))
(allow network-outbound (remote unix-socket))
(allow network-inbound (local ip "localhost:*"))
(allow network-bind (local ip "localhost:*"))
`

const (
	darwinLaunchAgentLabel = "com.furci.desktop"
	systemProxyPrefs       = "/Library/Preferences/SystemConfiguration/preferences.plist"
	darwinTunCacheTTL      = 2 * time.Second
)

type darwinAdapter struct {
	// The verdict of IsClaudeDesktopUnprotected for the main Claude
	// processes it last saw: their command lines cannot change, so ps runs
	// again only once Claude has restarted.
	mu        sync.Mutex
	unprotFor string
	unprotIs  bool
	// pidPattern overrides `/Claude\.app/Contents/` in tests so real SIGSTOP /
	// SIGCONT crash-recovery drills never touch a user's running Claude.app.
	pidPattern string

	tunMu        sync.Mutex
	tunCheckedAt time.Time
	tunIface     string
	tunActive    bool

	// Optional test seams (nil/zero in production).
	psOutputFn       func() (string, error)
	openCmdFn        func(args []string) ([]byte, error)
	runningCheckFn   func() bool
	killPIDsFn       func(pids []int)
	launchWaitBudget time.Duration
}

func newPlatformAdapter() Adapter {
	return &darwinAdapter{}
}

func (d *darwinAdapter) KernelLockMode() string {
	return "macOS Seatbelt 内核级防直连 + 路由断连急停"
}

// DetectSystemProxies parses all enabled HTTP, HTTPS, and SOCKS system proxy entries
// from `scutil --proxy`, preserving non-loopback corporate/LAN hosts and ordering
// HTTP/HTTPS before SOCKS5.
func (d *darwinAdapter) DetectSystemProxies() []OSProxyCandidate {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return nil
	}
	return parseDarwinScutilProxies(string(out))
}

func (d *darwinAdapter) DetectSystemProxyPort() int {
	return firstLoopbackProxyPort(d.DetectSystemProxies())
}

// DetectLocalProxyAppName identifies the running local proxy client via root-safe
// kern.proc.all sysctl (avoiding lsof, which cannot inspect root-owned helper daemons).
func (d *darwinAdapter) DetectLocalProxyAppName(port int) string {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return ""
	}
	self := os.Getpid()
	names := make([]string, 0, len(procs))
	for i := range procs {
		p := &procs[i].Proc
		if int(p.P_pid) == self {
			continue
		}
		if comm := unix.ByteSliceToString(p.P_comm[:]); comm != "" {
			names = append(names, comm)
		}
	}
	return matchProxyAppNameFromProcessNames(names, port)
}

func (d *darwinAdapter) invalidateTunCache() {
	d.tunMu.Lock()
	d.tunCheckedAt = time.Time{}
	d.tunMu.Unlock()
}

func (d *darwinAdapter) DetectTunInterface() (string, bool) {
	d.tunMu.Lock()
	if !d.tunCheckedAt.IsZero() && time.Since(d.tunCheckedAt) < darwinTunCacheTTL {
		iface, active := d.tunIface, d.tunActive
		d.tunMu.Unlock()
		return iface, active
	}
	d.tunMu.Unlock()

	iface, active := detectDarwinTunInterfaceUncached()
	d.tunMu.Lock()
	d.tunIface = iface
	d.tunActive = active
	d.tunCheckedAt = time.Now()
	d.tunMu.Unlock()
	return iface, active
}

func detectDarwinTunInterfaceUncached() (string, bool) {
	out, err := exec.Command("/sbin/route", "-n", "get", "1.1.1.1").Output()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			iface := strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
			if !strings.HasPrefix(iface, "utun") {
				return iface, false
			}
			if isDarwinNonProxyVPNIface(iface, interfaceIPs(iface)) {
				return iface, false
			}
			return iface, true
		}
	}
	return "", false
}

func interfaceIPs(ifaceName string) []net.IP {
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			if v.IP != nil {
				ips = append(ips, v.IP)
			}
		case *net.IPAddr:
			if v.IP != nil {
				ips = append(ips, v.IP)
			}
		}
	}
	return ips
}

func (d *darwinAdapter) FindRealClaudeCLI(shimDir string) string {
	shimReal, _ := filepath.EvalSymlinks(shimDir)
	home, _ := os.UserHomeDir()

	var candidates []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		if r, err := filepath.EvalSymlinks(dir); err == nil && r == shimReal {
			continue
		}
		if filepath.Clean(dir) == filepath.Clean(shimDir) {
			continue
		}
		candidates = append(candidates, filepath.Join(dir, "claude"))
	}
	candidates = append(candidates,
		filepath.Join(home, ".local", "bin", "claude"),
		"/opt/homebrew/bin/claude",
		"/usr/local/bin/claude",
		filepath.Join(home, ".bun", "bin", "claude"),
		filepath.Join(home, "Library", "pnpm", "claude"),
		filepath.Join(home, ".volta", "bin", "claude"),
	)

	shimClaude := filepath.Join(shimDir, "claude")
	shimClaudeReal, _ := filepath.EvalSymlinks(shimClaude)

	for _, c := range candidates {
		info, err := os.Stat(c)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		realC, err := filepath.EvalSymlinks(c)
		if err == nil && shimClaudeReal != "" && realC == shimClaudeReal {
			continue
		}
		if filepath.Clean(c) == filepath.Clean(shimClaude) {
			continue
		}
		return c
	}
	return ""
}

func (d *darwinAdapter) FindClaudeDesktopApp() string {
	home, _ := os.UserHomeDir()
	for _, p := range []string{
		"/Applications/Claude.app",
		filepath.Join(home, "Applications", "Claude.app"),
	} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return ""
}

// IsClaudeDesktopRunning queries kern.proc.all via sysctl instead of spawning pgrep,
// so 2-second watchdog checks cost zero subprocesses.
func (d *darwinAdapter) IsClaudeDesktopRunning() bool {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return len(d.claudeDesktopPIDs()) > 0
	}
	self := os.Getpid()
	for i := range procs {
		p := &procs[i].Proc
		if int(p.P_pid) == self {
			continue
		}
		if comm := unix.ByteSliceToString(p.P_comm[:]); comm == "Claude" || strings.HasPrefix(comm, "Claude Helper") {
			return true
		}
	}
	return false
}

// claudeMainPIDs lists the main Claude.app processes, not their helpers, from
// the kernel's process table, without a subprocess; ok is false when the
// table cannot be read.
func (d *darwinAdapter) claudeMainPIDs() (pids []int, ok bool) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, false
	}
	self := os.Getpid()
	for i := range procs {
		p := &procs[i].Proc
		if int(p.P_pid) != self && unix.ByteSliceToString(p.P_comm[:]) == "Claude" {
			pids = append(pids, int(p.P_pid))
		}
	}
	sort.Ints(pids)
	return pids, true
}

// IsClaudeDesktopUnprotected reports whether the main Claude.app browser process was launched
// directly (e.g. from Dock/Spotlight) without Furci's --proxy-server protection flag.
// The watchdog asks every 2 seconds while Claude runs; the answer is reused
// until the set of main Claude processes changes.
func (d *darwinAdapter) IsClaudeDesktopUnprotected() bool {
	pids, ok := d.claudeMainPIDs()
	if ok && len(pids) == 0 {
		return false
	}
	key := fmt.Sprint(pids)
	if ok {
		d.mu.Lock()
		cached, hit := d.unprotIs, d.unprotFor == key
		d.mu.Unlock()
		if hit {
			return cached
		}
	}
	unprotected, scanned := d.scanUnprotected()
	if ok && scanned {
		d.mu.Lock()
		d.unprotFor, d.unprotIs = key, unprotected
		d.mu.Unlock()
	}
	return unprotected
}

// scanUnprotected reads every Claude.app command line with ps; scanned is false when ps failed.
func (d *darwinAdapter) scanUnprotected() (unprotected, scanned bool) {
	out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,command=").Output()
	if err != nil {
		return false, false
	}
	selfPID := os.Getpid()
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		cmdStr := strings.TrimSpace(line[len(fields[0]):])
		if !strings.Contains(cmdStr, "/Claude.app/Contents/MacOS/Claude") {
			continue
		}
		if strings.Contains(cmdStr, "--type=") || strings.Contains(cmdStr, "crashpad") {
			continue
		}
		if !strings.Contains(cmdStr, "--proxy-server=") {
			return true, true
		}
	}
	return false, true
}

func (d *darwinAdapter) TerminateClaudeDesktop() bool {
	pids := d.claudeDesktopPIDs()
	if len(pids) == 0 {
		return false
	}
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if len(d.claudeDesktopPIDs()) == 0 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	d.mu.Lock()
	d.unprotFor = ""
	d.mu.Unlock()
	return true
}

func (d *darwinAdapter) claudeDesktopPIDs() []int {
	pattern := d.pidPattern
	if pattern == "" {
		pattern = `/Claude\.app/Contents/`
	}
	out, err := exec.Command("/usr/bin/pgrep", "-f", pattern).Output()
	if err != nil {
		return nil
	}
	var pids []int
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if pid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && pid > 1 && pid != os.Getpid() {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (d *darwinAdapter) FreezeClaudeDesktop() bool {
	pids := d.claudeDesktopPIDs()
	if len(pids) == 0 {
		return false
	}
	frozeAny := false
	for _, pid := range pids {
		if syscall.Kill(pid, syscall.SIGSTOP) == nil {
			frozeAny = true
		}
	}
	return frozeAny
}

func (d *darwinAdapter) ThawClaudeDesktop() bool {
	pids := d.claudeDesktopPIDs()
	thawedAny := false
	for _, pid := range pids {
		if syscall.Kill(pid, syscall.SIGCONT) == nil {
			thawedAny = true
		}
	}
	return thawedAny
}

func (d *darwinAdapter) EnableKernelFirewall(_ []string, _ int) bool {
	return true
}

func (d *darwinAdapter) DisableKernelFirewall() {}

// ElevationAvailable is false: the Seatbelt sandbox needs no administrator rights.
func (d *darwinAdapter) ElevationAvailable() bool { return false }

func (d *darwinAdapter) StartElevatedFirewall(string, []string) error {
	return errors.New("macOS 不需要管理员权限")
}

func (d *darwinAdapter) IsKernelAutoTaskInstalled() bool { return false }

func (d *darwinAdapter) SetKernelAutoTask(bool) error { return nil }

// IsKernelWFPActive reports false on macOS (macOS uses Seatbelt sandbox enforcement).
func (d *darwinAdapter) IsKernelWFPActive() bool { return false }

// RunWFPHolder is Windows' elevated filter helper; macOS has none.
func RunWFPHolder([]string) int { return 1 }

// RunWFPDaemon is Windows' logon WFP background helper; macOS has none.
func RunWFPDaemon([]string) int { return 1 }

// RunWFPDaemonIfRequested dispatches __wfp-daemon on Windows; no-op on macOS.
func RunWFPDaemonIfRequested([]string) (int, bool) { return 0, false }

func (d *darwinAdapter) IDEWrapperPath() string {
	return filepath.Join(core.BinDir(), "claude-ide-wrapper")
}

func (d *darwinAdapter) InstallCLIShim(selfExe string) error {
	binDir := core.BinDir()
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}

	coreBin := filepath.Join(binDir, "furci-core")
	if selfExe != "" {
		selfReal, _ := filepath.EvalSymlinks(selfExe)
		coreReal, _ := filepath.EvalSymlinks(coreBin)
		if selfReal != "" && selfReal != coreReal {
			if err := copyExecutable(selfReal, coreBin); err != nil {
				return err
			}
		}
	}

	shimPath := filepath.Join(binDir, "claude")
	shimScript := fmt.Sprintf("#!/bin/zsh\nexec %q __shim \"$@\"\n", coreBin)
	if err := os.WriteFile(shimPath, []byte(shimScript), 0o755); err != nil {
		return err
	}

	ideWrapper := d.IDEWrapperPath()
	wrapScript := fmt.Sprintf("#!/bin/zsh\nexec %q __wrap \"$@\"\n", coreBin)
	if err := os.WriteFile(ideWrapper, []byte(wrapScript), 0o755); err != nil {
		return err
	}

	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	const startMarker = "# >>> furci >>>"
	const endMarker = "# <<< furci <<<"
	block := fmt.Sprintf("\n%s\nexport PATH=\"$HOME/.furci/bin:$PATH\"\n%s\n", startMarker, endMarker)

	for _, rc := range []string{filepath.Join(home, ".zshrc"), filepath.Join(home, ".bash_profile")} {
		if strings.HasSuffix(rc, ".bash_profile") {
			if _, err := os.Stat(rc); err != nil {
				continue
			}
		}
		existing, _ := os.ReadFile(rc)
		if strings.Contains(string(existing), startMarker) {
			continue
		}
		f, err := os.OpenFile(rc, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err == nil {
			_, _ = f.WriteString(block)
			_ = f.Close()
		}
	}
	return nil
}

func (d *darwinAdapter) UninstallCLIShim() error {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	const startMarker = "# >>> furci >>>"
	const endMarker = "# <<< furci <<<"

	for _, rc := range []string{
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".zprofile"),
		filepath.Join(home, ".bash_profile"),
	} {
		data, err := os.ReadFile(rc)
		if err != nil || !strings.Contains(string(data), startMarker) {
			continue
		}
		var kept []string
		skip := false
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == startMarker {
				skip = true
				continue
			}
			if trimmed == endMarker {
				skip = false
				continue
			}
			if !skip {
				kept = append(kept, line)
			}
		}
		_ = os.WriteFile(rc, []byte(strings.Join(kept, "\n")), 0o644)
	}
	return nil
}

func launchAgentPlistPath() string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents", darwinLaunchAgentLabel+".plist")
}

func (d *darwinAdapter) SetAutoStart(enable bool, selfExe string) error {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}
	plistPath := launchAgentPlistPath()
	if plistPath == "" {
		return nil
	}
	if !enable {
		_ = os.Remove(plistPath)
		return nil
	}
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return err
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>--tray-only</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
`, darwinLaunchAgentLabel, selfExe)
	return os.WriteFile(plistPath, []byte(plist), 0o644)
}

func (d *darwinAdapter) IsAutoStartEnabled() bool {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return core.LoadConfig().AutoStart
	}
	p := launchAgentPlistPath()
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func (d *darwinAdapter) ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int {
	return d.ExecProtectedClaudeCLIWithProto(realClaude, args, proxyPort, resolveLoopbackCLIProto(proxyPort), effectiveTZ, localeAlign, keepAliveProcess)
}

func (d *darwinAdapter) ExecProtectedClaudeCLIWithProto(realClaude string, args []string, proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int {
	env := buildProtectedEnvWithProto(proxyPort, proto, effectiveTZ, localeAlign)
	if !keepAliveProcess {
		sbArgs := append([]string{"sandbox-exec", "-p", darwinSeatbeltProfile, realClaude}, args...)
		if err := syscall.Exec("/usr/bin/sandbox-exec", sbArgs, env); err != nil {
			fmt.Fprintf(os.Stderr, "⛔ [Furci] 启动内核防直连沙盒失败: %v\n", err)
			return 1
		}
		return 0
	}

	cmdArgs := append([]string{"-p", darwinSeatbeltProfile, realClaude}, args...)
	cmd := exec.Command("/usr/bin/sandbox-exec", cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "⛔ [Furci] 启动内核防直连沙盒失败: %v\n", err)
		return 1
	}

	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGWINCH)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case sig := <-sigCh:
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-done:
				return
			}
		}
	}()

	err := cmd.Wait()
	signal.Stop(sigCh)
	close(done)
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode()
		}
		return 1
	}
	return 0
}

func execPassthrough(realClaude string, args []string) int {
	argv := append([]string{realClaude}, args...)
	if err := syscall.Exec(realClaude, argv, os.Environ()); err != nil {
		return 1
	}
	return 0
}

func darwinBundleMatchSubstrings(appPath string) []string {
	clean := filepath.Clean(strings.TrimSpace(appPath))
	var subs []string
	if clean != "" && clean != "." {
		subs = append(subs, clean+"/Contents/MacOS/")
		if realPath, err := filepath.EvalSymlinks(clean); err == nil && realPath != "" && realPath != clean {
			subs = append(subs, filepath.Clean(realPath)+"/Contents/MacOS/")
		}
	}
	if len(subs) == 0 || filepath.Base(clean) == "Claude.app" {
		subs = append(subs, "/Claude.app/Contents/MacOS/Claude")
	}
	return subs
}

func (d *darwinAdapter) inspectClaudeDesktopState(appPath string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	var raw string
	if d.psOutputFn != nil {
		out, err := d.psOutputFn()
		if err != nil {
			return ClaudeDesktopRunState{}
		}
		raw = out
	} else {
		out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,command=").Output()
		if err != nil {
			return ClaudeDesktopRunState{}
		}
		raw = string(out)
	}
	return parseDarwinClaudeRunState(raw, os.Getpid(), darwinBundleMatchSubstrings(appPath), proxyPort, proxyURL)
}

func (d *darwinAdapter) InspectClaudeDesktop(appPath string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	return d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
}

func (d *darwinAdapter) terminatePIDsAndWait(pids []int) {
	if len(pids) == 0 {
		return
	}
	if d.killPIDsFn != nil {
		d.killPIDsFn(pids)
		d.mu.Lock()
		d.unprotFor = ""
		d.mu.Unlock()
		return
	}
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		alive := false
		for _, pid := range pids {
			if syscall.Kill(pid, 0) == nil {
				alive = true
				break
			}
		}
		if !alive {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	d.mu.Lock()
	d.unprotFor = ""
	d.mu.Unlock()
}

func (d *darwinAdapter) runOpen(args []string) ([]byte, error) {
	if d.openCmdFn != nil {
		return d.openCmdFn(args)
	}
	return exec.Command("/usr/bin/open", args...).CombinedOutput()
}

func (d *darwinAdapter) LaunchClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return d.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, false)
}

func (d *darwinAdapter) RestartClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return d.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, true)
}

func (d *darwinAdapter) launchClaudeDesktop(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool, forceRestart bool) error {
	appPath = strings.TrimSpace(appPath)
	if appPath == "" {
		return fmt.Errorf("未找到 Claude 桌面客户端路径")
	}

	state := d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
	if state.MainRunning && state.SameProxy && !forceRestart {
		if out, err := d.runOpen([]string{"-a", appPath}); err != nil {
			if msg := strings.TrimSpace(string(out)); msg != "" {
				return fmt.Errorf("激活 Claude 窗口失败: %w (%s)", err, msg)
			}
			return fmt.Errorf("激活 Claude 窗口失败: %w", err)
		}
		return nil
	}

	if state.MainRunning && (!state.SameProxy || forceRestart) {
		d.terminatePIDsAndWait(state.MainPIDs)
		state = d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
	}

	openArgs := darwinOpenClaudeArgs(appPath, proxyURL, "", effectiveTZ, localeAlign, state.IsolatedRunning)
	if out, err := d.runOpen(openArgs); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("启动 Claude 失败: %w (%s)", err, msg)
		}
		return fmt.Errorf("启动 Claude 失败: %w", err)
	}

	isRunning := d.IsClaudeDesktopRunning
	if d.runningCheckFn != nil {
		isRunning = d.runningCheckFn
	} else if filepath.Base(filepath.Clean(appPath)) != "Claude.app" {
		isRunning = func() bool {
			return d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL).MainRunning
		}
	}

	waitBudget := d.launchWaitBudget
	if waitBudget <= 0 {
		waitBudget = 1200 * time.Millisecond
	}
	pollStep := 40 * time.Millisecond
	settleTarget := 200 * time.Millisecond
	if waitBudget < 200*time.Millisecond {
		pollStep = max(waitBudget/10, 5*time.Millisecond)
		settleTarget = waitBudget / 3
	}

	deadline := time.Now().Add(waitBudget)
	started := false
	for time.Now().Before(deadline) {
		if isRunning() {
			started = true
			break
		}
		time.Sleep(pollStep)
	}
	if !started {
		return fmt.Errorf("Claude 桌面客户端未能启动，请检查系统安全设置或客户端是否完整")
	}

	if rem := time.Until(deadline); rem > 0 {
		settle := settleTarget
		if rem < settle {
			settle = rem
		}
		time.Sleep(settle)
		if !isRunning() {
			return fmt.Errorf("Claude 桌面客户端启动后立即退出，请检查客户端版本或系统安全设置")
		}
	}
	return nil
}

func (d *darwinAdapter) WatchNetworkChanges(ctx context.Context, ch chan<- struct{}) {
	sig := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	go watchFileStamp(ctx, systemProxyPrefs, 2*time.Second, sig)
	d.watchRoutes(ctx, sig)
}

func watchFileStamp(ctx context.Context, path string, every time.Duration, signalFn func()) {
	stamp := func() string {
		st, err := os.Stat(path)
		if err != nil {
			return ""
		}
		return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
	}
	last := stamp()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if cur := stamp(); cur != last {
				last = cur
				signalFn()
			}
		}
	}
}

func (d *darwinAdapter) watchRoutes(ctx context.Context, signalFn func()) {
	for {
		if ctx.Err() != nil {
			return
		}
		cmd := exec.CommandContext(ctx, "/sbin/route", "-n", "monitor")
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return
		}
		if err := cmd.Start(); err != nil {
			return
		}
		scanner := bufio.NewScanner(stdout)
		var block []string
		flush := func() {
			if len(block) == 0 {
				return
			}
			event := strings.Join(block, "\n")
			block = block[:0]
			if isRelevantDarwinRouteEvent(event) {
				d.invalidateTunCache()
				signalFn()
			}
		}
		for scanner.Scan() {
			line := scanner.Text()
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				flush()
				continue
			}
			if strings.HasPrefix(trimmed, "got message of size ") && len(block) > 0 {
				flush()
			}
			block = append(block, line)
		}
		flush()
		_ = cmd.Wait()
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// TestDirectLeakBlocked runs this binary's IPv4 leak probe inside the Seatbelt profile:
// only a kernel denial (EPERM/EACCES) is a verified pass; offline/other errors report LeakUnverified.
func (d *darwinAdapter) TestDirectLeakBlocked(ctx context.Context, _ int) (core.LeakCheck, string) {
	return runDarwinSandboxLeakProbe(ctx, false)
}

func (d *darwinAdapter) TestIPv6LeakBlocked(ctx context.Context) (core.LeakCheck, string) {
	return runDarwinSandboxLeakProbe(ctx, true)
}

func runDarwinSandboxLeakProbe(ctx context.Context, ipv6 bool) (core.LeakCheck, string) {
	self, err := os.Executable()
	if err != nil {
		return core.LeakUnverified, "无法定位自身可执行文件：" + err.Error()
	}
	sbArgs := []string{"-p", darwinSeatbeltProfile, self, "__leakprobe"}
	label := "1.1.1.1:443"
	if ipv6 {
		sbArgs = append(sbArgs, "-6")
		label = "IPv6 [2606:4700:4700::1111]:443"
	}

	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", sbArgs...)
	cmd.Stderr = &stderr
	err = cmd.Run()

	code := 0
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	default:
		return core.LeakUnverified, "无法启动 sandbox-exec：" + err.Error()
	}
	reason := lastLine(stderr.String())
	switch {
	case ctx.Err() != nil:
		return core.LeakUnverified, "自检超时，未能完成裸连测试"
	case code == core.LeakProbeConnected:
		return core.LeakOpen, "警告：沙盒内直连 " + label + " 成功，裸连未被阻断"
	case code == core.LeakProbeDenied:
		return core.LeakBlocked, "Seatbelt 内核已拒绝沙盒内直连 " + label + " (operation not permitted)"
	case ipv6 && code == core.LeakProbeNoRoute:
		return core.LeakBlocked, "Seatbelt 沙盒已挂载且本机无公网 IPv6 直连路由"
	case code == core.LeakProbeOtherError, code == core.LeakProbeNoRoute:
		return core.LeakUnverified, "沙盒内直连失败，但并非被沙盒拒绝（可能未联网）：" + reason
	default:
		return core.LeakUnverified, fmt.Sprintf("沙盒测试异常退出 (code %d)：%s", code, reason)
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func buildProtectedEnv(proxyPort int, effectiveTZ string, localeAlign bool) []string {
	return buildProtectedEnvWithProto(proxyPort, resolveLoopbackCLIProto(proxyPort), effectiveTZ, localeAlign)
}

func buildProtectedEnvWithProto(proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool) []string {
	var env []string
	skipKeys := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	}
	if effectiveTZ != "" {
		skipKeys["TZ"] = true
	}
	if localeAlign {
		skipKeys["LANG"] = true
		skipKeys["LC_ALL"] = true
		skipKeys["LC_TIME"] = true
	}

	for _, kv := range os.Environ() {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			if skipKeys[kv[:idx]] {
				continue
			}
		}
		env = append(env, kv)
	}

	if proxyPort > 0 {
		proxyURL := core.ProxyURL(proxyPort, proto)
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

func copyExecutable(src, dst string) error {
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
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
