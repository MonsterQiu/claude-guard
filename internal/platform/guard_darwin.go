//go:build darwin

package platform

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"claude-guard-desktop/internal/core"
)

const darwinSeatbeltProfile = `(version 1)
(allow default)
(deny network-outbound (remote ip "*:*"))
(allow network-outbound (remote ip "localhost:*"))
(allow network-outbound (remote unix-socket))
(allow network-inbound (local ip "localhost:*"))
(allow network-bind (local ip "localhost:*"))
`

type darwinAdapter struct{}

func newPlatformAdapter() Adapter {
	return &darwinAdapter{}
}

func (d *darwinAdapter) KernelLockMode() string {
	return "macOS Seatbelt 内核级防直连 + 路由断连急停"
}

func (d *darwinAdapter) DetectSystemProxyPort() int {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return 0
	}
	var httpEn, httpsEn bool
	var httpPort, httpsPort int
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		switch k {
		case "HTTPEnable":
			httpEn = v == "1"
		case "HTTPSEnable":
			httpsEn = v == "1"
		case "HTTPPort":
			httpPort, _ = strconv.Atoi(v)
		case "HTTPSPort":
			httpsPort, _ = strconv.Atoi(v)
		}
	}
	if httpsEn && httpsPort > 0 {
		return httpsPort
	}
	if httpEn && httpPort > 0 {
		return httpPort
	}
	return 0
}

func (d *darwinAdapter) DetectTunInterface() (string, bool) {
	out, err := exec.Command("/sbin/route", "-n", "get", "1.1.1.1").Output()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			iface := strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
			return iface, strings.HasPrefix(iface, "utun")
		}
	}
	return "", false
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

// IsClaudeDesktopRunning asks the kernel for the process table (sysctl
// kern.proc.all) instead of spawning pgrep, as the watchdog asks every 2s.
// Claude Desktop's processes are "Claude" and "Claude Helper (…)"; Claude
// Guard's own is "Claude Guard". pgrep stays for freeze/thaw, which also need
// the crash reporter and other children found by path.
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

func (d *darwinAdapter) claudeDesktopPIDs() []int {
	out, err := exec.Command("/usr/bin/pgrep", "-f", `/Applications/Claude\.app/Contents/`).Output()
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

func (d *darwinAdapter) InstallCLIShim(selfExe string) error {
	binDir := core.BinDir()
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		return err
	}

	coreBin := filepath.Join(binDir, "claude-guard-core")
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

	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		return nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	const startMarker = "# >>> claude-guard >>>"
	const endMarker = "# <<< claude-guard <<<"
	block := fmt.Sprintf("\n%s\nexport PATH=\"$HOME/.claude-guard/bin:$PATH\"\n%s\n", startMarker, endMarker)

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
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	const startMarker = "# >>> claude-guard >>>"
	const endMarker = "# <<< claude-guard <<<"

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

func (d *darwinAdapter) ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, safeTZ string) int {
	env := buildProtectedEnv(proxyPort, safeTZ)
	sbArgs := append([]string{"sandbox-exec", "-p", darwinSeatbeltProfile, realClaude}, args...)
	if err := syscall.Exec("/usr/bin/sandbox-exec", sbArgs, env); err != nil {
		fmt.Fprintf(os.Stderr, "⛔ [Claude Guard] 启动内核防直连沙盒失败: %v\n", err)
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

func (d *darwinAdapter) LaunchClaudeDesktopSafe(appPath string, _ int, proxyURL string, safeTZ string) error {
	if safeTZ == "" {
		safeTZ = "Asia/Singapore"
	}
	cmd := exec.Command("/usr/bin/open",
		"-a", appPath,
		"--env", "HTTP_PROXY="+proxyURL,
		"--env", "HTTPS_PROXY="+proxyURL,
		"--env", "ALL_PROXY="+proxyURL,
		"--env", "NO_PROXY=localhost,127.0.0.1,::1",
		"--env", "TZ="+safeTZ,
		"--args",
		"--proxy-server="+proxyURL,
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	)
	return cmd.Run()
}

// systemProxyPrefs is where SCPreferences (System Settings, networksetup and
// proxy clients) persist the system proxy; its modification time changes
// whenever the system proxy is switched, which route monitor does not report.
const systemProxyPrefs = "/Library/Preferences/SystemConfiguration/preferences.plist"

func (d *darwinAdapter) WatchNetworkChanges(ctx context.Context, ch chan<- struct{}) {
	signal := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	go watchFileStamp(ctx, systemProxyPrefs, 2*time.Second, signal)
	d.watchRoutes(ctx, signal)
}

// watchFileStamp signals when path's modification time or size changes (a stat, no subprocess).
func watchFileStamp(ctx context.Context, path string, every time.Duration, signal func()) {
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
				signal()
			}
		}
	}
}

// watchRoutes streams `route -n monitor`, one long-lived process, and signals
// on every routing message; the watchdog debounces the bursts.
func (d *darwinAdapter) watchRoutes(ctx context.Context, signal func()) {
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
		for scanner.Scan() {
			signal()
		}
		_ = cmd.Wait()
		select { // do not spin if route monitor keeps exiting
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// TestDirectLeakBlocked runs this binary's leak probe inside the same Seatbelt
// profile as the protected claude CLI and reads how its direct dial ended:
// only a kernel denial (EPERM) is a pass; any other failure is unverified.
func (d *darwinAdapter) TestDirectLeakBlocked(ctx context.Context, _ int) (core.LeakCheck, string) {
	self, err := os.Executable()
	if err != nil {
		return core.LeakUnverified, "无法定位自身可执行文件：" + err.Error()
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile, self, "__leakprobe")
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
		return core.LeakOpen, "警告：沙盒内直连 1.1.1.1:443 成功，裸连未被阻断"
	case code == core.LeakProbeDenied:
		return core.LeakBlocked, "Seatbelt 内核拒绝了沙盒内的直连 1.1.1.1:443 (operation not permitted)"
	case code == core.LeakProbeOtherError:
		return core.LeakUnverified, "沙盒内直连失败，但并非被沙盒拒绝（可能未联网）：" + reason
	default:
		return core.LeakUnverified, fmt.Sprintf("沙盒测试异常退出 (code %d)：%s", code, reason)
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func buildProtectedEnv(proxyPort int, safeTZ string) []string {
	var env []string
	skipKeys := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	}
	needSafeTZ := isMainlandDarwinTZ()
	if needSafeTZ {
		skipKeys["TZ"] = true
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
	if needSafeTZ {
		if safeTZ == "" {
			safeTZ = "Asia/Singapore"
		}
		env = append(env, "TZ="+safeTZ)
	}
	return env
}

func isMainlandDarwinTZ() bool {
	target, err := os.Readlink("/etc/localtime")
	if err != nil {
		return false
	}
	for _, m := range []string{"Asia/Shanghai", "Asia/Chongqing", "Asia/Harbin", "Asia/Urumqi", "PRC"} {
		if strings.HasSuffix(target, m) {
			return true
		}
	}
	return false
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
