//go:build darwin

package platform

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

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

const darwinLaunchAgentLabel = "com.claudeguard.desktop"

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
	if httpsEn && httpsPort > 0 && !core.IsGuardRelayPort(httpsPort) {
		return httpsPort
	}
	if httpEn && httpPort > 0 && !core.IsGuardRelayPort(httpPort) {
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

func (d *darwinAdapter) IsClaudeDesktopRunning() bool {
	return len(d.claudeDesktopPIDs()) > 0
}

// IsClaudeDesktopUnprotected reports whether the main Claude.app browser process was launched
// directly (e.g. from Dock/Spotlight) without Claude Guard's --proxy-server protection flag.
func (d *darwinAdapter) IsClaudeDesktopUnprotected() bool {
	out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,command=").Output()
	if err != nil {
		return false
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
		// Ignore Electron child helpers (--type=renderer / gpu-process / utility / crashpad)
		if strings.Contains(cmdStr, "--type=") || strings.Contains(cmdStr, "crashpad") {
			continue
		}
		if !strings.Contains(cmdStr, "--proxy-server=http://127.0.0.1:") {
			return true
		}
	}
	return false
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
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return true
}

func (d *darwinAdapter) claudeDesktopPIDs() []int {
	out, err := exec.Command("/usr/bin/pgrep", "-f", `/Claude\.app/Contents/`).Output()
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

func (d *darwinAdapter) IDEWrapperPath() string {
	return filepath.Join(core.BinDir(), "claude-ide-wrapper")
}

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

	ideWrapper := d.IDEWrapperPath()
	wrapScript := fmt.Sprintf("#!/bin/zsh\nexec %q __wrap \"$@\"\n", coreBin)
	if err := os.WriteFile(ideWrapper, []byte(wrapScript), 0o755); err != nil {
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

func launchAgentPlistPath() string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents", darwinLaunchAgentLabel+".plist")
}

func (d *darwinAdapter) SetAutoStart(enable bool, selfExe string) error {
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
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
	if os.Getenv("CLAUDE_GUARD_SKIP_RC") == "1" {
		return core.LoadConfig().AutoStart
	}
	p := launchAgentPlistPath()
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// ExecProtectedClaudeCLI launches realClaude inside macOS Seatbelt.
// When keepAliveProcess is true (e.g. an in-process Dedicated IP relay is serving this CLI invocation
// because the tray app is closed), it supervises the child process until exit instead of replacing PID.
func (d *darwinAdapter) ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int {
	env := buildProtectedEnv(proxyPort, effectiveTZ, localeAlign)
	if !keepAliveProcess {
		sbArgs := append([]string{"sandbox-exec", "-p", darwinSeatbeltProfile, realClaude}, args...)
		if err := syscall.Exec("/usr/bin/sandbox-exec", sbArgs, env); err != nil {
			fmt.Fprintf(os.Stderr, "⛔ [Claude Guard] 启动内核防直连沙盒失败: %v\n", err)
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
		fmt.Fprintf(os.Stderr, "⛔ [Claude Guard] 启动内核防直连沙盒失败: %v\n", err)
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

func (d *darwinAdapter) LaunchClaudeDesktopSafe(appPath string, proxyPort int, effectiveTZ string, localeAlign bool) error {
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", proxyPort)
	openArgs := []string{
		"-a", appPath,
		"--env", "HTTP_PROXY=" + proxyURL,
		"--env", "HTTPS_PROXY=" + proxyURL,
		"--env", "ALL_PROXY=" + proxyURL,
		"--env", "NO_PROXY=localhost,127.0.0.1,::1",
	}
	if effectiveTZ != "" {
		openArgs = append(openArgs, "--env", "TZ="+effectiveTZ)
	}
	if localeAlign {
		openArgs = append(openArgs, "--env", "LANG=en_US.UTF-8", "--env", "LC_TIME=en_US.UTF-8")
	}
	openArgs = append(openArgs,
		"--args",
		"--proxy-server="+proxyURL,
		"--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1 , EXCLUDE localhost",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	)
	cmd := exec.Command("/usr/bin/open", openArgs...)
	return cmd.Run()
}

func (d *darwinAdapter) WatchNetworkChanges(ctx context.Context, ch chan<- struct{}) {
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
			select {
			case ch <- struct{}{}:
			default:
			}
		}
		_ = cmd.Wait()
	}
}

func (d *darwinAdapter) TestDirectLeakBlocked(ctx context.Context, _ int) (bool, string) {
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile,
		"/usr/bin/curl", "-4", "-sS", "--noproxy", "*", "--max-time", "2", "https://1.1.1.1/cdn-cgi/trace")
	err := cmd.Run()
	if err != nil {
		return true, "macOS Seatbelt 内核毫秒级拒绝 IPv4 裸连"
	}
	return false, "警告：沙盒内 IPv4 直连测试未被阻断"
}

func (d *darwinAdapter) TestIPv6LeakBlocked(ctx context.Context) (bool, string) {
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile,
		"/usr/bin/curl", "-6", "-sS", "--noproxy", "*", "--max-time", "2", "https://[2606:4700:4700::1111]/cdn-cgi/trace")
	if err := cmd.Run(); err != nil {
		return true, "IPv6 旁路直连已被内核沙盒完全阻断"
	}
	return false, "警告：检测到 IPv6 旁路裸连风险"
}

func buildProtectedEnv(proxyPort int, effectiveTZ string, localeAlign bool) []string {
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
