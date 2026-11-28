package platform

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sync"
	"time"

	"claude-guard-desktop/internal/core"
)

// Adapter abstracts OS-specific anti-leak enforcement across macOS and Windows.
type Adapter interface {
	DetectSystemProxyPort() int
	DetectTunInterface() (iface string, active bool)
	KernelLockMode() string
	FindRealClaudeCLI(shimDir string) string
	FindClaudeDesktopApp() string
	IsClaudeDesktopRunning() bool
	InstallCLIShim(selfExe string) error
	UninstallCLIShim() error
	EnableKernelFirewall(claudePaths []string, proxyPort int) bool
	DisableKernelFirewall()
	FreezeClaudeDesktop() bool
	ThawClaudeDesktop() bool
	ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, safeTZ string) int
	LaunchClaudeDesktopSafe(appPath string, proxyPort int, safeTZ string) error
	WatchNetworkChanges(ctx context.Context, ch chan<- struct{})
	TestDirectLeakBlocked(ctx context.Context, proxyPort int) (blocked bool, detail string)
}

// NotifyFunc delivers OS desktop notifications when emergency freeze/resume triggers.
type NotifyFunc func(title, body string)

// Controller coordinates config persistence, live watchdog protection, and UI snapshots.
type Controller struct {
	mu           sync.RWMutex
	adapter      Adapter
	selfExe      string
	notify       NotifyFunc
	onUpdate     func(core.StatusSnapshot)
	frozen       bool
	wfpLocked    bool
	watchdogRun  bool
	cancelWatch  context.CancelFunc
	lastSnapshot core.StatusSnapshot
}

func NewController(selfExe string, notify NotifyFunc) *Controller {
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	c := &Controller{
		adapter: newPlatformAdapter(),
		selfExe: selfExe,
		notify:  notify,
	}
	return c
}

func (c *Controller) SetOnUpdate(fn func(core.StatusSnapshot)) {
	c.mu.Lock()
	c.onUpdate = fn
	c.mu.Unlock()
}

// Init restores protection state on app launch if previously enabled.
func (c *Controller) Init(ctx context.Context) core.StatusSnapshot {
	cfg := core.LoadConfig()
	if cfg.Enabled {
		_ = c.adapter.InstallCLIShim(c.selfExe)
		port, _ := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)
		c.applyKernelFirewall(port)
		c.ensureWatchdogRunning()
	}
	return c.RefreshStatus(ctx)
}

func (c *Controller) Enable(ctx context.Context, customPort int, autoPort bool) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	cfg.Enabled = true
	cfg.AutoPort = autoPort
	if customPort > 0 && customPort <= 65535 {
		cfg.CustomPort = customPort
	}
	if err := c.adapter.InstallCLIShim(c.selfExe); err != nil {
		return c.RefreshStatus(ctx), err
	}
	port, open := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)
	if open && cfg.AutoPort {
		cfg.CustomPort = port
	}
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}
	c.applyKernelFirewall(port)
	c.ensureWatchdogRunning()
	return c.RefreshStatus(ctx), nil
}

func (c *Controller) Disable(ctx context.Context) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	cfg.Enabled = false
	err := core.SaveConfig(cfg)

	c.stopWatchdog()
	c.adapter.DisableKernelFirewall()
	c.mu.Lock()
	c.wfpLocked = false
	if c.frozen {
		c.adapter.ThawClaudeDesktop()
		c.frozen = false
	} else {
		c.adapter.ThawClaudeDesktop()
	}
	c.mu.Unlock()

	return c.RefreshStatus(ctx), err
}

func (c *Controller) UpdatePortPreference(ctx context.Context, customPort int, autoPort bool) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	cfg.AutoPort = autoPort
	if customPort > 0 && customPort <= 65535 {
		cfg.CustomPort = customPort
	}
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}
	if cfg.Enabled {
		port, _ := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)
		c.applyKernelFirewall(port)
	}
	return c.RefreshStatus(ctx), nil
}

func (c *Controller) UpdateTimezoneMode(ctx context.Context, mode string) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	if mode == "" {
		mode = core.TimezoneAuto
	}
	cfg.TimezoneMode = mode
	err := core.SaveConfig(cfg)
	return c.RefreshStatus(ctx), err
}

func (c *Controller) UninstallAll() error {
	_, _ = c.Disable(context.Background())
	_ = c.adapter.UninstallCLIShim()
	return os.RemoveAll(core.HomeDir())
}

// Shutdown releases dynamic OS resources (such as WFP handles or paused processes) when the GUI exits.
func (c *Controller) Shutdown() {
	c.stopWatchdog()
	c.adapter.DisableKernelFirewall()
	c.adapter.ThawClaudeDesktop()
}

func (c *Controller) RefreshStatus(ctx context.Context) core.StatusSnapshot {
	cfg := core.LoadConfig()
	port, portOpen := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)
	tunIface, tunActive := c.adapter.DetectTunInterface()
	cliPath := c.adapter.FindRealClaudeCLI(core.BinDir())
	appPath := c.adapter.FindClaudeDesktopApp()
	appRunning := c.adapter.IsClaudeDesktopRunning()

	var exitInfo core.ExitInfo
	if portOpen {
		probeCtx, cancel := context.WithTimeout(ctx, 4200*time.Millisecond)
		exitInfo = core.ProbeExitViaProxy(probeCtx, port)
		cancel()
	} else {
		exitInfo = core.ExitInfo{
			Reachable: false,
			Message:   "未检测到运行中的本地代理端口",
		}
	}

	c.mu.RLock()
	frozen := c.frozen
	wdActive := c.watchdogRun
	wfpLocked := c.wfpLocked
	c.mu.RUnlock()

	lockMode := c.adapter.KernelLockMode()
	if runtime.GOOS == "windows" && wfpLocked {
		lockMode = "Windows WFP 动态内核防火墙已焊死 + 急停守护"
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)

	snap := core.StatusSnapshot{
		Version:            core.Version,
		Platform:           runtime.GOOS,
		Enabled:            cfg.Enabled,
		WatchdogActive:     wdActive,
		KernelLockMode:     lockMode,
		ProxyPort:          port,
		ProxyPortOpen:      portOpen,
		AutoPort:           cfg.AutoPort,
		TunInterface:       tunIface,
		TunActive:          tunActive,
		ExitReachable:      exitInfo.Reachable,
		ExitIPMasked:       exitInfo.MaskedIP,
		ExitCountry:        exitInfo.CountryCode,
		ExitCountryName:    exitInfo.CountryName,
		ExitTimezone:       exitInfo.Timezone,
		TimezoneMode:       cfg.TimezoneMode,
		EffectiveTimezone:  effectiveTZ,
		ExitRestricted:     exitInfo.Restricted,
		StatusNote:         exitInfo.Message,
		ClaudeCLIPath:      cliPath,
		ClaudeAppPath:      appPath,
		ClaudeAppInstalled: appPath != "",
		ClaudeAppRunning:   appRunning,
		ClaudeAppFrozen:    frozen,
		UpdatedAt:          time.Now().Format("15:04:05"),
	}

	c.mu.Lock()
	c.lastSnapshot = snap
	cb := c.onUpdate
	c.mu.Unlock()

	if cb != nil {
		cb(snap)
	}
	return snap
}

func (c *Controller) LastSnapshot() core.StatusSnapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.lastSnapshot
}

func (c *Controller) RunSelfTest(ctx context.Context) core.SelfTestResult {
	cfg := core.LoadConfig()
	port, portOpen := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)

	blocked, directDetail := c.adapter.TestDirectLeakBlocked(ctx, port)
	res := core.SelfTestResult{
		DirectLeakBlocked: blocked,
		ProxyPort:         port,
		DirectDetail:      directDetail,
	}

	if !portOpen {
		res.ProxyPassOK = false
		res.ProxyDetail = "当前未开启代理软件（直连出口已被成功阻断）"
		return res
	}

	probeCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	exitInfo := core.ProbeExitViaProxy(probeCtx, port)
	cancel()

	if !exitInfo.Reachable {
		res.ProxyPassOK = false
		res.ProxyDetail = exitInfo.Message
		return res
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	res.ExitCountry = exitInfo.CountryCode
	res.ExitCountryName = exitInfo.CountryName
	res.ExitIPMasked = exitInfo.MaskedIP
	res.EffectiveTimezone = effectiveTZ
	res.ExitRestricted = exitInfo.Restricted
	if exitInfo.Restricted {
		res.ProxyPassOK = false
		res.ProxyDetail = fmt.Sprintf("已连通但节点位于高危受限区：%s (%s)", exitInfo.CountryName, exitInfo.CountryCode)
	} else {
		res.ProxyPassOK = true
		if effectiveTZ != "" {
			res.ProxyDetail = fmt.Sprintf("经 127.0.0.1:%d → %s (%s) · 时区 %s", port, exitInfo.CountryName, exitInfo.MaskedIP, effectiveTZ)
		} else {
			res.ProxyDetail = fmt.Sprintf("经 127.0.0.1:%d 正常出网 → %s (%s)", port, exitInfo.CountryName, exitInfo.MaskedIP)
		}
	}
	return res
}

func (c *Controller) OpenClaudeDesktop(ctx context.Context) error {
	appPath := c.adapter.FindClaudeDesktopApp()
	if appPath == "" {
		return fmt.Errorf("未在电脑上找到已安装的 Claude 桌面客户端")
	}

	cfg := core.LoadConfig()
	port, portOpen := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)
	if !portOpen {
		return fmt.Errorf("未检测到运行中的代理软件，已阻止启动 Claude 防止真实 IP 直连暴露")
	}

	probeCtx, cancel := context.WithTimeout(ctx, 4200*time.Millisecond)
	exitInfo := core.ProbeExitViaProxy(probeCtx, port)
	cancel()

	if !exitInfo.Reachable {
		return fmt.Errorf("%s，已阻止启动 Claude", exitInfo.Message)
	}
	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		return fmt.Errorf("当前代理节点位于受限高危地区 [%s · %s]，请切换至美/日/新等支持地区后再启动", exitInfo.CountryName, exitInfo.MaskedIP)
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	return c.adapter.LaunchClaudeDesktopSafe(appPath, port, effectiveTZ)
}

// RunCLIShim handles `claude` CLI invocations intercepted by ~/.claude-guard/bin/claude.
func (c *Controller) RunCLIShim(args []string) int {
	cfg := core.LoadConfig()
	realClaude := c.adapter.FindRealClaudeCLI(core.BinDir())
	if realClaude == "" {
		fmt.Fprintln(os.Stderr, "⛔ [Claude Guard] 未在系统中找到已安装的 claude (Claude Code) 命令。")
		return 127
	}

	if !cfg.Enabled {
		return execPassthrough(realClaude, args)
	}

	port, portOpen := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)

	// Fast-path for --version / --help so IDE checks finish in milliseconds without network wait.
	if len(args) > 0 && (args[0] == "--version" || args[0] == "-v" || args[0] == "--help" || args[0] == "-h") {
		return c.adapter.ExecProtectedClaudeCLI(realClaude, args, port, core.ResolveEffectiveTimezone(cfg, core.ExitInfo{}))
	}

	if !portOpen {
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "⛔ [Claude Guard 防直连拦截] 未检测到运行中的代理软件！")
		fmt.Fprintln(os.Stderr, "   当前本地代理端口未开启，已阻止启动 Claude Code 以防暴露国内真实 IP。")
		fmt.Fprintln(os.Stderr, "   👉 请先打开代理软件（小火箭 / Clash / Surge / v2rayN 等）连稳节点后再试。")
		fmt.Fprintln(os.Stderr, "")
		return 78
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4200*time.Millisecond)
	exitInfo := core.ProbeExitViaProxy(ctx, port)
	cancel()

	if !exitInfo.Reachable {
		fmt.Fprintf(os.Stderr, "\n⛔ [Claude Guard 防直连拦截] %s (127.0.0.1:%d)\n   已阻止启动 Claude Code，请检查代理节点状态后再试。\n\n", exitInfo.Message, port)
		return 78
	}

	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		fmt.Fprintf(os.Stderr, "\n⛔ [Claude Guard 地域红线拦截] %s (%s)\n   Anthropic 严禁从中国大陆/香港/澳门等受限地区访问，请切换至美/日/新等支持地区节点！\n\n", exitInfo.Message, exitInfo.MaskedIP)
		return 78
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	tzHint := "系统默认"
	if effectiveTZ != "" {
		tzHint = effectiveTZ
	}
	fmt.Fprintf(os.Stderr, "🛡️ [Claude Guard] 防直连保护已锁定 · 出口 %s (%s) · 时区 %s · 通道 http://127.0.0.1:%d\n", exitInfo.CountryCode, exitInfo.MaskedIP, tzHint, port)
	return c.adapter.ExecProtectedClaudeCLI(realClaude, args, port, effectiveTZ)
}

func (c *Controller) applyKernelFirewall(port int) {
	var paths []string
	if cli := c.adapter.FindRealClaudeCLI(core.BinDir()); cli != "" {
		paths = append(paths, cli)
	}
	if app := c.adapter.FindClaudeDesktopApp(); app != "" {
		paths = append(paths, app)
	}
	locked := c.adapter.EnableKernelFirewall(paths, port)
	c.mu.Lock()
	c.wfpLocked = locked
	c.mu.Unlock()
}

func (c *Controller) ensureWatchdogRunning() {
	c.mu.Lock()
	if c.watchdogRun {
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelWatch = cancel
	c.watchdogRun = true
	c.mu.Unlock()

	go c.watchdogLoop(ctx)
}

func (c *Controller) stopWatchdog() {
	c.mu.Lock()
	cancel := c.cancelWatch
	c.cancelWatch = nil
	c.watchdogRun = false
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Controller) watchdogLoop(ctx context.Context) {
	netEvents := make(chan struct{}, 1)
	go c.adapter.WatchNetworkChanges(ctx, netEvents)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	checkNow := func() {
		cfg := core.LoadConfig()
		if !cfg.Enabled {
			return
		}

		c.mu.RLock()
		currentlyFrozen := c.frozen
		c.mu.RUnlock()

		if !currentlyFrozen && !c.adapter.IsClaudeDesktopRunning() {
			return
		}

		port, portOpen := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)
		_, tunActive := c.adapter.DetectTunInterface()
		sysPort := c.adapter.DetectSystemProxyPort()
		healthy := portOpen && (tunActive || sysPort > 0)

		if !healthy {
			if !currentlyFrozen {
				if c.adapter.FreezeClaudeDesktop() {
					c.mu.Lock()
					c.frozen = true
					c.mu.Unlock()
					if c.notify != nil {
						c.notify("Claude 防直连急停已触发", "检测到代理断开，已暂停 Claude 桌面端发包防止真实 IP 暴露，恢复代理后自动解冻。")
					}
					c.RefreshStatus(ctx)
				}
			}
			return
		}

		if currentlyFrozen {
			probeCtx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
			exitInfo := core.ProbeExitViaProxy(probeCtx, port)
			cancel()
			if exitInfo.Reachable && (!cfg.BlockRestrictedRegions || !exitInfo.Restricted) {
				c.adapter.ThawClaudeDesktop()
				c.mu.Lock()
				c.frozen = false
				c.mu.Unlock()
				if c.notify != nil {
					c.notify("Claude 防直连已恢复", fmt.Sprintf("检测到安全代理出口恢复 (%s)，已自动解除 Claude 桌面端暂停。", exitInfo.CountryName))
				}
				c.RefreshStatus(ctx)
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-netEvents:
			checkNow()
			c.RefreshStatus(ctx)
		case <-ticker.C:
			checkNow()
		}
	}
}
