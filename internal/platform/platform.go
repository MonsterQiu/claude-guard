package platform

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"furci/internal/core"
)

// Adapter abstracts OS-specific anti-leak enforcement across macOS and Windows.
type Adapter interface {
	DetectSystemProxyPort() int
	DetectTunInterface() (iface string, active bool)
	KernelLockMode() string
	FindRealClaudeCLI(shimDir string) string
	FindClaudeDesktopApp() string
	IsClaudeDesktopRunning() bool
	IsClaudeDesktopUnprotected() bool
	InspectClaudeDesktop(appPath string, proxyPort int, proxyURL string) ClaudeDesktopRunState
	TerminateClaudeDesktop() bool
	IDEWrapperPath() string
	InstallCLIShim(selfExe string) error
	UninstallCLIShim() error
	SetAutoStart(enable bool, selfExe string) error
	IsAutoStartEnabled() bool
	EnableKernelFirewall(claudePaths []string, proxyPort int) bool
	DisableKernelFirewall()
	FreezeClaudeDesktop() bool
	ThawClaudeDesktop() bool
	ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int
	LaunchClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error
	RestartClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error
	WatchNetworkChanges(ctx context.Context, ch chan<- struct{})
	TestDirectLeakBlocked(ctx context.Context, proxyPort int) (check core.LeakCheck, detail string)
	TestIPv6LeakBlocked(ctx context.Context) (check core.LeakCheck, detail string)
	// ElevationAvailable reports whether the kernel filters need
	// administrator rights the guard lacks (Windows without elevation), and
	// StartElevatedFirewall asks for them once for a helper that holds the
	// filters while the guard runs.
	ElevationAvailable() bool
	StartElevatedFirewall(selfExe string, claudePaths []string) error
	IsKernelAutoTaskInstalled() bool
	SetKernelAutoTask(enabled bool) error
}

// cliProbeExitFn is overridden in unit tests to verify CLI fast-cache hits and fallback probes offline.
var cliProbeExitFn = core.ProbeExitViaProxy

const (
	watchdogFreezeStrikeThreshold = 3
	goodExitSmoothWindow          = 90 * time.Second
	watchdogNormalProbeInterval   = 30 * time.Second
	watchdogThawProbeInterval     = 10 * time.Second
)

func watchdogCountryProbeTimeout(port int) time.Duration {
	if core.IsGuardRelayPort(port) {
		return 8 * time.Second
	}
	return 6 * time.Second
}

func watchdogRetryProbeTimeout(port int) time.Duration {
	if core.IsGuardRelayPort(port) {
		return 12 * time.Second
	}
	return 8 * time.Second
}

func fullExitProbeTimeout(port int) time.Duration {
	if core.IsGuardRelayPort(port) {
		return 12 * time.Second
	}
	return 8 * time.Second
}

func watchdogProbeDue(currentlyFrozen, full bool, lastProbe, now time.Time) bool {
	if full || lastProbe.IsZero() {
		return true
	}
	interval := watchdogNormalProbeInterval
	if currentlyFrozen {
		interval = watchdogThawProbeInterval
	}
	return now.Sub(lastProbe) >= interval
}

// NotifyFunc delivers OS desktop notifications when emergency freeze/resume or bare-launch takeover triggers.
type NotifyFunc func(title, body string)

// DesktopRestartReason explains why an already-running Claude Desktop instance
// must be restarted before new protection settings take effect.
type DesktopRestartReason string

const (
	RestartNone        DesktopRestartReason = ""
	RestartUnprotected DesktopRestartReason = "unprotected"
	RestartProxyChange DesktopRestartReason = "proxy"
	RestartEnvChange   DesktopRestartReason = "env"
)

// OpenClaudeOutcome reports what OpenClaudeDesktopInteractive did, or asks the UI
// to confirm restarting an already-open Claude Desktop window.
type OpenClaudeOutcome struct {
	Action        string // "launched" | "focused" | "restarted" | "confirm_restart"
	RestartReason DesktopRestartReason
	PromptTitle   string
	PromptMessage string
	ConfirmLabel  string
}

type desktopLaunchMeta struct {
	PIDs        []int
	ProxyURL    string
	EffectiveTZ string
	LocaleAlign bool
}

// Controller coordinates config persistence, built-in upstream relay, low-cost watchdog protection, and UI snapshots.
type Controller struct {
	mu                sync.RWMutex
	adapter           Adapter
	selfExe           string
	notify            NotifyFunc
	onUpdate          func(core.StatusSnapshot)
	relay             *core.RelayServer
	profileRelays     map[string]*core.RelayServer
	frozen            bool
	freezeReason      string
	wfpLocked         bool
	watchdogRun       bool
	cancelWatch       context.CancelFunc
	cancelUpkeep      context.CancelFunc
	lastTakeover      time.Time
	lastSnapshot      core.StatusSnapshot
	lastPurity        *core.PurityResult
	lastDesktopLaunch desktopLaunchMeta
	upd               updateStatus
	cancelUpdates     context.CancelFunc
	updateKick        chan struct{}
	updateCtx         context.Context // the update loop's, which Shutdown cancels
	cfg               core.ConfigCache
	savedRelay        core.RelayState // what relay.json holds, so unchanged state is not rewritten

	lastGoodExit    core.ExitInfo
	lastGoodExitAt  time.Time
	lastGoodExitKey string

	nowFn          func() time.Time
	probeExitFn    func(context.Context, int) core.ExitInfo
	countryProbeFn func(context.Context, int) core.ExitInfo
}

func (c *Controller) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func (c *Controller) probeExit(ctx context.Context, port int) core.ExitInfo {
	if c.probeExitFn != nil {
		return c.probeExitFn(ctx, port)
	}
	return core.ProbeExitViaProxy(ctx, port)
}

func (c *Controller) probeCountry(ctx context.Context, port int) core.ExitInfo {
	if c.countryProbeFn != nil {
		return c.countryProbeFn(ctx, port)
	}
	return core.ProbeExitCountryViaProxy(ctx, port)
}

func goodExitCacheKey(cfg core.Config, proxyPort int) string {
	mode := strings.TrimSpace(cfg.ChannelMode)
	if mode == "" {
		mode = core.ChannelLocal
	}
	return fmt.Sprintf("%s|%d|%s", mode, proxyPort, cfg.Upstream.Key())
}

func NewController(selfExe string, notify NotifyFunc) *Controller {
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	return &Controller{
		adapter:       newPlatformAdapter(),
		selfExe:       selfExe,
		notify:        notify,
		profileRelays: make(map[string]*core.RelayServer),
	}
}

func (c *Controller) SetOnUpdate(fn func(core.StatusSnapshot)) {
	c.mu.Lock()
	c.onUpdate = fn
	c.mu.Unlock()
}

// Init imports any bundled preset.json / trailer once, restores relay + shims + IDE wrapper, and syncs status.
func (c *Controller) Init(ctx context.Context) core.StatusSnapshot {
	c.noteStartedVersion()
	if applied, preset := core.ApplyPresetIfNeeded(c.selfExe); applied {
		core.AppendEvent("info", "已导入预置专属 IP 配置", preset.Upstream.MaskedSummary())
	}

	cfg := core.LoadConfig()
	c.recoverFreeze(cfg)
	if cfg.AutoStart {
		_ = c.adapter.SetAutoStart(true, c.selfExe)
	}
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		_, _ = c.ensureRelayRunning(cfg)
	}
	if cfg.Enabled {
		_ = c.adapter.InstallCLIShim(c.selfExe)
		c.syncIDEProtection(cfg)
		activePort, _ := c.resolveActiveChannelPort(cfg)
		c.applyKernelFirewall(activePort)
		c.ensureWatchdogRunning()
	}
	c.startUpkeep()
	c.startUpdateLoop()
	return c.RefreshStatus(ctx)
}

func (c *Controller) isTunActive() bool {
	if c.adapter == nil {
		return false
	}
	_, active := c.adapter.DetectTunInterface()
	return active
}

func (c *Controller) ensureRelayRunning(cfg core.Config) (int, error) {
	u := cfg.Upstream
	if !u.IsValid() {
		return 0, fmt.Errorf("未配置有效的专属静态 IP")
	}

	c.mu.Lock()
	if c.relay != nil && c.relay.Port() > 0 {
		c.relay.UpdateUpstream(u)
		c.relay.SetBackupUpstream(cfg.BackupUpstream)
		c.relay.SetAllowClaudeOnly(cfg.AllowClaudeOnly)
		port := c.relay.Port()
		c.mu.Unlock()
		c.saveRelayState(port, u)
		return port, nil
	}
	r := core.NewRelayServer(
		u,
		c.adapter.DetectSystemProxyPort,
		core.WithAllowClaudeOnly(cfg.AllowClaudeOnly),
		core.WithBackupUpstream(cfg.BackupUpstream),
		core.WithTrafficMeter(core.DefaultTrafficMeter()),
		core.WithTunActiveFunc(c.isTunActive),
	)
	port, err := r.Start()
	if err != nil {
		c.mu.Unlock()
		return 0, err
	}
	c.relay = r
	c.mu.Unlock()

	c.saveRelayState(port, u)
	return port, nil
}

// saveRelayState tells CLI shims which relay to reuse, writing relay.json only
// when that changes: the watchdog confirms the relay every 2 seconds.
func (c *Controller) saveRelayState(port int, u core.UpstreamConfig) {
	st := core.RelayState{Port: port, PID: os.Getpid(), UpstreamKey: u.Key()}
	c.mu.Lock()
	same := c.savedRelay == st
	c.savedRelay = st
	c.mu.Unlock()
	if !same {
		core.SaveRelayState(st)
	}
}

// forgetLocalProxies makes every relay look for the local proxy app again on
// its next connection, as the network just changed.
func (c *Controller) forgetLocalProxies() {
	c.mu.RLock()
	relays := make([]*core.RelayServer, 0, 1+len(c.profileRelays))
	if c.relay != nil {
		relays = append(relays, c.relay)
	}
	for _, r := range c.profileRelays {
		if r != nil {
			relays = append(relays, r)
		}
	}
	c.mu.RUnlock()
	for _, r := range relays {
		r.ForgetLocalProxy()
	}
}

func (c *Controller) stopRelay() {
	c.mu.Lock()
	r := c.relay
	c.relay = nil
	c.savedRelay = core.RelayState{}
	c.mu.Unlock()
	if r != nil {
		r.Stop()
	}
	core.DefaultTrafficMeter().Flush()
	core.ClearRelayState()
	core.ClearVerifiedExit()
}

func (c *Controller) stopProfileRelay(id string) {
	c.mu.Lock()
	var r *core.RelayServer
	if c.profileRelays != nil {
		r = c.profileRelays[id]
		delete(c.profileRelays, id)
	}
	c.mu.Unlock()
	if r != nil {
		r.Stop()
	}
}

func (c *Controller) stopAllProfileRelays() {
	c.mu.Lock()
	relays := make([]*core.RelayServer, 0, len(c.profileRelays))
	for id, r := range c.profileRelays {
		if r != nil {
			relays = append(relays, r)
		}
		delete(c.profileRelays, id)
	}
	c.mu.Unlock()
	for _, r := range relays {
		r.Stop()
	}
	core.DefaultTrafficMeter().Flush()
}

func (c *Controller) ensureProfileRelay(id string, u core.UpstreamConfig, allowClaudeOnly bool) (int, error) {
	if !u.IsValid() {
		return 0, fmt.Errorf("分身专属静态 IP 无效")
	}
	c.mu.Lock()
	if c.profileRelays == nil {
		c.profileRelays = make(map[string]*core.RelayServer)
	}
	if r := c.profileRelays[id]; r != nil && r.Port() > 0 {
		r.UpdateUpstream(u)
		r.SetAllowClaudeOnly(allowClaudeOnly)
		port := r.Port()
		c.mu.Unlock()
		return port, nil
	}
	r := core.NewRelayServer(
		u,
		c.adapter.DetectSystemProxyPort,
		core.WithAllowClaudeOnly(allowClaudeOnly),
		core.WithTrafficMeter(core.DefaultTrafficMeter()),
		core.WithTunActiveFunc(c.isTunActive),
	)
	port, err := r.Start()
	if err != nil {
		c.mu.Unlock()
		return 0, err
	}
	c.profileRelays[id] = r
	c.mu.Unlock()
	return port, nil
}

func (c *Controller) resolveActiveChannelPort(cfg core.Config) (port int, open bool) {
	if cfg.ChannelMode == core.ChannelUpstream {
		if !cfg.Upstream.IsValid() {
			return 0, false
		}
		c.mu.RLock()
		r := c.relay
		c.mu.RUnlock()
		if r != nil && r.Port() > 0 {
			return r.Port(), true
		}
		if st, ok := core.LoadRelayState(); ok && st.UpstreamKey == cfg.Upstream.Key() && core.IsLocalPortOpen(st.Port, 180*time.Millisecond) {
			return st.Port, true
		}
		return 0, false
	}
	return core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort)
}

func (c *Controller) syncIDEProtection(cfg core.Config) []string {
	enableIDE := cfg.Enabled && cfg.ProtectIDEExtensions
	return SyncIDEWrapperSettings(enableIDE, c.adapter.IDEWrapperPath())
}

func (c *Controller) Enable(ctx context.Context, customPort int, autoPort bool) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	cfg.Enabled = true
	if cfg.ChannelMode == core.ChannelLocal {
		cfg.AutoPort = autoPort
		if customPort > 0 && customPort <= 65535 && !core.IsGuardRelayPort(customPort) {
			cfg.CustomPort = customPort
		}
	}
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		if _, err := c.ensureRelayRunning(cfg); err != nil {
			return c.RefreshStatus(ctx), err
		}
	}
	if err := c.adapter.InstallCLIShim(c.selfExe); err != nil {
		return c.RefreshStatus(ctx), err
	}
	port, open := c.resolveActiveChannelPort(cfg)
	if cfg.ChannelMode == core.ChannelLocal && open && cfg.AutoPort {
		cfg.CustomPort = port
	}
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}
	core.ClearVerifiedExit()
	c.syncIDEProtection(cfg)
	c.applyKernelFirewall(port)
	c.ensureWatchdogRunning()
	core.AppendEvent("info", "开启防直连保护", fmt.Sprintf("模式=%s 端口=127.0.0.1:%d", cfg.ChannelMode, port))
	return c.RefreshStatus(ctx), nil
}

func (c *Controller) Disable(ctx context.Context) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	cfg.Enabled = false
	err := core.SaveConfig(cfg)
	core.ClearVerifiedExit()

	c.stopWatchdog()
	c.syncIDEProtection(cfg)
	c.adapter.DisableKernelFirewall()
	c.mu.Lock()
	c.wfpLocked = false
	c.mu.Unlock()
	c.adapter.ThawClaudeDesktop()
	c.clearFrozen()

	core.AppendEvent("info", "关闭防直连保护", "已恢复 Claude 默认直通模式")
	return c.RefreshStatus(ctx), err
}

func (c *Controller) SetChannelMode(ctx context.Context, mode string) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	core.ClearVerifiedExit()
	if mode == core.ChannelUpstream {
		cfg.ChannelMode = core.ChannelUpstream
		if cfg.Upstream.IsValid() {
			if _, err := c.ensureRelayRunning(cfg); err != nil {
				return c.RefreshStatus(ctx), err
			}
		}
	} else {
		cfg.ChannelMode = core.ChannelLocal
		c.stopRelay()
	}
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}
	if cfg.Enabled {
		port, _ := c.resolveActiveChannelPort(cfg)
		c.applyKernelFirewall(port)
	}
	return c.RefreshStatus(ctx), nil
}

func (c *Controller) SaveUpstream(ctx context.Context, u core.UpstreamConfig, activateChannel bool) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	return c.SaveUpstreamWithBackup(ctx, u, cfg.BackupUpstream, cfg.AllowClaudeOnly, activateChannel)
}

func (c *Controller) SaveUpstreamWithBackup(ctx context.Context, primary, backup core.UpstreamConfig, allowClaudeOnly bool, activate bool) (core.StatusSnapshot, error) {
	if !primary.IsValid() {
		return c.RefreshStatus(ctx), fmt.Errorf("专属 IP 地址或端口无效")
	}
	cfg := core.LoadConfig()
	wasBundled := cfg.Upstream.Bundled
	cfg.Upstream = primary
	if backup.IsValid() {
		cfg.BackupUpstream = backup
	} else {
		cfg.BackupUpstream = core.UpstreamConfig{Protocol: core.UpstreamProtoAuto, DialMode: core.DialAuto}
	}
	cfg.AllowClaudeOnly = allowClaudeOnly
	if wasBundled && !primary.Bundled {
		cfg.ExpiresAt = ""
		cfg.SubscriptionURL = ""
	}
	if activate {
		cfg.ChannelMode = core.ChannelUpstream
	}
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}
	core.ClearVerifiedExit()
	cfg = core.LoadConfig()
	if cfg.ChannelMode == core.ChannelUpstream {
		port, err := c.ensureRelayRunning(cfg)
		if err != nil {
			return c.RefreshStatus(ctx), err
		}
		if cfg.Enabled {
			c.applyKernelFirewall(port)
		}
	}
	core.AppendEvent("info", "更新专属静态 IP", cfg.Upstream.MaskedSummary())
	return c.RefreshStatus(ctx), nil
}

func (c *Controller) applyActivationPayload(ctx context.Context, cfg core.Config, payload core.TokenPayload, eventTitle string) (core.StatusSnapshot, error) {
	cfg = withActivationPayload(cfg, payload, false)
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}
	core.ClearVerifiedExit()
	cfg = core.LoadConfig()

	c.stopRelay()
	port, err := c.ensureRelayRunning(cfg)
	if err != nil {
		return c.RefreshStatus(ctx), err
	}
	if cfg.Enabled {
		c.applyKernelFirewall(port)
	}
	core.AppendEvent("info", eventTitle, cfg.Upstream.MaskedSummary())
	return c.RefreshStatus(ctx), nil
}

func (c *Controller) ImportActivationToken(ctx context.Context, token string) (core.StatusSnapshot, error) {
	payload, err := core.DecodeActivationToken(token)
	if err != nil {
		return c.RefreshStatus(ctx), err
	}
	cfg := core.LoadConfig()
	return c.applyActivationPayload(ctx, cfg, payload, "导入加密激活码")
}

// RefreshRemoteSubscription fetches the remote subscription now, as the
// panel's 更新订阅 button asks; the guard also does it by itself (startUpkeep).
func (c *Controller) RefreshRemoteSubscription(ctx context.Context) (core.StatusSnapshot, error) {
	_, err := c.syncSubscription(ctx)
	return c.RefreshStatus(ctx), err
}

// TestUpstreamCandidate tests node u through a temporary relay: where it exits, how pure its
// IP is and which way the connection went, with a plain-language reason and fix when it fails.
func (c *Controller) TestUpstreamCandidate(ctx context.Context, u core.UpstreamConfig) (core.UpstreamTestResult, error) {
	if !u.IsValid() {
		return core.UpstreamTestResult{}, fmt.Errorf("请先填写有效的代理主机和端口")
	}
	tmpRelay := core.NewRelayServer(
		u,
		c.adapter.DetectSystemProxyPort,
		core.WithAllowClaudeOnly(true),
		core.WithTunActiveFunc(c.isTunActive),
	)
	port, err := tmpRelay.Start()
	if err != nil {
		return core.UpstreamTestResult{}, err
	}
	defer tmpRelay.Stop()

	probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res := core.UpstreamTestResult{DialMode: u.DialMode}
	res.Exit = core.ProbeExitViaProxy(probeCtx, port)
	timedOut := probeCtx.Err() != nil
	res.LocalProxy = tmpRelay.FoundLocalProxyPort()
	var dialErr error
	if res.Exit.Reachable {
		res.ChainPort = tmpRelay.LastChainPort() // the route the probe's connection went
		if !res.Exit.Restricted && ctx.Err() == nil {
			purityCtx, cancelPurity := context.WithTimeout(ctx, 6500*time.Millisecond)
			res.Purity = core.ProbeIPPurity(purityCtx, port, core.ProtoHTTP, res.Exit)
			cancelPurity()
			core.ApplyPurityToExit(&res.Exit, res.Purity)
		}
	} else {
		res.ChainPort = 0
		dialErr = tmpRelay.LastDialError()
	}
	core.ExplainUpstreamTest(&res, dialErr, timedOut)
	return res, nil
}

func (c *Controller) UpdatePortPreference(ctx context.Context, customPort int, autoPort bool) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = autoPort
	if customPort > 0 && customPort <= 65535 && !core.IsGuardRelayPort(customPort) {
		cfg.CustomPort = customPort
	}
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}
	core.ClearVerifiedExit()
	c.stopRelay()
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

func (c *Controller) UpdateGuardPolicy(ctx context.Context, policyKey string, enabled bool) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	switch policyKey {
	case "autoStart":
		cfg.AutoStart = enabled
		if err := c.adapter.SetAutoStart(enabled, c.selfExe); err != nil {
			return c.RefreshStatus(ctx), err
		}
	case "guardDesktop":
		cfg.GuardDesktopLaunch = enabled
	case "protectIDE":
		cfg.ProtectIDEExtensions = enabled
		if cfg.Enabled {
			_ = c.adapter.InstallCLIShim(c.selfExe)
		}
	case "localeAlign":
		cfg.LocaleAlign = enabled
	case "allowClaudeOnly":
		cfg.AllowClaudeOnly = enabled
		c.mu.RLock()
		r := c.relay
		c.mu.RUnlock()
		if r != nil {
			r.SetAllowClaudeOnly(enabled)
		}
	case "fastTerminalLaunch":
		cfg.SetFastTerminalLaunch(enabled)
		if !enabled {
			core.ClearVerifiedExit()
		}
	case "autoUpdate":
		cfg.SetAutoUpdate(enabled)
		if err := core.SaveConfig(cfg); err != nil {
			return c.RefreshStatus(ctx), err
		}
		if enabled {
			c.kickUpdates()
		}
		return c.RefreshStatus(ctx), nil
	case "kernelAutoTask":
		if err := c.SetKernelAutoTask(enabled); err != nil {
			return c.RefreshStatus(ctx), err
		}
		return c.RefreshStatus(ctx), nil
	}
	err := core.SaveConfig(cfg)
	c.syncIDEProtection(cfg)
	return c.RefreshStatus(ctx), err
}

// SetFastTerminalLaunch toggles the 60s verified exit cache for terminal `claude` launches
// and clears verified_exit.json immediately when disabled.
func (c *Controller) SetFastTerminalLaunch(enabled bool) error {
	cfg := core.LoadConfig()
	cfg.SetFastTerminalLaunch(enabled)
	if !enabled {
		core.ClearVerifiedExit()
	}
	return core.SaveConfig(cfg)
}

// FinishOnboarding records that the first-use guide was finished or skipped, so that it
// does not show again.
func (c *Controller) FinishOnboarding() error {
	cfg := core.LoadConfig()
	if cfg.OnboardingDone {
		return nil
	}
	cfg.OnboardingDone = true
	return core.SaveConfig(cfg)
}

// IsKernelAutoTaskInstalled reports whether the Windows logon WFP scheduled task is installed.
func (c *Controller) IsKernelAutoTaskInstalled() bool {
	return c.adapter.IsKernelAutoTaskInstalled()
}

// SetKernelAutoTask registers or removes the Windows logon scheduled task ("FurciWFPHelper")
// that holds dynamic WFP filters without repeated UAC prompts across reboots.
func (c *Controller) SetKernelAutoTask(enabled bool) error {
	cfg := core.LoadConfig()
	cfg.KernelAutoTask = enabled
	if err := core.SaveConfig(cfg); err != nil {
		return err
	}
	if err := c.adapter.SetKernelAutoTask(enabled); err != nil {
		cfg.KernelAutoTask = c.adapter.IsKernelAutoTaskInstalled()
		_ = core.SaveConfig(cfg)
		return err
	}
	if cfg.Enabled {
		port, _ := c.resolveActiveChannelPort(cfg)
		c.applyKernelFirewall(port)
	}
	return nil
}

// SaveUpstreamPool persists the multi-node candidate pool (automatically enc1:-sealing any
// Bundled entries on disk via SaveConfig) without disrupting active connections.
func (c *Controller) SaveUpstreamPool(pool []core.UpstreamConfig) error {
	cfg := core.LoadConfig()
	cleaned := make([]core.UpstreamConfig, 0, len(pool))
	seen := make(map[string]bool, len(pool))
	for _, item := range pool {
		if !item.IsValid() && strings.TrimSpace(item.SealedSecret) == "" {
			continue
		}
		if strings.TrimSpace(item.Protocol) == "" {
			item.Protocol = core.UpstreamProtoAuto
		}
		if strings.TrimSpace(item.DialMode) == "" {
			item.DialMode = core.DialAuto
		}
		if !item.Bundled {
			if cfg.Upstream.Bundled && sameEndpoint(cfg.Upstream, item) {
				item.Bundled = true
			} else if cfg.BackupUpstream.Bundled && sameEndpoint(cfg.BackupUpstream, item) {
				item.Bundled = true
			} else {
				for _, prev := range cfg.UpstreamPool {
					if prev.Bundled && sameEndpoint(prev, item) {
						item.Bundled = true
						break
					}
				}
			}
		}
		k := item.Key()
		if seen[k] {
			continue
		}
		seen[k] = true
		cleaned = append(cleaned, item)
	}
	if len(cleaned) == 0 {
		cfg.UpstreamPool = nil
	} else {
		cfg.UpstreamPool = cleaned
		if !cfg.Upstream.IsValid() {
			cfg.Upstream = cleaned[0]
			if len(cleaned) > 1 {
				cfg.BackupUpstream = cleaned[1]
			}
			core.ClearVerifiedExit()
		}
	}
	return core.SaveConfig(cfg)
}

// SelectBestFromPool evaluates all candidates in cfg.UpstreamPool for latency and IP purity,
// applies sticky-primary hysteresis plus same-country backup pairing, and updates the live relay
// only when the selected primary node changed (or starts it if not yet running).
func (c *Controller) SelectBestFromPool(ctx context.Context) (core.PoolSelection, error) {
	cfg := core.LoadConfig()
	if len(cfg.UpstreamPool) == 0 {
		return core.PoolSelection{PrimaryIndex: -1, BackupIndex: -1}, fmt.Errorf("尚未配置候选节点池")
	}
	var currentPtr *core.UpstreamConfig
	if cfg.Upstream.IsValid() {
		cur := cfg.Upstream
		currentPtr = &cur
	}
	sel, err := core.EvaluateUpstreamPool(ctx, cfg.UpstreamPool, currentPtr, c.adapter.DetectSystemProxyPort)
	if err != nil {
		return sel, err
	}
	pri, ok := sel.Primary()
	if !ok {
		return sel, fmt.Errorf("候选节点池中没有可用且合规的出口节点（%s）", sel.Reason)
	}

	nextPrimary := pri.Upstream
	if sameEndpoint(cfg.Upstream, nextPrimary) {
		if dm := strings.TrimSpace(cfg.Upstream.DialMode); dm != "" {
			nextPrimary.DialMode = dm
		}
		if lbl := strings.TrimSpace(cfg.Upstream.Label); lbl != "" {
			nextPrimary.Label = lbl
		}
	}

	nextBackup := core.UpstreamConfig{Protocol: core.UpstreamProtoAuto, DialMode: core.DialAuto}
	if bak, bOk := sel.Backup(); bOk {
		nextBackup = bak.Upstream
	} else if len(cfg.UpstreamPool) == 1 && cfg.BackupUpstream.IsValid() && !sameEndpoint(cfg.BackupUpstream, nextPrimary) {
		nextBackup = cfg.BackupUpstream
	}

	primaryChanged := cfg.Upstream.Key() != nextPrimary.Key() || cfg.ChannelMode != core.ChannelUpstream
	backupChanged := cfg.BackupUpstream.Key() != nextBackup.Key()

	cfg.Upstream = nextPrimary
	cfg.BackupUpstream = nextBackup
	cfg.ChannelMode = core.ChannelUpstream
	if err := core.SaveConfig(cfg); err != nil {
		return sel, err
	}
	cfg = core.LoadConfig()
	if primaryChanged || backupChanged {
		core.ClearVerifiedExit()
	}

	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if !primaryChanged && r != nil && r.Port() > 0 {
		if backupChanged {
			r.SetBackupUpstream(cfg.BackupUpstream)
		}
	} else {
		port, rErr := c.ensureRelayRunning(cfg)
		if rErr != nil {
			return sel, rErr
		}
		if cfg.Enabled {
			c.applyKernelFirewall(port)
		}
	}

	core.AppendEvent("info", "节点池测速择优", fmt.Sprintf("%s · %s", pri.Label, pri.Summary))
	return sel, nil
}

func (c *Controller) UninstallAll() error {
	c.stopUpdateLoop() // its downloads would recreate ~/.furci
	c.mu.Lock()
	c.upd = updateStatus{}
	c.mu.Unlock()
	_, _ = c.Disable(context.Background())
	c.stopRelay()
	c.stopAllProfileRelays()
	_ = c.adapter.SetKernelAutoTask(false)
	_ = c.adapter.SetAutoStart(false, c.selfExe)
	SyncIDEWrapperSettings(false, c.adapter.IDEWrapperPath())
	_ = c.adapter.UninstallCLIShim()
	core.ClearVerifiedExit()
	return os.RemoveAll(core.HomeDir())
}

func (c *Controller) Shutdown() {
	c.stopUpkeep()
	c.stopUpdateLoop()
	c.stopWatchdog()
	c.stopRelay()
	c.stopAllProfileRelays()
	c.adapter.DisableKernelFirewall()
	c.adapter.ThawClaudeDesktop()
	core.ClearClaudeFrozen()
	core.ClearVerifiedExit()
}

// markFrozen records that the guard froze Claude Desktop, in memory and on
// disk, where a guard that starts again after a crash finds it.
func (c *Controller) markFrozen(reason string) {
	c.mu.Lock()
	c.frozen = true
	c.freezeReason = reason
	c.mu.Unlock()
	core.ClearVerifiedExit()
	core.MarkClaudeFrozen(reason)
}

func (c *Controller) isFrozen() bool {
	c.mu.RLock()
	memFrozen := c.frozen
	c.mu.RUnlock()
	if memFrozen {
		return true
	}
	_, diskFrozen := core.ClaudeFrozenMark()
	return diskFrozen
}

// clearFrozen records that Claude Desktop runs again.
func (c *Controller) clearFrozen() {
	c.mu.Lock()
	c.frozen = false
	c.freezeReason = ""
	c.mu.Unlock()
	core.ClearClaudeFrozen()
}

// recoverFreeze handles a freeze left by a guard that stopped without
// thawing Claude Desktop (a crash, a forced quit, an update): Claude may
// still be stopped, and nothing else would resume it. With protection off it
// thaws Claude at once. With protection on it takes the freeze over rather
// than thaw blindly, and the watchdog thaws Claude once a compliant exit is
// back, as it does for its own freezes.
func (c *Controller) recoverFreeze(cfg core.Config) {
	reason, ok := core.ClaudeFrozenMark()
	if !ok {
		return
	}
	if !cfg.Enabled {
		c.adapter.ThawClaudeDesktop()
		c.clearFrozen()
		core.AppendEvent("info", "已解冻上次遗留的 Claude 暂停", reason)
		return
	}
	c.mu.Lock()
	c.frozen = true
	c.freezeReason = reason
	c.mu.Unlock()
	core.AppendEvent("info", "接管上次遗留的 Claude 暂停", "出口恢复合规后自动解冻")
}

func (c *Controller) RefreshStatus(ctx context.Context) core.StatusSnapshot {
	cfg := core.LoadConfig()
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		_, _ = c.ensureRelayRunning(cfg)
	}

	port, portOpen := c.resolveActiveChannelPort(cfg)
	tunIface, tunActive := c.adapter.DetectTunInterface()
	cliPath := c.adapter.FindRealClaudeCLI(core.BinDir())
	appPath := c.adapter.FindClaudeDesktopApp()
	appRunning := c.adapter.IsClaudeDesktopRunning()
	protectedIDEs := DetectProtectedIDEs(c.adapter.IDEWrapperPath())

	var exitInfo core.ExitInfo
	if portOpen {
		currentKey := goodExitCacheKey(cfg, port)
		probeCtx, cancel := context.WithTimeout(ctx, fullExitProbeTimeout(port))
		exitInfo = c.probeExit(probeCtx, port)
		cancel()
		now := c.now()
		if exitInfo.Reachable && !exitInfo.Restricted {
			c.mu.Lock()
			c.lastGoodExit = exitInfo
			c.lastGoodExitAt = now
			c.lastGoodExitKey = currentKey
			c.mu.Unlock()
			_ = core.SaveVerifiedExit(cfg, port, exitInfo)
		} else if !exitInfo.Reachable && !exitInfo.Restricted && !c.isFrozen() {
			smoothed := false
			c.mu.RLock()
			if c.lastGoodExitKey == currentKey && !c.lastGoodExitAt.IsZero() && now.Sub(c.lastGoodExitAt) <= goodExitSmoothWindow {
				exitInfo = c.lastGoodExit
				smoothed = true
			}
			c.mu.RUnlock()
			if !smoothed {
				core.ClearVerifiedExit()
			}
		} else {
			if exitInfo.Restricted {
				c.mu.Lock()
				c.lastGoodExit = core.ExitInfo{}
				c.lastGoodExitAt = time.Time{}
				c.lastGoodExitKey = ""
				c.mu.Unlock()
			}
			core.ClearVerifiedExit()
		}
	} else if cfg.ChannelMode == core.ChannelUpstream && !cfg.Upstream.IsValid() {
		core.ClearVerifiedExit()
		exitInfo = core.ExitInfo{
			Reachable: false,
			Message:   "尚未添加专属静态 IP",
		}
	} else {
		core.ClearVerifiedExit()
		exitInfo = core.ExitInfo{
			Reachable: false,
			Message:   "未检测到运行中的本地代理端口",
		}
	}

	c.mu.RLock()
	frozen := c.frozen
	wdActive := c.watchdogRun
	wfpLocked := c.wfpLocked
	r := c.relay
	c.mu.RUnlock()

	var relayPort, chainPort int
	relayActive := false
	usingBackup := false
	backupConfigured := cfg.BackupUpstream.IsValid()
	if r != nil && r.Port() > 0 {
		relayPort = r.Port()
		relayActive = true
		chainPort = r.LastChainPort()
		usingBackup = r.UsingBackup()
		if r.BackupConfigured() {
			backupConfigured = true
		}
	}

	tStats := core.LoadTrafficStats()
	daysLeft, expStatus, _ := core.EvaluateExpiry(cfg.ExpiresAt, time.Now())

	lockMode := c.adapter.KernelLockMode()
	if runtime.GOOS == "windows" && wfpLocked {
		lockMode = "Windows WFP 动态内核防火墙已焊死 + 急停守护"
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	events := core.LoadEvents()
	lastEvSummary := ""
	if len(events) > 0 {
		tStr := events[0].Time
		if len(tStr) > 6 {
			tStr = tStr[6:]
		}
		lastEvSummary = fmt.Sprintf("%s · %s", tStr, events[0].Title)
	}

	snap := core.StatusSnapshot{
		Version:              core.Version,
		Platform:             runtime.GOOS,
		Enabled:              cfg.Enabled,
		ChannelMode:          cfg.ChannelMode,
		UpstreamConfigured:   cfg.Upstream.IsValid(),
		UpstreamSummary:      cfg.Upstream.MaskedSummary(),
		UpstreamDialMode:     cfg.Upstream.DialMode,
		UsingBackupIP:        usingBackup,
		BackupConfigured:     backupConfigured,
		AllowClaudeOnly:      cfg.AllowClaudeOnly,
		ExpiresAt:            cfg.ExpiresAt,
		DaysRemaining:        daysLeft,
		ExpiryStatus:         expStatus,
		SubscriptionURL:      cfg.SubscriptionURL,
		TodayTrafficBytes:    tStats.TodayBytes,
		TotalTrafficBytes:    tStats.TotalBytes,
		BlockedDomainCount:   tStats.BlockedReqs,
		RelayPort:            relayPort,
		RelayActive:          relayActive,
		LocalChainPort:       chainPort,
		WatchdogActive:       wdActive,
		KernelLockMode:       lockMode,
		ProxyPort:            port,
		ProxyPortOpen:        portOpen,
		ProxyProtocol:        string(exitInfo.Protocol),
		AutoPort:             cfg.AutoPort,
		TunInterface:         tunIface,
		TunActive:            tunActive,
		ExitReachable:        exitInfo.Reachable,
		ExitIP:               exitInfo.RawIP,
		ExitIPMasked:         exitInfo.MaskedIP,
		ExitCountry:          exitInfo.CountryCode,
		ExitCountryName:      exitInfo.CountryName,
		ExitTimezone:         exitInfo.Timezone,
		ExitOrg:              exitInfo.Org,
		ExitNodeType:         exitInfo.NodeType,
		ExitNodeLabel:        exitInfo.NodeLabel,
		ExitLatencyMs:        exitInfo.LatencyMillis,
		TimezoneMode:         cfg.TimezoneMode,
		EffectiveTimezone:    effectiveTZ,
		LocaleAlign:          cfg.LocaleAlign,
		AutoStart:            c.adapter.IsAutoStartEnabled(),
		GuardDesktopLaunch:   cfg.GuardDesktopLaunch,
		ProtectIDEExtensions: cfg.ProtectIDEExtensions,
		FastTerminalLaunch:   cfg.FastTerminalLaunchEnabled(),
		OnboardingDone:       cfg.OnboardingDone,
		KernelAutoTask:       c.adapter.IsKernelAutoTaskInstalled(),
		PoolCount:            len(cfg.UpstreamPool),
		ProtectedIDEs:        protectedIDEs,
		ExitRestricted:       exitInfo.Restricted,
		StatusNote:           exitInfo.Message,
		ClaudeCLIPath:        cliPath,
		ClaudeAppPath:        appPath,
		ClaudeAppInstalled:   appPath != "",
		ClaudeAppRunning:     appRunning,
		ClaudeAppFrozen:      frozen,
		ElevationAvailable:   cfg.Enabled && c.adapter.ElevationAvailable(),
		LastEventSummary:     lastEvSummary,
		EventCount:           len(events),
		UpdatedAt:            time.Now().Format("15:04:05"),
	}

	c.mu.Lock()
	c.fillUpdateSnapshotLocked(&snap, cfg)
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

// RunSelfTest executes the honest 5-point anti-leak and IP purity drill:
//  1. IPv4 direct bypass kernel check (3-state: Blocked / Unverified / Open)
//  2. IPv6 direct bypass kernel check (3-state: Blocked / Unverified / Open)
//  3. Proxy/Relay exit country, ASN (ISP vs Hosting), and timezone check
//  4. Split-routing consistency check against claude.ai Cloudflare edge trace
//  5. Deep IP purity, native-vs-broadcast consistency, and RTT jitter score
func (c *Controller) RunSelfTest(ctx context.Context) core.SelfTestResult {
	cfg := core.LoadConfig()
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		_, _ = c.ensureRelayRunning(cfg)
	}
	port, portOpen := c.resolveActiveChannelPort(cfg)

	checkV4, directDetail := c.adapter.TestDirectLeakBlocked(ctx, port)
	checkV6, ipv6Detail := c.adapter.TestIPv6LeakBlocked(ctx)

	res := core.SelfTestResult{
		DirectLeakBlocked: checkV4 == core.LeakBlocked,
		DirectVerified:    checkV4 != core.LeakUnverified,
		IPv6LeakBlocked:   checkV6 == core.LeakBlocked,
		IPv6Verified:      checkV6 != core.LeakUnverified,
		RouteConsistent:   true,
		ChannelMode:       cfg.ChannelMode,
		ProxyPort:         port,
		DirectDetail:      directDetail,
		IPv6Detail:        ipv6Detail,
	}

	if !portOpen {
		core.ClearVerifiedExit()
		res.ProxyPassOK = false
		if cfg.ChannelMode == core.ChannelUpstream && !cfg.Upstream.IsValid() {
			res.ProxyDetail = "未配置专属静态 IP"
		} else {
			res.ProxyDetail = "当前未开启代理通道"
		}
		res.RouteDetail = "代理未开启，跳过分流路由核验"
		return res
	}

	probeCtx, cancel := context.WithTimeout(ctx, fullExitProbeTimeout(port))
	exitInfo := core.ProbeExitViaProxy(probeCtx, port)
	cancel()

	if !exitInfo.Reachable {
		core.ClearVerifiedExit()
		res.ProxyPassOK = false
		res.ProxyDetail = exitInfo.Message
		res.RouteDetail = "代理通道不可达，未能完成分流核验"
		return res
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	res.ExitCountry = exitInfo.CountryCode
	res.ExitCountryName = exitInfo.CountryName
	res.ExitIP = exitInfo.RawIP
	res.ExitIPMasked = exitInfo.MaskedIP
	res.ExitNodeLabel = exitInfo.NodeLabel
	res.EffectiveTimezone = effectiveTZ
	res.ExitRestricted = exitInfo.Restricted

	if exitInfo.Restricted {
		core.ClearVerifiedExit()
		res.ProxyPassOK = false
		res.ProxyDetail = fmt.Sprintf("通道已连但出口位于受限区：%s (%s)", exitInfo.CountryName, exitInfo.CountryCode)
		res.RouteDetail = "主出口已处于受限地区"
		core.AppendEvent("warn", "自检发现受限区节点", res.ProxyDetail)
		return res
	}

	routeCtx, cancelRoute := context.WithTimeout(ctx, 6*time.Second)
	claudeIP, claudeCC, traceOK := core.ProbeDomainExitTrace(routeCtx, port, exitInfo.Protocol, "https://claude.ai/cdn-cgi/trace")
	cancelRoute()

	if traceOK {
		if restricted, rName := core.IsRestrictedCountry(claudeCC); restricted {
			core.ClearVerifiedExit()
			res.ProxyPassOK = false
			res.RouteConsistent = false
			res.RouteDetail = fmt.Sprintf("分流危险：常规出口为 %s，但 claude.ai 实际走向受限区 %s (%s)！", exitInfo.CountryCode, rName, claudeIP)
			res.ProxyDetail = res.RouteDetail
			core.AppendEvent("block", "自检发现分流规则漏配", res.RouteDetail)
			return res
		}
		if !strings.EqualFold(claudeCC, exitInfo.CountryCode) {
			res.RouteConsistent = true
			res.RouteDetail = fmt.Sprintf("常规出口 %s，claude.ai 独立走向 %s (%s)", exitInfo.CountryCode, core.CountryDisplayName(claudeCC), claudeIP)
		} else if claudeIP != "" && exitInfo.RawIP != "" && claudeIP != exitInfo.RawIP {
			res.RouteConsistent = true
			res.RouteDetail = fmt.Sprintf("claude.ai 已独立分流至 %s (%s)", core.CountryDisplayName(claudeCC), claudeIP)
		} else {
			res.RouteConsistent = true
			res.RouteDetail = "claude.ai 路由出口与主节点一致"
		}
	} else {
		res.RouteDetail = "未能读取边缘路由回执（出口国家校验已通过）"
	}

	purityCtx, cancelPurity := context.WithTimeout(ctx, 6500*time.Millisecond)
	purity := core.ProbeIPPurity(purityCtx, port, exitInfo.Protocol, exitInfo)
	cancelPurity()
	core.ApplyPurityToExit(&exitInfo, purity)
	res.Purity = &purity
	c.mu.Lock()
	purityCopy := purity
	c.lastPurity = &purityCopy
	c.mu.Unlock()

	if exitInfo.Restricted {
		core.ClearVerifiedExit()
		res.ExitRestricted = true
		res.ProxyPassOK = false
		res.ProxyDetail = fmt.Sprintf("通道已连但出口位于受限区：%s (%s)", exitInfo.CountryName, exitInfo.CountryCode)
		res.RouteDetail = "主出口处于受限地区"
		core.AppendEvent("warn", "自检发现受限区节点", res.ProxyDetail)
		return res
	}

	res.ProxyPassOK = true
	_ = core.SaveVerifiedExit(cfg, port, exitInfo)
	nodeTag := ""
	if exitInfo.NodeLabel != "" {
		nodeTag = " · " + exitInfo.NodeLabel
	}
	tzTag := ""
	if effectiveTZ != "" {
		tzTag = " · " + effectiveTZ
	}
	res.ProxyDetail = fmt.Sprintf("经 127.0.0.1:%d → %s (%s%s)%s", port, exitInfo.CountryName, exitInfo.DisplayIP(), nodeTag, tzTag)
	core.AppendEvent("info", "防漏自检完成", res.ProxyDetail)
	return res
}

func (c *Controller) BuildSupportReport() string {
	c.mu.RLock()
	snap := c.lastSnapshot
	var purity *core.PurityResult
	if c.lastPurity != nil {
		cp := *c.lastPurity
		purity = &cp
	}
	c.mu.RUnlock()

	if snap.Version == "" {
		cfg := core.LoadConfig()
		snap = core.StatusSnapshot{
			Version:            core.Version,
			Platform:           runtime.GOOS,
			Enabled:            cfg.Enabled,
			ChannelMode:        cfg.ChannelMode,
			UpstreamConfigured: cfg.Upstream.IsValid(),
			UpstreamSummary:    cfg.Upstream.MaskedSummary(),
			UpstreamDialMode:   cfg.Upstream.DialMode,
			TimezoneMode:       cfg.TimezoneMode,
			LocaleAlign:        cfg.LocaleAlign,
			UpdatedAt:          time.Now().Format("15:04:05"),
		}
	}

	rawEvents := core.LoadEvents()
	recentLines := make([]string, 0, 3)
	for _, ev := range rawEvents {
		line := strings.TrimSpace(fmt.Sprintf("%s [%s] %s · %s", ev.Time, strings.ToUpper(ev.Level), ev.Title, ev.Detail))
		recentLines = append(recentLines, line)
		if len(recentLines) >= 3 {
			break
		}
	}
	return core.FormatSupportDiagReport(snap, purity, recentLines)
}

func (c *Controller) ListProfiles() []core.AccountProfile {
	return core.LoadProfiles()
}

func (c *Controller) SaveProfile(p core.AccountProfile) ([]core.AccountProfile, error) {
	list, err := core.UpsertProfile(p)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(p.ID) != "" {
		if p.ChannelMode != core.ProfileChannelUpstream || !p.Upstream.IsValid() {
			c.stopProfileRelay(p.ID)
		} else {
			c.mu.RLock()
			r := c.profileRelays[p.ID]
			c.mu.RUnlock()
			if r != nil && r.Port() > 0 {
				r.UpdateUpstream(p.Upstream)
			}
		}
	}
	return list, nil
}

func (c *Controller) RemoveProfile(id string) ([]core.AccountProfile, error) {
	c.stopProfileRelay(strings.TrimSpace(id))
	return core.DeleteProfile(id)
}

func (c *Controller) LaunchProfile(ctx context.Context, id string) error {
	id = strings.TrimSpace(id)
	profiles := core.LoadProfiles()
	var prof *core.AccountProfile
	for i := range profiles {
		if profiles[i].ID == id {
			prof = &profiles[i]
			break
		}
	}
	if prof == nil {
		return fmt.Errorf("未找到对应的账号分身 (%s)", id)
	}

	appPath := c.adapter.FindClaudeDesktopApp()
	if appPath == "" {
		return fmt.Errorf("未在电脑上找到已安装的 Claude 桌面客户端")
	}

	dataDir := core.ProfileDataDir(prof.ID)
	if dataDir == "" {
		return fmt.Errorf("分身数据目录路径校验未通过")
	}

	cfg := core.LoadConfig()
	var port int
	var portOpen bool

	if prof.ChannelMode == core.ProfileChannelUpstream && prof.Upstream.IsValid() {
		rPort, err := c.ensureProfileRelay(prof.ID, prof.Upstream, cfg.AllowClaudeOnly)
		if err != nil {
			return fmt.Errorf("无法启动分身专属通道: %w", err)
		}
		port = rPort
		portOpen = true
	} else {
		if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
			if _, err := c.ensureRelayRunning(cfg); err != nil {
				return err
			}
		}
		port, portOpen = c.resolveActiveChannelPort(cfg)
		if !portOpen {
			core.AppendEvent("block", "阻止分身裸连启动", fmt.Sprintf("分身=%s 未检测到可用通道", prof.Name))
			return fmt.Errorf("未检测到可用代理或专属 IP 通道，已阻止启动分身「%s」防止真实 IP 暴露", prof.Name)
		}
	}

	profileProbeTimeout := 4800 * time.Millisecond
	if core.IsGuardRelayPort(port) {
		profileProbeTimeout = 8 * time.Second
	}
	probeCtx, cancel := context.WithTimeout(ctx, profileProbeTimeout)
	exitInfo := core.ProbeExitViaProxy(probeCtx, port)
	cancel()

	usingProfileUpstream := prof.ChannelMode == core.ProfileChannelUpstream && prof.Upstream.IsValid()
	if !exitInfo.Reachable {
		if !usingProfileUpstream {
			core.ClearVerifiedExit()
		}
		core.AppendEvent("block", "阻止分身启动", fmt.Sprintf("%s: %s", prof.Name, exitInfo.Message))
		return fmt.Errorf("%s，已阻止启动分身「%s」", exitInfo.Message, prof.Name)
	}
	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		if !usingProfileUpstream {
			core.ClearVerifiedExit()
		}
		core.AppendEvent("block", "地域红线拦截分身", fmt.Sprintf("%s · %s (%s)", prof.Name, exitInfo.CountryName, exitInfo.DisplayIP()))
		return fmt.Errorf("分身「%s」当前出口位于受限高危地区 [%s · %s]，请更换节点后再启动", prof.Name, exitInfo.CountryName, exitInfo.DisplayIP())
	}
	if !usingProfileUpstream && !exitInfo.Restricted {
		_ = core.SaveVerifiedExit(cfg, port, exitInfo)
	}

	profCfg := cfg
	if strings.TrimSpace(prof.TimezoneMode) != "" {
		profCfg.TimezoneMode = prof.TimezoneMode
	}
	effectiveTZ := core.ResolveEffectiveTimezone(profCfg, exitInfo)
	if err := LaunchIsolatedClaudeDesktop(appPath, dataDir, core.ProxyURL(port, exitInfo.Protocol), effectiveTZ, cfg.LocaleAlign); err != nil {
		return err
	}

	prof.LastUsedAt = time.Now().Format("2006-01-02 15:04")
	_, _ = core.UpsertProfile(*prof)
	core.AppendEvent("info", "启动独立账号分身", fmt.Sprintf("%s · %s (%s)", prof.Name, exitInfo.CountryName, exitInfo.DisplayIP()))
	return nil
}

func (c *Controller) recordDesktopLaunch(appPath string, port int, proxyURL string, effectiveTZ string, localeAlign bool) {
	st := c.adapter.InspectClaudeDesktop(appPath, port, proxyURL)
	c.mu.Lock()
	c.lastDesktopLaunch = desktopLaunchMeta{
		PIDs:        append([]int(nil), st.MainPIDs...),
		ProxyURL:    strings.TrimSpace(proxyURL),
		EffectiveTZ: strings.TrimSpace(effectiveTZ),
		LocaleAlign: localeAlign,
	}
	c.mu.Unlock()
}

func (c *Controller) desktopEnvChanged(mainPIDs []int, effectiveTZ string, localeAlign bool) bool {
	c.mu.RLock()
	meta := c.lastDesktopLaunch
	c.mu.RUnlock()
	if meta.ProxyURL == "" {
		return false
	}
	if len(meta.PIDs) > 0 && len(mainPIDs) > 0 && !slices.Equal(meta.PIDs, mainPIDs) {
		return false
	}
	return meta.EffectiveTZ != strings.TrimSpace(effectiveTZ) || meta.LocaleAlign != localeAlign
}

func buildDesktopRestartPrompt(reason DesktopRestartReason, currentProxy, targetProxy string) (title, message, confirmLabel string) {
	switch reason {
	case RestartUnprotected:
		return "重启 Claude 以接入保护？",
			"当前打开的 Claude 未接入防直连代理，存在真实 IP 暴露风险。重启后将立即切换到当前安全通道（未发送草稿请先保存）。",
			"安全重启"
	case RestartProxyChange:
		cur := strings.TrimSpace(currentProxy)
		if cur == "" {
			cur = "旧代理通道"
		}
		return "重启 Claude 以切换代理？",
			fmt.Sprintf("当前打开的 Claude 仍在使用 %s，需要重启才能切换到 %s（独立账号分身不受影响）。", cur, strings.TrimSpace(targetProxy)),
			"重启并切换"
	default:
		return "重启 Claude 使设置生效？",
			"虚拟时区或语言对齐设置已变更，需要重启 Claude 才能生效。点取消可保持现有窗口继续使用。",
			"重启 Claude"
	}
}

func (c *Controller) OpenClaudeDesktop(ctx context.Context) error {
	_, err := c.openClaudeDesktop(ctx, true, false)
	return err
}

// OpenClaudeDesktopInteractive verifies the active proxy/exit, inspects any already-running
// main Claude Desktop process (macOS & Windows), and either launches fresh, focuses the
// matching window, asks the UI to confirm a restart (when allowRestart is false and proxy,
// protection, or TZ/locale differs), or performs a clean main-process restart.
func (c *Controller) OpenClaudeDesktopInteractive(ctx context.Context, allowRestart bool) (OpenClaudeOutcome, error) {
	return c.openClaudeDesktop(ctx, allowRestart, false)
}

// ConfirmRestartClaudeDesktop completes a restart after the user confirmed the UI prompt,
// reusing the just-verified exit if it is still fresh (<30s) and unchanged for a snappy restart.
func (c *Controller) ConfirmRestartClaudeDesktop(ctx context.Context) (OpenClaudeOutcome, error) {
	return c.openClaudeDesktop(ctx, true, true)
}

func (c *Controller) openClaudeDesktop(ctx context.Context, allowRestart bool, reuseFreshExit bool) (OpenClaudeOutcome, error) {
	appPath := c.adapter.FindClaudeDesktopApp()
	if appPath == "" {
		return OpenClaudeOutcome{}, fmt.Errorf("未在电脑上找到已安装的 Claude 桌面客户端")
	}

	cfg := core.LoadConfig()
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		if _, err := c.ensureRelayRunning(cfg); err != nil {
			return OpenClaudeOutcome{}, err
		}
	}

	port, portOpen := c.resolveActiveChannelPort(cfg)
	if !portOpen {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "阻止桌面端裸连启动", "未检测到可用代理或专属 IP 通道")
		if cfg.ChannelMode == core.ChannelUpstream {
			return OpenClaudeOutcome{}, fmt.Errorf("请先配置可用的专属静态 IP 后再启动 Claude")
		}
		return OpenClaudeOutcome{}, fmt.Errorf("未检测到运行中的代理软件，已阻止启动 Claude 防止真实 IP 直连暴露")
	}

	var exitInfo core.ExitInfo
	reused := false
	if reuseFreshExit && !c.isFrozen() {
		if cached, ok := core.LoadFreshVerifiedExit(cfg, port, 30*time.Second); ok {
			exitInfo = cached
			reused = true
		}
	}
	if !reused {
		probeCtx, cancel := context.WithTimeout(ctx, fullExitProbeTimeout(port))
		exitInfo = c.probeExit(probeCtx, port)
		cancel()
	}

	if !exitInfo.Reachable {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "阻止桌面端启动", exitInfo.Message)
		return OpenClaudeOutcome{}, fmt.Errorf("%s，已阻止启动 Claude", exitInfo.Message)
	}
	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "地域红线拦截桌面端", fmt.Sprintf("%s (%s)", exitInfo.CountryName, exitInfo.DisplayIP()))
		return OpenClaudeOutcome{}, fmt.Errorf("当前节点位于受限高危地区 [%s · %s]，请切换至美/日/新等支持地区后再启动", exitInfo.CountryName, exitInfo.DisplayIP())
	}
	if !exitInfo.Restricted {
		_ = core.SaveVerifiedExit(cfg, port, exitInfo)
	}

	proxyURL := core.ProxyURL(port, exitInfo.Protocol)
	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	state := c.adapter.InspectClaudeDesktop(appPath, port, proxyURL)

	if !state.MainRunning {
		if c.isFrozen() {
			c.adapter.ThawClaudeDesktop()
			c.clearFrozen()
		}
		if err := c.adapter.LaunchClaudeDesktopSafe(appPath, port, proxyURL, effectiveTZ, cfg.LocaleAlign); err != nil {
			return OpenClaudeOutcome{}, err
		}
		c.recordDesktopLaunch(appPath, port, proxyURL, effectiveTZ, cfg.LocaleAlign)
		return OpenClaudeOutcome{Action: "launched"}, nil
	}

	reason := RestartNone
	switch {
	case state.Unprotected:
		reason = RestartUnprotected
	case !state.SameProxy:
		reason = RestartProxyChange
	case c.desktopEnvChanged(state.MainPIDs, effectiveTZ, cfg.LocaleAlign):
		reason = RestartEnvChange
	}

	if reason == RestartNone {
		if c.isFrozen() {
			c.adapter.ThawClaudeDesktop()
			c.clearFrozen()
		}
		if err := c.adapter.LaunchClaudeDesktopSafe(appPath, port, proxyURL, effectiveTZ, cfg.LocaleAlign); err != nil {
			return OpenClaudeOutcome{}, err
		}
		return OpenClaudeOutcome{Action: "focused"}, nil
	}

	if !allowRestart {
		title, msg, confirmLabel := buildDesktopRestartPrompt(reason, state.CurrentProxy, proxyURL)
		return OpenClaudeOutcome{
			Action:        "confirm_restart",
			RestartReason: reason,
			PromptTitle:   title,
			PromptMessage: msg,
			ConfirmLabel:  confirmLabel,
		}, nil
	}

	if c.isFrozen() {
		c.adapter.ThawClaudeDesktop()
		c.clearFrozen()
	}
	if err := c.adapter.RestartClaudeDesktopSafe(appPath, port, proxyURL, effectiveTZ, cfg.LocaleAlign); err != nil {
		return OpenClaudeOutcome{}, err
	}
	c.recordDesktopLaunch(appPath, port, proxyURL, effectiveTZ, cfg.LocaleAlign)
	return OpenClaudeOutcome{Action: "restarted", RestartReason: reason}, nil
}

func (c *Controller) RunCLIShim(args []string) int {
	realClaude := c.adapter.FindRealClaudeCLI(core.BinDir())
	if realClaude == "" {
		fmt.Fprintln(os.Stderr, "⛔ [Furci] 未在系统中找到已安装的 claude (Claude Code) 命令。")
		return 127
	}
	return c.runProtectedBinary(realClaude, args, true)
}

func (c *Controller) RunIDEWrapper(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "⛔ [Furci] IDE wrapper missing target executable.")
		return 127
	}
	return c.runProtectedBinary(args[0], args[1:], false)
}

func (c *Controller) runProtectedBinary(targetBin string, args []string, printBanner bool) int {
	_, _ = core.ApplyPresetIfNeeded(c.selfExe)
	cfg := core.LoadConfig()

	if !cfg.Enabled {
		return execPassthrough(targetBin, args)
	}

	keepAliveRelay := false
	port, portOpen := c.resolveActiveChannelPort(cfg)

	if cfg.ChannelMode == core.ChannelUpstream && !portOpen && cfg.Upstream.IsValid() {
		inProcRelay := core.NewRelayServer(
			cfg.Upstream,
			c.adapter.DetectSystemProxyPort,
			core.WithAllowClaudeOnly(cfg.AllowClaudeOnly),
			core.WithBackupUpstream(cfg.BackupUpstream),
			core.WithTrafficMeter(core.DefaultTrafficMeter()),
			core.WithTunActiveFunc(c.isTunActive),
		)
		if rPort, err := inProcRelay.Start(); err == nil {
			defer func() {
				inProcRelay.Stop()
				core.DefaultTrafficMeter().Flush()
			}()
			port = rPort
			portOpen = true
			keepAliveRelay = true
		}
	}

	if len(args) > 0 && (args[0] == "--version" || args[0] == "-v" || args[0] == "--help" || args[0] == "-h") {
		return c.adapter.ExecProtectedClaudeCLI(targetBin, args, port, core.ResolveEffectiveTimezone(cfg, core.ExitInfo{}), cfg.LocaleAlign, keepAliveRelay)
	}

	if !portOpen {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "拦截 Claude Code 裸连启动", "未检测到运行中的本地代理或专属 IP 通道")
		fmt.Fprintln(os.Stderr, "")
		if cfg.ChannelMode == core.ChannelUpstream {
			fmt.Fprintln(os.Stderr, "⛔ [Furci 防直连拦截] 尚未配置可用的专属静态 IP！")
			fmt.Fprintln(os.Stderr, "   请先在 Furci 面板中粘贴添加专属 IP，或切换回「本地代理」模式。")
		} else {
			fmt.Fprintln(os.Stderr, "⛔ [Furci 防直连拦截] 未检测到运行中的代理软件！")
			fmt.Fprintln(os.Stderr, "   当前本地代理端口未开启，已阻止启动 Claude Code 以防暴露国内真实 IP。")
			fmt.Fprintln(os.Stderr, "   👉 请先打开代理软件（小火箭 / Clash / Surge / v2rayN 等）连稳节点后再试。")
		}
		fmt.Fprintln(os.Stderr, "")
		return 78
	}

	var exitInfo core.ExitInfo
	usedFastCache := false
	if cfg.FastTerminalLaunchEnabled() && !c.isFrozen() {
		if cached, ok := core.LoadFreshVerifiedExit(cfg, port, core.DefaultVerifiedExitMaxAge); ok {
			exitInfo = cached
			usedFastCache = true
		}
	}
	if !usedFastCache {
		ctx, cancel := context.WithTimeout(context.Background(), fullExitProbeTimeout(port))
		exitInfo = cliProbeExitFn(ctx, port)
		cancel()
	}

	if !exitInfo.Reachable {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "拦截 Claude Code 启动", exitInfo.Message)
		fmt.Fprintf(os.Stderr, "\n⛔ [Furci 防直连拦截] %s (127.0.0.1:%d)\n   已阻止启动 Claude Code，请检查专属 IP 或代理节点状态后再试。\n\n", exitInfo.Message, port)
		return 78
	}

	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "地域红线拦截 Claude Code", fmt.Sprintf("%s (%s)", exitInfo.CountryName, exitInfo.DisplayIP()))
		fmt.Fprintf(os.Stderr, "\n⛔ [Furci 地域红线拦截] %s (%s)\n   Anthropic 严禁从中国大陆/香港/澳门等受限地区访问，请切换至美/日/新等支持地区节点！\n\n", exitInfo.Message, exitInfo.DisplayIP())
		return 78
	}

	if cfg.ChannelMode == core.ChannelLocal && !exitInfo.Protocol.SupportsHTTP() {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "拦截纯 SOCKS5 端口 CLI 启动", fmt.Sprintf("127.0.0.1:%d 仅支持 SOCKS5", port))
		fmt.Fprintf(os.Stderr, "\n⛔ [Furci 防直连拦截] 本地端口 127.0.0.1:%d 只支持 SOCKS5，Claude Code 需要 HTTP 代理。\n   请在代理软件中改用 mixed / HTTP 端口，或在 Furci「网络」页配置专属静态 IP。\n\n", port)
		return 78
	}

	if !usedFastCache && !exitInfo.Restricted {
		_ = core.SaveVerifiedExit(cfg, port, exitInfo)
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	if printBanner {
		tzHint := "系统默认"
		if effectiveTZ != "" {
			tzHint = effectiveTZ
		}
		modeTag := "本地代理"
		if cfg.ChannelMode == core.ChannelUpstream {
			modeTag = "专属IP"
		}
		fmt.Fprintf(os.Stderr, "🛡️ [Furci] 防直连已锁定(%s) · 出口 %s (%s) · 时区 %s · 通道 http://127.0.0.1:%d\n", modeTag, exitInfo.CountryCode, exitInfo.DisplayIP(), tzHint, port)
	}
	return c.adapter.ExecProtectedClaudeCLI(targetBin, args, port, effectiveTZ, cfg.LocaleAlign, keepAliveRelay)
}

// claudePaths lists the Claude executables the kernel filters cover.
func (c *Controller) claudePaths() []string {
	var paths []string
	if cli := c.adapter.FindRealClaudeCLI(core.BinDir()); cli != "" {
		paths = append(paths, cli)
	}
	if app := c.adapter.FindClaudeDesktopApp(); app != "" {
		paths = append(paths, app)
	}
	return paths
}

// EnableElevatedFirewall asks Windows once for administrator rights, for a
// helper that holds the WFP kernel filters while the guard runs; the guard
// and Claude keep running without them. Protection must be on.
func (c *Controller) EnableElevatedFirewall(ctx context.Context) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	if !cfg.Enabled {
		return c.RefreshStatus(ctx), fmt.Errorf("请先开启防直连保护")
	}
	if err := c.adapter.StartElevatedFirewall(c.selfExe, c.claudePaths()); err != nil {
		return c.RefreshStatus(ctx), err
	}
	if (cfg.AutoStart || cfg.KernelAutoTask) && c.adapter.IsKernelAutoTaskInstalled() && !cfg.KernelAutoTask {
		cfg.KernelAutoTask = true
		_ = core.SaveConfig(cfg)
	}
	port, _ := c.resolveActiveChannelPort(cfg)
	c.applyKernelFirewall(port)
	core.AppendEvent("info", "已启用内核级拦截", "管理员助手进程已挂载 WFP 规则，Claude 仍以普通权限运行")
	return c.RefreshStatus(ctx), nil
}

func (c *Controller) applyKernelFirewall(port int) {
	locked := c.adapter.EnableKernelFirewall(c.claudePaths(), port)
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

// watchdogLoop combines zero-subprocess 2s stat/sysctl checks, 400ms debounced OS network
// notifications, bare-launch safe takeover, proxy drop freeze, and mid-session restricted-region freeze.
func watchdogCfgSignature(cfg core.Config) string {
	return fmt.Sprint(cfg.ChannelMode, cfg.AutoPort, cfg.CustomPort, cfg.Upstream.Key(), cfg.BackupUpstream.Key(), cfg.AllowClaudeOnly)
}

func syncWatchdogCfgSig(prevSig, nextSig string, consecutiveProbeFails *int) string {
	if prevSig != nextSig {
		*consecutiveProbeFails = 0
	}
	return nextSig
}

func (c *Controller) freezeOnWatchdogExit(ctx context.Context, exitInfo core.ExitInfo) {
	core.ClearVerifiedExit()
	if exitInfo.Restricted {
		c.mu.Lock()
		c.lastGoodExit = core.ExitInfo{}
		c.lastGoodExitAt = time.Time{}
		c.lastGoodExitKey = ""
		c.mu.Unlock()
	}
	if c.adapter.FreezeClaudeDesktop() {
		c.markFrozen(exitInfo.Message)
		title := "节点异常触发急停"
		body := "检测到代理出口不可达，已暂停 Claude 桌面端。"
		if exitInfo.Restricted {
			title = "误切受限地区节点急停"
			body = fmt.Sprintf("检测到出口切换至 %s (%s)，已紧急冻结 Claude 防止账号受限，切回合规节点后自动恢复。", exitInfo.CountryName, exitInfo.DisplayIP())
		}
		core.AppendEvent("block", title, body)
		if c.notify != nil {
			c.notify(title, body)
		}
		c.RefreshStatus(ctx)
	}
}

// evaluateWatchdogProbe evaluates local channel health and outbound region/reachability for the watchdog.
// Safety invariants:
//   - !channelHealthy: freeze immediately on the 1st check.
//   - exitInfo.Restricted && cfg.BlockRestrictedRegions: freeze immediately on the 1st detection and reset consecutiveProbeFails.
//   - channelHealthy && !exitInfo.Reachable && !exitInfo.Restricted: debounce transient cross-border probe timeouts;
//     strikes 1 and 2 do not freeze; strike >= 3 performs one immediate full ProbeExitViaProxy retry before freezing.
func (c *Controller) evaluateWatchdogProbe(
	ctx context.Context,
	cfg core.Config,
	port int,
	channelHealthy bool,
	probeDue bool,
	consecutiveProbeFails *int,
) {
	// 1. Instant freeze on proxy/relay disconnect
	if !channelHealthy {
		*consecutiveProbeFails = 0
		core.ClearVerifiedExit()
		if !c.isFrozen() {
			if c.adapter.FreezeClaudeDesktop() {
				c.markFrozen("代理断开急停")
				core.AppendEvent("block", "代理断开触发急停", "已暂停 Claude 桌面端发包，恢复代理后自动解冻")
				if c.notify != nil {
					c.notify("Claude 防直连急停已触发", "检测到代理通道断开，已暂停 Claude 桌面端发包防止真实 IP 暴露。")
				}
				c.RefreshStatus(ctx)
			}
		}
		return
	}

	// 2. Automatic thaw once a compliant non-restricted exit is restored (throttled via probeDue)
	if c.isFrozen() {
		if !probeDue {
			return
		}
		probeCtx, cancel := context.WithTimeout(ctx, watchdogCountryProbeTimeout(port))
		exitInfo := c.probeCountry(probeCtx, port)
		cancel()
		if exitInfo.Reachable && (!cfg.BlockRestrictedRegions || !exitInfo.Restricted) {
			*consecutiveProbeFails = 0
			c.adapter.ThawClaudeDesktop()
			c.clearFrozen()
			if !exitInfo.Restricted {
				_ = core.SaveVerifiedExit(cfg, port, exitInfo)
			}
			core.AppendEvent("info", "安全出口恢复解冻", fmt.Sprintf("%s (%s)", exitInfo.CountryName, exitInfo.DisplayIP()))
			if c.notify != nil {
				c.notify("Claude 防直连已恢复", fmt.Sprintf("检测到安全代理出口恢复 (%s)，已自动解除 Claude 桌面端暂停。", exitInfo.CountryName))
			}
			c.RefreshStatus(ctx)
		} else {
			core.ClearVerifiedExit()
		}
		return
	}

	// 3. Mid-session region drift & consecutive-timeout debounced check
	if !probeDue {
		return
	}

	probeCtx, cancel := context.WithTimeout(ctx, watchdogCountryProbeTimeout(port))
	exitInfo := c.probeCountry(probeCtx, port)
	cancel()

	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		*consecutiveProbeFails = 0
		c.freezeOnWatchdogExit(ctx, exitInfo)
		return
	}

	if exitInfo.Reachable {
		*consecutiveProbeFails = 0
		if !exitInfo.Restricted {
			_ = core.SaveVerifiedExit(cfg, port, exitInfo)
		}
		return
	}

	*consecutiveProbeFails++
	if *consecutiveProbeFails < watchdogFreezeStrikeThreshold {
		return
	}

	retryCtx, cancelRetry := context.WithTimeout(ctx, watchdogRetryProbeTimeout(port))
	retryInfo := c.probeExit(retryCtx, port)
	cancelRetry()

	if cfg.BlockRestrictedRegions && retryInfo.Restricted {
		*consecutiveProbeFails = 0
		c.freezeOnWatchdogExit(ctx, retryInfo)
		return
	}
	if retryInfo.Reachable {
		*consecutiveProbeFails = 0
		if !retryInfo.Restricted {
			_ = core.SaveVerifiedExit(cfg, port, retryInfo)
		}
		return
	}

	if retryInfo.Message != "" {
		exitInfo = retryInfo
	}
	*consecutiveProbeFails = 0
	c.freezeOnWatchdogExit(ctx, exitInfo)
}

func (c *Controller) watchdogLoop(ctx context.Context) {
	netEvents := make(chan struct{}, 1)
	go c.adapter.WatchNetworkChanges(ctx, netEvents)

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	const settle = 400 * time.Millisecond
	debounce := time.NewTimer(settle)
	debounce.Stop()

	type netState struct {
		port    int
		open    bool
		tun     bool
		sysPort int
		at      time.Time
		cfgSig  string
	}
	var st netState
	var lastRegionProbe time.Time
	var consecutiveProbeFails int

	checkNow := func(full bool) {
		cfg := c.cfg.Get()
		if !cfg.Enabled {
			consecutiveProbeFails = 0
			return
		}
		if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
			_, _ = c.ensureRelayRunning(cfg)
		}

		c.mu.RLock()
		currentlyFrozen := c.frozen
		lastTO := c.lastTakeover
		c.mu.RUnlock()

		appRunning := c.adapter.IsClaudeDesktopRunning()
		if !currentlyFrozen && !appRunning {
			st = netState{}
			consecutiveProbeFails = 0
			return
		}

		cfgSig := watchdogCfgSignature(cfg)
		if st.cfgSig != cfgSig {
			syncWatchdogCfgSig(st.cfgSig, cfgSig, &consecutiveProbeFails)
		}
		channelHealthy := st.open
		if cfg.ChannelMode == core.ChannelLocal {
			channelHealthy = st.open && (st.tun || st.sysPort > 0)
		}
		stale := 30 * time.Second
		if !channelHealthy {
			stale = 6 * time.Second
		}

		if full || st.at.IsZero() || time.Since(st.at) > stale || st.cfgSig != cfgSig {
			if cfg.ChannelMode == core.ChannelUpstream {
				port, open := c.resolveActiveChannelPort(cfg)
				st = netState{port: port, open: open, at: time.Now(), cfgSig: cfgSig}
			} else {
				sysPort := c.adapter.DetectSystemProxyPort()
				port, open := core.DetectProxyPort(cfg, func() int { return sysPort })
				_, tun := c.adapter.DetectTunInterface()
				st = netState{port: port, open: open, tun: tun, sysPort: sysPort, at: time.Now(), cfgSig: cfgSig}
			}
		} else {
			st.open = core.IsLocalPortOpen(st.port, 300*time.Millisecond)
		}

		channelHealthy = st.open
		if cfg.ChannelMode == core.ChannelLocal {
			channelHealthy = st.open && (st.tun || st.sysPort > 0)
		}

		// 1. Bare-launch detection & automatic safe takeover when Claude Desktop is opened directly from Dock/Desktop
		if !currentlyFrozen && appRunning && cfg.GuardDesktopLaunch && time.Since(lastTO) > 15*time.Second {
			if c.adapter.IsClaudeDesktopUnprotected() {
				c.mu.Lock()
				c.lastTakeover = time.Now()
				c.mu.Unlock()

				if !channelHealthy {
					if c.adapter.FreezeClaudeDesktop() {
						c.markFrozen("无代理裸开急停")
						core.AppendEvent("block", "阻止桌面端裸开直连", "检测到未开代理直接打开 Claude，已紧急冻结进程")
						if c.notify != nil {
							c.notify("已阻止 Claude 裸奔发包", "检测到代理未就绪时直接打开了 Claude，已自动暂停进程防止真实 IP 暴露。")
						}
						c.RefreshStatus(ctx)
					}
					return
				}

				probeCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
				exitInfo := c.probeExit(probeCtx, st.port)
				cancel()
				if exitInfo.Reachable && (!cfg.BlockRestrictedRegions || !exitInfo.Restricted) {
					if !exitInfo.Restricted {
						_ = core.SaveVerifiedExit(cfg, st.port, exitInfo)
					}
					if appPath := c.adapter.FindClaudeDesktopApp(); appPath != "" {
						c.adapter.TerminateClaudeDesktop()
						proxyURL := core.ProxyURL(st.port, exitInfo.Protocol)
						effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
						if c.adapter.LaunchClaudeDesktopSafe(appPath, st.port, proxyURL, effectiveTZ, cfg.LocaleAlign) == nil {
							c.recordDesktopLaunch(appPath, st.port, proxyURL, effectiveTZ, cfg.LocaleAlign)
							core.AppendEvent("info", "桌面端裸开自动接管", fmt.Sprintf("已自动重启并锁定至 127.0.0.1:%d (%s)", st.port, exitInfo.CountryCode))
							if c.notify != nil {
								c.notify("Claude 已自动切换为受保护模式", fmt.Sprintf("已自动注入防直连代理锁与虚拟时区 (%s)。", exitInfo.CountryName))
							}
							c.RefreshStatus(ctx)
							return
						}
					}
				} else if exitInfo.Restricted {
					core.ClearVerifiedExit()
					if c.adapter.FreezeClaudeDesktop() {
						c.markFrozen("受限地区急停")
						core.AppendEvent("block", "阻止受限地区裸开桌面端", fmt.Sprintf("%s (%s)", exitInfo.CountryName, exitInfo.DisplayIP()))
						if c.notify != nil {
							c.notify("Claude 地域红线急停", fmt.Sprintf("检测到当前节点位于 %s，已冻结桌面端防止封号。", exitInfo.CountryName))
						}
						c.RefreshStatus(ctx)
					}
					return
				} else {
					core.ClearVerifiedExit()
				}
			}
		}

		now := c.now()
		probeDue := watchdogProbeDue(currentlyFrozen, full, lastRegionProbe, now)
		if probeDue {
			lastRegionProbe = now
		}
		c.evaluateWatchdogProbe(ctx, cfg, st.port, channelHealthy, probeDue, &consecutiveProbeFails)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-netEvents:
			core.ClearVerifiedExit()
			debounce.Reset(settle)
		case <-debounce.C:
			core.ClearVerifiedExit()
			c.forgetLocalProxies()
			checkNow(true)
			c.RefreshStatus(ctx)
		case <-ticker.C:
			checkNow(false)
		}
	}
}
