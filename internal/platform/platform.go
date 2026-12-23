package platform

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"furci/internal/core"
)

// Adapter abstracts OS-specific anti-leak enforcement across macOS and Windows.
type Adapter interface {
	DetectSystemProxyPort() int
	DetectSystemProxies() []OSProxyCandidate
	DetectLocalProxyAppName(port int) string
	IsKernelWFPActive() bool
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

// Optional cross-platform adapter hooks implemented on macOS/Windows production adapters
// with safe fallbacks for lightweight test mocks.
type mainDesktopTerminator interface {
	TerminateMainClaudeDesktop(appPath string, proxyPort int, proxyURL string) bool
}

type ideWrapperExecutor interface {
	ExecProtectedClaudeIDEWithProto(realClaude string, args []string, proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int
}

// autoStartSwitch is an adapter of a system whose settings can switch Furci's autostart off while
// leaving it installed, as Windows does in Task Manager.
type autoStartSwitch interface {
	AutoStartSwitchedOff() bool
}

// desktopGapAdapter is an adapter of a system whose kernel does not keep Claude Desktop from going
// online past the gateway, as macOS. Claude does so to update itself, and then heeds nothing but the
// system's proxy. DesktopGapCovered reports whether there is one, or a TUN.
type desktopGapAdapter interface {
	DesktopGapCovered() bool
}

// duetGuardAdapter is an optional adapter hook for companion protection of
// Claude Duet (macOS), which relies on the OS system proxy / TUN rather than
// CLI/Electron proxy flags.
type duetGuardAdapter interface {
	FindClaudeDuetApp() string
	IsClaudeDuetRunning() bool
	FreezeClaudeDuet() bool
	ThawClaudeDuet() bool
}

type idePassthroughExecutor interface {
	ExecPassthroughClaudeIDE(realClaude string, args []string) int
}

type cliProtoExecutor interface {
	ExecProtectedClaudeCLIWithProto(realClaude string, args []string, proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int
}

// localCheckTimeout is how long the watchdog waits for a port on this computer to answer. A closed one is
// refused at once, so this only matters to a computer that is very busy, as while Claude starts: taking
// it for a proxy client that is gone would stop Claude for a moment, and alarm the user. Windows, though,
// goes on trying a closed port for two seconds.
var localCheckTimeout = map[bool]time.Duration{true: 300 * time.Millisecond, false: 2 * time.Second}[runtime.GOOS == "windows"]

// cliProbeExitFn is overridden in unit tests to verify CLI fast-cache hits and fallback probes offline.
var cliProbeExitFn = core.ProbeExitViaProxy

const (
	WatchdogHealthy  = "healthy"
	WatchdogSettling = "settling"
	WatchdogDegraded = "degraded"
	WatchdogFrozen   = "frozen"
)

const (
	localGatewayRelayKey          = "local-gateway"
	claudeSplitTraceURL           = "https://claude.ai/cdn-cgi/trace"
	claudeSplitUnverifiedWarning  = "未能核验 claude.ai 独立分流（边缘受限或超时）"
	claudeTraceCacheTTL           = 30 * time.Second
	sysProxyCacheTTL              = 2 * time.Second
	watchdogFreezeStrikeThreshold = 3
	goodExitSmoothWindow          = 90 * time.Second
	watchdogNormalProbeInterval   = 30 * time.Second
	watchdogUpstreamQuietInterval = 120 * time.Second
	watchdogDegradedProbeInterval = 5 * time.Second
	watchdogThawProbeInterval     = 10 * time.Second
	watchdogNetEventDebounce      = 1500 * time.Millisecond
	watchdogSettlingWindow        = 6 * time.Second
	watchdogUpstreamRxQuietWindow = 30 * time.Second
	watchdogUpstreamRxSoftWindow  = 15 * time.Second
	duetTraceProbeTimeout         = 5 * time.Second
	duetNormalProbeInterval       = 30 * time.Second
	duetThawProbeInterval         = 10 * time.Second
	duetAlertQuietWindow          = 5 * time.Minute
	duetMismatchQuietWindow       = 45 * time.Minute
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

func watchdogProbeInterval(cfg core.Config, state string, health core.RelayHealthSnapshot, routeGenUnchanged bool, now time.Time) time.Duration {
	switch state {
	case WatchdogFrozen:
		return watchdogThawProbeInterval
	case WatchdogDegraded:
		return watchdogDegradedProbeInterval
	}
	// STRICT RED LINE: Only ChannelUpstream may relax steady country checks based on active traffic.
	// ChannelLocal must ALWAYS keep the 30s lightweight country check to catch mid-session region switches.
	if cfg.ChannelMode == core.ChannelUpstream &&
		routeGenUnchanged &&
		!health.LastUpstreamRxAt.IsZero() &&
		now.Sub(health.LastUpstreamRxAt) < watchdogUpstreamRxQuietWindow {
		return watchdogUpstreamQuietInterval
	}
	return watchdogNormalProbeInterval
}

func watchdogProbeDueForState(
	cfg core.Config,
	state string,
	full bool,
	health core.RelayHealthSnapshot,
	routeGenUnchanged bool,
	lastProbe, now time.Time,
) bool {
	// Another route, be it another node or another local proxy, may mean another exit: check at once.
	if full || lastProbe.IsZero() || !routeGenUnchanged {
		return true
	}
	interval := watchdogProbeInterval(cfg, state, health, routeGenUnchanged, now)
	return now.Sub(lastProbe) >= interval
}

func shouldSuppressUpstreamProbeTimeout(cfg core.Config, health core.RelayHealthSnapshot, now time.Time) bool {
	// STRICT RED LINE: Never suppress probe failures in ChannelLocal.
	if cfg.ChannelMode != core.ChannelUpstream {
		return false
	}
	if health.ConsecDialFails != 0 || health.LastUpstreamRxAt.IsZero() {
		return false
	}
	return now.Sub(health.LastUpstreamRxAt) < watchdogUpstreamRxSoftWindow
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

type detectedLocalProxy struct {
	Host         string
	Port         int
	Proto        core.ProxyProtocol
	Open         bool
	RequiresAuth bool
	Source       string
}

func (d detectedLocalProxy) addr() string {
	return core.ProxyProfile{Host: d.Host, Port: d.Port}.Addr()
}

// Controller coordinates config persistence, unified local guard gateway, 4-state watchdog protection, and UI snapshots.
type Controller struct {
	mu                sync.RWMutex
	switchMu          sync.Mutex // held while protection is being turned on or off
	adapter           Adapter
	selfExe           string
	shortLived        bool // a command that exits when done, see NewCLIController
	notify            NotifyFunc
	onUpdate          func(core.StatusSnapshot)
	relay             *core.RelayServer
	profileRelays     map[string]*core.RelayServer
	localRegistry     *core.LocalProxyRegistry
	frozen            bool
	freezeReason      string
	watchdogState     string
	degradedReason    string
	settlingUntil     time.Time
	watchdogSoftWarn  string
	watchdogRefreshCh chan struct{}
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
	savedRelay        core.RelayState // what relay.json should hold while this app runs

	sysProxiesMu     sync.Mutex
	sysProxiesCached []OSProxyCandidate
	sysProxiesAt     time.Time

	lastGoodExit          core.ExitInfo
	lastGoodExitAt        time.Time
	lastGoodExitKey       string
	lastGoodRouteVerified bool

	lastClaudeTrace    core.DomainTraceResult
	lastClaudeTraceAt  time.Time
	lastClaudeTraceKey string

	lastMainClaudeExit   core.ExitInfo
	lastMainClaudeExitAt time.Time

	duetSigMu           sync.Mutex // serializes FreezeClaudeDuet/ThawClaudeDuet; lock order: duetSigMu -> c.mu
	duetThawGen         uint64     // guarded by duetSigMu
	duetFrozen          bool
	duetFreezeReason    string
	duetLastAlertAt     time.Time
	duetLastAlertKey    string
	duetLastMismatchAt  time.Time
	duetLastMismatchKey string
	duetLastProbeAt     time.Time

	exits      exitWatch
	exitAlarms chan exitAlarm // to the watchdog; nil unless it runs

	nowFn            func() time.Time
	probeExitFn      func(context.Context, int) core.ExitInfo
	countryProbeFn   func(context.Context, int) core.ExitInfo
	domainTraceFn    func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult
	probeDuetTraceFn func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult
}

func (c *Controller) now() time.Time {
	if c.nowFn != nil {
		return c.nowFn()
	}
	return time.Now()
}

func serveBypassProbeProxy(r *core.RelayServer) (port int, cleanup func(), err error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method != http.MethodConnect {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			target := req.Host
			if !strings.Contains(target, ":") {
				target = net.JoinHostPort(target, "443")
			}
			dialCtx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
			upConn, dialErr := r.DialUpstream(dialCtx, "tcp", target)
			cancel()
			if dialErr != nil {
				if strings.Contains(dialErr.Error(), "账号或密码") || strings.Contains(dialErr.Error(), "407") {
					w.Header().Set("X-Furci-Auth-Error", "1")
					http.Error(w, dialErr.Error(), http.StatusProxyAuthRequired)
					return
				}
				http.Error(w, dialErr.Error(), http.StatusBadGateway)
				return
			}
			hj, ok := w.(http.Hijacker)
			if !ok {
				_ = upConn.Close()
				http.Error(w, "hijack unsupported", http.StatusInternalServerError)
				return
			}
			clientConn, clientBuf, err := hj.Hijack()
			if err != nil {
				_ = upConn.Close()
				return
			}
			if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
				_ = clientConn.Close()
				_ = upConn.Close()
				return
			}
			if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
				buf := make([]byte, clientBuf.Reader.Buffered())
				if n, _ := clientBuf.Read(buf); n > 0 {
					_, _ = upConn.Write(buf[:n])
				}
			}
			var wg sync.WaitGroup
			wg.Add(2)
			copyOne := func(dst, src net.Conn) {
				defer wg.Done()
				_, _ = io.Copy(dst, src)
				if tc, ok := dst.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}
			go copyOne(upConn, clientConn)
			go copyOne(clientConn, upConn)
			wg.Wait()
			_ = clientConn.Close()
			_ = upConn.Close()
		}),
	}
	go func() {
		_ = srv.Serve(ln)
	}()
	cleanup = func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_ = srv.Shutdown(shutCtx)
		cancel()
		_ = ln.Close()
	}
	return ln.Addr().(*net.TCPAddr).Port, cleanup, nil
}

func (c *Controller) softBlockedRelayForPort(port int) *core.RelayServer {
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if r == nil || r.Port() != port {
		return nil
	}
	if blocked, _ := r.IsSoftBlocked(); blocked {
		return r
	}
	return nil
}

// localProxyUsed returns the local proxy that what was just sent to port went out through, "" in
// ChannelUpstream, where that makes no difference to the exit, or if it is not known.
func (c *Controller) localProxyUsed(port int) string {
	cfg := c.cfg.Get()
	if cfg.ChannelMode == core.ChannelUpstream {
		return ""
	}
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if r != nil && r.Port() == port {
		return r.HealthSnapshot().ActiveLocalProxy()
	}
	// The port is either that proxy's own or that of the gateway in the app, which picks alike.
	return c.detectLocalProxy(cfg, false).addr()
}

// loadFreshExit returns the last check of the exit if it still holds: it is no older than maxAge,
// and Claude would go out the same way now. local is the local proxy found at present.
func (c *Controller) loadFreshExit(cfg core.Config, port int, local detectedLocalProxy, maxAge time.Duration) (core.ExitInfo, bool) {
	via := local.addr()
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if cfg.ChannelMode != core.ChannelUpstream && r != nil && r.Port() == port {
		via = r.NextLocalProxy()
	}
	return core.LoadFreshVerifiedExit(cfg, port, via, maxAge)
}

func (c *Controller) probeExit(ctx context.Context, port int) core.ExitInfo {
	info := c.probeExitOf(ctx, port)
	info.Via = c.localProxyUsed(port)
	return info
}

func (c *Controller) probeExitOf(ctx context.Context, port int) core.ExitInfo {
	if c.probeExitFn != nil {
		return c.probeExitFn(ctx, port)
	}
	if r := c.softBlockedRelayForPort(port); r != nil {
		if bypassPort, cleanup, err := serveBypassProbeProxy(r); err == nil {
			defer cleanup()
			useRelayTimeouts := r.BackendMode() == core.BackendUpstream || r.BackendMode() == core.BackendLocalAuto
			info := core.ProbeExitViaDirectHTTPProxy(ctx, bypassPort, useRelayTimeouts)
			if info.Protocol == "" {
				info.Protocol = core.ProtoHTTP
			}
			return info
		}
	}
	return core.ProbeExitViaProxy(ctx, port)
}

func (c *Controller) probeCountry(ctx context.Context, port int) core.ExitInfo {
	info := c.probeCountryOf(ctx, port)
	info.Via = c.localProxyUsed(port)
	return info
}

func (c *Controller) probeCountryOf(ctx context.Context, port int) core.ExitInfo {
	if c.countryProbeFn != nil {
		return c.countryProbeFn(ctx, port)
	}
	if c.cfg.Get().ChannelMode == core.ChannelUpstream {
		return c.probeGeneralCountry(ctx, port)
	}
	if !c.claudeInUse() {
		return c.probeGeneralCountry(ctx, port)
	}
	claude := c.probeSite(ctx, port, claudeMainSite)
	general := c.probeGeneralCountry(ctx, port)
	return strictExit(waitForExit(claude), general)
}

// claudeInUse reports whether Claude is running or stopped, as far as the app knows. Its site need
// not be asked every 30 seconds for nothing.
func (c *Controller) claudeInUse() bool {
	if c.isFrozen() || c.getWatchdogState() == WatchdogFrozen || c.adapter.IsClaudeDesktopRunning() {
		return true
	}
	last := c.relayHealthSnapshot().LastClaudeRxAt
	return !last.IsZero() && c.now().Sub(last) < 2*time.Minute
}

// probeSite asks where site, one of Claude's own, is reached from. A proxy client may have a node of
// its own for these, so what another site says does not tell.
func (c *Controller) probeSite(ctx context.Context, port int, site string) <-chan core.ExitInfo {
	answer := make(chan core.ExitInfo, 1)
	go func() {
		proto := core.ProtoHTTP
		if !core.IsGuardRelayPort(port) {
			proto = core.DetectProxyProtocol(port)
		}
		traceRes := c.probeDomainTrace(ctx, port, proto, core.ClaudeTraceURL(site))
		exit, ok := traceRes.ExitInfo()
		exit.Protocol = proto
		if ok && site == claudeMainSite {
			c.recordMainClaudeExit(exit)
		}
		answer <- exit
	}()
	return answer
}

// waitForExit waits a little longer for an answer of probeSite, once everything else is known.
func waitForExit(answer <-chan core.ExitInfo) core.ExitInfo {
	select {
	case exit := <-answer:
		return exit
	case <-time.After(1500 * time.Millisecond):
		return core.ExitInfo{}
	}
}

// strictExit returns the exit to go by if a proxy client sends Claude's sites over one route and
// everything else over another: the restricted one if there is one, else that of Claude's sites. If
// they agree on the country, that is general, which may tell more of the exit.
func strictExit(claude, general core.ExitInfo) core.ExitInfo {
	switch {
	case !claude.Reachable, general.Restricted, general.Reachable && general.CountryCode == claude.CountryCode:
		return general
	}
	return claude
}

// splitRouteProblem says what to change in the proxy client if it sends Claude's site over one node and
// everything else over another, and just one of the two is in a restricted region. Otherwise it is "".
func splitRouteProblem(site string, claude, general core.ExitInfo) string {
	switch {
	case !claude.Reachable || !general.Reachable || claude.Restricted == general.Restricted:
		return ""
	case claude.Restricted:
		return fmt.Sprintf("%s 走的是%s节点，其他网站走的是%s。请在代理软件的规则里，把 claude.ai、claude.com 和 anthropic.com 分到同一个合规节点", site, claude.CountryName, general.CountryName)
	}
	// Claude uses other sites, too.
	return fmt.Sprintf("Claude 的网站走的是%s，但其他网站走的是%s，而 Claude 也会用到其他网站。请在代理软件里，把默认节点也换到支持的地区", claude.CountryName, general.CountryName)
}

func (c *Controller) probeGeneralCountry(ctx context.Context, port int) core.ExitInfo {
	if r := c.softBlockedRelayForPort(port); r != nil {
		if bypassPort, cleanup, err := serveBypassProbeProxy(r); err == nil {
			defer cleanup()
			useRelayTimeouts := r.BackendMode() == core.BackendUpstream || r.BackendMode() == core.BackendLocalAuto
			info := core.ProbeExitCountryViaDirectHTTPProxy(ctx, bypassPort, useRelayTimeouts)
			if info.Protocol == "" {
				info.Protocol = core.ProtoHTTP
			}
			return info
		}
	}
	return core.ProbeExitCountryViaProxy(ctx, port)
}

func (c *Controller) probeDomainTrace(ctx context.Context, port int, proto core.ProxyProtocol, traceURL string) core.DomainTraceResult {
	if c.domainTraceFn != nil {
		return c.domainTraceFn(ctx, port, proto, traceURL)
	}
	if r := c.softBlockedRelayForPort(port); r != nil {
		if bypassPort, cleanup, err := serveBypassProbeProxy(r); err == nil {
			defer cleanup()
			return core.ProbeDomainExitTraceDetailed(ctx, bypassPort, core.ProtoHTTP, traceURL)
		}
	}
	return core.ProbeDomainExitTraceDetailed(ctx, port, proto, traceURL)
}

func (c *Controller) probeDuetTrace(ctx context.Context, ep core.LocalProxyEndpoint, traceURL string) core.DomainTraceResult {
	if c.probeDuetTraceFn != nil {
		return c.probeDuetTraceFn(ctx, ep, traceURL)
	}
	return core.ProbeDomainExitTraceViaEndpoint(ctx, ep, traceURL)
}

func (c *Controller) recordMainClaudeExit(exit core.ExitInfo) {
	if !exit.Reachable || strings.TrimSpace(exit.RawIP) == "" {
		return
	}
	now := c.now()
	c.mu.Lock()
	c.lastMainClaudeExit = exit
	c.lastMainClaudeExitAt = now
	c.mu.Unlock()
}

func (c *Controller) currentMainExitForDuet(cfg core.Config) core.ExitInfo {
	c.mu.RLock()
	mainClaude := c.lastMainClaudeExit
	goodExit := c.lastGoodExit
	snap := c.lastSnapshot
	c.mu.RUnlock()

	if mainClaude.Reachable && strings.TrimSpace(mainClaude.RawIP) != "" {
		return mainClaude
	}
	// In ChannelLocal, a proxy client may split-route claude.ai to a different node than
	// general traffic (lastGoodExit / lastSnapshot). Never fall back to general exit IP
	// in ChannelLocal, or a network-change cache clear would trigger false IP-mismatch alerts.
	if cfg.ChannelMode != core.ChannelUpstream {
		return core.ExitInfo{}
	}
	if goodExit.Reachable && strings.TrimSpace(goodExit.RawIP) != "" {
		return goodExit
	}
	if snap.ExitReachable && strings.TrimSpace(snap.ExitIP) != "" {
		return core.ExitInfo{
			Reachable:   true,
			RawIP:       snap.ExitIP,
			MaskedIP:    snap.ExitIPMasked,
			CountryCode: snap.ExitCountry,
			CountryName: snap.ExitCountryName,
			Restricted:  snap.ExitRestricted,
		}
	}
	return core.ExitInfo{}
}

func (c *Controller) clearClaudeTraceCache() {
	c.mu.Lock()
	c.lastClaudeTrace = core.DomainTraceResult{}
	c.lastClaudeTraceAt = time.Time{}
	c.lastClaudeTraceKey = ""
	c.lastMainClaudeExit = core.ExitInfo{}
	c.lastMainClaudeExitAt = time.Time{}
	c.mu.Unlock()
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
		localRegistry: core.NewLocalProxyRegistry(0),
	}
}

// NewCLIController returns the controller of a command that exits when it is done, like `furci on`.
// While the app is running, its relay serves the command too. A relay the command has to start
// itself ends with it, so that one is never recorded in relay.json for others to use.
func NewCLIController(selfExe string) *Controller {
	c := NewController(selfExe, nil)
	c.shortLived = true
	return c
}

func (c *Controller) SetOnUpdate(fn func(core.StatusSnapshot)) {
	c.mu.Lock()
	c.onUpdate = fn
	c.mu.Unlock()
}

// Init imports any bundled preset.json / trailer once, restores unified gateway + shims + IDE wrapper, and syncs status.
func (c *Controller) Init(ctx context.Context) core.StatusSnapshot {
	c.noteStartedVersion()
	if applied, preset := core.ApplyPresetIfNeeded(c.selfExe); applied {
		core.AppendEvent("info", "已导入预置专属 IP 配置", preset.Upstream.MaskedSummary())
	}

	cfg := core.LoadConfig()
	c.recoverFreeze(cfg)
	cfg = c.keepAutoStart(cfg)
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		_, _ = c.ensureRelayRunning(cfg)
	} else if cfg.ChannelMode == core.ChannelLocal {
		if cfg.Enabled || c.detectLocalProxy(cfg, true).Open {
			_, _ = c.ensureRelayRunning(cfg)
		}
	}
	if cfg.Enabled {
		c.standGuard(cfg)
	}
	c.startUpkeep()
	c.startUpdateLoop()
	return c.RefreshStatus(ctx)
}

// keepAutoStart renews the autostart entry, as Furci may have moved. If the user switched it off in
// the system's settings, that is their word: the config follows instead.
func (c *Controller) keepAutoStart(cfg core.Config) core.Config {
	if !cfg.AutoStart {
		return cfg
	}
	if a, ok := c.adapter.(autoStartSwitch); ok && a.AutoStartSwitchedOff() {
		cfg.AutoStart = false
		_ = core.SaveConfig(cfg)
		return cfg
	}
	_ = c.adapter.SetAutoStart(true, c.selfExe)
	return cfg
}

// standGuard puts up everything the running app does while protection is on.
func (c *Controller) standGuard(cfg core.Config) {
	_ = c.adapter.InstallCLIShim(c.selfExe)
	UpgradeLegacyIDEWrapperSettings(c.adapter.IDEWrapperPath())
	c.syncIDEProtection(cfg)
	activePort, _ := c.resolveActiveChannelPort(cfg)
	c.applyKernelFirewall(activePort)
	c.ensureWatchdogRunning()
}

// standDown takes down everything the running app does while protection is on.
func (c *Controller) standDown(cfg core.Config) {
	c.stopWatchdog()
	c.clearGatewaySoftBlock()
	c.setWatchdogState("", "")
	c.setWatchdogSoftWarning("")
	c.clearSettling()
	c.syncIDEProtection(cfg)
	c.adapter.DisableKernelFirewall()
	c.mu.Lock()
	c.wfpLocked = false
	c.mu.Unlock()
	c.adapter.ThawClaudeDesktop()
	c.thawClaudeDuet()
	c.clearFrozen()
}

func (c *Controller) isTunActive() bool {
	if c.adapter == nil {
		return false
	}
	_, active := c.adapter.DetectTunInterface()
	return active
}

func (c *Controller) detectSystemProxies(force bool) []OSProxyCandidate {
	if c.adapter == nil {
		return nil
	}
	now := c.now()
	c.sysProxiesMu.Lock()
	if !force && !c.sysProxiesAt.IsZero() && now.Sub(c.sysProxiesAt) < sysProxyCacheTTL {
		out := slices.Clone(c.sysProxiesCached)
		c.sysProxiesMu.Unlock()
		return out
	}
	c.sysProxiesMu.Unlock()

	cands := c.adapter.DetectSystemProxies()

	c.sysProxiesMu.Lock()
	c.sysProxiesCached = slices.Clone(cands)
	c.sysProxiesAt = now
	c.sysProxiesMu.Unlock()
	return cands
}

func osCandidatesToCoreEndpoints(cands []OSProxyCandidate) []core.LocalProxyEndpoint {
	if len(cands) == 0 {
		return nil
	}
	out := make([]core.LocalProxyEndpoint, 0, len(cands))
	for _, cand := range cands {
		if cand.Port <= 0 || cand.Port > 65535 {
			continue
		}
		host := strings.TrimSpace(cand.Host)
		if host == "" {
			host = "127.0.0.1"
		}
		var proto core.ProxyProtocol
		switch strings.ToLower(strings.TrimSpace(cand.Scheme)) {
		case "socks5", "socks5h", "socks":
			proto = core.ProtoSOCKS5
		case "http", "https":
			proto = core.ProtoHTTP
		}
		out = append(out, core.LocalProxyEndpoint{
			Host:   host,
			Port:   cand.Port,
			Proto:  proto,
			Source: "system",
		})
	}
	return out
}

func (c *Controller) systemProxyEndpoints() []core.LocalProxyEndpoint {
	return osCandidatesToCoreEndpoints(c.detectSystemProxies(false))
}

func (c *Controller) localCustomPort() int {
	cfg := c.cfg.Get()
	if !cfg.AutoPort && cfg.CustomPort > 0 && cfg.CustomPort <= 65535 && !core.IsGuardRelayPort(cfg.CustomPort) {
		return cfg.CustomPort
	}
	return 0
}

func pinnedLocalPort(cfg core.Config) int {
	if cfg.ChannelMode == core.ChannelLocal && !cfg.AutoPort && cfg.CustomPort > 0 && cfg.CustomPort <= 65535 && !core.IsGuardRelayPort(cfg.CustomPort) {
		return cfg.CustomPort
	}
	return 0
}

func (c *Controller) gatewaySysEndpoints() []core.LocalProxyEndpoint {
	cfg := c.cfg.Get()
	if pin := pinnedLocalPort(cfg); pin > 0 {
		return []core.LocalProxyEndpoint{{
			Host:   "127.0.0.1",
			Port:   pin,
			Source: "custom",
		}}
	}
	return c.systemProxyEndpoints()
}

func (c *Controller) getLocalRegistry() *core.LocalProxyRegistry {
	c.mu.Lock()
	defer c.mu.Unlock()
	exclude := 0
	if c.relay != nil {
		exclude = c.relay.Port()
	}
	if c.localRegistry == nil {
		c.localRegistry = core.NewLocalProxyRegistry(exclude)
	} else if exclude > 0 {
		c.localRegistry.SetExcludePort(exclude)
	}
	return c.localRegistry
}

func (c *Controller) invalidateLocalDiscoveryCaches() {
	c.sysProxiesMu.Lock()
	c.sysProxiesAt = time.Time{}
	c.sysProxiesCached = nil
	c.sysProxiesMu.Unlock()

	c.mu.RLock()
	reg := c.localRegistry
	c.mu.RUnlock()
	if reg != nil {
		reg.Invalidate()
	}
}

func isEndpointTCPReachable(host string, port int, timeout time.Duration) bool {
	if port <= 0 || port > 65535 {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" || isLoopbackProxyHost(host) {
		return core.IsLocalPortOpen(port, timeout)
	}
	if timeout <= 0 {
		timeout = 300 * time.Millisecond
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func (c *Controller) detectLocalProxy(cfg core.Config, forceRefresh bool) detectedLocalProxy {
	if !cfg.AutoPort && cfg.CustomPort > 0 && !core.IsGuardRelayPort(cfg.CustomPort) {
		open := core.IsLocalPortOpen(cfg.CustomPort, localCheckTimeout)
		return detectedLocalProxy{
			Host:   "127.0.0.1",
			Port:   cfg.CustomPort,
			Open:   open,
			Source: "custom",
		}
	}

	reg := c.getLocalRegistry()
	if forceRefresh {
		reg.Invalidate()
	}
	sysEndpoints := osCandidatesToCoreEndpoints(c.detectSystemProxies(forceRefresh))
	profiles := reg.Discover(context.Background(), sysEndpoints, 0)

	var authProfile *core.ProxyProfile
	for i := range profiles {
		p := profiles[i]
		if p.IsUsable() {
			return detectedLocalProxy{
				Host:   p.Host,
				Port:   p.Port,
				Proto:  p.Proto,
				Open:   true,
				Source: p.Source,
			}
		}
		if p.RequiresAuth && !p.SelfLoop && authProfile == nil {
			cp := p
			authProfile = &cp
		}
	}

	if authProfile != nil {
		return detectedLocalProxy{
			Host:         authProfile.Host,
			Port:         authProfile.Port,
			Proto:        authProfile.Proto,
			Open:         false,
			RequiresAuth: true,
			Source:       authProfile.Source,
		}
	}

	fallbackPort := cfg.CustomPort
	if fallbackPort <= 0 || core.IsGuardRelayPort(fallbackPort) {
		fallbackPort = 7890
	}
	return detectedLocalProxy{
		Host: "127.0.0.1",
		Port: fallbackPort,
		Open: false,
	}
}

func (c *Controller) expectedRelayKey(cfg core.Config) string {
	if cfg.ChannelMode == core.ChannelUpstream {
		return cfg.Upstream.Key()
	}
	return localGatewayRelayKey
}

func (c *Controller) hasExternalLiveRelay(cfg core.Config) (int, bool) {
	c.mu.RLock()
	hasInProc := c.relay != nil && c.relay.Port() > 0
	c.mu.RUnlock()
	if hasInProc {
		return 0, false
	}
	st, ok := recordedRelay()
	if !ok || st.PID == os.Getpid() {
		return 0, false
	}
	wantKey := c.expectedRelayKey(cfg)
	if wantKey == "" || st.UpstreamKey != wantKey {
		return 0, false
	}
	return st.Port, true
}

// recordedRelay returns the relay relay.json names, if it still runs. An app that was killed leaves
// the file behind, and its port may since belong to another relay: that of a Claude in a terminal,
// which ends with it.
func recordedRelay() (core.RelayState, bool) {
	st, ok := core.LoadRelayState()
	if !ok || !core.IsLocalPortOpen(st.Port, 180*time.Millisecond) {
		return core.RelayState{}, false
	}
	if _, running := processStart(st.PID); !running {
		return core.RelayState{}, false
	}
	return st, true
}

func (c *Controller) ensureRelayRunning(cfg core.Config) (int, error) {
	if c.shortLived {
		if port, ok := c.waitForAppRelay(cfg); ok {
			return port, nil
		}
	}
	if cfg.ChannelMode == core.ChannelUpstream {
		u := cfg.Upstream
		if !u.IsValid() {
			return 0, fmt.Errorf("未配置有效的专属静态 IP")
		}

		c.mu.Lock()
		if c.relay != nil && c.relay.Port() > 0 {
			prevMode := c.relay.BackendMode()
			c.relay.SetBackendMode(core.BackendUpstream)
			c.relay.UpdateUpstream(u)
			c.relay.SetBackupUpstream(cfg.BackupUpstream)
			c.relay.SetAllowClaudeOnly(cfg.AllowClaudeOnly)
			c.relay.SetPinManualPort(0)
			c.relay.SetSysEndpointsFunc(c.gatewaySysEndpoints)
			c.relay.SetCustomPortFunc(c.localCustomPort)
			if prevMode != core.BackendUpstream {
				c.relay.SetSoftBlocked(false, "")
			}
			port := c.relay.Port()
			c.mu.Unlock()
			c.saveRelayState(port, u.Key())
			return port, nil
		}
		r := core.NewRelayServer(
			u,
			c.adapter.DetectSystemProxyPort,
			core.WithBackendMode(core.BackendUpstream),
			core.WithAllowClaudeOnly(cfg.AllowClaudeOnly),
			core.WithBackupUpstream(cfg.BackupUpstream),
			core.WithTrafficMeter(core.DefaultTrafficMeter()),
			core.WithTunActiveFunc(c.isTunActive),
			core.WithSysEndpointsFunc(c.gatewaySysEndpoints),
			core.WithCustomPortFunc(c.localCustomPort),
			core.WithExitJudge(c.judgeExit),
			core.WithLinkOpener(c.showLink),
		)
		r.SetPinManualPort(0)
		port, err := r.Start()
		if err != nil {
			c.mu.Unlock()
			return 0, err
		}
		c.relay = r
		if c.localRegistry != nil {
			c.localRegistry.SetExcludePort(port)
		}
		c.mu.Unlock()

		c.saveRelayState(port, u.Key())
		return port, nil
	}

	// ChannelLocal: unified local guard gateway on 127.0.0.1:17890 in BackendLocalAuto mode.
	// AllowClaudeOnly is strictly false so WebFetch, git/npm, and third-party MCP keep working.
	pinPort := pinnedLocalPort(cfg)
	c.mu.Lock()
	if c.relay != nil && c.relay.Port() > 0 {
		prevMode := c.relay.BackendMode()
		c.relay.SetBackendMode(core.BackendLocalAuto)
		c.relay.SetAllowClaudeOnly(false)
		c.relay.SetPinManualPort(pinPort)
		c.relay.SetSysEndpointsFunc(c.gatewaySysEndpoints)
		c.relay.SetCustomPortFunc(c.localCustomPort)
		if prevMode != core.BackendLocalAuto {
			c.relay.SetSoftBlocked(false, "")
			c.relay.ForgetLocalProxy()
		}
		port := c.relay.Port()
		c.mu.Unlock()
		c.saveRelayState(port, localGatewayRelayKey)
		return port, nil
	}
	r := core.NewLocalGatewayRelay(
		c.gatewaySysEndpoints,
		c.localCustomPort,
		core.WithTrafficMeter(core.DefaultTrafficMeter()),
		core.WithTunActiveFunc(c.isTunActive),
		core.WithExitJudge(c.judgeExit),
		core.WithLinkOpener(c.showLink),
	)
	r.SetPinManualPort(pinPort)
	port, err := r.Start()
	if err != nil {
		c.mu.Unlock()
		return 0, err
	}
	c.relay = r
	if c.localRegistry != nil {
		c.localRegistry.SetExcludePort(port)
	}
	c.mu.Unlock()

	c.saveRelayState(port, localGatewayRelayKey)
	return port, nil
}

// waitForAppRelay returns the port of the running app's relay once it serves cfg. If the command
// just changed the channel or the node, the app follows within seconds, see followConfig.
func (c *Controller) waitForAppRelay(cfg core.Config) (int, bool) {
	for deadline := time.Now().Add(2 * followEvery); ; time.Sleep(150 * time.Millisecond) {
		if port, ok := c.hasExternalLiveRelay(cfg); ok {
			return port, true
		}
		if st, ok := recordedRelay(); !ok || st.PID == os.Getpid() || time.Now().After(deadline) {
			return 0, false
		}
	}
}

// saveRelayState records the app's relay in relay.json, for CLI shims and commands to use.
func (c *Controller) saveRelayState(port int, key string) {
	if c.shortLived {
		return
	}
	c.mu.Lock()
	c.savedRelay = core.RelayState{Port: port, PID: os.Getpid(), UpstreamKey: key}
	c.mu.Unlock()
	c.keepRelayState()
}

// keepRelayState writes relay.json unless it already names the app's relay. The watchdog confirms
// the relay every 2 seconds, so this reads the file rather than write it each time.
func (c *Controller) keepRelayState() {
	c.mu.RLock()
	st := c.savedRelay
	c.mu.RUnlock()
	if st.Port <= 0 {
		return
	}
	if cur, ok := core.LoadRelayState(); !ok || cur != st {
		core.SaveRelayState(st)
	}
}

// followConfig brings the running app in step with a command that changed the config in a process
// of its own: `furci on`, `furci off`, or a new node from the terminal. It also puts relay.json
// right if that was lost or replaced, or new terminals would no longer find the app's relay.
func (c *Controller) followConfig(ctx context.Context) {
	if c.catchUp(ctx) {
		c.RefreshStatus(ctx)
	}
}

func (c *Controller) catchUp(ctx context.Context) (changed bool) {
	if !c.switchMu.TryLock() {
		return false // the app is switching protection itself, or quitting
	}
	defer c.switchMu.Unlock()
	if ctx.Err() != nil {
		return false
	}
	if st, err := os.Stat(core.HomeDir()); err != nil || !st.IsDir() {
		return false // removed by "还原并卸载": do not bring it back
	}
	c.keepRelayState()

	cfg, err := c.cfg.Read()
	if err != nil {
		return false // not readable right now, which says nothing about what the user wants
	}
	c.mu.RLock()
	guarding := c.watchdogRun
	relayKey, relayRuns := c.savedRelay.UpstreamKey, c.relay != nil && c.relay.Port() > 0
	c.mu.RUnlock()
	usable := cfg.ChannelMode == core.ChannelLocal || cfg.Upstream.IsValid()
	moved := relayRuns && usable && relayKey != c.expectedRelayKey(cfg)
	if cfg.Enabled == guarding && !moved {
		return false
	}
	if (moved || cfg.Enabled) && usable {
		_, _ = c.ensureRelayRunning(cfg)
	}
	switch {
	case cfg.Enabled && !guarding:
		c.standGuard(cfg)
	case !cfg.Enabled && guarding:
		c.standDown(cfg)
	}
	return true
}

// forgetLocalProxies invalidates cached proxy discovery and makes every relay clear
// its backoff/protocol/failure caches on the next connection after a network change.
func (c *Controller) forgetLocalProxies() {
	c.invalidateLocalDiscoveryCaches()
	c.clearClaudeTraceCache()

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
	if st, ok := core.LoadRelayState(); !ok || st.PID == os.Getpid() {
		core.ClearRelayState()
	}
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
		r.SetSysEndpointsFunc(c.systemProxyEndpoints)
		r.SetCustomPortFunc(c.localCustomPort)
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
		core.WithSysEndpointsFunc(c.systemProxyEndpoints),
		core.WithCustomPortFunc(c.localCustomPort),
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
		return c.resolveActiveChannelPortWithLocal(cfg, detectedLocalProxy{})
	}
	local := c.detectLocalProxy(cfg, false)
	return c.resolveActiveChannelPortWithLocal(cfg, local)
}

func (c *Controller) resolveActiveChannelPortWithLocal(cfg core.Config, local detectedLocalProxy) (port int, open bool) {
	if cfg.ChannelMode == core.ChannelUpstream {
		if !cfg.Upstream.IsValid() {
			return 0, false
		}
		c.mu.RLock()
		r := c.relay
		c.mu.RUnlock()
		if r != nil && r.Port() > 0 && r.BackendMode() == core.BackendUpstream {
			return r.Port(), true
		}
		if st, ok := recordedRelay(); ok && st.UpstreamKey == cfg.Upstream.Key() {
			return st.Port, true
		}
		return 0, false
	}

	if !local.Open {
		return local.Port, false
	}
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if r != nil && r.Port() > 0 && r.BackendMode() == core.BackendLocalAuto {
		return r.Port(), true
	}
	if st, ok := recordedRelay(); ok && st.UpstreamKey == localGatewayRelayKey {
		return st.Port, true
	}
	return local.Port, true
}

func (c *Controller) syncIDEProtection(cfg core.Config) []string {
	enableIDE := cfg.Enabled && cfg.ProtectIDEExtensions
	return SyncIDEWrapperSettings(enableIDE, c.adapter.IDEWrapperPath())
}

func (c *Controller) Enable(ctx context.Context, customPort int, autoPort bool) (core.StatusSnapshot, error) {
	err := c.enable(customPort, autoPort)
	return c.RefreshStatus(ctx), err
}

func (c *Controller) enable(customPort int, autoPort bool) error {
	c.switchMu.Lock()
	defer c.switchMu.Unlock()
	cfg := core.LoadConfig()
	cfg.Enabled = true
	if cfg.ChannelMode == core.ChannelLocal {
		cfg.AutoPort = autoPort
		if customPort > 0 && customPort <= 65535 && !core.IsGuardRelayPort(customPort) {
			cfg.CustomPort = customPort
		}
	}
	c.invalidateLocalDiscoveryCaches()
	c.clearClaudeTraceCache()

	var localProxy detectedLocalProxy
	if cfg.ChannelMode == core.ChannelLocal {
		localProxy = c.detectLocalProxy(cfg, true)
		if localProxy.Open && cfg.AutoPort && localProxy.Port > 0 && !core.IsGuardRelayPort(localProxy.Port) && isLoopbackProxyHost(localProxy.Host) {
			cfg.CustomPort = localProxy.Port
		}
	}
	if err := core.SaveConfig(cfg); err != nil {
		return err
	}

	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		if _, err := c.ensureRelayRunning(cfg); err != nil {
			return err
		}
	} else if cfg.ChannelMode == core.ChannelLocal {
		if _, err := c.ensureRelayRunning(cfg); err != nil {
			return err
		}
	}
	if err := c.adapter.InstallCLIShim(c.selfExe); err != nil {
		return err
	}
	port, _ := c.resolveActiveChannelPortWithLocal(cfg, localProxy)
	core.ClearVerifiedExit()
	c.syncIDEProtection(cfg)
	c.applyKernelFirewall(port)
	c.ensureWatchdogRunning()
	core.AppendEvent("info", "开启防直连保护", fmt.Sprintf("模式=%s 端口=127.0.0.1:%d", cfg.ChannelMode, port))
	return nil
}

func (c *Controller) Disable(ctx context.Context) (core.StatusSnapshot, error) {
	err := c.disable()
	return c.RefreshStatus(ctx), err
}

func (c *Controller) disable() error {
	c.switchMu.Lock()
	defer c.switchMu.Unlock()
	cfg := core.LoadConfig()
	cfg.Enabled = false
	err := core.SaveConfig(cfg)
	core.ClearVerifiedExit()
	c.standDown(cfg)

	core.AppendEvent("info", "关闭防直连保护", "已恢复 Claude 默认直通模式")
	return err
}

func (c *Controller) SetChannelMode(ctx context.Context, mode string) (core.StatusSnapshot, error) {
	cfg := core.LoadConfig()
	core.ClearVerifiedExit()
	c.clearClaudeTraceCache()
	c.invalidateLocalDiscoveryCaches()
	c.setWatchdogSoftWarning("")
	c.exits.forget()

	if mode == core.ChannelUpstream {
		cfg.ChannelMode = core.ChannelUpstream
	} else {
		cfg.ChannelMode = core.ChannelLocal
	}
	if err := core.SaveConfig(cfg); err != nil {
		return c.RefreshStatus(ctx), err
	}

	if cfg.ChannelMode == core.ChannelUpstream {
		if cfg.Upstream.IsValid() {
			if _, err := c.ensureRelayRunning(cfg); err != nil {
				return c.RefreshStatus(ctx), err
			}
		} else {
			// Keep listener alive (zero-restart) while switching backend to upstream
			// with empty config so traffic cannot fall back to the local proxy unexpectedly.
			c.mu.RLock()
			r := c.relay
			c.mu.RUnlock()
			if r != nil && r.Port() > 0 {
				r.SetBackendMode(core.BackendUpstream)
				r.UpdateUpstream(core.UpstreamConfig{})
				r.SetAllowClaudeOnly(cfg.AllowClaudeOnly)
				r.SetPinManualPort(0)
				c.saveRelayState(r.Port(), "")
			}
		}
	} else {
		// Hot-switch existing gateway listener to BackendLocalAuto (AllowClaudeOnly=false)
		// without calling stopRelay, enabling zero-restart channel switching for Claude.
		c.mu.RLock()
		hasRelay := c.relay != nil && c.relay.Port() > 0
		c.mu.RUnlock()
		if hasRelay || cfg.Enabled || c.detectLocalProxy(cfg, true).Open {
			if _, err := c.ensureRelayRunning(cfg); err != nil {
				return c.RefreshStatus(ctx), err
			}
		}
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
	c.clearClaudeTraceCache()
	c.setWatchdogSoftWarning("")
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
	c.clearClaudeTraceCache()
	c.setWatchdogSoftWarning("")
	cfg = core.LoadConfig()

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
		core.WithSysEndpointsFunc(c.systemProxyEndpoints),
		core.WithCustomPortFunc(c.localCustomPort),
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
	c.exits.forget()
	c.forgetLocalProxies()

	c.mu.RLock()
	hasRelay := c.relay != nil && c.relay.Port() > 0
	c.mu.RUnlock()
	if hasRelay || cfg.Enabled || c.detectLocalProxy(cfg, true).Open {
		_, _ = c.ensureRelayRunning(cfg)
	}
	if cfg.Enabled {
		port, _ := c.resolveActiveChannelPort(cfg)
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
		if !enabled {
			c.thawClaudeDuet()
		}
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
		if r != nil && cfg.ChannelMode == core.ChannelUpstream {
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
	sel, err := core.EvaluateUpstreamPoolWithOptions(
		ctx,
		cfg.UpstreamPool,
		currentPtr,
		c.adapter.DetectSystemProxyPort,
		core.WithPoolTunActiveFunc(c.isTunActive),
		core.WithPoolSysEndpointsFunc(c.systemProxyEndpoints),
		core.WithPoolCustomPortFunc(c.localCustomPort),
	)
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
		c.clearClaudeTraceCache()
	}

	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if !primaryChanged && r != nil && r.Port() > 0 && r.BackendMode() == core.BackendUpstream {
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
	c.removeBrowser()
	return os.RemoveAll(core.HomeDir())
}

func (c *Controller) Shutdown() {
	c.stopUpkeep()
	c.stopUpdateLoop()
	c.switchMu.Lock() // let a switch under way finish, or it would put up again what this takes down
	defer c.switchMu.Unlock()
	c.stopWatchdog()
	c.stopRelay()
	c.stopAllProfileRelays()
	c.adapter.DisableKernelFirewall()
	c.adapter.ThawClaudeDesktop()
	c.thawClaudeDuet()
	core.ClearClaudeFrozen()
	core.ClearVerifiedExit()
}

// markFrozen records that the guard froze Claude Desktop, in memory and on
// disk, where a guard that starts again after a crash finds it.
func (c *Controller) markFrozen(reason string) {
	c.mu.Lock()
	c.frozen = true
	c.freezeReason = reason
	c.watchdogState = WatchdogFrozen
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
	if c.watchdogState == WatchdogFrozen {
		c.watchdogState = WatchdogHealthy
	}
	c.mu.Unlock()
	core.ClearClaudeFrozen()
}

func (c *Controller) setWatchdogState(state, reason string) {
	c.mu.Lock()
	c.watchdogState = state
	if state == WatchdogDegraded {
		c.degradedReason = strings.TrimSpace(reason)
	} else {
		c.degradedReason = ""
	}
	if state == WatchdogHealthy || state == "" {
		c.freezeReason = ""
	} else if state == WatchdogFrozen && strings.TrimSpace(reason) != "" {
		c.freezeReason = strings.TrimSpace(reason)
	}
	c.mu.Unlock()
}

func (c *Controller) getWatchdogState() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.frozen {
		return WatchdogFrozen
	}
	return c.watchdogState
}

func (c *Controller) isWatchdogDegraded() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.frozen && c.watchdogState == WatchdogDegraded
}

func (c *Controller) enterSettling(now time.Time) {
	c.mu.Lock()
	if !c.frozen {
		c.settlingUntil = now.Add(watchdogSettlingWindow)
		c.watchdogState = WatchdogSettling
		c.degradedReason = ""
	}
	c.mu.Unlock()
}

func (c *Controller) clearSettling() {
	c.mu.Lock()
	c.settlingUntil = time.Time{}
	c.mu.Unlock()
}

func (c *Controller) isInSettling(now time.Time) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return !c.frozen && !c.settlingUntil.IsZero() && now.Before(c.settlingUntil)
}

func (c *Controller) setWatchdogSoftWarning(warn string) {
	c.mu.Lock()
	c.watchdogSoftWarn = strings.TrimSpace(warn)
	c.mu.Unlock()
}

func (c *Controller) hasActiveGateway() bool {
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	return r != nil && r.Port() > 0
}

func (c *Controller) hasActiveGatewayTraffic(now time.Time) bool {
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if r == nil || r.Port() <= 0 {
		return false
	}
	if r.ActiveTunnelCount() > 0 {
		return true
	}
	health := r.HealthSnapshot()
	return !health.LastUpstreamRxAt.IsZero() && now.Sub(health.LastUpstreamRxAt) < 60*time.Second
}

func (c *Controller) relayHealthSnapshot() core.RelayHealthSnapshot {
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if r == nil {
		return core.RelayHealthSnapshot{}
	}
	return r.HealthSnapshot()
}

func (c *Controller) clearGatewaySoftBlock() {
	c.mu.RLock()
	r := c.relay
	c.mu.RUnlock()
	if r != nil {
		r.SetSoftBlocked(false, "")
	}
}

func (c *Controller) triggerWatchdogRefresh(ctx context.Context) {
	c.mu.RLock()
	ch := c.watchdogRefreshCh
	c.mu.RUnlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
		return
	}
	// When called directly outside watchdogLoop (e.g. synchronous unit tests), refresh inline.
	if ctx != nil && ctx.Err() == nil {
		c.RefreshStatus(ctx)
	}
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
		// Unconditionally clear any orphaned Claude Duet freeze left by an earlier crash.
		c.thawClaudeDuet()
		return
	}
	if !cfg.Enabled {
		c.adapter.ThawClaudeDesktop()
		c.thawClaudeDuet()
		c.clearFrozen()
		core.AppendEvent("info", "已解冻上次遗留的 Claude 暂停", reason)
		return
	}
	c.mu.Lock()
	c.frozen = true
	c.freezeReason = reason
	c.watchdogState = WatchdogFrozen
	c.mu.Unlock()
	core.AppendEvent("info", "接管上次遗留的 Claude 暂停", "出口恢复合规后自动解冻")
}

type claudeSplitCheckOutcome struct {
	Trace           core.DomainTraceResult
	Verified        bool
	Warning         string
	AlignedCountry  bool
	OrigCountryCode string
	OrigRawIP       string
}

// applyClaudeSplitRoutingCheck runs the 3-state claude.ai/cdn-cgi/trace split-routing check:
//  1. Reachable + restricted country -> hard block (exitInfo.Restricted = true).
//  2. Reachable + compliant country  -> align exitInfo country/timezone to claude.ai and mark Verified=true.
//  3. Unreachable (403 edge challenge or timeout) -> keep compliant main exit, mark Verified=false with Warning, never falsely block.
func (c *Controller) applyClaudeSplitRoutingCheck(
	ctx context.Context,
	cfg core.Config,
	port int,
	exitInfo *core.ExitInfo,
	useCache bool,
) claudeSplitCheckOutcome {
	origCC := strings.ToUpper(strings.TrimSpace(exitInfo.CountryCode))
	origIP := strings.TrimSpace(exitInfo.RawIP)
	out := claudeSplitCheckOutcome{
		OrigCountryCode: origCC,
		OrigRawIP:       origIP,
	}
	if !exitInfo.Reachable || exitInfo.Restricted {
		return out
	}

	now := c.now()
	routeGen := c.relayHealthSnapshot().RouteGeneration
	cacheKey := fmt.Sprintf("%s|%d|%d|%s|%s", cfg.ChannelMode, port, routeGen, origCC, exitInfo.MaskedIP)

	var traceRes core.DomainTraceResult
	cacheHit := false
	if useCache {
		c.mu.RLock()
		if c.lastClaudeTraceKey == cacheKey && !c.lastClaudeTraceAt.IsZero() && now.Sub(c.lastClaudeTraceAt) < claudeTraceCacheTTL {
			traceRes = c.lastClaudeTrace
			cacheHit = true
		}
		c.mu.RUnlock()
	}

	if !cacheHit {
		proto := core.ProtoHTTP
		if !core.IsGuardRelayPort(port) && exitInfo.Protocol != "" {
			proto = exitInfo.Protocol
		}
		routeCtx, cancelRoute := context.WithTimeout(ctx, 6*time.Second)
		traceRes = c.probeDomainTrace(routeCtx, port, proto, claudeSplitTraceURL)
		cancelRoute()

		// Cache compliant or edge-blocked outcomes for a moment; never cache restricted results
		// so fixing a proxy split rule takes effect immediately on the next refresh.
		cacheable := false
		if traceRes.Reachable {
			if restricted, _ := core.IsRestrictedCountry(traceRes.Country); !restricted {
				cacheable = true
			}
		} else if traceRes.BlockedByEdge {
			cacheable = true
		}
		if cacheable {
			c.mu.Lock()
			c.lastClaudeTrace = traceRes
			c.lastClaudeTraceAt = now
			c.lastClaudeTraceKey = cacheKey
			c.mu.Unlock()
		}
	}

	out.Trace = traceRes
	if traceRes.Reachable {
		if claudeExit, ok := traceRes.ExitInfo(); ok {
			c.recordMainClaudeExit(claudeExit)
		}
		cc := strings.ToUpper(strings.TrimSpace(traceRes.Country))
		if restricted, rName := core.IsRestrictedCountry(cc); restricted {
			exitInfo.Restricted = true
			exitInfo.CountryCode = cc
			exitInfo.CountryName = rName
			if traceRes.RawIP != "" {
				exitInfo.RawIP = traceRes.RawIP
				exitInfo.MaskedIP = core.MaskIP(traceRes.RawIP)
			}
			exitInfo.Message = fmt.Sprintf("分流危险：常规出口为 %s，但 claude.ai 实际走向受限区 %s (%s)！", origCC, rName, exitInfo.DisplayIP())
			out.Verified = true
			return out
		}
		out.Verified = true
		if cc != "" && !strings.EqualFold(cc, origCC) {
			// Another node, so nothing known of the first one's address holds for it.
			claude, _ := traceRes.ExitInfo()
			exitInfo.CountryCode, exitInfo.CountryName = cc, core.CountryDisplayName(cc)
			exitInfo.Timezone = claude.Timezone
			exitInfo.RawIP, exitInfo.MaskedIP = claude.RawIP, claude.MaskedIP
			exitInfo.Org, exitInfo.NodeType, exitInfo.NodeLabel = claude.Org, claude.NodeType, claude.NodeLabel
			out.AlignedCountry = true
		}
		return out
	}

	out.Verified = false
	out.Warning = claudeSplitUnverifiedWarning
	return out
}

func formatProxyEndpointLabel(appName, host string, port int) string {
	appName = strings.TrimSpace(appName)
	host = strings.TrimSpace(host)
	ep := ""
	if port > 0 {
		if host != "" && !isLoopbackProxyHost(host) {
			ep = fmt.Sprintf("%s:%d", host, port)
		} else {
			ep = fmt.Sprintf(":%d", port)
		}
	}
	switch {
	case appName != "" && ep != "":
		return fmt.Sprintf("%s (%s)", appName, ep)
	case appName != "":
		return appName
	case ep != "":
		return ep
	default:
		return ""
	}
}

func buildRoutePathSummary(
	cfg core.Config,
	exitInfo core.ExitInfo,
	localProxy detectedLocalProxy,
	health core.RelayHealthSnapshot,
	chainPort int,
	usingBackup bool,
	proxyAppName string,
) string {
	if cfg.ChannelMode == core.ChannelUpstream {
		if !cfg.Upstream.IsValid() {
			return ""
		}
		prefix := ""
		if usingBackup {
			prefix = "备用节点 · "
		}
		if chainPort > 0 {
			label := formatProxyEndpointLabel(proxyAppName, health.ActiveLocalHost, chainPort)
			if label != "" {
				return prefix + fmt.Sprintf("经 %s 借道", label)
			}
			return prefix + fmt.Sprintf("经 :%d 借道", chainPort)
		}
		if strings.Contains(health.ActiveRouteSummary, "物理网卡") || strings.Contains(health.ActiveRouteSummary, "旁路") {
			return prefix + "经物理网卡旁路直连专属 IP"
		}
		if exitInfo.Reachable {
			return prefix + "直连专属 IP"
		}
		if s := strings.TrimSpace(health.ActiveRouteSummary); s != "" {
			return s
		}
		return ""
	}

	targetHost := health.ActiveLocalHost
	targetPort := health.ActiveLocalPort
	if targetPort <= 0 && chainPort > 0 {
		targetPort = chainPort
	}
	if targetPort <= 0 && localProxy.Open {
		targetHost = localProxy.Host
		targetPort = localProxy.Port
	}
	if !localProxy.Open && targetPort <= 0 {
		return ""
	}
	label := formatProxyEndpointLabel(proxyAppName, targetHost, targetPort)
	if label != "" {
		return fmt.Sprintf("经 %s 转发", label)
	}
	return "经本地代理转发"
}

func buildRouteDiagnosis(
	cfg core.Config,
	portOpen bool,
	exitInfo core.ExitInfo,
	localProxy detectedLocalProxy,
	chainPort int,
	rawDialErr error,
	expStatus string,
	watchdogState string,
	degradedReason string,
	softBlockReason string,
) (reason, action string) {
	if exitInfo.Restricted {
		reason = strings.TrimSpace(exitInfo.Message)
		if reason == "" {
			reason = fmt.Sprintf("当前出口位于受限地区 %s (%s)，请切换至支持地区", exitInfo.CountryName, exitInfo.CountryCode)
		}
		if cfg.ChannelMode == core.ChannelUpstream {
			return reason, "config"
		}
		return reason, "refresh"
	}

	if cfg.ChannelMode == core.ChannelUpstream && !cfg.Upstream.IsValid() {
		return "尚未配置专属静态 IP", "config"
	}

	if cfg.ChannelMode == core.ChannelLocal && !portOpen {
		if localProxy.RequiresAuth {
			return "本地代理开启了账号密码鉴权，请在代理软件关闭本地认证或改用专属 IP", "config"
		}
		return "未检测到运行中的本地代理软件，请先启动代理客户端或改用专属 IP", "refresh"
	}

	if !exitInfo.Reachable {
		if cfg.ChannelMode == core.ChannelUpstream {
			if expStatus == core.ExpiryStatusExpired {
				if strings.TrimSpace(cfg.SubscriptionURL) != "" {
					return "专属节点已到期，续费后请点击「更新订阅」", "subscription"
				}
				return "专属节点已到期，续费后请重新配置或导入激活码", "config"
			}
			localPort := 0
			if localProxy.Open {
				localPort = localProxy.Port
			}
			tr := core.UpstreamTestResult{
				Exit:       exitInfo,
				ChainPort:  chainPort,
				LocalProxy: localPort,
				DialMode:   cfg.Upstream.DialMode,
			}
			core.ExplainUpstreamTest(&tr, rawDialErr, false)
			if tr.Problem != "" {
				reason = tr.Problem
				if tr.Fix != "" {
					reason += "：" + tr.Fix
				}
			} else {
				reason = strings.TrimSpace(exitInfo.Message)
			}
			switch {
			case strings.Contains(tr.Problem, "账号或密码"):
				if strings.TrimSpace(cfg.SubscriptionURL) != "" {
					return reason, "subscription"
				}
				return reason, "config"
			case strings.Contains(tr.Problem, "拒绝连接") || strings.Contains(tr.Problem, "协议不匹配"):
				return reason, "config"
			default:
				return reason, "refresh"
			}
		}

		reason = strings.TrimSpace(exitInfo.Message)
		if reason == "" {
			reason = "本地代理端口已监听，但当前节点无法连通海外网络"
		}
		return reason, "refresh"
	}

	if watchdogState == WatchdogDegraded {
		reason = strings.TrimSpace(degradedReason)
		if reason == "" {
			reason = strings.TrimSpace(softBlockReason)
		}
		if reason == "" {
			reason = "通道暂不可用，本地守护网关已暂停新连接等待自动恢复"
		}
		return reason, "refresh"
	}

	return "", ""
}

func (c *Controller) RefreshStatus(ctx context.Context) core.StatusSnapshot {
	cfg := core.LoadConfig()
	localProxy := c.detectLocalProxy(cfg, true)

	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		if _, ext := c.hasExternalLiveRelay(cfg); !ext {
			_, _ = c.ensureRelayRunning(cfg)
		}
	} else if cfg.ChannelMode == core.ChannelLocal && localProxy.Open {
		if _, ext := c.hasExternalLiveRelay(cfg); !ext {
			_, _ = c.ensureRelayRunning(cfg)
		}
	}

	port, portOpen := c.resolveActiveChannelPortWithLocal(cfg, localProxy)
	tunIface, tunActive := c.adapter.DetectTunInterface()
	cliPath := c.adapter.FindRealClaudeCLI(core.BinDir())
	appPath := c.adapter.FindClaudeDesktopApp()
	appRunning := c.adapter.IsClaudeDesktopRunning()
	protectedIDEs := DetectProtectedIDEs(c.adapter.IDEWrapperPath())
	kernelWFP := c.adapter.IsKernelWFPActive()

	var exitInfo core.ExitInfo
	var routeVerified bool
	var probeWarning string

	if portOpen {
		currentKey := goodExitCacheKey(cfg, port)
		probeCtx, cancel := context.WithTimeout(ctx, fullExitProbeTimeout(port))
		exitInfo = c.probeExit(probeCtx, port)
		cancel()
		if core.IsGuardRelayPort(port) && exitInfo.Protocol == "" {
			exitInfo.Protocol = core.ProtoHTTP
		}
		if exitInfo.Reachable && !exitInfo.Restricted {
			if cfg.ChannelMode == core.ChannelLocal {
				split := c.applyClaudeSplitRoutingCheck(ctx, cfg, port, &exitInfo, true)
				routeVerified = split.Verified
				probeWarning = split.Warning
			} else {
				routeVerified = true
			}
		}

		now := c.now()
		if exitInfo.Reachable && !exitInfo.Restricted {
			if cfg.ChannelMode == core.ChannelUpstream {
				c.recordMainClaudeExit(exitInfo)
			}
			c.mu.Lock()
			c.lastGoodExit = exitInfo
			c.lastGoodExitAt = now
			c.lastGoodExitKey = currentKey
			c.lastGoodRouteVerified = routeVerified
			c.mu.Unlock()
			_ = core.SaveVerifiedExit(cfg, port, exitInfo)
		} else if !exitInfo.Reachable && !exitInfo.Restricted && !c.isFrozen() && !c.isWatchdogDegraded() {
			smoothed := false
			c.mu.RLock()
			if c.lastGoodExitKey == currentKey && !c.lastGoodExitAt.IsZero() && now.Sub(c.lastGoodExitAt) <= goodExitSmoothWindow {
				exitInfo = c.lastGoodExit
				routeVerified = c.lastGoodRouteVerified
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
				c.lastGoodRouteVerified = false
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
		msg := "未检测到运行中的本地代理端口"
		if localProxy.RequiresAuth {
			msg = "检测到本地代理需要账号密码认证"
		}
		exitInfo = core.ExitInfo{
			Reachable: false,
			Message:   msg,
		}
	}

	nowSnap := c.now()
	c.mu.Lock()
	if !c.frozen && c.watchdogState == WatchdogSettling && !c.settlingUntil.IsZero() && !nowSnap.Before(c.settlingUntil) {
		c.settlingUntil = time.Time{}
		c.watchdogState = WatchdogHealthy
		c.degradedReason = ""
		c.freezeReason = ""
	}
	frozen := c.frozen
	freezeReason := c.freezeReason
	wdActive := c.watchdogRun
	wdState := c.watchdogState
	degradedReason := c.degradedReason
	wdSoftWarn := c.watchdogSoftWarn
	wfpLocked := c.wfpLocked
	r := c.relay
	c.mu.Unlock()

	if frozen && freezeReason == "" {
		if diskReason, ok := core.ClaudeFrozenMark(); ok {
			freezeReason = diskReason
		}
	}
	if frozen {
		wdState = WatchdogFrozen
	} else if wdState == "" && cfg.Enabled && wdActive {
		wdState = WatchdogHealthy
	}

	var relayPort, chainPort int
	var health core.RelayHealthSnapshot
	var rawDialErr error
	var softBlockReason string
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
		health = r.HealthSnapshot()
		rawDialErr = r.LastDialError()
		_, softBlockReason = r.IsSoftBlocked()
	}

	appDetectPort := 0
	if cfg.ChannelMode == core.ChannelLocal {
		if health.ActiveLocalPort > 0 {
			appDetectPort = health.ActiveLocalPort
		} else if chainPort > 0 {
			appDetectPort = chainPort
		} else if localProxy.Open && localProxy.Port > 0 {
			appDetectPort = localProxy.Port
		}
	} else {
		if chainPort > 0 {
			appDetectPort = chainPort
		} else if health.ActiveLocalPort > 0 {
			appDetectPort = health.ActiveLocalPort
		} else if localProxy.Open && localProxy.Port > 0 {
			appDetectPort = localProxy.Port
		}
	}
	proxyAppName := ""
	if appDetectPort > 0 || tunActive {
		proxyAppName = strings.TrimSpace(c.adapter.DetectLocalProxyAppName(appDetectPort))
	}

	if probeWarning == "" && wdSoftWarn != "" && cfg.ChannelMode == core.ChannelUpstream {
		probeWarning = wdSoftWarn
	}

	tStats := core.LoadTrafficStats()
	daysLeft, expStatus, _ := core.EvaluateExpiry(cfg.ExpiresAt, time.Now())

	routePathSummary := buildRoutePathSummary(cfg, exitInfo, localProxy, health, chainPort, usingBackup, proxyAppName)
	diagReason, diagAction := buildRouteDiagnosis(cfg, portOpen, exitInfo, localProxy, chainPort, rawDialErr, expStatus, wdState, degradedReason, softBlockReason)
	lastDialErrStr := core.SanitizeDiagText(health.LastDialErr)

	lockMode := c.adapter.KernelLockMode()
	if runtime.GOOS == "windows" && (wfpLocked || kernelWFP) {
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
		Version:                 core.Version,
		Platform:                runtime.GOOS,
		Enabled:                 cfg.Enabled,
		ChannelMode:             cfg.ChannelMode,
		UpstreamConfigured:      cfg.Upstream.IsValid(),
		UpstreamSummary:         cfg.Upstream.MaskedSummary(),
		UpstreamDialMode:        cfg.Upstream.DialMode,
		UsingBackupIP:           usingBackup,
		BackupConfigured:        backupConfigured,
		AllowClaudeOnly:         cfg.AllowClaudeOnly,
		ExpiresAt:               cfg.ExpiresAt,
		DaysRemaining:           daysLeft,
		ExpiryStatus:            expStatus,
		SubscriptionURL:         cfg.SubscriptionURL,
		TodayTrafficBytes:       tStats.TodayBytes,
		TotalTrafficBytes:       tStats.TotalBytes,
		BlockedDomainCount:      tStats.BlockedReqs,
		RelayPort:               relayPort,
		RelayActive:             relayActive,
		LocalChainPort:          chainPort,
		WatchdogActive:          wdActive,
		KernelLockMode:          lockMode,
		ProxyPort:               port,
		ProxyPortOpen:           portOpen,
		ProxyProtocol:           string(exitInfo.Protocol),
		AutoPort:                cfg.AutoPort,
		TunInterface:            tunIface,
		TunActive:               tunActive,
		ExitReachable:           exitInfo.Reachable,
		ExitIP:                  exitInfo.RawIP,
		ExitIPMasked:            exitInfo.MaskedIP,
		ExitCountry:             exitInfo.CountryCode,
		ExitCountryName:         exitInfo.CountryName,
		ExitTimezone:            exitInfo.Timezone,
		ExitOrg:                 exitInfo.Org,
		ExitNodeType:            exitInfo.NodeType,
		ExitNodeLabel:           exitInfo.NodeLabel,
		ExitLatencyMs:           exitInfo.LatencyMillis,
		ExitIPCount:             c.exits.count(c.now()),
		TimezoneMode:            cfg.TimezoneMode,
		EffectiveTimezone:       effectiveTZ,
		LocaleAlign:             cfg.LocaleAlign,
		AutoStart:               c.adapter.IsAutoStartEnabled(),
		GuardDesktopLaunch:      cfg.GuardDesktopLaunch,
		ProtectIDEExtensions:    cfg.ProtectIDEExtensions,
		FastTerminalLaunch:      cfg.FastTerminalLaunchEnabled(),
		OnboardingDone:          cfg.OnboardingDone,
		KernelAutoTask:          c.adapter.IsKernelAutoTaskInstalled(),
		PoolCount:               len(cfg.UpstreamPool),
		ProtectedIDEs:           protectedIDEs,
		ExitRestricted:          exitInfo.Restricted,
		StatusNote:              exitInfo.Message,
		ClaudeCLIPath:           cliPath,
		ClaudeAppPath:           appPath,
		ClaudeAppInstalled:      appPath != "",
		ClaudeAppRunning:        appRunning,
		ClaudeAppFrozen:         frozen,
		BrowserName:             c.browserName(),
		ElevationAvailable:      cfg.Enabled && c.adapter.ElevationAvailable(),
		LastEventSummary:        lastEvSummary,
		EventCount:              len(events),
		UpdatedAt:               time.Now().Format("15:04:05"),
		ProxyAppName:            proxyAppName,
		RoutePathSummary:        routePathSummary,
		RouteDiagReason:         diagReason,
		RouteDiagAction:         diagAction,
		LastDialError:           lastDialErrStr,
		FreezeReason:            freezeReason,
		WatchdogState:           wdState,
		LeakEnforcedByKernel:    kernelWFP,
		RouteConsistentVerified: routeVerified,
		ExitProbeWarning:        probeWarning,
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
//  1. IPv4 direct bypass kernel check (3-state: Blocked / Unverified / Open; or Kernel WFP enforced)
//  2. IPv6 direct bypass kernel check (3-state: Blocked / Unverified / Open; or Kernel WFP enforced)
//  3. Proxy/Relay exit country, ASN (ISP vs Hosting), and timezone check
//  4. Split-routing consistency check against claude.ai Cloudflare edge trace (honest 3-state)
//  5. Deep IP purity, native-vs-broadcast consistency, and RTT jitter score
func (c *Controller) RunSelfTest(ctx context.Context) (res core.SelfTestResult) {
	cfg := core.LoadConfig()
	var duetMainExit core.ExitInfo
	defer func() {
		if duet, ok := c.duetAdapter(); ok && (duet.FindClaudeDuetApp() != "" || duet.IsClaudeDuetRunning()) {
			c.detectSystemProxies(true)
			res.DuetStatus, res.DuetDetail, _ = c.checkClaudeDuetExit(ctx, cfg, duetMainExit)
		}
	}()
	localProxy := c.detectLocalProxy(cfg, true)
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		if _, ext := c.hasExternalLiveRelay(cfg); !ext {
			_, _ = c.ensureRelayRunning(cfg)
		}
	} else if cfg.ChannelMode == core.ChannelLocal && localProxy.Open {
		if _, ext := c.hasExternalLiveRelay(cfg); !ext {
			_, _ = c.ensureRelayRunning(cfg)
		}
	}
	port, portOpen := c.resolveActiveChannelPortWithLocal(cfg, localProxy)

	checkV4, directDetail := c.adapter.TestDirectLeakBlocked(ctx, port)
	checkV6, ipv6Detail := c.adapter.TestIPv6LeakBlocked(ctx)
	kernelWFP := c.adapter.IsKernelWFPActive()

	directBlocked := checkV4 == core.LeakBlocked || checkV4 == core.LeakEnforcedByKernel
	directVerified := checkV4 != core.LeakUnverified
	ipv6Blocked := checkV6 == core.LeakBlocked || checkV6 == core.LeakEnforcedByKernel
	ipv6Verified := checkV6 != core.LeakUnverified

	c.mu.Lock()
	c.lastSnapshot.LeakEnforcedByKernel = kernelWFP
	c.mu.Unlock()

	if kernelWFP {
		directBlocked = true
		directVerified = true
		if !strings.Contains(directDetail, "Windows WFP 内核防火墙已生效") {
			directDetail = "Windows WFP 内核防火墙已生效（仅放行 127.0.0.0/8 本地回环，已封锁外部 IPv4 直连与 Fake-IP 旁路）"
		}
		ipv6Blocked = true
		ipv6Verified = true
		if !strings.Contains(ipv6Detail, "Windows WFP") {
			ipv6Detail = "Windows WFP 内核防火墙已生效（ALEConnectV6 仅放行 ::1 本地回环，已封锁公网 IPv6 直连）"
		}
		if isWindowsScript(c.adapter.FindRealClaudeCLI(core.BinDir())) {
			directVerified, directDetail = false, scriptCLINote
			ipv6Verified, ipv6Detail = false, scriptCLINote
		}
	}

	res = core.SelfTestResult{
		DirectLeakBlocked: directBlocked,
		DirectVerified:    directVerified,
		IPv6LeakBlocked:   ipv6Blocked,
		IPv6Verified:      ipv6Verified,
		RouteConsistent:   false,
		ChannelMode:       cfg.ChannelMode,
		ProxyPort:         port,
		DirectDetail:      directDetail,
		IPv6Detail:        ipv6Detail,
	}
	if gap, ok := c.adapter.(desktopGapAdapter); ok && c.adapter.FindClaudeDesktopApp() != "" {
		res.DesktopCovered = gap.DesktopGapCovered()
		if res.DesktopCovered {
			res.DesktopDetail = "它检查更新时只认系统代理；现在系统代理或虚拟网卡开着，不会直连"
		} else {
			res.DesktopDetail = "它检查更新时只认系统代理，会用真实 IP 直连，macOS 拦不住。请在代理软件里打开「系统代理」或「虚拟网卡」"
		}
	}

	if !portOpen {
		core.ClearVerifiedExit()
		c.mu.Lock()
		c.lastSnapshot.RouteConsistentVerified = false
		c.lastSnapshot.ExitProbeWarning = ""
		c.mu.Unlock()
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
	exitInfo := c.probeExit(probeCtx, port)
	cancel()
	if core.IsGuardRelayPort(port) && exitInfo.Protocol == "" {
		exitInfo.Protocol = core.ProtoHTTP
	}

	if !exitInfo.Reachable {
		core.ClearVerifiedExit()
		c.mu.Lock()
		c.lastSnapshot.RouteConsistentVerified = false
		c.lastSnapshot.ExitProbeWarning = ""
		c.mu.Unlock()
		res.ProxyPassOK = false
		res.ProxyDetail = exitInfo.Message
		res.RouteDetail = "代理通道不可达，未能完成分流核验"
		return res
	}

	res.ExitCountry = exitInfo.CountryCode
	res.ExitCountryName = exitInfo.CountryName
	res.ExitIP = exitInfo.RawIP
	res.ExitIPMasked = exitInfo.MaskedIP
	res.ExitNodeLabel = exitInfo.NodeLabel
	res.EffectiveTimezone = core.ResolveEffectiveTimezone(cfg, exitInfo)
	res.ExitRestricted = exitInfo.Restricted
	duetMainExit = exitInfo

	if exitInfo.Restricted {
		core.ClearVerifiedExit()
		c.mu.Lock()
		c.lastSnapshot.RouteConsistentVerified = false
		c.lastSnapshot.ExitProbeWarning = ""
		c.mu.Unlock()
		res.ProxyPassOK = false
		res.ProxyDetail = fmt.Sprintf("通道已连但出口位于受限区：%s (%s)", exitInfo.CountryName, exitInfo.CountryCode)
		res.RouteDetail = "主出口已处于受限地区"
		core.AppendEvent("warn", "自检发现受限区节点", res.ProxyDetail)
		return res
	}

	split := c.applyClaudeSplitRoutingCheck(ctx, cfg, port, &exitInfo, false)
	if split.Trace.Reachable {
		if claudeExit, ok := split.Trace.ExitInfo(); ok {
			duetMainExit = claudeExit
		}
		if exitInfo.Restricted {
			duetMainExit = exitInfo
			core.ClearVerifiedExit()
			c.mu.Lock()
			c.lastSnapshot.RouteConsistentVerified = false
			c.lastSnapshot.ExitProbeWarning = ""
			c.mu.Unlock()
			res.ExitRestricted = true
			res.ProxyPassOK = false
			res.RouteConsistent = false
			res.RouteDetail = exitInfo.Message
			res.ProxyDetail = res.RouteDetail
			core.AppendEvent("block", "自检发现分流规则漏配", res.RouteDetail)
			return res
		}
		claudeCC := strings.ToUpper(strings.TrimSpace(split.Trace.Country))
		claudeIP := strings.TrimSpace(split.Trace.RawIP)
		res.RouteConsistent = true
		if split.AlignedCountry {
			res.RouteDetail = fmt.Sprintf("常规出口 %s，claude.ai 独立走向 %s (%s)，虚拟时区已自动对齐", split.OrigCountryCode, core.CountryDisplayName(claudeCC), claudeIP)
		} else if claudeIP != "" && split.OrigRawIP != "" && claudeIP != split.OrigRawIP {
			res.RouteDetail = fmt.Sprintf("claude.ai 已独立分流至 %s (%s)", core.CountryDisplayName(claudeCC), claudeIP)
		} else {
			res.RouteDetail = "claude.ai 路由出口与主节点一致"
		}
	} else {
		// Honest 3-state: NEVER mark RouteConsistent=true when claude.ai trace failed or was edge-blocked.
		res.RouteConsistent = false
		if split.Trace.BlockedByEdge {
			res.RouteDetail = fmt.Sprintf("%s（HTTP %d，主出口校验已通过）", claudeSplitUnverifiedWarning, split.Trace.StatusCode)
		} else {
			res.RouteDetail = claudeSplitUnverifiedWarning
		}
	}

	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	res.ExitCountry = exitInfo.CountryCode
	res.ExitCountryName = exitInfo.CountryName
	res.EffectiveTimezone = effectiveTZ

	c.mu.Lock()
	c.lastSnapshot.RouteConsistentVerified = res.RouteConsistent
	if res.RouteConsistent {
		c.lastSnapshot.ExitProbeWarning = ""
	} else {
		c.lastSnapshot.ExitProbeWarning = split.Warning
	}
	c.mu.Unlock()

	purityCtx, cancelPurity := context.WithTimeout(ctx, 6500*time.Millisecond)
	var purity core.PurityResult
	if c.probeExitFn == nil {
		purity = core.ProbeIPPurity(purityCtx, port, exitInfo.Protocol, exitInfo)
	}
	cancelPurity()
	if purity.Checked {
		core.ApplyPurityToExit(&exitInfo, purity)
		res.Purity = &purity
		c.mu.Lock()
		purityCopy := purity
		c.lastPurity = &purityCopy
		c.mu.Unlock()
	}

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
		localProxy := c.detectLocalProxy(cfg, true)
		if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
			if _, ext := c.hasExternalLiveRelay(cfg); !ext {
				if _, err := c.ensureRelayRunning(cfg); err != nil {
					return err
				}
			}
		} else if cfg.ChannelMode == core.ChannelLocal && localProxy.Open {
			if _, ext := c.hasExternalLiveRelay(cfg); !ext {
				_, _ = c.ensureRelayRunning(cfg)
			}
		}
		port, portOpen = c.resolveActiveChannelPortWithLocal(cfg, localProxy)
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
	exitInfo := c.probeExit(probeCtx, port)
	cancel()
	if core.IsGuardRelayPort(port) {
		exitInfo.Protocol = core.ProtoHTTP
	}

	usingProfileUpstream := prof.ChannelMode == core.ProfileChannelUpstream && prof.Upstream.IsValid()
	if !usingProfileUpstream && cfg.ChannelMode == core.ChannelLocal && exitInfo.Reachable && !exitInfo.Restricted {
		_ = c.applyClaudeSplitRoutingCheck(ctx, cfg, port, &exitInfo, false)
	}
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
	port, exitInfo, err := c.verifyExit(ctx, cfg, openingClaude, reuseFreshExit)
	if err != nil {
		return OpenClaudeOutcome{}, err
	}

	proxyURL := core.ProxyURL(port, exitInfo.Protocol)
	effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
	state := c.adapter.InspectClaudeDesktop(appPath, port, proxyURL)

	if !state.MainRunning {
		c.resumeOnGoodExit()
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
		c.resumeOnGoodExit()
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

	c.resumeOnGoodExit()
	if err := c.adapter.RestartClaudeDesktopSafe(appPath, port, proxyURL, effectiveTZ, cfg.LocaleAlign); err != nil {
		return OpenClaudeOutcome{}, err
	}
	c.recordDesktopLaunch(appPath, port, proxyURL, effectiveTZ, cfg.LocaleAlign)
	return OpenClaudeOutcome{Action: "restarted", RestartReason: reason}, nil
}

// opening is what the exit is verified for, as the messages about it name it.
type opening struct{ name, short string }

var (
	openingClaude  = opening{"启动 Claude", "桌面端"}
	openingBrowser = opening{"打开浏览器", "浏览器"}
)

// verifyExit starts the gateway if need be and makes sure that Claude may go online through it: it
// returns the port to use and the exit, or why what was to be opened must not be.
func (c *Controller) verifyExit(ctx context.Context, cfg core.Config, what opening, reuseFreshExit bool) (int, core.ExitInfo, error) {
	localProxy := c.detectLocalProxy(cfg, true)
	if (cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid()) || (cfg.ChannelMode == core.ChannelLocal && localProxy.Open) {
		if _, ext := c.hasExternalLiveRelay(cfg); !ext {
			if _, err := c.ensureRelayRunning(cfg); err != nil {
				return 0, core.ExitInfo{}, err
			}
		}
	}

	port, portOpen := c.resolveActiveChannelPortWithLocal(cfg, localProxy)
	if !portOpen {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "阻止"+what.short+"裸连启动", "未检测到可用代理或专属 IP 通道")
		if cfg.ChannelMode == core.ChannelUpstream {
			return 0, core.ExitInfo{}, fmt.Errorf("请先配置可用的专属静态 IP 后再%s", what.name)
		}
		return 0, core.ExitInfo{}, fmt.Errorf("未检测到运行中的代理软件，已阻止%s，防止真实 IP 直连暴露", what.name)
	}

	var exitInfo, general core.ExitInfo // general is that of any site, exitInfo the one that counts
	reused := false
	if reuseFreshExit && !c.isFrozen() {
		if cached, ok := c.loadFreshExit(cfg, port, localProxy, 30*time.Second); ok {
			exitInfo = cached
			reused = true
		}
	}
	if !reused {
		probeCtx, cancel := context.WithTimeout(ctx, fullExitProbeTimeout(port))
		exitInfo = c.probeExit(probeCtx, port)
		cancel()
		if core.IsGuardRelayPort(port) {
			exitInfo.Protocol = core.ProtoHTTP
		}
		general = exitInfo
		if exitInfo.Reachable && !exitInfo.Restricted && cfg.ChannelMode == core.ChannelLocal {
			_ = c.applyClaudeSplitRoutingCheck(ctx, cfg, port, &exitInfo, false)
		}
	}

	if !exitInfo.Reachable {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "阻止"+what.short+"启动", exitInfo.Message)
		return 0, core.ExitInfo{}, fmt.Errorf("%s，已阻止%s", exitInfo.Message, what.name)
	}
	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		core.ClearVerifiedExit()
		core.AppendEvent("block", "地域红线拦截"+what.short, fmt.Sprintf("%s (%s)", exitInfo.CountryName, exitInfo.DisplayIP()))
		if cfg.ChannelMode == core.ChannelLocal {
			claude := exitInfo
			if general.Restricted {
				claude = waitForExit(c.probeSite(ctx, port, claudeMainSite))
			}
			if why := splitRouteProblem(claudeMainSite, claude, general); why != "" {
				return 0, core.ExitInfo{}, errors.New(why)
			}
		}
		return 0, core.ExitInfo{}, fmt.Errorf("当前节点位于受限高危地区 [%s · %s]，请切换至美/日/新等支持地区后再%s", exitInfo.CountryName, exitInfo.DisplayIP(), what.name)
	}
	if !exitInfo.Restricted {
		_ = core.SaveVerifiedExit(cfg, port, exitInfo)
	}
	return port, exitInfo, nil
}

// resumeOnGoodExit lets Claude go on if it was stopped, as the exit has just been verified.
func (c *Controller) resumeOnGoodExit() {
	if c.isFrozen() {
		c.adapter.ThawClaudeDesktop()
		c.thawClaudeDuet()
		c.clearFrozen()
	}
	c.clearGatewaySoftBlock()
}

func (c *Controller) isSelfExecutable(targetBin string) bool {
	targetBin = strings.TrimSpace(targetBin)
	if targetBin == "" {
		return false
	}
	targetInfo, err := os.Stat(targetBin)
	if err != nil {
		return false
	}
	sameAs := func(candidate string) bool {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			return false
		}
		if info, sErr := os.Stat(candidate); sErr == nil && os.SameFile(targetInfo, info) {
			return true
		}
		return false
	}
	if sameAs(c.selfExe) {
		return true
	}
	if exe, err := os.Executable(); err == nil && sameAs(exe) {
		return true
	}
	if binDir := core.BinDir(); binDir != "" {
		for _, own := range []string{
			"furci-core", "furci-core.exe",
			"claude", "claude.cmd",
			"claude-ide-wrapper", "claude-ide-wrapper.exe", "claude-ide-wrapper.cmd",
		} {
			if sameAs(filepath.Join(binDir, own)) {
				return true
			}
		}
	}
	return false
}

func (c *Controller) RunCLIShim(args []string) int {
	realClaude := c.adapter.FindRealClaudeCLI(core.BinDir())
	if realClaude == "" {
		fmt.Fprintln(os.Stderr, "⛔ [Furci] 未在系统中找到已安装的 claude (Claude Code) 命令。")
		return 127
	}
	if c.isSelfExecutable(realClaude) {
		fmt.Fprintf(os.Stderr, "⛔ [Furci] 检测到目标命令指向 Furci 自身 (%s)，已阻止递归启动。\n", realClaude)
		return 126
	}
	return c.runProtectedBinary(realClaude, args, true)
}

func (c *Controller) RunIDEWrapper(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "⛔ [Furci] IDE wrapper missing target executable.")
		return 127
	}
	if c.isSelfExecutable(args[0]) {
		fmt.Fprintf(os.Stderr, "⛔ [Furci] IDE wrapper refused recursive self-execution (%s).\n", args[0])
		return 126
	}
	return c.runProtectedBinaryWithMode(args[0], args[1:], false, true)
}

func (c *Controller) execProtectedTarget(targetBin string, args []string, proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool, keepAliveProcess bool, isIDEWrapper bool) int {
	if isIDEWrapper {
		if ideExec, ok := c.adapter.(ideWrapperExecutor); ok {
			p := proto
			if p == "" {
				p = resolveLoopbackCLIProto(proxyPort)
			}
			return ideExec.ExecProtectedClaudeIDEWithProto(targetBin, args, proxyPort, p, effectiveTZ, localeAlign, keepAliveProcess)
		}
	}
	if proto != "" {
		if protoExec, ok := c.adapter.(cliProtoExecutor); ok {
			return protoExec.ExecProtectedClaudeCLIWithProto(targetBin, args, proxyPort, proto, effectiveTZ, localeAlign, keepAliveProcess)
		}
	}
	return c.adapter.ExecProtectedClaudeCLI(targetBin, args, proxyPort, effectiveTZ, localeAlign, keepAliveProcess)
}

// probeTerminalExit checks where Claude Code would go online from. The gateway would refuse its
// connections to a site reached from a restricted region, but here that can be explained.
func (c *Controller) probeTerminalExit(ctx context.Context, cfg core.Config, port int) core.ExitInfo {
	if cfg.ChannelMode == core.ChannelUpstream {
		return cliProbeExitFn(ctx, port)
	}
	const site = "anthropic.com" // has its API
	answer := c.probeSite(ctx, port, site)
	general := cliProbeExitFn(ctx, port)
	claude := waitForExit(answer)
	exit := strictExit(claude, general)
	if why := splitRouteProblem(site, claude, general); why != "" {
		exit.Message = why
	}
	return exit
}

func (c *Controller) runProtectedBinary(targetBin string, args []string, printBanner bool) int {
	return c.runProtectedBinaryWithMode(targetBin, args, printBanner, false)
}

func (c *Controller) runProtectedBinaryWithMode(targetBin string, args []string, printBanner bool, isIDEWrapper bool) int {
	if c.isSelfExecutable(targetBin) {
		fmt.Fprintf(os.Stderr, "⛔ [Furci] 检测到目标命令指向 Furci 自身 (%s)，已阻止递归启动。\n", targetBin)
		return 126
	}
	_, _ = core.ApplyPresetIfNeeded(c.selfExe)
	cfg := core.LoadConfig()

	if !cfg.Enabled {
		if isIDEWrapper {
			if passIDE, ok := c.adapter.(idePassthroughExecutor); ok {
				return passIDE.ExecPassthroughClaudeIDE(targetBin, args)
			}
		}
		return execPassthrough(targetBin, args)
	}

	keepAliveRelay := false
	var localProxy detectedLocalProxy
	if cfg.ChannelMode == core.ChannelLocal {
		localProxy = c.detectLocalProxy(cfg, false)
	}
	port, portOpen := c.resolveActiveChannelPortWithLocal(cfg, localProxy)

	var inProcRelay *core.RelayServer
	defer func() {
		if inProcRelay != nil {
			inProcRelay.Stop()
			core.DefaultTrafficMeter().Flush()
		}
	}()
	// startGateway starts a gateway in this process, for as long as Claude runs.
	startGateway := func(pinPort int) error {
		r := core.NewLocalGatewayRelay(
			c.gatewaySysEndpoints,
			c.localCustomPort,
			core.WithTrafficMeter(core.DefaultTrafficMeter()),
			core.WithTunActiveFunc(c.isTunActive),
			core.WithExitJudge(c.judgeExit),
			core.WithLinkOpener(c.showLink),
		)
		r.SetPinManualPort(pinPort)
		rPort, err := r.Start()
		if err != nil {
			return err
		}
		inProcRelay, port, portOpen, keepAliveRelay = r, rPort, true, true
		return nil
	}

	if cfg.ChannelMode == core.ChannelUpstream && !portOpen && cfg.Upstream.IsValid() {
		r := core.NewRelayServer(
			cfg.Upstream,
			c.adapter.DetectSystemProxyPort,
			core.WithBackendMode(core.BackendUpstream),
			core.WithAllowClaudeOnly(cfg.AllowClaudeOnly),
			core.WithBackupUpstream(cfg.BackupUpstream),
			core.WithTrafficMeter(core.DefaultTrafficMeter()),
			core.WithTunActiveFunc(c.isTunActive),
			core.WithSysEndpointsFunc(c.gatewaySysEndpoints),
			core.WithCustomPortFunc(c.localCustomPort),
			core.WithLinkOpener(c.showLink),
		)
		if rPort, err := r.Start(); err == nil {
			inProcRelay = r
			port = rPort
			portOpen = true
			keepAliveRelay = true
		}
	} else if cfg.ChannelMode == core.ChannelLocal && portOpen && !core.IsGuardRelayPort(port) {
		// The app is not running. Its exit is checked at the local proxy itself, or through a
		// gateway where that speaks SOCKS5 only or is on another machine.
		if !localProxy.Proto.SupportsHTTP() || !isLoopbackProxyHost(localProxy.Host) {
			pin := pinnedLocalPort(cfg)
			if pin == 0 && isLoopbackProxyHost(localProxy.Host) && localProxy.Port > 0 && !core.IsGuardRelayPort(localProxy.Port) {
				pin = localProxy.Port
			}
			_ = startGateway(pin)
		}
	}

	if len(args) > 0 && (args[0] == "--version" || args[0] == "-v" || args[0] == "--help" || args[0] == "-h") {
		return c.execProtectedTarget(targetBin, args, port, "", core.ResolveEffectiveTimezone(cfg, core.ExitInfo{}), cfg.LocaleAlign, keepAliveRelay, isIDEWrapper)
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
	if cfg.FastTerminalLaunchEnabled() && !c.isFrozen() && !keepAliveRelay {
		if cached, ok := c.loadFreshExit(cfg, port, localProxy, core.DefaultVerifiedExitMaxAge); ok {
			exitInfo = cached
			usedFastCache = true
		}
	}
	if !usedFastCache {
		ctx, cancel := context.WithTimeout(context.Background(), fullExitProbeTimeout(port))
		exitInfo = c.probeTerminalExit(ctx, cfg, port)
		cancel()
		exitInfo.Via = c.localProxyUsed(port)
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

	if !usedFastCache && !keepAliveRelay && !exitInfo.Restricted {
		_ = core.SaveVerifiedExit(cfg, port, exitInfo)
	}

	// Claude goes through a gateway without the app, too: it checks the exit of every new
	// connection, and speaks HTTP to Claude whatever the local proxy does.
	if cfg.ChannelMode == core.ChannelLocal && inProcRelay == nil && !core.IsGuardRelayPort(port) {
		if err := startGateway(port); err != nil {
			core.ClearVerifiedExit()
			core.AppendEvent("block", "启动本地网关失败", err.Error())
			fmt.Fprintf(os.Stderr, "\n⛔ [Furci 防直连拦截] 无法启动本地网关: %v\n\n", err)
			return 78
		}
		exitInfo.Protocol = core.ProtoHTTP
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
	if !keepAliveRelay && core.IsGuardRelayPort(port) {
		kind := terminalSession
		if isIDEWrapper {
			kind = editorSession
		}
		noteSession(kind)
		defer os.Remove(sessionPath(os.Getpid()))
	}
	if !isIDEWrapper { // an editor opens the sign-in page itself
		openLinksHere(port)
	}
	return c.execProtectedTarget(targetBin, args, port, exitInfo.Protocol, effectiveTZ, cfg.LocaleAlign, keepAliveRelay, isIDEWrapper)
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
	if c.watchdogRun || c.shortLived { // a command is gone before it could watch anything
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelWatch = cancel
	c.watchdogRun = true
	if !c.frozen && c.watchdogState == "" {
		c.watchdogState = WatchdogHealthy
	}
	c.mu.Unlock()

	go c.watchdogLoop(ctx)
}

func (c *Controller) stopWatchdog() {
	c.mu.Lock()
	cancel := c.cancelWatch
	c.cancelWatch = nil
	c.watchdogRun = false
	c.watchdogRefreshCh = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// watchdogLoop combines zero-subprocess 2s checks, 1.5s debounced OS network notifications,
// 6s settling grace windows, 4-state health transitions (healthy/settling/degraded/frozen),
// bare-launch safe takeover, gateway Fail-Closed soft-blocking, and restricted-region hard cut.
func watchdogCfgSignature(cfg core.Config) string {
	return fmt.Sprint(cfg.ChannelMode, cfg.AutoPort, cfg.CustomPort, cfg.Upstream.Key(), cfg.BackupUpstream.Key(), cfg.AllowClaudeOnly)
}

func syncWatchdogCfgSig(prevSig, nextSig string, consecutiveProbeFails *int) string {
	if prevSig != nextSig {
		*consecutiveProbeFails = 0
	}
	return nextSig
}

func (c *Controller) enterDegraded(ctx context.Context, reason string) {
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "代理通道暂不可用，网关已暂停新连接"
	}
	core.ClearVerifiedExit()
	c.clearSettling()

	c.mu.RLock()
	r := c.relay
	wasDegraded := c.watchdogState == WatchdogDegraded
	c.mu.RUnlock()

	if r != nil {
		r.SetSoftBlocked(true, reason)
	}
	c.setWatchdogState(WatchdogDegraded, reason)
	if !wasDegraded {
		core.AppendEvent("warn", "通道异常，网关软急停", reason)
		if c.notify != nil {
			c.notify("代理通道暂不可用", "本地守护网关已暂停放行新连接，等待自动恢复。")
		}
		c.triggerWatchdogRefresh(ctx)
	}
}

func (c *Controller) duetAdapter() (duetGuardAdapter, bool) {
	if c == nil || c.adapter == nil {
		return nil, false
	}
	a, ok := c.adapter.(duetGuardAdapter)
	return a, ok
}

func (c *Controller) isDuetRunning() bool {
	duet, ok := c.duetAdapter()
	if !ok {
		return false
	}
	return duet.IsClaudeDuetRunning()
}

func (c *Controller) isDuetFrozen() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.duetFrozen
}

func (c *Controller) currentDuetThawGen() uint64 {
	c.duetSigMu.Lock()
	gen := c.duetThawGen
	c.duetSigMu.Unlock()
	return gen
}

// freezeClaudeDuet freezes Claude Duet (SIGSTOP on macOS) if the adapter supports it
// and Claude Duet is currently running. Never holds c.mu during adapter calls.
func (c *Controller) freezeClaudeDuet(reason string) bool {
	return c.freezeClaudeDuetWithGuard(nil, 0, false, reason)
}

func (c *Controller) freezeClaudeDuetCtx(ctx context.Context, reason string) bool {
	return c.freezeClaudeDuetWithGuard(ctx, 0, false, reason)
}

func (c *Controller) freezeClaudeDuetWithGuard(ctx context.Context, expectedThawGen uint64, checkThawGen bool, reason string) bool {
	duet, ok := c.duetAdapter()
	if !ok {
		return false
	}
	c.duetSigMu.Lock()
	defer c.duetSigMu.Unlock()
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	if checkThawGen && c.duetThawGen != expectedThawGen {
		return false
	}
	if !duet.IsClaudeDuetRunning() {
		return false
	}
	if !duet.FreezeClaudeDuet() {
		return false
	}
	c.mu.Lock()
	c.duetFrozen = true
	c.duetFreezeReason = strings.TrimSpace(reason)
	c.mu.Unlock()
	return true
}

// syncFreezeClaudeDuet freezes Claude Duet alongside Claude Desktop when desktop launch
// guard protection is enabled.
func (c *Controller) syncFreezeClaudeDuet(ctx context.Context, cfg core.Config, reason string) bool {
	if !cfg.Enabled || !cfg.GuardDesktopLaunch {
		return false
	}
	return c.freezeClaudeDuetCtx(ctx, reason)
}

// thawClaudeDuet unconditionally thaws Claude Duet whenever the adapter supports it
// and clears in-memory duet freeze tracking. Never holds c.mu during adapter calls.
func (c *Controller) thawClaudeDuet() bool {
	duet, ok := c.duetAdapter()
	c.duetSigMu.Lock()
	defer c.duetSigMu.Unlock()
	var thawed bool
	if ok {
		thawed = duet.ThawClaudeDuet()
	}
	c.duetThawGen++
	c.mu.Lock()
	c.duetFrozen = false
	c.duetFreezeReason = ""
	c.mu.Unlock()
	return thawed
}

func (c *Controller) duetSystemProxyEndpoints() []core.LocalProxyEndpoint {
	raw := c.systemProxyEndpoints()
	if len(raw) == 0 {
		return nil
	}
	out := make([]core.LocalProxyEndpoint, 0, len(raw))
	for _, ep := range raw {
		if ep.Port <= 0 || ep.Port > 65535 || core.IsGuardRelayPort(ep.Port) {
			continue
		}
		out = append(out, ep)
	}
	return out
}

func formatDuetProxyEndpoint(ep core.LocalProxyEndpoint) string {
	host := strings.TrimSpace(ep.Host)
	if host != "" && !isLoopbackProxyHost(host) {
		return fmt.Sprintf("%s:%d", host, ep.Port)
	}
	return fmt.Sprintf(":%d", ep.Port)
}

func (c *Controller) checkClaudeDuetExit(ctx context.Context, cfg core.Config, mainExit core.ExitInfo) (status, detail string, duetExit core.ExitInfo) {
	status, detail, duetExit, _ = c.checkClaudeDuetExitDetailed(ctx, cfg, mainExit)
	return status, detail, duetExit
}

func (c *Controller) checkClaudeDuetExitDetailed(ctx context.Context, cfg core.Config, mainExit core.ExitInfo) (status, detail string, duetExit core.ExitInfo, trace core.DomainTraceResult) {
	duet, ok := c.duetAdapter()
	if !ok || (duet.FindClaudeDuetApp() == "" && !duet.IsClaudeDuetRunning()) {
		return "", "", core.ExitInfo{}, core.DomainTraceResult{}
	}

	endpoints := c.duetSystemProxyEndpoints()
	tunActive := c.isTunActive()
	if len(endpoints) == 0 {
		if !tunActive {
			return core.DuetStatusUnprotected,
				"Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连。请在代理软件里打开「系统代理」或「虚拟网卡」",
				core.ExitInfo{},
				core.DomainTraceResult{}
		}
		return core.DuetStatusUnverified,
			"Claude Duet 当前经虚拟网卡路由，无系统代理端口可供 Furci 核验同 IP，请确保代理软件已把 Claude 域名固定到与 Furci 相同的合规节点",
			core.ExitInfo{},
			core.DomainTraceResult{}
	}

	if ctx == nil {
		ctx = context.Background()
	}
	probeCtx, cancel := context.WithTimeout(ctx, duetTraceProbeTimeout)
	defer cancel()

	traceURL := core.ClaudeTraceURL(claudeMainSite)
	usedEP := endpoints[0]
	for _, ep := range endpoints {
		res := c.probeDuetTrace(probeCtx, ep, traceURL)
		if res.Reachable {
			usedEP = ep
			trace = res
			break
		}
		if trace.StatusCode == 0 && (res.StatusCode != 0 || res.BlockedByEdge) {
			usedEP = ep
			trace = res
		}
	}

	epLabel := formatDuetProxyEndpoint(usedEP)
	exit, known := trace.ExitInfo()
	if !known || !exit.Reachable {
		if trace.BlockedByEdge && trace.StatusCode > 0 {
			return core.DuetStatusUnverified,
				fmt.Sprintf("未能核验 Claude Duet 经系统代理 %s 的 claude.ai 出口（边缘返回 HTTP %d）", epLabel, trace.StatusCode),
				core.ExitInfo{},
				trace
		}
		return core.DuetStatusUnverified,
			fmt.Sprintf("未能核验 Claude Duet 经系统代理 %s 的 claude.ai 出口（连接超时或不可达）", epLabel),
			core.ExitInfo{},
			trace
	}

	if exit.Restricted {
		ipOrCC := exit.DisplayIP()
		if ipOrCC == "" {
			ipOrCC = exit.CountryCode
		}
		return core.DuetStatusRestricted,
			fmt.Sprintf("经系统代理 %s 出口位于受限区：%s (%s)", epLabel, exit.CountryName, ipOrCC),
			exit,
			trace
	}

	mainIP := strings.TrimSpace(mainExit.RawIP)
	duetIP := strings.TrimSpace(exit.RawIP)
	if mainExit.Reachable && mainIP != "" && duetIP != "" {
		if strings.EqualFold(mainIP, duetIP) {
			return core.DuetStatusMatched,
				fmt.Sprintf("经系统代理 %s → %s (%s)，与 Furci 出口一致", epLabel, exit.CountryName, exit.DisplayIP()),
				exit,
				trace
		}
		return core.DuetStatusMismatch,
			fmt.Sprintf("串 IP 风险：经系统代理 %s 出口为 %s (%s)，但 Furci 主出口是 %s (%s)；请同步代理软件的 Claude 规则节点",
				epLabel, exit.CountryName, exit.DisplayIP(), mainExit.CountryName, mainExit.DisplayIP()),
			exit,
			trace
	}

	return core.DuetStatusUnverified,
		fmt.Sprintf("经系统代理 %s → %s (%s)（合规），但 Furci 主出口暂不可用，无法比对是否同 IP",
			epLabel, exit.CountryName, exit.DisplayIP()),
		exit,
		trace
}

func (c *Controller) shouldNotifyDuetAlert(key string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if key != c.duetLastAlertKey || c.duetLastAlertAt.IsZero() || now.Sub(c.duetLastAlertAt) >= duetAlertQuietWindow {
		c.duetLastAlertKey = key
		c.duetLastAlertAt = now
		return true
	}
	return false
}

func (c *Controller) shouldWarnDuetMismatch(pairKey string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if pairKey != c.duetLastMismatchKey || c.duetLastMismatchAt.IsZero() || now.Sub(c.duetLastMismatchAt) >= duetMismatchQuietWindow {
		c.duetLastMismatchKey = pairKey
		c.duetLastMismatchAt = now
		return true
	}
	return false
}

func (c *Controller) clearDuetAlertHistory() {
	c.mu.Lock()
	c.duetLastAlertKey = ""
	c.duetLastAlertAt = time.Time{}
	c.mu.Unlock()
}

func (c *Controller) clearDuetMismatchHistory() {
	c.mu.Lock()
	c.duetLastMismatchKey = ""
	c.duetLastMismatchAt = time.Time{}
	c.mu.Unlock()
}

func (c *Controller) evaluateDuetWatchdog(ctx context.Context, cfg core.Config, mainExit core.ExitInfo, full bool) (probed bool) {
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	duet, ok := c.duetAdapter()
	if !ok {
		return false
	}
	wasFrozen := c.isDuetFrozen()
	if !cfg.Enabled || !cfg.GuardDesktopLaunch {
		if wasFrozen {
			c.thawClaudeDuet()
		}
		return false
	}

	if !duet.IsClaudeDuetRunning() {
		if wasFrozen {
			c.thawClaudeDuet()
			c.clearDuetAlertHistory()
		}
		return false
	}

	startThawGen := c.currentDuetThawGen()
	mainFrozen := c.isFrozen() || c.getWatchdogState() == WatchdogFrozen
	if mainFrozen {
		if !wasFrozen {
			c.freezeClaudeDuetWithGuard(ctx, startThawGen, true, "跟随主守护急停")
		}
		return false
	}

	now := c.now()
	if full {
		c.detectSystemProxies(true)
	}
	endpoints := c.duetSystemProxyEndpoints()
	tunActive := c.isTunActive()

	// Fast local path (zero network I/O): catch disappearing system proxy within one 2s tick,
	// or fast-recover if TUN is restored when frozen.
	if len(endpoints) == 0 {
		if !tunActive {
			if ctx != nil && ctx.Err() != nil {
				return false
			}
			c.mu.Lock()
			c.duetLastProbeAt = time.Time{}
			c.mu.Unlock()

			detail := "Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连。请在代理软件里打开「系统代理」或「虚拟网卡」"
			if c.freezeClaudeDuetWithGuard(ctx, startThawGen, true, detail) && !wasFrozen {
				core.AppendEvent("block", "Claude Duet 无代理触发急停", detail)
				if c.shouldNotifyDuetAlert(core.DuetStatusUnprotected, now) && c.notify != nil {
					c.notify("Claude Duet 防直连急停已触发", "检测到系统代理与虚拟网卡均已关闭，已暂停 Claude Duet 防止本机真实 IP 直连。")
				}
			}
			return false
		}
		if wasFrozen {
			c.thawClaudeDuet()
			c.clearDuetAlertHistory()
			detail := "Claude Duet 当前经虚拟网卡路由，已恢复运行"
			core.AppendEvent("info", "Claude Duet 已恢复运行", detail)
			if c.notify != nil {
				c.notify("Claude Duet 已恢复", "检测到虚拟网卡已接管路由，已自动解除 Claude Duet 暂停。")
			}
		}
		return false
	}

	// System proxy exists: respect probe cadence so we never spam claude.ai every 2s.
	c.mu.RLock()
	lastProbe := c.duetLastProbeAt
	c.mu.RUnlock()
	interval := duetNormalProbeInterval
	if wasFrozen {
		interval = duetThawProbeInterval
	}
	if !full && !lastProbe.IsZero() && now.Sub(lastProbe) < interval {
		return false
	}

	status, detail, duetExit, trace := c.checkClaudeDuetExitDetailed(ctx, cfg, mainExit)
	if ctx != nil && ctx.Err() != nil {
		return false
	}
	c.mu.Lock()
	c.duetLastProbeAt = now
	c.mu.Unlock()

	switch status {
	case core.DuetStatusUnprotected:
		c.mu.Lock()
		c.duetLastProbeAt = time.Time{}
		c.mu.Unlock()
		if c.freezeClaudeDuetWithGuard(ctx, startThawGen, true, detail) && !wasFrozen {
			core.AppendEvent("block", "Claude Duet 无代理触发急停", detail)
			if c.shouldNotifyDuetAlert(core.DuetStatusUnprotected, now) && c.notify != nil {
				c.notify("Claude Duet 防直连急停已触发", "检测到系统代理与虚拟网卡均已关闭，已暂停 Claude Duet 防止本机真实 IP 直连。")
			}
		}
		return true

	case core.DuetStatusRestricted:
		if cfg.BlockRestrictedRegions {
			if c.freezeClaudeDuetWithGuard(ctx, startThawGen, true, detail) {
				alertKey := core.DuetStatusRestricted + "|" + strings.ToUpper(strings.TrimSpace(duetExit.CountryCode))
				if !wasFrozen {
					core.AppendEvent("block", "Claude Duet 受限区节点触发急停", detail)
					if c.shouldNotifyDuetAlert(alertKey, now) && c.notify != nil {
						c.notify("Claude Duet 误切受限地区急停", fmt.Sprintf("检测到 Claude Duet 出口位于 %s (%s)，已紧急冻结，切回合规节点后自动恢复。", duetExit.CountryName, duetExit.DisplayIP()))
					}
				} else {
					c.mu.RLock()
					prevKey := c.duetLastAlertKey
					c.mu.RUnlock()
					if alertKey != prevKey && c.shouldNotifyDuetAlert(alertKey, now) {
						core.AppendEvent("block", "Claude Duet 受限区节点触发急停", detail)
						if c.notify != nil {
							c.notify("Claude Duet 误切受限地区急停", fmt.Sprintf("检测到 Claude Duet 出口位于 %s (%s)，已紧急冻结，切回合规节点后自动恢复。", duetExit.CountryName, duetExit.DisplayIP()))
						}
					}
				}
			}
			return true
		}
		if wasFrozen {
			c.thawClaudeDuet()
			c.clearDuetAlertHistory()
			core.AppendEvent("info", "Claude Duet 已恢复运行", detail)
			if c.notify != nil {
				c.notify("Claude Duet 已恢复", "检测到系统代理已恢复，已自动解除 Claude Duet 暂停。")
			}
		}
		return true

	case core.DuetStatusMismatch:
		// Never freeze on IP mismatch — warn with per-IP-pair deduplication, and thaw if recovering from an earlier freeze.
		if wasFrozen {
			c.thawClaudeDuet()
			c.clearDuetAlertHistory()
			core.AppendEvent("info", "Claude Duet 已恢复运行", detail)
			if c.notify != nil {
				c.notify("Claude Duet 已恢复", fmt.Sprintf("检测到 Claude Duet 已切回合规节点 (%s)，已自动解除暂停。", duetExit.CountryName))
			}
		}
		pairKey := strings.ToLower(strings.TrimSpace(mainExit.RawIP)) + "|" + strings.ToLower(strings.TrimSpace(duetExit.RawIP))
		if c.shouldWarnDuetMismatch(pairKey, now) {
			core.AppendEvent("warn", "Claude Duet 出口 IP 不一致", detail)
			if c.notify != nil {
				c.notify("Claude Duet 串 IP 风险", detail)
			}
		}
		return true

	case core.DuetStatusMatched:
		c.clearDuetMismatchHistory()
		if wasFrozen {
			c.thawClaudeDuet()
			c.clearDuetAlertHistory()
			core.AppendEvent("info", "Claude Duet 已恢复运行", detail)
			if c.notify != nil {
				c.notify("Claude Duet 已恢复", fmt.Sprintf("检测到 Claude Duet 出口已恢复与 Furci 一致 (%s)，已自动解除暂停。", duetExit.CountryName))
			}
		}
		return true

	case core.DuetStatusUnverified:
		if wasFrozen && ((duetExit.Reachable && !duetExit.Restricted) || trace.BlockedByEdge) {
			c.thawClaudeDuet()
			c.clearDuetAlertHistory()
			core.AppendEvent("info", "Claude Duet 已恢复运行", detail)
			if c.notify != nil {
				c.notify("Claude Duet 已恢复", "检测到安全代理出口已恢复，已自动解除 Claude Duet 暂停。")
			}
		}
		return true
	}
	return true
}

func (c *Controller) freezeOnWatchdogExit(ctx context.Context, exitInfo core.ExitInfo) {
	c.freezeOnWatchdogExitWithConfig(ctx, c.cfg.Get(), exitInfo)
}

func (c *Controller) freezeOnWatchdogExitWithConfig(ctx context.Context, cfg core.Config, exitInfo core.ExitInfo) {
	core.ClearVerifiedExit()
	c.clearSettling()
	if exitInfo.Restricted {
		c.mu.Lock()
		c.lastGoodExit = core.ExitInfo{}
		c.lastGoodExitAt = time.Time{}
		c.lastGoodExitKey = ""
		c.lastGoodRouteVerified = false
		r := c.relay
		c.mu.Unlock()
		if r != nil {
			reason := strings.TrimSpace(exitInfo.Message)
			if reason == "" {
				reason = fmt.Sprintf("出口位于受限区：%s (%s)", exitInfo.CountryName, exitInfo.CountryCode)
			}
			r.SetSoftBlocked(true, reason)
			r.CloseAllTunnels()
		}
	}
	duetReason := strings.TrimSpace(exitInfo.Message)
	if duetReason == "" {
		if exitInfo.Restricted {
			duetReason = fmt.Sprintf("出口位于受限区：%s (%s)", exitInfo.CountryName, exitInfo.CountryCode)
		} else {
			duetReason = "代理出口不可达急停"
		}
	}
	desktopFroze := c.adapter.FreezeClaudeDesktop()
	wasDuetFrozen := c.isDuetFrozen()
	duetFroze := c.syncFreezeClaudeDuet(ctx, cfg, duetReason)
	if desktopFroze {
		c.markFrozen(exitInfo.Message)
		title := "节点异常触发急停"
		body := "检测到代理出口不可达，已暂停 Claude 桌面端。"
		if exitInfo.Restricted {
			title = "误切受限地区节点急停"
			body = fmt.Sprintf("检测到出口切换至 %s (%s)，已紧急冻结 Claude 并切断现有连接，切回合规节点后自动恢复。", exitInfo.CountryName, exitInfo.DisplayIP())
		}
		core.AppendEvent("block", title, body)
		if c.notify != nil {
			c.notify(title, body)
		}
		c.triggerWatchdogRefresh(ctx)
	} else if exitInfo.Restricted {
		c.setWatchdogState(WatchdogFrozen, exitInfo.Message)
		title := "误切受限地区节点已切断连接"
		body := fmt.Sprintf("检测到出口切换至 %s (%s)，已立即切断现有隧道并暂停网关放行，切回合规节点后自动恢复。", exitInfo.CountryName, exitInfo.DisplayIP())
		core.AppendEvent("block", title, body)
		if c.notify != nil {
			c.notify(title, body)
		}
		c.triggerWatchdogRefresh(ctx)
	} else if duetFroze && !wasDuetFrozen {
		core.AppendEvent("block", "节点异常触发 Claude Duet 急停", "检测到代理出口不可达，已暂停 Claude Duet。")
		if c.notify != nil {
			c.notify("Claude Duet 节点异常急停", "检测到代理出口不可达，已暂停 Claude Duet，恢复合规节点后自动解除。")
		}
		c.triggerWatchdogRefresh(ctx)
	}
}

// evaluateWatchdogProbe drives the 4-state watchdog (healthy / settling / degraded / frozen):
//   - Settling (6s grace after network change): no freeze strikes counted; confirmed restricted region still hard-cuts.
//   - Confirmed exitInfo.Restricted && cfg.BlockRestrictedRegions: immediate SetSoftBlocked + CloseAllTunnels + FreezeClaudeDesktop.
//   - Non-restricted outage when unified gateway is active: enter Degraded (SetSoftBlocked Fail-Closed without SIGSTOP UI freeze),
//     recheck every 5s, and clear soft-block on recovery.
//   - Non-restricted outage without gateway: freeze Claude Desktop immediately on disconnect or after 3 failed strikes + retry.
//   - ChannelUpstream ONLY: suppress transient external probe timeout when LastUpstreamRxAt < 15s && ConsecDialFails == 0.
//   - ChannelLocal STRICT RED LINE: never suppress periodic country checks based on active traffic.
func (c *Controller) evaluateWatchdogProbe(
	ctx context.Context,
	cfg core.Config,
	port int,
	channelHealthy bool,
	probeDue bool,
	consecutiveProbeFails *int,
) (probed bool) {
	now := c.now()
	inSettling := c.isInSettling(now)
	hasGateway := c.hasActiveGateway()
	currentlyFrozen := c.isFrozen()
	wdState := c.getWatchdogState()
	currentlyDegraded := !currentlyFrozen && wdState == WatchdogDegraded

	// 1. Local proxy / relay disconnect
	if !channelHealthy {
		if inSettling && !currentlyFrozen {
			// Within 6s post-network-change settling window: do not count strikes or freeze.
			return false
		}
		*consecutiveProbeFails = 0
		core.ClearVerifiedExit()
		if hasGateway {
			if !currentlyFrozen {
				c.enterDegraded(ctx, "代理通道断开，本地守护网关已暂停新连接")
			}
			return false
		}
		if !currentlyFrozen {
			desktopFroze := c.adapter.FreezeClaudeDesktop()
			wasDuetFrozen := c.isDuetFrozen()
			duetFroze := c.syncFreezeClaudeDuet(ctx, cfg, "代理断开急停")
			if desktopFroze {
				c.markFrozen("代理断开急停")
				core.AppendEvent("block", "代理断开触发急停", "已暂停 Claude 桌面端发包，恢复代理后自动解冻")
				if c.notify != nil {
					c.notify("Claude 防直连急停已触发", "检测到代理通道断开，已暂停 Claude 桌面端发包防止真实 IP 暴露。")
				}
				c.triggerWatchdogRefresh(ctx)
			} else if duetFroze && !wasDuetFrozen {
				core.AppendEvent("block", "代理断开触发 Claude Duet 急停", "已暂停 Claude Duet 发包，恢复代理后自动解冻")
				if c.notify != nil {
					c.notify("Claude Duet 防直连急停已触发", "检测到代理通道断开，已暂停 Claude Duet 发包防止真实 IP 暴露。")
				}
				c.triggerWatchdogRefresh(ctx)
			}
		}
		return false
	}

	// 2. Automatic thaw from Frozen once a compliant non-restricted exit is restored (throttled via probeDue)
	if currentlyFrozen || wdState == WatchdogFrozen {
		if !probeDue {
			return false
		}
		probeCtx, cancel := context.WithTimeout(ctx, watchdogCountryProbeTimeout(port))
		exitInfo := c.probeCountry(probeCtx, port)
		cancel()
		if exitInfo.Reachable && (!cfg.BlockRestrictedRegions || !exitInfo.Restricted) {
			*consecutiveProbeFails = 0
			if currentlyFrozen {
				c.adapter.ThawClaudeDesktop()
				c.clearFrozen()
			}
			c.thawClaudeDuet()
			c.clearDuetAlertHistory()
			c.clearGatewaySoftBlock()
			c.setWatchdogState(WatchdogHealthy, "")
			c.setWatchdogSoftWarning("")
			if !exitInfo.Restricted {
				if cfg.ChannelMode == core.ChannelUpstream || c.countryProbeFn != nil {
					c.recordMainClaudeExit(exitInfo)
				}
				_ = core.SaveVerifiedExit(cfg, port, exitInfo)
			}
			core.AppendEvent("info", "安全出口恢复解冻", fmt.Sprintf("%s (%s)", exitInfo.CountryName, exitInfo.DisplayIP()))
			if c.notify != nil {
				c.notify("Claude 防直连已恢复", fmt.Sprintf("检测到安全代理出口恢复 (%s)，已自动解除 Claude 桌面端暂停。", exitInfo.CountryName))
			}
			c.triggerWatchdogRefresh(ctx)
		} else {
			core.ClearVerifiedExit()
		}
		return true
	}

	// 3. Recovery from Degraded (gateway Fail-Closed soft-blocked; fast recheck every 5s)
	if currentlyDegraded {
		if !probeDue {
			return false
		}
		probeCtx, cancel := context.WithTimeout(ctx, watchdogCountryProbeTimeout(port))
		exitInfo := c.probeCountry(probeCtx, port)
		cancel()
		if cfg.BlockRestrictedRegions && exitInfo.Restricted {
			*consecutiveProbeFails = 0
			c.freezeOnWatchdogExitWithConfig(ctx, cfg, exitInfo)
			return true
		}
		if exitInfo.Reachable {
			*consecutiveProbeFails = 0
			c.clearGatewaySoftBlock()
			c.setWatchdogState(WatchdogHealthy, "")
			c.setWatchdogSoftWarning("")
			if !exitInfo.Restricted {
				if cfg.ChannelMode == core.ChannelUpstream || c.countryProbeFn != nil {
					c.recordMainClaudeExit(exitInfo)
				}
				_ = core.SaveVerifiedExit(cfg, port, exitInfo)
			}
			core.AppendEvent("info", "代理通道恢复正常", fmt.Sprintf("%s (%s)", exitInfo.CountryName, exitInfo.DisplayIP()))
			if c.notify != nil {
				c.notify("Claude 防直连已恢复", fmt.Sprintf("检测到安全出口恢复 (%s)，本地守护网关已恢复放行。", exitInfo.CountryName))
			}
			c.triggerWatchdogRefresh(ctx)
		} else {
			core.ClearVerifiedExit()
		}
		return true
	}

	// 4. Mid-session region drift & consecutive-timeout debounced check
	if !probeDue {
		if !inSettling && wdState == WatchdogSettling {
			c.clearSettling()
			c.setWatchdogState(WatchdogHealthy, "")
		}
		return false
	}

	probeCtx, cancel := context.WithTimeout(ctx, watchdogCountryProbeTimeout(port))
	exitInfo := c.probeCountry(probeCtx, port)
	cancel()

	if cfg.BlockRestrictedRegions && exitInfo.Restricted {
		*consecutiveProbeFails = 0
		c.freezeOnWatchdogExitWithConfig(ctx, cfg, exitInfo)
		return true
	}

	if exitInfo.Reachable {
		*consecutiveProbeFails = 0
		c.clearSettling()
		c.setWatchdogSoftWarning("")
		c.setWatchdogState(WatchdogHealthy, "")
		if !exitInfo.Restricted {
			if cfg.ChannelMode == core.ChannelUpstream || c.countryProbeFn != nil {
				c.recordMainClaudeExit(exitInfo)
			}
			_ = core.SaveVerifiedExit(cfg, port, exitInfo)
		}
		return true
	}

	// Settling grace window: do not count freeze strikes for non-restricted probe timeouts.
	if inSettling {
		return true
	}

	// ChannelUpstream passive anti-false-freeze: if active upstream traffic received data
	// within 15s and zero consecutive dial errors, record soft warning and skip freeze/degrade.
	if shouldSuppressUpstreamProbeTimeout(cfg, c.relayHealthSnapshot(), now) {
		*consecutiveProbeFails = 0
		c.setWatchdogSoftWarning("外部出口探测超时，但专属通道实时流量正常")
		c.setWatchdogState(WatchdogHealthy, "")
		return true
	}

	*consecutiveProbeFails++
	if *consecutiveProbeFails < watchdogFreezeStrikeThreshold {
		return true
	}

	retryCtx, cancelRetry := context.WithTimeout(ctx, watchdogRetryProbeTimeout(port))
	retryInfo := c.probeExit(retryCtx, port)
	cancelRetry()

	if cfg.BlockRestrictedRegions && retryInfo.Restricted {
		*consecutiveProbeFails = 0
		c.freezeOnWatchdogExitWithConfig(ctx, cfg, retryInfo)
		return true
	}
	if retryInfo.Reachable {
		*consecutiveProbeFails = 0
		c.setWatchdogSoftWarning("")
		c.setWatchdogState(WatchdogHealthy, "")
		if !retryInfo.Restricted {
			if cfg.ChannelMode == core.ChannelUpstream || c.probeExitFn != nil {
				c.recordMainClaudeExit(retryInfo)
			}
			_ = core.SaveVerifiedExit(cfg, port, retryInfo)
		}
		return true
	}

	if shouldSuppressUpstreamProbeTimeout(cfg, c.relayHealthSnapshot(), c.now()) {
		*consecutiveProbeFails = 0
		c.setWatchdogSoftWarning("外部出口探测超时，但专属通道实时流量正常")
		c.setWatchdogState(WatchdogHealthy, "")
		return true
	}

	if retryInfo.Message != "" {
		exitInfo = retryInfo
	}
	*consecutiveProbeFails = 0
	if hasGateway {
		c.enterDegraded(ctx, exitInfo.Message)
		return true
	}
	c.freezeOnWatchdogExitWithConfig(ctx, cfg, exitInfo)
	return true
}

func (c *Controller) watchdogLoop(ctx context.Context) {
	netEvents := make(chan struct{}, 1)
	go c.adapter.WatchNetworkChanges(ctx, netEvents)

	refreshCh := make(chan struct{}, 1)
	exitAlarms := make(chan exitAlarm, 1)
	c.mu.Lock()
	c.watchdogRefreshCh = refreshCh
	c.exitAlarms = exitAlarms
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.watchdogRefreshCh == refreshCh {
			c.watchdogRefreshCh = nil
		}
		if c.exitAlarms == exitAlarms {
			c.exitAlarms = nil
		}
		c.mu.Unlock()
	}()
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-refreshCh:
				if ctx.Err() != nil {
					return
				}
				c.RefreshStatus(ctx)
			}
		}
	}()

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	const settle = watchdogNetEventDebounce
	debounce := time.NewTimer(settle)
	debounce.Stop()

	type netState struct {
		port      int
		open      bool
		localHost string
		localPort int
		at        time.Time
		cfgSig    string
	}
	var st netState
	var lastRegionProbe time.Time
	var consecutiveProbeFails int
	var lastObservedRouteGen uint64
	var hasObservedRouteGen bool

	checkNow := func(full bool) {
		cfg := c.cfg.Get()
		if !cfg.Enabled {
			if c.isDuetFrozen() {
				c.thawClaudeDuet()
			}
			consecutiveProbeFails = 0
			return
		}
		if !cfg.GuardDesktopLaunch && c.isDuetFrozen() {
			c.thawClaudeDuet()
		}
		if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
			_, _ = c.ensureRelayRunning(cfg)
		}

		now := c.now()
		c.mu.Lock()
		currentlyFrozen := c.frozen
		wdState := c.watchdogState
		settlingExpired := !currentlyFrozen && wdState == WatchdogSettling && (c.settlingUntil.IsZero() || !now.Before(c.settlingUntil))
		if settlingExpired {
			c.settlingUntil = time.Time{}
			c.watchdogState = WatchdogHealthy
			c.degradedReason = ""
			c.freezeReason = ""
			wdState = WatchdogHealthy
		}
		lastTO := c.lastTakeover
		c.mu.Unlock()

		appRunning := c.adapter.IsClaudeDesktopRunning()
		duetRunning := c.isDuetRunning()
		duetFrozen := c.isDuetFrozen()
		gatewayActive := c.hasActiveGatewayTraffic(now)
		health := c.relayHealthSnapshot()
		if !currentlyFrozen && wdState != WatchdogFrozen && wdState != WatchdogDegraded && wdState != WatchdogSettling && !health.SoftBlocked && !appRunning && !gatewayActive {
			if cfg.GuardDesktopLaunch && (duetRunning || duetFrozen) {
				c.evaluateDuetWatchdog(ctx, cfg, c.currentMainExitForDuet(cfg), full)
			}
			st = netState{}
			consecutiveProbeFails = 0
			if settlingExpired {
				c.triggerWatchdogRefresh(ctx)
			}
			return
		}

		cfgSig := watchdogCfgSignature(cfg)
		if st.cfgSig != cfgSig {
			syncWatchdogCfgSig(st.cfgSig, cfgSig, &consecutiveProbeFails)
		}
		channelHealthy := st.open
		stale := 30 * time.Second
		if !channelHealthy {
			stale = 6 * time.Second
		}

		if full || st.at.IsZero() || time.Since(st.at) > stale || st.cfgSig != cfgSig {
			if cfg.ChannelMode == core.ChannelUpstream {
				port, open := c.resolveActiveChannelPort(cfg)
				st = netState{port: port, open: open, at: time.Now(), cfgSig: cfgSig}
			} else {
				local := c.detectLocalProxy(cfg, full)
				if local.Open {
					_, _ = c.ensureRelayRunning(cfg)
				}
				port, open := c.resolveActiveChannelPortWithLocal(cfg, local)
				st = netState{
					port:      port,
					open:      open,
					localHost: local.Host,
					localPort: local.Port,
					at:        time.Now(),
					cfgSig:    cfgSig,
				}
			}
		} else if cfg.ChannelMode == core.ChannelUpstream {
			st.open = core.IsLocalPortOpen(st.port, localCheckTimeout)
		} else {
			gwOpen := core.IsLocalPortOpen(st.port, localCheckTimeout)
			localOpen := isEndpointTCPReachable(st.localHost, st.localPort, localCheckTimeout)
			if !localOpen {
				// Re-discover immediately in case the user switched local proxy apps/ports.
				local := c.detectLocalProxy(cfg, true)
				st.localHost, st.localPort, localOpen = local.Host, local.Port, local.Open
				if localOpen {
					_, _ = c.ensureRelayRunning(cfg)
				}
				st.port, st.open = c.resolveActiveChannelPortWithLocal(cfg, local)
			} else {
				st.open = gwOpen && localOpen
			}
		}

		// Pure local proxy port mode with a healthy local proxy is healthy (no TUN or system proxy required).
		channelHealthy = st.open

		// 1. Bare-launch detection & automatic safe takeover when Claude Desktop is opened directly from Dock/Desktop
		if !currentlyFrozen && appRunning && cfg.GuardDesktopLaunch && time.Since(lastTO) > 15*time.Second {
			if c.adapter.IsClaudeDesktopUnprotected() {
				c.mu.Lock()
				c.lastTakeover = time.Now()
				c.mu.Unlock()

				if !channelHealthy {
					desktopFroze := c.adapter.FreezeClaudeDesktop()
					wasDuetFrozen := c.isDuetFrozen()
					duetFroze := c.syncFreezeClaudeDuet(ctx, cfg, "无代理裸开急停")
					if desktopFroze {
						c.markFrozen("无代理裸开急停")
						core.AppendEvent("block", "阻止桌面端裸开直连", "检测到未开代理直接打开 Claude，已紧急冻结进程")
						if c.notify != nil {
							c.notify("已阻止 Claude 裸奔发包", "检测到代理未就绪时直接打开了 Claude，已自动暂停进程防止真实 IP 暴露。")
						}
						c.triggerWatchdogRefresh(ctx)
					} else if duetFroze && !wasDuetFrozen {
						core.AppendEvent("block", "阻止 Claude Duet 裸连", "检测到代理未就绪，已紧急冻结 Claude Duet")
						if c.notify != nil {
							c.notify("已阻止 Claude Duet 裸连", "检测到代理未就绪，已自动暂停 Claude Duet 防止真实 IP 暴露。")
						}
						c.triggerWatchdogRefresh(ctx)
					}
					return
				}

				var exitInfo core.ExitInfo
				reused := false
				local := detectedLocalProxy{Host: st.localHost, Port: st.localPort}
				if cached, ok := c.loadFreshExit(cfg, st.port, local, core.DefaultVerifiedExitMaxAge); ok {
					exitInfo = cached
					reused = true
				}
				if !reused {
					probeCtx, cancel := context.WithTimeout(ctx, fullExitProbeTimeout(st.port))
					exitInfo = c.probeExit(probeCtx, st.port)
					cancel()
					if core.IsGuardRelayPort(st.port) {
						exitInfo.Protocol = core.ProtoHTTP
					}
					if exitInfo.Reachable && !exitInfo.Restricted && cfg.ChannelMode == core.ChannelLocal {
						_ = c.applyClaudeSplitRoutingCheck(ctx, cfg, st.port, &exitInfo, false)
					}
				}
				if exitInfo.Reachable && (!cfg.BlockRestrictedRegions || !exitInfo.Restricted) {
					if !exitInfo.Restricted {
						_ = core.SaveVerifiedExit(cfg, st.port, exitInfo)
					}
					if appPath := c.adapter.FindClaudeDesktopApp(); appPath != "" {
						proxyURL := core.ProxyURL(st.port, exitInfo.Protocol)
						if term, ok := c.adapter.(mainDesktopTerminator); ok {
							term.TerminateMainClaudeDesktop(appPath, st.port, proxyURL)
						} else {
							c.adapter.TerminateClaudeDesktop()
						}
						effectiveTZ := core.ResolveEffectiveTimezone(cfg, exitInfo)
						if c.adapter.LaunchClaudeDesktopSafe(appPath, st.port, proxyURL, effectiveTZ, cfg.LocaleAlign) == nil {
							c.recordDesktopLaunch(appPath, st.port, proxyURL, effectiveTZ, cfg.LocaleAlign)
							core.AppendEvent("info", "桌面端裸开自动接管", fmt.Sprintf("已自动重启并锁定至 127.0.0.1:%d (%s)", st.port, exitInfo.CountryCode))
							if c.notify != nil {
								c.notify("Claude 已自动切换为受保护模式", fmt.Sprintf("已自动注入防直连代理锁与虚拟时区 (%s)。", exitInfo.CountryName))
							}
							c.triggerWatchdogRefresh(ctx)
							return
						}
					}
				} else if exitInfo.Restricted {
					c.freezeOnWatchdogExitWithConfig(ctx, cfg, exitInfo)
					return
				} else {
					core.ClearVerifiedExit()
				}
			}
		}

		now = c.now()
		health = c.relayHealthSnapshot()
		routeGenUnchanged := hasObservedRouteGen && health.RouteGeneration == lastObservedRouteGen
		effectiveState := c.getWatchdogState()
		if currentlyFrozen {
			effectiveState = WatchdogFrozen
		}
		probeDue := watchdogProbeDueForState(cfg, effectiveState, full, health, routeGenUnchanged, lastRegionProbe, now)
		lastObservedRouteGen = health.RouteGeneration
		hasObservedRouteGen = true
		if c.evaluateWatchdogProbe(ctx, cfg, st.port, channelHealthy, probeDue, &consecutiveProbeFails) {
			lastRegionProbe = now
		}
		if cfg.GuardDesktopLaunch && (duetRunning || c.isDuetFrozen()) {
			c.evaluateDuetWatchdog(ctx, cfg, c.currentMainExitForDuet(cfg), full)
		}
		if settlingExpired && c.getWatchdogState() == WatchdogHealthy {
			c.triggerWatchdogRefresh(ctx)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-netEvents:
			core.ClearVerifiedExit()
			c.enterSettling(c.now())
			debounce.Reset(settle)
		case <-debounce.C:
			core.ClearVerifiedExit()
			c.forgetLocalProxies()
			c.enterSettling(c.now())
			consecutiveProbeFails = 0
			checkNow(true)
			c.triggerWatchdogRefresh(ctx)
		case <-ticker.C:
			checkNow(false)
		case alarm := <-exitAlarms:
			if cfg := c.cfg.Get(); cfg.Enabled && cfg.ChannelMode != core.ChannelUpstream {
				port, _ := c.resolveActiveChannelPort(cfg)
				c.followExitAlarm(ctx, port, alarm)
			}
		}
	}
}
