package platform

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"furci/internal/core"
)

type duetMockAdapter struct {
	gatewayTestAdapter
	duetMu      sync.Mutex
	duetAppPath string
	duetRunning bool
	duetFreezes int
	duetThaws   int
	duetOpens   int
	route       *duetRoute // what DuetRoute returns, if not by the settings of setSysProxies
}

// evaluateDuetWatchdog looks after Duet once, as duetLoop does, but waits for the answer.
func (c *Controller) evaluateDuetWatchdog(ctx context.Context, cfg core.Config, mainExit core.ExitInfo, full bool) (probed bool) {
	look, ask := c.lookAtDuet(ctx, cfg, full)
	if ask {
		c.followDuetExit(ctx, look, c.askDuetExit(ctx, look, mainExit))
	}
	return ask
}

func (a *duetMockAdapter) FindClaudeDuetApp() string {
	a.duetMu.Lock()
	defer a.duetMu.Unlock()
	return a.duetAppPath
}

func (a *duetMockAdapter) IsClaudeDuetRunning() bool {
	a.duetMu.Lock()
	defer a.duetMu.Unlock()
	return a.duetRunning
}

func (a *duetMockAdapter) OpenClaudeDuetApp() error {
	a.duetMu.Lock()
	defer a.duetMu.Unlock()
	a.duetOpens++
	return nil
}

func (a *duetMockAdapter) FreezeClaudeDuet() bool {
	a.duetMu.Lock()
	defer a.duetMu.Unlock()
	if !a.duetRunning {
		return false
	}
	a.duetFreezes++
	return true
}

func (a *duetMockAdapter) ThawClaudeDuet() bool {
	a.duetMu.Lock()
	defer a.duetMu.Unlock()
	a.duetThaws++
	return true
}

// DuetRoute answers as on a Mac where the proxies of setSysProxies are set for https sites, and work.
func (a *duetMockAdapter) DuetRoute(context.Context, bool) duetRoute {
	a.duetMu.Lock()
	route := a.route
	a.duetMu.Unlock()
	if route != nil {
		return *route
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	r := darwinProxySettings{fixed: a.sysProxies}.route(nil, func(OSProxyCandidate) bool { return true })
	if r.Kind == duetRouteDirect && a.tunActive {
		r.Kind = duetRouteTUN
	}
	return r
}

func (a *duetMockAdapter) setRoute(r duetRoute) {
	a.duetMu.Lock()
	a.route = &r
	a.duetMu.Unlock()
}

func (a *duetMockAdapter) setDuetState(appPath string, running bool) {
	a.duetMu.Lock()
	a.duetAppPath = appPath
	a.duetRunning = running
	a.duetMu.Unlock()
}

func (a *duetMockAdapter) setSysProxies(proxies []OSProxyCandidate, tunActive bool) {
	a.mu.Lock()
	a.sysProxies = append([]OSProxyCandidate(nil), proxies...)
	a.tunActive = tunActive
	if tunActive {
		a.tunIface = "utun5"
	} else {
		a.tunIface = ""
	}
	a.mu.Unlock()
}

func (a *duetMockAdapter) duetCounts() (freezes, thaws int) {
	a.duetMu.Lock()
	defer a.duetMu.Unlock()
	return a.duetFreezes, a.duetThaws
}

func (a *duetMockAdapter) desktopCounts() (freezes, thaws int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.freezes, a.thaws
}

func TestCheckClaudeDuetExitBranches(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	mainUS := exitIn("US", "192.0.2.89")

	// 1. Adapter without duetGuardAdapter -> skipped cleanly.
	t.Run("non-duet adapter skipped", func(t *testing.T) {
		probeCalls := 0
		c := &Controller{
			adapter: &gatewayTestAdapter{},
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				probeCalls++
				return core.DomainTraceResult{}
			},
		}
		st, detail, exit := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != "" || detail != "" || exit.Reachable || probeCalls != 0 {
			t.Fatalf("expected skip, got status=%q detail=%q exit=%+v calls=%d", st, detail, exit, probeCalls)
		}
	})

	// 2. Installed=false & Running=false -> skipped cleanly.
	t.Run("not installed skipped", func(t *testing.T) {
		adapter := &duetMockAdapter{}
		probeCalls := 0
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				probeCalls++
				return core.DomainTraceResult{}
			},
		}
		st, detail, exit := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != "" || detail != "" || exit.Reachable || probeCalls != 0 {
			t.Fatalf("expected skip when not installed, got status=%q detail=%q exit=%+v calls=%d", st, detail, exit, probeCalls)
		}
	})

	// 3. No system proxy and no TUN -> unprotected.
	t.Run("unprotected when no sys proxy and no tun", func(t *testing.T) {
		adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app"}
		adapter.setSysProxies(nil, false)
		probeCalls := 0
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				probeCalls++
				return core.DomainTraceResult{}
			},
		}
		st, detail, _ := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != core.DuetStatusUnprotected || probeCalls != 0 || !strings.Contains(detail, "系统代理") || !strings.Contains(detail, "虚拟网卡") {
			t.Fatalf("got status=%q detail=%q calls=%d", st, detail, probeCalls)
		}
	})

	// 4. No system proxy and TUN active, but claude.ai does not answer that way -> unverified.
	t.Run("unverified tun only", func(t *testing.T) {
		adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app"}
		adapter.setSysProxies(nil, true)
		probeCalls := 0
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				probeCalls++
				return core.DomainTraceResult{}
			},
		}
		st, detail, _ := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != core.DuetStatusUnverified || probeCalls != 1 || !strings.Contains(detail, "虚拟网卡") {
			t.Fatalf("got status=%q detail=%q calls=%d", st, detail, probeCalls)
		}
	})

	// 5. System proxy :7890 with matching IP (including case-insensitive IPv6) -> matched.
	t.Run("matched same ip", func(t *testing.T) {
		adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app"}
		adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
		var probedEP core.LocalProxyEndpoint
		var probedURL string
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(_ context.Context, ep core.LocalProxyEndpoint, traceURL string) core.DomainTraceResult {
				probedEP = ep
				probedURL = traceURL
				return core.DomainTraceResult{Reachable: true, RawIP: "192.0.2.89", Country: "US"}
			},
		}
		st, detail, exit := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != core.DuetStatusMatched || !exit.Reachable || probedEP.Port != 7890 || probedURL != core.ClaudeTraceURL(claudeMainSite) {
			t.Fatalf("got status=%q detail=%q exit=%+v ep=%+v url=%q", st, detail, exit, probedEP, probedURL)
		}
		if !strings.Contains(detail, ":7890") || !strings.Contains(detail, "192.0.2.89") || !strings.Contains(detail, "一致") {
			t.Fatalf("unexpected matched detail: %q", detail)
		}

		// Case-insensitive IPv6 equality check.
		c.probeDuetTraceFn = func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, RawIP: "2001:db8::abcd", Country: "US"}
		}
		st6, _, _ := c.checkClaudeDuetExit(t.Context(), cfg, exitIn("US", "2001:DB8::ABCD"))
		if st6 != core.DuetStatusMatched {
			t.Fatalf("expected case-insensitive IPv6 match, got %q", st6)
		}
	})

	// 6. System proxy :7890 with different compliant IP -> mismatch.
	t.Run("mismatch different ip", func(t *testing.T) {
		adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app"}
		adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				return core.DomainTraceResult{Reachable: true, RawIP: "198.51.100.22", Country: "JP"}
			},
		}
		st, detail, exit := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != core.DuetStatusMismatch || !exit.Reachable || exit.CountryCode != "JP" {
			t.Fatalf("got status=%q detail=%q exit=%+v", st, detail, exit)
		}
		if !strings.Contains(detail, "串 IP 风险") || !strings.Contains(detail, "198.51.100.22") || !strings.Contains(detail, "192.0.2.89") {
			t.Fatalf("unexpected mismatch detail: %q", detail)
		}
	})

	// 7. System proxy (including non-loopback LAN proxy) with restricted country -> restricted.
	t.Run("restricted region", func(t *testing.T) {
		adapter := &duetMockAdapter{duetRunning: true}
		adapter.setSysProxies([]OSProxyCandidate{{Host: "192.168.1.50", Port: 7890, Scheme: "http"}}, false)
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				return core.DomainTraceResult{Reachable: true, RawIP: "203.0.113.10", Country: "HK"}
			},
		}
		st, detail, exit := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != core.DuetStatusRestricted || !exit.Restricted || exit.CountryCode != "HK" {
			t.Fatalf("got status=%q detail=%q exit=%+v", st, detail, exit)
		}
		if !strings.Contains(detail, "192.168.1.50:7890") || !strings.Contains(detail, "中国香港") {
			t.Fatalf("unexpected restricted detail: %q", detail)
		}
	})

	// 8. System proxy probe unreachable / edge blocked / compliant without main exit -> unverified.
	t.Run("unverified edge blocked and missing main exit", func(t *testing.T) {
		adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app"}
		adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				return core.DomainTraceResult{Reachable: false, StatusCode: 403, BlockedByEdge: true}
			},
		}
		st, detail, _ := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		if st != core.DuetStatusUnverified || !strings.Contains(detail, ":7890") || !strings.Contains(detail, "403") {
			t.Fatalf("expected unverified edge 403, got status=%q detail=%q", st, detail)
		}

		c.probeDuetTraceFn = func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, RawIP: "192.0.2.89", Country: "US"}
		}
		st2, detail2, exit2 := c.checkClaudeDuetExit(t.Context(), cfg, core.ExitInfo{})
		if st2 != core.DuetStatusUnverified || !exit2.Reachable || !strings.Contains(detail2, "Furci 主出口") {
			t.Fatalf("expected unverified when main exit unavailable, got status=%q detail=%q exit=%+v", st2, detail2, exit2)
		}
	})
}

func TestRunSelfTestPopulatesClaudeDuetStatus(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	port := listenLoopback(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = port
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	// 1. Main port open: general exit is US IP A, claude.ai split rule is US IP B (192.0.2.89),
	//    and Claude Duet via :7890 also exits via 192.0.2.89 -> MUST report DuetStatusMatched!
	adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
	adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)

	c := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return exitIn("US", "198.51.100.1")
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "192.0.2.89"}
		},
		probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "192.0.2.89"}
		},
	}
	t.Cleanup(c.Shutdown)

	res := c.RunSelfTest(t.Context())
	if !res.ProxyPassOK || res.DuetStatus != core.DuetStatusMatched || !strings.Contains(res.DuetDetail, "192.0.2.89") {
		t.Fatalf("expected matched duet status aligned to claude.ai split IP, got status=%q detail=%q res=%+v", res.DuetStatus, res.DuetDetail, res)
	}

	// 2. Main port closed (!portOpen) with no system proxy/TUN -> still surfaces DuetStatusUnprotected!
	cfgClosed := cfg
	cfgClosed.ChannelMode = core.ChannelUpstream
	cfgClosed.Upstream = core.UpstreamConfig{}
	if err := core.SaveConfig(cfgClosed); err != nil {
		t.Fatal(err)
	}
	adapter.setSysProxies(nil, false)
	resClosed := c.RunSelfTest(t.Context())
	if resClosed.ProxyPassOK || resClosed.DuetStatus != core.DuetStatusUnprotected || resClosed.DuetDetail == "" {
		t.Fatalf("expected unprotected duet surfaced even when main port closed, got status=%q detail=%q", resClosed.DuetStatus, resClosed.DuetDetail)
	}

	// 3. Main exit unreachable, but system proxy :7890 exits in HK -> still surfaces DuetStatusRestricted!
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
	c.probeExitFn = func(context.Context, int) core.ExitInfo {
		return core.ExitInfo{Reachable: false, Message: "timeout"}
	}
	c.probeDuetTraceFn = func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
		return core.DomainTraceResult{Reachable: true, Country: "HK", RawIP: "203.0.113.10"}
	}
	resUnreach := c.RunSelfTest(t.Context())
	if resUnreach.ProxyPassOK || resUnreach.DuetStatus != core.DuetStatusRestricted || !strings.Contains(resUnreach.DuetDetail, "中国香港") {
		t.Fatalf("expected restricted duet surfaced when main exit unreachable, got status=%q detail=%q", resUnreach.DuetStatus, resUnreach.DuetDetail)
	}
}

func TestDuetWatchdogSyncFreezeThawAndDisable(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	port := listenLoopback(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = port
	cfg.GuardDesktopLaunch = true
	cfg.BlockRestrictedRegions = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	usExit := exitIn("US", "192.0.2.89")
	hkExit := exitIn("HK", "203.0.113.10")
	var currentCountry core.ExitInfo

	adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
	adapter.appRunning = true
	adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)

	c := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		countryProbeFn: func(context.Context, int) core.ExitInfo {
			return currentCountry
		},
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return currentCountry
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: currentCountry.CountryCode, RawIP: currentCountry.RawIP}
		},
		probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "192.0.2.89"}
		},
	}
	t.Cleanup(c.Shutdown)

	strikes := 0
	// 1. Main watchdog restricted freeze MUST sync-freeze Claude Duet.
	currentCountry = hkExit
	c.evaluateWatchdogProbe(t.Context(), cfg, port, true, true, &strikes)
	c.evaluateDuetWatchdog(t.Context(), cfg, usExit, false)
	df, dt := adapter.duetCounts()
	if !c.isFrozen() || !c.DuetStopped() || df != 1 || dt != 0 {
		t.Fatalf("main freeze must sync-freeze Duet: mainFrozen=%v duetFrozen=%v duetFreezes=%d duetThaws=%d", c.isFrozen(), c.DuetStopped(), df, dt)
	}

	// While main is still frozen, Duet watchdog MUST NOT thaw Duet early even if Duet's own probe looks safe.
	c.evaluateDuetWatchdog(t.Context(), cfg, usExit, true)
	_, dt = adapter.duetCounts()
	if !c.DuetStopped() || dt != 0 {
		t.Fatalf("Duet must stay frozen while main watchdog is frozen: duetFrozen=%v duetThaws=%d", c.DuetStopped(), dt)
	}

	// 2. Main watchdog recovery thaw MUST thaw Claude Duet, too, once its own exit is found compliant.
	currentCountry = usExit
	c.evaluateWatchdogProbe(t.Context(), cfg, port, true, true, &strikes)
	c.evaluateDuetWatchdog(t.Context(), cfg, usExit, false)
	df, dt = adapter.duetCounts()
	if c.isFrozen() || c.DuetStopped() || dt != 1 {
		t.Fatalf("main thaw must sync-thaw Duet: mainFrozen=%v duetFrozen=%v duetFreezes=%d duetThaws=%d", c.isFrozen(), c.DuetStopped(), df, dt)
	}

	// 3. When GuardDesktopLaunch is false, main freeze MUST NOT freeze Claude Duet.
	cfgNoDesk := cfg
	cfgNoDesk.GuardDesktopLaunch = false
	currentCountry = hkExit
	c.evaluateWatchdogProbe(t.Context(), cfgNoDesk, port, true, true, &strikes)
	c.evaluateDuetWatchdog(t.Context(), cfgNoDesk, usExit, false)
	df2, _ := adapter.duetCounts()
	if !c.isFrozen() || c.DuetStopped() || df2 != df {
		t.Fatalf("GuardDesktopLaunch=false must not sync-freeze Duet: duetFrozen=%v freezes=%d->%d", c.DuetStopped(), df, df2)
	}

	// 4. Disable (SetEnabled(false)) ALWAYS calls ThawClaudeDuet unconditionally.
	c.freezeClaudeDuet(t.Context(), c.currentDuetThawGen(), "test freeze before disable")
	_, beforeDisableThaws := adapter.duetCounts()
	if _, err := c.Disable(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, afterDisableThaws := adapter.duetCounts()
	if c.DuetStopped() || afterDisableThaws <= beforeDisableThaws {
		t.Fatalf("Disable must unconditionally thaw Duet: duetFrozen=%v thaws=%d->%d", c.DuetStopped(), beforeDisableThaws, afterDisableThaws)
	}

	// 5. UpdateGuardPolicy("guardDesktop", false) thaws Duet immediately.
	c.freezeClaudeDuet(t.Context(), c.currentDuetThawGen(), "test freeze before policy off")
	_, beforePolicyThaws := adapter.duetCounts()
	if _, err := c.UpdateGuardPolicy(t.Context(), "guardDesktop", false); err != nil {
		t.Fatal(err)
	}
	_, afterPolicyThaws := adapter.duetCounts()
	if c.DuetStopped() || afterPolicyThaws <= beforePolicyThaws {
		t.Fatalf("disabling guardDesktop must thaw Duet: duetFrozen=%v thaws=%d->%d", c.DuetStopped(), beforePolicyThaws, afterPolicyThaws)
	}

	// 6. recoverFreeze ALWAYS thaws orphaned Duet freezes on startup when no main mark exists, and when disabled.
	_, beforeRecoverThaws := adapter.duetCounts()
	c.recoverFreeze(core.Config{Enabled: true})
	_, afterRecoverNoMark := adapter.duetCounts()
	if afterRecoverNoMark != beforeRecoverThaws+1 {
		t.Fatalf("recoverFreeze without main mark must unconditionally thaw orphaned Duet freeze: %d -> %d", beforeRecoverThaws, afterRecoverNoMark)
	}
	core.MarkClaudeFrozen("crashed freeze")
	c.recoverFreeze(core.Config{Enabled: false})
	_, afterRecoverOff := adapter.duetCounts()
	if afterRecoverOff != afterRecoverNoMark+1 {
		t.Fatalf("recoverFreeze with Enabled=false must thaw Duet: %d -> %d", afterRecoverNoMark, afterRecoverOff)
	}
}

func TestDuetWatchdogUnprotectedRestrictedFreezeAndAutoThaw(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.GuardDesktopLaunch = true
	cfg.BlockRestrictedRegions = true
	mainUS := exitIn("US", "192.0.2.89")

	adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
	told := &notes{}
	probeCalls := 0
	var traceRes core.DomainTraceResult

	c := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		nowFn:         func() time.Time { return now },
		notify:        told.add,
		probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			probeCalls++
			return traceRes
		},
	}

	// 1. System proxy disappears & no TUN -> fast local unprotected freeze (zero network probes). It may
	//    be back in a moment, as after a change of the network, so nothing is said yet.
	adapter.setSysProxies(nil, false)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	df, dt := adapter.duetCounts()
	if !c.DuetStopped() || df != 1 || dt != 0 || probeCalls != 0 {
		t.Fatalf("unprotected must freeze immediately with 0 probes: frozen=%v df=%d dt=%d probes=%d", c.DuetStopped(), df, dt, probeCalls)
	}
	if got := len(told.all()); got != 0 {
		t.Fatalf("expected no notification yet, got %d: %v", got, told.all())
	}

	// Still unprotected 6s later -> 1 notification, and NO duplicate of it after that.
	for range 5 {
		now = now.Add(2 * time.Second)
		c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	}
	told.expect(t, "unprotected for 10s", "Claude Duet 防直连急停已触发|…系统代理…虚拟网卡")
	if probeCalls != 0 || !c.DuetStopped() {
		t.Fatalf("must stay frozen with 0 probes: frozen=%v probes=%d", c.DuetStopped(), probeCalls)
	}

	// 2. TUN comes back -> thaws as soon as the exit through it is found compliant + recovery notification.
	now = now.Add(2 * time.Second)
	adapter.setSysProxies(nil, true)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	if !c.DuetStopped() || probeCalls != 1 || len(told.all()) != 1 {
		t.Fatalf("TUN without an answer must not thaw Duet: frozen=%v probes=%d notices=%v", c.DuetStopped(), probeCalls, told.all())
	}
	traceRes = core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "192.0.2.89"}
	now = now.Add(duetThawProbeInterval)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	_, dt = adapter.duetCounts()
	if c.DuetStopped() || dt != 1 || len(told.all()) != 2 {
		t.Fatalf("TUN restore must auto-thaw Duet: frozen=%v dt=%d notices=%v", c.DuetStopped(), dt, told.all())
	}
	probeCalls = 0

	// 3. System proxy :7890 points to restricted HK -> freezes Duet, respects thaw probe cadence (10s), then auto-thaws on US.
	now = now.Add(5 * time.Second)
	adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
	traceRes = core.DomainTraceResult{Reachable: true, Country: "HK", RawIP: "203.0.113.10"}
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	if !c.DuetStopped() || probeCalls != 1 || len(told.all()) != 3 {
		t.Fatalf("HK restricted must freeze Duet: frozen=%v probes=%d notices=%v", c.DuetStopped(), probeCalls, told.all())
	}

	// 2s later: throttled (no 2s probe spam!).
	now = now.Add(2 * time.Second)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	if probeCalls != 1 || !c.DuetStopped() {
		t.Fatalf("expected throttled skip at +2s, got probes=%d frozen=%v", probeCalls, c.DuetStopped())
	}

	// +10s later (duetThawProbeInterval): still HK -> re-probes once, stays frozen, NO duplicate notification.
	now = now.Add(duetThawProbeInterval)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	if probeCalls != 2 || !c.DuetStopped() || len(told.all()) != 3 {
		t.Fatalf("still HK at +10s must re-probe without duplicate notify: probes=%d frozen=%v notices=%v", probeCalls, c.DuetStopped(), told.all())
	}

	// Switch to compliant US -> +10s tick probes and auto-thaws cleanly.
	now = now.Add(duetThawProbeInterval)
	traceRes = core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "192.0.2.89"}
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	_, dt = adapter.duetCounts()
	if c.DuetStopped() || dt != 2 || probeCalls != 3 || len(told.all()) != 4 {
		t.Fatalf("compliant recovery must auto-thaw Duet: frozen=%v dt=%d probes=%d notices=%v", c.DuetStopped(), dt, probeCalls, told.all())
	}
}

func TestDuetWatchdogMismatchWarnsWithDedupAndNeverFreezes(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	now := time.Date(2026, 12, 23, 11, 0, 0, 0, time.UTC)
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = listenLoopback(t)
	cfg.GuardDesktopLaunch = true
	cfg.BlockRestrictedRegions = true
	mainUS := exitIn("US", "192.0.2.89")

	adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
	adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
	told := &notes{}
	probeCalls := 0
	traceRes := core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.77"}

	c := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		nowFn:         func() time.Time { return now },
		notify:        told.add,
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: mainUS.RawIP}
		},
		probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			probeCalls++
			return traceRes
		},
	}

	// 1. Initial mismatch: warns once and NEVER freezes.
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	df, _ := adapter.duetCounts()
	if c.DuetStopped() || df != 0 || probeCalls != 1 || len(told.all()) != 1 {
		t.Fatalf("mismatch must warn without freezing: frozen=%v df=%d probes=%d notices=%v", c.DuetStopped(), df, probeCalls, told.all())
	}
	told.expect(t, "initial mismatch", "Claude Duet 串 IP 风险|…198.51.100.77…192.0.2.89")

	// 2. +2s tick: throttled by 30s normal probe cadence (0 extra probes).
	now = now.Add(2 * time.Second)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	if probeCalls != 1 || len(told.all()) != 1 {
		t.Fatalf("expected 30s probe throttle at +2s: probes=%d notices=%d", probeCalls, len(told.all()))
	}

	// 3. +30s tick (same IP pair within quiet window): probes again, still does NOT freeze or duplicate-notify.
	now = now.Add(duetNormalProbeInterval)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	df, _ = adapter.duetCounts()
	if c.DuetStopped() || df != 0 || probeCalls != 2 || len(told.all()) != 1 {
		t.Fatalf("same IP pair inside quiet window must dedup: frozen=%v df=%d probes=%d notices=%v", c.DuetStopped(), df, probeCalls, told.all())
	}

	// 4. Past quiet window (+46m): warns again for persistent mismatch.
	now = now.Add(duetMismatchQuietWindow + time.Minute)
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	if len(told.all()) != 2 || c.DuetStopped() {
		t.Fatalf("expected renewed mismatch warning after quiet window, got notices=%d frozen=%v", len(told.all()), c.DuetStopped())
	}

	// 5. Another country immediately warns without waiting for quiet window.
	now = now.Add(duetNormalProbeInterval)
	traceRes = core.DomainTraceResult{Reachable: true, Country: "JP", RawIP: "198.51.100.88"}
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	if len(told.all()) != 3 || c.DuetStopped() {
		t.Fatalf("another country must warn immediately, got notices=%d frozen=%v", len(told.all()), c.DuetStopped())
	}

	// 6. Matches for a while, then drifts again -> resets dedup and warns again.
	now = now.Add(duetNormalProbeInterval)
	traceRes = core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "192.0.2.89"}
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	now = now.Add(duetAlertQuietWindow)
	traceRes = core.DomainTraceResult{Reachable: true, Country: "JP", RawIP: "198.51.100.88"}
	c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, false)
	df, _ = adapter.duetCounts()
	if len(told.all()) != 4 || df != 0 || c.DuetStopped() {
		t.Fatalf("drift after matched must re-warn without freezing: notices=%d df=%d frozen=%v", len(told.all()), df, c.DuetStopped())
	}

	// Confirm warn events were appended to event log.
	evs := core.LoadEvents()
	warnCount := 0
	for _, ev := range evs {
		if ev.Level == "warn" && strings.Contains(ev.Title, "Claude Duet") {
			warnCount++
		}
	}
	if warnCount != 4 {
		t.Fatalf("expected 4 deduped warn events, got %d (all: %+v)", warnCount, evs)
	}
}

type desktopNoFreezeDuetAdapter struct {
	duetMockAdapter
}

func (a *desktopNoFreezeDuetAdapter) FreezeClaudeDesktop() bool { return false }

func TestDuetWatchdogCancelledContextDuringProbeNeverFreezes(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.GuardDesktopLaunch = true
	cfg.BlockRestrictedRegions = true
	mainUS := exitIn("US", "192.0.2.89")

	adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
	adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)

	ctx, cancel := context.WithCancel(t.Context())
	probeStarted := make(chan struct{})
	releaseProbe := make(chan struct{})

	c := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			close(probeStarted)
			<-releaseProbe
			return core.DomainTraceResult{Reachable: true, Country: "HK", RawIP: "203.0.113.10"}
		},
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		c.evaluateDuetWatchdog(ctx, cfg, mainUS, true)
	}()

	<-probeStarted
	// Simulate concurrent Disable()/Shutdown(): cancel watchdog ctx and thaw Duet before probe returns HK.
	cancel()
	c.thawClaudeDuet()
	close(releaseProbe)
	<-done

	df, dt := adapter.duetCounts()
	if df != 0 || c.DuetStopped() || dt != 1 {
		t.Fatalf("cancelled ctx during probe must NEVER freeze after thaw: freezes=%d thaws=%d duetFrozen=%v", df, dt, c.DuetStopped())
	}

	// Also verify concurrent thawClaudeDuet() during an uncancelled probe (e.g. UpdateGuardPolicy("guardDesktop", false)) prevents late SIGSTOP.
	adapter2 := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
	adapter2.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
	probeStarted2 := make(chan struct{})
	releaseProbe2 := make(chan struct{})
	c2 := &Controller{
		adapter:       adapter2,
		profileRelays: map[string]*core.RelayServer{},
		probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			close(probeStarted2)
			<-releaseProbe2
			return core.DomainTraceResult{Reachable: true, Country: "HK", RawIP: "203.0.113.10"}
		},
	}
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		c2.evaluateDuetWatchdog(t.Context(), cfg, mainUS, true)
	}()
	<-probeStarted2
	c2.thawClaudeDuet()
	close(releaseProbe2)
	<-done2

	df2, dt2 := adapter2.duetCounts()
	if df2 != 0 || c2.DuetStopped() || dt2 != 1 {
		t.Fatalf("concurrent thawClaudeDuet during probe must prevent late freeze: freezes=%d thaws=%d duetFrozen=%v", df2, dt2, c2.DuetStopped())
	}
}

func TestCurrentMainExitForDuetChannelLocalNoGeneralFallback(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	generalUS := exitIn("US", "198.51.100.1")
	splitUS := exitIn("US", "192.0.2.89")

	adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
	adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
	told := &notes{}

	c := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		notify:        told.add,
		lastGoodExit:  generalUS,
		lastSnapshot: core.StatusSnapshot{
			ExitReachable:   true,
			ExitIP:          generalUS.RawIP,
			ExitCountry:     generalUS.CountryCode,
			ExitCountryName: generalUS.CountryName,
		},
		probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: splitUS.RawIP}
		},
	}

	localCfg := core.DefaultConfig()
	localCfg.Enabled = true
	localCfg.GuardDesktopLaunch = true
	localCfg.ChannelMode = core.ChannelLocal

	// Record split claude.ai exit, then clear cache as forgetLocalProxies() does on network change.
	c.recordMainClaudeExit(splitUS)
	if got := c.currentMainExitForDuet(localCfg); got.RawIP != splitUS.RawIP {
		t.Fatalf("expected recorded split exit %s, got %+v", splitUS.RawIP, got)
	}
	c.clearClaudeTraceCache()

	// In ChannelLocal, MUST NOT fall back to general lastGoodExit/lastSnapshot!
	if got := c.currentMainExitForDuet(localCfg); got.Reachable || got.RawIP != "" {
		t.Fatalf("ChannelLocal must not fall back to general exit after clearClaudeTraceCache, got %+v", got)
	}
	// Consequently, evaluateDuetWatchdog sees unverified (not false mismatch warning).
	c.evaluateDuetWatchdog(t.Context(), localCfg, c.currentMainExitForDuet(localCfg), true)
	if got := told.all(); len(got) != 0 {
		t.Fatalf("ChannelLocal after cache clear must not emit false mismatch alert, got %v", got)
	}

	// In ChannelUpstream, fallback to lastGoodExit still works as expected.
	upstreamCfg := localCfg
	upstreamCfg.ChannelMode = core.ChannelUpstream
	if got := c.currentMainExitForDuet(upstreamCfg); !got.Reachable || got.RawIP != generalUS.RawIP {
		t.Fatalf("ChannelUpstream must fall back to lastGoodExit %s, got %+v", generalUS.RawIP, got)
	}
}

func TestCheckDuetChecksAltRouteForAPIAnthropicCom(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.BlockRestrictedRegions = true
	mainUS := exitIn("US", "198.51.100.7")

	altProxy := duetRoute{
		Kind:  duetRouteProxy,
		Proxy: OSProxyCandidate{Host: "127.0.0.1", Port: 7894, Scheme: "https"},
		PAC:   true,
	}
	route := duetRoute{
		Kind:  duetRouteProxy,
		Proxy: OSProxyCandidate{Host: "127.0.0.1", Port: 7893, Scheme: "https"},
		PAC:   true,
		Alt:   &altProxy,
	}

	c := &Controller{
		adapter: &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app"},
		probeDuetTraceFn: func(_ context.Context, ep core.LocalProxyEndpoint, _ string) core.DomainTraceResult {
			if ep.Port == 7894 {
				return core.DomainTraceResult{Reachable: true, Country: "HK", RawIP: "203.0.113.10"}
			}
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.7"}
		},
	}

	check := c.checkDuet(t.Context(), cfg, route, mainUS)
	if check.status != core.DuetStatusRestricted || check.region.CountryCode != "HK" {
		t.Fatalf("expected restricted HK from Alt api.anthropic.com route, got %+v", check)
	}
}

func TestDuetOnlyDisconnectFreezeDedup(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	// Use a guaranteed-closed port with AutoPort=false so inline RefreshStatus never scans host proxy ports.
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = 1
	cfg.GuardDesktopLaunch = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	adapter := &desktopNoFreezeDuetAdapter{}
	adapter.setDuetState("/Applications/Claude Duet.app", true)
	told := &notes{}

	c := &Controller{
		adapter:       adapter,
		profileRelays: map[string]*core.RelayServer{},
		notify:        told.add,
		probeExitFn: func(context.Context, int) core.ExitInfo {
			return core.ExitInfo{Reachable: false, Message: "offline"}
		},
	}
	t.Cleanup(c.Shutdown)

	strikes := 0
	tick := func() {
		c.evaluateWatchdogProbe(t.Context(), cfg, cfg.CustomPort, false, false, &strikes)
		c.evaluateDuetWatchdog(t.Context(), cfg, core.ExitInfo{}, false)
	}
	// Tick 1: desktop not frozen, Duet freezes -> 1 notification + 1 block event.
	tick()
	// Tick 2 & 3 (2s later while still disconnected): must NOT spam notifications or block events.
	tick()
	tick()
	// Repeated freezeOnWatchdogExit while already frozen must also not spam.
	c.freezeOnWatchdogExit(t.Context(), core.ExitInfo{Reachable: false, Message: "offline"})
	c.evaluateDuetWatchdog(t.Context(), cfg, core.ExitInfo{}, false)

	if !c.DuetStopped() {
		t.Fatal("expected Duet to remain frozen")
	}
	if got := len(told.all()); got != 1 {
		t.Fatalf("expected exactly 1 disconnect freeze notification across repeated ticks, got %d: %v", got, told.all())
	}
	blockCount := 0
	for _, ev := range core.LoadEvents() {
		if ev.Level == "block" && strings.Contains(ev.Title, "Claude Duet") {
			blockCount++
		}
	}
	if blockCount != 1 {
		t.Fatalf("expected exactly 1 block event across repeated ticks, got %d", blockCount)
	}
}

func TestCheckDuetProxyStatusCodeReportsUnverifiedWithoutFalsePACFreeze(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.GuardDesktopLaunch = true
	cfg.BlockRestrictedRegions = true
	mainUS := exitIn("US", "192.0.2.89")

	t.Run("system proxy returns HTTP 502 on CONNECT", func(t *testing.T) {
		adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
		adapter.setSysProxies([]OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}, false)
		probeCalls := 0
		c := &Controller{
			adapter: adapter,
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				probeCalls++
				return core.DomainTraceResult{Reachable: false, ProxyStatusCode: 502}
			},
		}

		st, detail, exit := c.checkClaudeDuetExit(t.Context(), cfg, mainUS)
		wantDetail := "未能核验 Claude Duet 经系统代理 :7890 的 claude.ai 出口（代理返回 HTTP 502，请检查代理软件对应策略组或节点）"
		if st != core.DuetStatusUnverified || exit.Reachable || probeCalls != 1 {
			t.Fatalf("got status=%q exit=%+v calls=%d detail=%q", st, exit, probeCalls, detail)
		}
		if detail != wantDetail {
			t.Fatalf("detail mismatch:\n got: %q\nwant: %q", detail, wantDetail)
		}
	})

	t.Run("PAC route with DIRECT fallback avoids false freeze when proxy responds HTTP 403", func(t *testing.T) {
		adapter := &duetMockAdapter{duetAppPath: "/Applications/Claude Duet.app", duetRunning: true}
		pacRoute := duetRoute{
			Kind:  duetRouteProxy,
			Proxy: OSProxyCandidate{Host: "127.0.0.1", Port: 7890, Scheme: "http"},
			PAC:   true,
			Next:  &duetRoute{Kind: duetRouteDirect, PAC: true},
		}
		adapter.setRoute(pacRoute)
		c := &Controller{
			adapter:       adapter,
			profileRelays: map[string]*core.RelayServer{},
			probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
				return core.DomainTraceResult{Reachable: false, ProxyStatusCode: 403}
			},
		}

		check := c.checkDuet(t.Context(), cfg, pacRoute, mainUS)
		if check.status != core.DuetStatusUnverified {
			t.Fatalf("expected DuetStatusUnverified (not DuetStatusUnprotected), got %+v", check)
		}
		if !strings.Contains(check.detail, "代理返回 HTTP 403") || !strings.Contains(check.detail, "请检查代理软件对应策略组或节点") {
			t.Fatalf("unexpected detail: %q", check.detail)
		}
		if check.region.Reachable {
			t.Fatalf("expected unreachable region on proxy CONNECT error, got %+v", check.region)
		}

		c.evaluateDuetWatchdog(t.Context(), cfg, mainUS, true)
		freezes, _ := adapter.duetCounts()
		if freezes != 0 || c.DuetStopped() {
			t.Fatalf("proxy CONNECT HTTP 403 on PAC route must not trigger false PAC-direct freeze: freezes=%d stopped=%v", freezes, c.DuetStopped())
		}
	})
}
