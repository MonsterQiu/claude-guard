package platform

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"furci/internal/core"
)

// duetBench is a Mac on which Claude Duet runs, with a clock of its own.
type duetBench struct {
	t    *testing.T
	c    *Controller
	mac  *duetMockAdapter
	cfg  core.Config
	told *notes

	mu   sync.Mutex // guards the rest
	now  time.Time
	duet func(url string) core.DomainTraceResult // what the sites say of Duet's exit
	dead map[int]bool                            // the ports of proxies that refuse to connect
	main core.DomainTraceResult                  // what claude.ai says of the exit of the rest of Claude
	asks int                                     // how often main was asked for
}

func trace(country, ip string) core.DomainTraceResult {
	return core.DomainTraceResult{Reachable: country != "", Country: country, RawIP: ip}
}

var viaProxy = duetRoute{Kind: duetRouteProxy, Proxy: OSProxyCandidate{Host: "127.0.0.1", Port: 7890, Scheme: "https"}}

func newDuetBench(t *testing.T) *duetBench {
	cfg, _ := setupHome(t, true)
	b := &duetBench{t: t, c: testController(), mac: &duetMockAdapter{}, cfg: cfg, told: &notes{}, now: time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)}
	first := b.c
	t.Cleanup(func() { // a refresh of the status starts a gateway, and there are only ten ports for those
		first.stopRelay()
		b.c.stopRelay()
	})
	b.mac.setDuetState("/Applications/Claude Duet.app", true)
	b.mac.setRoute(viaProxy)
	b.sees(trace("US", "198.51.100.7"))
	b.main = trace("US", "198.51.100.7")
	b.c.adapter, b.c.notify = b.mac, b.told.add
	b.c.nowFn = func() time.Time {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.now
	}
	b.c.domainTraceFn = func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.asks++
		return b.main
	}
	b.c.probeDuetTraceFn = func(_ context.Context, ep core.LocalProxyEndpoint, url string) core.DomainTraceResult {
		b.mu.Lock()
		answer, dead := b.duet, b.dead[ep.Port]
		b.mu.Unlock()
		if dead {
			return core.DomainTraceResult{}
		}
		return answer(url)
	}
	return b
}

// sees has the sites see Duet come from exit.
func (b *duetBench) sees(exit core.DomainTraceResult) {
	b.mu.Lock()
	b.duet = func(string) core.DomainTraceResult { return exit }
	b.mu.Unlock()
}

// pass lets time go by, with the looks at Duet there are meanwhile.
func (b *duetBench) pass(d time.Duration) {
	for ; d > 0; d -= 2 * time.Second {
		b.mu.Lock()
		b.now = b.now.Add(2 * time.Second)
		b.mu.Unlock()
		b.look()
	}
}

func (b *duetBench) look() {
	b.c.evaluateDuetWatchdog(b.t.Context(), b.cfg, b.c.currentMainExitForDuet(b.cfg), false)
}

func (b *duetBench) want(when string, stopped bool, notices ...string) {
	b.t.Helper()
	if got := b.c.DuetStopped(); got != stopped {
		b.t.Errorf("%s: stopped is %v", when, got)
	}
	if _, marked := core.DuetFrozenMark(); marked != stopped {
		b.t.Errorf("%s: the mark on disk is %v", when, marked)
	}
	b.told.expect(b.t, when, notices...)
}

// Finding 1: a PAC file, or a system proxy that is Furci's own gateway, was taken for no proxy at all,
// which stopped Duet for good.
func TestV162_DuetBehindPACOrFurciRuns(t *testing.T) {
	b := newDuetBench(t)
	us := exitIn("US", "198.51.100.7")
	b.mac.setRoute(duetRoute{Kind: duetRouteProxy, Proxy: viaProxy.Proxy, PAC: true, Next: &viaProxy})
	b.pass(time.Minute)
	b.want("behind a PAC file", false)
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, us); status != core.DuetStatusMatched || !strings.Contains(detail, "PAC）:7890 → 美国") {
		t.Errorf("behind a PAC file: %q %q", status, detail)
	}

	port, err := b.c.ensureRelayRunning(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.c.stopRelay)
	b.sees(core.DomainTraceResult{}) // the gateway has verified its exit itself, so nobody asks
	b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
	b.look()
	b.want("no proxy", true)
	b.mac.setRoute(duetRoute{Kind: duetRouteProxy, Proxy: OSProxyCandidate{Host: "localhost", Port: port, Scheme: "https"}})
	b.pass(time.Minute)
	b.want("behind Furci's gateway", false)
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, core.ExitInfo{}); status != core.DuetStatusMatched || !strings.Contains(detail, "Furci 的网关") {
		t.Errorf("behind Furci's gateway: %q %q", status, detail)
	}
}

// Tried out on macOS: where a PAC file names a proxy, and none is set by hand, a program that has just
// started goes online directly if that proxy refuses, though its port is open. One that had been
// using the proxy did not, for as long as it was watched. So Duet may run only while the proxy
// works, and the user should know.
func TestV162_DuetBehindPACThatFallsBack(t *testing.T) {
	b := newDuetBench(t)
	us := exitIn("US", "198.51.100.7")
	pac := duetRoute{Kind: duetRouteProxy, Proxy: viaProxy.Proxy, PAC: true, Next: &duetRoute{Kind: duetRouteDirect, Cause: duetPACDirect, Host: claudeMainSite}}
	b.mac.setRoute(pac)
	b.pass(duetNormalProbeInterval + duetThawProbeInterval) // so that it has just been asked
	b.want("the proxy works", false)
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, us); status != core.DuetStatusFallback || !strings.Contains(detail, "一致；但代理连不上节点时") {
		t.Errorf("the proxy works: %q %q", status, detail)
	}

	b.dead = map[int]bool{7890: true} // the node is down
	b.pass(duetThawProbeInterval)
	b.want("the proxy refuses", true)
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, us); status != core.DuetStatusUnprotected || !strings.Contains(detail, "PAC）:7890 连不上 claude.ai") {
		t.Errorf("the proxy refuses: %q %q", status, detail)
	}
	b.pass(duetStopNews)
	b.want("for a while", true, "Claude Duet 防直连急停已触发|…PAC）:7890 连不上 claude.ai…PAC 模式换成「系统代理」")
	b.dead = nil
	b.pass(duetThawProbeInterval)
	b.want("the node is back", false, "Claude Duet 防直连急停已触发|", "Claude Duet 已恢复|")

	// The same with Furci's gateway in the PAC file: it refuses, too, if its exit is a bad one.
	port, err := b.c.ensureRelayRunning(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.c.stopRelay)
	pac.Proxy.Port = port
	b.mac.setRoute(pac)
	b.dead = map[int]bool{port: true}
	b.pass(duetThawProbeInterval)
	if !b.c.DuetStopped() {
		t.Error("the gateway refuses, and Duet goes on")
	}

	// With another proxy set by hand, macOS goes on to that one, and never online directly.
	socks := OSProxyCandidate{Host: "127.0.0.1", Port: 7891, Scheme: "socks5"}
	b.mac.setRoute(duetRoute{Kind: duetRouteProxy, Proxy: viaProxy.Proxy, Next: &duetRoute{Kind: duetRouteProxy, Proxy: socks}})
	b.dead = map[int]bool{7890: true}
	b.pass(duetThawProbeInterval)
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, us); b.c.DuetStopped() || status != core.DuetStatusMatched || !strings.Contains(detail, ":7891 → 美国") {
		t.Errorf("the second proxy works: %q %q", status, detail)
	}
	b.main = trace("JP", "203.0.113.20")
	b.c.recordMainClaudeExit(exitIn("JP", "203.0.113.20"))
	b.pass(duetNormalProbeInterval)
	if told := b.told.all(); !strings.Contains(told[len(told)-1], "经系统代理 :7891 出口为") {
		t.Errorf("the second proxy leads elsewhere: %q", told)
	}
	b.dead[7891] = true
	before, _ := b.mac.duetCounts()
	b.pass(time.Minute)
	if after, _ := b.mac.duetCounts(); after != before {
		t.Error("stopped though macOS gives up when both proxies refuse")
	}
}

// Finding 2: once Claude's own exit was good again, Duet went on without anyone looking at its exit.
func TestV162_DuetNeedsAGoodExitOfItsOwn(t *testing.T) {
	b := newDuetBench(t)
	resume := map[string]func(){
		"by the watchdog": func() {
			b.c.countryProbeFn = func(context.Context, int) core.ExitInfo { return exitIn("US", "198.51.100.7") }
			strikes := 0
			b.c.evaluateWatchdogProbe(t.Context(), b.cfg, b.cfg.CustomPort, true, true, &strikes)
		},
		"by opening Claude": b.c.resumeOnGoodExit,
	}
	for how, claudeGoesOn := range resume {
		b.sees(trace("HK", "203.0.113.10"))
		b.pass(duetNormalProbeInterval)
		if !b.c.DuetStopped() {
			t.Fatalf("%s: Duet runs in Hong Kong", how)
		}
		b.c.freezeOnWatchdogExit(t.Context(), exitIn("HK", "203.0.113.10"))
		b.pass(4 * time.Second)
		_, before := b.mac.duetCounts()
		claudeGoesOn()
		if b.c.isFrozen() {
			t.Fatalf("%s: Claude did not go on", how)
		}
		b.pass(time.Minute)
		if _, after := b.mac.duetCounts(); !b.c.DuetStopped() || after != before {
			t.Errorf("%s: Duet went on in Hong Kong", how)
		}
		b.sees(trace("US", "198.51.100.7"))
		b.pass(duetThawProbeInterval)
		if b.c.DuetStopped() {
			t.Errorf("%s: Duet is stopped in the US", how)
		}
	}
}

// Finding 3: a system proxy for http alone passed for Duet's, which goes online directly then.
func TestV162_DuetWithHTTPProxyAlone(t *testing.T) {
	b := newDuetBench(t)
	b.mac.setRoute(duetRoute{Kind: duetRouteDirect, Cause: duetHTTPProxyOnly})
	b.look()
	b.want("at once", true)
	b.pass(8 * time.Second)
	b.want("for good", true, "Claude Duet 防直连急停已触发|…已暂停…没设 HTTPS…重新打开「系统代理」")
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, exitIn("US", "198.51.100.7")); status != core.DuetStatusUnprotected || !strings.HasSuffix(detail, "（Furci 已把它暂停）") {
		t.Errorf("%q %q", status, detail)
	}
}

// Finding 4: a restart into an update let a stopped Duet go on until the new version looked.
func TestV162_DuetStaysStoppedThroughAnUpdate(t *testing.T) {
	stop := func(t *testing.T) *duetBench {
		b := newDuetBench(t)
		b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
		b.look()
		b.want("no proxy", true)
		return b
	}
	next := func(b *duetBench) *Controller { // the Furci started after that
		c := testController()
		c.adapter, c.notify, c.nowFn, c.probeDuetTraceFn, c.domainTraceFn = b.c.adapter, b.c.notify, b.c.nowFn, b.c.probeDuetTraceFn, b.c.domainTraceFn
		c.recoverFreeze(b.cfg)
		b.c = c
		return c
	}

	t.Run("quit", func(t *testing.T) {
		b := stop(t)
		b.c.Shutdown()
		b.want("after a quit", false) // or nobody would ever resume it
	})
	t.Run("update", func(t *testing.T) {
		b := stop(t)
		b.c.RestartIntoUpdate()
		b.c.Shutdown()
		b.want("while Furci restarts", true)
		next(b)
		b.want("in the new version", true)
		b.pass(4 * time.Second)
		b.want("still no proxy", true)
		b.mac.setRoute(viaProxy)
		b.pass(2 * time.Second)
		b.want("the proxy is back", false, "Claude Duet 已恢复|…美国 (198.51.100.7)")
		if _, thaws := b.mac.duetCounts(); thaws != 1 {
			t.Errorf("resumed %d times", thaws)
		}
	})
	t.Run("update, and nothing to keep", func(t *testing.T) {
		b := newDuetBench(t)
		b.c.RestartIntoUpdate()
		b.c.Shutdown()
		b.want("while Furci restarts", false)
	})
	for name, change := range map[string]func(*core.Config){
		"protection off": func(cfg *core.Config) { cfg.Enabled = false },
		"guard off":      func(cfg *core.Config) { cfg.GuardDesktopLaunch = false },
	} {
		t.Run("crash, then "+name, func(t *testing.T) {
			b := stop(t)
			change(&b.cfg)
			next(b)
			b.want("in the next run", false)
		})
	}
}

// Finding 5: what was started of Duet while it was stopped went online unhindered.
func TestV162_DuetReopenedWhileStopped(t *testing.T) {
	for name, setUp := range map[string]func(*duetBench){
		"with Claude": func(b *duetBench) { b.c.freezeOnWatchdogExit(b.t.Context(), exitIn("HK", "203.0.113.10")) },
		"by itself":   func(b *duetBench) { b.sees(trace("HK", "203.0.113.10")) },
		"no answer": func(b *duetBench) {
			b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
			b.look()
			b.mac.setRoute(viaProxy)
			b.sees(core.DomainTraceResult{})
		},
		"proxy gone": func(b *duetBench) {
			b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
			b.look()
			b.mac.setRoute(duetRoute{Kind: duetRouteNone, Proxy: viaProxy.Proxy})
		},
	} {
		b := newDuetBench(t)
		setUp(b)
		b.look()
		for range 4 {
			before, _ := b.mac.duetCounts()
			b.pass(2 * time.Second)
			if after, _ := b.mac.duetCounts(); after == before {
				t.Errorf("%s: Duet was not stopped anew", name)
			}
		}
		if !b.c.DuetStopped() {
			t.Errorf("%s: Duet goes on", name)
		}
	}
}

// Finding 6: with Claude's channel gone and Duet's fine, Duet was stopped and resumed in turns.
func TestV162_DuetStopsOnceWithClaudesChannel(t *testing.T) {
	b := newDuetBench(t)
	noDesktop := &desktopNoFreezeDuetAdapter{}
	noDesktop.setDuetState("/Applications/Claude Duet.app", true)
	noDesktop.setRoute(viaProxy)
	b.c.adapter, b.mac = noDesktop, &noDesktop.duetMockAdapter
	strikes := 0
	for range 30 {
		b.c.evaluateWatchdogProbe(t.Context(), b.cfg, b.cfg.CustomPort, false, false, &strikes)
		b.pass(2 * time.Second)
	}
	b.want("the channel is gone", true, "Claude Duet 防直连急停已触发|…代理通道断开")
	if _, thaws := b.mac.duetCounts(); thaws != 0 {
		t.Errorf("resumed %d times", thaws)
	}
	b.c.evaluateWatchdogProbe(t.Context(), b.cfg, b.cfg.CustomPort, true, false, &strikes)
	b.pass(2 * time.Second)
	b.want("the channel is back", false, "Claude Duet 防直连急停已触发|", "Claude Duet 已恢复|")
}

// Finding 7: an exit that does not answer held up the checks that protect Claude Desktop, and Duet
// itself could not be stopped meanwhile.
func TestV162_DuetLoopDoesNotWaitForAnswers(t *testing.T) {
	b := newDuetBench(t)
	b.c.nowFn = nil
	asked, answer := make(chan string, 10), make(chan core.DomainTraceResult)
	b.mu.Lock()
	b.duet = func(url string) core.DomainTraceResult {
		asked <- url
		return <-answer
	}
	b.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	kick, done := make(chan struct{}, 1), make(chan struct{})
	b.c.mu.Lock()
	b.c.duetKick = kick
	b.c.mu.Unlock()
	go func() {
		b.c.duetLoop(ctx, kick)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("the loop does not end")
		}
	}()
	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(1500 * time.Millisecond); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: not within 1.5 s", what)
			}
		}
	}

	b.c.kickDuet()
	until("asked", func() bool { return len(asked) == 1 })
	b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
	b.c.kickDuet()
	until("the proxy goes away", b.c.DuetStopped)

	// The answer is about a way that Duet does not go any more.
	answer <- trace("US", "198.51.100.7")
	time.Sleep(100 * time.Millisecond)
	if _, thaws := b.mac.duetCounts(); thaws != 0 || !b.c.DuetStopped() {
		t.Fatal("resumed without a proxy")
	}
	b.mac.setRoute(viaProxy)
	b.c.kickDuet()
	until("asked again", func() bool { return len(asked) == 2 })
	b.c.kickDuet() // as after a change of the network: this answer may be of before it
	time.Sleep(50 * time.Millisecond)
	answer <- trace("US", "198.51.100.7")
	until("asked once more", func() bool { return len(asked) == 3 })
	if !b.c.DuetStopped() {
		t.Error("resumed for an answer of before the network changed")
	}
	answer <- trace("US", "198.51.100.7")
	until("a good exit", func() bool { return !b.c.DuetStopped() })
}

// Findings 8 and 9: another address of the same node, and an exit of before the user switched to
// another node, passed for an exit unlike Claude's own.
func TestV162_DuetExitsAreComparedFairly(t *testing.T) {
	b := newDuetBench(t)
	for _, tc := range []struct{ name, duet, main, status, detail string }{
		{"the same", "198.51.100.7", "198.51.100.7", core.DuetStatusMatched, "一致"},
		{"one network", "2001:db8:1:2::7", "2001:db8:1:2:aaaa::1", core.DuetStatusMatched, "一致"},
		{"IPv6 and IPv4", "2001:db8:1:2::7", "198.51.100.7", core.DuetStatusUnverified, "一个是 IPv6、一个是 IPv4"},
		{"IPv4 and IPv6", "198.51.100.7", "2001:db8:1:2::7", core.DuetStatusUnverified, "一个是 IPv6、一个是 IPv4"},
		{"another network", "2001:db8:1:2::7", "2001:db8:1:3::7", core.DuetStatusMismatch, "串 IP 风险"},
		{"a neighbour", "198.51.100.8", "198.51.100.7", core.DuetStatusMatched, "同一个网段"},
		{"another", "203.0.113.7", "198.51.100.7", core.DuetStatusMismatch, "串 IP 风险"},
	} {
		b.sees(trace("US", tc.duet))
		status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, exitIn("US", tc.main))
		if status != tc.status || !strings.Contains(detail, tc.detail) {
			t.Errorf("%s: %q %q", tc.name, status, detail)
		}
	}

	b.c.recordMainClaudeExit(exitIn("US", "198.51.100.7")) // hours ago, on node A
	b.sees(trace("JP", "203.0.113.20"))                    // node B, for both
	b.main = trace("JP", "203.0.113.20")
	b.pass(2 * time.Minute)
	b.want("the user switched to another node", false)
	if b.asks != 1 {
		t.Errorf("asked %d times for Claude's exit", b.asks)
	}
	b.main = core.DomainTraceResult{} // no telling
	b.sees(trace("US", "198.51.100.8"))
	b.pass(2 * time.Minute)
	b.want("Claude's exit is unknown", false)
	b.main = trace("JP", "203.0.113.20")
	b.pass(2 * time.Minute)
	b.want("they do differ", false, "Claude Duet 串 IP 风险|…198.51.100.8…203.0.113.20…固定到同一个节点")

	// A proxy client that spreads connections over many nodes.
	for i := range 20 {
		b.sees(trace("US", []string{"198.51.100.9", "192.0.2.9"}[i%2]))
		b.pass(duetNormalProbeInterval)
	}
	b.want("many nodes", false, "Claude Duet 串 IP 风险|")
}

// Finding 10: every change of the network, and waking up the Mac, raised an alarm.
func TestV162_DuetStopsQuietlyWhileTheNetworkChanges(t *testing.T) {
	b := newDuetBench(t)
	b.pass(10 * time.Second)
	for _, route := range []duetRoute{{Kind: duetRouteNone}, {Kind: duetRouteUnknown}, {Kind: duetRouteNone, Proxy: viaProxy.Proxy}} {
		b.mac.setRoute(route)
		b.pass(time.Minute)
	}
	if freezes, _ := b.mac.duetCounts(); freezes != 0 {
		t.Errorf("stopped %d times without a way to go online", freezes)
	}
	b.mac.setRoute(duetRoute{Kind: duetRouteDirect}) // the proxy client is yet to set the proxy
	b.pass(4 * time.Second)
	b.want("no proxy for a moment", true)
	b.mac.setRoute(viaProxy)
	b.sees(core.DomainTraceResult{}) // nor has it a connection yet
	b.pass(6 * time.Second)
	b.want("no answer yet", true)
	b.sees(trace("US", "198.51.100.7"))
	b.pass(4 * time.Second)
	b.want("back online", false)
	if events := core.LoadEvents(); len(events) != 0 {
		t.Errorf("in the event log: %+v", events)
	}

	// The network has not come to rest.
	b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
	b.c.enterSettling(b.c.now().Add(4 * time.Second))
	b.pass(8 * time.Second)
	b.want("still changing", true)
	b.pass(6 * time.Second)
	b.want("for good", true, "Claude Duet 防直连急停已触发|")
	// The user hears of a Duet that stays stopped even if there is a proxy again.
	b.pass(duetAlertQuietWindow)
	b.mac.setRoute(viaProxy)
	b.pass(4 * time.Second)
	b.want("back online", false, "Claude Duet 防直连急停已触发|", "Claude Duet 已恢复|")
	b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
	b.pass(2 * time.Second)
	b.mac.setRoute(viaProxy)
	b.sees(core.DomainTraceResult{})
	b.pass(duetStopNews)
	b.want("no answer", true, "Claude Duet 防直连急停已触发|", "Claude Duet 已恢复|", "Claude Duet 暂停中|…系统代理 :7890 还连不上 claude.ai")

	for _, ev := range core.LoadEvents() {
		if ev.Title == "" || ev.Detail == "" {
			t.Errorf("an empty event: %+v", ev)
		}
	}
}

// Finding 11: on a virtual network card, nobody looked at the region.
func TestV162_DuetOnAVirtualNetworkCard(t *testing.T) {
	b := newDuetBench(t)
	b.sees(trace("HK", "203.0.113.10"))
	b.look()
	b.mac.setRoute(duetRoute{Kind: duetRouteTUN}) // the user switches the system proxy off, and keeps the card
	b.pass(time.Minute)
	b.want("in Hong Kong", true, "Claude Duet 误切受限地区急停|…中国香港")
	if _, thaws := b.mac.duetCounts(); thaws != 0 {
		t.Errorf("resumed %d times", thaws)
	}
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, exitIn("US", "198.51.100.7")); status != core.DuetStatusRestricted || !strings.Contains(detail, "经虚拟网卡出口位于受限区") {
		t.Errorf("%q %q", status, detail)
	}
	b.sees(trace("US", "198.51.100.7"))
	b.pass(duetThawProbeInterval)
	b.want("in the US", false, "Claude Duet 误切受限地区急停|", "Claude Duet 已恢复|")
	if status, detail, _ := b.c.checkClaudeDuetExit(t.Context(), b.cfg, exitIn("US", "198.51.100.7")); status != core.DuetStatusMatched || !strings.Contains(detail, "经虚拟网卡 → 美国") {
		t.Errorf("%q %q", status, detail)
	}
}

// Finding 12: with a dedicated IP, which Duet cannot use, there was a warning every 45 minutes.
func TestV162_DuetAndTheDedicatedIP(t *testing.T) {
	b := newDuetBench(t)
	b.cfg.ChannelMode = core.ChannelUpstream
	b.cfg.Upstream = core.UpstreamConfig{Protocol: core.UpstreamProtoHTTP, Host: "192.0.2.30", Port: 8080}
	b.sees(trace("JP", "198.51.100.20"))
	b.c.recordMainClaudeExit(exitIn("US", "192.0.2.30"))
	if err := core.SaveConfig(b.cfg); err != nil {
		t.Fatal(err)
	}
	b.cfg = core.LoadConfig()
	if _, err := b.c.ensureRelayRunning(b.cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.c.stopRelay)
	b.main = trace("US", "192.0.2.30")
	b.pass(3 * time.Hour)
	b.want("for three hours", false, "Claude Duet 串 IP 风险|…198.51.100.20…专属 IP…192.0.2.30…「打开 Duet」…网页版")
	b.sees(trace("US", "198.51.100.21")) // the user picks another node, which does not help
	b.pass(time.Hour)
	b.want("another node", false, "Claude Duet 串 IP 风险|")
	if b.asks > 2 {
		t.Errorf("asked %d times for the exit of the dedicated IP", b.asks)
	}
}

// Finding 13: the self-test compared Duet's exit with that of other sites.
func TestV162_SelfTestComparesDuetWithClaude(t *testing.T) {
	b := newDuetBench(t)
	b.c.probeExitFn = func(context.Context, int) core.ExitInfo { return exitIn("US", "198.51.100.1") } // node A, for other sites
	b.sees(trace("US", "198.51.100.7"))                                                                // node B, for Claude
	b.main = core.DomainTraceResult{}
	res := b.c.RunSelfTest(t.Context())
	if !res.ProxyPassOK || res.DuetStatus != core.DuetStatusUnverified || !strings.Contains(res.DuetDetail, "无法比对") {
		t.Errorf("claude.ai did not answer: %q %q", res.DuetStatus, res.DuetDetail)
	}
	b.main = trace("US", "198.51.100.7")
	if res := b.c.RunSelfTest(t.Context()); res.DuetStatus != core.DuetStatusMatched {
		t.Errorf("claude.ai answered: %q %q", res.DuetStatus, res.DuetDetail)
	}
}

// Where claude.ai blocks the question, the exit to other sites tells whether Duet is in a region
// where Claude is not available.
func TestV162_DuetWhereClaudeBlocksTheQuestion(t *testing.T) {
	b := newDuetBench(t)
	blocked := func(general core.DomainTraceResult) {
		b.mu.Lock()
		b.duet = func(url string) core.DomainTraceResult {
			if strings.Contains(url, claudeMainSite) {
				return core.DomainTraceResult{StatusCode: 403, BlockedByEdge: true}
			}
			return general
		}
		b.mu.Unlock()
	}
	blocked(core.DomainTraceResult{})
	b.pass(time.Minute)
	b.want("nothing known", false)
	blocked(trace("HK", "203.0.113.10"))
	b.pass(duetNormalProbeInterval)
	b.want("in Hong Kong", true, "Claude Duet 误切受限地区急停|")
	blocked(core.DomainTraceResult{})
	b.pass(time.Minute)
	b.want("nothing known any more", true, "Claude Duet 误切受限地区急停|")
	blocked(trace("US", "198.51.100.7"))
	b.pass(duetThawProbeInterval)
	b.want("in the US", false, "Claude Duet 误切受限地区急停|", "Claude Duet 已恢复|…美国 (198.51.100.7)")

	b.cfg.BlockRestrictedRegions = false
	b.sees(trace("HK", "203.0.113.10"))
	b.pass(time.Minute)
	b.want("the user does not mind the region", false, "Claude Duet 误切受限地区急停|", "Claude Duet 已恢复|")
}

// What the event log says of a stop comes in pairs, and does not fill up.
func TestV162_DuetEvents(t *testing.T) {
	b := newDuetBench(t)
	b.c.freezeOnWatchdogExit(t.Context(), exitIn("HK", "203.0.113.10"))
	b.pass(time.Minute)
	b.c.resumeOnGoodExit()
	b.pass(4 * time.Second)
	b.sees(trace("HK", "203.0.113.10"))
	b.pass(2 * time.Minute)
	b.sees(trace("US", "198.51.100.7"))
	b.pass(time.Minute)
	var got []string
	for _, ev := range core.LoadEvents() {
		if strings.Contains(ev.Title, "Duet") {
			got = append(got, ev.Title)
		}
	}
	slices.Reverse(got)
	want := []string{"Claude Duet 一并暂停", "Claude Duet 已恢复运行", "Claude Duet 受限区节点触发急停", "Claude Duet 已恢复运行"}
	if !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
	b.told.expect(t, "notifications", "误切受限地区节点急停|", "Claude Duet 误切受限地区急停|", "Claude Duet 已恢复|")
}

// P1-4 regression: an in-flight pre-disconnect compliant probe must NEVER unfreeze Duet after a
// kick/freeze onto a restricted node on the same proxy port, and duetTraceProbeTimeout is 8s.
func TestP14_DuetStaleInFlightProbeNeverUnfreezesAfterKickAndFreeze(t *testing.T) {
	if duetTraceProbeTimeout != 8*time.Second {
		t.Fatalf("duetTraceProbeTimeout = %v, want 8s", duetTraceProbeTimeout)
	}

	b := newDuetBench(t)
	b.c.nowFn = nil
	asked := make(chan int, 10)
	firstAnswer := make(chan core.DomainTraceResult)
	secondAnswer := make(chan core.DomainTraceResult)
	var callNum int
	b.mu.Lock()
	b.duet = func(string) core.DomainTraceResult {
		b.mu.Lock()
		callNum++
		n := callNum
		b.mu.Unlock()
		asked <- n
		if n == 1 {
			return <-firstAnswer
		}
		return <-secondAnswer
	}
	b.mu.Unlock()

	ctx, cancel := context.WithCancel(t.Context())
	kick, done := make(chan struct{}, 1), make(chan struct{})
	b.c.mu.Lock()
	b.c.duetKick = kick
	b.c.mu.Unlock()
	go func() {
		b.c.duetLoop(ctx, kick)
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("duetLoop did not exit")
		}
	}()

	until := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(2 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: timed out", what)
			}
		}
	}

	// 1. Start an in-flight probe on viaProxy (asking=true).
	b.c.kickDuet()
	until("first probe started", func() bool { return len(asked) == 1 })

	// 2. While probe #1 is still in flight, proxy drops -> kick freezes Duet (ask=false during direct!).
	b.mac.setRoute(duetRoute{Kind: duetRouteDirect})
	b.c.kickDuet()
	until("Duet frozen on direct", b.c.DuetStopped)

	// 3. Same proxy port comes back (now pointing to restricted HK in reality), BEFORE probe #1 returns.
	b.mac.setRoute(viaProxy)

	// 4. Stale probe #1 finally completes with pre-disconnect compliant US result:
	//    it MUST NOT call resumeDuet()! Instead Duet stays frozen and probe #2 runs fresh.
	firstAnswer <- trace("US", "198.51.100.7")
	until("second fresh probe started", func() bool { return len(asked) == 2 })
	if _, thaws := b.mac.duetCounts(); thaws != 0 || !b.c.DuetStopped() {
		t.Fatalf("P1-4 regression: stale in-flight US probe unfroze Duet (thaws=%d stopped=%v)", thaws, b.c.DuetStopped())
	}

	// 5. Probe #2 reports restricted HK -> Duet stays frozen.
	secondAnswer <- trace("HK", "203.0.113.10")
	time.Sleep(100 * time.Millisecond)
	if _, thaws := b.mac.duetCounts(); thaws != 0 || !b.c.DuetStopped() {
		t.Fatalf("Duet must stay frozen on HK (thaws=%d stopped=%v)", thaws, b.c.DuetStopped())
	}
}
