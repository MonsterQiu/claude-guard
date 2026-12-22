package platform

import (
	"context"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"furci/internal/core"
)

func exitIn(country, ip string) core.ExitInfo {
	restricted, _ := core.IsRestrictedCountry(country)
	return core.ExitInfo{Reachable: true, CountryCode: country, CountryName: core.CountryDisplayName(country), RawIP: ip, Restricted: restricted, Protocol: core.ProtoHTTP}
}

type notes struct {
	mu   sync.Mutex
	list []string
}

func (n *notes) add(title, body string) {
	n.mu.Lock()
	n.list = append(n.list, title+"|"+body)
	n.mu.Unlock()
}

func (n *notes) all() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.list)
}

func (n *notes) expect(t *testing.T, when string, want ...string) {
	t.Helper()
	got := n.all()
	ok := len(got) == len(want)
	for i := 0; ok && i < len(want); i++ {
		for part := range strings.SplitSeq(want[i], "…") {
			ok = ok && strings.Contains(got[i], part)
		}
	}
	if !ok {
		t.Errorf("%s: the user was told %q, want %q", when, got, want)
	}
}

// The user hears of a change of the exit IP, but not of what is none, and not all the time.
func TestV160_ExitIPChanges(t *testing.T) {
	setupHome(t, true)
	now := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	told := &notes{}
	c := testController()
	c.nowFn, c.notify = func() time.Time { return now }, told.add
	use := func(after time.Duration, site, country, ip string) {
		now = now.Add(after)
		if err := c.judgeExit(site, exitIn(country, ip)); err != nil {
			t.Errorf("%s from %s was refused: %v", site, ip, err)
		}
	}

	use(0, "claude.ai", "US", "203.0.113.1")
	use(time.Minute, "claude.ai", "US", "203.0.113.1")
	use(time.Minute, "anthropic.com", "US", "203.0.113.2") // another site may have another node
	use(time.Minute, "claude.ai", "US", "2001:db8:1:2::3")
	use(time.Minute, "claude.ai", "US", "2001:db8:1:2:ffff::4") // the same network
	use(time.Minute, "claude.ai", "US", "203.0.113.1")
	told.expect(t, "nothing changed")

	use(time.Minute, "claude.ai", "JP", "198.51.100.1")
	changed := "Claude 的出口 IP 变了|从美国 203.0.113.1 变成日本 198.51.100.1。国家也变了，重启 Claude 后时区才会跟着变。24 小时内已用过 4 个 IP。…固定一个节点"
	told.expect(t, "moved to Japan", changed)
	use(time.Minute, "claude.ai", "US", "203.0.113.1")
	told.expect(t, "moved back at once", changed)
	use(2*time.Hour, "claude.ai", "US", "203.0.113.9")
	again := "Claude 的出口 IP 变了|从美国 203.0.113.1 变成美国 203.0.113.9。24 小时内已用过 5 个 IP。…"
	told.expect(t, "another one hours later", changed, again)
	if n := c.exits.count(now); n != 5 {
		t.Errorf("%d addresses used, want 5", n)
	}
	if n := c.exits.count(now.Add(23 * time.Hour)); n != 1 {
		t.Errorf("%d addresses used in the last 24 hours a day later, want 1", n)
	}

	// The user goes over to another channel and back.
	c.exits.forget()
	use(2*time.Hour, "claude.ai", "SG", "192.0.2.1")
	told.expect(t, "after the channel was switched", changed, again)
}

// A restricted exit stops all of Claude if claude.ai is seen from there, and only the site itself if
// the user's proxy client sends just that one there.
func TestV160_RestrictedExitOfOneSiteOrOfAll(t *testing.T) {
	run := func(t *testing.T, site string, mainExit core.ExitInfo) (c *Controller, freezes func() int, told *notes) {
		setupHome(t, true)
		told = &notes{}
		adapter := &gatewayTestAdapter{appRunning: true}
		c = testController()
		c.adapter, c.notify = adapter, told.add
		c.countryProbeFn = func(context.Context, int) core.ExitInfo { return mainExit }
		if _, err := c.ensureRelayRunning(core.LoadConfig()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Shutdown)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { c.watchdogLoop(ctx); close(done) }()
		t.Cleanup(func() { cancel(); <-done })
		waitFor(t, "the watchdog", func() bool {
			c.mu.RLock()
			defer c.mu.RUnlock()
			return c.exitAlarms != nil
		})
		for range 2 {
			if err := c.judgeExit(site, exitIn("HK", "192.0.2.9")); err == nil {
				t.Errorf("a connection to %s from Hong Kong was let through", site)
			}
		}
		waitFor(t, "the user to be told", func() bool { return len(told.all()) > 0 })
		return c, func() int {
			adapter.mu.Lock()
			defer adapter.mu.Unlock()
			return adapter.freezes
		}, told
	}
	us, hk := exitIn("US", "203.0.113.1"), exitIn("HK", "192.0.2.9")

	t.Run("claude.ai", func(t *testing.T) {
		c, freezes, told := run(t, "claude.ai", hk)
		if blocked, _ := c.relay.IsSoftBlocked(); !blocked || freezes() != 1 {
			t.Errorf("the gateway is blocked: %v, Claude was frozen %d times", blocked, freezes())
		}
		told.expect(t, "all of Claude", "误切受限地区节点急停|…中国香港…")
	})
	t.Run("another site, with claude.ai", func(t *testing.T) {
		c, freezes, _ := run(t, "anthropic.com", hk)
		if blocked, _ := c.relay.IsSoftBlocked(); !blocked || freezes() != 1 {
			t.Errorf("the gateway is blocked: %v, Claude was frozen %d times", blocked, freezes())
		}
	})
	t.Run("another site alone", func(t *testing.T) {
		c, freezes, told := run(t, "anthropic.com", us)
		if blocked, _ := c.relay.IsSoftBlocked(); blocked || freezes() != 0 {
			t.Errorf("the gateway is blocked: %v, Claude was frozen %d times", blocked, freezes())
		}
		told.expect(t, "one site", "已拦下受限地区的连接|anthropic.com 走的是中国香港节点（192.0.2.9），已拦下。claude.ai 走的是美国。…分到同一个合规节点")
	})
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for range 200 {
		if ok() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("waited in vain for %s", what)
}

// The watchdog asked another site where its visitors come from. With a node of its own for Claude in
// the user's proxy client, that says nothing about Claude.
func TestV160_WatchdogAsksClaudesOwnSiteToo(t *testing.T) {
	cfg, _ := setupHome(t, true)
	proxy, count := countingProxy(t)
	cfg.CustomPort = proxy
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	c := testController()
	adapter := &gatewayTestAdapter{appRunning: true}
	c.adapter = adapter
	c.countryProbeFn = nil
	asked := ""
	c.domainTraceFn = func(_ context.Context, _ int, _ core.ProxyProtocol, url string) core.DomainTraceResult {
		asked = url
		return core.DomainTraceResult{Reachable: true, Country: "HK", RawIP: "192.0.2.9"}
	}
	if exit := c.probeCountry(t.Context(), proxy); asked != "https://claude.ai/cdn-cgi/trace" || !exit.Restricted || exit.CountryCode != "HK" {
		t.Errorf("asked %q, the exit is %+v", asked, exit)
	}
	if count("www.cloudflare.com:443") == 0 {
		t.Error("the route of everything else was not checked any more")
	}

	adapter.appRunning, asked = false, ""
	c.probeCountry(t.Context(), proxy)
	if asked != "" {
		t.Errorf("asked %q while nobody uses Claude", asked)
	}
	adapter.appRunning = true

	// A dedicated IP is the exit of all sites alike.
	asked, cfg.ChannelMode = "", core.ChannelUpstream
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	c.probeCountry(t.Context(), proxy)
	if asked != "" {
		t.Errorf("asked %q with a dedicated IP", asked)
	}
}

func TestV160_StrictExit(t *testing.T) {
	us, jp, hk, none := exitIn("US", "203.0.113.1"), exitIn("JP", "198.51.100.1"), exitIn("HK", "192.0.2.9"), core.ExitInfo{}
	for _, tc := range []struct {
		name                  string
		claude, general, want core.ExitInfo
	}{
		{"Claude has a node of its own", jp, us, jp},
		{"in a restricted region", hk, us, hk},
		{"everything else goes there", us, hk, hk},
		{"Claude's site does not tell", none, us, us},
		{"or is all that does", us, none, us},
		{"no connection", none, none, none},
		{"the same country, where the other tells more", exitIn("US", "2001:db8::1"), us, us},
	} {
		if got := strictExit(tc.claude, tc.general); got != tc.want {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// countingProxy counts the CONNECTs to each target, and opens tunnels that say nothing.
func countingProxy(t *testing.T) (port int, count func(target string) int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	seen := make(map[string]int)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !strings.HasSuffix(req.Host, ":443") {
			http.Error(w, "", http.StatusBadGateway) // what Furci asks to find out what this is
			return
		}
		mu.Lock()
		seen[req.Host]++
		mu.Unlock()
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
	}))
	return ln.Addr().(*net.TCPAddr).Port, func(target string) int {
		mu.Lock()
		defer mu.Unlock()
		return seen[target]
	}
}

// Both the app's gateway and the one of a terminal without the app ask for the exit before they open
// a connection to Claude.
func TestV160_GatewaysAskForTheExit(t *testing.T) {
	origProbe := cliProbeExitFn
	cliProbeExitFn = func(context.Context, int) core.ExitInfo { return exitIn("US", "203.0.113.1") }
	t.Cleanup(func() { cliProbeExitFn = origProbe })
	cfg, _ := setupHome(t, true)
	proxy, count := countingProxy(t)
	cfg.CustomPort = proxy
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	open := func(who string, gateway int, host string, want int) {
		t.Helper()
		before := count(host)
		if conn, _, err := dialHTTPConnect(gateway, host); err != nil {
			t.Fatalf("%s: %v", who, err)
		} else if conn != nil {
			conn.Close()
		}
		if got := count(host) - before; got != want {
			t.Errorf("%s: one connection of Claude to %s became %d at the proxy, want %d", who, host, got, want)
		}
	}

	app := testController()
	port, err := app.ensureRelayRunning(core.LoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	open("the app", port, "claude.ai:443", 2)
	open("the app", port, "example.com:443", 1)
	app.Shutdown()

	terminal := testController()
	adapter := &execTestAdapter{}
	adapter.during = func(port int) { open("the terminal", port, "claude.ai:443", 2) }
	terminal.adapter = adapter
	if code := terminal.runProtectedBinary("/usr/local/bin/claude", nil, false); code != 0 || adapter.runs != 1 {
		t.Fatalf("Claude ran %d times, exit code %d", adapter.runs, code)
	}
}

// In a terminal, the user can be told at once that the proxy client sends Claude's API elsewhere.
func TestV160_TerminalChecksClaudesOwnRoute(t *testing.T) {
	origProbe := cliProbeExitFn
	cliProbeExitFn = func(context.Context, int) core.ExitInfo { return exitIn("US", "203.0.113.1") }
	t.Cleanup(func() { cliProbeExitFn = origProbe })
	setupHome(t, true)
	country := "HK"
	c := testController()
	c.domainTraceFn = func(_ context.Context, _ int, _ core.ProxyProtocol, url string) core.DomainTraceResult {
		if url != "https://www.anthropic.com/cdn-cgi/trace" {
			t.Errorf("asked %q", url)
		}
		return core.DomainTraceResult{Reachable: true, Country: country, RawIP: "192.0.2.9"}
	}
	adapter := &execTestAdapter{during: func(int) {}}
	c.adapter = adapter

	exit := c.probeTerminalExit(t.Context(), core.LoadConfig(), 0)
	if !exit.Restricted || !strings.Contains(exit.Message, "anthropic.com 走的是中国香港节点，其他网站走的是美国") {
		t.Errorf("the exit is %+v", exit)
	}
	if code := c.runProtectedBinary("/usr/local/bin/claude", nil, false); code != 78 || adapter.runs != 0 {
		t.Errorf("Claude ran %d times, exit code %d", adapter.runs, code)
	}
	country = "JP"
	if code := c.runProtectedBinary("/usr/local/bin/claude", nil, false); code != 0 || adapter.runs != 1 || adapter.timezone != "Asia/Tokyo" {
		t.Errorf("Claude ran %d times in timezone %q, exit code %d", adapter.runs, adapter.timezone, code)
	}
}

type execTestAdapter struct {
	gatewayTestAdapter
	during   func(port int) // while Claude runs
	runs     int
	timezone string
}

func (a *execTestAdapter) ExecProtectedClaudeCLI(_ string, _ []string, port int, timezone string, _, _ bool) int {
	a.runs++
	a.timezone = timezone
	a.during(port)
	return 0
}

type gapTestAdapter struct {
	gatewayTestAdapter
	covered bool
}

func (a *gapTestAdapter) DesktopGapCovered() bool { return a.covered }

// Where the kernel does not hold Claude Desktop back, the self-test says so, and what helps.
func TestV160_SelfTestOnDesktopGap(t *testing.T) {
	setupHome(t, true)
	c := testController()
	t.Cleanup(c.Shutdown)
	if res := c.RunSelfTest(t.Context()); res.DesktopDetail != "" {
		t.Errorf("no gap here, but: %q", res.DesktopDetail)
	}
	for covered, want := range map[bool]string{false: "请在代理软件里打开「系统代理」", true: "不会直连"} {
		c.adapter = &gapTestAdapter{covered: covered}
		if res := c.RunSelfTest(t.Context()); res.DesktopCovered != covered || !strings.Contains(res.DesktopDetail, want) {
			t.Errorf("covered: %v, reported %v %q", covered, res.DesktopCovered, res.DesktopDetail)
		}
	}
}
