package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"furci/internal/core"
)

// browserTestAdapter has a browser that is started, handed pages and quit without there being one.
type browserTestAdapter struct {
	gatewayTestAdapter
	browser        Browser
	pid            int
	cmdline        string
	unreadableCmd  bool // simulate RunningBrowser returning (pid, "") when cmdline cannot be read
	wontQuit       bool // for longer than it is waited for
	starts         [][]string
	localeAlignLog []bool
	quits          int
	forced         int
}

func (a *browserTestAdapter) FindBrowser() Browser { return a.browser }

func (a *browserTestAdapter) RunningBrowser(dataDir string) (int, string) {
	if a.pid == 0 {
		return 0, ""
	}
	if a.unreadableCmd {
		return a.pid, ""
	}
	if !strings.Contains(a.cmdline, "--user-data-dir="+dataDir) {
		return 0, ""
	}
	return a.pid, a.cmdline
}

func (a *browserTestAdapter) StartBrowser(_ Browser, args []string, tz string, localeAlign bool) error {
	a.starts = append(a.starts, append(slices.Clone(args), "TZ="+tz))
	a.localeAlignLog = append(a.localeAlignLog, localeAlign)
	if a.pid == 0 {
		a.unreadableCmd = false
		a.pid, a.cmdline = 4711, "chrome "+strings.Join(args, " ")
	}
	return nil
}

func (a *browserTestAdapter) QuitBrowser(_ int, force bool) bool {
	a.quits++
	if a.wontQuit && !force {
		return false
	}
	if a.wontQuit {
		a.forced++
	}
	a.pid = 0
	return true
}

// browserController is one whose gateway runs and whose exit is that of info.
func browserController(t *testing.T, info core.ExitInfo) (*Controller, *browserTestAdapter) {
	t.Helper()
	setupHome(t, true)
	a := &browserTestAdapter{browser: Browser{ID: "chrome", Name: "Chrome", Path: "/opt/chrome"}}
	c := testController()
	c.adapter = a
	c.probeExitFn = func(context.Context, int) core.ExitInfo { return info }
	c.domainTraceFn = func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
		return core.DomainTraceResult{Reachable: info.Reachable, Country: info.CountryCode, RawIP: info.RawIP}
	}
	t.Cleanup(c.Shutdown)
	return c, a
}

func TestOpenBrowser(t *testing.T) {
	us := exitIn("US", "203.0.113.1")
	us.Timezone = "America/New_York"

	t.Run("opens claude.ai, then links in the same window", func(t *testing.T) {
		c, a := browserController(t, us)
		name, err := c.OpenBrowser(t.Context(), "")
		if err != nil || name != "Chrome" || len(a.starts) != 1 {
			t.Fatalf("OpenBrowser = %q, %v; started %v", name, err, a.starts)
		}
		args := a.starts[0]
		dir := Browser{ID: "chrome"}.dataDir()
		for _, want := range []string{
			"--user-data-dir=" + dir, "--proxy-server=" + core.ProxyURL(c.relay.Port(), core.ProtoHTTP),
			"--proxy-bypass-list=localhost;127.0.0.1;[::1]", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
			"--disable-quic", "--disable-extensions", "TZ=America/New_York",
		} {
			if !slices.Contains(args, want) {
				t.Errorf("started without %s: %q", want, args)
			}
		}
		if len(a.localeAlignLog) != 1 || !a.localeAlignLog[0] {
			t.Errorf("expected localeAlign=true passed to StartBrowser, got %v", a.localeAlignLog)
		}
		if page := args[len(args)-2]; page != "https://claude.ai" {
			t.Errorf("opened %s", page)
		}

		for _, link := range []string{"https://claude.com/cai/oauth/authorize?code=true&state=a", DuetWebURL} {
			if _, err := c.OpenBrowser(t.Context(), link); err != nil {
				t.Fatal(err)
			}
			if again := a.starts[len(a.starts)-1]; again[len(again)-2] != link || !slices.Contains(again, "--proxy-server="+core.ProxyURL(c.relay.Port(), core.ProtoHTTP)) {
				t.Errorf("handed over %q, not %s", again, link)
			}
		}
		if a.quits != 0 {
			t.Error("the browser was quit for no reason")
		}
	})

	t.Run("a browser on the gateway's former port starts anew", func(t *testing.T) {
		c, a := browserController(t, us)
		dir := Browser{ID: "chrome"}.dataDir()
		a.pid, a.cmdline = 7, "chrome --user-data-dir="+dir+" --proxy-server=http://127.0.0.1:1 https://claude.ai"
		if _, err := c.OpenBrowser(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
		if a.quits != 1 || len(a.starts) != 1 || !slices.Contains(a.starts[0], "--restore-last-session") {
			t.Errorf("quit %d times, started %q", a.quits, a.starts)
		}

		c, a = browserController(t, us)
		dir = Browser{ID: "chrome"}.dataDir()
		a.pid, a.cmdline, a.wontQuit = 7, "chrome --user-data-dir="+dir+" --proxy-server=http://127.0.0.1:1", true
		if _, err := c.OpenBrowser(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "请先关闭它") || len(a.starts) != 0 {
			t.Errorf("one that asks before it closes: %v, started %q", err, a.starts)
		}
	})

	t.Run("unreadable running browser cmdline fails closed by quitting before relaunch", func(t *testing.T) {
		c, a := browserController(t, us)
		a.pid, a.unreadableCmd = 9, true
		if _, err := c.OpenBrowser(t.Context(), ""); err != nil {
			t.Fatalf("expected fail-closed restart to succeed, got %v", err)
		}
		if a.quits != 1 || len(a.starts) != 1 || !slices.Contains(a.starts[0], "--restore-last-session") {
			t.Fatalf("expected QuitBrowser + relaunch with --restore-last-session, quits=%d starts=%q", a.quits, a.starts)
		}

		c, a = browserController(t, us)
		a.pid, a.unreadableCmd, a.wontQuit = 9, true, true
		if _, err := c.OpenBrowser(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "无法确认代理状态") || len(a.starts) != 0 {
			t.Fatalf("expected fail-closed error without launching when unreadable browser refuses to quit: err=%v starts=%q", err, a.starts)
		}
	})

	hk := exitIn("HK", "192.0.2.9")
	for name, tt := range map[string]struct {
		exit   core.ExitInfo
		link   string
		change func(*Controller, *browserTestAdapter)
		want   string
	}{
		"in a restricted region": {exit: hk, want: "受限高危地区"},
		"without a connection":   {exit: core.ExitInfo{Message: "代理没有响应"}, want: "代理没有响应，已阻止打开浏览器"},
		"another site's link":    {exit: us, link: "https://claude.ai.example.com/", want: "不是 Claude 网站的链接"},
		"without a browser":      {exit: us, change: func(_ *Controller, a *browserTestAdapter) { a.browser = Browser{} }, want: "请先安装 Chrome 或 Edge"},
		"proxy set by a policy":  {exit: us, change: func(_ *Controller, a *browserTestAdapter) { a.browser = Browser{Name: "Edge"} }, want: "Edge 的代理由"},
		"protection off": {exit: us, change: func(*Controller, *browserTestAdapter) {
			cfg := core.LoadConfig()
			cfg.Enabled = false
			_ = core.SaveConfig(cfg)
		}, want: "请先开启防直连保护"},
		"no proxy client": {exit: us, change: func(*Controller, *browserTestAdapter) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			cfg := core.LoadConfig()
			cfg.CustomPort = ln.Addr().(*net.TCPAddr).Port
			_ = ln.Close()
			_ = core.SaveConfig(cfg)
		}, want: "已阻止打开浏览器，防止真实 IP"},
	} {
		t.Run("refused "+name, func(t *testing.T) {
			c, a := browserController(t, tt.exit)
			if tt.change != nil {
				tt.change(c, a)
			}
			if _, err := c.OpenBrowser(t.Context(), tt.link); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("OpenBrowser: %v, want %q", err, tt.want)
			}
			if len(a.starts) != 0 {
				t.Errorf("started %q", a.starts)
			}
		})
	}
}

// Where the proxy client has one node for Claude and another for the rest, the user hears which to
// change, whether it is Claude or its site in the browser that they open.
func TestRefusalNamesTheRouteToChange(t *testing.T) {
	us, hk := exitIn("US", "203.0.113.1"), exitIn("HK", "192.0.2.9")
	for _, tt := range []struct {
		name            string
		claude, general core.ExitInfo
		want            string
	}{
		{"only the rest is restricted", us, hk, "Claude 的网站走的是美国，但其他网站走的是中国香港"},
		{"only claude.ai is restricted", hk, us, "claude.ai 走的是中国香港节点，其他网站走的是美国。请在代理软件的规则里"},
		{"both are restricted", hk, hk, "当前节点位于受限高危地区 [中国香港 · 192.0.2.9]"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c, a := browserController(t, tt.general)
			c.domainTraceFn = func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
				return core.DomainTraceResult{Reachable: true, Country: tt.claude.CountryCode, RawIP: tt.claude.RawIP}
			}
			if _, err := c.OpenBrowser(t.Context(), ""); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("the browser: %v, want %q", err, tt.want)
			}
			if err := c.OpenClaudeDesktop(t.Context()); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("Claude: %v, want %q", err, tt.want)
			}
			if len(a.starts) != 0 || a.launches != 0 {
				t.Error("it was opened")
			}
		})
	}
}

// Claude Code starts this program as $BROWSER to open its sign-in page.
// On macOS it runs in a sandbox, and has the gateway do it.
func TestOpenLink(t *testing.T) {
	was := inSandbox
	t.Cleanup(func() { inSandbox = was })
	for _, inSandbox = range []bool{false, true} {
		t.Run(fmt.Sprintf("in a sandbox: %v", inSandbox), testOpenLink)
	}
}

func testOpenLink(t *testing.T) {
	const signIn = "https://claude.com/cai/oauth/authorize?code=true&state=a"
	var elsewhere []string
	was := everydayBrowser
	everydayBrowser = func(link string) int { elsewhere = append(elsewhere, link); return 0 }
	t.Cleanup(func() { everydayBrowser = was })

	c, a := browserController(t, exitIn("US", "203.0.113.1"))
	port, err := c.ensureRelayRunning(core.LoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("BROWSER", "")
	t.Setenv(gatewayPortEnv, "")
	t.Setenv("TZ", "America/New_York")
	program := filepath.Join(core.BinDir(), "furci-core")
	if runtime.GOOS == "windows" {
		program = filepath.Join(core.BinDir(), "furci.exe")
	}
	openLinksHere(port)
	if got := os.Getenv("BROWSER"); got != "" {
		t.Errorf("$BROWSER is %q although there is no such program", got)
	}
	if err := errors.Join(os.MkdirAll(core.BinDir(), 0o755), os.WriteFile(program, nil, 0o755)); err != nil {
		t.Fatal(err)
	}
	for range 2 { // again in a terminal that a protected Claude has opened
		openLinksHere(port)
		if got := os.Getenv("BROWSER"); got != filepath.ToSlash(program) || os.Getenv(gatewayPortEnv) != strconv.Itoa(port) {
			t.Fatalf("$BROWSER is %q, for port %s", got, os.Getenv(gatewayPortEnv))
		}
		t.Setenv(gatewayPortEnv, "1")
	}
	t.Setenv(gatewayPortEnv, strconv.Itoa(port))

	for _, link := range []string{signIn, `"` + signIn + `"`} {
		if code := c.OpenLink(link); code != 0 {
			t.Fatalf("OpenLink(%s) = %d", link, code)
		}
		args := a.starts[len(a.starts)-1]
		if args[len(args)-2] != signIn || args[len(args)-1] != "TZ=America/New_York" || !slices.Contains(args, "--proxy-server="+core.ProxyURL(port, core.ProtoHTTP)) {
			t.Errorf("OpenLink(%s) started %q", link, args)
		}
	}
	if len(elsewhere) > 0 {
		t.Errorf("opened %q in the everyday browser", elsewhere)
	}

	started := len(a.starts)
	for _, link := range []string{"https://github.com/login/device", "http://localhost:3000", "https://claude.ai.example.com/login"} {
		if code := c.OpenLink(link); code != 0 || elsewhere[len(elsewhere)-1] != link {
			t.Errorf("OpenLink(%s) = %d, opened %q", link, code, elsewhere)
		}
	}
	if len(a.starts) != started {
		t.Errorf("a page that is not Claude's went to the protected browser: %q", a.starts[started:])
	}

	n := len(elsewhere)
	c.stopRelay() // that Claude has ended
	if code := c.OpenLink(signIn); code == 0 || len(a.starts) != started || len(elsewhere) != n {
		t.Errorf("without the gateway: %d, started %d, elsewhere %q", code, len(a.starts)-started, elsewhere[n:])
	}
	a.browser = Browser{}
	if code := c.OpenLink(signIn); code != 0 || elsewhere[len(elsewhere)-1] != signIn {
		t.Errorf("without a browser for it: %d, opened %q", code, elsewhere[n:])
	}

	t.Setenv("BROWSER", "/usr/bin/lynx")
	openLinksHere(port)
	if got := os.Getenv("BROWSER"); got != "/usr/bin/lynx" {
		t.Errorf("the user's own $BROWSER became %q", got)
	}
}

// Only the Claude in a terminal opens its sign-in page itself, and has to be told how, and which gateway.
func TestTerminalClaudeOpensLinksHere(t *testing.T) {
	origProbe := cliProbeExitFn
	cliProbeExitFn = func(context.Context, int) core.ExitInfo { return exitIn("US", "203.0.113.1") }
	t.Cleanup(func() { cliProbeExitFn = origProbe })
	setupHome(t, true)
	for _, name := range []string{"furci-core", "furci.exe"} {
		if err := errors.Join(os.MkdirAll(core.BinDir(), 0o755), os.WriteFile(filepath.Join(core.BinDir(), name), nil, 0o755)); err != nil {
			t.Fatal(err)
		}
	}
	c := testController()
	for _, editor := range []bool{true, false} {
		t.Setenv("BROWSER", "")
		t.Setenv(gatewayPortEnv, "")
		adapter := &execTestAdapter{during: func(port int) {
			told := os.Getenv("BROWSER") != "" && os.Getenv(gatewayPortEnv) == strconv.Itoa(port)
			if told == editor {
				t.Errorf("in an editor: %v, $BROWSER is %q for the gateway on port %q, not %d", editor, os.Getenv("BROWSER"), os.Getenv(gatewayPortEnv), port)
			}
		}}
		c.adapter = adapter
		if code := c.runProtectedBinaryWithMode("/usr/local/bin/claude", nil, false, editor); code != 0 || adapter.runs != 1 {
			t.Fatalf("Claude ran %d times, exit code %d", adapter.runs, code)
		}
	}
}

func TestCalledAsBrowser(t *testing.T) {
	t.Setenv(gatewayPortEnv, "")
	for arg, want := range map[string]bool{"https://claude.ai": true, `"https://claude.ai/a?b"`: true, "--tray-only": false, "report.html": false} {
		if got := CalledAsBrowser(arg); got != want {
			t.Errorf("CalledAsBrowser(%s) = %v", arg, got)
		}
	}
	t.Setenv(gatewayPortEnv, "17890") // by Claude Code
	if !CalledAsBrowser("report.html") || CalledAsBrowser("--tray-only") {
		t.Error("a file to show is not told from a switch")
	}
}

// The profile keeps what the browser has stored there, and has the settings without a switch.
func TestBrowserSettings(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "a", "chrome")
	read := func() map[string]any {
		data, err := os.ReadFile(filepath.Join(dir, "Local State"))
		if err != nil {
			t.Fatal(err)
		}
		var state map[string]any
		if err := json.Unmarshal(data, &state); err != nil {
			t.Fatal(err)
		}
		return state
	}
	if err := writeBrowserSettings(dir); err != nil {
		t.Fatal(err)
	}
	if doh := read()["dns_over_https"].(map[string]any); doh["mode"] != "off" {
		t.Errorf("a new profile: %v", doh)
	}

	stored := `{"os_crypt":{"encrypted_key":"abc"},"dns_over_https":{"mode":"automatic","templates":""},"id":12345678901234567890}`
	if err := os.WriteFile(filepath.Join(dir, "Local State"), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeBrowserSettings(dir); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "Local State"))
	for _, want := range []string{`"encrypted_key":"abc"`, `"mode":"off"`, `"templates":""`, `"id":12345678901234567890`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("%s is not in %s", want, data)
		}
	}
}

func TestFindBrowser(t *testing.T) {
	setupHome(t, true)
	programs, ofUser := t.TempDir(), t.TempDir()
	install := func(dir, exe string) string {
		t.Helper()
		path := filepath.Join(dir, filepath.FromSlash(exe))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o755); err != nil {
			t.Fatal(err)
		}
		return path
	}
	policies := map[string]bool{}
	find := func() Browser {
		return findBrowser(func(k knownBrowser) string { return installedAt(k.exe, programs, "", ofUser) },
			func(k knownBrowser) bool { return policies[k.id] })
	}

	if got := find(); got != (Browser{}) {
		t.Errorf("without any: %+v", got)
	}
	edge := Browser{"edge", "Edge", install(programs, "Microsoft/Edge/Application/msedge.exe")}
	if got := find(); got != edge {
		t.Errorf("with Edge: %+v", got)
	}
	chrome := Browser{"chrome", "Chrome", install(ofUser, "Google/Chrome/Application/chrome.exe")}
	if got := find(); got != chrome {
		t.Errorf("with Edge and Chrome: %+v", got)
	}
	if err := os.MkdirAll(edge.dataDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := find(); got != edge {
		t.Errorf("signed in with Edge before: %+v", got)
	}
	policies["edge"] = true
	if got := find(); got != chrome {
		t.Errorf("Edge's proxy is set by a policy: %+v", got)
	}
	policies["chrome"] = true
	if got := find(); got.Path != "" || got.Name == "" {
		t.Errorf("both proxies are set by policies: %+v", got)
	}
}

// 还原并卸载 ends the protected browser, whatever it asks, and leaves nothing of its profile.
func TestUninstallRemovesBrowser(t *testing.T) {
	c, a := browserController(t, exitIn("US", "203.0.113.1"))
	a.wontQuit = true
	if _, err := c.OpenBrowser(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	if !c.BrowserRunning() {
		t.Error("the browser is not seen to be running")
	}
	if err := c.UninstallAll(); err != nil {
		t.Fatal(err)
	}
	if a.forced != 1 || c.BrowserRunning() {
		t.Errorf("ended by force %d times, still running: %v", a.forced, c.BrowserRunning())
	}
	if _, err := os.Stat(core.HomeDir()); !os.IsNotExist(err) {
		t.Errorf("Furci's directory is still there: %v", err)
	}
}

func TestBrowserDataDirCanonicalizesSymlinks(t *testing.T) {
	realBase := t.TempDir()
	realHome := filepath.Join(realBase, "real-home")
	if err := os.MkdirAll(realHome, 0o700); err != nil {
		t.Fatal(err)
	}
	linkHome := filepath.Join(t.TempDir(), "link-home")
	if err := os.Symlink(realHome, linkHome); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	t.Setenv("FURCI_HOME", linkHome)
	wantRoot, err := filepath.EvalSymlinks(realHome)
	if err != nil {
		t.Fatal(err)
	}
	wantDir := filepath.Join(wantRoot, "browser", "chrome")
	if got := (Browser{ID: "chrome"}).dataDir(); got != wantDir {
		t.Fatalf("dataDir() = %q, want canonical %q", got, wantDir)
	}
	// Ensure canonicalBrowserPath did not eagerly create browser/chrome before launch.
	if _, err := os.Stat(wantDir); !os.IsNotExist(err) {
		t.Fatalf("dataDir() should not create %q before launch: %v", wantDir, err)
	}
}
