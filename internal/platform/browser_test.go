package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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
	startErr       error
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
	if a.startErr != nil {
		return a.startErr
	}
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
		if sep := args[len(args)-3]; sep != "--" {
			t.Errorf("expected -- separator before URL, got %q in %q", sep, args)
		}

		for _, link := range []string{"https://claude.com/cai/oauth/authorize?code=true&state=a", DuetWebURL} {
			if _, err := c.OpenBrowser(t.Context(), link); err != nil {
				t.Fatal(err)
			}
			again := a.starts[len(a.starts)-1]
			if again[len(again)-3] != "--" || again[len(again)-2] != link || !slices.Contains(again, "--proxy-server="+core.ProxyURL(c.relay.Port(), core.ProtoHTTP)) {
				t.Errorf("handed over %q, not -- %s", again, link)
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

func TestOpenLinkRejectsUnavailableGateway(t *testing.T) {
	was, oldBrowser := inSandbox, everydayBrowser
	t.Cleanup(func() { inSandbox, everydayBrowser = was, oldBrowser })
	inSandbox = false
	everydayBrowser = func(string) int {
		t.Fatal("sign-in must never use the everyday browser")
		return 1
	}
	c, a := browserController(t, exitIn("US", "203.0.113.1"))
	check := func(port int) {
		t.Helper()
		t.Setenv(gatewayPortEnv, strconv.Itoa(port))
		if code := c.OpenLink("https://claude.ai/login"); code == 0 || len(a.starts) != 0 {
			t.Fatalf("unexpected browser launch: code=%d, starts=%d", code, len(a.starts))
		}
	}
	// A different listener may have taken over the closed gateway's port.
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodHead || req.URL.RequestURI() != "/" || req.ContentLength != 0 || req.Header.Get("X-Furci-Open-Token") != "" {
			t.Error("the availability check must not send the sign-in link or token")
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	check(other.Listener.Addr().(*net.TCPAddr).Port)

	relay := core.NewLocalGatewayRelay(nil, nil)
	port, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()
	check(port) // a relay that does not open links
	port, err = c.ensureRelayRunning(core.LoadConfig())
	if err != nil {
		t.Fatal(err)
	}
	c.relay.SetSoftBlocked(true, "test")
	check(port)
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

	for _, link := range []string{signIn, `"` + signIn + `"`, `  "` + signIn + `"  `} {
		if code := c.OpenLink(link); code != 0 {
			t.Fatalf("OpenLink(%s) = %d", link, code)
		}
		args := a.starts[len(a.starts)-1]
		if args[len(args)-3] != "--" || args[len(args)-2] != signIn || args[len(args)-1] != "TZ=America/New_York" || !slices.Contains(args, "--proxy-server="+core.ProxyURL(port, core.ProtoHTTP)) {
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

	// Non-HTTP(S) schemes, local paths, UNC paths, flags, control chars, and insecure Claude links must be rejected.
	n := len(elsewhere)
	for _, bad := range []string{
		"file:///etc/passwd",
		"smb://attacker.example/share/payload",
		`\\attacker.example\share\payload.exe`,
		"/Applications/Calculator.app",
		"/tmp/run.command",
		"report.html",
		"javascript:alert(1)",
		"ssh://user@host.example",
		"-a",
		`"--tray-only"`,
		"https://example.com/path\r\nInjected: 1",
		"https://example.com/path\x00tail",
		"https://example.com/with space",
		"http://claude.ai/login",
		"https://user:pass@claude.ai/login",
	} {
		if code := c.OpenLink(bad); code == 0 || len(a.starts) != started || len(elsewhere) != n {
			t.Errorf("OpenLink(%q) should fail closed: code=%d starts=%d elsewhere=%q", bad, code, len(a.starts)-started, elsewhere[n:])
		}
	}

	// StartBrowser error on a Claude sign-in link must fail closed without falling back to everydayBrowser.
	a.startErr = errors.New("launch failed")
	if code := c.OpenLink(signIn); code == 0 || len(a.starts) != started || len(elsewhere) != n {
		t.Errorf("on StartBrowser error: code=%d, started=%d, elsewhere=%q", code, len(a.starts)-started, elsewhere[n:])
	}
	a.startErr = nil

	c.stopRelay() // that Claude has ended
	if code := c.OpenLink(signIn); code == 0 || len(a.starts) != started || len(elsewhere) != n {
		t.Errorf("without the gateway: %d, started %d, elsewhere %q", code, len(a.starts)-started, elsewhere[n:])
	}
	// Missing protected browser must also fail closed for Claude sign-in links (never fall back to everydayBrowser).
	a.browser = Browser{}
	if code := c.OpenLink(signIn); code == 0 || len(a.starts) != started || len(elsewhere) != n {
		t.Errorf("without a browser for Claude sign-in must fail closed: code=%d, started=%d, elsewhere=%q", code, len(a.starts)-started, elsewhere[n:])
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
	for arg, want := range map[string]bool{
		"https://claude.ai":           true,
		`"https://claude.ai/a?b"`:     true,
		`  "https://claude.ai/a?b"  `: true,
		"--tray-only":                 false,
		`"--tray-only"`:               false,
		`  "--tray-only"  `:           false,
		"--url=https://claude.ai":     false,
		`"--url=https://claude.ai"`:   false,
		` " -a https://claude.ai " `:  false,
		"":                            false,
		`""`:                          false,
		"   ":                         false,
		"report.html":                 false,
	} {
		if got := CalledAsBrowser(arg); got != want {
			t.Errorf("CalledAsBrowser(%q) = %v, want %v", arg, got, want)
		}
	}
	t.Setenv(gatewayPortEnv, "17890") // by Claude Code
	for arg, want := range map[string]bool{
		"report.html":                 true, // routed to OpenLink so non-HTTP(S) is rejected cleanly instead of launching GUI
		"https://claude.ai":           true,
		`  "https://claude.ai"  `:     true,
		"--tray-only":                 false,
		`"--tray-only"`:               false,
		`  " --silent "  `:            false,
		"--flag=https://evil.local":   false,
		`"--flag=https://evil.local"`: false,
		"":                            false,
		`""`:                          false,
		"   ":                         false,
	} {
		if got := CalledAsBrowser(arg); got != want {
			t.Errorf("with %s set, CalledAsBrowser(%q) = %v, want %v", gatewayPortEnv, arg, got, want)
		}
	}
}

func TestValidateExternalHTTPURLAndOpenAsUsual(t *testing.T) {
	for _, valid := range []string{
		"https://claude.ai",
		"https://claude.com/cai/oauth/authorize?code=true&state=a",
		"http://localhost:3000/callback",
		"http://[::1]:8080/ok",
		"HTTPS://EXAMPLE.COM/path?x=1#frag",
	} {
		got, err := validateExternalHTTPURL(valid)
		if err != nil || got != valid {
			t.Errorf("validateExternalHTTPURL(%q) = %q, %v; want valid", valid, got, err)
		}
	}
	for _, invalid := range []string{
		"",
		"-a",
		"--proxy-server=http://127.0.0.1:8080",
		"file:///etc/passwd",
		"smb://attacker/share",
		`\\attacker\share\evil.exe`,
		"/Applications/Calculator.app",
		"evil.command",
		"report.html",
		"javascript:alert(1)",
		"ms-msdt:id",
		"http:///nohost",
		"http://:8080/empty-host",
		"https://example.com/a b",
		"https://example.com/a\r\nb",
		"https://example.com/a\x00b",
		`"https://example.com"`,
		`https://example.com\evil`,
	} {
		if got, err := validateExternalHTTPURL(invalid); err == nil {
			t.Errorf("validateExternalHTTPURL(%q) unexpectedly succeeded: %q", invalid, got)
		}
	}

	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		origExec := browserExecCommand
		t.Cleanup(func() { browserExecCommand = origExec })
		var calledName string
		var calledArgs []string
		browserExecCommand = func(name string, arg ...string) *exec.Cmd {
			calledName = name
			calledArgs = append([]string(nil), arg...)
			if runtime.GOOS == "darwin" {
				return exec.Command("/usr/bin/true")
			}
			return exec.Command("cmd.exe", "/c", "exit", "0")
		}

		for _, bad := range []string{"file:///etc/passwd", "smb://evil/share", `\\evil\share\x.exe`, "/Applications/Calculator.app", "evil.command", "-a"} {
			calledName, calledArgs = "", nil
			if code := openAsUsual(bad); code == 0 {
				t.Errorf("openAsUsual(%q) = 0, want non-zero", bad)
			}
			if calledName != "" {
				t.Errorf("openAsUsual(%q) invoked %q %q before rejecting", bad, calledName, calledArgs)
			}
		}

		const okURL = "https://github.com/login/device"
		calledName, calledArgs = "", nil
		if code := openAsUsual(okURL); code != 0 {
			t.Fatalf("openAsUsual(%q) = %d, want 0", okURL, code)
		}
		if runtime.GOOS == "darwin" {
			if calledName != "/usr/bin/open" || !slices.Equal(calledArgs, []string{"--", okURL}) {
				t.Errorf("darwin openAsUsual invoked %q %q, want /usr/bin/open [-- %s]", calledName, calledArgs, okURL)
			}
		}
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
