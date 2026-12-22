package platform

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"furci/internal/core"
)

// browserTestAdapter has a browser that is started, handed pages and quit without there being one.
type browserTestAdapter struct {
	gatewayTestAdapter
	browser   Browser
	pid       int
	cmdline   string
	wontQuit  bool // for longer than it is waited for
	starts    [][]string
	quits     int
	forced    int
	stillborn bool // it does not come up
}

func (a *browserTestAdapter) FindBrowser() Browser { return a.browser }

func (a *browserTestAdapter) RunningBrowser(dataDir string) (int, string) {
	if a.pid == 0 || !strings.Contains(a.cmdline, "--user-data-dir="+dataDir) {
		return 0, ""
	}
	return a.pid, a.cmdline
}

func (a *browserTestAdapter) StartBrowser(_ Browser, args []string, tz string) error {
	a.starts = append(a.starts, append(slices.Clone(args), "TZ="+tz))
	if a.pid == 0 && !a.stillborn {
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

	t.Run("opens claude.ai, then a link in the same window", func(t *testing.T) {
		c, a := browserController(t, us)
		name, err := c.OpenBrowser(t.Context(), "")
		if err != nil || name != "Chrome" || len(a.starts) != 1 {
			t.Fatalf("OpenBrowser = %q, %v; started %v", name, err, a.starts)
		}
		args := a.starts[0]
		dir := filepath.Join(core.HomeDir(), "browser", "chrome")
		for _, want := range []string{
			"--user-data-dir=" + dir, "--proxy-server=" + core.ProxyURL(c.relay.Port(), core.ProtoHTTP),
			"--proxy-bypass-list=localhost;127.0.0.1;[::1]", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
			"--disable-quic", "--disable-extensions", "TZ=America/New_York",
		} {
			if !slices.Contains(args, want) {
				t.Errorf("started without %s: %q", want, args)
			}
		}
		if page := args[len(args)-2]; page != "https://claude.ai" {
			t.Errorf("opened %s", page)
		}

		const link = "https://claude.com/cai/oauth/authorize?code=true&state=a"
		if _, err := c.OpenBrowser(t.Context(), link); err != nil {
			t.Fatal(err)
		}
		if again := a.starts[1]; again[len(again)-2] != link || !slices.Contains(again, "--proxy-server="+core.ProxyURL(c.relay.Port(), core.ProtoHTTP)) {
			t.Errorf("handed over %q", again)
		}
		if a.quits != 0 {
			t.Error("the browser was quit for no reason")
		}
	})

	t.Run("a browser on the gateway's former port starts anew", func(t *testing.T) {
		c, a := browserController(t, us)
		dir := filepath.Join(core.HomeDir(), "browser", "chrome")
		a.pid, a.cmdline = 7, "chrome --user-data-dir="+dir+" --proxy-server=http://127.0.0.1:1 https://claude.ai"
		if _, err := c.OpenBrowser(t.Context(), ""); err != nil {
			t.Fatal(err)
		}
		if a.quits != 1 || len(a.starts) != 1 || !slices.Contains(a.starts[0], "--restore-last-session") {
			t.Errorf("quit %d times, started %q", a.quits, a.starts)
		}

		c, a = browserController(t, us)
		dir = filepath.Join(core.HomeDir(), "browser", "chrome")
		a.pid, a.cmdline, a.wontQuit = 7, "chrome --user-data-dir="+dir+" --proxy-server=http://127.0.0.1:1", true
		if _, err := c.OpenBrowser(t.Context(), ""); err == nil || !strings.Contains(err.Error(), "请先关闭它") || len(a.starts) != 0 {
			t.Errorf("one that asks before it closes: %v, started %q", err, a.starts)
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
