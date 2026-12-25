package platform

import (
	"context"
	"os"
	"testing"
	"time"

	"furci/internal/core"
)

type autoStartTestAdapter struct {
	stubAdapter
	switchedOff bool
	installs    int
}

func (a *autoStartTestAdapter) AutoStartSwitchedOff() bool { return a.switchedOff }
func (a *autoStartTestAdapter) SetAutoStart(enable bool, _ string) error {
	if enable {
		a.installs++
	}
	return nil
}

// Review 11: each start of Furci switched its autostart back on, though the user had switched it
// off in Task Manager.
func TestV153_AutoStartSwitchedOffStaysOff(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	for _, tc := range []struct {
		name                string
		want, off, wantLeft bool
		installs            int
	}{
		{"on", true, false, true, 1},
		{"switched off in Task Manager", true, true, false, 0},
		{"off in Furci", false, false, false, 0},
	} {
		cfg := core.DefaultConfig()
		cfg.AutoStart = tc.want
		if err := core.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		a := &autoStartTestAdapter{switchedOff: tc.off}
		got := (&Controller{adapter: a, selfExe: "furci"}).keepAutoStart(core.LoadConfig())
		if saved := core.LoadConfig().AutoStart; got.AutoStart != tc.wantLeft || saved != tc.wantLeft || a.installs != tc.installs {
			t.Errorf("%s: autostart is %v, saved as %v, and was installed %d times; want %v and %d", tc.name, got.AutoStart, saved, a.installs, tc.wantLeft, tc.installs)
		}
	}
}

type scriptCLITestAdapter struct {
	stubAdapter
	cli string
}

func (a scriptCLITestAdapter) FindRealClaudeCLI(string) string { return a.cli }
func (scriptCLITestAdapter) IsKernelWFPActive() bool           { return true }

// Review 10: with the kernel filters up, the self-test vouched for the terminal's claude too, even
// if that was npm's script, which runs in node.exe and is not covered by them.
func TestV153_SelfTestDoesNotVouchForScriptCLI(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	for _, tc := range []struct {
		cli     string
		covered bool
	}{
		{`C:\Users\u\AppData\Roaming\npm\claude.cmd`, false},
		{`C:\Users\u\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe`, true},
		{"", true}, // there is only the desktop app
	} {
		cfg := core.DefaultConfig()
		cfg.ChannelMode = core.ChannelUpstream // without a node, the test ends after the kernel checks
		if err := core.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		res := (&Controller{adapter: scriptCLITestAdapter{cli: tc.cli}, selfExe: "furci"}).RunSelfTest(t.Context())
		if res.DirectVerified != tc.covered || res.IPv6Verified != tc.covered {
			t.Errorf("claude at %q: verified is %v and %v, want %v; %s", tc.cli, res.DirectVerified, res.IPv6Verified, tc.covered, res.DirectDetail)
		}
		if !tc.covered && (res.DirectDetail != scriptCLINote || res.IPv6Detail != scriptCLINote) {
			t.Errorf("the self-test does not say why: %q, %q", res.DirectDetail, res.IPv6Detail)
		}
	}
}

// Review 13: a terminal's Claude started within a minute of the last check of the exit skipped its
// own, though the user had gone over to another local proxy meanwhile, with another exit.
func TestV153_AnotherLocalProxyIsCheckedAnew(t *testing.T) {
	cfg, _ := setupHome(t, true)
	cfg.AutoPort, cfg.CustomPort = true, 0
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	cfg = core.LoadConfig()
	site := startEchoTarget(t)
	echoTarget := "echo.example:443"
	us, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{echoTarget: site})
	hk, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{echoTarget: site})
	system := func(port int) []OSProxyCandidate {
		return []OSProxyCandidate{{Host: "127.0.0.1", Port: port, Scheme: "http"}}
	}
	exit := core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", Protocol: core.ProtoHTTP}

	checks := 0
	origProbe := cliProbeExitFn
	cliProbeExitFn = func(context.Context, int) core.ExitInfo {
		checks++
		return exit
	}
	t.Cleanup(func() { cliProbeExitFn = origProbe })
	// terminal starts Claude as a new process would, which knows nothing yet.
	terminal := func(proxy int) (checked bool) {
		t.Helper()
		before := checks
		c := testController()
		c.adapter = &gatewayTestAdapter{sysProxies: system(proxy)}
		if code := c.runProtectedBinary("/usr/local/bin/claude", nil, false); code != 0 {
			t.Fatalf("Claude was not started: exit code %d", code)
		}
		return checks > before
	}
	expect := func(what string, got, want bool) {
		t.Helper()
		if got != want {
			t.Errorf("%s: checked the exit: %v, want %v", what, got, want)
		}
	}

	expect("first start", terminal(us), true)
	expect("again", terminal(us), false)
	expect("through another proxy", terminal(hk), true)
	expect("again", terminal(hk), false)

	// The same with the app running, whose gateway keeps its port.
	core.ClearVerifiedExit()
	adapter := &gatewayTestAdapter{sysProxies: system(us)}
	app := testController()
	app.adapter = adapter
	app.probeExitFn = func(_ context.Context, port int) core.ExitInfo {
		conn, code, err := dialHTTPConnect(port, echoTarget)
		if err != nil || code != 200 {
			t.Errorf("dialHTTPConnect(%d, %s): code=%d err=%v", port, echoTarget, code, err)
			return core.ExitInfo{}
		}
		conn.Close()
		return exit
	}
	port, err := app.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Shutdown()
	core.SaveRelayState(core.RelayState{Port: port, PID: os.Getppid(), UpstreamKey: localGatewayRelayKey})
	check := func() {
		t.Helper()
		if err := core.SaveVerifiedExit(cfg, port, app.probeExit(t.Context(), port)); err != nil {
			t.Fatal(err)
		}
	}
	appKnows := func() bool {
		_, ok := app.loadFreshExit(cfg, port, detectedLocalProxy{}, time.Minute)
		return ok
	}

	check()
	expect("the app checked", terminal(us), false)
	if !appKnows() {
		t.Error("the app does not trust its own check")
	}
	adapter.mu.Lock()
	adapter.sysProxies = system(hk)
	adapter.mu.Unlock()
	app.forgetLocalProxies()
	if appKnows() {
		t.Error("the app trusts its check of another proxy")
	}
	expect("the app checked another proxy", terminal(hk), true)
	check()
	expect("the app checked this proxy", terminal(hk), false)
}
