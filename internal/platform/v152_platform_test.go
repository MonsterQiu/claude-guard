package platform

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"furci/internal/core"
)

// setupHome gives the test a ~/.furci of its own, a local proxy as the only one on this machine,
// and cfg saved to use it. It returns the proxy's port.
func setupHome(t *testing.T, enabled bool) (core.Config, int) {
	t.Helper()
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	origPorts := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	core.InvalidateProxyProtocolCache()
	t.Cleanup(func() {
		core.CommonProxyPorts = origPorts
		core.InvalidateProxyProtocolCache()
	})
	port, _ := startMockHTTPConnectProxy(t)
	cfg := core.DefaultConfig()
	cfg.Enabled = enabled
	cfg.ChannelMode, cfg.AutoPort, cfg.CustomPort = core.ChannelLocal, false, port
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	return core.LoadConfig(), port
}

func testController() *Controller {
	exit := core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", Protocol: core.ProtoHTTP}
	return &Controller{
		adapter:        &gatewayTestAdapter{},
		selfExe:        "furci",
		profileRelays:  make(map[string]*core.RelayServer),
		probeExitFn:    func(context.Context, int) core.ExitInfo { return exit },
		countryProbeFn: func(context.Context, int) core.ExitInfo { return exit },
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US"}
		},
	}
}

// Review 4: `furci on` in a terminal while the app runs started a relay of its own, recorded it in
// relay.json and took it away again as it exited. New terminals then no longer found the app's.
func TestV152_TerminalCommandUsesTheAppsRelay(t *testing.T) {
	cfg, _ := setupHome(t, true)
	app := core.NewLocalGatewayRelay(nil, nil)
	appPort, err := app.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Stop()
	// The app is another process than the command, but one that is alive.
	recorded := core.RelayState{Port: appPort, PID: os.Getppid(), UpstreamKey: localGatewayRelayKey}
	core.SaveRelayState(recorded)

	cmd := testController()
	cmd.shortLived = true
	defer cmd.Shutdown()
	snap, err := cmd.Enable(context.Background(), 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := core.LoadRelayState(); st != recorded {
		t.Fatalf("relay.json is %+v after `furci on`, want the app's %+v", st, recorded)
	}
	if cmd.relay != nil || cmd.watchdogRun || snap.ProxyPort != appPort {
		t.Fatalf("`furci on` has a relay of its own: %v, a watchdog: %v, and reports port %d instead of the app's %d",
			cmd.relay != nil, cmd.watchdogRun, snap.ProxyPort, appPort)
	}
	cmd.Shutdown()
	if st, _ := core.LoadRelayState(); st != recorded {
		t.Fatalf("the command took the app's relay.json away, leaving %+v", st)
	}

	// Without the app the command does start a relay, but no one else may count on it.
	core.ClearRelayState()
	alone := testController()
	alone.shortLived = true
	defer alone.Shutdown()
	if _, err := alone.ensureRelayRunning(cfg); err != nil {
		t.Fatal(err)
	}
	if st, ok := core.LoadRelayState(); alone.relay == nil || ok {
		t.Fatalf("own relay %v, relay.json %+v; want one, but not on record", alone.relay != nil, st)
	}
}

// Review 4: the app keeps relay.json right, and takes up what a command changed in the config.
func TestV152_AppFollowsTerminalCommands(t *testing.T) {
	cfg, _ := setupHome(t, false)
	app := testController()
	defer app.Shutdown()
	port, err := app.ensureRelayRunning(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	want := core.RelayState{Port: port, PID: os.Getpid(), UpstreamKey: localGatewayRelayKey}

	core.SaveRelayState(core.RelayState{Port: port + 1, PID: 1, UpstreamKey: localGatewayRelayKey})
	app.followConfig(ctx)
	if st, _ := core.LoadRelayState(); st != want {
		t.Fatalf("replaced relay.json: got %+v, want it put right to %+v", st, want)
	}
	core.ClearRelayState()
	app.followConfig(ctx)
	if st, _ := core.LoadRelayState(); st != want {
		t.Fatalf("lost relay.json: got %+v, want %+v", st, want)
	}

	pushed := make(chan core.StatusSnapshot, 8)
	app.SetOnUpdate(func(s core.StatusSnapshot) { pushed <- s })
	guarding := func() bool {
		app.mu.RLock()
		defer app.mu.RUnlock()
		return app.watchdogRun
	}
	for _, on := range []bool{true, false} { // `furci on`, then `furci off`
		cfg.Enabled = on
		if err := core.SaveConfig(cfg); err != nil {
			t.Fatal(err)
		}
		app.followConfig(ctx)
		if guarding() != on {
			t.Fatalf("protection switched to %v in a terminal, but the app's watchdog runs: %v", on, guarding())
		}
		if s := <-pushed; s.Enabled != on {
			t.Fatalf("the window shows protection %v, want %v", s.Enabled, on)
		}
	}
	app.followConfig(ctx)
	if len(pushed) != 0 {
		t.Fatal("the app refreshed though nothing changed")
	}

	// `furci import-token`, or --proxy: another node.
	cfg.ChannelMode = core.ChannelUpstream
	cfg.Upstream = core.UpstreamConfig{Protocol: core.UpstreamProtoHTTP, Host: "203.0.113.10", Port: 10002, DialMode: core.DialDirect}
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	app.followConfig(ctx)
	key := core.LoadConfig().Upstream.Key()
	if st, _ := core.LoadRelayState(); app.relay.BackendMode() != core.BackendUpstream || app.relay.UpstreamKey() != key || st.UpstreamKey != key || st.Port != port {
		t.Fatalf("the app's relay did not follow to the new node: mode %v, relay.json %+v", app.relay.BackendMode(), st)
	}

	// A config that cannot be read for a moment is no reason to do anything, least of all to turn
	// protection off or go back to the local proxy.
	if err := os.Remove(core.ConfigPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(core.ConfigPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	app.followConfig(ctx)
	if app.relay.BackendMode() != core.BackendUpstream || app.relay.UpstreamKey() != key {
		t.Fatal("the app followed a config it could not read")
	}

	// "还原并卸载" in a terminal: nothing of ~/.furci may come back.
	if err := os.RemoveAll(core.HomeDir()); err != nil {
		t.Fatal(err)
	}
	app.followConfig(ctx)
	if _, err := os.Stat(core.HomeDir()); !os.IsNotExist(err) {
		t.Fatalf("following the config brought %s back", core.HomeDir())
	}
}

// An app that was killed leaves relay.json behind. Its port may since belong to the relay of a
// Claude in a terminal, which others must not use, as it ends with that Claude.
func TestV152_RelayOfADeadAppIsNotUsed(t *testing.T) {
	cfg, proxyPort := setupHome(t, true)
	other := core.NewLocalGatewayRelay(nil, nil)
	otherPort, err := other.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Stop()
	c := testController()
	resolve := func(pid int) int {
		core.SaveRelayState(core.RelayState{Port: otherPort, PID: pid, UpstreamKey: localGatewayRelayKey})
		port, _ := c.resolveActiveChannelPort(cfg)
		return port
	}
	child := startTestProcess(t)
	if got := resolve(child.Process.Pid); got != otherPort {
		t.Fatalf("the running app's relay is not used: port %d, want %d", got, otherPort)
	}
	endTestProcess(child)
	if got := resolve(child.Process.Pid); got != proxyPort {
		t.Fatalf("a dead app's relay is used: port %d, want the local proxy %d", got, proxyPort)
	}
}

// TestHelperProcess is no test: startTestProcess runs it as a process of its own.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("FURCI_TEST_PROCESS") == "" {
		t.Skip("only for startTestProcess")
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func startTestProcess(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$")
	cmd.Env = append(os.Environ(), "FURCI_TEST_PROCESS=1")
	if _, err := cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { endTestProcess(cmd) })
	return cmd
}

func endTestProcess(cmd *exec.Cmd) {
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
}

// Review 5: the app knows the Claudes in terminals and editors that go online through it.
func TestV152_ClaudeSessionsAreKnownWhileTheyRun(t *testing.T) {
	setupHome(t, true)
	note := func(pid int, kind string, since time.Time) {
		t.Helper()
		if err := os.MkdirAll(sessionsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		data := `{"kind":"` + kind + `","since":"` + since.Format(time.RFC3339Nano) + `"}`
		if err := os.WriteFile(sessionPath(pid), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	count := func(wantTerminals, wantEditors int) {
		t.Helper()
		if terminals, editors := (&Controller{}).ClaudeSessions(); terminals != wantTerminals || editors != wantEditors {
			t.Fatalf("ClaudeSessions() = %d, %d, want %d, %d", terminals, editors, wantTerminals, wantEditors)
		}
	}
	count(0, 0)

	terminal, editor := startTestProcess(t), startTestProcess(t)
	note(terminal.Process.Pid, terminalSession, time.Now())
	note(editor.Process.Pid, editorSession, time.Now())
	unrelated := filepath.Join(sessionsDir(), ".furci-tmp-123")
	if err := os.WriteFile(unrelated, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	count(1, 1)

	endTestProcess(terminal)
	count(0, 1)
	if _, err := os.Stat(sessionPath(terminal.Process.Pid)); !os.IsNotExist(err) {
		t.Fatal("the note of a session that ended is still there")
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatal("a note another process is just writing was removed")
	}

	// A pid given to another process since.
	note(editor.Process.Pid, editorSession, time.Now().Add(-time.Hour))
	count(0, 0)
}

type sessionTestAdapter struct {
	gatewayTestAdapter
	during func() // while Claude runs
}

func (a *sessionTestAdapter) ExecProtectedClaudeCLI(string, []string, int, string, bool, bool) int {
	a.during()
	return 0
}

// Review 5: a Claude started in a terminal or an editor is noted while it runs, if it is the app
// that connects it.
func TestV152_StartingClaudeNotesTheSession(t *testing.T) {
	origProbe := cliProbeExitFn
	cliProbeExitFn = func(context.Context, int) core.ExitInfo {
		return core.ExitInfo{Reachable: true, CountryCode: "US", CountryName: "美国", Protocol: core.ProtoHTTP}
	}
	t.Cleanup(func() { cliProbeExitFn = origProbe })
	setupHome(t, true)

	var terminals, editors int
	runs := 0
	c := testController()
	c.adapter = &sessionTestAdapter{during: func() {
		runs++
		terminals, editors = c.ClaudeSessions()
	}}
	check := func(name string, editor bool, wantTerminals, wantEditors int) {
		t.Helper()
		terminals, editors = -1, -1
		before := runs
		if code := c.runProtectedBinaryWithMode("/usr/local/bin/claude", nil, false, editor); code != 0 || runs != before+1 {
			t.Fatalf("%s: exit code %d, Claude ran %d times", name, code, runs-before)
		}
		if terminals != wantTerminals || editors != wantEditors {
			t.Fatalf("%s: %d terminals and %d editors noted while Claude runs, want %d and %d", name, terminals, editors, wantTerminals, wantEditors)
		}
		if t2, e2 := c.ClaudeSessions(); t2+e2 != 0 {
			t.Fatalf("%s: the note is still there after Claude ended", name)
		}
	}
	check("without the app", false, 0, 0)

	app := core.NewLocalGatewayRelay(nil, nil)
	port, err := app.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer app.Stop()
	core.SaveRelayState(core.RelayState{Port: port, PID: os.Getppid(), UpstreamKey: localGatewayRelayKey})
	check("in a terminal", false, 1, 0)
	check("in an editor", true, 0, 1)
}

// Another local proxy may be another exit, so its region is checked at once, as for another node.
func TestV152_AnotherRouteIsCheckedAtOnce(t *testing.T) {
	now := time.Now()
	for _, mode := range []string{core.ChannelLocal, core.ChannelUpstream} {
		cfg := core.Config{ChannelMode: mode}
		due := func(sameRoute bool) bool {
			return watchdogProbeDueForState(cfg, WatchdogHealthy, false, core.RelayHealthSnapshot{}, sameRoute, now.Add(-3*time.Second), now)
		}
		if due(true) {
			t.Errorf("%s: probed again after 3 s on the same route", mode)
		}
		if !due(false) {
			t.Errorf("%s: a new route is not probed at once", mode)
		}
	}
}
