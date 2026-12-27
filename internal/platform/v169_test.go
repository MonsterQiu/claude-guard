package platform

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"furci/internal/core"
)

// The button for Claude Duet opens its app, but not to go online directly, in a region that Claude does
// not serve, or in a way that leads nowhere.
func TestV169_OpenClaudeDuet(t *testing.T) {
	const app = "/Applications/Claude Duet.app"
	proxy := []OSProxyCandidate{{Host: "127.0.0.1", Port: 7890, Scheme: "http"}}
	answer := func(exit core.ExitInfo) core.DomainTraceResult {
		return core.DomainTraceResult{Reachable: true, StatusCode: http.StatusOK, Country: exit.CountryCode, RawIP: exit.RawIP}
	}
	us, cn := exitIn("US", "192.0.2.89"), exitIn("CN", "192.0.2.90")

	for _, tc := range []struct {
		name      string
		app       string
		off       bool // protection
		proxies   []OSProxyCandidate
		tun       bool
		running   bool
		stopped   bool
		frozen    bool // the rest of Claude
		trace     core.DomainTraceResult
		wantOpens int
		wantAsked bool
		wantErr   string // "" for none
	}{
		{name: "there is no app", proxies: proxy, trace: answer(us)},
		{name: "through the system proxy", app: app, proxies: proxy, trace: answer(us), wantOpens: 1, wantAsked: true},
		{name: "through a VPN interface", app: app, tun: true, trace: answer(us), wantOpens: 1, wantAsked: true},
		{name: "directly", app: app, trace: answer(us), wantErr: "直连"},
		{name: "in a restricted region", app: app, proxies: proxy, trace: answer(cn), wantAsked: true, wantErr: "受限"},
		{name: "the proxy refuses", app: app, proxies: proxy, trace: core.DomainTraceResult{ProxyStatusCode: 503}, wantAsked: true, wantErr: "HTTP 503"},
		{name: "no answer", app: app, proxies: proxy, wantAsked: true, wantErr: "超时或不可达"},
		{name: "protection is off", app: app, off: true, proxies: proxy, trace: answer(us), wantErr: "先开启防直连保护"},
		{name: "it runs", app: app, proxies: proxy, running: true, wantOpens: 1},
		{name: "it is stopped", app: app, proxies: proxy, running: true, stopped: true, wantErr: "正被 Furci 暂停：代理断开"},
		{name: "Claude is stopped", app: app, proxies: proxy, frozen: true, trace: answer(us), wantErr: "急停"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FURCI_HOME", t.TempDir())
			t.Setenv("FURCI_SKIP_RC", "1")
			cfg := core.DefaultConfig()
			cfg.Enabled, cfg.BlockRestrictedRegions = !tc.off, true
			if err := core.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			adapter := &duetMockAdapter{duetAppPath: tc.app, duetRunning: tc.running}
			adapter.setSysProxies(tc.proxies, tc.tun)
			asked := false
			c := &Controller{
				adapter:       adapter,
				profileRelays: map[string]*core.RelayServer{},
				probeDuetTraceFn: func(context.Context, core.LocalProxyEndpoint, string) core.DomainTraceResult {
					asked = true
					return tc.trace
				},
			}
			if tc.stopped && !c.freezeClaudeDuet(t.Context(), c.currentDuetThawGen(), "代理断开") {
				t.Fatal("not stopped")
			}
			if tc.frozen {
				c.markFrozen("test")
			}

			installed, err := c.OpenClaudeDuet(t.Context())
			if installed != (tc.app != "") {
				t.Errorf("installed = %v", installed)
			}
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("error %v, want %q", err, tc.wantErr)
			}
			if adapter.duetOpens != tc.wantOpens || asked != tc.wantAsked {
				t.Errorf("opened %d times, want %d; asked for the exit: %v, want %v", adapter.duetOpens, tc.wantOpens, asked, tc.wantAsked)
			}
			if _, thaws := adapter.duetCounts(); thaws != 0 {
				t.Error("it was resumed")
			}
		})
	}
}

// The helper of the logon task stays at the version an administrator let in, so it must not make way for
// a Furci that has updated itself. Any other does, as before.
func TestV169_LogonHelperOutlivesAnUpdate(t *testing.T) {
	const staged = `C:\ProgramData\Furci\bin\furci-wfp.exe`
	newer := WFPDesiredState{Enabled: true, BinaryVersion: "1.7.0"}
	for exe, want := range map[string]wfpDaemonAction{
		staged:                                   wfpDaemonEnforce,
		`c:\programdata\furci\BIN\furci-wfp.exe`: wfpDaemonEnforce,
		`C:\Users\a\AppData\Local\Furci\Furci.exe`: wfpDaemonExitVersionMismatch,
		"": wfpDaemonExitVersionMismatch,
	} {
		version := wfpDaemonVersion(exe, staged, "1.6.9")
		if got := decideWFPDaemonAction(true, true, newer, true, true, version); got != want {
			t.Errorf("%q: action %v, want %v", exe, got, want)
		}
	}
	// It goes by the state, not the version, in all else.
	version := wfpDaemonVersion(staged, staged, "1.6.9")
	if got := decideWFPDaemonAction(true, true, WFPDesiredState{BinaryVersion: "1.7.0"}, true, true, version); got != wfpDaemonDrop {
		t.Errorf("protection off: action %v, want %v", got, wfpDaemonDrop)
	}
	if got := decideWFPDaemonAction(true, true, WFPDesiredState{UninstallTask: true}, true, true, version); got != wfpDaemonExitUninstall {
		t.Errorf("uninstalled: action %v, want %v", got, wfpDaemonExitUninstall)
	}
	// Helpers from v1.6.6 to v1.6.8 compare versions, wherever they run. No version keeps them on.
	if got := decideWFPDaemonAction(true, true, WFPDesiredState{Enabled: true}, true, true, "1.6.6"); got != wfpDaemonEnforce {
		t.Errorf("no version: action %v, want %v", got, wfpDaemonEnforce)
	}
}

// Claude Desktop updates itself into another folder, and removes the last one.
func TestV169_FiltersFollowClaudeThroughAnUpdate(t *testing.T) {
	const cli, v1, v2 = `C:\bin\claude.exe`, `C:\AnthropicClaude\app-1.0.0\claude.exe`, `C:\AnthropicClaude\app-1.1.0\claude.exe`
	there := map[string]bool{cli: true, v1: true}
	exists := func(p string) bool { return there[p] }

	wanted := []string{cli, v1}
	present := presentWFPPaths(wanted, exists)
	if !slices.Equal(present, wanted) {
		t.Fatalf("present: %q", present)
	}
	if !(wfpMount{}).outdated(wanted, present) {
		t.Fatal("no filters are up, and that is fine")
	}
	mount := newWFPMount(wanted, present)
	if mount.outdated([]string{strings.ToUpper(v1), cli}, present) {
		t.Error("the same programs in another order")
	}

	// A program that is replaced is gone for a moment. The filter for its path has to stay.
	there[cli] = false
	if mount.outdated(wanted, presentWFPPaths(wanted, exists)) {
		t.Error("the filters go while Claude is being replaced")
	}
	there[cli] = true

	// The new version is there, and the last one is gone, but still among the paths Furci wrote down.
	delete(there, v1)
	there[v2] = true
	wanted = []string{cli, v1, v2}
	present = presentWFPPaths(wanted, exists)
	if !slices.Equal(present, []string{cli, v2}) {
		t.Fatalf("present after the update: %q", present)
	}
	if !mount.outdated(wanted, present) {
		t.Fatal("the new version is left without a filter")
	}
	mount = newWFPMount(wanted, present)
	if mount.outdated(wanted, present) {
		t.Error("the filters are put up over and over")
	}
	there[v1] = true
	if !mount.outdated(wanted, presentWFPPaths(wanted, exists)) {
		t.Error("a version that is back is left without a filter")
	}
	// An editor that is not to be protected any more loses its filter.
	if !mount.outdated([]string{v2}, []string{v2}) {
		t.Error("a program that is not wanted keeps its filter")
	}
}
