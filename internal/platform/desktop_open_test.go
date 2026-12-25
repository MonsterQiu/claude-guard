package platform

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"furci/internal/core"
)

type interactiveOpenAdapter struct {
	Adapter
	state        ClaudeDesktopRunState
	postRestart  ClaudeDesktopRunState
	launchCalls  int
	restartCalls int
	thawCalls    int
	lastTZ       string
	lastLocale   bool
}

func (a *interactiveOpenAdapter) DetectSystemProxyPort() int              { return 0 }
func (a *interactiveOpenAdapter) DetectSystemProxies() []OSProxyCandidate { return nil }
func (a *interactiveOpenAdapter) DetectLocalProxyAppName(int) string      { return "" }
func (a *interactiveOpenAdapter) IsKernelWFPActive() bool                 { return false }
func (a *interactiveOpenAdapter) DisableKernelFirewall()                  {}
func (a *interactiveOpenAdapter) FindClaudeDesktopApp() string            { return "/Applications/Claude.app" }
func (a *interactiveOpenAdapter) InspectClaudeDesktop(string, int, string) ClaudeDesktopRunState {
	return a.state
}
func (a *interactiveOpenAdapter) ThawClaudeDesktop() bool { a.thawCalls++; return true }
func (a *interactiveOpenAdapter) LaunchClaudeDesktopSafe(_ string, _ int, proxyURL, tz string, locale bool) error {
	a.launchCalls++
	a.lastTZ = tz
	a.lastLocale = locale
	if !a.state.MainRunning {
		a.state = ClaudeDesktopRunState{
			MainRunning:  true,
			SameProxy:    true,
			MainPIDs:     []int{7001},
			CurrentProxy: proxyURL,
		}
	}
	return nil
}
func (a *interactiveOpenAdapter) RestartClaudeDesktopSafe(_ string, _ int, proxyURL, tz string, locale bool) error {
	a.restartCalls++
	a.lastTZ = tz
	a.lastLocale = locale
	if a.postRestart.MainRunning {
		a.state = a.postRestart
	} else {
		a.state = ClaudeDesktopRunState{
			MainRunning:  true,
			SameProxy:    true,
			MainPIDs:     []int{7002},
			CurrentProxy: proxyURL,
		}
	}
	return nil
}

func TestOpenClaudeDesktopInteractivePromptsAndFocus(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	site := startEchoTarget(t)
	echoTarget := "echo.example:443"
	port, _ := startMockHTTPConnectProxyRewrite(t, map[string]string{echoTarget: site})
	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = port
	cfg.TimezoneMode = "America/New_York"
	cfg.LocaleAlign = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var probeHits atomic.Int32
	usExit := core.ExitInfo{
		Reachable:   true,
		RawIP:       "198.51.100.42",
		MaskedIP:    "198.51.*.*",
		CountryCode: "US",
		CountryName: "美国",
		Timezone:    "America/New_York",
		Protocol:    core.ProtoHTTP,
		Message:     "出口地区受支持",
	}

	adapter := &interactiveOpenAdapter{}
	ctrl := &Controller{
		adapter: adapter,
		probeExitFn: func(_ context.Context, port int) core.ExitInfo {
			probeHits.Add(1)
			conn, code, err := dialHTTPConnect(port, echoTarget) // a check goes through the gateway
			if err != nil || code != 200 {
				t.Errorf("dialHTTPConnect(%d, %s): code=%d err=%v", port, echoTarget, code, err)
				return core.ExitInfo{}
			}
			conn.Close()
			return usExit
		},
		domainTraceFn: func(context.Context, int, core.ProxyProtocol, string) core.DomainTraceResult {
			return core.DomainTraceResult{Reachable: true, Country: "US", RawIP: "198.51.100.42"}
		},
	}
	defer ctrl.Shutdown()

	// 1. Not running -> launches fresh without prompting.
	out, err := ctrl.OpenClaudeDesktopInteractive(context.Background(), false)
	if err != nil {
		t.Fatalf("fresh launch failed: %v", err)
	}
	if out.Action != "launched" || adapter.launchCalls != 1 || adapter.restartCalls != 0 {
		t.Fatalf("want launched (launch=1 restart=0), got %+v launch=%d restart=%d", out, adapter.launchCalls, adapter.restartCalls)
	}

	// 2. Running on same proxy + same TZ/locale -> focuses existing window without prompting.
	out, err = ctrl.OpenClaudeDesktopInteractive(context.Background(), false)
	if err != nil {
		t.Fatalf("focus existing failed: %v", err)
	}
	if out.Action != "focused" || adapter.launchCalls != 2 || adapter.restartCalls != 0 {
		t.Fatalf("want focused (launch=2 restart=0), got %+v launch=%d restart=%d", out, adapter.launchCalls, adapter.restartCalls)
	}

	// 3. Running on same proxy, but user changed virtual timezone -> prompts RestartEnvChange.
	cfg.TimezoneMode = "Asia/Tokyo"
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	out, err = ctrl.OpenClaudeDesktopInteractive(context.Background(), false)
	if err != nil {
		t.Fatalf("env-change check failed: %v", err)
	}
	if out.Action != "confirm_restart" || out.RestartReason != RestartEnvChange || adapter.restartCalls != 0 {
		t.Fatalf("want confirm_restart(env), got %+v restartCalls=%d", out, adapter.restartCalls)
	}

	// Confirming restarts immediately and reuses the fresh <30s verified exit without re-probing.
	hitsBeforeConfirm := probeHits.Load()
	out, err = ctrl.ConfirmRestartClaudeDesktop(context.Background())
	if err != nil {
		t.Fatalf("confirm env restart failed: %v", err)
	}
	if out.Action != "restarted" || adapter.restartCalls != 1 || adapter.lastTZ != "Asia/Tokyo" {
		t.Fatalf("want restarted with Asia/Tokyo, got %+v restart=%d tz=%q", out, adapter.restartCalls, adapter.lastTZ)
	}
	if probeHits.Load() != hitsBeforeConfirm {
		t.Fatalf("ConfirmRestartClaudeDesktop should reuse fresh verified exit: hits %d -> %d", hitsBeforeConfirm, probeHits.Load())
	}

	// Next click with matching TZ focuses instead of prompting again.
	out, err = ctrl.OpenClaudeDesktopInteractive(context.Background(), false)
	if err != nil || out.Action != "focused" {
		t.Fatalf("post-restart click should focus, got %+v err=%v", out, err)
	}

	// 4. Running on different proxy port -> prompts RestartProxyChange mentioning old proxy.
	adapter.state = ClaudeDesktopRunState{
		MainRunning:  true,
		SameProxy:    false,
		Unprotected:  false,
		MainPIDs:     []int{8001},
		CurrentProxy: "http://127.0.0.1:7890",
	}
	out, err = ctrl.OpenClaudeDesktopInteractive(context.Background(), false)
	if err != nil {
		t.Fatalf("proxy-change check failed: %v", err)
	}
	if out.Action != "confirm_restart" || out.RestartReason != RestartProxyChange || !strings.Contains(out.PromptMessage, "http://127.0.0.1:7890") {
		t.Fatalf("want confirm_restart(proxy) mentioning 7890, got %+v", out)
	}

	// 5. Running unprotected (bare launch) -> prompts RestartUnprotected, then ConfirmRestart restarts cleanly.
	adapter.state = ClaudeDesktopRunState{
		MainRunning: true,
		SameProxy:   false,
		Unprotected: true,
		MainPIDs:    []int{9001},
	}
	out, err = ctrl.OpenClaudeDesktopInteractive(context.Background(), false)
	if err != nil {
		t.Fatalf("unprotected check failed: %v", err)
	}
	if out.Action != "confirm_restart" || out.RestartReason != RestartUnprotected {
		t.Fatalf("want confirm_restart(unprotected), got %+v", out)
	}
	out, err = ctrl.ConfirmRestartClaudeDesktop(context.Background())
	if err != nil || out.Action != "restarted" || adapter.restartCalls != 2 {
		t.Fatalf("want restarted (count=2), got %+v restart=%d err=%v", out, adapter.restartCalls, err)
	}
}
