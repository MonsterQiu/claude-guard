package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"furci/internal/core"
)

func TestSyncIDEWrapperSettingsPreservesJSONAndJSONC(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("FURCI_TEST_IDE_ROOT", tmp)

	codeDir := filepath.Join(tmp, "Code", "User")
	cursorDir := filepath.Join(tmp, "Cursor", "User")
	_ = os.MkdirAll(codeDir, 0o755)
	_ = os.MkdirAll(cursorDir, 0o755)

	// 1. Standard JSON in VS Code
	_ = os.WriteFile(filepath.Join(codeDir, "settings.json"), []byte("{\n  \"editor.fontSize\": 14\n}\n"), 0o644)
	// 2. JSONC with // comments in Cursor
	jsoncContent := "{\n  // Keep user comment intact\n  \"workbench.colorTheme\": \"Default Dark+\",\n}\n"
	_ = os.WriteFile(filepath.Join(cursorDir, "settings.json"), []byte(jsoncContent), 0o644)

	wrapper := filepath.Join(tmp, "bin", "claude-ide-wrapper")
	active := SyncIDEWrapperSettings(true, wrapper)
	if len(active) != 2 {
		t.Fatalf("expected 2 active IDEs, got %v", active)
	}

	detected := DetectProtectedIDEs(wrapper)
	if len(detected) != 2 {
		t.Fatalf("expected 2 detected IDEs, got %v", detected)
	}

	cursorAfter, _ := os.ReadFile(filepath.Join(cursorDir, "settings.json"))
	if !strings.Contains(string(cursorAfter), "// Keep user comment intact") || !strings.Contains(string(cursorAfter), "claude-ide-wrapper") {
		t.Fatalf("JSONC comment or wrapper lost: %s", string(cursorAfter))
	}

	// Also verify Windows-style backslash paths in JSONC (escaped as \\ in JSON strings)
	winWrapper := `C:\Users\example\.furci\bin\claude-ide-wrapper.cmd`
	SyncIDEWrapperSettings(true, winWrapper)
	if got := DetectProtectedIDEs(winWrapper); len(got) != 2 {
		t.Fatalf("expected 2 detected IDEs with Windows backslash path, got %v", got)
	}

	SyncIDEWrapperSettings(false, winWrapper)
	if got := DetectProtectedIDEs(winWrapper); len(got) != 0 {
		t.Fatalf("expected 0 detected IDEs after disable, got %v", got)
	}
	codeAfter, _ := os.ReadFile(filepath.Join(codeDir, "settings.json"))
	if !strings.Contains(string(codeAfter), `"editor.fontSize": 14`) || strings.Contains(string(codeAfter), "claudeProcessWrapper") {
		t.Fatalf("unexpected VS Code settings after cleanup: %s", string(codeAfter))
	}
}

type stubAdapter struct{}

func (stubAdapter) ElevationAvailable() bool                     { return false }
func (stubAdapter) StartElevatedFirewall(string, []string) error { return nil }
func (stubAdapter) IsKernelAutoTaskInstalled() bool              { return false }
func (stubAdapter) SetKernelAutoTask(bool) error                 { return nil }

func (stubAdapter) DetectSystemProxyPort() int              { return 0 }
func (stubAdapter) DetectSystemProxies() []OSProxyCandidate { return nil }
func (stubAdapter) DetectLocalProxyAppName(int) string      { return "" }
func (stubAdapter) IsKernelWFPActive() bool                 { return false }
func (stubAdapter) DetectTunInterface() (string, bool)      { return "", false }
func (stubAdapter) KernelLockMode() string                  { return "stub-lock" }
func (stubAdapter) FindRealClaudeCLI(string) string         { return "" }
func (stubAdapter) FindClaudeDesktopApp() string            { return "" }
func (stubAdapter) IsClaudeDesktopRunning() bool            { return false }
func (stubAdapter) IsClaudeDesktopUnprotected() bool        { return false }
func (stubAdapter) InspectClaudeDesktop(string, int, string) ClaudeDesktopRunState {
	return ClaudeDesktopRunState{}
}
func (stubAdapter) TerminateClaudeDesktop() bool            { return false }
func (stubAdapter) IDEWrapperPath() string                  { return "" }
func (stubAdapter) InstallCLIShim(string) error             { return nil }
func (stubAdapter) UninstallCLIShim() error                 { return nil }
func (stubAdapter) SetAutoStart(bool, string) error         { return nil }
func (stubAdapter) IsAutoStartEnabled() bool                { return false }
func (stubAdapter) EnableKernelFirewall([]string, int) bool { return false }
func (stubAdapter) DisableKernelFirewall()                  {}
func (stubAdapter) FreezeClaudeDesktop() bool               { return false }
func (stubAdapter) ThawClaudeDesktop() bool                 { return false }
func (stubAdapter) ExecProtectedClaudeCLI(string, []string, int, string, bool, bool) int {
	return 0
}
func (stubAdapter) LaunchClaudeDesktopSafe(string, int, string, string, bool) error  { return nil }
func (stubAdapter) RestartClaudeDesktopSafe(string, int, string, string, bool) error { return nil }
func (stubAdapter) WatchNetworkChanges(context.Context, chan<- struct{})             {}
func (stubAdapter) TestDirectLeakBlocked(context.Context, int) (core.LeakCheck, string) {
	return core.LeakBlocked, "blocked"
}
func (stubAdapter) TestIPv6LeakBlocked(context.Context) (core.LeakCheck, string) {
	return core.LeakBlocked, "blocked6"
}

func randHexToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func TestControllerActivationSubscriptionProfilesAndDiagReport(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	t.Setenv("FURCI_SKIP_RC", "1")

	dynA := randHexToken(8)
	dynB := randHexToken(8)
	dynSub := randHexToken(8)

	subToken, err := core.EncodeActivationToken(core.TokenPayload{
		Upstream: core.UpstreamConfig{
			Protocol: core.UpstreamProtoHTTP,
			Host:     "renewed.isp.example",
			Port:     10088,
			Username: "u-" + dynSub[:6],
			Password: dynSub,
			Label:    "美东续期节点",
			DialMode: core.DialDirect,
		},
		ExpiresAt:       "2027-06-30",
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	subSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":%q}`, subToken)
	}))
	defer subSrv.Close()

	initToken, err := core.EncodeActivationToken(core.TokenPayload{
		Upstream: core.UpstreamConfig{
			Protocol: core.UpstreamProtoSOCKS5,
			Host:     "primary.isp.example",
			Port:     10002,
			Username: "u-" + dynA[:6],
			Password: dynA,
			Label:    "美西原生独享",
			DialMode: core.DialDirect,
		},
		BackupUpstream: &core.UpstreamConfig{
			Protocol: core.UpstreamProtoSOCKS5,
			Host:     "198.51.100.25",
			Port:     10003,
			Username: "b-" + dynB[:6],
			Password: dynB,
		},
		ExpiresAt:       "2026-12-31",
		SubscriptionURL: subSrv.URL,
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{
		adapter:       stubAdapter{},
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
	}
	defer ctrl.Shutdown()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // immediate cancel so outbound exit probe skips network wait cleanly

	snap, err := ctrl.ImportActivationToken(ctx, initToken)
	if err != nil {
		t.Fatalf("ImportActivationToken failed: %v", err)
	}
	if snap.ChannelMode != core.ChannelUpstream || !snap.BackupConfigured || !snap.AllowClaudeOnly {
		t.Fatalf("unexpected snapshot after import: %+v", snap)
	}
	if snap.ExpiresAt != "2026-12-31" || snap.SubscriptionURL != subSrv.URL {
		t.Fatalf("unexpected expiry/sub fields: %+v", snap)
	}

	rawCfgBytes, err := os.ReadFile(core.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	rawCfg := string(rawCfgBytes)
	if !strings.Contains(rawCfg, "sealedSecret") {
		t.Fatalf("expected sealedSecret in config.json: %s", rawCfg)
	}
	for _, secret := range []string{dynA, dynB, "primary.isp.example", "198.51.100.25"} {
		if strings.Contains(rawCfg, secret) {
			t.Fatalf("config.json leaked secret %q: %s", secret, rawCfg)
		}
	}

	// Refresh remote subscription (use active ctx for localhost httptest, short timeout)
	snap2, err := ctrl.RefreshRemoteSubscription(context.Background())
	if err != nil {
		t.Fatalf("RefreshRemoteSubscription failed: %v", err)
	}
	if snap2.ExpiresAt != "2027-06-30" || !strings.Contains(snap2.UpstreamSummary, "美东续期节点") {
		t.Fatalf("subscription did not update snapshot: %+v", snap2)
	}
	if snap2.SubscriptionURL != subSrv.URL {
		t.Fatalf("expected SubscriptionURL preserved on refresh, got %q", snap2.SubscriptionURL)
	}

	// Profiles CRUD + bundled sealing in profiles.json
	dynProf := randHexToken(8)
	profs, err := ctrl.SaveProfile(core.AccountProfile{
		Name:        "工作号",
		ChannelMode: core.ProfileChannelUpstream,
		Upstream: core.UpstreamConfig{
			Host:     "prof.isp.example",
			Port:     10099,
			Username: "p-" + dynProf[:6],
			Password: dynProf,
			Label:    "工作号专属",
			Bundled:  true,
		},
		TimezoneMode: "America/New_York",
	})
	if err != nil || len(profs) != 1 {
		t.Fatalf("SaveProfile failed: len=%d err=%v", len(profs), err)
	}
	rawProfBytes, err := os.ReadFile(core.ProfilesPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawProfBytes), dynProf) || strings.Contains(string(rawProfBytes), "prof.isp.example") {
		t.Fatalf("profiles.json leaked bundled profile credentials: %s", string(rawProfBytes))
	}

	report := ctrl.BuildSupportReport()
	if !strings.Contains(report, "Furci 诊断摘要") {
		t.Fatalf("unexpected support report: %s", report)
	}
	for _, secret := range []string{dynA, dynB, dynSub, dynProf, "renewed.isp.example"} {
		if strings.Contains(report, secret) {
			t.Fatalf("support report leaked %q: %s", secret, report)
		}
	}

	profsAfter, err := ctrl.RemoveProfile(profs[0].ID)
	if err != nil || len(profsAfter) != 0 {
		t.Fatalf("RemoveProfile failed: len=%d err=%v", len(profsAfter), err)
	}
}

func TestUpstreamCandidateLocalProxyHintWhenUnchained(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	t.Setenv("FURCI_SKIP_RC", "1")

	origPorts := core.CommonProxyPorts
	core.CommonProxyPorts = nil
	defer func() { core.CommonProxyPorts = origPorts }()

	ctrl := &Controller{
		adapter:       stubAdapter{},
		selfExe:       "furci",
		profileRelays: make(map[string]*core.RelayServer),
	}
	defer ctrl.Shutdown()

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	res, err := ctrl.TestUpstreamCandidate(ctx, core.UpstreamConfig{
		Protocol: core.UpstreamProtoAuto,
		Host:     "198.51.100.250", // RFC 5737 TEST-NET-2 non-routable overseas placeholder
		Port:     10002,
		DialMode: core.DialAuto,
	})
	if err != nil {
		t.Fatalf("TestUpstreamCandidate returned unexpected error: %v", err)
	}
	if res.OK || res.Exit.Reachable || res.ChainPort != 0 || res.LocalProxy != 0 {
		t.Fatalf("expected unreachable with no local proxy, got %+v", res)
	}
	// Where the network refuses the address at once (as in some sandboxes) rather than
	// letting the dial time out, the test says so instead.
	if res.Problem != "连不上节点，本机也没有打开代理软件" && res.Problem != "节点拒绝连接" {
		t.Fatalf("expected an actionable reason, got %q", res.Problem)
	}
	if res.Fix == "" {
		t.Fatal("expected a fix")
	}
}
