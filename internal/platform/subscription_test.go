package platform

import (
	"archive/zip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"claude-guard-desktop/internal/core"
)

// noSystemProxy is an Adapter with no OS proxy; any other call panics.
type noSystemProxy struct{ Adapter }

func (noSystemProxy) DetectSystemProxyPort() int { return 0 }

func nonce(t *testing.T) string {
	t.Helper()
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

// TestSubscriptionRenewalKeepsTheRelay checks that a subscription refresh
// moving only the expiry date saves it without restarting the relay (Claude's
// open connections survive), keeps the dial mode the user chose, and that
// only a new node restarts the relay.
func TestSubscriptionRenewalKeepsTheRelay(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())

	node := core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP, Host: "gate.isp.example", Port: 10002,
		Username: "u-" + nonce(t), Password: nonce(t), Label: "美西",
	}
	var token atomic.Value
	serve := func(u core.UpstreamConfig, expires string) {
		tok, err := core.EncodeActivationToken(core.TokenPayload{Upstream: u, ExpiresAt: expires, AllowClaudeOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		token.Store(tok)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(token.Load().(string)))
	}))
	defer srv.Close()

	cfg := core.DefaultConfig()
	cfg.ChannelMode = core.ChannelUpstream
	cfg.Upstream = node
	cfg.Upstream.Bundled = true
	cfg.Upstream.DialMode = core.DialChain // the user's choice in the panel
	cfg.ExpiresAt = "2026-12-01"
	cfg.SubscriptionURL = srv.URL
	cfg.AllowClaudeOnly = true
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	c := &Controller{adapter: noSystemProxy{}, profileRelays: map[string]*core.RelayServer{}}
	defer c.stopRelay()
	if _, err := c.ensureRelayRunning(core.LoadConfig()); err != nil {
		t.Fatal(err)
	}
	relay := c.relay
	ctx := context.Background()

	serve(node, "2026-12-31") // a renewal
	if changed, err := c.syncSubscription(ctx); err != nil || !changed {
		t.Fatalf("a renewal must be saved: changed=%v err=%v", changed, err)
	}
	got := core.LoadConfig()
	if got.ExpiresAt != "2026-12-31" {
		t.Fatalf("expiry not renewed: %q", got.ExpiresAt)
	}
	if got.Upstream.DialMode != core.DialChain {
		t.Fatalf("a refresh must keep the user's dial mode, got %q", got.Upstream.DialMode)
	}
	if c.relay != relay {
		t.Fatal("a renewal must not restart the relay")
	}
	assertSealedOnDisk := func(forbiddenHost string) {
		t.Helper()
		raw, err := os.ReadFile(core.ConfigPath())
		if err != nil {
			t.Fatal(err)
		}
		disk := string(raw)
		if !strings.Contains(disk, "enc1:") || strings.Contains(disk, forbiddenHost) || strings.Contains(disk, node.Username) || strings.Contains(disk, node.Password) {
			t.Fatalf("config.json must keep bundled credentials sealed on disk, got:\n%s", disk)
		}
	}
	assertSealedOnDisk("gate.isp.example")

	if changed, err := c.syncSubscription(ctx); err != nil || changed {
		t.Fatalf("the same subscription again must change nothing: changed=%v err=%v", changed, err)
	}

	moved := node
	moved.Host = "renewed.isp.example"
	serve(moved, "2026-12-31")
	if changed, err := c.syncSubscription(ctx); err != nil || !changed {
		t.Fatalf("a new node must be saved: changed=%v err=%v", changed, err)
	}
	if c.relay == relay || core.LoadConfig().Upstream.Host != "renewed.isp.example" {
		t.Fatal("a new node must restart the relay on it")
	}
	assertSealedOnDisk("renewed.isp.example")
}

// TestUpkeepNotifiesExpiryOncePerDay checks the expiry reminder: once a day
// while the node expires within days, and never on the local proxy channel.
func TestUpkeepNotifiesExpiryOncePerDay(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.Local)

	cfg := core.DefaultConfig()
	cfg.ChannelMode = core.ChannelUpstream
	cfg.ExpiresAt = now.AddDate(0, 0, 2).Format("2006-01-02")
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	var titles []string
	c := &Controller{adapter: noSystemProxy{}, notify: func(title, _ string) { titles = append(titles, title) }}
	var st upkeep
	c.upkeepOnce(context.Background(), &st, now)
	c.upkeepOnce(context.Background(), &st, now.Add(time.Hour))
	if len(titles) != 1 || titles[0] != "专属节点 2 天后到期" {
		t.Fatalf("want one reminder that day, got %q", titles)
	}
	c.upkeepOnce(context.Background(), &st, now.AddDate(0, 0, 1))
	if len(titles) != 2 || titles[1] != "专属节点 1 天后到期" {
		t.Fatalf("want a new reminder the next day, got %q", titles)
	}

	cfg.ChannelMode = core.ChannelLocal
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	c.upkeepOnce(context.Background(), &st, now.AddDate(0, 0, 2))
	if len(titles) != 2 {
		t.Fatalf("the local proxy channel needs no reminder, got %q", titles)
	}
}

func TestSubscriptionRefreshDue(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cases := []struct {
		last   time.Time
		status string
		want   bool
	}{
		{time.Time{}, core.ExpiryStatusActive, true},
		{now.Add(-23 * time.Hour), core.ExpiryStatusActive, false},
		{now.Add(-24 * time.Hour), core.ExpiryStatusActive, true},
		{now.Add(-2 * time.Hour), core.ExpiryStatusSoon, false},
		{now.Add(-3 * time.Hour), core.ExpiryStatusSoon, true},
		{now.Add(-3 * time.Hour), core.ExpiryStatusExpired, true},
	}
	for _, tc := range cases {
		if got := subscriptionRefreshDue(tc.last, now, tc.status); got != tc.want {
			t.Errorf("last=%v status=%q: got %v, want %v", tc.last, tc.status, got, tc.want)
		}
	}
}

func TestBundledPoolSealingInTokenAndPreset(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", home)
	t.Setenv("CLAUDE_GUARD_SKIP_RC", "1")

	u1 := "u1-" + nonce(t)
	p1 := "p1-" + nonce(t)
	u2 := "u2-" + nonce(t)
	p2 := "p2-" + nonce(t)
	u3 := "u3-" + nonce(t)
	p3 := "p3-" + nonce(t)

	pri := core.UpstreamConfig{
		Protocol: core.UpstreamProtoSOCKS5,
		Host:     "pool-a.isp.example",
		Port:     10001,
		Username: u1,
		Password: p1,
		Label:    "美西池A",
		Bundled:  true,
	}
	bak := core.UpstreamConfig{
		Protocol: core.UpstreamProtoSOCKS5,
		Host:     "pool-b.isp.example",
		Port:     10002,
		Username: u2,
		Password: p2,
		Label:    "美西池B",
		Bundled:  true,
	}
	cand := core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTP,
		Host:     "pool-c.isp.example",
		Port:     10003,
		Username: u3,
		Password: p3,
		Label:    "美西池C",
		Bundled:  true,
	}

	tok, err := core.EncodeActivationToken(core.TokenPayload{
		Upstream:        pri,
		BackupUpstream:  &bak,
		UpstreamPool:    []core.UpstreamConfig{pri, bak, cand},
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{adapter: newPlatformAdapter(), profileRelays: map[string]*core.RelayServer{}}
	defer ctrl.stopRelay()
	if _, err := ctrl.ImportActivationToken(context.Background(), tok); err != nil {
		t.Fatal(err)
	}

	rawCfg, err := os.ReadFile(core.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	disk := string(rawCfg)
	for _, secret := range []string{"pool-a.isp.example", "pool-b.isp.example", "pool-c.isp.example", u1, p1, u2, p2, u3, p3} {
		if strings.Contains(disk, secret) {
			t.Fatalf("config.json leaked plaintext %q:\n%s", secret, disk)
		}
	}
	if strings.Count(disk, "enc1:") < 5 {
		t.Fatalf("expected primary, backup, and 3 pool entries sealed with enc1:, got:\n%s", disk)
	}

	loaded := core.LoadConfig()
	if len(loaded.UpstreamPool) != 3 || loaded.UpstreamPool[2].Host != "pool-c.isp.example" || loaded.UpstreamPool[2].Password != p3 {
		t.Fatalf("unsealed UpstreamPool mismatch: %+v", loaded.UpstreamPool)
	}

	// Verify PresetBundle roundtrip also seals pool + preserves update settings.
	home2 := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", home2)
	exeDir := t.TempDir()
	fakeExe := filepath.Join(exeDir, "claude-guard")
	if err := os.WriteFile(fakeExe, []byte("bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	sealedPri, err := core.SealBundledUpstream(pri)
	if err != nil {
		t.Fatal(err)
	}
	sealedPool, err := core.SealBundledUpstreamPool([]core.UpstreamConfig{pri, bak, cand})
	if err != nil {
		t.Fatal(err)
	}
	pubKey, _, err := core.GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	preset := core.PresetBundle{
		BundleID:        "bundle-pool-test",
		AutoEnable:      false,
		ChannelMode:     core.ChannelUpstream,
		Upstream:        sealedPri,
		UpstreamPool:    sealedPool,
		UpdateURL:       "https://updates.claude-guard.example/latest.json",
		UpdatePublicKey: pubKey,
		AllowClaudeOnly: true,
	}
	presetBytes, err := json.Marshal(preset)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"pool-a.isp.example", "pool-c.isp.example", u1, p1, u3, p3} {
		if strings.Contains(string(presetBytes), secret) {
			t.Fatalf("preset.json leaked plaintext %q", secret)
		}
	}
	if err := os.WriteFile(filepath.Join(exeDir, "preset.json"), presetBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if applied, _ := core.ApplyPresetIfNeeded(fakeExe); !applied {
		t.Fatal("expected preset applied")
	}
	rawCfg2, err := os.ReadFile(core.ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"pool-a.isp.example", "pool-c.isp.example", u1, p1, u3, p3} {
		if strings.Contains(string(rawCfg2), secret) {
			t.Fatalf("config.json after preset leaked plaintext %q", secret)
		}
	}
	loaded2 := core.LoadConfig()
	if len(loaded2.UpstreamPool) != 3 || loaded2.UpdateURL != "https://updates.claude-guard.example/latest.json" || loaded2.UpdatePublicKey != pubKey {
		t.Fatalf("unexpected preset config: pool=%d url=%q pub=%q", len(loaded2.UpstreamPool), loaded2.UpdateURL, loaded2.UpdatePublicKey)
	}
}

func TestControllerCheckAndApplyAppUpdate(t *testing.T) {
	home := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", home)
	t.Setenv("CLAUDE_GUARD_SKIP_RC", "1")

	pubKey, privKey, err := core.GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	distDir := t.TempDir()
	zipPath := filepath.Join(distDir, "ClaudeGuard-macOS-Universal.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, err := zw.Create("Claude Guard.app/Contents/MacOS/claude-guard")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("#!/bin/sh\nexit 0\n"))
	_ = zw.Close()
	_ = zf.Close()

	winZipPath := filepath.Join(distDir, "ClaudeGuard-Windows-x64.zip")
	wzf, err := os.Create(winZipPath)
	if err != nil {
		t.Fatal(err)
	}
	wzw := zip.NewWriter(wzf)
	ww, err := wzw.Create("ClaudeGuard.exe")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ww.Write([]byte("MZ-mock-exe"))
	_ = wzw.Close()
	_ = wzf.Close()

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.json":
			http.ServeFile(rw, r, filepath.Join(distDir, "latest.json"))
		case "/ClaudeGuard-macOS-Universal.zip":
			http.ServeFile(rw, r, zipPath)
		case "/ClaudeGuard-Windows-x64.zip":
			http.ServeFile(rw, r, winZipPath)
		default:
			http.NotFound(rw, r)
		}
	}))
	defer srv.Close()

	manifest, err := core.BuildSignedManifest("9.9.9", distDir, srv.URL, "test notes", privKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := core.WriteSignedManifestFile(filepath.Join(distDir, "latest.json"), manifest); err != nil {
		t.Fatal(err)
	}

	fakeDevExe := filepath.Join(t.TempDir(), "claude-guard-dev")
	if err := os.WriteFile(fakeDevExe, []byte("dev"), 0o755); err != nil {
		t.Fatal(err)
	}

	ctrl := &Controller{adapter: noSystemProxy{}, selfExe: fakeDevExe, profileRelays: map[string]*core.RelayServer{}}
	if err := ctrl.SaveUpdateSettings(srv.URL, pubKey); err != nil {
		t.Fatal(err)
	}
	res, err := ctrl.CheckAppUpdate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !res.Available || res.LatestVersion != "9.9.9" || !res.Verified {
		t.Fatalf("unexpected check result: %+v", res)
	}
	summary, err := ctrl.ApplyAppUpdate(context.Background())
	if err != nil || summary == "" {
		t.Fatalf("ApplyAppUpdate failed: summary=%q err=%v", summary, err)
	}
}
