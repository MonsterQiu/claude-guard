package platform

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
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
