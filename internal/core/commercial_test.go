package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestActivationTokenRoundTripAndParseProxyLine(t *testing.T) {
	priUser := "u_" + randomFixtureVal(t)
	priSecret := randomFixtureVal(t) + "_" + randomFixtureVal(t)
	bakUser := "b_" + randomFixtureVal(t)
	bakSecret := randomFixtureVal(t) + "_" + randomFixtureVal(t)

	backup := UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5,
		Host:     "198.51.100.42",
		Port:     10009,
		Username: bakUser,
		Password: bakSecret,
		Label:    "美西备用ISP",
		DialMode: DialAuto,
	}
	orig := TokenPayload{
		Upstream: UpstreamConfig{
			Protocol: UpstreamProtoHTTP,
			Host:     "gate.isp.example",
			Port:     10002,
			Username: priUser,
			Password: priSecret,
			DialMode: DialDirect,
		},
		BackupUpstream:  &backup,
		Label:           "美西独享静态住宅",
		ExpiresAt:       "2027-06-30",
		SubscriptionURL: "https://sub.isp.example/v1/token",
		AllowClaudeOnly: true,
	}

	tok, err := EncodeActivationToken(orig)
	if err != nil {
		t.Fatalf("EncodeActivationToken failed: %v", err)
	}
	if !strings.HasPrefix(tok, "cg1://") {
		t.Fatalf("expected cg1:// prefix, got %q", tok)
	}
	if strings.Contains(tok, "gate.isp.example") || strings.Contains(tok, priSecret) || strings.Contains(tok, bakSecret) {
		t.Fatalf("encrypted token leaked plaintext fields")
	}

	// Ensure random nonces produce distinct ciphertexts across invocations
	tok2, err := EncodeActivationToken(orig)
	if err != nil {
		t.Fatalf("second EncodeActivationToken failed: %v", err)
	}
	if tok == tok2 {
		t.Fatalf("expected distinct ciphertexts with random GCM nonces")
	}

	got, err := DecodeActivationToken("  " + tok + "\r\n")
	if err != nil {
		t.Fatalf("DecodeActivationToken failed: %v", err)
	}
	if got.Upstream.Host != "gate.isp.example" || got.Upstream.Port != 10002 ||
		got.Upstream.Username != priUser || got.Upstream.Password != priSecret ||
		!got.Upstream.Bundled || got.Upstream.Label != "美西独享静态住宅" {
		t.Fatalf("unexpected decoded primary upstream: %+v", got.Upstream)
	}
	if got.BackupUpstream == nil || got.BackupUpstream.Host != "198.51.100.42" ||
		got.BackupUpstream.Port != 10009 || got.BackupUpstream.Password != bakSecret || !got.BackupUpstream.Bundled {
		t.Fatalf("unexpected decoded backup upstream: %+v", got.BackupUpstream)
	}
	if got.ExpiresAt != "2027-06-30" || got.SubscriptionURL != "https://sub.isp.example/v1/token" || !got.AllowClaudeOnly {
		t.Fatalf("unexpected metadata: expires=%q sub=%q claudeOnly=%v", got.ExpiresAt, got.SubscriptionURL, got.AllowClaudeOnly)
	}

	// Tampered ciphertext must fail GCM authentication
	tampered := tok[:len(tok)-2] + "AA"
	if tampered == tok {
		tampered = tok[:len(tok)-2] + "BB"
	}
	if _, err := DecodeActivationToken(tampered); err == nil {
		t.Fatalf("expected tampered cg1:// token to fail authentication")
	}

	// ParseProxyLine must accept cg1:// directly and mark Bundled=true
	parsedUp, err := ParseProxyLine(tok)
	if err != nil {
		t.Fatalf("ParseProxyLine(cg1://...) failed: %v", err)
	}
	if !parsedUp.Bundled || parsedUp.Host != "gate.isp.example" || parsedUp.Port != 10002 || parsedUp.Password != priSecret {
		t.Fatalf("unexpected ParseProxyLine(cg1://) result: %+v", parsedUp)
	}
}

func TestSealedSecretDiskRedactionAndMaskedSummary(t *testing.T) {
	home := filepath.Join(t.TempDir(), "guard-home")
	t.Setenv("FURCI_HOME", home)

	priUser := "buyer_" + randomFixtureVal(t)
	priSecret := randomFixtureVal(t)
	bakUser := "bak_" + randomFixtureVal(t)
	bakSecret := randomFixtureVal(t)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = ChannelUpstream
	cfg.ExpiresAt = "2027-01-15"
	cfg.SubscriptionURL = "https://renew.isp.example/sub"
	cfg.Upstream = UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5,
		Host:     "us-west.isp.example",
		Port:     10002,
		Username: priUser,
		Password: priSecret,
		Label:    "美西原生住宅",
		DialMode: DialAuto,
		Bundled:  true,
	}
	cfg.BackupUpstream = UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "203.0.113.88",
		Port:     10008,
		Username: bakUser,
		Password: bakSecret,
		Label:    "美东备用住宅",
		DialMode: DialAuto,
		Bundled:  true,
	}

	// Verify MaskedSummary hides vendor Host:Port whenever Bundled == true
	if got := cfg.Upstream.MaskedSummary(); got != "美西原生住宅 · 预置加密节点" {
		t.Fatalf("unexpected bundled MaskedSummary: %q", got)
	}
	if strings.Contains(cfg.Upstream.MaskedSummary(), "us-west.isp.example") || strings.Contains(cfg.Upstream.MaskedSummary(), "10002") {
		t.Fatalf("bundled MaskedSummary leaked endpoint: %q", cfg.Upstream.MaskedSummary())
	}

	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	rawBytes, err := os.ReadFile(ConfigPath())
	if err != nil {
		t.Fatalf("ReadFile(config.json) failed: %v", err)
	}
	rawDisk := string(rawBytes)
	for _, forbidden := range []string{
		"us-west.isp.example",
		"10002",
		priUser,
		priSecret,
		"203.0.113.88",
		"10008",
		bakUser,
		bakSecret,
	} {
		if strings.Contains(rawDisk, forbidden) {
			t.Fatalf("config.json on disk leaked sensitive bundled field %q:\n%s", forbidden, rawDisk)
		}
	}
	if !strings.Contains(rawDisk, `"enc1:`) {
		t.Fatalf("expected SealedSecret enc1: in config.json, got:\n%s", rawDisk)
	}

	// Verify LoadConfig transparently unseals credentials in memory
	loaded := LoadConfig()
	if loaded.Upstream.Host != "us-west.isp.example" || loaded.Upstream.Port != 10002 ||
		loaded.Upstream.Username != priUser || loaded.Upstream.Password != priSecret || !loaded.Upstream.Bundled {
		t.Fatalf("LoadConfig failed to restore primary upstream: %+v", loaded.Upstream)
	}
	if loaded.BackupUpstream.Host != "203.0.113.88" || loaded.BackupUpstream.Port != 10008 ||
		loaded.BackupUpstream.Username != bakUser || loaded.BackupUpstream.Password != bakSecret || !loaded.BackupUpstream.Bundled {
		t.Fatalf("LoadConfig failed to restore backup upstream: %+v", loaded.BackupUpstream)
	}
	if !loaded.AllowClaudeOnly || loaded.ExpiresAt != "2027-01-15" || loaded.SubscriptionURL != "https://renew.isp.example/sub" {
		t.Fatalf("unexpected loaded commercial fields: %+v", loaded)
	}
}

func TestIsClaudeEcosystemHost(t *testing.T) {
	allowed := []string{
		"claude.ai",
		"api.claude.ai:443",
		"CLAUDE.COM",
		"claude.app",
		"abc.livepreview.claude.app:443",
		"clau.de",
		"api.anthropic.com:443",
		"statsig.anthropic.com",
		"assets.claudeusercontent.com",
		"claudemcpcontent.com",
		"claudemcpclient.com",
		"registry.modelcontextprotocol.io",
		"tenant.auth0.com",
		"api.workos.com",
		"js.stripe.com:443",
		"m.stripe.network",
		"q.stripecdn.com",
		"newassets.hcaptcha.com",
		"challenges.cloudflare.com",
		"www.recaptcha.net",
		"www.gstatic.com",
		"accounts.google.com:443",
		"oauth2.googleapis.com",
		"www.google.com",
		"appleid.apple.com",
		"accounts.youtube.com:443",
		"appleid.cdn-apple.com",
		"idmsa.apple.com:443",
		"sso.claude.com",
		"login.microsoftonline.com",
		"aadcdn.msauth.net",
		"aadcdn.msftauth.net",
		"example.okta.com",
		"ok14static.oktacdn.com",
		"inquiry.withpersona.com",
		"widget.intercom.io",
		"js.intercomcdn.com",
		"static.intercomassets.com",
		"o1.ingest.sentry.io",
		"browser-intake-datadoghq.com",
		"browser-intake-us5-datadoghq.com",
		"http-intake.logs.datadoghq.eu",
		"logs.datadoghq.com",
		"prod.featuregates.org",
		"api.prodregistryv2.org",
		"statsigapi.net",
		"events.statsigapi.net",
		"statsig.com",
		"featureassets.org",
		"assetsconfigcdn.org",
		"cdn.growthbook.io",
		"api.segment.io",
		"cdn.segment.com",
		"api.siftscience.com",
		"cdn.sift.com",
		"apis.google.com",
		"static.cloudflareinsights.com",
		"storage.googleapis.com",
		"ipinfo.io:443",
		"ipwho.is",
		"ipapi.co",
		"ip.net.coffee",
		"ip.net.coffee:443",
		"https://ip.net.coffee/api/iprisk/198.51.100.42",
		"cloudflare.com",
		"www.cloudflare.com:443",
		"1.1.1.1:443",
		"1.1.1.1",
	}
	for _, h := range allowed {
		if !IsClaudeEcosystemHost(h) {
			t.Fatalf("expected host %q to be allowed", h)
		}
	}

	blocked := []string{
		"",
		"youtube.example:443",
		"www.youtube.com:443",
		"github.com:443",
		"registry.npmjs.org:443",
		"pypi.org:443",
		"netflix.com",
		"tiktok.com:443",
		"evilclaude.ai",
		"notclaude.app",
		"claude.app.example.com:443",
		"not-anthropic.com",
		"-datadoghq.com",
		"video.google.com:443",
		"www.apple.com:443",
		"www.microsoft.com:443",
		"198.51.100.10:443",
		"8.8.8.8:443",
	}
	for _, h := range blocked {
		if IsClaudeEcosystemHost(h) {
			t.Fatalf("expected non-Claude host %q to be blocked", h)
		}
	}
}

func TestRelayAllowClaudeOnly403AndTrafficMeter(t *testing.T) {
	home := filepath.Join(t.TempDir(), "meter-home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FURCI_HOME", home)

	// Local target HTTPS server pretending to serve api.anthropic.com
	responsePayload := strings.Repeat("CLAUDE_STREAM_CHUNK_", 64) // 1280 bytes
	targetTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, responsePayload)
	}))
	defer targetTLS.Close()
	targetTLSAddr := strings.TrimPrefix(targetTLS.URL, "https://")

	// Mock upstream HTTP CONNECT proxy that routes allowed domains to targetTLS and counts upstream hits
	var upstreamHits atomic.Int32
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go serveRoutingMockHTTPProxy(upLn, targetTLSAddr, &upstreamHits)

	upPort := upLn.Addr().(*net.TCPAddr).Port
	meter := NewTrafficMeter()
	relay := NewRelayServer(
		UpstreamConfig{
			Protocol: UpstreamProtoHTTP,
			Host:     "127.0.0.1",
			Port:     upPort,
			DialMode: DialDirect,
		},
		nil,
		WithAllowClaudeOnly(true),
		WithTrafficMeter(meter),
	)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	// 1. Verify CONNECT youtube.example:443 is rejected with HTTP 403 and never dials upstream
	rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(rawConn, "CONNECT youtube.example:443 HTTP/1.1\r\nHost: youtube.example:443\r\n\r\n")
	resp403, err := http.ReadResponse(bufio.NewReader(rawConn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = rawConn.Close()
		t.Fatalf("reading 403 CONNECT response failed: %v", err)
	}
	_ = resp403.Body.Close()
	_ = rawConn.Close()
	if resp403.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for youtube.example:443, got %d", resp403.StatusCode)
	}
	if upstreamHits.Load() != 0 {
		t.Fatalf("blocked domain must not dial upstream, got %d upstream hits", upstreamHits.Load())
	}

	// 2. Verify plain HTTP to youtube.example is also rejected with HTTP 403
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	plainClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}
	plainBlockedResp, err := plainClient.Get("http://youtube.example/watch?v=1")
	if err != nil {
		t.Fatalf("plain HTTP via proxy returned transport error instead of 403: %v", err)
	}
	_ = plainBlockedResp.Body.Close()
	if plainBlockedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for plain HTTP youtube.example, got %d", plainBlockedResp.StatusCode)
	}

	// 3. Verify allowed HTTPS CONNECT to api.anthropic.com:443 succeeds and counts bytes into TrafficMeter + traffic.json
	tlsTr := &http.Transport{
		Proxy:             http.ProxyURL(proxyURL),
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	httpsClient := &http.Client{Transport: tlsTr, Timeout: 5 * time.Second}
	okResp, err := httpsClient.Post("https://api.anthropic.com/v1/messages", "application/json", strings.NewReader(`{"model":"claude"}`))
	if err != nil {
		t.Fatalf("allowed HTTPS request via relay failed: %v", err)
	}
	gotBody, err := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	tlsTr.CloseIdleConnections()
	targetTLS.CloseClientConnections()
	if err != nil || string(gotBody) != responsePayload {
		t.Fatalf("unexpected response from allowed host: err=%v len=%d", err, len(gotBody))
	}

	// Wait for the splice to finish: TLS close_notify bytes still in flight
	// would otherwise be counted after Flush and make disk and memory differ.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if relay.activeTunnels.Load() == 0 && meter.Stats().TotalBytes >= int64(len(responsePayload)) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if active := relay.activeTunnels.Load(); active != 0 {
		t.Fatalf("expected all relay tunnels to close before checking traffic stats, got %d active", active)
	}
	meter.Flush()

	st := meter.Stats()
	if st.BlockedReqs != 2 {
		t.Fatalf("expected BlockedReqs=2, got %d", st.BlockedReqs)
	}
	if st.AllowedReqs != 1 {
		t.Fatalf("expected AllowedReqs=1, got %d", st.AllowedReqs)
	}
	if st.TodayBytes < int64(len(responsePayload)) || st.TotalBytes != st.TodayBytes {
		t.Fatalf("expected TodayBytes/TotalBytes >= %d, got today=%d total=%d", len(responsePayload), st.TodayBytes, st.TotalBytes)
	}
	if fmtStr := FormatBytes(st.TodayBytes); !strings.HasSuffix(fmtStr, "KB") {
		t.Fatalf("expected KB formatted string, got %q", fmtStr)
	}

	// Verify traffic.json exists on disk and matches
	diskBytes, err := os.ReadFile(TrafficPath())
	if err != nil {
		t.Fatalf("expected traffic.json persisted on disk: %v", err)
	}
	var diskStats TrafficStats
	if err := json.Unmarshal(diskBytes, &diskStats); err != nil {
		t.Fatalf("invalid traffic.json: %v", err)
	}
	if diskStats.BlockedReqs != 2 || diskStats.TotalBytes != st.TotalBytes {
		t.Fatalf("disk traffic.json mismatch: %+v vs %+v", diskStats, st)
	}

	// Verify uninstall safety: never recreate HomeDir() if missing
	missingHome := filepath.Join(t.TempDir(), "uninstalled-home")
	t.Setenv("FURCI_HOME", missingHome)
	uninstallMeter := NewTrafficMeter()
	uninstallMeter.AddBytes(4096)
	uninstallMeter.RecordBlocked()
	uninstallMeter.Flush()
	if _, err := os.Stat(missingHome); !os.IsNotExist(err) {
		t.Fatalf("TrafficMeter must never recreate missing HomeDir after uninstall")
	}
}

func TestRelayPrimaryToBackupFailoverAndRecovery(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())

	primaryTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "FROM_PRIMARY_NODE")
	}))
	defer primaryTarget.Close()
	primaryTargetAddr := strings.TrimPrefix(primaryTarget.URL, "http://")

	backupTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "FROM_BACKUP_NODE")
	}))
	defer backupTarget.Close()
	backupTargetAddr := strings.TrimPrefix(backupTarget.URL, "http://")

	var primaryHealthy atomic.Bool
	primaryHealthy.Store(true)
	var primaryHits, backupHits atomic.Int32

	priLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer priLn.Close()
	go func() {
		for {
			c, err := priLn.Accept()
			if err != nil {
				return
			}
			primaryHits.Add(1)
			if !primaryHealthy.Load() {
				_ = c.Close() // Simulate upstream connection reset / handshake failure
				continue
			}
			go handleSingleMockConnect(c, primaryTargetAddr)
		}
	}()

	bakLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bakLn.Close()
	go serveRoutingMockHTTPProxy(bakLn, backupTargetAddr, &backupHits)

	priCfg := UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     priLn.Addr().(*net.TCPAddr).Port,
		Label:    "主节点",
		DialMode: DialDirect,
	}
	bakCfg := UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     bakLn.Addr().(*net.TCPAddr).Port,
		Label:    "备用节点",
		DialMode: DialDirect,
	}

	relay := NewRelayServer(priCfg, nil)
	relay.SetBackupUpstream(bakCfg)
	relay.SetAllowClaudeOnly(true)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}

	doFetch := func() (int, string) {
		resp, err := client.Get("http://claude.ai/health")
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	// Phase 1: Healthy primary — 100% sticky to primary, zero traffic on backup
	for i := 0; i < 3; i++ {
		code, body := doFetch()
		if code != http.StatusOK || body != "FROM_PRIMARY_NODE" {
			t.Fatalf("expected primary response, got code=%d body=%q", code, body)
		}
	}
	if relay.UsingBackup() || backupHits.Load() != 0 {
		t.Fatalf("expected sticky primary with 0 backup hits, got usingBackup=%v backupHits=%d", relay.UsingBackup(), backupHits.Load())
	}

	// Phase 2: Primary goes down — failures 1 & 2 stay on primary (502), failure 3 triggers failover to backup!
	primaryHealthy.Store(false)

	code1, _ := doFetch()
	if code1 != http.StatusBadGateway || relay.UsingBackup() {
		t.Fatalf("after 1st primary failure: expected 502 & UsingBackup=false, got code=%d usingBackup=%v", code1, relay.UsingBackup())
	}
	code2, _ := doFetch()
	if code2 != http.StatusBadGateway || relay.UsingBackup() {
		t.Fatalf("after 2nd primary failure: expected 502 & UsingBackup=false, got code=%d usingBackup=%v", code2, relay.UsingBackup())
	}
	code3, body3 := doFetch()
	if code3 != http.StatusOK || body3 != "FROM_BACKUP_NODE" || !relay.UsingBackup() {
		t.Fatalf("on 3rd primary failure: expected seamless failover to backup, got code=%d body=%q usingBackup=%v", code3, body3, relay.UsingBackup())
	}

	// Subsequent requests within 5-minute window stay on backup without touching primary
	hitsBeforeSticky := primaryHits.Load()
	code4, body4 := doFetch()
	if code4 != http.StatusOK || body4 != "FROM_BACKUP_NODE" || !relay.UsingBackup() {
		t.Fatalf("expected sticky backup on 4th request, got code=%d body=%q", code4, body4)
	}
	if primaryHits.Load() != hitsBeforeSticky {
		t.Fatalf("sticky backup window should not probe dead primary before retry interval")
	}

	// Phase 3: Simulate 5-minute cooldown expiring & primary recovering -> automatic return to primary
	primaryHealthy.Store(true)
	relay.mu.Lock()
	relay.backupSince = time.Now().Add(-6 * time.Minute)
	relay.mu.Unlock()

	code5, body5 := doFetch()
	if code5 != http.StatusOK || body5 != "FROM_PRIMARY_NODE" || relay.UsingBackup() {
		t.Fatalf("expected recovery back to primary after 5m cooldown, got code=%d body=%q usingBackup=%v", code5, body5, relay.UsingBackup())
	}
}

func TestEvaluateExpiryAndRemoteSubscription(t *testing.T) {
	now := time.Date(2026, 11, 29, 14, 30, 0, 0, time.FixedZone("CST", 8*3600))

	if d, st, note := EvaluateExpiry("", now); d != 0 || st != "" || note != "" {
		t.Fatalf("expected empty status for empty date, got %d %q %q", d, st, note)
	}
	if d, st, _ := EvaluateExpiry("2026-12-10", now); d != 11 || st != "active" {
		t.Fatalf("expected 11 days active, got %d %q", d, st)
	}
	if d, st, _ := EvaluateExpiry("2026-12-02", now); d != 3 || st != "soon" {
		t.Fatalf("expected 3 days soon, got %d %q", d, st)
	}
	if d, st, _ := EvaluateExpiry("2026-11-29", now); d != 0 || st != "soon" {
		t.Fatalf("expected 0 days soon, got %d %q", d, st)
	}
	if d, st, _ := EvaluateExpiry("2026-11-27", now); d != -2 || st != "expired" {
		t.Fatalf("expected -2 days expired, got %d %q", d, st)
	}

	// Test FetchRemoteSubscription (both plain text cg1:// and {"token":"cg1://..."} JSON)
	subSecret := randomFixtureVal(t)
	tok, err := EncodeActivationToken(TokenPayload{
		Upstream: UpstreamConfig{
			Protocol: UpstreamProtoSOCKS5,
			Host:     "192.0.2.77",
			Port:     1080,
			Username: "sub_u",
			Password: subSecret,
		},
		Label:           "远程续期节点",
		ExpiresAt:       "2027-12-31",
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/json" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"token": tok})
			return
		}
		_, _ = io.WriteString(w, tok+"\n")
	}))
	defer srv.Close()

	gotText, err := FetchRemoteSubscription(context.Background(), srv.URL+"/raw", 0)
	if err != nil {
		t.Fatalf("FetchRemoteSubscription(raw) failed: %v", err)
	}
	if gotText.Upstream.Host != "192.0.2.77" || gotText.Upstream.Password != subSecret || gotText.ExpiresAt != "2027-12-31" {
		t.Fatalf("unexpected raw subscription payload: %+v", gotText)
	}

	gotJSON, err := FetchRemoteSubscription(context.Background(), srv.URL+"/json", 0)
	if err != nil {
		t.Fatalf("FetchRemoteSubscription(json) failed: %v", err)
	}
	if gotJSON.Label != "远程续期节点" || gotJSON.Upstream.Port != 1080 {
		t.Fatalf("unexpected JSON subscription payload: %+v", gotJSON)
	}

	// Also verify FetchRemoteSubscription routed via localProxyPort > 0
	var localProxyHits atomic.Int32
	localProxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localProxyLn.Close()
	srvHostPort := strings.TrimPrefix(srv.URL, "http://")
	go serveRoutingMockHTTPProxy(localProxyLn, srvHostPort, &localProxyHits)

	gotProxied, err := FetchRemoteSubscription(context.Background(), srv.URL+"/json", localProxyLn.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatalf("FetchRemoteSubscription(via localProxyPort) failed: %v", err)
	}
	if gotProxied.Upstream.Host != "192.0.2.77" || localProxyHits.Load() == 0 {
		t.Fatalf("expected proxied subscription fetch to hit local proxy, hits=%d host=%q", localProxyHits.Load(), gotProxied.Upstream.Host)
	}
}

func TestSealedPresetBundleDiscoveryAndApply(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", filepath.Join(tmp, "home"))

	priPass := randomFixtureVal(t)
	bakPass := randomFixtureVal(t)
	sealedPri, err := SealBundledUpstream(UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5,
		Host:     "198.51.100.11",
		Port:     10002,
		Username: "p_user",
		Password: priPass,
		Label:    "预置主ISP",
	})
	if err != nil {
		t.Fatal(err)
	}
	sealedBak, err := SealBundledUpstream(UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "203.0.113.22",
		Port:     10003,
		Username: "b_user",
		Password: bakPass,
		Label:    "预置备ISP",
	})
	if err != nil {
		t.Fatal(err)
	}

	presetPath := filepath.Join(tmp, "preset.json")
	fakeExe := filepath.Join(tmp, "Furci")
	if err := os.WriteFile(fakeExe, []byte("FAKE_BIN"), 0o755); err != nil {
		t.Fatal(err)
	}
	bundle := PresetBundle{
		BundleID:        "sealed-batch-130",
		AutoEnable:      true,
		ChannelMode:     ChannelUpstream,
		Upstream:        sealedPri,
		BackupUpstream:  sealedBak,
		AllowClaudeOnly: true,
		ExpiresAt:       "2027-08-01",
		SubscriptionURL: "https://sub.isp.example/renew",
	}
	bData, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bData), "198.51.100.11") || strings.Contains(string(bData), priPass) {
		t.Fatalf("sealed preset.json leaked plaintext credentials: %s", string(bData))
	}
	if err := os.WriteFile(presetPath, bData, 0o600); err != nil {
		t.Fatal(err)
	}

	applied, _ := ApplyPresetIfNeeded(fakeExe)
	if !applied {
		t.Fatalf("expected sealed preset.json to apply")
	}
	cfg := LoadConfig()
	if cfg.Upstream.Host != "198.51.100.11" || cfg.Upstream.Password != priPass ||
		cfg.BackupUpstream.Host != "203.0.113.22" || cfg.BackupUpstream.Password != bakPass ||
		cfg.ExpiresAt != "2027-08-01" || cfg.SubscriptionURL != "https://sub.isp.example/renew" || !cfg.AllowClaudeOnly {
		t.Fatalf("unexpected config after applying sealed preset: %+v", cfg)
	}
}

func serveRoutingMockHTTPProxy(ln net.Listener, redirectTarget string, hits *atomic.Int32) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if hits != nil {
			hits.Add(1)
		}
		go handleSingleMockConnect(c, redirectTarget)
	}
}

func handleSingleMockConnect(conn net.Conn, redirectTarget string) {
	defer conn.Close()
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if req.Method == http.MethodConnect {
		dst, err := net.Dial("tcp", redirectTarget)
		if err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
			return
		}
		defer dst.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() {
			_, _ = io.Copy(dst, br)
			if cw, ok := dst.(closeWriter); ok {
				_ = cw.CloseWrite()
			}
		}()
		_, _ = io.Copy(conn, dst)
		return
	}

	// Plain HTTP proxy forwarding to redirectTarget
	outReq := req.Clone(context.Background())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "http"
	outReq.URL.Host = redirectTarget
	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(conn)
}
