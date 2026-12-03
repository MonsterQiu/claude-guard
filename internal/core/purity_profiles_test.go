package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestComputePurityScore(t *testing.T) {
	// 1. Geo-consistent ISP residential -> 92..98, "原生住宅 · 优", IsNative=true
	ispLowJitter := ComputePurityScore(ExitInfo{
		Reachable:     true,
		CountryCode:   "US",
		CountryName:   "美国",
		Timezone:      "America/Los_Angeles",
		Org:           "AS7922 Comcast Cable Communications, LLC",
		NodeType:      "isp",
		NodeLabel:     "ISP 住宅",
		LatencyMillis: 115,
	}, "US", 6)
	if !ispLowJitter.Checked || !ispLowJitter.IsNative {
		t.Fatalf("expected checked native ISP, got %+v", ispLowJitter)
	}
	if ispLowJitter.Grade != PurityGradeNative || ispLowJitter.Score < 92 || ispLowJitter.Score > 98 {
		t.Fatalf("expected grade %q score 92..98, got grade=%q score=%d", PurityGradeNative, ispLowJitter.Grade, ispLowJitter.Score)
	}
	if ispLowJitter.ASNType != "isp" {
		t.Fatalf("expected asnType=isp, got %q", ispLowJitter.ASNType)
	}

	// Higher jitter still stays in 92..98 for native ISP, but scores strictly lower than low jitter
	ispHighJitter := ComputePurityScore(ExitInfo{
		Reachable:     true,
		CountryCode:   "US",
		Timezone:      "America/Los_Angeles",
		NodeType:      "isp",
		LatencyMillis: 140,
	}, "US", 90)
	if ispHighJitter.Score < 92 || ispHighJitter.Score >= ispLowJitter.Score {
		t.Fatalf("expected high-jitter native score in [92, %d), got %d", ispLowJitter.Score, ispHighJitter.Score)
	}

	// 2. Geo-mismatch broadcast ISP -> 76, "广播住宅 · 良", IsNative=false
	broadcast := ComputePurityScore(ExitInfo{
		Reachable:     true,
		CountryCode:   "US",
		Timezone:      "America/New_York",
		NodeType:      "isp",
		LatencyMillis: 150,
	}, "DE", 12)
	if !broadcast.Checked || broadcast.IsNative {
		t.Fatalf("expected checked non-native broadcast ISP, got %+v", broadcast)
	}
	if broadcast.Grade != PurityGradeBroadcast || broadcast.Score != 76 {
		t.Fatalf("expected %q score 76, got grade=%q score=%d", PurityGradeBroadcast, broadcast.Grade, broadcast.Score)
	}

	// 3. Datacenter / Hosting ASN -> 58, "公共机房 · 一般", IsNative=false
	hosting := ComputePurityScore(ExitInfo{
		Reachable:     true,
		CountryCode:   "SG",
		Timezone:      "Asia/Singapore",
		Org:           "AS16509 Amazon.com, Inc.",
		NodeType:      "hosting",
		LatencyMillis: 72,
	}, "SG", 8)
	if !hosting.Checked || hosting.IsNative || hosting.ASNType != "hosting" {
		t.Fatalf("expected hosting non-native result, got %+v", hosting)
	}
	if hosting.Grade != PurityGradeHosting || hosting.Score != 58 {
		t.Fatalf("expected %q score 58, got grade=%q score=%d", PurityGradeHosting, hosting.Grade, hosting.Score)
	}

	// 4. Restricted region -> 0, "高危受限 · 禁"
	restricted := ComputePurityScore(ExitInfo{
		Reachable:     true,
		CountryCode:   "HK",
		CountryName:   "中国香港",
		Restricted:    true,
		LatencyMillis: 35,
	}, "HK", 3)
	if !restricted.Checked || restricted.Score != 0 || restricted.Grade != PurityGradeRestricted || restricted.IsNative {
		t.Fatalf("expected restricted score 0, got %+v", restricted)
	}

	// 5. Secondary geo timeout fallback -> graceful degradation ("常规网络 · 良")
	degraded := ComputePurityScore(ExitInfo{
		Reachable:     true,
		CountryCode:   "JP",
		Timezone:      "Asia/Tokyo",
		NodeType:      "isp",
		LatencyMillis: 68,
	}, "", 14)
	if !degraded.Checked || degraded.IsNative || degraded.Grade != PurityGradeStandard || degraded.Score <= 70 {
		t.Fatalf("expected graceful single-source degradation, got %+v", degraded)
	}

	// 6. Unreachable empty exit -> Checked=false
	unreach := ComputePurityScore(ExitInfo{Reachable: false}, "", 0)
	if unreach.Checked {
		t.Fatalf("expected Checked=false for unreachable empty exit, got %+v", unreach)
	}
}

func TestProbeIPPurityOfflineWithMockProxy(t *testing.T) {
	resetPurityCacheForTest()
	origRisk, origWho, origTrace := purityIPRiskBaseURL, purityIPWhoURL, purityTraceURL
	t.Cleanup(func() {
		purityIPRiskBaseURL = origRisk
		purityIPWhoURL = origWho
		purityTraceURL = origTrace
		resetPurityCacheForTest()
	})

	mode := "native"
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipwho":
			switch mode {
			case "native":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"success":true,"ip":"198.51.100.25","country_code":"US","connection":{"isp":"AT&T Enterprises","domain":"att.example"},"timezone":{"id":"America/Chicago"}}`)
			case "tz-conflict":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"success":true,"ip":"198.51.100.25","country_code":"US","connection":{"isp":"ISP Carrier","domain":"isp.example"},"timezone":{"id":"Asia/Shanghai"}}`)
			default:
				w.WriteHeader(http.StatusGatewayTimeout)
			}
		case "/trace":
			_, _ = io.WriteString(w, "ip=198.51.100.25\nloc=US\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer target.Close()

	// Forward plain HTTP proxy on 127.0.0.1:0 so ProbeIPPurity exercises ProxyURL(port, ProtoHTTP)
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp, err := http.DefaultClient.Do(outReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxySrv.Close()
	proxyPort := proxySrv.Listener.Addr().(*net.TCPAddr).Port

	purityIPRiskBaseURL = target.URL + "/iprisk"
	purityIPWhoURL = target.URL + "/ipwho"
	purityTraceURL = target.URL + "/trace"

	base := ExitInfo{
		Reachable:     true,
		MaskedIP:      "198.51.*.*",
		CountryCode:   "US",
		CountryName:   "美国",
		Timezone:      "America/Los_Angeles",
		NodeType:      "isp",
		LatencyMillis: 25,
	}

	gotNative := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, base)
	if !gotNative.Checked || !gotNative.IsNative || gotNative.Grade != PurityGradeNative {
		t.Fatalf("expected native residential via mock proxy, got %+v", gotNative)
	}

	mode = "tz-conflict"
	gotConflict := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, base)
	if !gotConflict.Checked || gotConflict.IsNative || gotConflict.Grade != PurityGradeBroadcast {
		t.Fatalf("expected broadcast downgrade on cross-continent TZ conflict, got %+v", gotConflict)
	}

	mode = "fail"
	gotDegraded := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, base)
	if !gotDegraded.Checked || gotDegraded.IsNative || gotDegraded.Grade != PurityGradeStandard {
		t.Fatalf("expected graceful degradation when ipwho fails, got %+v", gotDegraded)
	}
}

func TestAccountProfilesCRUDAndPathSafety(t *testing.T) {
	home := filepath.Join(t.TempDir(), "cg-home")
	t.Setenv("FURCI_HOME", home)
	t.Setenv("FURCI_SKIP_RC", "1")

	if got := LoadProfiles(); len(got) != 0 {
		t.Fatalf("expected empty profiles initially, got %+v", got)
	}

	u1 := randomFixtureVal(t)
	p1 := randomFixtureVal(t)

	// 1. Upsert with explicit ID and auto-generated ID
	list, err := UpsertProfile(AccountProfile{
		ID:          "acct-main",
		Name:        "主力账号",
		ChannelMode: ProfileChannelDefault,
		CreatedAt:   "2026-03-01 10:00",
	})
	if err != nil || len(list) != 1 {
		t.Fatalf("UpsertProfile #1 failed: list=%+v err=%v", list, err)
	}

	list, err = UpsertProfile(AccountProfile{
		Name:        "工作账号",
		ChannelMode: ProfileChannelUpstream,
		Upstream: UpstreamConfig{
			Protocol: UpstreamProtoSOCKS5,
			Host:     "gate.isp.example",
			Port:     10002,
			Username: u1,
			Password: p1,
			Label:    "美西住宅2",
		},
		TimezoneMode: "America/New_York",
	})
	if err != nil || len(list) != 2 {
		t.Fatalf("UpsertProfile #2 failed: list=%+v err=%v", list, err)
	}
	autoID := list[1].ID
	if ValidateProfileID(autoID) != nil {
		t.Fatalf("auto-generated ID %q failed validation", autoID)
	}

	// Verify 0600 file permissions on profiles.json (POSIX owner-only; Windows Mode().Perm() reflects writable as 0666)
	st, err := os.Stat(ProfilesPath())
	if err != nil {
		t.Fatalf("stat profiles.json failed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected profiles.json perm 0600, got %o", perm)
		}
	} else if st.Mode().Perm()&0o200 == 0 {
		t.Fatalf("expected writable profiles.json on windows, got %o", st.Mode().Perm())
	}

	// 2. Update existing profile preserves CreatedAt
	list, err = UpsertProfile(AccountProfile{
		ID:           "acct-main",
		Name:         "主力 Pro 账号",
		TimezoneMode: "Asia/Tokyo",
		LastUsedAt:   "2026-03-02 09:30",
	})
	if err != nil || len(list) != 2 {
		t.Fatalf("UpsertProfile update failed: %v", err)
	}
	loaded := LoadProfiles()
	if len(loaded) != 2 || loaded[0].Name != "主力 Pro 账号" || loaded[0].CreatedAt != "2026-03-01 10:00" || loaded[0].LastUsedAt != "2026-03-02 09:30" {
		t.Fatalf("unexpected updated profile: %+v", loaded[0])
	}
	if strings.Contains(loaded[1].ChannelSummary(), u1) || strings.Contains(loaded[1].ChannelSummary(), p1) {
		t.Fatalf("ChannelSummary leaked credentials: %q", loaded[1].ChannelSummary())
	}

	// 3. Create isolated user-data folders and verify DeleteProfile cleans up only target folder
	mainDataDir := ProfileDataDir("acct-main")
	workDataDir := ProfileDataDir(autoID)
	if err := os.MkdirAll(mainDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workDataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(home, "sentinel.txt")
	if err := os.WriteFile(sentinel, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	afterDel, err := DeleteProfile("acct-main")
	if err != nil || len(afterDel) != 1 || afterDel[0].ID != autoID {
		t.Fatalf("DeleteProfile failed: list=%+v err=%v", afterDel, err)
	}
	if _, err := os.Stat(filepath.Dir(mainDataDir)); !os.IsNotExist(err) {
		t.Fatalf("expected profile folder removed, stat err=%v", err)
	}
	if _, err := os.Stat(workDataDir); err != nil {
		t.Fatalf("sibling profile folder must remain intact: %v", err)
	}

	// 4. Strict path traversal / unsafe ID checks
	unsafeIDs := []string{
		"",
		".",
		"..",
		"../sentinel.txt",
		"../../etc/passwd",
		"a/b",
		`a\b`,
		"-leading-dash",
		"trailing-dash-",
		"has space",
		"null\x00byte",
		strings.Repeat("x", 65),
	}
	for _, bad := range unsafeIDs {
		if ValidateProfileID(bad) == nil {
			t.Fatalf("ValidateProfileID(%q) unexpectedly succeeded", bad)
		}
		if gotDir := ProfileDataDir(bad); gotDir != "" {
			t.Fatalf("ProfileDataDir(%q) must return empty string, got %q", bad, gotDir)
		}
		if err := SaveProfiles([]AccountProfile{{ID: bad, Name: "bad"}}); err == nil {
			t.Fatalf("SaveProfiles(%q) should fail", bad)
		}
		if bad != "" {
			if _, err := UpsertProfile(AccountProfile{ID: bad, Name: "bad"}); err == nil {
				t.Fatalf("UpsertProfile(%q) should fail", bad)
			}
		}
		if _, err := DeleteProfile(bad); err == nil {
			t.Fatalf("DeleteProfile(%q) should fail", bad)
		}
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("sentinel outside profiles dir was harmed: %v", err)
	}
}

func TestFormatSupportDiagReportRedactionAndLineBudget(t *testing.T) {
	secretUser := "usr_" + randomFixtureVal(t)
	secretPass := "sec_" + randomFixtureVal(t) + "@" + randomFixtureVal(t)
	secretURLPass := "url_" + randomFixtureVal(t)
	secretToken := "cg1://" + randomFixtureVal(t) + randomFixtureVal(t)
	secretSealed := "enc1:" + randomFixtureVal(t) + randomFixtureVal(t)
	secretKV := "kv_" + randomFixtureVal(t)

	rawIPv4A := "198.51.100.77"
	rawIPv4B := "192.0.2.88"
	rawIPv6 := "2001:db8:85a3::8a2e:370:7334"

	proxyColonLine := strings.Join([]string{"gate.isp.example", "10002", secretUser, secretPass}, ":")
	proxyURLStr := fmt.Sprintf("%s://%s@%s", "socks5", secretUser+":"+secretURLPass, rawIPv4B+":1080")

	snap := StatusSnapshot{
		Version:           "1.3.0",
		Platform:          "darwin",
		Enabled:           true,
		ChannelMode:       ChannelUpstream,
		UpstreamSummary:   fmt.Sprintf("美西独享 · %s:10002 (%s)", rawIPv4A, secretSealed),
		UpstreamDialMode:  DialAuto,
		RelayPort:         17890,
		RelayActive:       true,
		LocalChainPort:    7890,
		WatchdogActive:    true,
		KernelLockMode:    "macOS Seatbelt 内核级防直连",
		ProxyPort:         17890,
		ProxyPortOpen:     true,
		ProxyProtocol:     "http",
		TunInterface:      "utun4",
		TunActive:         true,
		ExitReachable:     true,
		ExitIP:            rawIPv4A, // Full unmasked ExitIP on StatusSnapshot must still be redacted in support tickets!
		ExitIPMasked:      rawIPv4A, // Intentionally unmasked to verify report self-sanitizes!
		ExitCountry:       "US",
		ExitCountryName:   "美国",
		ExitNodeType:      "isp",
		ExitNodeLabel:     "ISP 住宅",
		ExitLatencyMs:     118,
		TimezoneMode:      TimezoneAuto,
		EffectiveTimezone: "America/Los_Angeles",
		LocaleAlign:       true,
		ClaudeAppRunning:  true,
		UpdatedAt:         "15:30:45",
	}

	purity := &PurityResult{
		Checked:      true,
		Score:        96,
		Grade:        PurityGradeNative,
		IsNative:     true,
		NativeDetail: "双源地理归属一致 (US)",
		ASNType:      "isp",
		LatencyMs:    118,
		JitterMs:     9,
		Summary:      fmt.Sprintf("原生住宅 · 优 (96/100) · IP %s · 延迟 118ms / 抖动 9ms", rawIPv4A),
	}

	events := []string{
		fmt.Sprintf("03-01 15:10:02 · 导入节点 %s 及激活码 %s", proxyColonLine, secretToken),
		fmt.Sprintf("03-01 15:12:11 · 连接回退 %s 且 IPv6=%s", proxyURLStr, rawIPv6),
		fmt.Sprintf("03-01 15:14:00 · 校验回执 password=%s via 127.0.0.1:17890", secretKV),
		"03-01 15:15:00 · 第 4 条事件不应出现在摘要中",
		"03-01 15:16:00 · 第 5 条事件不应出现在摘要中",
	}

	report := FormatSupportDiagReport(snap, purity, events)
	lines := strings.Split(strings.TrimSpace(report), "\n")
	if len(lines) < 8 || len(lines) > 12 {
		t.Fatalf("expected 8..12 lines, got %d lines:\n%s", len(lines), report)
	}
	if !strings.Contains(report, "Furci 诊断摘要") || !strings.Contains(report, "America/Los_Angeles") || !strings.Contains(report, "原生住宅 · 优") {
		t.Fatalf("report missing expected summary fields:\n%s", report)
	}
	if strings.Contains(report, "第 4 条事件") || strings.Contains(report, "第 5 条事件") {
		t.Fatalf("report must cap recent events at 3:\n%s", report)
	}

	// Verify ZERO secrets or raw IPs leaked anywhere in output
	forbidden := []string{
		secretUser,
		secretPass,
		secretURLPass,
		secretToken,
		secretSealed,
		secretKV,
		rawIPv4A,
		rawIPv4B,
		rawIPv6,
		"127.0.0.1",
	}
	for _, leak := range forbidden {
		if strings.Contains(report, leak) {
			t.Fatalf("SECURITY LEAK: report contained %q:\n%s", leak, report)
		}
	}

	// Also verify no 4-octet raw IPv4 regex matches anywhere in the entire report
	rawV4Re := regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)
	if m := rawV4Re.FindString(report); m != "" {
		t.Fatalf("found unmasked IPv4 %q in report:\n%s", m, report)
	}

	// Also check nil purity + empty events still stays within 8..12 lines
	minReport := FormatSupportDiagReport(StatusSnapshot{Version: "1.3.0"}, nil, nil)
	minLines := strings.Split(strings.TrimSpace(minReport), "\n")
	if len(minLines) < 8 || len(minLines) > 12 {
		t.Fatalf("expected 8..12 lines for minimal report, got %d:\n%s", len(minLines), minReport)
	}

	_ = time.Second
}

func TestProbeIPPurityIPRiskIntegrationCacheAndFallback(t *testing.T) {
	resetPurityCacheForTest()
	resetProbeCacheForTest()
	origRisk, origWho, origTrace := purityIPRiskBaseURL, purityIPWhoURL, purityTraceURL
	t.Cleanup(func() {
		purityIPRiskBaseURL = origRisk
		purityIPWhoURL = origWho
		purityTraceURL = origTrace
		resetPurityCacheForTest()
		resetProbeCacheForTest()
	})

	if !IsClaudeEcosystemHost("ip.net.coffee:443") {
		t.Fatal("expected IsClaudeEcosystemHost(\"ip.net.coffee:443\") == true")
	}

	var ipriskHits atomic.Int32
	var ipwhoHits atomic.Int32

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/iprisk/198.51.100.42":
			ipriskHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"ip": "198.51.100.42",
				"cidr": "198.51.100.0/24",
				"is_datacenter": false,
				"isResidential": true,
				"isBroadcast": null,
				"is_vpn": false,
				"is_proxy": false,
				"is_tor": false,
				"is_crawler": false,
				"is_abuser": false,
				"is_mobile": false,
				"company_type": "business",
				"company_name": "Example Telecom",
				"abuser_score": "0.0005 (Very Low)",
				"datacenter_name": "",
				"asn": 5650,
				"asOrganization": "Example Communications",
				"country": "United States",
				"countryCode": "us",
				"region": "Virginia",
				"city": "Ashburn",
				"timezone": "America/Los_Angeles",
				"trust_score": 97
			}`)
		case "/api/iprisk/198.51.100.88":
			ipriskHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"ip": "198.51.100.88",
				"is_datacenter": false,
				"isResidential": true,
				"is_vpn": false,
				"is_proxy": false,
				"is_abuser": false,
				"country": "Hong Kong",
				"countryCode": "hk",
				"timezone": "Asia/Hong_Kong",
				"trust_score": 95
			}`)
		case "/api/iprisk/198.51.100.99":
			ipriskHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"ip": "198.51.100.99",
				"is_datacenter": true,
				"isResidential": false,
				"is_vpn": true,
				"is_proxy": true,
				"is_tor": false,
				"is_crawler": false,
				"is_abuser": false,
				"company_type": "hosting",
				"company_name": "Example Hosting LLC",
				"abuser_score": "0.0240 (Elevated)",
				"datacenter_name": "Example Cloud",
				"countryCode": "us",
				"timezone": "America/Los_Angeles",
				"trust_score": 42
			}`)
		case "/api/iprisk/198.51.100.50":
			ipriskHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"upstream unavailable"}`)
		case "/api/iprisk/198.51.100.51":
			ipriskHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"198.51.100.51","countryCode":"us","trust_score":null}`)
		case "/ipwho":
			ipwhoHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":true,"ip":"198.51.100.50","country_code":"US","connection":{"isp":"Example Broadband","domain":"isp.example"},"timezone":{"id":"America/New_York"}}`)
		case "/trace":
			_, _ = io.WriteString(w, "ip=198.51.100.42\nloc=US\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer target.Close()

	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		resp, err := http.DefaultClient.Do(outReq)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxySrv.Close()
	proxyPort := proxySrv.Listener.Addr().(*net.TCPAddr).Port

	purityIPRiskBaseURL = target.URL + "/api/iprisk"
	purityIPWhoURL = target.URL + "/ipwho"
	purityTraceURL = target.URL + "/trace"

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	setPurityNowForTest(func() time.Time { return now })
	setProbeNowForTest(func() time.Time { return now })

	// 1. Clean residential IP (trust_score 97) + preserve East Coast America/New_York timezone
	nyExit := ExitInfo{
		Reachable:     true,
		RawIP:         "198.51.100.42",
		MaskedIP:      "198.51.*.*",
		CountryCode:   "US",
		CountryName:   "美国",
		Timezone:      "America/New_York",
		Org:           "AS5650 Example Communications",
		NodeType:      "isp",
		NodeLabel:     "ISP 住宅",
		LatencyMillis: 165,
	}
	storeCachedIPMeta(nyExit, now)

	res97 := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, nyExit)
	if !res97.Checked || res97.Score != 97 || !res97.IsNative || res97.Grade != PurityGradeNative {
		t.Fatalf("expected Score=97 IsNative=true Grade=%q, got %+v", PurityGradeNative, res97)
	}
	if res97.Source != PuritySourceIPNetCoffee || res97.ASNType != "isp" {
		t.Fatalf("expected Source=%q ASNType=isp, got %+v", PuritySourceIPNetCoffee, res97)
	}
	if len(res97.RiskFlags) != 0 {
		t.Fatalf("expected zero RiskFlags for clean residential IP, got %v", res97.RiskFlags)
	}
	if res97.IsResidential == nil || !*res97.IsResidential || res97.AbuserScore != "0.0005 (Very Low)" {
		t.Fatalf("expected structured residential & abuserScore fields, got %+v", res97)
	}
	ApplyPurityToExit(&nyExit, res97)
	if nyExit.Timezone != "America/New_York" {
		t.Fatalf("CRITICAL: iprisk /24 timezone clobbered ExitInfo.Timezone: got %q, want America/New_York", nyExit.Timezone)
	}
	if meta, ok := lookupCachedIPMeta("198.51.100.42", now); !ok || meta.Timezone != "America/New_York" {
		t.Fatalf("CRITICAL: cached IP meta timezone clobbered: ok=%v meta=%+v", ok, meta)
	}
	if got := ResolveEffectiveTimezone(DefaultConfig(), nyExit); got != "America/New_York" {
		t.Fatalf("expected ResolveEffectiveTimezone=America/New_York, got %q", got)
	}

	// 2. 6-hour per-IP cache avoids a second iprisk request for 198.51.100.42
	hitsAfterFirst := ipriskHits.Load()
	if hitsAfterFirst != 1 {
		t.Fatalf("expected 1 iprisk hit on first call, got %d", hitsAfterFirst)
	}
	now = now.Add(2 * time.Hour)
	resCached := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, nyExit)
	if resCached.Score != 97 || resCached.Source != PuritySourceIPNetCoffee {
		t.Fatalf("expected cached Score=97, got %+v", resCached)
	}
	if ipriskHits.Load() != 1 {
		t.Fatalf("expected 6h cache hit to avoid second iprisk call, got %d hits", ipriskHits.Load())
	}

	// After >6 hours, cache expires and re-fetches cleanly
	now = now.Add(4*time.Hour + 5*time.Minute)
	_ = ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, nyExit)
	if ipriskHits.Load() != 2 {
		t.Fatalf("expected cache expiry after >6h to re-fetch iprisk, got %d hits", ipriskHits.Load())
	}

	// 3. Restricted country override: trust_score=95 on HK/CN MUST force Score=0 & PurityGradeRestricted
	// Case 3a: iprisk reports HK while primary geo was US/unknown
	hkByRisk := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, ExitInfo{
		Reachable:     true,
		RawIP:         "198.51.100.88",
		CountryCode:   "US",
		Timezone:      "America/Los_Angeles",
		LatencyMillis: 45,
	})
	if !hkByRisk.Checked || hkByRisk.Score != 0 || hkByRisk.Grade != PurityGradeRestricted || hkByRisk.IsNative {
		t.Fatalf("expected restricted override Score=0 Grade=%q when iprisk reports HK, got %+v", PurityGradeRestricted, hkByRisk)
	}
	// Case 3b: primary exit itself is CN/HK even if iprisk has trust_score=97 cached/returned
	cnExit := ExitInfo{
		Reachable:     true,
		RawIP:         "198.51.100.42",
		CountryCode:   "CN",
		CountryName:   "中国大陆",
		Restricted:    true,
		LatencyMillis: 40,
	}
	cnRes := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, cnExit)
	if !cnRes.Checked || cnRes.Score != 0 || cnRes.Grade != PurityGradeRestricted || cnRes.IsNative {
		t.Fatalf("expected restricted override Score=0 Grade=%q when baseExit is CN, got %+v", PurityGradeRestricted, cnRes)
	}

	// 4. Datacenter + VPN + Proxy risk flags (trust_score=42) + ApplyPurityToExit catches masked datacenter
	maskedDCExit := ExitInfo{
		Reachable:     true,
		RawIP:         "198.51.100.99",
		CountryCode:   "US",
		CountryName:   "美国",
		Timezone:      "America/Chicago",
		Org:           "AS64500 Opaque Leasing Corp",
		NodeType:      "isp",
		NodeLabel:     "ISP 住宅",
		LatencyMillis: 190,
	}
	dcRes := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, maskedDCExit)
	if !dcRes.Checked || dcRes.Score != 42 || dcRes.ASNType != "hosting" || dcRes.Grade != PurityGradeHosting || dcRes.IsNative {
		t.Fatalf("expected Score=42 ASNType=hosting Grade=%q, got %+v", PurityGradeHosting, dcRes)
	}
	wantFlags := []string{"VPN", "代理"}
	if !slices.Equal(dcRes.RiskFlags, wantFlags) {
		t.Fatalf("expected RiskFlags=%v, got %v", wantFlags, dcRes.RiskFlags)
	}
	ApplyPurityToExit(&maskedDCExit, dcRes)
	if maskedDCExit.NodeType != "hosting" || maskedDCExit.NodeLabel != "机房节点" {
		t.Fatalf("expected ApplyPurityToExit to reclassify masked datacenter to hosting, got %+v", maskedDCExit)
	}
	if maskedDCExit.Timezone != "America/Chicago" {
		t.Fatalf("expected America/Chicago preserved on maskedDCExit, got %q", maskedDCExit.Timezone)
	}

	// 5. Graceful fallback to ipwho.is ComputePurityScore on HTTP 500 or null trust_score
	fallback500 := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, ExitInfo{
		Reachable:     true,
		RawIP:         "198.51.100.50",
		CountryCode:   "US",
		Timezone:      "America/New_York",
		NodeType:      "isp",
		LatencyMillis: 140,
	})
	if !fallback500.Checked || fallback500.Source != PuritySourceMultiGeo || !fallback500.IsNative || fallback500.Grade != PurityGradeNative {
		t.Fatalf("expected HTTP 500 on iprisk to fall back to ipwho.is multi-geo native score, got %+v", fallback500)
	}

	fallbackNull := ProbeIPPurity(context.Background(), proxyPort, ProtoHTTP, ExitInfo{
		Reachable:     true,
		RawIP:         "198.51.100.51",
		CountryCode:   "US",
		Timezone:      "America/New_York",
		NodeType:      "isp",
		LatencyMillis: 140,
	})
	if !fallbackNull.Checked || fallbackNull.Source != PuritySourceMultiGeo || !fallbackNull.IsNative {
		t.Fatalf("expected trust_score:null on iprisk to fall back to ipwho.is multi-geo native score, got %+v", fallbackNull)
	}
}
