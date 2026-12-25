package core

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestScorePoolCandidate(t *testing.T) {
	nativePurity := PurityResult{
		Checked:  true,
		Score:    98,
		Grade:    PurityGradeNative,
		IsNative: true,
		ASNType:  "isp",
	}

	// 1. Unreachable or restricted candidates must always score 0
	if got := ScorePoolCandidate(ExitInfo{Reachable: false, CountryCode: "US"}, nativePurity, true); got != 0 {
		t.Fatalf("expected 0 when exit.Reachable=false, got %d", got)
	}
	if got := ScorePoolCandidate(ExitInfo{Reachable: true, CountryCode: "US", LatencyMillis: 80}, nativePurity, false); got != 0 {
		t.Fatalf("expected 0 when reachable=false, got %d", got)
	}
	if got := ScorePoolCandidate(ExitInfo{Reachable: true, CountryCode: "HK", Restricted: true, LatencyMillis: 30}, nativePurity, true); got != 0 {
		t.Fatalf("expected 0 for restricted HK exit, got %d", got)
	}
	if got := ScorePoolCandidate(ExitInfo{Reachable: true, CountryCode: "CN", LatencyMillis: 25}, nativePurity, true); got != 0 {
		t.Fatalf("expected 0 for restricted country code CN even if Restricted flag omitted, got %d", got)
	}
	restrictedPurity := PurityResult{Checked: true, Score: 0, Grade: PurityGradeRestricted}
	if got := ScorePoolCandidate(ExitInfo{Reachable: true, CountryCode: "US", LatencyMillis: 90}, restrictedPurity, true); got != 0 {
		t.Fatalf("expected 0 when purity grade is restricted, got %d", got)
	}

	// 2. Verify exact 70% purity + 30% latency bracket math across all 5 latency tiers
	latencyCases := []struct {
		latMs int64
		want  int // (98*70 + lScore*30 + 50) / 100
	}{
		{95, 99},  // <=120ms -> 100: (6860 + 3000 + 50)/100 = 99
		{142, 94}, // <=250ms -> 85:  (6860 + 2550 + 50)/100 = 94
		{320, 88}, // <=450ms -> 65:  (6860 + 1950 + 50)/100 = 88
		{650, 81}, // <=800ms -> 40:  (6860 + 1200 + 50)/100 = 81
		{950, 75}, // >800ms  -> 20:  (6860 + 600  + 50)/100 = 75
	}
	for _, tc := range latencyCases {
		exit := ExitInfo{Reachable: true, CountryCode: "US", LatencyMillis: tc.latMs}
		if got := ScorePoolCandidate(exit, nativePurity, true); got != tc.want {
			t.Fatalf("latency %dms: got %d, want %d", tc.latMs, got, tc.want)
		}
	}

	// 3. Unchecked purity falls back to baseline 75: (75*70 + 100*30 + 50)/100 = 83
	uncheckedScore := ScorePoolCandidate(
		ExitInfo{Reachable: true, CountryCode: "JP", LatencyMillis: 85},
		PurityResult{Checked: false},
		true,
	)
	if uncheckedScore != 83 {
		t.Fatalf("expected baseline unchecked composite score 83, got %d", uncheckedScore)
	}

	// 4. Native residential ISP at moderate latency beats ultra-low-latency datacenter hosting
	hostingPurity := PurityResult{Checked: true, Score: 58, Grade: PurityGradeHosting, ASNType: "hosting"}
	hostingScore := ScorePoolCandidate(ExitInfo{Reachable: true, CountryCode: "SG", LatencyMillis: 45}, hostingPurity, true)
	nativeModerate := ScorePoolCandidate(ExitInfo{Reachable: true, CountryCode: "US", LatencyMillis: 190}, nativePurity, true)
	if nativeModerate <= hostingScore {
		t.Fatalf("expected native residential (%d) to outrank datacenter hosting (%d)", nativeModerate, hostingScore)
	}
}

func TestShouldSwitchStickyPrimary(t *testing.T) {
	healthyBase := PoolCandidateResult{
		Reachable:      true,
		Restricted:     false,
		Exit:           ExitInfo{Reachable: true, CountryCode: "US"},
		CompositeScore: 80,
	}

	// Minor jitter / modest score improvement (<18) must NOT trigger IP hop
	minorBetter := healthyBase
	minorBetter.CompositeScore = 97 // delta = 17 < 18
	if ShouldSwitchStickyPrimary(healthyBase, minorBetter) {
		t.Fatalf("expected sticky primary to hold when delta is 17 (<18)")
	}

	// Exact threshold (>=18) switches cleanly
	majorBetter := healthyBase
	majorBetter.CompositeScore = 98 // delta = 18
	if !ShouldSwitchStickyPrimary(healthyBase, majorBetter) {
		t.Fatalf("expected switch when challenger beats current by >= 18")
	}

	// Unreachable current switches immediately to any compliant challenger
	deadCurrent := PoolCandidateResult{
		Reachable:      false,
		Exit:           ExitInfo{Reachable: false, Message: "timeout"},
		CompositeScore: 0,
	}
	modestChallenger := PoolCandidateResult{
		Reachable:      true,
		Exit:           ExitInfo{Reachable: true, CountryCode: "US"},
		CompositeScore: 72,
	}
	if !ShouldSwitchStickyPrimary(deadCurrent, modestChallenger) {
		t.Fatalf("expected immediate switch away from unreachable current node")
	}

	// Restricted current switches immediately to compliant challenger
	restrictedCurrent := PoolCandidateResult{
		Reachable:      true,
		Restricted:     true,
		Exit:           ExitInfo{Reachable: true, CountryCode: "HK", Restricted: true},
		CompositeScore: 0,
	}
	if !ShouldSwitchStickyPrimary(restrictedCurrent, modestChallenger) {
		t.Fatalf("expected immediate switch away from restricted current node")
	}

	// Never switch to an unreachable or restricted challenger even if current is dead
	if ShouldSwitchStickyPrimary(deadCurrent, restrictedCurrent) {
		t.Fatalf("must never switch to a restricted challenger")
	}
	if ShouldSwitchStickyPrimary(deadCurrent, deadCurrent) {
		t.Fatalf("must never switch to an unreachable challenger")
	}
}

func TestParsePoolLinesFormatsCommentsAndDedup(t *testing.T) {
	if got, err := ParsePoolLines("  \n# comment only\r\n  # another comment \n"); err != nil || len(got) != 0 {
		t.Fatalf("expected empty result for comment-only input, got len=%d err=%v", len(got), err)
	}

	sec1 := randomFixtureVal(t)
	sec2 := randomFixtureVal(t) + "#" + randomFixtureVal(t) // '#' inside password without leading space
	tokPriSec := randomFixtureVal(t)
	tokBakSec := randomFixtureVal(t)

	tokBackup := UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5,
		Host:     "203.0.113.55",
		Port:     1080,
		Username: "tok_bak",
		Password: tokBakSec,
		Label:    "令牌备节点",
	}
	cgToken, err := EncodeActivationToken(TokenPayload{
		Upstream: UpstreamConfig{
			Protocol: UpstreamProtoHTTP,
			Host:     "198.51.100.50",
			Port:     10001,
			Username: "tok_pri",
			Password: tokPriSec,
			Label:    "令牌主节点",
		},
		BackupUpstream:  &tokBackup,
		AllowClaudeOnly: true,
	})
	if err != nil {
		t.Fatalf("EncodeActivationToken: %v", err)
	}

	lineSocks := fmt.Sprintf("%s://%s@%s # 美西住宅A", "socks5", "u_sess1:"+sec1, "gate.isp.example:10000")
	// Duplicate of lineSocks (same protocol, case-insensitive host, same user+pass) -> should deduplicate
	lineSocksDup := fmt.Sprintf("%s://%s@%s", "socks5", "u_sess1:"+sec1, "GATE.ISP.EXAMPLE:10000")
	// Same host:port:user but different password (provider encodes session/geo in password) -> must NOT deduplicate
	secDiffPass := randomFixtureVal(t)
	lineSameUserDiffPass := fmt.Sprintf("%s://%s@%s", "socks5", "u_sess1:"+secDiffPass, "gate.isp.example:10000")
	// Same host:port:user:pass but different explicit protocol -> must NOT deduplicate
	lineSameUserDiffProto := fmt.Sprintf("%s://%s@%s", "http", "u_sess1:"+sec1, "gate.isp.example:10000")
	// Distinct ISP session username on the SAME gateway host:port -> must NOT be deduplicated
	lineSameGateDiffSession := strings.Join([]string{"gate.isp.example", "10000", "u_sess2", sec2}, ":") + "\t# 美西住宅B"
	lineBare := "192.0.2.88:3128"

	rawPool := strings.Join([]string{
		"# Static residential pool",
		"",
		lineSocks,
		lineSocksDup,
		lineSameUserDiffPass,
		lineSameUserDiffProto,
		lineSameGateDiffSession,
		cgToken,
		lineBare,
		"192.0.2.88:3128", // exact duplicate
	}, "\r\n")

	got, err := ParsePoolLines(rawPool)
	if err != nil {
		t.Fatalf("ParsePoolLines failed: %v", err)
	}
	// Expect: u_sess1(socks5), u_sess1(diff pass), u_sess1(http), u_sess2, cgToken primary, cgToken backup, 192.0.2.88:3128 => 7 unique nodes
	if len(got) != 7 {
		t.Fatalf("expected 7 deduplicated nodes, got %d: %+v", len(got), got)
	}
	if got[0].Label != "美西住宅A" || got[0].Username != "u_sess1" {
		t.Fatalf("unexpected node[0]: label=%q user=%q", got[0].Label, got[0].Username)
	}
	if got[1].Password != secDiffPass || got[2].Protocol != UpstreamProtoHTTP {
		t.Fatalf("expected distinct password/protocol entries to be preserved: got[1]=%+v got[2]=%+v", got[1], got[2])
	}
	if got[3].Label != "美西住宅B" || got[3].Username != "u_sess2" || got[3].Password != sec2 {
		t.Fatalf("expected '#' inside password preserved and inline label parsed on node[3], got label=%q user=%q", got[3].Label, got[3].Username)
	}
	if !got[4].Bundled || got[4].Host != "198.51.100.50" || !got[5].Bundled || got[5].Host != "203.0.113.55" {
		t.Fatalf("expected cg1:// primary and backup marked Bundled=true")
	}

	// Malformed line must report exact 1-based line number without echoing secret values
	badInput := "# header\n192.0.2.88:3128\ninvalid_proxy_entry\n"
	if _, err := ParsePoolLines(badInput); err == nil || !strings.Contains(err.Error(), "第 3 行") {
		t.Fatalf("expected line 3 parse error, got %v", err)
	}
}

type mockPoolNodeSpec struct {
	proto        string // "socks5" | "http"
	authUser     string
	authPass     string
	rejectAuth   bool
	country      string
	secondaryCC  string
	timezone     string
	org          string
	isp          string
	domain       string
	simLatencyMs int64
	exitIP       string
}

func startMockPoolNode(t *testing.T, spec mockPoolNodeSpec, inFlight, maxObserved *atomic.Int32) (int, *httptest.Server) {
	t.Helper()

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ipinfo" && inFlight != nil && maxObserved != nil {
			cur := inFlight.Add(1)
			for {
				prev := maxObserved.Load()
				if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
					break
				}
			}
			time.Sleep(25 * time.Millisecond)
			defer inFlight.Add(-1)
		}
		switch r.URL.Path {
		case "/ipinfo":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ip":         spec.exitIP,
				"country":    spec.country,
				"timezone":   spec.timezone,
				"org":        spec.org,
				"latency_ms": spec.simLatencyMs,
			})
		case "/ipwho":
			secCC := spec.secondaryCC
			if secCC == "" {
				secCC = spec.country
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success":      true,
				"ip":           spec.exitIP,
				"country_code": secCC,
				"connection": map[string]string{
					"isp":    spec.isp,
					"domain": spec.domain,
				},
				"timezone": map[string]string{
					"id": spec.timezone,
				},
			})
		case "/trace":
			_, _ = fmt.Fprintf(w, "ip=%s\nloc=%s\n", spec.exitIP, spec.country)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(backend.Close)
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			if spec.proto == UpstreamProtoSOCKS5 {
				go serveMockSOCKS5Conn(conn, spec.authUser, spec.authPass, spec.rejectAuth, backendAddr)
			} else {
				go serveMockHTTPProxyConn(conn, spec.authUser, spec.authPass, spec.rejectAuth, backendAddr)
			}
		}
	}()

	return ln.Addr().(*net.TCPAddr).Port, backend
}

func serveMockHTTPProxyConn(conn net.Conn, wantUser, wantPass string, rejectAuth bool, backendAddr string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if rejectAuth || wantUser != "" {
		wantHdr := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
		if rejectAuth || req.Header.Get("Proxy-Authorization") != wantHdr {
			_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}

	if req.Method == http.MethodConnect {
		dst, err := net.DialTimeout("tcp", backendAddr, 2*time.Second)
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

	outReq := req.Clone(context.Background())
	outReq.RequestURI = ""
	outReq.URL.Scheme = "http"
	outReq.URL.Host = backendAddr
	resp, err := http.DefaultTransport.RoundTrip(outReq)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
		return
	}
	defer resp.Body.Close()
	_ = resp.Write(conn)
}

func serveMockSOCKS5Conn(conn net.Conn, wantUser, wantPass string, rejectAuth bool, backendAddr string) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}

	if wantUser != "" || rejectAuth {
		_, _ = conn.Write([]byte{0x05, 0x02}) // RFC 1929 username/password
		var ver [2]byte
		if _, err := io.ReadFull(conn, ver[:]); err != nil || ver[0] != 0x01 {
			return
		}
		uBuf := make([]byte, int(ver[1]))
		if _, err := io.ReadFull(conn, uBuf); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(conn, pLen[:]); err != nil {
			return
		}
		pBuf := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(conn, pBuf); err != nil {
			return
		}
		if rejectAuth || string(uBuf) != wantUser || string(pBuf) != wantPass {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x00})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x00})
	}

	// Read CONNECT request header: VER CMD RSV ATYP
	var reqHdr [4]byte
	if _, err := io.ReadFull(conn, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}
	switch reqHdr[3] {
	case 0x01: // IPv4
		if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
			return
		}
	case 0x03: // Domain
		var dLen [1]byte
		if _, err := io.ReadFull(conn, dLen[:]); err != nil {
			return
		}
		if _, err := io.ReadFull(conn, make([]byte, int(dLen[0]))); err != nil {
			return
		}
	case 0x04: // IPv6
		if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
			return
		}
	default:
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return
	}
	_ = binary.BigEndian.Uint16(portBytes[:])

	dst, err := net.DialTimeout("tcp", backendAddr, 2*time.Second)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer dst.Close()

	_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	go func() {
		_, _ = io.Copy(dst, conn)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(conn, dst)
}

// installOfflinePoolProbeHooks makes EvaluateUpstreamPool fully offline and deterministic.
// It returns a counter of the purity probes that ran.
//
// The exit probe still goes through each candidate's temporary RelayServer -> mock SOCKS5/HTTP
// upstream -> mock backend. That keeps the relay chain, the upstream auth (407 / RFC 1929
// rejects) and the probe concurrency bound under test for real.
//
// The purity probe does not touch the network. The real ProbeIPPurity samples /ipwho and
// /trace: one failed /ipwho drops a native node to "standard" purity (98 -> 84), and the
// /trace RTT feeds the jitter term (98 -> 92). On a loaded CI runner either one can reorder
// candidates whose composite scores are only a few points apart. Instead, purity comes from
// the real ComputePurityScore with fixed inputs: both geo sources agree, and the RTT sample
// matches the reported latency (jitter 0). ProbeIPPurity itself is covered by
// TestProbeIPPurityOfflineWithMockProxy.
func installOfflinePoolProbeHooks(t *testing.T, probeEndpointURL string) *atomic.Int32 {
	t.Helper()
	origExitFn := poolProbeExitFn
	origPurityFn := poolProbePurityFn
	t.Cleanup(func() {
		poolProbeExitFn = origExitFn
		poolProbePurityFn = origPurityFn
	})

	purityCalls := new(atomic.Int32)
	poolProbePurityFn = func(_ context.Context, port int, proto ProxyProtocol, exit ExitInfo) PurityResult {
		purityCalls.Add(1)
		if port <= 0 || proto != ProtoHTTP || !exit.Reachable || exit.Restricted {
			t.Errorf("purity probe got port=%d proto=%q exit=%+v, want the live relay port and a reachable compliant exit",
				port, proto, exit)
		}
		return ComputePurityScore(exit, exit.CountryCode, 0)
	}

	probeExitOnce := func(ctx context.Context, port int) ExitInfo {
		proxyURL, err := url.Parse(ProxyURL(port, ProtoHTTP))
		if err != nil {
			return ExitInfo{Reachable: false, Message: err.Error()}
		}
		tr := &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeEndpointURL+"/ipinfo", nil)
		if err != nil {
			return ExitInfo{Reachable: false, Message: err.Error()}
		}
		resp, err := client.Do(req)
		if err != nil {
			return ExitInfo{Reachable: false, Message: "代理通道不可用"}
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return ExitInfo{Reachable: false, Message: "代理鉴权或转发失败"}
		}
		var parsed struct {
			IP        string `json:"ip"`
			Country   string `json:"country"`
			Timezone  string `json:"timezone"`
			Org       string `json:"org"`
			LatencyMs int64  `json:"latency_ms"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil || parsed.IP == "" {
			return ExitInfo{Reachable: false, Message: "探针响应无效"}
		}
		info := buildExitInfo(parsed.IP, parsed.Country, parsed.Timezone, parsed.Org, time.Duration(parsed.LatencyMs)*time.Millisecond)
		info.LatencyMillis = parsed.LatencyMs
		info.Protocol = ProtoHTTP
		return info
	}

	// A dead or bad-credential upstream fails the same way on every attempt, so the retry
	// cannot turn a broken node into a reachable one. It only absorbs a one-off loopback
	// hiccup on a loaded runner. Retries stay inside the candidate's semaphore slot, so they
	// do not affect the observed probe concurrency.
	poolProbeExitFn = func(ctx context.Context, port int) ExitInfo {
		var info ExitInfo
		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return info
				case <-time.After(50 * time.Millisecond):
				}
			}
			if info = probeExitOnce(ctx, port); info.Reachable {
				return info
			}
		}
		return info
	}
	return purityCalls
}

func TestEvaluateUpstreamPoolRankingStickyAndSameCountryBackup(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")

	var inFlight, maxConcurrent atomic.Int32
	passHK := randomFixtureVal(t)
	passSG := randomFixtureVal(t)
	passJP := randomFixtureVal(t)
	passUS1 := randomFixtureVal(t)
	passUS2 := randomFixtureVal(t)
	passBad := randomFixtureVal(t)

	// Expected composite scores = (purity*70 + latency score*30 + 50) / 100 (ScorePoolCandidate).
	// Purity comes from the deterministic hook in installOfflinePoolProbeHooks (geo sources agree,
	// jitter 0): native residential 98, datacenter hosting 58. Latency score: <=120ms 100,
	// <=250ms 85, <=450ms 65.

	// 0: Dead closed port
	deadPort := closedPort(t)

	// 1: HK Restricted Residential (SOCKS5) -> must be excluded (score 0)
	hkPort, _ := startMockPoolNode(t, mockPoolNodeSpec{
		proto:        UpstreamProtoSOCKS5,
		authUser:     "u_hk",
		authPass:     passHK,
		country:      "HK",
		timezone:     "Asia/Hong_Kong",
		org:          "AS4760 HKT Limited",
		isp:          "HKT Limited",
		domain:       "hkt.example",
		simLatencyMs: 32,
		exitIP:       "203.0.113.10",
	}, &inFlight, &maxConcurrent)

	// 2: SG Datacenter Hosting (HTTP) -> 50ms (latency 100), purity 58 => composite 71
	sgPort, _ := startMockPoolNode(t, mockPoolNodeSpec{
		proto:        UpstreamProtoHTTP,
		authUser:     "u_sg",
		authPass:     passSG,
		country:      "SG",
		timezone:     "Asia/Singapore",
		org:          "AS16509 Amazon.com, Inc.",
		isp:          "Amazon Technologies Inc.",
		domain:       "amazonaws.example",
		simLatencyMs: 50,
		exitIP:       "198.51.100.22",
	}, &inFlight, &maxConcurrent)

	// 3: JP Native Residential (SOCKS5) -> 135ms (latency 85), purity 98 => composite 94.
	// #2 overall, ahead of US#2 (88), but in a different country from US#1.
	jpPort, _ := startMockPoolNode(t, mockPoolNodeSpec{
		proto:        UpstreamProtoSOCKS5,
		authUser:     "u_jp",
		authPass:     passJP,
		country:      "JP",
		timezone:     "Asia/Tokyo",
		org:          "AS4713 NTT Communications Corporation",
		isp:          "NTT Communications",
		domain:       "ntt.example",
		simLatencyMs: 135,
		exitIP:       "192.0.2.33",
	}, &inFlight, &maxConcurrent)

	// 4: US Native Residential #1 (SOCKS5, Sealed Bundled) -> 8ms (latency 100), purity 98 => composite 99 (#1 overall)
	us1Port, _ := startMockPoolNode(t, mockPoolNodeSpec{
		proto:        UpstreamProtoSOCKS5,
		authUser:     "u_us1",
		authPass:     passUS1,
		country:      "US",
		timezone:     "America/Los_Angeles",
		org:          "AS7922 Comcast Cable Communications, LLC",
		isp:          "Comcast Cable",
		domain:       "comcast.example",
		simLatencyMs: 8,
		exitIP:       "198.51.100.101",
	}, &inFlight, &maxConcurrent)

	// 5: US Native Residential #2 (HTTP) -> 310ms (latency 65), purity 98 => composite 88 (#3 overall, SAME country US as #1)
	us2Port, _ := startMockPoolNode(t, mockPoolNodeSpec{
		proto:        UpstreamProtoHTTP,
		authUser:     "u_us2",
		authPass:     passUS2,
		country:      "US",
		timezone:     "America/Los_Angeles",
		org:          "AS7018 AT&T Enterprises, LLC",
		isp:          "AT&T Enterprises",
		domain:       "att.example",
		simLatencyMs: 310,
		exitIP:       "198.51.100.102",
	}, &inFlight, &maxConcurrent)

	// 6: Bad credentials HTTP 407 node
	badAuthPort, _ := startMockPoolNode(t, mockPoolNodeSpec{
		proto:        UpstreamProtoHTTP,
		authUser:     "u_bad",
		authPass:     passBad,
		rejectAuth:   true,
		country:      "US",
		timezone:     "America/New_York",
		org:          "AS701 Verizon Business",
		simLatencyMs: 60,
		exitIP:       "198.51.100.199",
	}, &inFlight, &maxConcurrent)

	// All mock upstream nodes forward whatever HTTP request they receive to their own backend,
	// so any valid non-loopback HTTP URL works identically across all mock upstream ports.
	purityCalls := installOfflinePoolProbeHooks(t, "http://probe.pool.example")

	sealedUS1, err := SealBundledUpstream(UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5,
		Host:     "127.0.0.1",
		Port:     us1Port,
		Username: "u_us1",
		Password: passUS1,
		Label:    "美西原生主线",
		DialMode: DialDirect,
	})
	if err != nil {
		t.Fatalf("SealBundledUpstream: %v", err)
	}

	candidates := []UpstreamConfig{
		{Protocol: UpstreamProtoHTTP, Host: "127.0.0.1", Port: deadPort, Label: "离线节点", DialMode: DialDirect},
		{Protocol: UpstreamProtoSOCKS5, Host: "127.0.0.1", Port: hkPort, Username: "u_hk", Password: passHK, Label: "香港节点", DialMode: DialDirect},
		{Protocol: UpstreamProtoHTTP, Host: "127.0.0.1", Port: sgPort, Username: "u_sg", Password: passSG, Label: "新加坡云主机", DialMode: DialDirect},
		{Protocol: UpstreamProtoSOCKS5, Host: "127.0.0.1", Port: jpPort, Username: "u_jp", Password: passJP, Label: "东京原生", DialMode: DialDirect},
		sealedUS1,
		{Protocol: UpstreamProtoHTTP, Host: "127.0.0.1", Port: us2Port, Username: "u_us2", Password: passUS2, Label: "美西原生二线", DialMode: DialDirect},
		{Protocol: UpstreamProtoHTTP, Host: "127.0.0.1", Port: badAuthPort, Username: "u_bad", Password: passBad, Label: "鉴权失败节点", DialMode: DialDirect},
	}

	// Case 1: Fresh evaluation (current == nil)
	sel, err := EvaluateUpstreamPool(context.Background(), candidates, nil, nil)
	if err != nil {
		t.Fatalf("EvaluateUpstreamPool failed: %v", err)
	}
	if maxObs := maxConcurrent.Load(); maxObs > DefaultPoolProbeConcurrency {
		t.Fatalf("expected concurrency <= %d, observed %d concurrent probes", DefaultPoolProbeConcurrency, maxObs)
	}
	// Purity is probed once per reachable compliant candidate (SG, JP, US#1, US#2): never for
	// restricted HK, and never for the dead or bad-credential nodes.
	if got := purityCalls.Load(); got != 4 {
		t.Fatalf("expected 4 purity probes (SG, JP, US#1, US#2), got %d", got)
	}
	if sel.PrimaryIndex != 4 {
		t.Fatalf("expected US#1 (index 4) as PrimaryIndex, got %d (results=%+v)", sel.PrimaryIndex, sel.Results)
	}
	// Crucial check: JP (index 3, 94) outranks US#2 (index 5, 88), YET BackupIndex MUST pick US#2 (index 5)
	// because US#2 shares the SAME country ("US") as Primary US#1!
	if sel.BackupIndex != 5 {
		t.Fatalf("expected same-country US#2 (index 5) as BackupIndex instead of cross-country JP (index 3), got %d", sel.BackupIndex)
	}
	if !sel.Switched {
		t.Fatalf("expected Switched=true when current==nil")
	}

	pri, ok := sel.Primary()
	if !ok || pri.Index != 4 || pri.Exit.CountryCode != "US" {
		t.Fatalf("sel.Primary() mismatch: ok=%v pri=%+v", ok, pri)
	}
	// Bundled candidate Label must NEVER leak port or password
	if pri.Label != "美西原生主线 · 预置加密节点" || strings.Contains(pri.Label, strconv.Itoa(us1Port)) || strings.Contains(pri.Label, passUS1) {
		t.Fatalf("bundled candidate Label leaked sensitive endpoint info: %q", pri.Label)
	}
	if !strings.Contains(pri.Summary, "US · 原生住宅") {
		t.Fatalf("unexpected primary Summary: %q", pri.Summary)
	}

	bak, ok := sel.Backup()
	if !ok || bak.Index != 5 || bak.Exit.CountryCode != "US" {
		t.Fatalf("sel.Backup() mismatch: ok=%v bak=%+v", ok, bak)
	}

	// Verify HK restricted node was rejected with score 0 and "HK · 受限地区已排除"
	var foundHK bool
	for _, r := range sel.Results {
		if r.Index == 1 {
			foundHK = true
			if !r.Restricted || r.CompositeScore != 0 || r.Summary != "HK · 受限地区已排除" {
				t.Fatalf("unexpected HK restricted candidate result: %+v", r)
			}
		}
	}
	if !foundHK {
		t.Fatalf("HK candidate missing from Results")
	}

	// Verify best-first ordering and exact scores of compliant candidates:
	// 4 (US#1, 99) -> 3 (JP, 94) -> 5 (US#2, 88) -> 2 (SG hosting, 71)
	wantOrder := []struct{ index, score int }{{4, 99}, {3, 94}, {5, 88}, {2, 71}}
	for pos, want := range wantOrder {
		if got := sel.Results[pos]; got.Index != want.index || got.CompositeScore != want.score {
			t.Fatalf("Results[%d] = index %d score %d (%s), want index %d score %d",
				pos, got.Index, got.CompositeScore, got.Purity.Summary, want.index, want.score)
		}
	}

	// Case 2: Sticky Primary Hysteresis — current is US#2 (88) vs best US#1 (99), delta 11 < 18 -> DO NOT SWITCH
	currUS2 := candidates[5]
	selSticky, err := EvaluateUpstreamPool(context.Background(), candidates, &currUS2, nil)
	if err != nil {
		t.Fatalf("EvaluateUpstreamPool(sticky) failed: %v", err)
	}
	if selSticky.Switched || selSticky.PrimaryIndex != 5 {
		t.Fatalf("expected sticky hysteresis to retain US#2 (index 5), got Switched=%v PrimaryIndex=%d reason=%q",
			selSticky.Switched, selSticky.PrimaryIndex, selSticky.Reason)
	}
	if selSticky.BackupIndex != 4 {
		t.Fatalf("expected same-country US#1 (index 4) as backup when US#2 is sticky primary, got %d", selSticky.BackupIndex)
	}

	// Case 3: Large quality gap (>=18) — current is SG Hosting (71) vs US#1 (99), delta 28 >= 18 -> SWITCH
	currSG := candidates[2]
	selSwitch, err := EvaluateUpstreamPool(context.Background(), candidates, &currSG, nil)
	if err != nil {
		t.Fatalf("EvaluateUpstreamPool(upgrade switch) failed: %v", err)
	}
	if !selSwitch.Switched || selSwitch.PrimaryIndex != 4 || selSwitch.BackupIndex != 5 {
		t.Fatalf("expected upgrade switch from SG hosting to US#1 + US#2 backup, got Switched=%v pri=%d bak=%d",
			selSwitch.Switched, selSwitch.PrimaryIndex, selSwitch.BackupIndex)
	}

	// Case 4: Cross-country backup fallback when no same-country peer exists (only HK + JP + US#1):
	// US#1 (99) is primary, JP (94) the backup, restricted HK (0) never.
	crossPool := []UpstreamConfig{candidates[1], candidates[3], candidates[4]}
	selCross, err := EvaluateUpstreamPool(context.Background(), crossPool, nil, nil)
	if err != nil {
		t.Fatalf("EvaluateUpstreamPool(cross-country fallback) failed: %v", err)
	}
	if selCross.PrimaryIndex != 2 || selCross.BackupIndex != 1 {
		t.Fatalf("expected PrimaryIndex=2 (US#1) and fallback BackupIndex=1 (JP), never HK (0), got pri=%d bak=%d",
			selCross.PrimaryIndex, selCross.BackupIndex)
	}

	// Case 5: Pool with ONLY restricted + dead nodes -> PrimaryIndex=-1, BackupIndex=-1, Switched=false
	noneCompliant := []UpstreamConfig{candidates[0], candidates[1], candidates[6]}
	selNone, err := EvaluateUpstreamPool(context.Background(), noneCompliant, nil, nil)
	if err != nil {
		t.Fatalf("EvaluateUpstreamPool(no compliant nodes) unexpected error: %v", err)
	}
	if selNone.PrimaryIndex != -1 || selNone.BackupIndex != -1 || selNone.Switched {
		t.Fatalf("expected PrimaryIndex=-1 BackupIndex=-1 Switched=false when no compliant nodes exist, got %+v", selNone)
	}
	if _, ok := selNone.Primary(); ok {
		t.Fatalf("expected Primary()=false when PrimaryIndex=-1")
	}

	// Case 6: Empty pool returns error and -1 indices
	if emptySel, err := EvaluateUpstreamPool(context.Background(), nil, nil, nil); err == nil || emptySel.PrimaryIndex != -1 {
		t.Fatalf("expected error on empty pool, got sel=%+v err=%v", emptySel, err)
	}
}
