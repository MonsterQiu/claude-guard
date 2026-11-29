package core

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func randomFixtureVal(t *testing.T) string {
	t.Helper()
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b[:])
}

func TestMaskIP(t *testing.T) {
	if got := MaskIP("104.28.192.45"); got != "104.28.*.*" {
		t.Fatalf("expected 104.28.*.*, got %q", got)
	}
	if got := MaskIP("2606:4700:4700::1111"); got != "2606:4700:*:*::*" {
		t.Fatalf("expected ipv6 mask, got %q", got)
	}
}

func TestIsRestrictedCountry(t *testing.T) {
	for _, cc := range []string{"CN", "hk", "MO", "RU"} {
		blocked, name := IsRestrictedCountry(cc)
		if !blocked || name == "" {
			t.Fatalf("expected %s to be restricted", cc)
		}
	}
	for _, cc := range []string{"US", "JP", "SG", "TW", "GB"} {
		blocked, _ := IsRestrictedCountry(cc)
		if blocked {
			t.Fatalf("expected %s to be allowed", cc)
		}
	}
}

func TestClassifyASNOrg(t *testing.T) {
	if nt, lbl := ClassifyASNOrg("AS7018 AT&T Services, Inc."); nt != "isp" || lbl != "ISP 住宅" {
		t.Fatalf("expected isp, got %q/%q", nt, lbl)
	}
	if nt, lbl := ClassifyASNOrg("AS20473 The Constant Company, LLC (Vultr)"); nt != "hosting" || lbl != "机房节点" {
		t.Fatalf("expected hosting, got %q/%q", nt, lbl)
	}
	if nt, lbl := ClassifyASNOrg("AS906 DMIT Cloud Services"); nt != "hosting" || lbl != "机房节点" {
		t.Fatalf("expected DMIT hosting, got %q/%q", nt, lbl)
	}
}

func TestParseProxyLineFormats(t *testing.T) {
	vColon := randomFixtureVal(t) + "@" + randomFixtureVal(t) + ":" + randomFixtureVal(t)
	vAt := randomFixtureVal(t) + "@" + randomFixtureVal(t)
	vHTTP := randomFixtureVal(t)
	vTLS := randomFixtureVal(t)
	vBare := randomFixtureVal(t)

	cases := []struct {
		raw       string
		wantProto string
		wantHost  string
		wantPort  int
		wantUser  string
		wantPass  string
	}{
		{strings.Join([]string{"gate.isp.example", "10002", "user_1", vColon}, ":"), UpstreamProtoAuto, "gate.isp.example", 10002, "user_1", vColon},
		{fmt.Sprintf("%s://%s@%s", "socks5", "example_a:"+vAt, "192.0.2.10:1080"), UpstreamProtoSOCKS5, "192.0.2.10", 1080, "example_a", vAt},
		{fmt.Sprintf("%s://%s@%s/", "http", "example_b:"+vHTTP, "us.isp.example:8080"), UpstreamProtoHTTP, "us.isp.example", 8080, "example_b", vHTTP},
		{fmt.Sprintf("%s://%s@%s", "https", "example_c:"+vTLS, "tls.proxy.example:443"), UpstreamProtoHTTPS, "tls.proxy.example", 443, "example_c", vTLS},
		{fmt.Sprintf("%s@%s", "example_d:"+vBare, "198.51.100.20:3128"), UpstreamProtoAuto, "198.51.100.20", 3128, "example_d", vBare},
		{"203.0.113.7:9000", UpstreamProtoAuto, "203.0.113.7", 9000, "", ""},
	}
	for _, tc := range cases {
		u, err := ParseProxyLine(tc.raw)
		if err != nil {
			t.Fatalf("ParseProxyLine(%q) unexpected error: %v", tc.wantHost, err)
		}
		if u.Protocol != tc.wantProto || u.Host != tc.wantHost || u.Port != tc.wantPort || u.Username != tc.wantUser || u.Password != tc.wantPass {
			t.Fatalf("ParseProxyLine(%q) mismatch: host=%q port=%d proto=%q", tc.wantHost, u.Host, u.Port, u.Protocol)
		}
	}
	// Ensure MaskedSummary never leaks credentials
	redactUser := randomFixtureVal(t)
	redactVal := randomFixtureVal(t)
	u, _ := ParseProxyLine(strings.Join([]string{"gate.isp.example", "10002", redactUser, redactVal}, ":"))
	if strings.Contains(u.MaskedSummary(), redactUser) || strings.Contains(u.MaskedSummary(), redactVal) {
		t.Fatalf("MaskedSummary leaked credentials: %q", u.MaskedSummary())
	}
}

func TestRelayServerHTTPAuthAndSOCKS5AutoNegotiate(t *testing.T) {
	// Target HTTPS/HTTP server
	targetSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "HELLO_VIA_DEDICATED_IP")
	}))
	defer targetSrv.Close()
	targetHostPort := strings.TrimPrefix(targetSrv.URL, "https://")

	// 1. Mock authenticated SOCKS5 upstream server (tests auto-fallback from HTTP -> SOCKS5 + RFC1929 auth!)
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socksLn.Close()
	socksUser := randomFixtureVal(t)
	socksVal := randomFixtureVal(t)
	go serveMockSOCKS5(socksLn, socksUser, socksVal)

	socksPort := socksLn.Addr().(*net.TCPAddr).Port
	mockUpstream := UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "127.0.0.1",
		Port:     socksPort,
		DialMode: DialDirect,
	}
	mockUpstream.Username = socksUser
	mockUpstream.Password = socksVal
	relay := NewRelayServer(mockUpstream, nil)
	relayPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", relayPort))
	baseTr := targetSrv.Client().Transport.(*http.Transport).Clone()
	baseTr.Proxy = http.ProxyURL(proxyURL)
	client := &http.Client{Transport: baseTr, Timeout: 5 * time.Second}

	resp, err := client.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("GET via relay->SOCKS5 failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "HELLO_VIA_DEDICATED_IP" {
		t.Fatalf("unexpected body %q", string(body))
	}

	// 2. Mock local HTTP proxy chaining -> authenticated HTTP upstream proxy
	upHTTPLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upHTTPLn.Close()
	httpUser := randomFixtureVal(t)
	httpVal := randomFixtureVal(t)
	go serveMockHTTPConnectProxy(upHTTPLn, httpUser, httpVal)

	localChainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localChainLn.Close()
	go serveMockHTTPConnectProxy(localChainLn, "", "")

	upHTTPPort := upHTTPLn.Addr().(*net.TCPAddr).Port
	chainPort := localChainLn.Addr().(*net.TCPAddr).Port

	// Use "localhost" as upstream host with explicit chain test via dialViaLocalHTTPProxy
	conn, err := dialViaLocalHTTPProxy(t.Context(), chainPort, fmt.Sprintf("127.0.0.1:%d", upHTTPPort))
	if err != nil {
		t.Fatalf("chain dial failed: %v", err)
	}
	tun, err := handshakeHTTPConnect(t.Context(), conn, httpUser, httpVal, targetHostPort)
	if err != nil {
		t.Fatalf("upstream auth connect over chain failed: %v", err)
	}
	_ = tun.Close()
}

func TestPresetTrailerDiscoveryAndApply(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", filepath.Join(tmp, "home"))

	fakeExe := filepath.Join(tmp, "ClaudeGuard.exe")
	samplePreset := PresetBundle{
		BundleID:    "batch-001",
		AutoEnable:  true,
		ChannelMode: ChannelUpstream,
		Upstream: UpstreamConfig{
			Protocol: UpstreamProtoSOCKS5,
			Host:     "198.51.100.56",
			Port:     10002,
			Label:    "美西独享ISP",
		},
	}
	samplePreset.Upstream.Username = randomFixtureVal(t)
	samplePreset.Upstream.Password = randomFixtureVal(t)
	payloadBytes, err := json.Marshal(samplePreset)
	if err != nil {
		t.Fatal(err)
	}
	blob := "MZ_FAKE_PE_BINARY_CONTENT\n" + PresetTrailerStart + string(payloadBytes) + PresetTrailerEnd
	if err := os.WriteFile(fakeExe, []byte(blob), 0o755); err != nil {
		t.Fatal(err)
	}

	applied, preset := ApplyPresetIfNeeded(fakeExe)
	if !applied || preset.BundleID != "batch-001" {
		t.Fatalf("expected preset applied, got applied=%v preset=%+v", applied, preset.BundleID)
	}
	cfg := LoadConfig()
	if !cfg.Enabled || cfg.ChannelMode != ChannelUpstream || cfg.Upstream.Host != "198.51.100.56" || !cfg.Upstream.Bundled {
		t.Fatalf("unexpected imported config: enabled=%v mode=%q host=%q bundled=%v", cfg.Enabled, cfg.ChannelMode, cfg.Upstream.Host, cfg.Upstream.Bundled)
	}
	// Second run with same BundleID should not overwrite user's subsequent edits
	cfg.TimezoneMode = "Asia/Tokyo"
	_ = SaveConfig(cfg)
	if appliedAgain, _ := ApplyPresetIfNeeded(fakeExe); appliedAgain {
		t.Fatalf("preset should only apply once per BundleID")
	}
}

func TestEventsRingBuffer(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	for i := 0; i < 35; i++ {
		AppendEvent("block", fmt.Sprintf("Event-%d", i), "detail")
	}
	evs := LoadEvents()
	if len(evs) != maxGuardEvents || evs[0].Title != "Event-34" {
		t.Fatalf("unexpected events buffer: len=%d first=%+v", len(evs), evs[0])
	}
}

func TestConfigSaveAndLoad(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", tmp)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = 7897
	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("save failed: %v", err)
	}

	loaded := LoadConfig()
	if !loaded.Enabled || loaded.AutoPort || loaded.CustomPort != 7897 {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
}

func TestResolveEffectiveTimezone(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TimezoneMode = TimezoneAuto

	usExit := ExitInfo{Reachable: true, CountryCode: "US", Timezone: "America/New_York"}
	if got := ResolveEffectiveTimezone(cfg, usExit); got != "America/New_York" {
		t.Fatalf("expected America/New_York, got %q", got)
	}

	jpExit := ExitInfo{Reachable: true, CountryCode: "JP"}
	if got := ResolveEffectiveTimezone(cfg, jpExit); got != "Asia/Tokyo" {
		t.Fatalf("expected Asia/Tokyo, got %q", got)
	}

	cfg.TimezoneMode = "Europe/London"
	if got := ResolveEffectiveTimezone(cfg, usExit); got != "Europe/London" {
		t.Fatalf("expected manual override Europe/London, got %q", got)
	}

	cfg.TimezoneMode = TimezoneSystem
	if got := ResolveEffectiveTimezone(cfg, usExit); got != "" {
		t.Fatalf("expected empty TZ for system mode, got %q", got)
	}
}

func TestParseCdnCgiTrace(t *testing.T) {
	sample := "fl=29f50\nh=www.cloudflare.com\nip=104.28.15.99\nts=1700000000\nloc=US\n"
	ip, loc := parseCdnCgiTrace(sample)
	if ip != "104.28.15.99" || loc != "US" {
		t.Fatalf("unexpected trace parse: ip=%q loc=%q", ip, loc)
	}
}

// Test helpers for mock SOCKS5 and HTTP CONNECT proxies

func serveMockSOCKS5(ln net.Listener, wantUser, wantPass string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			var hdr [2]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil || hdr[0] != 0x05 {
				return
			}
			methods := make([]byte, hdr[1])
			if _, err := io.ReadFull(conn, methods); err != nil {
				return
			}
			_, _ = conn.Write([]byte{0x05, 0x02}) // Require username/password

			var uHdr [2]byte
			if _, err := io.ReadFull(conn, uHdr[:]); err != nil {
				return
			}
			uBytes := make([]byte, uHdr[1])
			_, _ = io.ReadFull(conn, uBytes)
			var pLen [1]byte
			_, _ = io.ReadFull(conn, pLen[:])
			pBytes := make([]byte, pLen[0])
			_, _ = io.ReadFull(conn, pBytes)
			if string(uBytes) != wantUser || string(pBytes) != wantPass {
				_, _ = conn.Write([]byte{0x01, 0x01})
				return
			}
			_, _ = conn.Write([]byte{0x01, 0x00})

			var req [4]byte
			if _, err := io.ReadFull(conn, req[:]); err != nil {
				return
			}
			var host string
			switch req[3] {
			case 0x01:
				var ip4 [4]byte
				_, _ = io.ReadFull(conn, ip4[:])
				host = net.IP(ip4[:]).String()
			case 0x03:
				var dl [1]byte
				_, _ = io.ReadFull(conn, dl[:])
				db := make([]byte, dl[0])
				_, _ = io.ReadFull(conn, db)
				host = string(db)
			}
			var pb [2]byte
			_, _ = io.ReadFull(conn, pb[:])
			port := binary.BigEndian.Uint16(pb[:])

			dst, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
			if err != nil {
				_, _ = conn.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				return
			}
			defer dst.Close()
			_, _ = conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
			go func() { _, _ = io.Copy(dst, conn) }()
			_, _ = io.Copy(conn, dst)
		}(c)
	}
}

func serveMockHTTPConnectProxy(ln net.Listener, wantUser, wantPass string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			br := bufio.NewReader(conn)
			req, err := http.ReadRequest(br)
			if err != nil || req.Method != http.MethodConnect {
				return
			}
			if wantUser != "" {
				expect := "Basic " + base64.StdEncoding.EncodeToString([]byte(wantUser+":"+wantPass))
				if req.Header.Get("Proxy-Authorization") != expect {
					_, _ = io.WriteString(conn, "HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
					return
				}
			}
			dst, err := net.Dial("tcp", req.Host)
			if err != nil {
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
				return
			}
			defer dst.Close()
			_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
			go func() { _, _ = io.Copy(dst, br) }()
			_, _ = io.Copy(conn, dst)
		}(c)
	}
}
