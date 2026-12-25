package core

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A release changes the version in both places, and comes with its notes.
func TestVersionMatchesManifestAndNotes(t *testing.T) {
	data, err := os.ReadFile("../../mygo.json")
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil || manifest.Version != Version {
		t.Fatalf("mygo.json has version %q (%v), types.go %q", manifest.Version, err, Version)
	}
	notes, err := os.ReadFile("../../docs/releases/v" + Version + ".md")
	if err != nil || !strings.HasPrefix(string(notes), "v"+Version+"：") {
		t.Fatalf("release notes of v%s: %.40q, %v", Version, notes, err)
	}
}

// P0 #1: Updating SetSysEndpointsFunc / SetCustomPortFunc must NOT call ForgetLocalProxy()
// and wipe learned backoff, route stats, or protocol caches. Explicit ForgetLocalProxy() still clears them.
func TestV151_SetEndpointFuncsPreserveLearnedState(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	r := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "gate.isp.example",
		Port:     10002,
		DialMode: DialAuto,
	}, nil)

	r.noteChainRoute(false, false)
	r.markLocalProxyBackoff("127.0.0.1:7890")
	r.noteRouteZeroByte("direct_os:test", false, false, "")
	r.cacheDetectedProto(false, 7890, UpstreamProtoHTTP)

	r.SetSysEndpointsFunc(func() []LocalProxyEndpoint { return nil })
	r.SetCustomPortFunc(func() int { return 7890 })

	r.mu.RLock()
	chainFails := r.chainFailCount
	chainProto := r.chainDetectedProto
	zb := r.routeStats["direct_os:test"].zeroBytes
	r.mu.RUnlock()

	if chainFails != 1 || chainProto != UpstreamProtoHTTP || zb != 1 || !r.isLocalProxyBackedOff("127.0.0.1:7890") {
		t.Fatalf("SetSysEndpointsFunc/SetCustomPortFunc wiped learned state: fails=%d proto=%q zb=%d backedOff=%v",
			chainFails, chainProto, zb, r.isLocalProxyBackedOff("127.0.0.1:7890"))
	}

	// Explicit ForgetLocalProxy() must still clear everything.
	r.ForgetLocalProxy()
	r.mu.RLock()
	chainFails = r.chainFailCount
	chainProto = r.chainDetectedProto
	statsLen := len(r.routeStats)
	r.mu.RUnlock()
	if chainFails != 0 || chainProto != "" || statsLen != 0 || r.isLocalProxyBackedOff("127.0.0.1:7890") {
		t.Fatalf("explicit ForgetLocalProxy failed to reset state: fails=%d proto=%q stats=%d",
			chainFails, chainProto, statsLen)
	}
}

// P1 #3: Sequential 0-byte blackholes must accumulate across CONNECT 200 handshakes in BackendUpstream,
// and real upstream payload bytes (n > 0) must reset st.zeroBytes in both BackendUpstream and BackendLocalAuto.
func TestV151_ZeroByteBlackholeBreakerSequentialAndRecovery(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	// Part 1: BackendUpstream RouteDirectOS sequential 0-byte blackholes trip penalty to RouteDirectBypass,
	// and a subsequent CONNECT 200 does not clear the penalty until real payload bytes arrive.
	var osDropSilent atomic.Bool
	osDropSilent.Store(true)

	osTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer osTargetLn.Close()
	go func() {
		for {
			c, err := osTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				n, _ := conn.Read(buf)
				if osDropSilent.Load() {
					return // 0 bytes returned
				}
				if n > 0 {
					_, _ = conn.Write([]byte("REAL_PAYLOAD_OK"))
				}
			}(c)
		}
	}()

	bypassTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bypassTargetLn.Close()
	go func() {
		for {
			c, err := bypassTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				_, _ = conn.Read(buf)
				_, _ = conn.Write([]byte("BYPASS_PAYLOAD"))
			}(c)
		}
	}()

	osProxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer osProxyLn.Close()
	go serveRoutingMockHTTPProxy(osProxyLn, osTargetLn.Addr().String(), nil)

	bypassProxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer bypassProxyLn.Close()
	go serveRoutingMockHTTPProxy(bypassProxyLn, bypassTargetLn.Addr().String(), nil)

	var osDials, bypassDials atomic.Int32
	u := UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "203.0.113.10",
		Port:     10002,
		DialMode: DialDirect,
	}
	r := NewRelayServer(u, nil)
	r.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		osDials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", osProxyLn.Addr().String())
	}
	r.dialBypassFn = func(ctx context.Context, _ string) (net.Conn, error) {
		bypassDials.Add(1)
		return (&net.Dialer{}).DialContext(ctx, "tcp", bypassProxyLn.Addr().String())
	}

	osKey := "direct_os:" + u.Key()

	// Two sequential 0-byte tunnels on RouteDirectOS must trip zeroByteTripThreshold (2)
	// even though dial #2 calls noteRouteSuccess(osKey, ...).
	for i := range 2 {
		c, err := r.DialUpstream(context.Background(), "tcp", "claude.ai:443")
		if err != nil {
			t.Fatalf("sequential 0-byte dial #%d failed: %v", i+1, err)
		}
		_, _ = c.Write([]byte("CLIENT_HELLO_24_BYTES_OK"))
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}

	if !r.isDirectOSPenalized(osKey) {
		t.Fatal("expected RouteDirectOS to be penalized after 2 sequential 0-byte tunnels")
	}

	// A fresh CONNECT 200 (noteRouteSuccess) alone must NOT clear zeroBytes or backoffUntil!
	r.noteRouteSuccess(osKey, 5*time.Millisecond)
	if !r.isDirectOSPenalized(osKey) {
		t.Fatal("noteRouteSuccess prematurely cleared zero-byte backoff before payload arrival")
	}

	// 3rd dial must automatically prefer RouteDirectBypass!
	beforeBypass := bypassDials.Load()
	c3, err := r.DialUpstream(context.Background(), "tcp", "claude.ai:443")
	if err != nil {
		t.Fatalf("bypass dial failed: %v", err)
	}
	_, _ = c3.Write([]byte("CLIENT_HELLO_24_BYTES_OK"))
	got3, _ := io.ReadAll(c3)
	_ = c3.Close()
	if bypassDials.Load() <= beforeBypass || string(got3) != "BYPASS_PAYLOAD" {
		t.Fatalf("expected penalized RouteDirectOS to switch to RouteDirectBypass: bypassDials=%d body=%q", bypassDials.Load(), got3)
	}

	// Part 2: BackendLocalAuto zero-byte saturation recovery on real payload bytes.
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	var localDrop atomic.Bool
	localDrop.Store(true)
	localTargetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localTargetLn.Close()
	go func() {
		for {
			c, err := localTargetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				_, _ = conn.Read(buf)
				if localDrop.Load() {
					return
				}
				_, _ = conn.Write([]byte("LOCAL_RECOVERED"))
			}(c)
		}
	}()

	localProxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer localProxyLn.Close()
	go serveRoutingMockHTTPProxy(localProxyLn, localTargetLn.Addr().String(), nil)
	localPort := localProxyLn.Addr().(*net.TCPAddr).Port
	localAddr := fmt.Sprintf("127.0.0.1:%d", localPort)
	localKey := "local:" + localAddr

	gw := NewLocalGatewayRelay(func() []LocalProxyEndpoint {
		return []LocalProxyEndpoint{{Host: "127.0.0.1", Port: localPort, Source: "system"}}
	}, nil)

	// Trip zero-byte backoff twice.
	for range 2 {
		c, err := gw.DialUpstream(context.Background(), "tcp", "claude.ai:443")
		if err != nil {
			t.Fatalf("local gw dial failed: %v", err)
		}
		_, _ = c.Write([]byte("CLIENT_HELLO_24_BYTES_OK"))
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}
	if !gw.isLocalProxyBackedOff(localAddr) {
		t.Fatal("expected local proxy to be backed off after 2 zero-byte tunnels")
	}

	// Now local target recovers and returns real payload bytes: must reset st.zeroBytes=0 AND clear backoff!
	localDrop.Store(false)
	cRec, err := gw.DialUpstream(context.Background(), "tcp", "claude.ai:443")
	if err != nil {
		t.Fatalf("recovery dial failed: %v", err)
	}
	// Before reading payload bytes, CONNECT 200 alone must NOT have cleared zero-byte backoff.
	if !gw.isLocalProxyBackedOff(localAddr) {
		_ = cRec.Close()
		t.Fatal("CONNECT 200 alone cleared zero-byte local proxy backoff before real payload bytes arrived")
	}
	_, _ = cRec.Write([]byte("CLIENT_HELLO_24_BYTES_OK"))
	gotRec, _ := io.ReadAll(cRec)
	_ = cRec.Close()
	if string(gotRec) != "LOCAL_RECOVERED" {
		t.Fatalf("recovery payload = %q, want LOCAL_RECOVERED", gotRec)
	}
	if gw.isLocalProxyBackedOff(localAddr) {
		t.Fatal("real payload bytes did not clear localProxyBackoff")
	}
	gw.mu.RLock()
	zbAfter := gw.routeStats[localKey].zeroBytes
	gw.mu.RUnlock()
	if zbAfter != 0 {
		t.Fatalf("st.zeroBytes = %d after real payload recovery, want 0", zbAfter)
	}

	// A single subsequent 0-byte drop must NOT immediately re-trip backoff (proves saturation is fixed).
	localDrop.Store(true)
	cSingle, err := gw.DialUpstream(context.Background(), "tcp", "claude.ai:443")
	if err != nil {
		t.Fatalf("single drop dial failed: %v", err)
	}
	_, _ = cSingle.Write([]byte("CLIENT_HELLO_24_BYTES_OK"))
	_, _ = io.ReadAll(cSingle)
	_ = cSingle.Close()
	if gw.isLocalProxyBackedOff(localAddr) {
		t.Fatal("single 0-byte tunnel after recovery prematurely re-tripped backoff (st.zeroBytes saturated)")
	}
}

func startTestSOCKS5Proxy(t *testing.T, hits *atomic.Int32) int {
	return startTestSOCKS5ProxyRewrite(t, hits, nil)
}

func startTestSOCKS5ProxyRewrite(t *testing.T, hits *atomic.Int32, rewrite map[string]string) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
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
				_, _ = conn.Write([]byte{0x05, 0x00})
				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				if hits != nil {
					hits.Add(1)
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
				default:
					return
				}
				var pb [2]byte
				_, _ = io.ReadFull(conn, pb[:])
				port := binary.BigEndian.Uint16(pb[:])
				dialAddr := net.JoinHostPort(host, strconv.Itoa(int(port)))
				if mapped, ok := rewrite[dialAddr]; ok {
					dialAddr = mapped
				}
				dst, err := net.Dial("tcp", dialAddr)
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
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// P1 #5: Strict manual local port pinning & SourceCustom > SourceSystem > SourceScan priority.
func TestV151_ManualPortPinningAndSourcePriority(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "PINNED_OK")
	}))
	defer target.Close()

	var scanHTTPHits, sysHTTPHits, pinnedSocksHits atomic.Int32

	scanLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer scanLn.Close()
	go serveMockHTTPConnectProxy(&countingListener{Listener: scanLn, accepted: &scanHTTPHits}, "", "")
	scanPort := scanLn.Addr().(*net.TCPAddr).Port

	sysLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sysLn.Close()
	go serveMockHTTPConnectProxy(&countingListener{Listener: sysLn, accepted: &sysHTTPHits}, "", "")
	sysPort := sysLn.Addr().(*net.TCPAddr).Port

	pinnedSocksPort := startTestSOCKS5ProxyRewrite(t, &pinnedSocksHits, map[string]string{
		"pinned.example:80": strings.TrimPrefix(target.URL, "http://"),
	})

	origPorts := CommonProxyPorts
	CommonProxyPorts = []int{scanPort}
	t.Cleanup(func() { CommonProxyPorts = origPorts })

	// 1. Normal auto mode: SourceCustom SOCKS5 must beat SourceSystem HTTP and SourceScan HTTP!
	reg := NewLocalProxyRegistry(0)
	profiles := reg.Discover(context.Background(), []LocalProxyEndpoint{
		{Host: "127.0.0.1", Port: sysPort, Source: "system"},
	}, pinnedSocksPort)
	if len(profiles) < 3 {
		t.Fatalf("expected 3 discovered proxies, got %+v", profiles)
	}
	if profiles[0].Port != pinnedSocksPort || profiles[0].Source != "custom" {
		t.Fatalf("expected custom SOCKS5 port %d first, got %+v", pinnedSocksPort, profiles[0])
	}
	if profiles[1].Port != sysPort || profiles[1].Source != "system" {
		t.Fatalf("expected system HTTP port %d second, got %+v", sysPort, profiles[1])
	}
	if profiles[2].Port != scanPort || profiles[2].Source != "scan" {
		t.Fatalf("expected scanned HTTP port %d third, got %+v", scanPort, profiles[2])
	}

	// 2. Strict manual pinning on RelayServer in BackendLocalAuto:
	//    NEVER probes or uses system/scanned HTTP ports, even when pinned port is SOCKS5.
	InvalidateProxyProtocolCache()
	scanHTTPHits.Store(0)
	sysHTTPHits.Store(0)
	pinnedSocksHits.Store(0)

	gw := NewLocalGatewayRelay(
		func() []LocalProxyEndpoint {
			return []LocalProxyEndpoint{{Host: "127.0.0.1", Port: sysPort, Source: "system"}}
		},
		nil,
	)
	gw.SetPinManualPort(pinnedSocksPort)
	// Calling SetPinManualPort again with the SAME port must not clear learned state.
	gw.markLocalProxyBackoff("127.0.0.1:9999")
	gw.SetPinManualPort(pinnedSocksPort)
	if !gw.isLocalProxyBackedOff("127.0.0.1:9999") {
		t.Fatal("SetPinManualPort with unchanged port unexpectedly called ForgetLocalProxy")
	}

	gwPort, err := gw.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", gwPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}
	resp, err := client.Get("http://pinned.example/")
	if err != nil {
		t.Fatalf("GET via pinned SOCKS5 gateway failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "PINNED_OK" {
		t.Fatalf("body = %q, want PINNED_OK", body)
	}
	if pinnedSocksHits.Load() == 0 {
		t.Fatal("pinned SOCKS5 port was not used")
	}
	if sysHTTPHits.Load() != 0 || scanHTTPHits.Load() != 0 {
		t.Fatalf("strict pinning touched non-pinned ports: sys=%d scan=%d", sysHTTPHits.Load(), scanHTTPHits.Load())
	}

	// 3. When pinned port is DOWN, BackendLocalAuto MUST fail instead of silently failing over!
	downPort := closedPort(t)
	gw.SetPinManualPort(downPort)
	if gw.isLocalProxyBackedOff("127.0.0.1:9999") {
		t.Fatal("SetPinManualPort with changed port did not call ForgetLocalProxy")
	}
	if resp2, err := client.Get("http://pinned.example/"); err == nil {
		_ = resp2.Body.Close()
		if resp2.StatusCode == http.StatusOK {
			t.Fatal("expected request to fail when pinned port is down (must not fail over to sys/scan ports)")
		}
	}
	if sysHTTPHits.Load() != 0 || scanHTTPHits.Load() != 0 {
		t.Fatalf("down pinned port silently failed over to sys/scan ports: sys=%d scan=%d", sysHTTPHits.Load(), scanHTTPHits.Load())
	}
}

// P1 #6: TOCTOU Fail-Closed bypass between IsSoftBlocked() and trackConn() in handleConnect,
// handlePlainWebSocketUpgrade, and Stop(); also verifies ActiveTunnelCount().
func TestV151_FailClosedTOCTOUAndActiveTunnelCount(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	var wsServerSawReq atomic.Bool
	wsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer wsLn.Close()
	go serveMockHTTPConnectProxyRewrite(upLn, "", "", map[string]string{
		"echo.example:443": echoLn.Addr().String(),
		"ws.example:80":    wsLn.Addr().String(),
	})
	go func() {
		for {
			c, err := wsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				if _, err := http.ReadRequest(br); err == nil {
					wsServerSawReq.Store(true)
					_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
				}
			}(c)
		}
	}()

	dialEntered := make(chan struct{}, 4)
	var gateMu sync.Mutex
	dialRelease := make(chan struct{})
	close(dialRelease) // initially open

	relay := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upLn.Addr().(*net.TCPAddr).Port,
		DialMode: DialDirect,
	}, nil, WithAllowClaudeOnly(false))
	relay.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		select {
		case dialEntered <- struct{}{}:
		default:
		}
		gateMu.Lock()
		ch := dialRelease
		gateMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
	}

	rPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	// 1. ActiveTunnelCount reflects open CONNECT tunnel (client + upstream = 2) and returns to 0 on CloseAllTunnels.
	cOpen, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cOpen.Close()
	echoAddr := "echo.example:443"
	_, _ = io.WriteString(cOpen, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr))
	respOpen, err := http.ReadResponse(bufio.NewReader(cOpen), &http.Request{Method: http.MethodConnect})
	if err != nil || respOpen.StatusCode != http.StatusOK {
		t.Fatalf("open CONNECT failed: resp=%v err=%v", respOpen, err)
	}
	if got := relay.ActiveTunnelCount(); got != 2 {
		t.Fatalf("ActiveTunnelCount() = %d, want 2", got)
	}
	relay.CloseAllTunnels()
	if got := relay.ActiveTunnelCount(); got != 0 {
		t.Fatalf("ActiveTunnelCount() after CloseAllTunnels = %d, want 0", got)
	}

	// Drain dialEntered token from test #1.
	select {
	case <-dialEntered:
	default:
	}

	// 2. TOCTOU on handleConnect: SetSoftBlocked(true) triggers while dialTarget is in flight!
	gateMu.Lock()
	dialRelease = make(chan struct{})
	gateMu.Unlock()

	cRace, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cRace.Close()
	_, _ = io.WriteString(cRace, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr))

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for handleConnect dialTarget")
	}

	relay.SetSoftBlocked(true, "restricted region")
	relay.CloseAllTunnels()
	gateMu.Lock()
	close(dialRelease)
	gateMu.Unlock()

	_ = cRace.SetReadDeadline(time.Now().Add(2 * time.Second))
	rawResp, _ := io.ReadAll(cRace)
	if strings.Contains(string(rawResp), "200 Connection Established") {
		t.Fatalf("TOCTOU bypass: client received 200 Connection Established after SetSoftBlocked: %q", string(rawResp))
	}
	if got := relay.ActiveTunnelCount(); got != 0 {
		t.Fatalf("ActiveTunnelCount() after TOCTOU reject = %d, want 0", got)
	}

	// 3. TOCTOU on handlePlainWebSocketUpgrade: SetSoftBlocked(true) while dialing aborts before forwarding request / 101!
	relay.SetSoftBlocked(false, "")
	gateMu.Lock()
	dialRelease = make(chan struct{})
	gateMu.Unlock()

	cWS, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cWS.Close()
	wsAddr := "ws.example"
	_, _ = io.WriteString(cWS, fmt.Sprintf(
		"GET http://%s/mcp HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
		wsAddr, wsAddr,
	))

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for WebSocket dialTarget")
	}

	relay.SetSoftBlocked(true, "restricted region")
	relay.CloseAllTunnels()
	gateMu.Lock()
	close(dialRelease)
	gateMu.Unlock()

	_ = cWS.SetReadDeadline(time.Now().Add(2 * time.Second))
	wsResp, _ := io.ReadAll(cWS)
	if strings.Contains(string(wsResp), "101") || wsServerSawReq.Load() {
		t.Fatalf("WebSocket TOCTOU bypass: resp=%q serverSawReq=%v", string(wsResp), wsServerSawReq.Load())
	}
	if got := relay.ActiveTunnelCount(); got != 0 {
		t.Fatalf("ActiveTunnelCount() after WS TOCTOU reject = %d, want 0", got)
	}

	// 4. TOCTOU on Stop(): in-flight dial finishing after Stop() must be rejected by trackTunnelPair.
	relay.SetSoftBlocked(false, "")
	gateMu.Lock()
	dialRelease = make(chan struct{})
	gateMu.Unlock()

	cStop, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", rPort), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer cStop.Close()
	_, _ = io.WriteString(cStop, fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echoAddr, echoAddr))

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for Stop() TOCTOU dialTarget")
	}

	stopDone := make(chan struct{})
	go func() {
		relay.Stop()
		close(stopDone)
	}()
	time.Sleep(40 * time.Millisecond)
	gateMu.Lock()
	close(dialRelease)
	gateMu.Unlock()

	_ = cStop.SetReadDeadline(time.Now().Add(2 * time.Second))
	stopResp, _ := io.ReadAll(cStop)
	<-stopDone
	if strings.Contains(string(stopResp), "200 Connection Established") {
		t.Fatalf("Stop() TOCTOU bypass: client received 200 after Stop: %q", string(stopResp))
	}
	if got := relay.ActiveTunnelCount(); got != 0 {
		t.Fatalf("ActiveTunnelCount() after Stop = %d, want 0", got)
	}
}

// P1 #7: TLS-pinned upstream (SNI or SPKIPin configured) must NEVER silently downgrade
// to plaintext HTTP/SOCKS5 when the second carrier dial (for SOCKS5S) fails with sDialErr != nil.
func TestV151_TLSPinnedNeverDowngradesToPlaintext(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "pinned.example"},
		DNSNames:     []string{"pinned.example"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	spki := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	goodPin := "sha256/" + base64.StdEncoding.EncodeToString(spki[:])

	caPool := x509.NewCertPool()
	caPool.AddCert(leaf)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}

	// TLS listener that completes TLS handshake, then rejects HTTPS CONNECT with 502 (non-auth).
	tlsLn, err := tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer tlsLn.Close()
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
			}(c)
		}
	}()

	// Plaintext proxy that MUST NEVER be dialed!
	plainLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plainLn.Close()
	var plaintextHits atomic.Int32
	go serveMockHTTPConnectProxy(&countingListener{Listener: plainLn, accepted: &plaintextHits}, "", "")

	var dialAttempt atomic.Int32
	r := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "127.0.0.1",
		Port:     tlsLn.Addr().(*net.TCPAddr).Port,
		SNI:      "pinned.example",
		SPKIPin:  goodPin,
		DialMode: DialDirect,
	}, nil)
	r.tlsRootCAs = caPool
	r.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		n := dialAttempt.Add(1)
		switch n {
		case 1:
			// Attempt 1 (HTTPS over TLS): connect to TLS server (which replies 502 to CONNECT).
			return (&net.Dialer{}).DialContext(ctx, "tcp", tlsLn.Addr().String())
		case 2:
			// Attempt 2 (SOCKS5S carrier dial): fail with transient dial error (sDialErr != nil)!
			return nil, errors.New("simulated transient sDialErr")
		default:
			// Attempt 3+ would ONLY happen if plaintext downgrade occurred!
			return (&net.Dialer{}).DialContext(ctx, "tcp", plainLn.Addr().String())
		}
	}

	conn, err := r.DialUpstream(context.Background(), "tcp", "claude.ai:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("expected TLS-pinned upstream to fail instead of downgrading to plaintext")
	}
	if plaintextHits.Load() != 0 || dialAttempt.Load() != 2 {
		t.Fatalf("TLS-pinned upstream downgraded to plaintext: dialAttempts=%d plaintextHits=%d err=%v",
			dialAttempt.Load(), plaintextHits.Load(), err)
	}
}

// P1 #10: When all cached profiles fail in dialLocalGatewayTarget, registry.Invalidate() is called
// so a newly available proxy port is discovered immediately without waiting out the 10s registryHitTTL.
func TestV151_LocalGatewayInvalidatesStaleRegistryOnAllFail(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "RECOVERED_VIA_PORT_B")
	}))
	defer target.Close()

	targetAddr := strings.TrimPrefix(target.URL, "http://")

	// Proxy A starts healthy and will be closed mid-test.
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go serveMockHTTPConnectProxyRewrite(lnA, "", "", map[string]string{
		"recover.example:80": targetAddr,
	})
	portA := lnA.Addr().(*net.TCPAddr).Port

	// Port B initially responds 404 (filtered out as non-proxy so registry caches ONLY [portA]),
	// then switches to a real HTTP CONNECT proxy when proxyBEnabled is flipped!
	var proxyBEnabled atomic.Bool
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnB.Close()
	go func() {
		for {
			c, err := lnB.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if !proxyBEnabled.Load() {
					_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
					return
				}
				if req.Method != http.MethodConnect {
					_, _ = io.WriteString(conn, "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
					return
				}
				dialAddr := req.Host
				if dialAddr == "recover.example:80" {
					dialAddr = targetAddr
				}
				dst, err := net.DialTimeout("tcp", dialAddr, 2*time.Second)
				if err != nil {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				defer dst.Close()
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				go func() { _, _ = io.Copy(dst, br) }()
				_, _ = io.Copy(conn, dst)
			}(c)
		}
	}()
	portB := lnB.Addr().(*net.TCPAddr).Port

	origPorts := CommonProxyPorts
	CommonProxyPorts = []int{portA, portB}
	t.Cleanup(func() { CommonProxyPorts = origPorts })

	gw := NewLocalGatewayRelay(nil, nil)
	gwPort, err := gw.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", gwPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   3 * time.Second,
	}

	// 1. Initial request succeeds via portA and caches ONLY [portA] for 10s (same candidate key).
	resp1, err := client.Get("http://recover.example/")
	if err != nil {
		t.Fatalf("initial GET via portA failed: %v", err)
	}
	_, _ = io.ReadAll(resp1.Body)
	_ = resp1.Body.Close()
	if gw.HealthSnapshot().ActiveLocalPort != portA {
		t.Fatalf("ActiveLocalPort = %d, want %d", gw.HealthSnapshot().ActiveLocalPort, portA)
	}

	// 2. Proxy A shuts down, Proxy B comes online on the same candidate set.
	_ = lnA.Close()
	proxyBEnabled.Store(true)

	// Request 2 fails against stale cached [portA] and triggers registry.Invalidate().
	if resp2, err := client.Get("http://recover.example/"); err == nil {
		_ = resp2.Body.Close()
		if resp2.StatusCode == http.StatusOK {
			t.Fatal("expected request 2 to fail when only cached portA closed")
		}
	}

	// 3. Request 3 runs immediately (well inside 10s registryHitTTL) and MUST discover portB right away!
	resp3, err := client.Get("http://recover.example/")
	if err != nil {
		t.Fatalf("request 3 after stale registry invalidation failed: %v", err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	_ = resp3.Body.Close()
	if string(body3) != "RECOVERED_VIA_PORT_B" || gw.HealthSnapshot().ActiveLocalPort != portB {
		t.Fatalf("expected immediate switch to portB (%d): got body=%q activePort=%d",
			portB, body3, gw.HealthSnapshot().ActiveLocalPort)
	}
}

// P2 #13: Canceled caller contexts must NOT poison primaryFailures, backup failover, or consecDialFails.
func TestV151_CanceledContextDoesNotPoisonHealthCounters(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	// 1. BackendUpstream
	r := NewRelayServer(
		UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "203.0.113.10", Port: 10002, DialMode: DialDirect},
		nil,
		WithBackupUpstream(UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "203.0.113.20", Port: 10002, DialMode: DialDirect}),
	)
	r.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	for range 5 {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := r.DialUpstream(ctx, "tcp", "claude.ai:443"); err == nil {
			t.Fatal("expected canceled dial to fail")
		}
	}

	r.mu.RLock()
	priFails := r.primaryFailures
	usingBak := r.usingBackup
	lastErr := r.lastDialErr
	r.mu.RUnlock()
	snap := r.HealthSnapshot()
	if priFails != 0 || usingBak || lastErr != nil || snap.ConsecDialFails != 0 {
		t.Fatalf("canceled contexts poisoned upstream health: priFails=%d usingBackup=%v lastErr=%v consecFails=%d",
			priFails, usingBak, lastErr, snap.ConsecDialFails)
	}

	// 2. BackendLocalAuto
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })
	InvalidateProxyProtocolCache()

	gw := NewLocalGatewayRelay(nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := gw.DialUpstream(ctx, "tcp", "claude.ai:443"); err == nil {
		t.Fatal("expected canceled local gateway dial to fail")
	}
	gwSnap := gw.HealthSnapshot()
	if gwSnap.ConsecDialFails != 0 || gwSnap.LastDialErr != "" {
		t.Fatalf("canceled context poisoned local gateway health: %+v", gwSnap)
	}
}

// P1 #4: ProbeExitViaDirectHTTPProxy & ProbeExitCountryViaDirectHTTPProxy bypass DetectProxyProtocol
// (ZERO loopback CONNECT probe, ZERO proxyProtoCache insertion) and apply 2-hop relay timeouts when requested.
func TestV151_DirectHTTPProxyProbeZeroLoopbackAndBoundedCache(t *testing.T) {
	resetProbeCacheForTest()
	t.Cleanup(resetProbeCacheForTest)
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ipinfo":
			_, _ = io.WriteString(w, `{"ip":"198.51.100.66","country":"JP","timezone":"Asia/Tokyo","org":"AS4713 NTT"}`)
		case "/trace":
			_, _ = io.WriteString(w, "fl=1\nip=198.51.100.66\nloc=JP\n")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer origin.Close()

	origInfo, origWho := probeIPInfoURL, probeIPWhoURL
	origTraces := append([]string(nil), probeTraceURLs...)
	probeIPInfoURL = origin.URL + "/ipinfo"
	probeIPWhoURL = ""
	probeTraceURLs = []string{origin.URL + "/trace"}
	t.Cleanup(func() {
		probeIPInfoURL = origInfo
		probeIPWhoURL = origWho
		probeTraceURLs = origTraces
	})

	var connectCount atomic.Int32
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			connectCount.Add(1)
			http.Error(w, "unexpected CONNECT probe", http.StatusBadGateway)
			return
		}
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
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
	ephemeralPort := proxySrv.Listener.Addr().(*net.TCPAddr).Port

	info := ProbeExitViaDirectHTTPProxy(context.Background(), ephemeralPort, true)
	if !info.Reachable || info.CountryCode != "JP" || info.Timezone != "Asia/Tokyo" || info.Protocol != ProtoHTTP {
		t.Fatalf("ProbeExitViaDirectHTTPProxy unexpected result: %+v", info)
	}

	cInfo := ProbeExitCountryViaDirectHTTPProxy(context.Background(), ephemeralPort, true)
	if !cInfo.Reachable || cInfo.CountryCode != "JP" || cInfo.Protocol != ProtoHTTP {
		t.Fatalf("ProbeExitCountryViaDirectHTTPProxy unexpected result: %+v", cInfo)
	}

	if connectCount.Load() != 0 {
		t.Fatalf("DirectHTTPProxy probes issued %d unexpected loopback CONNECT probes", connectCount.Load())
	}

	proxyProtoCacheMu.RLock()
	cacheLen := len(proxyProtoCache)
	proxyProtoCacheMu.RUnlock()
	if cacheLen != 0 {
		t.Fatalf("DirectHTTPProxy probes leaked %d entries into proxyProtoCache", cacheLen)
	}

	// Verify 2-hop relay timeout budget flag works independently of port number.
	relayBudget := probeTimeoutsForRelay(true)
	localBudget := probeTimeoutsForRelay(false)
	if relayBudget.trace <= localBudget.trace || relayBudget.tlsHandshake <= localBudget.tlsHandshake {
		t.Fatalf("relay timeout budget not scaled: relay=%+v local=%+v", relayBudget, localBudget)
	}

	// Verify proxyProtoCache stays bounded <= proxyProtoCacheMaxEntries.
	proxyProtoCacheMu.Lock()
	for i := range proxyProtoCacheMaxEntries + 20 {
		proxyProtoCache[fmt.Sprintf("127.0.0.1:%d", 30000+i)] = cachedProxyProfile{
			profile:  ProxyProfile{Host: "127.0.0.1", Port: 30000 + i, Proto: ProtoHTTP},
			cachedAt: time.Now().Add(-time.Duration(i) * time.Millisecond),
		}
	}
	proxyProtoCacheMu.Unlock()
	// One new uncached probe triggers eviction back down to <= proxyProtoCacheMaxEntries.
	_ = ProbeProxyEndpoint(context.Background(), "127.0.0.1", closedPort(t))
	proxyProtoCacheMu.RLock()
	afterLen := len(proxyProtoCache)
	proxyProtoCacheMu.RUnlock()
	if afterLen > proxyProtoCacheMaxEntries {
		t.Fatalf("proxyProtoCache len = %d, exceeds cap %d", afterLen, proxyProtoCacheMaxEntries)
	}
}

// P2 #14: DirectDNSResolver skips AAAA on an endpoint whose A query returned a transport/HTTP error,
// while still querying AAAA when A succeeds with valid NODATA (empty answers).
func TestV151_DirectDNSFastFailoverAndNODATAAAAAFallback(t *testing.T) {
	// Helper to read QTYPE from wire DNS query.
	extractQType := func(q []byte) uint16 {
		off, err := skipDNSName(q, 12)
		if err != nil || off+2 > len(q) {
			return 0
		}
		return binary.BigEndian.Uint16(q[off : off+2])
	}

	// 1. Broken primary endpoint (HTTP 500 on A) must immediately fail over without querying AAAA!
	var brokenAHits, brokenAAAAHits atomic.Int32
	brokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		if extractQType(q) == 28 {
			brokenAAAAHits.Add(1)
		} else {
			brokenAHits.Add(1)
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer brokenSrv.Close()

	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-json")
		_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"type":1,"TTL":60,"data":"198.51.100.55"}]}`)
	}))
	defer healthySrv.Close()

	res := NewDirectDNSResolver(brokenSrv.URL, healthySrv.URL)
	res.dialFn = (&net.Dialer{}).DialContext

	ips, err := res.ResolveHost(context.Background(), "fast-failover.example")
	if err != nil || len(ips) != 1 || ips[0].String() != "198.51.100.55" {
		t.Fatalf("ResolveHost failed: ips=%v err=%v", ips, err)
	}
	if brokenAHits.Load() != 1 || brokenAAAAHits.Load() != 0 {
		t.Fatalf("broken DoH endpoint hits: A=%d AAAA=%d, want 1 and 0", brokenAHits.Load(), brokenAAAAHits.Load())
	}

	// 2. Working endpoint returning valid NODATA (Status=0, no A answers) MUST try AAAA on same endpoint!
	var v6OnlyAHits, v6OnlyAAAAHits atomic.Int32
	v6OnlySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-json")
		if extractQType(q) == 28 {
			v6OnlyAAAAHits.Add(1)
			_, _ = io.WriteString(w, `{"Status":0,"Answer":[{"type":28,"TTL":60,"data":"2001:db8::42"}]}`)
			return
		}
		v6OnlyAHits.Add(1)
		_, _ = io.WriteString(w, `{"Status":0,"Answer":[]}`)
	}))
	defer v6OnlySrv.Close()

	resV6 := NewDirectDNSResolver(v6OnlySrv.URL)
	resV6.dialFn = (&net.Dialer{}).DialContext
	ips6, err := resV6.ResolveHost(context.Background(), "ipv6-only.example")
	if err != nil || len(ips6) != 1 || ips6[0].String() != "2001:db8::42" {
		t.Fatalf("IPv6-only NODATA fallback failed: ips=%v err=%v", ips6, err)
	}
	if v6OnlyAHits.Load() != 1 || v6OnlyAAAAHits.Load() != 1 {
		t.Fatalf("IPv6-only DoH hits: A=%d AAAA=%d, want 1 and 1", v6OnlyAHits.Load(), v6OnlyAAAAHits.Load())
	}
}

// Windows adapter classifier: tokenized "meta" avoids vendor false positives and catches sing-box/singbox.
func TestV151_WindowsVirtualOrTunAdapterNameTokenization(t *testing.T) {
	shouldMatch := [][2]string{
		{"sing-box", "sing-box tun"},
		{"singbox", "Wintun Adapter"},
		{"Meta", "Clash Meta Adapter"},
		{"Clash.Meta", "Virtual NIC"},
		{"tun0", "Generic Tunnel"},
		{"Proxy (TUN)", "Virtual Adapter"},
		{"Wintun Userspace Tunnel", ""},
	}
	for _, tc := range shouldMatch {
		if !isWindowsVirtualOrTunAdapterName(tc[0], tc[1]) {
			t.Errorf("isWindowsVirtualOrTunAdapterName(%q, %q) = false, want true", tc[0], tc[1])
		}
	}

	mustNotMatch := [][2]string{
		{"Ethernet", "Metalink Gigabit Ethernet Controller"},
		{"NIC 2", "Metamako Low-Latency Adapter"},
		{"Wi-Fi", "Intel(R) Wi-Fi 6E AX211 160MHz"},
		{"Ethernet 1", "Realtek PCIe GbE Family Controller"},
	}
	for _, tc := range mustNotMatch {
		if isWindowsVirtualOrTunAdapterName(tc[0], tc[1]) {
			t.Errorf("isWindowsVirtualOrTunAdapterName(%q, %q) = true, want false", tc[0], tc[1])
		}
	}
}

// Atomic writes: WriteFileAtomic concurrent safety, retry recovery on transient locks, and no leftover .tmp files.
func TestV151_WriteFileAtomicConcurrencyRetryAndStateFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	t.Setenv("FURCI_SKIP_RC", "1")

	// 1. Concurrent WriteFileAtomic calls must never collide or leave temp files.
	target := filepath.Join(home, "concurrent.json")
	var wg sync.WaitGroup
	errCh := make(chan error, 32)
	for i := range 16 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := fmt.Sprintf(`{"writer":%d,"ok":true}`, id)
			if err := WriteFileAtomic(target, []byte(payload), 0o600); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent WriteFileAtomic failed: %v", err)
	}
	entries, _ := os.ReadDir(home)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".furci-tmp-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file after WriteFileAtomic: %s", e.Name())
		}
	}

	// 2. SaveConfig, SaveRelayState, AppendEvent, SaveProfiles, AppendSelfTestRecord all work with zero .tmp files.
	if err := SaveConfig(DefaultConfig()); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	SaveRelayState(RelayState{Port: 17890, PID: os.Getpid(), UpstreamKey: "test"})
	AppendEvent("info", "test-event", "detail")
	if _, err := UpsertProfile(AccountProfile{ID: "prof-test1", Name: "Work"}); err != nil {
		t.Fatalf("UpsertProfile: %v", err)
	}
	AppendSelfTestRecord(SelfTestRecord{Time: "2026-12-07 12:00", Passed: 5, Total: 5, Worst: "ok"})

	entries, _ = os.ReadDir(home)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".furci-tmp-") || strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp file after state writes: %s", e.Name())
		}
	}

	// 3. renameWithRetry retries transient errors and stops immediately on permanent errors.
	errTransient := errors.New("simulated ERROR_SHARING_VIOLATION")
	errPermanent := errors.New("simulated permanent error")

	renameHookMu.Lock()
	origRename := renameOSFunc
	origCheck := renameTransientCheckFn
	origDelays := renameBackoffDelays
	renameTransientCheckFn = func(err error) bool { return errors.Is(err, errTransient) }
	renameBackoffDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	var attempts atomic.Int32
	renameOSFunc = func(oldpath, newpath string) error {
		if attempts.Add(1) <= 3 {
			return errTransient
		}
		return os.Rename(oldpath, newpath)
	}
	renameHookMu.Unlock()
	t.Cleanup(func() {
		renameHookMu.Lock()
		renameOSFunc = origRename
		renameTransientCheckFn = origCheck
		renameBackoffDelays = origDelays
		renameHookMu.Unlock()
	})

	retryPath := filepath.Join(home, "retry-ok.txt")
	if err := WriteFileAtomic(retryPath, []byte("AFTER_RETRY"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic did not recover from transient lock: %v", err)
	}
	if attempts.Load() != 4 {
		t.Fatalf("expected 4 rename attempts (3 transient + 1 success), got %d", attempts.Load())
	}
	if got, _ := os.ReadFile(retryPath); string(got) != "AFTER_RETRY" {
		t.Fatalf("retryPath = %q, want AFTER_RETRY", got)
	}

	// Permanent error must NOT retry.
	attempts.Store(0)
	renameHookMu.Lock()
	renameOSFunc = func(_, _ string) error {
		attempts.Add(1)
		return errPermanent
	}
	renameHookMu.Unlock()
	if err := WriteFileAtomic(filepath.Join(home, "perm-fail.txt"), []byte("x"), 0o600); !errors.Is(err, errPermanent) {
		t.Fatalf("expected errPermanent, got %v", err)
	}
	if attempts.Load() != 1 {
		t.Fatalf("permanent rename error retried: got %d attempts, want 1", attempts.Load())
	}
}

// Updater: Darwin arch safety (P2 #12), bundle swap script traps HUP+TERM (P0 #1),
// Windows case-insensitive isSelfRunning (P2 #17), and Windows exe swap retry+rollback (P1 #10).
func TestV151_UpdaterDarwinArchSafetyAndWindowsSwapRetryRollback(t *testing.T) {
	// 1. postExitBundleSwapScript ignores both HUP and TERM.
	if !strings.Contains(postExitBundleSwapScript, "trap '' HUP TERM") {
		t.Fatalf("postExitBundleSwapScript missing 'trap '' HUP TERM': %s", postExitBundleSwapScript)
	}

	// 2. ResolvePlatformAsset Darwin arch safety: NEVER cross-install arm64 <-> amd64.
	armOnly := UpdateManifest{
		Platforms: map[string]UpdateAsset{
			"darwin/arm64": {URL: "https://example.com/arm64.zip"},
		},
	}
	if k, _, ok := ResolvePlatformAsset(armOnly, "darwin", "arm64"); !ok || k != "darwin/arm64" {
		t.Fatalf("arm64 on armOnly = (%q, %v), want darwin/arm64", k, ok)
	}
	if k, _, ok := ResolvePlatformAsset(armOnly, "darwin", "amd64"); ok {
		t.Fatalf("Intel Mac cross-installed arm64 asset: %q", k)
	}

	amdOnly := UpdateManifest{
		Platforms: map[string]UpdateAsset{
			"darwin/amd64": {URL: "https://example.com/amd64.zip"},
		},
	}
	if k, _, ok := ResolvePlatformAsset(amdOnly, "darwin", "amd64"); !ok || k != "darwin/amd64" {
		t.Fatalf("amd64 on amdOnly = (%q, %v), want darwin/amd64", k, ok)
	}
	if k, _, ok := ResolvePlatformAsset(amdOnly, "darwin", "arm64"); ok {
		t.Fatalf("Apple Silicon cross-installed amd64 asset: %q", k)
	}

	univAndArm := UpdateManifest{
		Platforms: map[string]UpdateAsset{
			"darwin/universal": {URL: "https://example.com/univ.zip"},
			"darwin/arm64":     {URL: "https://example.com/arm64.zip"},
		},
	}
	if k, _, ok := ResolvePlatformAsset(univAndArm, "darwin", "amd64"); !ok || k != "darwin/universal" {
		t.Fatalf("amd64 on univAndArm = (%q, %v), want darwin/universal", k, ok)
	}
	if k, _, ok := ResolvePlatformAsset(univAndArm, "darwin", "arm64"); !ok || k != "darwin/arm64" {
		t.Fatalf("arm64 on univAndArm = (%q, %v), want darwin/arm64", k, ok)
	}

	// 3. Windows case-insensitive sameExecutablePath (isSelfRunning).
	if !sameExecutablePath(`C:\Users\Alice\AppData\Local\Furci.exe`, `c:\users\alice\appdata\local\FURCI.EXE`, "windows") {
		t.Fatal("sameExecutablePath on windows must compare case-insensitively")
	}
	if sameExecutablePath(`/Applications/Furci.app/Contents/MacOS/Furci`, `/applications/furci.app/Contents/MacOS/Furci`, "darwin") {
		t.Fatal("sameExecutablePath on darwin should remain case-sensitive")
	}

	// 4. stageOrApplyWindowsExe retries transient Defender locks on rename AND rollback!
	errLock := errors.New("simulated Windows Defender ERROR_SHARING_VIOLATION")
	errHard := errors.New("simulated hard rename failure")

	renameHookMu.Lock()
	origRename := renameOSFunc
	origCheck := renameTransientCheckFn
	origDelays := renameBackoffDelays
	renameTransientCheckFn = func(err error) bool { return errors.Is(err, errLock) }
	renameBackoffDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond, time.Millisecond}
	renameHookMu.Unlock()
	t.Cleanup(func() {
		renameHookMu.Lock()
		renameOSFunc = origRename
		renameTransientCheckFn = origCheck
		renameBackoffDelays = origDelays
		renameHookMu.Unlock()
	})

	// 4a. Transient locks on both exe->aside and staged->exe recover cleanly.
	winDir := t.TempDir()
	exePath := filepath.Join(winDir, "Furci.exe")
	if err := os.WriteFile(exePath, []byte("old-exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	newZip := filepath.Join(t.TempDir(), "Furci-Windows-x64.zip")
	createTestZip(t, newZip, map[string][]byte{"Furci.exe": []byte("new-exe-v151")})

	var asideTries, installTries atomic.Int32
	renameHookMu.Lock()
	renameOSFunc = func(oldpath, newpath string) error {
		if oldpath == exePath {
			if asideTries.Add(1) <= 2 {
				return errLock
			}
		} else if newpath == exePath {
			if installTries.Add(1) <= 2 {
				return errLock
			}
		}
		return os.Rename(oldpath, newpath)
	}
	renameHookMu.Unlock()

	res, err := stageOrApplyWindowsExe(newZip, "1.5.1", exePath, false)
	if err != nil || !res.Applied {
		t.Fatalf("stageOrApplyWindowsExe failed under transient lock: res=%+v err=%v", res, err)
	}
	if got, _ := os.ReadFile(exePath); string(got) != "new-exe-v151" {
		t.Fatalf("exePath after retry swap = %q, want new-exe-v151", got)
	}
	if asideTries.Load() != 3 || installTries.Load() != 3 {
		t.Fatalf("expected 3 aside tries & 3 install tries, got %d and %d", asideTries.Load(), installTries.Load())
	}

	// 4b. Permanent failure installing stagedExe rolls back asidePath -> exePath with retry!
	if err := os.WriteFile(exePath, []byte("preserved-exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	var rollbackTries atomic.Int32
	renameHookMu.Lock()
	renameOSFunc = func(oldpath, newpath string) error {
		if oldpath == exePath {
			return os.Rename(oldpath, newpath) // exe -> aside succeeds
		}
		if newpath == exePath && strings.Contains(filepath.Base(oldpath), ".old-") {
			if rollbackTries.Add(1) <= 2 {
				return errLock // rollback hits transient lock twice, succeeds on 3rd try
			}
			return os.Rename(oldpath, newpath)
		}
		return errHard // stagedExe -> exePath fails permanently
	}
	renameHookMu.Unlock()

	if _, err := stageOrApplyWindowsExe(newZip, "1.5.1", exePath, false); err == nil {
		t.Fatal("expected stageOrApplyWindowsExe to fail when stagedExe rename fails")
	}
	if rollbackTries.Load() != 3 {
		t.Fatalf("rollbackTries = %d, want 3", rollbackTries.Load())
	}
	if got, err := os.ReadFile(exePath); err != nil || string(got) != "preserved-exe" {
		t.Fatalf("rollback failed to restore original Furci.exe: got=%q err=%v", got, err)
	}
}

// P1 #7: context.DeadlineExceeded (blackholed upstream / hung local proxy) MUST count failures,
// trigger failover, update backupSince, mark local proxy backoff, and invalidate stale registry,
// while explicit context.Canceled still does not poison health counters.
func TestV151_DeadlineExceededCountsFailuresWhileCanceledDoesNot(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	// 1. BackendUpstream: 3 DeadlineExceeded timeouts trigger primaryFailures -> backup failover.
	r := NewRelayServer(
		UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "203.0.113.10", Port: 10002, DialMode: DialDirect},
		nil,
		WithBackupUpstream(UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "203.0.113.20", Port: 10002, DialMode: DialDirect}),
	)
	r.primaryRetryInterval = 20 * time.Millisecond
	r.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	for i := range defaultPrimaryFailoverThreshold {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		_, err := r.DialUpstream(ctx, "tcp", "claude.ai:443")
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("timeout attempt #%d err = %v, want DeadlineExceeded", i+1, err)
		}
	}

	r.mu.RLock()
	priFails := r.primaryFailures
	usingBak := r.usingBackup
	bakSince := r.backupSince
	r.mu.RUnlock()
	snap := r.HealthSnapshot()
	if priFails != defaultPrimaryFailoverThreshold || !usingBak || bakSince.IsZero() {
		t.Fatalf("DeadlineExceeded did not trip failover: priFails=%d usingBackup=%v backupSince=%v",
			priFails, usingBak, bakSince)
	}
	if snap.ConsecDialFails < defaultPrimaryFailoverThreshold || snap.LastDialErr == "" {
		t.Fatalf("DeadlineExceeded did not record dial failure telemetry: %+v", snap)
	}

	// Primary retry after retryInterval hitting DeadlineExceeded must refresh backupSince!
	time.Sleep(30 * time.Millisecond)
	retryCtx, retryCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	_, _ = r.DialUpstream(retryCtx, "tcp", "claude.ai:443")
	retryCancel()
	r.mu.RLock()
	bakSinceAfter := r.backupSince
	r.mu.RUnlock()
	if !bakSinceAfter.After(bakSince) {
		t.Fatalf("primary retry DeadlineExceeded did not refresh backupSince: before=%v after=%v", bakSince, bakSinceAfter)
	}

	// 2. BackendLocalAuto: hung local proxy hitting DeadlineExceeded marks backoff, invalidates registry, and records dial failure.
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	// Proxy that answers closed-port probe with 502 (so discovery sees ProtoHTTP),
	// then hangs on real target CONNECT so DialUpstream hits context.DeadlineExceeded!
	hungLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hungLn.Close()
	go func() {
		for {
			c, err := hungLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				if strings.HasPrefix(req.Host, "127.0.0.1:") {
					_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
					return
				}
				// Real target: hang until caller times out!
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	hungPort := hungLn.Addr().(*net.TCPAddr).Port
	hungAddr := fmt.Sprintf("127.0.0.1:%d", hungPort)

	gw := NewLocalGatewayRelay(func() []LocalProxyEndpoint {
		return []LocalProxyEndpoint{{Host: "127.0.0.1", Port: hungPort, Source: "system"}}
	}, nil)

	const hungBudget = 120 * time.Millisecond
	dlCtx, dlCancel := context.WithTimeout(context.Background(), hungBudget)
	started := time.Now()
	_, err = gw.DialUpstream(dlCtx, "tcp", "claude.ai:443")
	elapsed := time.Since(started)
	// The connection's own deadline is the context's, and may fire a moment before the
	// context's timer does: wait for the context rather than read its error at once.
	<-dlCtx.Done()
	ctxErr := dlCtx.Err()
	dlCancel()
	if err == nil || elapsed < hungBudget-10*time.Millisecond || !errors.Is(ctxErr, context.DeadlineExceeded) {
		t.Fatalf("hung local proxy err=%v after %v ctxErr=%v, want an error once the %v deadline passed", err, elapsed, ctxErr, hungBudget)
	}
	if !gw.isLocalProxyBackedOff(hungAddr) {
		t.Fatal("hung local proxy hitting DeadlineExceeded was not marked backed off")
	}
	gwSnap := gw.HealthSnapshot()
	if gwSnap.ConsecDialFails == 0 || gwSnap.LastDialErr == "" {
		t.Fatalf("hung local proxy DeadlineExceeded did not record health failure: %+v", gwSnap)
	}
	gw.registry.mu.Lock()
	cacheCleared := gw.registry.cachedAt.IsZero()
	gw.registry.mu.Unlock()
	if !cacheCleared {
		t.Fatal("hung local proxy DeadlineExceeded did not invalidate stale registry")
	}
}

// P1 #8: handlePlainHTTP returns HTTP 503 (race-free) on mid-dial soft-block, tracks active
// plain HTTP connections in openTunnels, and severs active streams on CloseAllTunnels().
func TestV151_HandlePlainHTTPSoftBlock503AndTrackedCloseAllTunnels(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	streamRelease := make(chan struct{})
	sseSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: chunk1\n\n")
		if fl != nil {
			fl.Flush()
		}
		select {
		case <-streamRelease:
		case <-r.Context().Done():
		}
	}))
	defer func() {
		close(streamRelease)
		sseSrv.Close()
	}()

	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go serveMockHTTPConnectProxyRewrite(upLn, "", "", map[string]string{
		"sse.example:80": strings.TrimPrefix(sseSrv.URL, "http://"),
	})

	dialEntered := make(chan struct{}, 4)
	var gateMu sync.Mutex
	dialRelease := make(chan struct{})
	close(dialRelease)

	relay := NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "127.0.0.1",
		Port:     upLn.Addr().(*net.TCPAddr).Port,
		DialMode: DialDirect,
	}, nil, WithAllowClaudeOnly(false))
	relay.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		select {
		case dialEntered <- struct{}{}:
		default:
		}
		gateMu.Lock()
		ch := dialRelease
		gateMu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", upLn.Addr().String())
	}

	rPort, err := relay.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Stop()

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", rPort))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), DisableKeepAlives: true},
		Timeout:   4 * time.Second,
	}

	// 1. Mid-dial soft-block during handlePlainHTTP MUST return HTTP 503 (not 502) and track 0 conns!
	gateMu.Lock()
	dialRelease = make(chan struct{})
	gateMu.Unlock()

	respCh := make(chan *http.Response, 1)
	errCh := make(chan error, 1)
	go func() {
		resp, err := client.Get("http://sse.example/")
		if err != nil {
			errCh <- err
			return
		}
		respCh <- resp
	}()

	select {
	case <-dialEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for plain HTTP dialTarget")
	}

	relay.SetSoftBlocked(true, "restricted region")
	relay.CloseAllTunnels()
	gateMu.Lock()
	close(dialRelease)
	gateMu.Unlock()

	select {
	case resp := <-respCh:
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("mid-dial soft-blocked plain HTTP status = %d, want 503", resp.StatusCode)
		}
		if resp.Header.Get("X-Furci-Relay") != "1" {
			t.Fatalf("missing X-Furci-Relay header on 503 response: %v", resp.Header)
		}
	case err := <-errCh:
		t.Fatalf("unexpected client transport error on 503 response: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for plain HTTP 503 response")
	}
	if got := relay.ActiveTunnelCount(); got != 0 {
		t.Fatalf("ActiveTunnelCount() after plain HTTP 503 = %d, want 0", got)
	}

	// 2. Active plain HTTP SSE stream is tracked in openTunnels and severed immediately by CloseAllTunnels().
	relay.SetSoftBlocked(false, "")
	resp2, err := client.Get("http://sse.example/")
	if err != nil {
		t.Fatalf("SSE GET failed: %v", err)
	}
	br := bufio.NewReader(resp2.Body)
	line1, err := br.ReadString('\n')
	if err != nil || strings.TrimSpace(line1) != "data: chunk1" {
		_ = resp2.Body.Close()
		t.Fatalf("expected chunk1, got %q err=%v", line1, err)
	}

	if got := relay.ActiveTunnelCount(); got != 1 {
		_ = resp2.Body.Close()
		t.Fatalf("ActiveTunnelCount() during active plain HTTP stream = %d, want 1", got)
	}

	relay.CloseAllTunnels()
	readDone := make(chan error, 1)
	go func() {
		_, rErr := io.ReadAll(br)
		readDone <- rErr
	}()
	select {
	case <-readDone:
	case <-time.After(1 * time.Second):
		_ = resp2.Body.Close()
		t.Fatal("active plain HTTP stream was not severed by CloseAllTunnels()")
	}
	_ = resp2.Body.Close()
	if got := relay.ActiveTunnelCount(); got != 0 {
		t.Fatalf("ActiveTunnelCount() after CloseAllTunnels() = %d, want 0", got)
	}
}

// P2 #1: RouteChain zero-byte backoff is NOT cleared by optimistic CONNECT 200;
// only real upstream payload bytes (noteRoutePayloadRx) reset chainFailCount/chainFailedAt.
func TestV151_RouteChainZeroByteNotClearedByOptimisticConnect200(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })
	InvalidateProxyProtocolCache()
	t.Cleanup(InvalidateProxyProtocolCache)

	var dropZeroBytes atomic.Bool
	dropZeroBytes.Store(true)

	targetLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		for {
			c, err := targetLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 64)
				_, _ = conn.Read(buf)
				if dropZeroBytes.Load() {
					return // 0 bytes returned
				}
				_, _ = conn.Write([]byte("CHAIN_REAL_PAYLOAD_OK"))
			}(c)
		}
	}()

	upstreamLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstreamLn.Close()
	go serveRoutingMockHTTPProxy(upstreamLn, targetLn.Addr().String(), nil)

	// Local proxy forwarding to upstreamLn.
	localProxy := startFakeMixedPort(t, upstreamLn.Addr().String(), "forward")

	u := UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "gate.isp.example",
		Port:     10002,
		DialMode: DialAuto,
	}
	r := NewRelayServer(u, func() int { return localProxy.port })
	r.dialDirectFn = func(context.Context, string) (net.Conn, error) {
		return nil, errors.New("direct down")
	}

	// 1. Two sequential 0-byte tunnels via RouteChain trip chain backoff!
	for i := range 2 {
		c, err := r.DialUpstream(context.Background(), "tcp", "claude.ai:443")
		if err != nil {
			t.Fatalf("chain dial #%d failed: %v", i+1, err)
		}
		_, _ = c.Write([]byte("CLIENT_HELLO_24_BYTES_OK"))
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}
	if !r.isChainBackedOff(false) {
		t.Fatal("expected RouteChain to be backed off after 2 sequential 0-byte tunnels")
	}

	// 2. Direct fails -> fallback dials RouteChain -> optimistic CONNECT 200 arrives,
	//    but BEFORE payload bytes are read, RouteChain MUST remain backed off!
	dropZeroBytes.Store(false)
	c3, err := r.DialUpstream(context.Background(), "tcp", "claude.ai:443")
	if err != nil {
		t.Fatalf("chain fallback dial failed: %v", err)
	}
	if !r.isChainBackedOff(false) {
		_ = c3.Close()
		t.Fatal("CONNECT 200 prematurely cleared RouteChain zero-byte backoff before payload arrival")
	}

	// 3. Once real upstream payload bytes arrive, noteRoutePayloadRx clears chain backoff & st.zeroBytes!
	_, _ = c3.Write([]byte("CLIENT_HELLO_24_BYTES_OK"))
	got3, _ := io.ReadAll(c3)
	_ = c3.Close()
	if string(got3) != "CHAIN_REAL_PAYLOAD_OK" {
		t.Fatalf("payload = %q, want CHAIN_REAL_PAYLOAD_OK", got3)
	}
	if r.isChainBackedOff(false) {
		t.Fatal("real upstream payload bytes did not clear RouteChain backoff")
	}
}

// P2 #4: Telemetry counters reset cleanly on UpdateUpstream (key change), SetBackendMode (mode change),
// Start(), and zeroByteTunnels clears on ForgetLocalProxy().
func TestV151_TelemetryResetsOnUpstreamModeStartAndForget(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	u1 := UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "203.0.113.1", Port: 8080, DialMode: DialDirect}
	u2 := UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "203.0.113.2", Port: 8080, DialMode: DialDirect}

	r := NewRelayServer(u1, nil)
	seedTelemetry := func() {
		r.mu.Lock()
		r.lastDialErr = errors.New("stale dial err")
		r.mu.Unlock()
		r.lastUpstreamRxAt.Store(time.Now().UnixNano())
		r.consecDialFails.Store(4)
		r.zeroByteTunnels.Store(3)
	}
	assertCleared := func(label string) {
		t.Helper()
		snap := r.HealthSnapshot()
		if !snap.LastUpstreamRxAt.IsZero() || snap.ConsecDialFails != 0 || snap.ZeroByteTunnels != 0 || snap.LastDialErr != "" {
			t.Fatalf("%s left stale telemetry: %+v", label, snap)
		}
	}

	// Same upstream key preserves telemetry; changed upstream key resets all 4.
	seedTelemetry()
	r.UpdateUpstream(u1)
	if r.HealthSnapshot().ConsecDialFails != 4 {
		t.Fatal("UpdateUpstream with unchanged key unexpectedly cleared telemetry")
	}
	r.UpdateUpstream(u2)
	assertCleared("UpdateUpstream(changed)")

	// Same backend mode preserves telemetry; changed mode resets all 4.
	seedTelemetry()
	r.SetBackendMode(BackendUpstream)
	if r.HealthSnapshot().ConsecDialFails != 4 {
		t.Fatal("SetBackendMode with unchanged mode unexpectedly cleared telemetry")
	}
	r.SetBackendMode(BackendLocalAuto)
	assertCleared("SetBackendMode(changed)")

	// ForgetLocalProxy clears zeroByteTunnels.
	seedTelemetry()
	r.ForgetLocalProxy()
	if got := r.HealthSnapshot().ZeroByteTunnels; got != 0 {
		t.Fatalf("ForgetLocalProxy left ZeroByteTunnels=%d, want 0", got)
	}

	// Start() resets stale telemetry on fresh start.
	seedTelemetry()
	if _, err := r.Start(); err != nil {
		t.Fatalf("Start(): %v", err)
	}
	defer r.Stop()
	assertCleared("Start()")
}

// P2 #2 & P2 #6: Atomic writers (verified_exit.json, traffic.json, frozen, DownloadVerifiedAsset)
// and Windows exe selection preferring Furci.exe ahead of legacy Furci-windows-amd64.exe.
func TestV151_UpdaterExePriorityAndRemainingAtomicWriters(t *testing.T) {
	// 1. findExeInDir prefers Furci.exe over lexicographically earlier Furci-windows-amd64.exe and other exes.
	multiDir := t.TempDir()
	for _, name := range []string{"AHelper.exe", "Furci-windows-amd64.exe", "Furci.exe"} {
		if err := os.WriteFile(filepath.Join(multiDir, name), []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	gotExe, err := findExeInDir(multiDir)
	if err != nil || filepath.Base(gotExe) != "Furci.exe" {
		t.Fatalf("findExeInDir(multi) = (%q, %v), want Furci.exe", gotExe, err)
	}

	legacyDir := t.TempDir()
	for _, name := range []string{"AHelper.exe", "Furci-windows-amd64.exe"} {
		if err := os.WriteFile(filepath.Join(legacyDir, name), []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	gotLegacy, err := findExeInDir(legacyDir)
	if err != nil || filepath.Base(gotLegacy) != "Furci-windows-amd64.exe" {
		t.Fatalf("findExeInDir(legacy) = (%q, %v), want Furci-windows-amd64.exe", gotLegacy, err)
	}

	// 2. discoverDistPlatformFiles prefers Furci.exe over Furci-windows-amd64.exe when no zip is present.
	distDir := t.TempDir()
	for _, name := range []string{"Furci-windows-amd64.exe", "Furci.exe"} {
		if err := os.WriteFile(filepath.Join(distDir, name), []byte(name), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	discovered, err := discoverDistPlatformFiles(distDir)
	if err != nil || discovered["windows/amd64"] != "Furci.exe" {
		t.Fatalf("discoverDistPlatformFiles windows/amd64 = %q (err=%v), want Furci.exe", discovered["windows/amd64"], err)
	}

	// 3. Remaining atomic writers leave zero temp files and persist cleanly.
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	t.Setenv("FURCI_SKIP_RC", "1")

	if err := SaveVerifiedExit(DefaultConfig(), 7890, ExitInfo{
		Reachable:   true,
		MaskedIP:    "198.51.*.*",
		CountryCode: "US",
		Protocol:    ProtoHTTP,
	}); err != nil {
		t.Fatalf("SaveVerifiedExit: %v", err)
	}
	m := NewTrafficMeter()
	m.AddBytes(4096)
	m.Flush()
	MarkClaudeFrozen("restricted country")
	if reason, ok := ClaudeFrozenMark(); !ok || reason != "restricted country" {
		t.Fatalf("ClaudeFrozenMark = (%q, %v), want (restricted country, true)", reason, ok)
	}

	// 4. DownloadVerifiedAsset uses renameWithRetry on Windows Defender transient lock.
	payload := []byte("verified-asset-bytes-v151")
	sum := sha256.Sum256(payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	errLock := errors.New("simulated Defender lock")
	var dlRenameTries atomic.Int32
	renameHookMu.Lock()
	origRename := renameOSFunc
	origCheck := renameTransientCheckFn
	origDelays := renameBackoffDelays
	renameTransientCheckFn = func(err error) bool { return errors.Is(err, errLock) }
	renameBackoffDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	renameOSFunc = func(oldpath, newpath string) error {
		if dlRenameTries.Add(1) <= 2 {
			return errLock
		}
		return os.Rename(oldpath, newpath)
	}
	renameHookMu.Unlock()
	t.Cleanup(func() {
		renameHookMu.Lock()
		renameOSFunc = origRename
		renameTransientCheckFn = origCheck
		renameBackoffDelays = origDelays
		renameHookMu.Unlock()
	})

	dest := filepath.Join(home, "Furci-Windows-x64.zip")
	if err := DownloadVerifiedAsset(context.Background(), UpdateAsset{
		URL:    srv.URL + "/pkg.zip",
		SHA256: fmt.Sprintf("%x", sum),
		Size:   int64(len(payload)),
	}, dest, UpdateRoute{}); err != nil {
		t.Fatalf("DownloadVerifiedAsset retry failed: %v", err)
	}
	if dlRenameTries.Load() != 3 {
		t.Fatalf("DownloadVerifiedAsset rename tries = %d, want 3", dlRenameTries.Load())
	}

	entries, _ := os.ReadDir(home)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".furci-tmp-") || strings.HasSuffix(e.Name(), ".tmp") || strings.HasSuffix(e.Name(), ".part") {
			t.Fatalf("leftover temp file in home dir: %s", e.Name())
		}
	}
}
