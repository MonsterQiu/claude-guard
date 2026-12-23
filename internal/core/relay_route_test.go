package core

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// fakeMixedPort imitates the mixed port of Clash / mihomo (FlClash, Clash Verge):
// it answers a tunnel request with 200 at once and only then tries the target,
// so a route it cannot complete shows up as a tunnel that closes ("drop") or
// never answers ("hang"). In "forward" mode it reaches the node.
type fakeMixedPort struct {
	port    int
	node    string
	mode    atomic.Value // "forward" | "drop" | "hang"
	tunnels atomic.Int32 // tunnels asked for, leaving out discovery's probes of a closed loopback port
}

func startFakeMixedPort(t *testing.T, node, mode string) *fakeMixedPort {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &fakeMixedPort{port: ln.Addr().(*net.TCPAddr).Port, node: node}
	p.mode.Store(mode)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go p.serve(c)
		}
	}()
	return p
}

func (p *fakeMixedPort) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	if !strings.HasPrefix(req.Host, "127.0.0.1:") {
		p.tunnels.Add(1)
	}
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	switch p.mode.Load().(string) {
	case "drop":
		return
	case "hang":
		_, _ = io.Copy(io.Discard, br) // until the relay gives up on the tunnel
		return
	}
	dst, err := net.Dial("tcp", p.node)
	if err != nil {
		return
	}
	defer dst.Close()
	go func() {
		_, _ = br.WriteTo(dst)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()
	_, _ = io.Copy(c, dst)
}

// routeFixture is a relay to a node "gate.isp.example:10005" (an HTTP proxy
// with a password, pasted as host:port:user:pass so its protocol is detected),
// with a fake mixed port as the only local proxy. Direct dials reach the node
// unless directDown is set.
type routeFixture struct {
	relay       *RelayServer
	proxy       *fakeMixedPort
	backendURL  string
	backendAddr string
	directDials atomic.Int32
	directDown  atomic.Bool
}

func newRouteFixture(t *testing.T, proxyMode, dialMode string) *routeFixture {
	t.Helper()
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil // only the fake mixed port counts as a local proxy
	t.Cleanup(func() { CommonProxyPorts = origPorts })

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "NODE_OK")
	}))
	t.Cleanup(backend.Close)
	backendAddr := strings.TrimPrefix(backend.URL, "http://")

	user, pass := "u_"+randomFixtureVal(t), randomFixtureVal(t)
	nodeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = nodeLn.Close() })
	go func() {
		for {
			c, err := nodeLn.Accept()
			if err != nil {
				return
			}
			go serveMockHTTPProxyConn(c, user, pass, false, backendAddr)
		}
	}()
	nodeAddr := nodeLn.Addr().String()

	f := &routeFixture{backendURL: backend.URL, backendAddr: backendAddr}
	f.proxy = startFakeMixedPort(t, nodeAddr, proxyMode)
	f.relay = NewRelayServer(UpstreamConfig{
		Protocol: UpstreamProtoAuto,
		Host:     "gate.isp.example",
		Port:     10005,
		Username: user,
		Password: pass,
		DialMode: dialMode,
	}, func() int { return f.proxy.port })
	f.relay.chainAttemptTimeout = 300 * time.Millisecond
	f.relay.lookupIPFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("198.51.100.5")}}, nil
	}
	f.relay.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		f.directDials.Add(1)
		if f.directDown.Load() {
			return nil, errors.New("direct route down")
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", nodeAddr)
	}
	return f
}

// get fetches the backend through the relay within timeout, the most the exit
// probes give one request.
func (f *routeFixture) get(t *testing.T) {
	t.Helper()
	tr := &http.Transport{DialContext: f.relay.DialUpstream, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 3500 * time.Millisecond}
	resp, err := client.Get(f.backendURL)
	if err != nil {
		t.Fatalf("GET through the relay: %v (last dial error: %v)", err, f.relay.LastDialError())
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "NODE_OK" {
		t.Fatalf("unexpected body %q", body)
	}
}

func (f *routeFixture) chainFailedAt() time.Time {
	f.relay.mu.RLock()
	defer f.relay.mu.RUnlock()
	return f.relay.chainFailedAt
}

// The local proxy takes the tunnel and drops it: DialAuto reaches the node
// directly, and later connections go direct first.
func TestRelayAutoDialsDirectWhenLocalProxyDropsTunnel(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := newRouteFixture(t, "drop", DialAuto)

	f.get(t)
	if p := f.relay.LastChainPort(); p != 0 {
		t.Fatalf("LastChainPort = %d, want 0 (direct)", p)
	}
	if f.proxy.tunnels.Load() == 0 || f.directDials.Load() == 0 {
		t.Fatalf("want the proxy route tried, then direct: tunnels=%d direct=%d", f.proxy.tunnels.Load(), f.directDials.Load())
	}

	tunnels := f.proxy.tunnels.Load()
	f.get(t)
	if got := f.proxy.tunnels.Load(); got != tunnels {
		t.Fatalf("a later connection tried the broken proxy route again: tunnels %d -> %d", tunnels, got)
	}

	// Another node starts over with the proxy route first.
	other := UpstreamConfig{Protocol: UpstreamProtoAuto, Host: "gate.isp.example", Port: 10006, DialMode: DialAuto}
	f.relay.UpdateUpstream(other)
	if routes, _ := f.relay.nodeRoutes(other, false, 0); len(routes) != 2 || routes[0] != f.proxy.port {
		t.Fatalf("routes for a new node = %v, want the proxy route first", routes)
	}
}

// The local proxy takes the tunnel and never answers: DialAuto waits for the
// bound on that route, then reaches the node directly.
func TestRelayAutoDialsDirectWhenLocalProxyTunnelHangs(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := newRouteFixture(t, "hang", DialAuto)

	start := time.Now()
	f.get(t)
	if elapsed := time.Since(start); elapsed < f.relay.chainAttemptTimeout {
		t.Fatalf("reached the node in %v, before the proxy route's bound %v", elapsed, f.relay.chainAttemptTimeout)
	}
	if p := f.relay.LastChainPort(); p != 0 {
		t.Fatalf("LastChainPort = %d, want 0 (direct)", p)
	}
}

// A caller that gives up before the proxy route's bound (as the exit probes'
// 2.5–3.5 s requests do against the 5 s bound) gets its error at once, and
// the relay still learns that the route is broken.
func TestRelayAutoLearnsBrokenProxyRouteAfterCallerGivesUp(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := newRouteFixture(t, "hang", DialAuto)
	f.relay.chainAttemptTimeout = 1500 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	start := time.Now()
	_, err := f.relay.DialUpstream(ctx, "tcp", f.backendAddr)
	cancel()
	if err == nil {
		t.Fatal("want the dial to fail once its caller gave up")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the dial returned %v after its caller gave up at 100ms", elapsed)
	}
	if n := f.directDials.Load(); n != 0 {
		t.Fatalf("dialed direct %d times for a caller that was gone", n)
	}

	deadline := time.Now().Add(5 * time.Second)
	for f.chainFailedAt().IsZero() {
		if time.Now().After(deadline) {
			t.Fatal("the proxy route's failure was never recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}

	tunnels := f.proxy.tunnels.Load()
	start = time.Now()
	f.get(t)
	if got := f.proxy.tunnels.Load(); got != tunnels {
		t.Fatalf("the next connection tried the broken proxy route first: tunnels %d -> %d", tunnels, got)
	}
	if elapsed := time.Since(start); elapsed >= f.relay.chainAttemptTimeout {
		t.Fatalf("the next connection took %v: it waited on the proxy route", elapsed)
	}
}

// A local proxy that reaches the node keeps carrying it; direct is never dialed.
func TestRelayAutoKeepsWorkingProxyRoute(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := newRouteFixture(t, "forward", DialAuto)
	f.get(t)
	f.get(t)
	if p := f.relay.LastChainPort(); p != f.proxy.port {
		t.Fatalf("LastChainPort = %d, want %d", p, f.proxy.port)
	}
	if n := f.directDials.Load(); n != 0 {
		t.Fatalf("dialed direct %d times while the proxy route worked", n)
	}
}

// Going direct first, and direct failing: DialAuto falls back to the proxy
// route, and tries it first again once it works. It also tries it first again
// once the retry interval is up.
func TestRelayAutoReturnsToProxyRoute(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := newRouteFixture(t, "drop", DialAuto)
	f.get(t) // learns the proxy route is broken

	f.proxy.mode.Store("forward")
	f.directDown.Store(true)
	f.get(t)
	if p := f.relay.LastChainPort(); p != f.proxy.port {
		t.Fatalf("LastChainPort = %d, want %d (back on the proxy route)", p, f.proxy.port)
	}
	dials := f.directDials.Load()
	f.get(t)
	if got := f.directDials.Load(); got != dials {
		t.Fatalf("dialed direct first after the proxy route worked again: %d -> %d", dials, got)
	}

	// Broken again, then the retry interval passes.
	f.relay.chainRetryInterval = 200 * time.Millisecond
	f.proxy.mode.Store("drop")
	f.directDown.Store(false)
	f.get(t)
	f.proxy.mode.Store("forward")
	time.Sleep(250 * time.Millisecond)
	dials = f.directDials.Load()
	f.get(t)
	if p := f.relay.LastChainPort(); p != f.proxy.port || f.directDials.Load() != dials {
		t.Fatalf("after the retry interval: LastChainPort = %d (want %d), direct dials %d -> %d",
			p, f.proxy.port, dials, f.directDials.Load())
	}
}

// 借道梯子 (DialChain) stays on the local proxy even when it cannot reach the node.
func TestRelayChainModeNeverDialsDirect(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := newRouteFixture(t, "drop", DialChain)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := f.relay.DialUpstream(ctx, "tcp", f.backendAddr); err == nil {
		t.Fatal("want the dial to fail")
	}
	if n := f.directDials.Load(); n != 0 {
		t.Fatalf("DialChain dialed direct %d times", n)
	}
}

// A failed HTTP attempt whose error text merely contains "407" is not a
// credentials rejection, so protocol detection still tries SOCKS5. In the field
// the text came from a reset: "read tcp 127.0.0.1:54072->…" (about 1 dial in 90
// against a SOCKS5-only node). A real 407 still stops it.
func TestRelayAutoNegotiateMatchesAuthRejectionByIdentity(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "NODE_OK")
	}))
	defer backend.Close()
	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	user, pass := "u_"+randomFixtureVal(t), randomFixtureVal(t)

	for _, tc := range []struct {
		name, httpReply string
		wantSOCKS5      bool
	}{
		{"407 in the error text", "HTTP/1.1 X407 nope\r\n\r\n", true},
		{"a real 407", "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			var socksAttempts atomic.Int32
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func(c net.Conn) {
						br := bufio.NewReader(c)
						first, err := br.Peek(1)
						if err != nil {
							_ = c.Close()
							return
						}
						if first[0] == 0x05 {
							socksAttempts.Add(1)
							serveMockSOCKS5Conn(&bufferedConn{Conn: c, r: br}, user, pass, false, backendAddr)
							return
						}
						_, _ = io.WriteString(c, tc.httpReply)
						_ = c.Close()
					}(c)
				}
			}()

			r := NewRelayServer(UpstreamConfig{
				Protocol: UpstreamProtoAuto,
				Host:     "127.0.0.1",
				Port:     ln.Addr().(*net.TCPAddr).Port,
				Username: user,
				Password: pass,
				DialMode: DialDirect,
			}, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			conn, err := r.DialUpstream(ctx, "tcp", backendAddr)
			if !tc.wantSOCKS5 {
				if err == nil {
					_ = conn.Close()
				}
				if !errors.Is(err, errHTTPProxyAuth) || socksAttempts.Load() != 0 {
					t.Fatalf("want the 407 returned without trying SOCKS5, got err=%v socks attempts=%d", err, socksAttempts.Load())
				}
				return
			}
			if err != nil {
				t.Fatalf("want SOCKS5 tried after the HTTP attempt failed, got %v", err)
			}
			_ = conn.Close()
			r.mu.RLock()
			proto := r.detectedProto
			r.mu.RUnlock()
			if proto != UpstreamProtoSOCKS5 {
				t.Fatalf("detected protocol %q, want %q", proto, UpstreamProtoSOCKS5)
			}
		})
	}
}

// Neither route reaches the node: the error names both, and LastChainPort
// still shows a local proxy was in play.
func TestRelayAutoReportsBothRoutesWhenNeitherReachesNode(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := newRouteFixture(t, "drop", DialAuto)
	f.directDown.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := f.relay.DialUpstream(ctx, "tcp", f.backendAddr)
	if err == nil {
		t.Fatal("want the dial to fail")
	}
	want := "借道本地代理 :" + strconv.Itoa(f.proxy.port) + " 与直连均无法连接专属 IP"
	if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "direct route down") {
		t.Fatalf("error %q should name both routes", err)
	}
	if p := f.relay.LastChainPort(); p != f.proxy.port {
		t.Fatalf("LastChainPort = %d, want %d", p, f.proxy.port)
	}
}

// Regression test for Bug 1:
//   - Chained and direct routes maintain separate detected protocol caches so caching HTTP over
//     a local proxy never traps direct/TUN fallback in HTTP CONNECT aborts.
//   - When an active OS TUN is reported on a direct route (even with a real non-Fake-IP address),
//     auto-negotiation prefers SOCKS5 first so TUN HTTP Host sniffing is avoided.
//   - If a previously cached protocol starts failing mid-session (e.g. TUN sniffer turned on after
//     HTTP was cached), dialNodeVia transparently clears the stale route cache and falls back to
//     the alternate protocol on the same request.
func TestRelayPerRouteProtocolCacheAndSelfHealingUnderTUN(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	t.Cleanup(func() { CommonProxyPorts = origPorts })

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "TUN_OK")
	}))
	t.Cleanup(backend.Close)
	backendAddr := strings.TrimPrefix(backend.URL, "http://")
	user, pass := "u_"+randomFixtureVal(t), randomFixtureVal(t)

	// Dual-protocol upstream server whose HTTP path can be toggled to simulate
	// Shadowrocket/Clash TUN HTTP Host sniffing aborting CONNECT with EOF.
	var abortHTTPOnDirect atomic.Bool
	var directHTTPAttempts, directSOCKSAttempts atomic.Int32

	directLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = directLn.Close() })
	go func() {
		for {
			c, err := directLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				first, err := br.Peek(1)
				if err != nil {
					_ = c.Close()
					return
				}
				if first[0] == 0x05 {
					directSOCKSAttempts.Add(1)
					serveMockSOCKS5Conn(&bufferedConn{Conn: c, r: br}, user, pass, false, backendAddr)
					return
				}
				directHTTPAttempts.Add(1)
				if abortHTTPOnDirect.Load() {
					// Simulate TUN HTTP sniffer aborting plaintext CONNECT immediately.
					_, _ = br.ReadString('\n')
					_ = c.Close()
					return
				}
				serveMockHTTPProxyConn(&bufferedConn{Conn: c, r: br}, user, pass, false, backendAddr)
			}(c)
		}
	}()

	// Chained path reaches a clean HTTP-only upstream (no TUN sniffing inside proxy tunnel).
	chainNodeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = chainNodeLn.Close() })
	go func() {
		for {
			c, err := chainNodeLn.Accept()
			if err != nil {
				return
			}
			go serveMockHTTPProxyConn(c, user, pass, false, backendAddr)
		}
	}()

	proxy := startFakeMixedPort(t, chainNodeLn.Addr().String(), "forward")
	var tunActive atomic.Bool
	relay := NewRelayServer(
		UpstreamConfig{
			Protocol: UpstreamProtoAuto,
			Host:     "isp.decodo.example",
			Port:     10002,
			Username: user,
			Password: pass,
			DialMode: DialAuto,
		},
		func() int { return proxy.port },
		WithTunActiveFunc(func() bool { return tunActive.Load() }),
	)
	relay.chainAttemptTimeout = 300 * time.Millisecond
	relay.lookupIPFn = func(context.Context, string) ([]net.IPAddr, error) {
		return []net.IPAddr{{IP: net.ParseIP("203.0.113.120")}}, nil // real IP (always-real-ip)
	}
	relay.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", directLn.Addr().String())
	}

	doGET := func(t *testing.T) {
		t.Helper()
		tr := &http.Transport{DialContext: relay.DialUpstream, DisableKeepAlives: true}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, Timeout: 3 * time.Second}
		resp, err := client.Get(backend.URL)
		if err != nil {
			t.Fatalf("GET through relay failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if string(body) != "TUN_OK" {
			t.Fatalf("unexpected body %q", body)
		}
	}

	// 1. Chain route works first and caches HTTP ONLY for the chained route.
	doGET(t)
	relay.mu.RLock()
	chainProto, directProto := relay.chainDetectedProto, relay.detectedProto
	relay.mu.RUnlock()
	if chainProto != UpstreamProtoHTTP || directProto != "" {
		t.Fatalf("want chainProto=http directProto=\"\", got chain=%q direct=%q", chainProto, directProto)
	}

	// 2. Local proxy drops while TUN is active on a real IP (always-real-ip) and aborts HTTP CONNECT:
	// direct route must negotiate SOCKS5 first (0 HTTP attempts) and succeed without touching chainProto.
	proxy.mode.Store("drop")
	tunActive.Store(true)
	abortHTTPOnDirect.Store(true)
	doGET(t)
	if directHTTPAttempts.Load() != 0 || directSOCKSAttempts.Load() == 0 {
		t.Fatalf("expected active TUN to negotiate SOCKS5 first on real IP: http=%d socks=%d",
			directHTTPAttempts.Load(), directSOCKSAttempts.Load())
	}
	relay.mu.RLock()
	chainProto, directProto = relay.chainDetectedProto, relay.detectedProto
	relay.mu.RUnlock()
	if directProto != UpstreamProtoSOCKS5 || chainProto != UpstreamProtoHTTP {
		t.Fatalf("want direct=socks5 chain=http, got direct=%q chain=%q", directProto, chainProto)
	}

	// 3. Self-healing when cached direct protocol ("http") breaks mid-session after TUN sniffer turns on.
	relay.cacheDetectedProto(false, 0, UpstreamProtoHTTP)
	tunActive.Store(false)
	prevHTTP, prevSOCKS := directHTTPAttempts.Load(), directSOCKSAttempts.Load()
	doGET(t)
	if directHTTPAttempts.Load() != prevHTTP+1 || directSOCKSAttempts.Load() != prevSOCKS+1 {
		t.Fatalf("expected stale HTTP cache to fail once and self-heal to SOCKS5: http %d->%d socks %d->%d",
			prevHTTP, directHTTPAttempts.Load(), prevSOCKS, directSOCKSAttempts.Load())
	}
	relay.mu.RLock()
	healedProto := relay.detectedProto
	relay.mu.RUnlock()
	if healedProto != UpstreamProtoSOCKS5 {
		t.Fatalf("expected healed direct protocol %q, got %q", UpstreamProtoSOCKS5, healedProto)
	}
}
