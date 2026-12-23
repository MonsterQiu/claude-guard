package core

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// What an exitProxy does with a CONNECT, apart from answering an HTTP status.
const (
	proxyOpens  = 0  // 200, and a tunnel that answers every line with the proxy's name
	proxySilent = -1 // takes the request and never answers
	proxyDrops  = -2 // 200 at once, as Clash does before it tries the site, then hangs up
	proxyHangup = -3 // hangs up without an answer
)

// exitProxy is an HTTP CONNECT proxy: a local proxy client, or a dedicated node. The name its
// tunnels answer with tells which exit Claude would be seen at.
type exitProxy struct {
	name string
	port int
	ln   net.Listener

	mu     sync.Mutex
	answer map[string]int // by host; hosts not listed get a tunnel
	seen   map[string]int // CONNECTs by host, the discovery probe's own left out
}

func startExitProxy(t *testing.T, name string) *exitProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	p := &exitProxy{
		name:   name,
		port:   ln.Addr().(*net.TCPAddr).Port,
		ln:     ln,
		answer: make(map[string]int),
		seen:   make(map[string]int),
	}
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

func (p *exitProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	host := req.URL.Hostname()
	if host == "127.0.0.1" { // discovery asks for a closed port to learn the protocol
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	p.mu.Lock()
	p.seen[host]++
	answer := p.answer[host]
	p.mu.Unlock()
	switch answer {
	case proxyHangup:
	case proxySilent:
		_, _ = io.Copy(io.Discard, br)
	case proxyDrops:
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		_, _ = br.ReadString('\n')
	case proxyOpens:
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		for {
			if _, err := br.ReadString('\n'); err != nil {
				return
			}
			if _, err := io.WriteString(c, p.name+"\n"); err != nil {
				return
			}
		}
	default:
		fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\n\r\n", answer, http.StatusText(answer))
	}
}

// set decides what CONNECTs for host get from now on.
func (p *exitProxy) set(host string, answer int) {
	p.mu.Lock()
	p.answer[host] = answer
	p.mu.Unlock()
}

func (p *exitProxy) hits(host string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[host]
}

func (p *exitProxy) node() UpstreamConfig {
	return UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "127.0.0.1", Port: p.port, DialMode: DialDirect}
}

// testTunnel is a CONNECT through the relay, as Claude opens them.
type testTunnel struct {
	net.Conn
	br   *bufio.Reader
	code int
}

func openTestTunnel(t *testing.T, relayPort int, target string) *testTunnel {
	t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", relayPort))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	tun := &testTunnel{Conn: c, br: bufio.NewReader(c)}
	if resp, err := http.ReadResponse(tun.br, &http.Request{Method: http.MethodConnect}); err == nil {
		tun.code = resp.StatusCode
	}
	return tun
}

// exit returns the name of the proxy the tunnel goes through, or "" if the tunnel is closed.
func (tun *testTunnel) exit() string {
	_ = tun.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(tun, "which exit?\n"); err != nil {
		return ""
	}
	line, err := tun.br.ReadString('\n')
	if err != nil {
		return ""
	}
	return strings.TrimSpace(line)
}

// exitOf opens a tunnel to target, asks it for its exit and closes it.
func exitOf(t *testing.T, relayPort int, target string) string {
	t.Helper()
	tun := openTestTunnel(t, relayPort, target)
	defer tun.Close()
	return tun.exit()
}

func startTestRelay(t *testing.T, r *RelayServer) int {
	t.Helper()
	port, err := r.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return port
}

// localGateway starts a gateway that finds proxies, the first as the system proxy, and nothing else.
func localGateway(t *testing.T, proxies ...*exitProxy) (*RelayServer, int) {
	t.Helper()
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	InvalidateProxyProtocolCache()
	t.Cleanup(func() {
		CommonProxyPorts = origPorts
		InvalidateProxyProtocolCache()
	})
	gw := NewLocalGatewayRelay(func() []LocalProxyEndpoint {
		var eps []LocalProxyEndpoint
		for i, p := range proxies {
			ep := LocalProxyEndpoint{Host: "127.0.0.1", Port: p.port, Source: "scan"}
			if i == 0 {
				ep.Source = "system"
			}
			eps = append(eps, ep)
		}
		return eps
	}, nil)
	return gw, startTestRelay(t, gw)
}

const claudeSite = "claude.ai:443"

// Review 1: a tunnel opened before the user switches to another route must not outlive the switch,
// or Claude is seen at two exits at once.
func TestV152_SwitchingRouteCutsOldTunnels(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	type fixture struct {
		clash, other       *exitProxy
		node, node2, node3 *exitProxy
	}
	for _, tc := range []struct {
		name  string
		start func(t *testing.T, f fixture) (*RelayServer, int)
		sw    func(r *RelayServer, f fixture)
		from  func(f fixture) *exitProxy
		to    func(f fixture) *exitProxy
		stays bool
	}{
		{
			name:  "local proxy to dedicated IP",
			start: func(t *testing.T, f fixture) (*RelayServer, int) { return localGateway(t, f.clash) },
			sw: func(r *RelayServer, f fixture) {
				r.SetBackendMode(BackendUpstream)
				r.UpdateUpstream(f.node.node())
			},
			from: func(f fixture) *exitProxy { return f.clash },
			to:   func(f fixture) *exitProxy { return f.node },
		},
		{
			name: "dedicated IP to local proxy",
			start: func(t *testing.T, f fixture) (*RelayServer, int) {
				gw, port := localGateway(t, f.clash)
				gw.SetBackendMode(BackendUpstream)
				gw.UpdateUpstream(f.node.node())
				return gw, port
			},
			sw:   func(r *RelayServer, f fixture) { r.SetBackendMode(BackendLocalAuto) },
			from: func(f fixture) *exitProxy { return f.node },
			to:   func(f fixture) *exitProxy { return f.clash },
		},
		{
			name: "another node",
			start: func(t *testing.T, f fixture) (*RelayServer, int) {
				r := NewRelayServer(f.node.node(), nil)
				return r, startTestRelay(t, r)
			},
			sw:   func(r *RelayServer, f fixture) { r.UpdateUpstream(f.node2.node()) },
			from: func(f fixture) *exitProxy { return f.node },
			to:   func(f fixture) *exitProxy { return f.node2 },
		},
		{
			name: "another backup while on the backup",
			start: func(t *testing.T, f fixture) (*RelayServer, int) {
				r := NewRelayServer(f.node.node(), nil, WithBackupUpstream(f.node2.node()))
				r.usingBackup, r.backupSince = true, time.Now()
				return r, startTestRelay(t, r)
			},
			sw:   func(r *RelayServer, f fixture) { r.SetBackupUpstream(f.node3.node()) },
			from: func(f fixture) *exitProxy { return f.node2 },
			to:   func(f fixture) *exitProxy { return f.node3 },
		},
		{
			name: "another backup while on the primary",
			start: func(t *testing.T, f fixture) (*RelayServer, int) {
				r := NewRelayServer(f.node.node(), nil, WithBackupUpstream(f.node2.node()))
				return r, startTestRelay(t, r)
			},
			sw:    func(r *RelayServer, f fixture) { r.SetBackupUpstream(f.node3.node()) },
			from:  func(f fixture) *exitProxy { return f.node },
			to:    func(f fixture) *exitProxy { return f.node },
			stays: true,
		},
		{
			name:  "another local port",
			start: func(t *testing.T, f fixture) (*RelayServer, int) { return localGateway(t, f.clash, f.other) },
			sw:    func(r *RelayServer, f fixture) { r.SetPinManualPort(f.other.port) },
			from:  func(f fixture) *exitProxy { return f.clash },
			to:    func(f fixture) *exitProxy { return f.other },
		},
		{
			name:  "the local port already in use",
			start: func(t *testing.T, f fixture) (*RelayServer, int) { return localGateway(t, f.clash, f.other) },
			sw:    func(r *RelayServer, f fixture) { r.SetPinManualPort(f.clash.port) },
			from:  func(f fixture) *exitProxy { return f.clash },
			to:    func(f fixture) *exitProxy { return f.clash },
			stays: true,
		},
		{
			name: "the same settings again, as the watchdog applies them every 2 s",
			start: func(t *testing.T, f fixture) (*RelayServer, int) {
				r := NewRelayServer(f.node.node(), nil, WithBackupUpstream(f.node2.node()))
				return r, startTestRelay(t, r)
			},
			sw: func(r *RelayServer, f fixture) {
				r.SetBackendMode(BackendUpstream)
				r.UpdateUpstream(f.node.node())
				r.SetBackupUpstream(f.node2.node())
				r.SetPinManualPort(0)
			},
			from:  func(f fixture) *exitProxy { return f.node },
			to:    func(f fixture) *exitProxy { return f.node },
			stays: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := fixture{
				clash: startExitProxy(t, "clash"),
				other: startExitProxy(t, "other-client"),
				node:  startExitProxy(t, "node"),
				node2: startExitProxy(t, "node-2"),
				node3: startExitProxy(t, "node-3"),
			}
			r, port := tc.start(t, f)
			old := openTestTunnel(t, port, claudeSite)
			if got := old.exit(); got != tc.from(f).name {
				t.Fatalf("before the switch Claude goes through %q, want %q", got, tc.from(f).name)
			}
			tc.sw(r, f)
			want := ""
			if tc.stays {
				want = tc.from(f).name
			}
			if got := old.exit(); got != want {
				t.Fatalf("the old tunnel answers %q after the switch, want %q (\"\" is closed)", got, want)
			}
			if got := exitOf(t, port, claudeSite); got != tc.to(f).name {
				t.Fatalf("after the switch Claude goes through %q, want %q", got, tc.to(f).name)
			}
		})
	}
}

// Review 1: a dial under way during the switch ends up on the old route. It must be refused, not
// become the one tunnel the cut missed.
func TestV152_DialUnderWayDuringSwitchIsRefused(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	oldNode, newNode := startExitProxy(t, "old-node"), startExitProxy(t, "new-node")
	r := NewRelayServer(oldNode.node(), nil)
	dialing, release := make(chan struct{}), make(chan struct{})
	r.dialDirectFn = func(ctx context.Context, addr string) (net.Conn, error) {
		if addr == fmt.Sprintf("127.0.0.1:%d", oldNode.port) {
			dialing <- struct{}{}
			<-release
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	port := startTestRelay(t, r)
	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", port))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}

	tunnel := make(chan string, 1)
	go func() { tunnel <- exitOf(t, port, claudeSite) }()
	<-dialing
	plain := make(chan int, 1)
	go func() {
		resp, err := client.Get("http://claude.ai/")
		if err != nil {
			plain <- 0
			return
		}
		_ = resp.Body.Close()
		plain <- resp.StatusCode
	}()
	<-dialing

	r.UpdateUpstream(newNode.node())
	close(release)

	if got := <-tunnel; got != "" {
		t.Fatalf("a CONNECT dialed before the switch goes on through %q", got)
	}
	if code := <-plain; code != http.StatusBadGateway {
		t.Fatalf("a plain request dialed before the switch got %d, want %d", code, http.StatusBadGateway)
	}
	if n := r.ActiveTunnelCount(); n != 0 {
		t.Fatalf("%d connections left on the old route", n)
	}
	if got := exitOf(t, port, claudeSite); got != newNode.name {
		t.Fatalf("after the switch Claude goes through %q, want %q", got, newNode.name)
	}
}

// The relay's own cut must not look like a route that answers nothing.
func TestV152_CutTunnelsDoNotBlameTheRoute(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	clash := startExitProxy(t, "clash")
	clash.set("claude.ai", proxyOpens)
	gw, port := localGateway(t, clash)
	for range 3 {
		tun := openTestTunnel(t, port, claudeSite)
		if _, err := io.WriteString(tun, "a client hello without a line end"); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the relay to pass the bytes on", func() bool { return gw.ActiveTunnelCount() == 2 })
		time.Sleep(20 * time.Millisecond)
		gw.CloseAllTunnels()
		waitFor(t, "the tunnel to end", func() bool { return gw.activeTunnels.Load() == 0 })
	}
	if n := gw.HealthSnapshot().ZeroByteTunnels; n != 0 {
		t.Fatalf("ZeroByteTunnels = %d after the relay cut 3 tunnels itself, want 0", n)
	}
	if gw.isLocalProxyBackedOff(fmt.Sprintf("127.0.0.1:%d", clash.port)) {
		t.Fatal("the local proxy was given up for tunnels the relay cut itself")
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// dialBudget is how long to wait for a proxy that gives answer: short if there will be none, and
// else long enough for any machine.
func dialBudget(answer int) time.Duration {
	if answer == proxySilent {
		return 200 * time.Millisecond
	}
	return 10 * time.Second
}

// Review 2: with two proxy clients open, a site that cannot be reached must not move Claude from
// one to the other, which is another exit and maybe another country.
func TestV152_OtherSitesNeverMoveClaudeToAnotherProxy(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	for _, tc := range []struct {
		name   string
		answer int
	}{
		{"refused with 502", http.StatusBadGateway},
		{"refused with 403", http.StatusForbidden},
		{"no answer", proxySilent},
		{"hung up on", proxyHangup},
		{"200, then hung up on", proxyDrops},
	} {
		t.Run(tc.name, func(t *testing.T) {
			us, hk := startExitProxy(t, "us"), startExitProxy(t, "hk")
			us.set("dead.example", tc.answer)
			gw, port := localGateway(t, us, hk)
			if got := exitOf(t, port, claudeSite); got != us.name {
				t.Fatalf("Claude goes through %q, want the system proxy %q", got, us.name)
			}
			for range 4 {
				ctx, cancel := context.WithTimeout(context.Background(), dialBudget(tc.answer))
				c, err := gw.DialUpstream(ctx, "tcp", "dead.example:443")
				if err == nil {
					_, _ = io.WriteString(c, "a request to a dead site\n")
					_, _ = io.ReadAll(c)
					_ = c.Close()
				}
				cancel()
			}
			for range 3 {
				if got := exitOf(t, port, claudeSite); got != us.name {
					t.Fatalf("a dead site moved Claude to %q", got)
				}
			}
			if n := hk.hits("dead.example") + hk.hits("claude.ai"); n != 0 {
				t.Fatalf("the other proxy got %d requests, want none", n)
			}
			if got := gw.HealthSnapshot().RouteGeneration; got != 1 {
				t.Fatalf("RouteGeneration = %d, want 1: Claude never moved", got)
			}
		})
	}
}

// Review 2: Claude does move on when the proxy itself fails it.
func TestV152_ClaudeMovesOnFromAProxyThatFailsIt(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	for name, answer := range map[string]int{"refused": http.StatusBadGateway, "hung up on": proxyHangup} {
		t.Run(name+" three times in a row", func(t *testing.T) {
			us, hk := startExitProxy(t, "us"), startExitProxy(t, "hk")
			_, port := localGateway(t, us, hk)
			fail := func(times int) {
				t.Helper()
				us.set("claude.ai", answer)
				for i := range times {
					if tun := openTestTunnel(t, port, claudeSite); tun.code != http.StatusBadGateway {
						t.Fatalf("time %d: CONNECT answered %d, want %d and no other exit yet", i+1, tun.code, http.StatusBadGateway)
					}
				}
			}
			fail(2)
			us.set("claude.ai", proxyOpens)
			if got := exitOf(t, port, claudeSite); got != us.name { // starts the count over
				t.Fatalf("Claude goes through %q, want %q", got, us.name)
			}
			fail(2)
			if got := exitOf(t, port, claudeSite); got != hk.name {
				t.Fatalf("after 3 times in a row Claude goes through %q, want %q", got, hk.name)
			}
		})
	}
	t.Run("no answer", func(t *testing.T) {
		us, hk := startExitProxy(t, "us"), startExitProxy(t, "hk")
		us.set("claude.ai", proxySilent)
		gw, port := localGateway(t, us, hk)
		ctx, cancel := context.WithTimeout(context.Background(), dialBudget(proxySilent))
		defer cancel()
		if _, err := gw.DialUpstream(ctx, "tcp", claudeSite); err == nil {
			t.Fatal("a proxy that never answers opened a tunnel")
		}
		if got := exitOf(t, port, claudeSite); got != hk.name {
			t.Fatalf("Claude goes through %q, want %q", got, hk.name)
		}
	})
	t.Run("the proxy was quit", func(t *testing.T) {
		us, hk := startExitProxy(t, "us"), startExitProxy(t, "hk")
		_, port := localGateway(t, us, hk)
		if got := exitOf(t, port, "other.example:443"); got != us.name {
			t.Fatalf("goes through %q, want %q", got, us.name)
		}
		_ = us.ln.Close()
		// Any site notices that, not only Claude's own.
		if got := exitOf(t, port, "other.example:443"); got != hk.name {
			t.Fatalf("goes through %q, want %q", got, hk.name)
		}
	})
}

// Review 2: a site that cannot be reached must not switch Claude to the backup node, and only
// Claude getting through switches it back.
func TestV152_OtherSitesNeverSwitchNode(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	for _, tc := range []struct {
		name      string
		answer    int
		wantFails bool // counts as a dial failure for the watchdog
	}{
		{"refused", http.StatusBadGateway, false},
		{"no answer", proxySilent, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			primary, backup := startExitProxy(t, "primary"), startExitProxy(t, "backup")
			primary.set("dead.example", tc.answer)
			r := NewRelayServer(primary.node(), nil, WithBackupUpstream(backup.node()))
			r.primaryRetryInterval = 50 * time.Millisecond
			port := startTestRelay(t, r)
			dial := func(target string, answer int) error {
				ctx, cancel := context.WithTimeout(context.Background(), dialBudget(answer))
				defer cancel()
				c, err := r.DialUpstream(ctx, "tcp", target)
				if err == nil {
					_ = c.Close()
				}
				return err
			}

			for range 2 * defaultPrimaryFailoverThreshold {
				if err := dial("dead.example:443", tc.answer); err == nil {
					t.Fatal("the dead site was reached")
				}
			}
			if got := exitOf(t, port, claudeSite); got != primary.name || r.UsingBackup() {
				t.Fatalf("a dead site moved Claude to %q", got)
			}
			for range 2 {
				_ = dial("dead.example:443", tc.answer)
			}
			if snap := r.HealthSnapshot(); (snap.ConsecDialFails > 0) != tc.wantFails || snap.LastDialErr == "" {
				t.Fatalf("health after a dead site: %d failures, last error %q", snap.ConsecDialFails, snap.LastDialErr)
			}

			// Claude itself failing does switch, on the third time, whatever gets through between.
			primary.set("claude.ai", tc.answer)
			for i := range defaultPrimaryFailoverThreshold {
				if r.UsingBackup() {
					t.Fatalf("switched after %d failures, want %d", i, defaultPrimaryFailoverThreshold)
				}
				_ = dial(claudeSite, tc.answer)
				if err := dial("fine.example:443", proxyOpens); err != nil {
					t.Fatal(err)
				}
			}
			if got := exitOf(t, port, claudeSite); got != backup.name || !r.UsingBackup() {
				t.Fatalf("Claude goes through %q after the primary failed it, want %q", got, backup.name)
			}

			// The primary is tried again after a while, but not by a site that says nothing about it.
			primary.set("claude.ai", proxyOpens)
			waitFor(t, "the primary to be due again", func() bool {
				r.mu.RLock()
				defer r.mu.RUnlock()
				return time.Since(r.backupSince) >= r.primaryRetryInterval
			})
			if got := exitOf(t, port, "fine.example:443"); got != backup.name || !r.UsingBackup() {
				t.Fatalf("another site goes through %q, want %q as Claude does", got, backup.name)
			}
			if got := exitOf(t, port, claudeSite); got != primary.name || r.UsingBackup() {
				t.Fatalf("Claude goes through %q once the primary is back, want %q", got, primary.name)
			}
		})
	}
}

// Review 2: a node reached through the local proxy that says it cannot reach a site is up, and so
// is the way to it. The relay must neither go around the local proxy nor give it a rest.
func TestV152_NodesAnswerIsFinalOnEveryRoute(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	origPorts := CommonProxyPorts
	CommonProxyPorts = nil
	InvalidateProxyProtocolCache()
	t.Cleanup(func() {
		CommonProxyPorts = origPorts
		InvalidateProxyProtocolCache()
	})
	node := startExitProxy(t, "node")
	node.set("dead.example", http.StatusBadGateway)
	local := startFakeMixedPort(t, fmt.Sprintf("127.0.0.1:%d", node.port), "forward")

	for _, proto := range []string{UpstreamProtoHTTP, UpstreamProtoAuto} {
		t.Run(proto, func(t *testing.T) {
			var direct atomic.Int32
			r := NewRelayServer(UpstreamConfig{Protocol: proto, Host: "node.example", Port: 10002, DialMode: DialAuto},
				func() int { return local.port })
			r.dialDirectFn = func(ctx context.Context, _ string) (net.Conn, error) {
				direct.Add(1)
				return (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", node.port))
			}
			port := startTestRelay(t, r)
			if got := exitOf(t, port, claudeSite); got != node.name {
				t.Fatalf("Claude goes through %q, want %q", got, node.name)
			}
			before := node.hits("dead.example")
			for range 3 {
				if tun := openTestTunnel(t, port, "dead.example:443"); tun.code != http.StatusBadGateway {
					t.Fatalf("CONNECT to a dead site answered %d", tun.code)
				}
			}
			if n := node.hits("dead.example") - before; n != 3 {
				t.Fatalf("the node was asked %d times for 3 requests", n)
			}
			if direct.Load() != 0 || r.isChainBackedOff(false) {
				t.Fatalf("a dead site cost the way through the local proxy: %d direct dials, backed off %v",
					direct.Load(), r.isChainBackedOff(false))
			}
			if got := exitOf(t, port, claudeSite); got != node.name || r.LastChainPort() != local.port {
				t.Fatalf("Claude goes through %q by port %d, want %q by the local proxy %d", got, r.LastChainPort(), node.name, local.port)
			}
		})
	}
}

func TestV152_ClaudeCoreHosts(t *testing.T) {
	for _, host := range []string{"claude.ai", "claude.ai:443", "API.Anthropic.com.:443", "https://claude.com/x", "platform.claude.com", "console.anthropic.com"} {
		if !isClaudeCoreHost(host) {
			t.Errorf("isClaudeCoreHost(%q) = false", host)
		}
	}
	for _, host := range []string{"", "statsig.anthropic.com", "notclaude.ai", "claude.ai.evil.example", "sentry.io", "1.1.1.1", "[::1]:443"} {
		if isClaudeCoreHost(host) {
			t.Errorf("isClaudeCoreHost(%q) = true", host)
		}
	}
}

// Review 6: a trace that beats the lookups of the exit IP tells the country only, and a node in New
// York got the time of Los Angeles.
func TestV152_ExitTimezoneIsNotTheCountrysDefault(t *testing.T) {
	const lookedUp = `{"success":true,"ip":"198.51.100.77","country_code":%q,"timezone":{"id":%q},"connection":{"asn":7018,"org":"AT&T"}}`
	for _, tc := range []struct {
		name     string
		trace    string
		lookup   string // "" never comes
		lookupIn time.Duration
		wantTZ   string
		wantOrg  bool // the answer is the lookup's
		waits    bool // until the grace is over
	}{
		{
			name:   "the lookup comes a little later",
			trace:  "ip=198.51.100.77\nloc=US\ncolo=EWR\n",
			lookup: fmt.Sprintf(lookedUp, "US", "America/Chicago"), lookupIn: 150 * time.Millisecond,
			wantTZ: "America/Chicago", wantOrg: true,
		},
		{
			name:   "no lookup, but the data center is in New York",
			trace:  "ip=198.51.100.77\nloc=US\ncolo=EWR\n",
			wantTZ: "America/New_York", waits: true,
		},
		{
			name:   "no lookup and an unknown data center",
			trace:  "ip=198.51.100.77\nloc=US\ncolo=XXX\n",
			wantTZ: "America/Los_Angeles", waits: true,
		},
		{
			name:   "the lookup went out by another country",
			trace:  "ip=198.51.100.77\nloc=US\ncolo=DFW\n",
			lookup: fmt.Sprintf(lookedUp, "JP", "Asia/Tokyo"), lookupIn: 150 * time.Millisecond,
			wantTZ: "America/Chicago",
		},
		{
			name:   "a country with one timezone is not worth waiting for",
			trace:  "ip=198.51.100.77\nloc=IT\ncolo=MXP\n",
			wantTZ: "Europe/Rome",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetProbeCacheForTest()
			t.Cleanup(resetProbeCacheForTest)
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Host {
				case "trace.test":
					_, _ = io.WriteString(w, tc.trace)
				case "lookup.test":
					if tc.lookup == "" {
						<-r.Context().Done()
						return
					}
					time.Sleep(tc.lookupIn)
					_, _ = io.WriteString(w, tc.lookup)
				}
			}))
			defer proxy.Close()
			origInfo, origWho, origTraces, origStagger, origGrace := probeIPInfoURL, probeIPWhoURL, probeTraceURLs, probeStaggerDelay, probeTimezoneGrace
			probeIPInfoURL, probeIPWhoURL, probeTraceURLs = "", "http://lookup.test/", []string{"http://trace.test/"}
			const grace = time.Second
			probeStaggerDelay, probeTimezoneGrace = 20*time.Millisecond, grace
			t.Cleanup(func() {
				probeIPInfoURL, probeIPWhoURL, probeTraceURLs, probeStaggerDelay, probeTimezoneGrace = origInfo, origWho, origTraces, origStagger, origGrace
			})

			started := time.Now()
			info := ProbeExitViaDirectHTTPProxy(context.Background(), proxy.Listener.Addr().(*net.TCPAddr).Port, false)
			took := time.Since(started)
			if !info.Reachable || info.Timezone != tc.wantTZ || (info.Org != "") != tc.wantOrg {
				t.Fatalf("exit %+v, want timezone %s", info, tc.wantTZ)
			}
			if (took >= grace) != tc.waits {
				t.Fatalf("took %v; waited for a lookup until the %v were over: want %v", took, grace, tc.waits)
			}
		})
	}
}

func TestV152_TimezoneTables(t *testing.T) {
	for cc, tz := range CountryDefaultTimezones {
		if _, err := time.LoadLocation(tz); err != nil {
			t.Errorf("%s: %v", cc, err)
		}
	}
	for cc, zones := range coloTimezones {
		seen := make(map[string]string)
		for tz, colos := range zones {
			if _, err := time.LoadLocation(tz); err != nil {
				t.Errorf("%s: %v", cc, err)
			}
			for _, colo := range strings.Fields(colos) {
				if len(colo) != 3 || seen[colo] != "" {
					t.Errorf("%s: %q is listed for %s and %s", cc, colo, seen[colo], tz)
				}
				seen[colo] = tz
			}
		}
		if _, ok := zones[DefaultTimezoneForCountry(cc)]; !ok {
			t.Errorf("%s: the default %s is not one of its timezones", cc, DefaultTimezoneForCountry(cc))
		}
	}
	if tz, sure := GuessExitTimezone("jp", ""); tz != "Asia/Tokyo" || !sure {
		t.Errorf("Japan: %s, sure %v", tz, sure)
	}
	if tz, sure := GuessExitTimezone("CA", "sea"); tz != "America/Vancouver" || sure {
		t.Errorf("Canada by Seattle: %s, sure %v", tz, sure)
	}
}

// Review 7: an IP the risk service says is no home connection was graded a home one, as its network
// is no data center either.
func TestV152_OnlyHomeIPsAreGradedHome(t *testing.T) {
	yes, no, trust := true, false, 90
	exit := ExitInfo{Reachable: true, RawIP: "198.51.100.77", CountryCode: "US", Timezone: "America/New_York", Org: "AS64500 Example Industries Inc", NodeType: "isp", NodeLabel: "ISP 住宅"}
	for _, tc := range []struct {
		name        string
		residential *bool
		datacenter  *bool
		companyType string
		broadcast   *bool
		wantGrade   string
		wantDetail  string
		wantLabel   string
	}{
		{"home", &yes, &no, "isp", nil, PurityGradeNative, "家庭住宅 IP", "ISP 住宅"},
		{"home by a company", &yes, &no, "business", nil, PurityGradeNative, "家庭住宅 IP", "ISP 住宅"},
		{"home, announced elsewhere", &yes, &no, "isp", &yes, PurityGradeBroadcast, "广播住宅 IP", "ISP 住宅"},
		{"not said, and an ISP", nil, nil, "isp", nil, PurityGradeNative, "家庭住宅 IP", "ISP 住宅"},
		{"company", &no, &no, "business", nil, PurityGradeStandard, "企业网络 IP，非家庭住宅", "企业网络"},
		{"company, announced elsewhere", &no, &no, "business", &yes, PurityGradeStandard, "企业网络 IP，非家庭住宅", "企业网络"},
		{"school, home not said", nil, nil, "Education", nil, PurityGradeStandard, "教育网络 IP，非家庭住宅", "教育网络"},
		{"ISP, but no home", &no, &no, "isp", nil, PurityGradeStandard, "ISP 网络 IP，非家庭住宅", "ISP 网络"},
		{"data center", &no, &yes, "business", nil, PurityGradeHosting, "数据中心机房 IP", "机房节点"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := scoreFromIPRisk(exit, ipriskPayload{
				CountryCode: "US", IsResidential: tc.residential, IsDatacenter: tc.datacenter, IsBroadcast: tc.broadcast,
				CompanyType: tc.companyType, CompanyName: "Example Industries Inc", TrustScore: &trust,
			}, "", 5)
			if got.Grade != tc.wantGrade || got.Score != trust || got.IsNative != (tc.wantGrade == PurityGradeNative) || !strings.HasPrefix(got.NativeDetail, tc.wantDetail) {
				t.Fatalf("grade %q, score %d, native %v, %q; want %q, %q", got.Grade, got.Score, got.IsNative, got.NativeDetail, tc.wantGrade, tc.wantDetail)
			}
			labelled := exit
			ApplyPurityToExit(&labelled, got)
			if labelled.NodeLabel != tc.wantLabel {
				t.Fatalf("the exit is labelled %q, want %q", labelled.NodeLabel, tc.wantLabel)
			}
		})
	}
}

// A config that cannot be read for a moment must not be taken for one that says protection is off.
func TestV152_UnreadableConfigIsNotTheDefault(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.Upstream = UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "203.0.113.10", Port: 10002, DialMode: DialChain}
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	var cache ConfigCache
	if got, err := cache.Read(); err != nil || !got.Enabled {
		t.Fatalf("enabled %v, %v", got.Enabled, err)
	}

	// A directory in its place exists, but cannot be read as a file.
	saved, err := os.ReadFile(ConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(ConfigPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(ConfigPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	if got, err := cache.Read(); err == nil || !got.Enabled || got.Upstream.Key() != cfg.Upstream.Key() {
		t.Fatalf("unreadable: enabled %v, error %v; want the last config and an error", got.Enabled, err)
	}
	// It is readable again before the reader gives up.
	go func() {
		time.Sleep(60 * time.Millisecond)
		_ = os.Remove(ConfigPath())
		_ = WriteFileAtomic(ConfigPath(), saved, 0o600)
	}()
	waitFor(t, "the config to be read again", func() bool {
		got, err := cache.Read()
		return err == nil && got.Enabled
	})

	if err := os.Remove(ConfigPath()); err != nil {
		t.Fatal(err)
	}
	if got, err := cache.Read(); !os.IsNotExist(err) || got.Enabled {
		t.Fatalf("removed: enabled %v, error %v; want the default config and an error", got.Enabled, err)
	}
}
