package core

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync"
	"testing"
	"time"
)

// nodeProxy is a proxy client that picks its node by the site asked for, as Clash does by its rules.
type nodeProxy struct {
	port int

	mu     sync.Mutex
	down   bool
	nodes  map[string]string // the country of the node, by domain; "" where nobody tells
	traces map[string]int    // how often each domain was asked for the exit
}

func startNodeProxy(t *testing.T, nodes map[string]string) *nodeProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &nodeProxy{port: ln.Addr().(*net.TCPAddr).Port, nodes: nodes, traces: make(map[string]int)}
	go http.Serve(ln, http.HandlerFunc(p.serve))
	return p
}

func (p *nodeProxy) serve(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodConnect {
		http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
		return
	}
	site := claudeSiteOf(req.Host)
	p.mu.Lock()
	country, down := p.nodes[site], p.down
	p.mu.Unlock()
	if down || site == "" {
		http.Error(w, "no such site", http.StatusBadGateway)
		return
	}
	conn, rw, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\n\r\n")
	if _, port, _ := net.SplitHostPort(req.Host); port != "80" { // a tunnel of Claude
		_, _ = rw.ReadString('\n')
		fmt.Fprintf(conn, "from %s\n", country)
		return
	}
	if _, err := http.ReadRequest(rw.Reader); err != nil {
		return
	}
	p.mu.Lock()
	p.traces[site]++
	p.mu.Unlock()
	if country == "" {
		_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
		return
	}
	body := "ip=" + map[string]string{"US": "203.0.113.7", "JP": "198.51.100.8", "HK": "192.0.2.9"}[country] + "\nloc=" + country + "\ncolo=XXX\n"
	fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
}

func (p *nodeProxy) move(site, country string) {
	p.mu.Lock()
	p.nodes[site] = country
	p.mu.Unlock()
}

func (p *nodeProxy) setDown(down bool) {
	p.mu.Lock()
	p.down = down
	p.mu.Unlock()
}

func (p *nodeProxy) asked(site string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.traces[site]
}

// startJudgedGateway starts a gateway in front of p that refuses restricted exits, as the app does.
func startJudgedGateway(t *testing.T, p *nodeProxy) (port int) {
	t.Helper()
	scheme, fresh := exitTraceScheme, exitCheckFresh
	exitTraceScheme, exitCheckFresh = "http", 100*time.Millisecond
	t.Cleanup(func() { exitTraceScheme, exitCheckFresh = scheme, fresh })
	gw := NewLocalGatewayRelay(nil, nil, WithExitJudge(func(site string, exit ExitInfo) error {
		if exit.Restricted {
			return errors.New(site + " is reached from " + exit.CountryName)
		}
		return nil
	}))
	gw.SetPinManualPort(p.port)
	port, err := gw.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Stop)
	return port
}

// connectClaude opens a tunnel to host as Claude does, and returns the answer to the CONNECT and
// where the site sees the tunnel come from.
func connectClaude(t *testing.T, gateway int, host string) (code int, from string) {
	t.Helper()
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", gateway))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		return resp.StatusCode, ""
	}
	fmt.Fprintln(conn, "hello")
	line, _ := br.ReadString('\n')
	return resp.StatusCode, line
}

// A proxy client moved to another node, by the user or by itself: Claude went on from there for up
// to 30 seconds, and for good if only Claude's sites had moved, as the check asked for another site.
func TestV160_NewConnectionsWaitForTheExit(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	p := startNodeProxy(t, map[string]string{"claude.ai": "US", "anthropic.com": "US", "claude.com": "US"})
	gateway := startJudgedGateway(t, p)
	expect := func(when, host string, wantCode int, wantFrom string) {
		t.Helper()
		if code, from := connectClaude(t, gateway, host); code != wantCode || from != wantFrom {
			t.Errorf("%s: %s answered %d %q, want %d %q", when, host, code, from, wantCode, wantFrom)
		}
	}
	const refused = http.StatusServiceUnavailable
	later := func() { time.Sleep(150 * time.Millisecond) }

	expect("in the US", "claude.ai", 200, "from US\n")
	expect("in the US", "api.anthropic.com", 200, "from US\n")

	p.move("claude.ai", "HK")
	later()
	expect("claude.ai moved to Hong Kong", "claude.ai", refused, "")
	expect("claude.ai moved to Hong Kong", "api.anthropic.com", 200, "from US\n")

	p.move("claude.ai", "JP")
	p.move("anthropic.com", "HK")
	later()
	expect("claude.ai moved on to Japan", "claude.ai", 200, "from JP\n")
	expect("anthropic.com moved to Hong Kong", "api.anthropic.com", refused, "")

	// Nobody tells: Claude goes on, and is not held up each time.
	p.move("claude.com", "")
	before := p.asked("claude.com")
	for range 3 {
		if code, _ := connectClaude(t, gateway, "platform.claude.com"); code != 200 {
			t.Errorf("without an answer, platform.claude.com answered %d", code)
		}
		later()
	}
	if n := p.asked("claude.com") - before; n != 1 {
		t.Errorf("without an answer, claude.com was asked %d times for 3 connections, want 1", n)
	}
}

// While the proxy client restarts nobody tells, and it may come back on another node. That must not
// count as "does not tell" for a while.
func TestV160_ProxyClientRestartsOnAnotherNode(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	p := startNodeProxy(t, map[string]string{"claude.ai": "US"})
	gateway := startJudgedGateway(t, p)
	p.setDown(true)
	if code, _ := connectClaude(t, gateway, "claude.ai"); code == 200 {
		t.Fatal("connected through a proxy client that is down")
	}
	p.move("claude.ai", "HK")
	p.setDown(false)
	time.Sleep(200 * time.Millisecond)
	if code, from := connectClaude(t, gateway, "claude.ai"); code != http.StatusServiceUnavailable {
		t.Errorf("after the restart, claude.ai answered %d %q", code, from)
	}
}

// Whether Claude is in use shows in what comes back from its sites, but not to Furci's own checks.
func TestV160_ClaudeInUse(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	p := startNodeProxy(t, map[string]string{"claude.ai": "US"})
	gw := NewLocalGatewayRelay(nil, nil)
	gw.SetPinManualPort(p.port)
	port, err := gw.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Stop()
	open := func(header string) {
		t.Helper()
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		fmt.Fprintf(conn, "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n%s\r\nhello\n", header)
		if _, err := io.ReadAll(conn); err != nil {
			t.Fatal(err)
		}
	}
	open(probeHeader + ": " + probeToken + "\r\n")
	if at := gw.HealthSnapshot().LastClaudeRxAt; !at.IsZero() {
		t.Error("a check of Furci's own counts as use of Claude")
	}
	// A spoofed X-Furci-Probe value from another local process must NOT suppress LastClaudeRxAt.
	open(probeHeader + ": 1\r\n")
	if at := gw.HealthSnapshot().LastClaudeRxAt; time.Since(at) > time.Minute {
		t.Errorf("spoofed probe header suppressed Claude activity tracking: LastClaudeRxAt=%v", at)
	}
	open("")
	if at := gw.HealthSnapshot().LastClaudeRxAt; time.Since(at) > time.Minute {
		t.Errorf("Claude was last in use at %v", at)
	}
}

// Claude opens many connections at once, which share one question.
func TestV160_ABurstAsksOnce(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	p := startNodeProxy(t, map[string]string{"claude.ai": "US"})
	gateway := startJudgedGateway(t, p)
	exitCheckFresh = time.Minute
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if code, _ := connectClaude(t, gateway, "claude.ai"); code != 200 {
				t.Errorf("claude.ai answered %d", code)
			}
		})
	}
	wg.Wait()
	if n := p.asked("claude.ai"); n != 1 {
		t.Errorf("claude.ai was asked %d times for the exit, want once", n)
	}
}

// Furci's own checks have to see a restricted exit, not to be kept from it.
func TestV160_OwnChecksGetThrough(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	p := startNodeProxy(t, map[string]string{"claude.ai": "HK"})
	gateway := startJudgedGateway(t, p)
	connect := func(header http.Header) int {
		t.Helper()
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", gateway))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Opaque: "claude.ai:443"}, Host: "claude.ai:443", Header: header}
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}

	// What a check sends to a gateway.
	var ln net.Listener
	for port := RelayPortStart; port <= RelayPortEnd && ln == nil; port++ {
		ln, _ = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	}
	if ln == nil {
		t.Skip("the gateway's ports are all taken")
	}
	defer ln.Close()
	sent := make(chan http.Header, 1)
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		sent <- req.Header
		w.WriteHeader(http.StatusBadGateway)
	}))
	ProbeDomainExitTraceDetailed(t.Context(), ln.Addr().(*net.TCPAddr).Port, ProtoHTTP, "https://claude.ai/cdn-cgi/trace")

	if code := connect(<-sent); code != http.StatusOK {
		t.Errorf("a check of Furci's own was answered %d", code)
	}
	if code := connect(http.Header{}); code != http.StatusServiceUnavailable {
		t.Errorf("a connection of Claude's was answered %d", code)
	}
}
