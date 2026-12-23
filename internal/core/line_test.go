package core

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// flakyProxy is the proxy of a client whose node comes and goes. It connects all sites to one server.
type flakyProxy struct {
	port  int
	site  string // the address of the server
	asked atomic.Int32

	mu   sync.Mutex
	does string // what it does with a request: see serve
	ways []net.Conn
}

func startFlakyProxy(t *testing.T, site, does string) *flakyProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	p := &flakyProxy{port: ln.Addr().(*net.TCPAddr).Port, site: site, does: does}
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

func (p *flakyProxy) set(does string) {
	p.mu.Lock()
	p.does = does
	p.mu.Unlock()
}

// cut ends all connections to the server.
func (p *flakyProxy) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.ways {
		c.Close()
	}
	p.ways = nil
}

func (p *flakyProxy) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	if b, _ := br.Peek(1); len(b) == 0 || b[0] == 5 { // it does not speak SOCKS
		return
	}
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	if !strings.HasPrefix(req.Host, "127.0.0.1:") { // which is how the gateway finds out what kind of proxy this is
		p.asked.Add(1)
	}
	p.mu.Lock()
	does := p.does
	p.mu.Unlock()
	switch does {
	case "hangs up":
		return
	case "refuses":
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
	if strings.HasSuffix(req.Host, ":80") {
		if _, err := http.ReadRequest(br); err == nil {
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain")
		}
		return
	}
	switch does {
	case "agrees and hangs up":
		return
	case "hangs up on hello":
		_, _ = br.ReadByte()
		return
	case "keeps silent":
		_, _ = io.Copy(io.Discard, br)
		return
	}
	site, err := net.Dial("tcp", p.site)
	if err != nil {
		return
	}
	defer site.Close()
	p.mu.Lock()
	p.ways = append(p.ways, site)
	p.mu.Unlock()
	go func() { _, _ = br.WriteTo(site) }()
	if does == "breaks off the handshake" {
		_, _ = io.CopyN(c, site, 100)
		return
	}
	_, _ = io.Copy(c, site)
}

// lineRig is a program that reaches claude.ai, a server of the test's, through a line, a gateway and
// a flakyProxy.
type lineRig struct {
	t       *testing.T
	proxy   *flakyProxy
	gateway *RelayServer
	line    *Line
	trust   *x509.CertPool
	hasGate atomic.Bool
}

func newLineRig(t *testing.T, does string) *lineRig {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(w, req.Body)
		_, _ = io.WriteString(w, "from the site")
	}))
	server.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	server.StartTLS()
	t.Cleanup(server.Close)

	rig := &lineRig{t: t, proxy: startFlakyProxy(t, server.Listener.Addr().String(), does), trust: x509.NewCertPool()}
	rig.trust.AddCert(server.Certificate())
	rig.gateway = NewLocalGatewayRelay(nil, nil)
	rig.gateway.SetPinManualPort(rig.proxy.port)
	if _, err := rig.gateway.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(rig.gateway.Stop)
	rig.hasGate.Store(true)
	line, err := OpenLine(func() *RelayServer {
		if rig.hasGate.Load() {
			return rig.gateway
		}
		return nil
	}, func() string { return "the PAC file" })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(line.Close)
	rig.line = line
	return rig
}

// open has the program ask the line for claude.ai. That has to be there at once.
func (rig *lineRig) open() net.Conn {
	rig.t.Helper()
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rig.line.Port()))
	if err != nil {
		rig.t.Fatal(err)
	}
	rig.t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c, "CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n")
	answer := make([]byte, len("HTTP/1.1 200 Connection Established\r\n\r\n"))
	if _, err := io.ReadFull(c, answer); err != nil || !strings.HasPrefix(string(answer), "HTTP/1.1 200 ") {
		rig.t.Fatalf("the line answered %q, %v", answer, err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c
}

func (rig *lineRig) tls(c net.Conn) *tls.Conn {
	return tls.Client(c, &tls.Config{RootCAs: rig.trust, ServerName: "example.com"})
}

// talk sends body to the site over c, and checks what comes back.
func (rig *lineRig) talk(c net.Conn, body []byte) {
	rig.t.Helper()
	go func() {
		fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: claude.ai\r\nContent-Length: %d\r\n\r\n", len(body))
		_, _ = c.Write(body)
	}()
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		rig.t.Fatalf("no answer from the site: %v", err)
	}
	defer resp.Body.Close()
	if got, err := io.ReadAll(resp.Body); err != nil || !bytes.Equal(got, append(bytes.Clone(body), "from the site"...)) {
		rig.t.Fatalf("the site answered with %d bytes, %v", len(got), err)
	}
}

// quiet checks that the line says nothing on c for a while, and does not hang up either.
func (rig *lineRig) quiet(c net.Conn) {
	rig.t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
	var timeout net.Error
	if n, err := c.Read(make([]byte, 1)); n > 0 || !errors.As(err, &timeout) || !timeout.Timeout() {
		rig.t.Fatalf("the line did not keep silent: %d bytes, %v", n, err)
	}
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
}

// recorder notes what a program sends.
type recorder struct {
	net.Conn
	sent bytes.Buffer
}

func (r *recorder) Write(b []byte) (int, error) { r.sent.Write(b); return r.Conn.Write(b) }

// However the way to the site fails before the site has said something, the program does not get to
// know, and is through as soon as there is a way.
func TestLineWaitsForAWay(t *testing.T) {
	answerTime := lineAnswerTime
	lineAnswerTime = 300 * time.Millisecond
	t.Cleanup(func() { lineAnswerTime = answerTime })
	for _, does := range []string{"hangs up", "refuses", "agrees and hangs up", "hangs up on hello", "keeps silent"} {
		t.Run(does, func(t *testing.T) {
			rig := newLineRig(t, does)
			c := rig.open()
			hello := rig.tls(&recorder{Conn: c})
			shaken := make(chan error, 1)
			go func() { shaken <- hello.Handshake() }()
			waitFor(t, "the line to try twice", func() bool { return rig.proxy.asked.Load() >= 2 })
			select {
			case err := <-shaken:
				t.Fatalf("the program got to know: %v", err)
			case <-time.After(200 * time.Millisecond):
			}
			if n := rig.line.Tunnels(); n != 1 {
				t.Fatalf("Tunnels() = %d, want 1", n)
			}
			rig.proxy.set("")
			if err := <-shaken; err != nil {
				t.Fatalf("no handshake with the site: %v", err)
			}
			rig.talk(hello, []byte("hello "))
		})
	}
}

func TestLineWaitsForAGateway(t *testing.T) {
	stop := map[string]func(*lineRig){
		"none":    func(rig *lineRig) { rig.hasGate.Store(false) },
		"blocked": func(rig *lineRig) { rig.gateway.SetSoftBlocked(true, "the node is in a restricted region") },
	}
	start := map[string]func(*lineRig){
		"none":    func(rig *lineRig) { rig.hasGate.Store(true) },
		"blocked": func(rig *lineRig) { rig.gateway.SetSoftBlocked(false, "") },
	}
	for name := range stop {
		t.Run(name, func(t *testing.T) {
			rig := newLineRig(t, "")
			stop[name](rig)
			c := rig.tls(rig.open())
			shaken := make(chan error, 1)
			go func() { shaken <- c.Handshake() }()
			select {
			case err := <-shaken:
				t.Fatalf("the program got to know: %v", err)
			case <-time.After(600 * time.Millisecond):
			}
			if n := rig.proxy.asked.Load(); n != 0 {
				t.Fatalf("the line went online %d times", n)
			}
			start[name](rig)
			if err := <-shaken; err != nil {
				t.Fatalf("no handshake with the site: %v", err)
			}
			rig.talk(c, []byte("hello "))
		})
	}
}

// Once the site has said something, nothing can take its place. Until the handshake is done, though,
// macOS would go around the line if that hung up.
func TestLineKeepsSilentInAHandshake(t *testing.T) {
	rig := newLineRig(t, "breaks off the handshake")
	c := rig.open()
	say := &recorder{Conn: c}
	hello := rig.tls(say)
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	var timeout net.Error
	if err := hello.Handshake(); !errors.As(err, &timeout) || !timeout.Timeout() {
		t.Fatalf("the program heard of it: %v", err)
	}
	rig.quiet(c)
	if n := rig.proxy.asked.Load(); n != 1 {
		t.Fatalf("the line went online %d times, want once", n)
	}
	c.Close()
	waitFor(t, "the line to let go", func() bool { return rig.line.Tunnels() == 0 && rig.gateway.ActiveTunnelCount() == 0 })
}

// After the handshake, the end of the connection is news for the program, which opens another one.
func TestLineEndsAConnectionInUse(t *testing.T) {
	for _, how := range []string{"the node goes", "the gateway cuts"} {
		for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			t.Run(fmt.Sprintf("%s, TLS %x", how, version), func(t *testing.T) {
				rig := newLineRig(t, "")
				c := tls.Client(rig.open(), &tls.Config{RootCAs: rig.trust, ServerName: "example.com", MaxVersion: version})
				rig.talk(c, nil)
				if how == "the node goes" {
					rig.proxy.cut()
				} else {
					rig.gateway.CloseAllTunnels()
				}
				start := time.Now()
				if _, err := c.Read(make([]byte, 1)); err == nil {
					t.Fatal("the connection is still there")
				}
				if took := time.Since(start); took > 2*time.Second {
					t.Fatalf("the program heard of it after %v", took)
				}
				c.Close()
				waitFor(t, "the line to let go", func() bool { return rig.line.Tunnels() == 0 && rig.gateway.ActiveTunnelCount() == 0 })
				rig.talk(rig.tls(rig.open()), []byte("again "))
			})
		}
	}
}

// A switch to another route goes for what is under way, too.
func TestLineFollowsASwitch(t *testing.T) {
	rig := newLineRig(t, "keeps silent")
	c := rig.tls(rig.open())
	shaken := make(chan error, 1)
	go func() { shaken <- c.Handshake() }()
	waitFor(t, "the line to go online", func() bool { return rig.proxy.asked.Load() == 1 && rig.gateway.ActiveTunnelCount() == 1 })
	rig.proxy.set("")
	rig.gateway.CloseAllTunnels()
	if err := <-shaken; err != nil {
		t.Fatalf("no handshake with the site: %v", err)
	}
	rig.talk(c, []byte("hello "))
}

func TestLineCarriesMuch(t *testing.T) {
	rig := newLineRig(t, "")
	var wg sync.WaitGroup
	for range 8 {
		body := make([]byte, 3<<20)
		for i := range body {
			body[i] = byte(rand.Uint32())
		}
		wg.Go(func() { rig.talk(rig.tls(rig.open()), body) })
	}
	wg.Wait()
}

func TestLineIsForClaudeAlone(t *testing.T) {
	rig := newLineRig(t, "")
	proxy, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", rig.line.Port()))
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	if _, err := client.Get("https://www.example.com/"); err == nil || !strings.Contains(err.Error(), "Forbidden") {
		t.Errorf("another site: %v", err)
	}
	for site, want := range map[string]int{"http://claude.ai/": 200, "http://www.example.com/": 503} {
		resp, err := client.Get(site)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %s, want %d", site, resp.Status, want)
		}
	}
	for host, want := range map[string]bool{
		"claude.ai": true, "claude.ai:443": true, "CLAUDE.AI.": true, "api.anthropic.com:443": true, "a.b.claudeusercontent.com": true,
		"notclaude.ai": false, "claude.ai.example.com": false, "ai": false, "": false, "[::1]:443": false,
	} {
		if got := isLineSite(host); got != want {
			t.Errorf("isLineSite(%q) = %v", host, got)
		}
	}
}

func TestLineServesTheScript(t *testing.T) {
	rig := newLineRig(t, "")
	for path, want := range map[string]int{LineScriptPath: 200, LineScriptPath + "?1f2e": 200, "/": 404} {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", rig.line.Port(), path))
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want || want == 200 && (string(body) != "the PAC file" || resp.Header.Get("Content-Type") != "application/x-ns-proxy-autoconfig") {
			t.Errorf("%s: %s, %s, %q", path, resp.Status, resp.Header.Get("Content-Type"), body)
		}
	}
	// macOS first tries TLS with an http address. It asks again at once if it hears that this is none.
	c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rig.line.Port()))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if err := tls.Client(c, &tls.Config{ServerName: "127.0.0.1"}).Handshake(); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("a TLS handshake with the line: %v", err)
	}
}

func TestLineCloses(t *testing.T) {
	rig := newLineRig(t, "refuses")
	waiting := rig.open()
	_, _ = waiting.Write([]byte{tlsHandshake, 3, 1})
	rig.line.Close()
	rig.line.Close()
	if _, err := waiting.Read(make([]byte, 1)); err == nil {
		t.Error("the connection is still there")
	}
	if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", rig.line.Port())); err == nil {
		c.Close()
		t.Error("the port is still open")
	}
	waitFor(t, "the line to let go", func() bool { return rig.line.Tunnels() == 0 })
}

// The port stays the same, so that macOS finds the PAC file again after a restart of Furci.
func TestLineKeepsItsPort(t *testing.T) {
	open := func() *Line {
		l, err := OpenLine(func() *RelayServer { return nil }, func() string { return "" })
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	first := open()
	second := open()
	defer second.Close()
	if first.Port() == second.Port() || !IsGuardRelayPort(first.Port()) || !IsGuardRelayPort(second.Port()) {
		t.Fatalf("ports %d and %d", first.Port(), second.Port())
	}
	first.Close()
	again := open()
	defer again.Close()
	if again.Port() != first.Port() {
		t.Errorf("port %d, and %d after a restart", first.Port(), again.Port())
	}
}

func TestTLSRecords(t *testing.T) {
	record := func(kind byte, n int) []byte {
		return append([]byte{kind, 3, 3, byte(n >> 8), byte(n)}, bytes.Repeat([]byte{tlsData}, n)...)
	}
	handshake := bytes.Join([][]byte{record(tlsHandshake, 600), record(20, 1), record(tlsHandshake, 0)}, nil)
	for _, piece := range []int{1, 2, 3, 7, 600, 10000} {
		var r tlsRecords
		feed := func(b []byte) (data bool) {
			for len(b) > 0 {
				n := min(piece, len(b))
				data = r.next(b[:n]) || data
				b = b[n:]
			}
			return data
		}
		if feed(handshake) || !r.isTLS() {
			t.Errorf("pieces of %d: data in a handshake", piece)
		}
		if !feed(record(tlsData, 30)) {
			t.Errorf("pieces of %d: missed the data", piece)
		}
	}
	var r tlsRecords
	if r.next([]byte("GET / HTTP/1.1")); r.isTLS() {
		t.Error("took a request for TLS")
	}
}
