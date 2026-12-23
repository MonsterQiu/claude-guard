package core

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// The line is a second port of the gateway, for programs that take their proxy from a PAC file, as
// Claude Duet does with that of macOS. macOS gives a proxy from there no second chance: whatever goes
// wrong before the TLS handshake with the site is done, it goes on without the proxy, at once and
// without a word, and shows the site the computer's own address. That was tried out on macOS 15 and 26
// with a proxy that is closed, one that refuses, one that hangs up before or after it has agreed, and
// one that breaks off the handshake. Only for a proxy that keeps silent does it wait.
//
// So the line never fails a program. It goes on trying to reach the site until it does, or until the
// program gives up.

// LineScriptPath is where the line serves the PAC file.
const LineScriptPath = "/furci.pac"

const (
	lineHelloLimit = 64 << 10

	// between two attempts
	lineShortestGap = 250 * time.Millisecond
	lineLongestGap  = 3 * time.Second
)

var lineAnswerTime = 10 * time.Second // for the site to say something

// lineSites are the sites, with their subdomains, that the line is for. All of them are Claude's own,
// so that the PAC file leaves alone what other programs do.
var lineSites = []string{
	"claude.ai",
	"claude.com",
	"claude.app",
	"clau.de",
	"anthropic.com",
	"claudeusercontent.com",
	"claudemcpcontent.com",
	"claudemcpclient.com",
}

// LineSites returns the domains that the line is for. That includes their subdomains.
func LineSites() []string { return slices.Clone(lineSites) }

// Line is the port of the line. It outlives a change of the gateway: until there is another one, it has
// the programs wait.
type Line struct {
	gateway func() *RelayServer // the one of the moment, nil if there is none
	script  func() string       // the PAC file
	port    int
	ln      net.Listener
	srv     *http.Server

	mu      sync.Mutex
	closed  bool
	tunnels map[*lineTunnel]struct{}
}

// OpenLine opens a line to what gateway returns.
func OpenLine(gateway func() *RelayServer, script func() string) (*Line, error) {
	// From the end of the range, so that it is the same port after a restart: gateways start at the
	// beginning.
	var ln net.Listener
	for p := RelayPortEnd; p >= RelayPortStart && ln == nil; p-- {
		ln, _ = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
	}
	if ln == nil {
		var err error
		if ln, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
			return nil, err
		}
	}
	l := &Line{gateway: gateway, script: script, port: ln.Addr().(*net.TCPAddr).Port, ln: ln, tunnels: make(map[*lineTunnel]struct{})}
	l.srv = &http.Server{Handler: http.HandlerFunc(l.serve), ReadHeaderTimeout: 15 * time.Second}
	go func() { _ = l.srv.Serve(ln) }()
	return l, nil
}

// Port returns the port of the line, even once that is closed.
func (l *Line) Port() int { return l.port }

// Tunnels tells how many connections programs have through the line, or wait for.
func (l *Line) Tunnels() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.tunnels)
}

// Close closes the line and all connections through it. macOS sends its programs around it from then on.
func (l *Line) Close() {
	l.mu.Lock()
	l.closed = true
	clients := make([]net.Conn, 0, len(l.tunnels))
	for t := range l.tunnels {
		clients = append(clients, t.client)
	}
	l.mu.Unlock()
	_ = l.ln.Close()
	_ = l.srv.Close()
	for _, c := range clients {
		_ = c.Close()
	}
}

func (l *Line) serve(w http.ResponseWriter, req *http.Request) {
	switch {
	case req.Method == http.MethodConnect:
		l.connect(w, req)
	case req.URL.Host != "": // to http, a refusal is an answer like any other
		if r := l.gateway(); r != nil && isLineSite(req.URL.Host) {
			r.handlePlainHTTP(w, req)
			return
		}
		http.Error(w, "Furci: not available", http.StatusServiceUnavailable)
	case req.URL.Path == LineScriptPath && req.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, l.script())
	default:
		http.NotFound(w, req)
	}
}

func isLineSite(host string) bool {
	h := bareHost(host)
	return slices.ContainsFunc(lineSites, func(site string) bool { return h == site || strings.HasSuffix(h, "."+site) })
}

func (l *Line) connect(w http.ResponseWriter, req *http.Request) {
	if !isLineSite(req.Host) { // the PAC file sends nobody here for that
		http.Error(w, "Furci: this port is for Claude's sites", http.StatusForbidden)
		return
	}
	target := req.Host
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "443")
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	early := make([]byte, buffered.Reader.Buffered())
	_, _ = io.ReadFull(buffered, early)

	t := &lineTunnel{gateway: l.gateway, client: client, target: target, spoke: make(chan struct{}), safe: make(chan struct{})}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return
	}
	l.tunnels[t] = struct{}{}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		delete(l.tunnels, t)
		l.mu.Unlock()
	}()
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err == nil {
		t.carry(early)
	}
}

// siteConn is a connection to a site that gateway keeps track of.
type siteConn struct {
	net.Conn
	gateway *RelayServer
}

func (s *siteConn) Close() error {
	err := s.Conn.Close()
	s.gateway.untrackConn(s.Conn)
	return err
}

// lineTunnel is one connection that a program has through the line.
type lineTunnel struct {
	gateway func() *RelayServer
	client  net.Conn
	target  string
	spoke   chan struct{} // closed once the program has said something
	safe    chan struct{} // closed once the handshake is done: macOS does not go around the line any more if this connection ends

	mu      sync.Mutex
	site    *siteConn  // the connection to the site in use, nil while there is none
	records tlsRecords // of what the program says
	hello   []byte     // what the program has said so far, for the next connection to repeat; nil once the site has said something
	heard   bool       // the site has said something, so that no other connection can take the place of this one
}

// carry carries what the program and the site say until both are done. early is what the program has
// said already.
func (t *lineTunnel) carry(early []byte) {
	ctx, gone := context.WithCancel(context.Background()) // once the program has hung up
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		t.carryOut(early, gone)
	}()
	select {
	case <-t.spoke:
	case <-ctx.Done():
		return
	}
	site, first := t.reach(ctx)
	if site == nil {
		<-ended
		return
	}
	defer t.drop(site)
	if _, err := t.client.Write(first); err == nil {
		_, _ = io.Copy(t.client, site.Conn)
	}
	select {
	case <-t.safe:
		if cw, ok := t.client.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	case <-ended: // the program heard no more from here, and gave up
	}
	<-ended
}

// reach returns a connection to the site, and the first that the site has said there. If one fails
// before that, the next takes its place. It returns nil if the program gives up.
func (t *lineTunnel) reach(ctx context.Context) (site *siteConn, first []byte) {
	buf := make([]byte, 32<<10)
	for wait := lineShortestGap; ; wait = min(2*wait, lineLongestGap) {
		site := t.connect(ctx)
		if site == nil {
			return nil, nil
		}
		_ = site.SetReadDeadline(time.Now().Add(lineAnswerTime))
		if n, _ := site.Read(buf); n > 0 {
			_ = site.SetReadDeadline(time.Time{})
			t.mu.Lock()
			t.heard, t.hello = true, nil
			t.mu.Unlock()
			return site, buf[:n]
		}
		t.drop(site)
		t.mu.Lock()
		repeatable := t.records.isTLS() && len(t.hello) <= lineHelloLimit
		t.mu.Unlock()
		if !repeatable {
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return nil, nil
		case <-time.After(wait):
		}
	}
}

// connect returns a connection to the site on which what the program has said so far is repeated. It
// tries until there is one, or returns nil once ctx is done.
func (t *lineTunnel) connect(ctx context.Context) *siteConn {
	for wait := lineShortestGap; ; {
		if r := t.gateway(); r == nil || r.refusesTunnels() {
			wait = lineShortestGap
		} else {
			if site, err := t.dial(ctx, r); err == nil {
				if t.use(site) && ctx.Err() == nil {
					return site
				}
				t.drop(site)
			}
			wait = min(2*wait, lineLongestGap)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
	}
}

func (t *lineTunnel) dial(ctx context.Context, r *RelayServer) (*siteConn, error) {
	epoch := r.tunnelEpoch.Load()
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	conn, err := r.dialTarget(ctx, t.target, true)
	if err != nil {
		return nil, err
	}
	conn = r.activeMeter().WrapConn(conn)
	if err := r.trackTunnel(epoch, conn); err != nil {
		return nil, err
	}
	return &siteConn{Conn: conn, gateway: r}, nil
}

// use makes site the connection in use, and repeats there what the program has said so far.
func (t *lineTunnel) use(site *siteConn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.site = site
	_ = site.SetWriteDeadline(time.Now().Add(lineAnswerTime))
	_, err := site.Write(t.hello)
	_ = site.SetWriteDeadline(time.Time{})
	return err == nil
}

func (t *lineTunnel) drop(site *siteConn) {
	_ = site.Close() // first, as say may be stuck in it
	t.mu.Lock()
	t.site = nil
	t.mu.Unlock()
}

// carryOut carries what the program says to the site. It calls gone once the program has hung up, and
// may do so any time after that.
func (t *lineTunnel) carryOut(early []byte, gone func()) {
	defer gone()
	buf := make([]byte, 32<<10)
	safe := false
	n, err := copy(buf, early), error(nil)
	for !safe && err == nil {
		if n > 0 {
			safe = t.say(buf[:n])
		}
		if !safe {
			n, err = t.client.Read(buf)
		}
	}
	if !safe {
		gone()
	}
	t.mu.Lock()
	site := t.site
	t.mu.Unlock()
	switch {
	case site == nil:
	case safe:
		_, _ = io.Copy(site.Conn, t.client)
		if cw, ok := site.Conn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	default:
		_ = site.Close()
	}
}

// say passes on what the program says, and reports whether the handshake is done.
func (t *lineTunnel) say(b []byte) (safe bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if !t.records.begun {
		close(t.spoke)
	}
	data := t.records.next(b)
	if !t.heard {
		if len(t.hello) <= lineHelloLimit { // nobody says hello at greater length
			t.hello = append(t.hello, b...)
		}
	} else if data || !t.records.isTLS() { // a program sends no data before it trusts the site
		safe = true
		close(t.safe)
	}
	if t.site != nil {
		_, _ = t.site.Write(b) // if this fails, so does reading from it
	}
	return safe
}

// tlsRecords finds its way through the records of a TLS connection, in one direction.
type tlsRecords struct {
	head  [5]byte // of the current record
	n     int     // how much of head is here
	left  int     // how much of the record is still to come
	first byte    // the kind of the first record
	begun bool
}

const (
	tlsHandshake = 22
	tlsData      = 23 // also what is encrypted of a handshake, at the end of it
)

func (r *tlsRecords) isTLS() bool { return !r.begun || r.first == tlsHandshake }

// next goes on through b, and reports whether a record with data begins there.
func (r *tlsRecords) next(b []byte) (data bool) {
	for len(b) > 0 {
		if r.left > 0 {
			n := min(r.left, len(b))
			r.left -= n
			b = b[n:]
			continue
		}
		if !r.begun {
			r.first, r.begun = b[0], true
		}
		n := copy(r.head[r.n:], b)
		r.n += n
		b = b[n:]
		if r.n == len(r.head) {
			data = data || r.head[0] == tlsData
			r.n, r.left = 0, int(r.head[3])<<8|int(r.head[4])
		}
	}
	return data
}
