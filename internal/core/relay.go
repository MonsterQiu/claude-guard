package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// IsGuardRelayPort reports whether port falls inside Furci's dedicated loopback relay range.
func IsGuardRelayPort(port int) bool {
	return port >= RelayPortStart && port <= RelayPortEnd
}

const (
	defaultPrimaryFailoverThreshold = 3
	defaultPrimaryRetryInterval     = 5 * time.Minute

	// How long the relay trusts its last look for a local proxy to tunnel
	// through: finding one asks the OS for its proxy settings (a scutil
	// subprocess on macOS) and dials the common ports, which every
	// connection Claude opens would otherwise repeat. Not finding one is
	// trusted for less, so a proxy app the user just started is soon used.
	chainPortTTL   = 10 * time.Second
	noChainPortTTL = 3 * time.Second

	// DialAuto with a local proxy open has two routes to a node: through the
	// proxy, then direct. Clash / mihomo (FlClash, Clash Verge) answers the
	// tunnel request before it has reached the node, so a route that cannot
	// get there shows up only as a handshake that fails or hangs. The route
	// through the proxy gets this long before the direct route is tried. It
	// runs detached from the caller, so it still finds out whether the route
	// works when the caller gives up first: the exit probes give each request
	// 2.5–3.5 s.
	autoChainAttemptTimeout = 5 * time.Second

	// After the route through the local proxy fails to reach a node, DialAuto
	// tries the direct route first for this long, then the proxy first again.
	autoChainRetryInterval = 5 * time.Minute
)

// The proxy turned the account down: HTTP 407, or a SOCKS5 username/password
// reject (RFC 1929).
var (
	errHTTPProxyAuth   = errors.New("专属 IP 账号或密码认证失败 (407)")
	errSOCKS5ProxyAuth = errors.New("专属 IP SOCKS5 账号或密码验证失败")
)

// RelayOption configures optional policies on RelayServer.
type RelayOption func(*RelayServer)

// WithAllowClaudeOnly restricts relayed traffic to Claude ecosystem and diagnostic hosts.
func WithAllowClaudeOnly(allow bool) RelayOption {
	return func(r *RelayServer) {
		r.allowClaudeOnly = allow
	}
}

// WithBackupUpstream configures a secondary static IP used after >=3 consecutive primary failures.
func WithBackupUpstream(backup UpstreamConfig) RelayOption {
	return func(r *RelayServer) {
		unsealUpstreamInPlace(&backup)
		r.backup = backup
	}
}

// WithTrafficMeter attaches a custom TrafficMeter instance to the RelayServer.
func WithTrafficMeter(meter *TrafficMeter) RelayOption {
	return func(r *RelayServer) {
		if meter != nil {
			r.meter = meter
		}
	}
}

// WithTunActiveFunc lets the relay detect an active OS TUN interface (Shadowrocket / Clash TUN)
// so direct dials in auto-protocol mode negotiate SOCKS5 first even when the gateway resolves
// to a real IP (e.g. always-real-ip), avoiding TUN HTTP-Host sniffing hijacks on CONNECT.
func WithTunActiveFunc(fn func() bool) RelayOption {
	return func(r *RelayServer) {
		r.tunActiveFn = fn
	}
}

// RelayServer runs a zero-system-intrusion loopback HTTP/CONNECT proxy on 127.0.0.1
// that forwards Claude traffic to a configured HTTP/HTTPS/SOCKS5 upstream static IP.
type RelayServer struct {
	mu                       sync.RWMutex
	upstream                 UpstreamConfig
	backup                   UpstreamConfig
	allowClaudeOnly          bool
	meter                    *TrafficMeter
	sysPortFn                func() int
	tunActiveFn              func() bool
	detectedProto            string // direct route (chainPort == 0) cached protocol for primary
	chainDetectedProto       string // chained route (chainPort > 0) cached protocol for primary
	backupDetectedProto      string // direct route (chainPort == 0) cached protocol for backup
	backupChainDetectedProto string // chained route (chainPort > 0) cached protocol for backup
	primaryFailures          int
	usingBackup              bool
	backupSince              time.Time
	primaryRetryInterval     time.Duration
	lastDialErr              error
	lastChainPort            atomic.Int32
	activeTunnels            atomic.Int32 // requests and tunnels in flight; lets tests wait for teardown

	// DialAuto: when the route through the local proxy last failed to reach the
	// primary / backup node; zero once it works again.
	chainFailedAt       time.Time
	backupChainFailedAt time.Time

	lookupIPFn   func(ctx context.Context, host string) ([]net.IPAddr, error)
	dialDirectFn func(ctx context.Context, addr string) (net.Conn, error)

	// Tests shorten these; zero means autoChainAttemptTimeout / autoChainRetryInterval.
	chainAttemptTimeout time.Duration
	chainRetryInterval  time.Duration

	chainMu   sync.Mutex // held while looking, so concurrent dials share one look
	chainPort int
	chainAt   time.Time

	ln   net.Listener
	srv  *http.Server
	port int
}

// NewRelayServer constructs a local loopback relay for the given upstream configuration.
func NewRelayServer(upstream UpstreamConfig, sysPortFn func() int, opts ...RelayOption) *RelayServer {
	unsealUpstreamInPlace(&upstream)
	r := &RelayServer{
		upstream:             upstream,
		meter:                DefaultTrafficMeter(),
		sysPortFn:            sysPortFn,
		primaryRetryInterval: defaultPrimaryRetryInterval,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// Start binds to 127.0.0.1:17890..17899 (falling back to ephemeral 127.0.0.1:0 if all 10 are busy).
func (r *RelayServer) Start() (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.ln != nil && r.port > 0 {
		return r.port, nil
	}

	var ln net.Listener
	var err error
	for p := RelayPortStart; p <= RelayPortEnd; p++ {
		ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			break
		}
	}
	if ln == nil {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return 0, fmt.Errorf("无法绑定本地安全回环端口: %w", err)
		}
	}

	tcpAddr := ln.Addr().(*net.TCPAddr)
	r.ln = ln
	r.port = tcpAddr.Port
	srv := &http.Server{
		Handler:           http.HandlerFunc(r.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}
	r.srv = srv

	// Serve the local server, not r.srv: a Stop right after Start sets r.srv
	// to nil, and the goroutine reading it then would call Serve on nil.
	go func() {
		_ = srv.Serve(ln)
	}()
	return r.port, nil
}

// UpdateUpstream hot-swaps the upstream target without dropping the listener port.
func (r *RelayServer) UpdateUpstream(u UpstreamConfig) {
	unsealUpstreamInPlace(&u)
	r.mu.Lock()
	if r.upstream.Key() != u.Key() {
		r.detectedProto = ""
		r.chainDetectedProto = ""
		r.chainFailedAt = time.Time{}
		r.primaryFailures = 0
		r.usingBackup = false
		r.backupSince = time.Time{}
	}
	r.upstream = u
	r.mu.Unlock()
}

// SetBackupUpstream configures or clears the failover static IP node.
func (r *RelayServer) SetBackupUpstream(u UpstreamConfig) {
	unsealUpstreamInPlace(&u)
	r.mu.Lock()
	if r.backup.Key() != u.Key() {
		r.backupDetectedProto = ""
		r.backupChainDetectedProto = ""
		r.backupChainFailedAt = time.Time{}
	}
	r.backup = u
	if !u.IsValid() {
		r.usingBackup = false
		r.backupSince = time.Time{}
	}
	r.mu.Unlock()
}

// UsingBackup reports whether the relay has failed over to BackupUpstream.
func (r *RelayServer) UsingBackup() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.usingBackup && r.backup.IsValid()
}

// BackupConfigured reports whether a valid BackupUpstream is configured on this relay.
func (r *RelayServer) BackupConfigured() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.backup.IsValid()
}

// SetAllowClaudeOnly toggles strict Claude ecosystem domain filtering (HTTP 403 for non-Claude hosts).
func (r *RelayServer) SetAllowClaudeOnly(allow bool) {
	r.mu.Lock()
	r.allowClaudeOnly = allow
	r.mu.Unlock()
}

// AllowClaudeOnly reports whether non-Claude domains are blocked on this relay.
func (r *RelayServer) AllowClaudeOnly() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.allowClaudeOnly
}

// SetTrafficMeter replaces the TrafficMeter used by this relay.
func (r *RelayServer) SetTrafficMeter(m *TrafficMeter) {
	if m == nil {
		return
	}
	r.mu.Lock()
	r.meter = m
	r.mu.Unlock()
}

// TrafficMeter returns the relay's active TrafficMeter.
func (r *RelayServer) TrafficMeter() *TrafficMeter {
	return r.activeMeter()
}

// TrafficStats returns a snapshot of the relay's TrafficStats.
func (r *RelayServer) TrafficStats() TrafficStats {
	return r.activeMeter().Stats()
}

func (r *RelayServer) activeMeter() *TrafficMeter {
	r.mu.RLock()
	m := r.meter
	r.mu.RUnlock()
	if m == nil {
		return DefaultTrafficMeter()
	}
	return m
}

func (r *RelayServer) Port() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.port
}

func (r *RelayServer) LastChainPort() int {
	return int(r.lastChainPort.Load())
}

// LastDialError returns the most recent upstream dial/handshake error observed by this relay.
func (r *RelayServer) LastDialError() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastDialErr
}

func (r *RelayServer) recordDialResult(err error) {
	r.mu.Lock()
	r.lastDialErr = err
	r.mu.Unlock()
}

func (r *RelayServer) UpstreamKey() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.upstream.Key()
}

func (r *RelayServer) Stop() {
	r.mu.Lock()
	srv := r.srv
	ln := r.ln
	m := r.meter
	r.srv = nil
	r.ln = nil
	r.port = 0
	r.mu.Unlock()

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if m != nil {
		m.Flush()
	}
}

func (r *RelayServer) checkHostAllowed(hostPort string) bool {
	allowOnly := r.AllowClaudeOnly()
	meter := r.activeMeter()
	if allowOnly && !IsClaudeEcosystemHost(hostPort) {
		meter.RecordBlocked()
		return false
	}
	meter.RecordAllowed()
	return true
}

func (r *RelayServer) serveHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodConnect {
		r.handleConnect(w, req)
		return
	}
	r.handlePlainHTTP(w, req)
}

func (r *RelayServer) handleConnect(w http.ResponseWriter, req *http.Request) {
	target := req.Host
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "443")
	}

	if !r.checkHostAllowed(target) {
		http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
		return
	}
	r.activeTunnels.Add(1)
	defer r.activeTunnels.Add(-1)

	ctx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
	upConn, err := r.dialUpstreamTarget(ctx, target)
	cancel()
	if err != nil {
		http.Error(w, "Furci Relay Error: "+err.Error(), http.StatusBadGateway)
		return
	}
	upConn = r.activeMeter().WrapConn(upConn)

	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	clientConn, clientBuf, err := hj.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		_ = clientConn.Close()
		_ = upConn.Close()
		return
	}

	// Flush any pipelined client bytes (e.g. immediate TLS ClientHello)
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		buffered := make([]byte, clientBuf.Reader.Buffered())
		n, _ := clientBuf.Read(buffered)
		if n > 0 {
			_, _ = upConn.Write(buffered[:n])
		}
	}

	spliceBidirectional(clientConn, upConn)
}

func (r *RelayServer) handlePlainHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Host == "" {
		http.Error(w, "Furci Local Relay Ready", http.StatusOK)
		return
	}

	if !r.checkHostAllowed(req.URL.Host) {
		http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
		return
	}
	r.activeTunnels.Add(1)
	defer r.activeTunnels.Add(-1)

	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Connection"} {
		outReq.Header.Del(h)
	}

	meter := r.activeMeter()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			conn, err := r.dialUpstreamTarget(ctx, addr)
			if err != nil {
				return nil, err
			}
			return meter.WrapConn(conn), nil
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "Furci Relay Error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (r *RelayServer) dialUpstreamTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	now := time.Now()

	r.mu.RLock()
	primary := r.upstream
	backup := r.backup
	selfPort := r.port
	usingBackup := r.usingBackup
	backupSince := r.backupSince
	retryInterval := r.primaryRetryInterval
	if retryInterval <= 0 {
		retryInterval = defaultPrimaryRetryInterval
	}
	r.mu.RUnlock()

	if !primary.IsValid() {
		if backup.IsValid() {
			conn, err := r.dialSingleNode(ctx, backup, true, selfPort, targetAddr)
			r.recordDialResult(err)
			return conn, err
		}
		err := fmt.Errorf("专属 IP 未配置")
		r.recordDialResult(err)
		return nil, err
	}

	hasBackup := backup.IsValid()

	// Sticky backup mode: stay on BackupUpstream until the 5-minute primary retry window elapses
	if usingBackup && hasBackup {
		if now.Sub(backupSince) < retryInterval {
			conn, err := r.dialSingleNode(ctx, backup, true, selfPort, targetAddr)
			r.recordDialResult(err)
			return conn, err
		}
		conn, err := r.dialSingleNode(ctx, primary, false, selfPort, targetAddr)
		if err == nil {
			r.mu.Lock()
			r.primaryFailures = 0
			r.usingBackup = false
			r.backupSince = time.Time{}
			r.lastDialErr = nil
			r.mu.Unlock()
			return conn, nil
		}
		r.mu.Lock()
		r.usingBackup = true
		r.backupSince = time.Now()
		r.mu.Unlock()
		bConn, bErr := r.dialSingleNode(ctx, backup, true, selfPort, targetAddr)
		r.recordDialResult(bErr)
		return bConn, bErr
	}

	// Normal mode: 100% sticky to primary static IP
	conn, err := r.dialSingleNode(ctx, primary, false, selfPort, targetAddr)
	if err == nil {
		r.mu.Lock()
		r.primaryFailures = 0
		r.usingBackup = false
		r.lastDialErr = nil
		r.mu.Unlock()
		return conn, nil
	}

	r.mu.Lock()
	r.primaryFailures++
	fails := r.primaryFailures
	shouldFailover := hasBackup && fails >= defaultPrimaryFailoverThreshold
	if shouldFailover {
		r.usingBackup = true
		r.backupSince = time.Now()
	}
	r.mu.Unlock()

	if shouldFailover {
		AppendEvent("warn", "主静态 IP 连续异常，已切换备用节点", backup.MaskedSummary())
		bConn, bErr := r.dialSingleNode(ctx, backup, true, selfPort, targetAddr)
		if bErr == nil {
			r.recordDialResult(nil)
			return bConn, nil
		}
		combErr := fmt.Errorf("主节点与备用节点均连接失败 (主: %v; 备: %v)", err, bErr)
		r.recordDialResult(combErr)
		return nil, combErr
	}
	r.recordDialResult(err)
	return nil, err
}

// DialUpstream connects to addr through the dedicated IP, with the relay's failover and protocol
// detection, but without its Claude-only domain lock: that keeps other apps off the dedicated IP,
// and this is for the guard's own requests (its updates), never handed to other apps. Its
// signature is http.Transport's DialContext; network is always TCP.
func (r *RelayServer) DialUpstream(ctx context.Context, _ string, addr string) (net.Conn, error) {
	return r.dialUpstreamTarget(ctx, addr)
}

// dialSingleNode connects to node u, trying each of its routes in turn (see nodeRoutes).
func (r *RelayServer) dialSingleNode(ctx context.Context, u UpstreamConfig, isBackup bool, selfPort int, targetAddr string) (net.Conn, error) {
	routes, err := r.nodeRoutes(u, isBackup, selfPort)
	if err != nil {
		r.lastChainPort.Store(0)
		return nil, err
	}
	chainPort := 0
	for _, route := range routes {
		chainPort = max(chainPort, route)
	}

	var chainErr, directErr error
	for i, route := range routes {
		if ctx.Err() != nil {
			break
		}
		var conn net.Conn
		var err error
		if route > 0 && i < len(routes)-1 {
			conn, err = r.dialChainFirst(ctx, u, isBackup, route, targetAddr)
		} else {
			conn, err = r.dialNodeVia(ctx, u, isBackup, route, targetAddr)
			if route > 0 && len(routes) > 1 && (err == nil || ctx.Err() == nil) {
				r.noteChainRoute(isBackup, err == nil)
			}
		}
		if err == nil {
			r.lastChainPort.Store(int32(route))
			if ctx.Err() != nil {
				_ = conn.Close()
				return nil, ctx.Err()
			}
			return conn, nil
		}
		if route > 0 {
			chainErr = err
		} else {
			directErr = err
		}
	}

	r.lastChainPort.Store(int32(chainPort))
	switch {
	case chainErr != nil && directErr != nil:
		return nil, fmt.Errorf("借道本地代理 :%d 与直连均无法连接专属 IP（借道：%w；直连：%w）", chainPort, chainErr, directErr)
	case chainErr != nil:
		return nil, chainErr
	case directErr != nil:
		return nil, directErr
	default:
		return nil, ctx.Err()
	}
}

// dialChainFirst tries the route through the local proxy on chainPort while
// the direct route is still to try. The attempt is bounded and detached from
// ctx: if ctx ends first this returns at once, and the attempt carries on in
// the background only to learn whether the route reaches the node.
func (r *RelayServer) dialChainFirst(ctx context.Context, u UpstreamConfig, isBackup bool, chainPort int, targetAddr string) (net.Conn, error) {
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		attemptCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), r.autoChainAttemptTimeout())
		defer cancel()
		conn, err := r.dialNodeVia(attemptCtx, u, isBackup, chainPort, targetAddr)
		r.noteChainRoute(isBackup, err == nil)
		done <- result{conn, err}
	}()
	select {
	case res := <-done:
		return res.conn, res.err
	case <-ctx.Done():
		go func() {
			if res := <-done; res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}
}

// nodeRoutes lists the routes to node u in the order to try them: the port of
// a local proxy to tunnel through, or 0 for direct.
func (r *RelayServer) nodeRoutes(u UpstreamConfig, isBackup bool, selfPort int) ([]int, error) {
	dialMode := strings.ToLower(strings.TrimSpace(u.DialMode))
	if dialMode == "" {
		dialMode = DialAuto
	}

	// Never chain if the upstream itself is already on loopback
	isLoopbackUpstream := u.Host == "127.0.0.1" || strings.EqualFold(u.Host, "localhost") || u.Host == "::1"
	if isLoopbackUpstream || dialMode == DialDirect {
		return []int{0}, nil
	}

	chainPort := r.localChainPort(selfPort)
	if dialMode == DialChain {
		if chainPort <= 0 {
			return nil, fmt.Errorf("未检测到运行中的本地代理软件，无法借道连接专属 IP")
		}
		return []int{chainPort}, nil
	}

	// DialAuto: if a local proxy (e.g. Shadowrocket / Clash / v2rayN) is open, tunnel through it
	// first so overseas static residential IPs connect reliably without fighting TUN, and dial
	// directly when it cannot reach the node. Without a local proxy, dial directly.
	if chainPort <= 0 {
		return []int{0}, nil
	}
	r.mu.RLock()
	failedAt := r.chainFailedAt
	if isBackup {
		failedAt = r.backupChainFailedAt
	}
	r.mu.RUnlock()
	if !failedAt.IsZero() && time.Since(failedAt) < r.autoChainRetryInterval() {
		return []int{0, chainPort}, nil
	}
	return []int{chainPort, 0}, nil
}

// noteChainRoute records whether the route through the local proxy reached the
// node, which sets the order DialAuto tries the routes in.
func (r *RelayServer) noteChainRoute(isBackup, ok bool) {
	var failedAt time.Time
	if !ok {
		failedAt = time.Now()
	}
	r.mu.Lock()
	if isBackup {
		r.backupChainFailedAt = failedAt
	} else {
		r.chainFailedAt = failedAt
	}
	r.mu.Unlock()
}

func (r *RelayServer) autoChainAttemptTimeout() time.Duration {
	if r.chainAttemptTimeout > 0 {
		return r.chainAttemptTimeout
	}
	return autoChainAttemptTimeout
}

func (r *RelayServer) autoChainRetryInterval() time.Duration {
	if r.chainRetryInterval > 0 {
		return r.chainRetryInterval
	}
	return autoChainRetryInterval
}

// dialNodeVia connects to node u over one route: through the local proxy on
// chainPort, or directly when chainPort is 0.
func (r *RelayServer) dialNodeVia(ctx context.Context, u UpstreamConfig, isBackup bool, chainPort int, targetAddr string) (net.Conn, error) {
	proto := strings.ToLower(strings.TrimSpace(u.Protocol))
	if proto == "" || proto == UpstreamProtoAuto {
		cachedProto := r.loadCachedProto(isBackup, chainPort)
		if cachedProto == "" {
			return r.dialAutoNegotiate(ctx, u, isBackup, chainPort, targetAddr)
		}
		carrier, dialErr := r.dialCarrier(ctx, u, chainPort)
		if dialErr != nil {
			return nil, dialErr
		}
		conn, err := handshakeCarrierWithProto(ctx, carrier, u, cachedProto, targetAddr)
		if err == nil {
			return conn, nil
		}
		// Keep auth errors and caller cancellations as-is; otherwise the cached protocol
		// may have broken on this route (e.g. TUN HTTP sniffer enabled after HTTP was cached) —
		// try the alternate protocol once and update the route cache if it succeeds.
		if ctx.Err() != nil || errors.Is(err, errHTTPProxyAuth) || errors.Is(err, errSOCKS5ProxyAuth) {
			return nil, err
		}
		altProto := alternateAutoProto(cachedProto)
		altConn, altErr := r.dialWithProtocol(ctx, u, chainPort, altProto, targetAddr)
		if altErr == nil {
			r.cacheDetectedProto(isBackup, chainPort, altProto)
			return altConn, nil
		}
		return nil, err
	}
	return r.dialWithProtocol(ctx, u, chainPort, proto, targetAddr)
}

func alternateAutoProto(proto string) string {
	if proto == UpstreamProtoSOCKS5 {
		return UpstreamProtoHTTP
	}
	return UpstreamProtoSOCKS5
}

func (r *RelayServer) isTunActive() bool {
	if r.tunActiveFn == nil {
		return false
	}
	return r.tunActiveFn()
}

func (r *RelayServer) loadCachedProto(isBackup bool, chainPort int) string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if isBackup {
		if chainPort > 0 {
			return r.backupChainDetectedProto
		}
		return r.backupDetectedProto
	}
	if chainPort > 0 {
		return r.chainDetectedProto
	}
	return r.detectedProto
}

// isFakeIPAddr reports whether ip falls inside RFC 2544 / Clash & Shadowrocket
// Fake-IP range 198.18.0.0/15 (198.18.0.0 – 198.19.255.255).
func isFakeIPAddr(ip net.IP) bool {
	ip4 := ip.To4()
	return ip4 != nil && ip4[0] == 198 && (ip4[1]&0xfe) == 18
}

func (r *RelayServer) isFakeIPTarget(ctx context.Context, host string, carrier net.Conn) bool {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return isFakeIPAddr(ip)
	}
	if carrier != nil && carrier.RemoteAddr() != nil {
		switch addr := carrier.RemoteAddr().(type) {
		case *net.TCPAddr:
			if isFakeIPAddr(addr.IP) {
				return true
			}
		default:
			if h, _, err := net.SplitHostPort(addr.String()); err == nil {
				if ip := net.ParseIP(h); isFakeIPAddr(ip) {
					return true
				}
			}
		}
	}
	if host == "" || strings.EqualFold(host, "localhost") {
		return false
	}
	lookup := r.lookupIPFn
	if lookup == nil {
		lookup = net.DefaultResolver.LookupIPAddr
	}
	dnsCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	addrs, err := lookup(dnsCtx, host)
	cancel()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if isFakeIPAddr(a.IP) {
			return true
		}
	}
	return false
}

func (r *RelayServer) cacheDetectedProto(isBackup bool, chainPort int, proto string) {
	r.mu.Lock()
	if isBackup {
		if chainPort > 0 {
			r.backupChainDetectedProto = proto
		} else {
			r.backupDetectedProto = proto
		}
	} else {
		if chainPort > 0 {
			r.chainDetectedProto = proto
		} else {
			r.detectedProto = proto
		}
	}
	r.mu.Unlock()
}

func (r *RelayServer) dialAutoNegotiate(ctx context.Context, u UpstreamConfig, isBackup bool, chainPort int, targetAddr string) (net.Conn, error) {
	tryCtx, cancel := context.WithTimeout(ctx, 6500*time.Millisecond)
	carrier, dialErr := r.dialCarrier(tryCtx, u, chainPort)
	if dialErr != nil {
		cancel()
		return nil, dialErr
	}

	// When dialing directly/under TUN (chainPort == 0), Clash/Shadowrocket TUN hijacks
	// plaintext HTTP CONNECT (both on Fake-IP 198.18.0.0/15 and on real-IP targets via
	// HTTP Host sniffing) while letting binary SOCKS5 pass cleanly — so negotiate SOCKS5
	// first whenever Fake-IP or an active OS TUN interface is detected.
	firstProto, secondProto := UpstreamProtoHTTP, UpstreamProtoSOCKS5
	if chainPort == 0 && (r.isFakeIPTarget(tryCtx, u.Host, carrier) || r.isTunActive()) {
		firstProto, secondProto = UpstreamProtoSOCKS5, UpstreamProtoHTTP
	}

	conn, err := handshakeCarrierWithProto(tryCtx, carrier, u, firstProto, targetAddr)
	cancel()
	if err == nil {
		r.cacheDetectedProto(isBackup, chainPort, firstProto)
		return conn, nil
	}
	// Do not fallback if explicit proxy credentials failed (HTTP 407 or SOCKS5 RFC1929 auth reject).
	// Matched by identity, not text: a reset reads "read tcp 127.0.0.1:54072->…", and "407"
	// in a port number must not stop the SOCKS5 attempt.
	if errors.Is(err, errHTTPProxyAuth) || errors.Is(err, errSOCKS5ProxyAuth) {
		return nil, err
	}

	// Fallback to the alternate protocol (also handles Fake-IP / real-IP TUN aborting HTTP CONNECT)
	sConn, sErr := r.dialWithProtocol(ctx, u, chainPort, secondProto, targetAddr)
	if sErr == nil {
		r.cacheDetectedProto(isBackup, chainPort, secondProto)
		return sConn, nil
	}
	return nil, fmt.Errorf("连接专属 IP 失败 (%s: %w; %s: %w)", strings.ToUpper(firstProto), err, strings.ToUpper(secondProto), sErr)
}

func (r *RelayServer) dialWithProtocol(ctx context.Context, u UpstreamConfig, chainPort int, proto, targetAddr string) (net.Conn, error) {
	carrier, err := r.dialCarrier(ctx, u, chainPort)
	if err != nil {
		return nil, err
	}
	return handshakeCarrierWithProto(ctx, carrier, u, proto, targetAddr)
}

func handshakeCarrierWithProto(ctx context.Context, carrier net.Conn, u UpstreamConfig, proto, targetAddr string) (net.Conn, error) {
	if proto == UpstreamProtoHTTPS {
		tlsConn := tls.Client(carrier, &tls.Config{
			ServerName: u.Host,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = carrier.Close()
			return nil, fmt.Errorf("专属代理 TLS 握手失败: %w", err)
		}
		carrier = tlsConn
	}

	switch proto {
	case UpstreamProtoSOCKS5:
		conn, err := handshakeSOCKS5(ctx, carrier, u.Username, u.Password, targetAddr)
		if err != nil {
			_ = carrier.Close()
			return nil, err
		}
		return conn, nil
	default: // http or https
		conn, err := handshakeHTTPConnect(ctx, carrier, u.Username, u.Password, targetAddr)
		if err != nil {
			_ = carrier.Close()
			return nil, err
		}
		return conn, nil
	}
}

func (r *RelayServer) dialDirectTCP(ctx context.Context, addr string) (net.Conn, error) {
	if r.dialDirectFn != nil {
		return r.dialDirectFn(ctx, addr)
	}
	d := net.Dialer{Timeout: 5000 * time.Millisecond}
	return d.DialContext(ctx, "tcp", addr)
}

// dialCarrier opens the TCP connection to node u's gateway: through the local
// proxy on chainPort, or directly when chainPort is 0.
func (r *RelayServer) dialCarrier(ctx context.Context, u UpstreamConfig, chainPort int) (net.Conn, error) {
	upstreamAddr := net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
	if chainPort <= 0 {
		return r.dialDirectTCP(ctx, upstreamAddr)
	}

	chainCtx := ctx
	if !strings.EqualFold(strings.TrimSpace(u.DialMode), DialChain) {
		// DialAuto: the local proxy itself has to take the tunnel promptly.
		var cancel context.CancelFunc
		chainCtx, cancel = context.WithTimeout(ctx, 4500*time.Millisecond)
		defer cancel()
	}
	conn, err := dialViaLocalHTTPProxy(chainCtx, chainPort, upstreamAddr)
	if err != nil {
		if ctx.Err() == nil { // the proxy failed, not the caller giving up
			r.ForgetLocalProxy()
		}
		return nil, err
	}
	return conn, nil
}

// localChainPort returns the local proxy port to tunnel through, or 0 for
// none, looking again only once the last look is older than its TTL.
func (r *RelayServer) localChainPort(selfPort int) int {
	r.chainMu.Lock()
	defer r.chainMu.Unlock()
	ttl := chainPortTTL
	if r.chainPort <= 0 {
		ttl = noChainPortTTL
	}
	if !r.chainAt.IsZero() && time.Since(r.chainAt) < ttl {
		return r.chainPort
	}
	r.chainPort = DetectLocalProxyExcluding(selfPort, r.sysPortFn)
	r.chainAt = time.Now()
	return r.chainPort
}

// FoundLocalProxyPort is the local proxy port the last look for one found, 0
// for none or when no connection has looked yet (as in direct mode).
func (r *RelayServer) FoundLocalProxyPort() int {
	r.chainMu.Lock()
	defer r.chainMu.Unlock()
	return r.chainPort
}

// ForgetLocalProxy makes the next connection look for the local proxy
// again, as after a network change or a failed dial through it.
func (r *RelayServer) ForgetLocalProxy() {
	r.chainMu.Lock()
	r.chainAt = time.Time{}
	r.chainMu.Unlock()
}

// DetectLocalProxyExcluding finds an open local proxy port (OS proxy or CommonProxyPorts) concurrently
// while strictly excluding Furci's own relay port range to guarantee zero self-loop conflict.
func DetectLocalProxyExcluding(excludePort int, sysPortFn func() int) int {
	isExcluded := func(p int) bool {
		return p <= 0 || p > 65535 || p == excludePort || IsGuardRelayPort(p)
	}
	var candidates []int
	if sysPortFn != nil {
		if sp := sysPortFn(); !isExcluded(sp) {
			candidates = append(candidates, sp)
		}
	}
	for _, p := range CommonProxyPorts {
		if !isExcluded(p) {
			candidates = append(candidates, p)
		}
	}
	if p, ok := FirstOpenPort(candidates, 260*time.Millisecond); ok {
		return p
	}
	return 0
}

func dialViaLocalHTTPProxy(ctx context.Context, localPort int, targetAddr string) (net.Conn, error) {
	d := net.Dialer{Timeout: 2500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if err != nil {
		return nil, err
	}
	tunneled, err := handshakeHTTPConnect(ctx, conn, "", "", targetAddr)
	if err == nil {
		return tunneled, nil
	}
	_ = conn.Close()

	// Fallback if the user's local proxy port (e.g. v2rayN 10808) speaks SOCKS5 only
	sConn, sErr := d.DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", localPort))
	if sErr != nil {
		return nil, err
	}
	sTun, sErr := handshakeSOCKS5(ctx, sConn, "", "", targetAddr)
	if sErr != nil {
		_ = sConn.Close()
		return nil, err
	}
	return sTun, nil
}

func handshakeHTTPConnect(ctx context.Context, conn net.Conn, user, pass, targetAddr string) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	var hdr strings.Builder
	fmt.Fprintf(&hdr, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: keep-alive\r\n", targetAddr, targetAddr)
	if user != "" || pass != "" {
		token := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		fmt.Fprintf(&hdr, "Proxy-Authorization: Basic %s\r\n", token)
	}
	hdr.WriteString("\r\n")

	if _, err := io.WriteString(conn, hdr.String()); err != nil {
		return nil, err
	}

	br := bufio.NewReader(conn)
	req := &http.Request{Method: http.MethodConnect}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, errHTTPProxyAuth
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("代理握手返回状态码 %d", resp.StatusCode)
	}
	if br.Buffered() > 0 {
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

func handshakeSOCKS5(ctx context.Context, conn net.Conn, user, pass, targetAddr string) (net.Conn, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	hasAuth := user != "" || pass != ""
	var greet []byte
	if hasAuth {
		greet = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greet = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greet); err != nil {
		return nil, err
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return nil, err
	}
	if methodResp[0] != 0x05 {
		return nil, fmt.Errorf("非 SOCKS5 协议响应")
	}

	switch methodResp[1] {
	case 0x00:
		// No authentication required
	case 0x02:
		if len(user) > 255 || len(pass) > 255 {
			return nil, fmt.Errorf("SOCKS5 账号或密码长度超出限制")
		}
		authBuf := make([]byte, 0, 3+len(user)+len(pass))
		authBuf = append(authBuf, 0x01, byte(len(user)))
		authBuf = append(authBuf, user...)
		authBuf = append(authBuf, byte(len(pass)))
		authBuf = append(authBuf, pass...)
		if _, err := conn.Write(authBuf); err != nil {
			return nil, err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return nil, err
		}
		if authResp[1] != 0x00 {
			return nil, errSOCKS5ProxyAuth
		}
	default:
		return nil, fmt.Errorf("专属 IP SOCKS5 不支持的鉴权方式 (0x%02x)", methodResp[1])
	}

	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("目标端口无效: %s", portStr)
	}

	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		// Domain ATYP=0x03 guarantees remote DNS resolution on the static IP (zero local DNS leak)
		if len(host) > 255 {
			return nil, fmt.Errorf("目标域名过长")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	req = append(req, portBytes[:]...)

	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 连接目标失败 (code=0x%02x)", hdr[1])
	}

	var discard int
	switch hdr[3] {
	case 0x01:
		discard = 4 + 2
	case 0x04:
		discard = 16 + 2
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return nil, err
		}
		discard = int(dlen[0]) + 2
	default:
		return nil, fmt.Errorf("未知的 SOCKS5 地址类型 0x%02x", hdr[3])
	}
	if discard > 0 {
		if _, err := io.CopyN(io.Discard, conn, int64(discard)); err != nil {
			return nil, err
		}
	}
	return conn, nil
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// CloseWrite passes a half-close on, so that spliceBidirectional can tell the
// upstream the client is done instead of holding both sides open until the
// upstream gives up.
func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

type closeWriter interface {
	CloseWrite() error
}

func spliceBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
