package core

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// probeToken is a per-process random 16-byte hex nonce required on X-Furci-Probe
// CONNECT requests so unrelated local processes cannot bypass ExitJudge or suppress
// lastClaudeRxAt accounting.
var probeToken = newProbeToken()

func newProbeToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// Fallback to monotonic time entropy if OS CSPRNG unexpectedly fails.
		binary.LittleEndian.PutUint64(b[:8], uint64(time.Now().UnixNano()))
		binary.LittleEndian.PutUint64(b[8:], uint64(time.Now().UnixNano())^0x9e3779b97f4a7c15)
	}
	return hex.EncodeToString(b[:])
}

func isValidProbeHeaderValue(v string) bool {
	if v == "" || len(v) != len(probeToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(v), []byte(probeToken)) == 1
}

// activeRelayPorts tracks currently listening in-process RelayServer ports (including
// ephemeral 127.0.0.1:0 fallback ports) so IsGuardRelayPort recognizes them too.
var activeRelayPorts sync.Map // map[int]struct{}

// IsGuardRelayPort reports whether port falls inside Furci's dedicated loopback relay range
// or belongs to an active in-process RelayServer listener (including ephemeral fallback ports).
func IsGuardRelayPort(port int) bool {
	if port >= RelayPortStart && port <= RelayPortEnd {
		return true
	}
	if port <= 0 || port > 65535 {
		return false
	}
	_, ok := activeRelayPorts.Load(port)
	return ok
}

// RelayBackendMode selects whether RelayServer forwards traffic to a dedicated static IP
// upstream (BackendUpstream) or transparently bridges to discovered local/system proxies (BackendLocalAuto).
type RelayBackendMode string

const (
	BackendUpstream  RelayBackendMode = "upstream"
	BackendLocalAuto RelayBackendMode = "local_auto"
)

const (
	defaultPrimaryFailoverThreshold = 3
	defaultPrimaryRetryInterval     = 5 * time.Minute

	// How long the relay trusts its last look for a local proxy to tunnel
	// through: finding one asks the OS for its proxy settings and probes
	// candidates concurrently. Not finding one is trusted for less so a proxy
	// the user just started is soon used.
	chainPortTTL   = 10 * time.Second
	noChainPortTTL = 3 * time.Second

	// DialAuto with a local proxy open has two route families: through the
	// local proxy (RouteChain) and direct (RouteDirectOS / RouteDirectBypass).
	// Clash/mihomo answers CONNECT 200 optimistically before reaching the node,
	// so a hanging tunnel is raced against fallback after autoChainStaggerDelay
	// (1.8s, respecting GFW 2-hop RTT to avoid false direct wins) while the
	// detached chain attempt finishes within autoChainAttemptTimeout (5s).
	autoChainAttemptTimeout = 5 * time.Second
	autoChainStaggerDelay   = 1800 * time.Millisecond

	// Legacy default constant kept for backward compatibility; exponential backoff
	// chainBackoffSteps (15s -> 30s -> 60s -> 120s) replaces the fixed 5m cooldown.
	autoChainRetryInterval = 15 * time.Second

	localProxyCooldownDuration = 15 * time.Second
	// A local proxy that refuses or drops Claude's own sites this often in a row, letting
	// Claude through not once in between, is given up for another one.
	claudeRefusalThreshold = 3
	// A local proxy tried after others that used up the caller's time is not blamed for running out
	// of it, unless it had this long.
	fairProxyDialTime          = 3 * time.Second
	zeroByteTripThreshold      = 2
	zeroByteMinClientBytes     = 16
	directRouteZeroByteBackoff = 30 * time.Second
)

var chainBackoffSteps = []time.Duration{
	15 * time.Second,
	30 * time.Second,
	60 * time.Second,
	120 * time.Second,
}

// The proxy turned the account down: HTTP 407, or a SOCKS5 username/password
// reject (RFC 1929).
var (
	errHTTPProxyAuth      = errors.New("专属 IP 账号或密码认证失败 (407)")
	errSOCKS5ProxyAuth    = errors.New("专属 IP SOCKS5 账号或密码验证失败")
	errGatewaySoftBlocked = errors.New("Furci Gateway Fail-Closed")
	// A connection still being dialed when the user switched to another route.
	errRouteSwitched = errors.New("线路刚刚切换，请重试")
	// Returned from handlePlainHTTP's DialContext when non-Claude offload finds no local proxy
	// and AllowClaudeOnly forbids falling back to the Dedicated IP.
	errBlockedByAllowClaudeOnly = errors.New("Furci: Blocked non-Claude domain by AllowClaudeOnly policy")
)

type softBlockedError struct {
	reason string
}

func (e softBlockedError) Error() string {
	if e.reason != "" {
		return "Furci Gateway Fail-Closed: " + e.reason
	}
	return "Furci Gateway Fail-Closed"
}

func (e softBlockedError) Unwrap() error {
	return errGatewaySoftBlocked
}

func isCallerCanceled(ctx context.Context) bool {
	return ctx != nil && errors.Is(ctx.Err(), context.Canceled)
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isProxyAuthError(err error) bool {
	return errors.Is(err, errHTTPProxyAuth) || errors.Is(err, errSOCKS5ProxyAuth)
}

// siteError is a refusal by a proxy or node that is itself up: it took the request, and
// answered that it could not, or would not, reach the site asked for.
type siteError struct{ err error }

func (e siteError) Error() string { return e.err.Error() }
func (e siteError) Unwrap() error { return e.err }

func isSiteError(err error) bool {
	var s siteError
	return errors.As(err, &s)
}

// asSiteError marks err as a siteError if it is such an answer. It is for errors of the last
// proxy before the site only: a local proxy answering that it cannot reach the node says
// something about the way to the node, not about the site.
func asSiteError(err error) error {
	if err == nil || isSiteError(err) {
		return err
	}
	var status httpProxyStatusError
	var reply socksReplyError
	if (errors.As(err, &status) && status.refusesSite()) || (errors.As(err, &reply) && reply.refusesSite()) {
		return siteError{err}
	}
	return err
}

// nodeAnswered reports whether err is the node's own answer, about the account or the site. The
// way to the node works then, and any other way to it would only get the same answer.
func nodeAnswered(err error) bool {
	return isProxyAuthError(err) || isSiteError(err)
}

// proxyDownError is a local proxy that cannot be used at all, whatever the site.
type proxyDownError struct{ err error }

func (e proxyDownError) Error() string { return e.err.Error() }
func (e proxyDownError) Unwrap() error { return e.err }

// RelayOption configures optional policies on RelayServer.
type RelayOption func(*RelayServer)

// WithAllowClaudeOnly restricts relayed traffic to Claude ecosystem and diagnostic hosts.
func WithAllowClaudeOnly(allow bool) RelayOption {
	return func(r *RelayServer) {
		r.allowClaudeOnly = allow
	}
}

// WithNonClaudeLocalOffload enables offloading non-Claude traffic to an available local/system
// proxy in BackendUpstream mode while keeping Claude ecosystem hosts strictly on the Dedicated IP.
func WithNonClaudeLocalOffload(enable bool) RelayOption {
	return func(r *RelayServer) {
		r.nonClaudeLocalOffload = enable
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

// WithBackendMode sets the initial backend mode (BackendUpstream or BackendLocalAuto).
func WithBackendMode(mode RelayBackendMode) RelayOption {
	return func(r *RelayServer) {
		if mode == BackendLocalAuto {
			r.backendMode = BackendLocalAuto
		} else {
			r.backendMode = BackendUpstream
		}
	}
}

// WithSysEndpointsFunc provides OS-level proxy endpoints (preserving non-loopback hosts and SOCKS ports).
func WithSysEndpointsFunc(fn func() []LocalProxyEndpoint) RelayOption {
	return func(r *RelayServer) {
		r.sysEndpointsFn = fn
	}
}

// WithCustomPortFunc provides the user's configured CustomPort for local proxy discovery.
func WithCustomPortFunc(fn func() int) RelayOption {
	return func(r *RelayServer) {
		r.customPortFn = fn
	}
}

// WithDirectDNSResolver attaches a custom IP-literal DoH resolver for RouteDirectBypass.
func WithDirectDNSResolver(res *DirectDNSResolver) RelayOption {
	return func(r *RelayServer) {
		if res != nil {
			r.directDNS = res
		}
	}
}

// routeHealthState tracks how one route does. zeroBytes and refusals count tunnels to Claude's
// own sites only, that carried nothing back, or were refused or dropped before they opened, since
// Claude last got through.
type routeHealthState struct {
	ewmaMs       float64
	consecFails  int
	zeroBytes    int
	refusals     int
	backoffUntil time.Time
}

// RelayServer runs a zero-system-intrusion loopback HTTP/CONNECT proxy on 127.0.0.1:17890..17899
// operating either as a dedicated static IP tunnel (BackendUpstream) or as a unified local
// guard gateway bridging HTTP/WebSocket traffic onto local/system HTTP/Mixed/SOCKS5 proxies (BackendLocalAuto).
type RelayServer struct {
	mu                       sync.RWMutex
	backendMode              RelayBackendMode
	upstream                 UpstreamConfig
	backup                   UpstreamConfig
	allowClaudeOnly          bool
	nonClaudeLocalOffload    bool
	meter                    *TrafficMeter
	sysPortFn                func() int
	sysEndpointsFn           func() []LocalProxyEndpoint
	customPortFn             func() int
	pinManualPort            int
	tunActiveFn              func() bool
	judgeExit                ExitJudge // set before Start, like the other options
	openLink                 LinkOpener
	directDNS                *DirectDNSResolver
	detectedProto            string // direct route (chainPort == 0) cached protocol for primary
	chainDetectedProto       string // chained route (chainPort > 0) cached protocol for primary
	backupDetectedProto      string // direct route (chainPort == 0) cached protocol for backup
	backupChainDetectedProto string // chained route (chainPort > 0) cached protocol for backup
	primaryFailures          int
	usingBackup              bool
	backupSince              time.Time
	primaryRecoveryProbing   bool
	primaryRetryInterval     time.Duration
	lastDialErr              error
	lastChainPort            atomic.Int32
	activeTunnels            atomic.Int32 // requests and tunnels in flight; lets tests wait for teardown

	// DialAuto: exponential backoff state for local-proxy chained routes.
	chainFailedAt        time.Time
	backupChainFailedAt  time.Time
	chainFailCount       int
	backupChainFailCount int

	// Passive telemetry & Fail-Closed state.
	lastDialOKAt       atomic.Int64 // UnixNano
	lastUpstreamRxAt   atomic.Int64 // UnixNano
	lastClaudeRxAt     atomic.Int64 // UnixNano; from Claude's own sites, without Furci's checks
	consecDialFails    atomic.Int32
	zeroByteTunnels    atomic.Int32
	routeGeneration    atomic.Uint64
	activeRouteKey     string
	activeRouteSummary string
	activeLocalHost    string
	activeLocalPort    int
	softBlocked        bool
	softBlockReason    string

	// Per-route EWMA & zero-byte/backoff tracking (protected by mu).
	routeStats        map[string]*routeHealthState
	localProxyBackoff map[string]time.Time

	exitChecksMu sync.Mutex
	exitChecks   map[string]*exitCheck // by local proxy and site

	// Active hijacked connections, for CloseAllTunnels to cut at once when a restricted country is
	// detected or the user switches to another route.
	tunnelsMu          sync.Mutex
	openTunnels        map[net.Conn]struct{}
	tunnelEpoch        atomic.Uint64 // counts CloseAllTunnels calls; written under tunnelsMu
	tunnelsSoftBlocked bool
	stopped            atomic.Bool

	// Test hooks.
	lookupIPFn   func(ctx context.Context, host string) ([]net.IPAddr, error)
	dialDirectFn func(ctx context.Context, addr string) (net.Conn, error)
	dialBypassFn func(ctx context.Context, addr string) (net.Conn, error)
	tlsRootCAs   *x509.CertPool

	// Tests shorten these; zero means autoChainAttemptTimeout / exponential backoff.
	chainAttemptTimeout time.Duration
	chainRetryInterval  time.Duration

	registry      *LocalProxyRegistry
	chainMu       sync.Mutex // held while discovering local proxies so concurrent dials share one look
	chainPort     int
	chainProfiles []ProxyProfile
	chainAt       time.Time

	ln   net.Listener
	srv  *http.Server
	port int
}

// NewRelayServer constructs a local loopback relay for the given upstream configuration.
func NewRelayServer(upstream UpstreamConfig, sysPortFn func() int, opts ...RelayOption) *RelayServer {
	unsealUpstreamInPlace(&upstream)
	r := &RelayServer{
		backendMode:          BackendUpstream,
		upstream:             upstream,
		meter:                DefaultTrafficMeter(),
		sysPortFn:            sysPortFn,
		directDNS:            DefaultDirectDNSResolver(),
		primaryRetryInterval: defaultPrimaryRetryInterval,
		routeStats:           make(map[string]*routeHealthState),
		localProxyBackoff:    make(map[string]time.Time),
		openTunnels:          make(map[net.Conn]struct{}),
		registry:             NewLocalProxyRegistry(0),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// NewLocalGatewayRelay constructs a unified local guard gateway running in BackendLocalAuto mode.
// AllowClaudeOnly defaults to false so local proxy users' WebFetch, git/npm, and third-party MCP
// calls continue working transparently.
func NewLocalGatewayRelay(
	sysEndpointsFn func() []LocalProxyEndpoint,
	customPortFn func() int,
	opts ...RelayOption,
) *RelayServer {
	r := &RelayServer{
		backendMode:          BackendLocalAuto,
		allowClaudeOnly:      false,
		meter:                DefaultTrafficMeter(),
		sysEndpointsFn:       sysEndpointsFn,
		customPortFn:         customPortFn,
		directDNS:            DefaultDirectDNSResolver(),
		primaryRetryInterval: defaultPrimaryRetryInterval,
		routeStats:           make(map[string]*routeHealthState),
		localProxyBackoff:    make(map[string]time.Time),
		openTunnels:          make(map[net.Conn]struct{}),
		registry:             NewLocalProxyRegistry(0),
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
	activeRelayPorts.Store(r.port, struct{}{})
	r.lastDialErr = nil
	r.lastUpstreamRxAt.Store(0)
	r.consecDialFails.Store(0)
	r.zeroByteTunnels.Store(0)
	r.tunnelsMu.Lock()
	r.stopped.Store(false)
	r.tunnelsMu.Unlock()
	if r.registry != nil {
		r.registry.SetExcludePort(r.port)
	}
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

// SetBackendMode hot-switches between BackendUpstream and BackendLocalAuto without dropping the listener.
// Switching to BackendLocalAuto automatically resets AllowClaudeOnly to false (pass SetAllowClaudeOnly
// afterward if an explicit override is desired).
func (r *RelayServer) SetBackendMode(mode RelayBackendMode) {
	if mode != BackendLocalAuto {
		mode = BackendUpstream
	}
	r.mu.Lock()
	changed := r.backendMode != mode
	r.backendMode = mode
	if mode == BackendLocalAuto {
		r.allowClaudeOnly = false
	}
	if changed {
		r.activeRouteKey = ""
		r.activeRouteSummary = ""
		r.activeLocalHost = ""
		r.activeLocalPort = 0
		r.lastDialErr = nil
		r.lastUpstreamRxAt.Store(0)
		r.consecDialFails.Store(0)
		r.zeroByteTunnels.Store(0)
		r.routeGeneration.Add(1)
	}
	r.mu.Unlock()
	if changed {
		r.CloseAllTunnels()
	}
}

// BackendMode returns the active backend mode of this RelayServer.
func (r *RelayServer) BackendMode() RelayBackendMode {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.backendMode == BackendLocalAuto {
		return BackendLocalAuto
	}
	return BackendUpstream
}

// SetSysEndpointsFunc updates the OS proxy endpoint discovery callback without wiping
// learned backoff/route state (callers explicitly call ForgetLocalProxy on network changes).
func (r *RelayServer) SetSysEndpointsFunc(fn func() []LocalProxyEndpoint) {
	r.mu.Lock()
	r.sysEndpointsFn = fn
	r.mu.Unlock()
}

// SetCustomPortFunc updates the user custom proxy port callback without wiping
// learned backoff/route state (callers explicitly call ForgetLocalProxy when port changes).
func (r *RelayServer) SetCustomPortFunc(fn func() int) {
	r.mu.Lock()
	r.customPortFn = fn
	r.mu.Unlock()
}

// SetPinManualPort pins BackendLocalAuto discovery strictly to 127.0.0.1:port when port > 0
// (0 restores normal auto-discovery). Resets cached discovery state only when the port changes,
// and cuts the tunnels if they use another proxy than the one now pinned.
func (r *RelayServer) SetPinManualPort(port int) {
	if port < 0 || port > 65535 || IsGuardRelayPort(port) {
		port = 0
	}
	r.mu.Lock()
	changed := r.pinManualPort != port
	r.pinManualPort = port
	inUse := port == r.activeLocalPort && isLoopbackHost(r.activeLocalHost)
	moved := changed && port > 0 && !inUse && r.backendMode == BackendLocalAuto
	r.mu.Unlock()
	if changed {
		r.ForgetLocalProxy()
	}
	if moved {
		r.CloseAllTunnels()
	}
}

// SetSoftBlocked toggles gateway-level Fail-Closed mode: when blocked is true,
// all new CONNECT and plain HTTP requests are rejected immediately with HTTP 503.
func (r *RelayServer) SetSoftBlocked(blocked bool, reason string) {
	r.mu.Lock()
	r.softBlocked = blocked
	if blocked {
		r.softBlockReason = strings.TrimSpace(reason)
	} else {
		r.softBlockReason = ""
	}
	r.tunnelsMu.Lock()
	r.tunnelsSoftBlocked = blocked
	r.tunnelsMu.Unlock()
	r.mu.Unlock()
}

// IsSoftBlocked reports whether gateway Fail-Closed blocking is currently active and its reason.
func (r *RelayServer) IsSoftBlocked() (bool, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.softBlocked, r.softBlockReason
}

// ActiveTunnelCount returns the number of currently tracked hijacked tunnel connections.
func (r *RelayServer) ActiveTunnelCount() int {
	r.tunnelsMu.Lock()
	n := len(r.openTunnels)
	r.tunnelsMu.Unlock()
	return n
}

// CloseAllTunnels immediately force-closes every active hijacked connection (CONNECT and WebSocket),
// and makes trackTunnel refuse those still being dialed. Used when a restricted-country drift is
// confirmed, and when the user switches to another route: Claude's long-lived HTTP/2 sessions would
// otherwise go on over the old one, and show Claude two exit IPs at once.
func (r *RelayServer) CloseAllTunnels() {
	r.tunnelsMu.Lock()
	r.tunnelEpoch.Add(1)
	conns := make([]net.Conn, 0, len(r.openTunnels))
	for c := range r.openTunnels {
		conns = append(conns, c)
	}
	clear(r.openTunnels)
	r.tunnelsMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}
}

// trackTunnel registers the connections of a tunnel in openTunnels. If the relay is soft-blocked or
// stopped by now, or CloseAllTunnels ran since epoch, which is tunnelEpoch as it was before the
// tunnel was dialed, it closes them instead and says why: they would miss the cut, or stay on the
// route the user just left. The check and the registration are one step under tunnelsMu, so nothing
// slips in between.
func (r *RelayServer) trackTunnel(epoch uint64, conns ...net.Conn) error {
	r.tunnelsMu.Lock()
	blocked := r.tunnelsSoftBlocked || r.stopped.Load()
	switched := r.tunnelEpoch.Load() != epoch
	if !blocked && !switched {
		if r.openTunnels == nil {
			r.openTunnels = make(map[net.Conn]struct{})
		}
		for _, c := range conns {
			r.openTunnels[c] = struct{}{}
		}
	}
	r.tunnelsMu.Unlock()
	if !blocked && !switched {
		return nil
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if blocked {
		_, reason := r.IsSoftBlocked()
		return softBlockedError{reason: reason}
	}
	return errRouteSwitched
}

func (r *RelayServer) untrackConn(c net.Conn) {
	if c == nil {
		return
	}
	r.tunnelsMu.Lock()
	delete(r.openTunnels, c)
	r.tunnelsMu.Unlock()
}

// HealthSnapshot returns a thread-safe snapshot of passive gateway health & routing telemetry.
func (r *RelayServer) HealthSnapshot() RelayHealthSnapshot {
	r.mu.RLock()
	summary := r.activeRouteSummary
	localPort := r.activeLocalPort
	localHost := r.activeLocalHost
	softBlocked := r.softBlocked
	var lastErr string
	if r.lastDialErr != nil {
		lastErr = r.lastDialErr.Error()
	}
	r.mu.RUnlock()

	var lastDialOK, lastRx, lastClaudeRx time.Time
	if ns := r.lastClaudeRxAt.Load(); ns > 0 {
		lastClaudeRx = time.Unix(0, ns)
	}
	if ns := r.lastDialOKAt.Load(); ns > 0 {
		lastDialOK = time.Unix(0, ns)
	}
	if ns := r.lastUpstreamRxAt.Load(); ns > 0 {
		lastRx = time.Unix(0, ns)
	}

	return RelayHealthSnapshot{
		LastDialOKAt:       lastDialOK,
		LastUpstreamRxAt:   lastRx,
		LastClaudeRxAt:     lastClaudeRx,
		ConsecDialFails:    int(r.consecDialFails.Load()),
		ZeroByteTunnels:    int(r.zeroByteTunnels.Load()),
		RouteGeneration:    r.routeGeneration.Load(),
		ActiveRouteSummary: summary,
		LastDialErr:        lastErr,
		ActiveLocalPort:    localPort,
		ActiveLocalHost:    localHost,
		SoftBlocked:        softBlocked,
	}
}

// UpdateUpstream hot-swaps the upstream target without dropping the listener port. The tunnels
// through the previous target are cut.
func (r *RelayServer) UpdateUpstream(u UpstreamConfig) {
	unsealUpstreamInPlace(&u)
	r.mu.Lock()
	changed := r.upstream.Key() != u.Key()
	if changed {
		r.detectedProto = ""
		r.chainDetectedProto = ""
		r.chainFailedAt = time.Time{}
		r.chainFailCount = 0
		r.primaryFailures = 0
		r.usingBackup = false
		r.backupSince = time.Time{}
		r.primaryRecoveryProbing = false
		r.routeStats = make(map[string]*routeHealthState)
		r.activeRouteKey = ""
		r.lastDialErr = nil
		r.lastUpstreamRxAt.Store(0)
		r.consecDialFails.Store(0)
		r.zeroByteTunnels.Store(0)
		r.routeGeneration.Add(1)
	}
	r.upstream = u
	inUse := r.backendMode != BackendLocalAuto
	r.mu.Unlock()
	if changed && inUse {
		r.CloseAllTunnels()
	}
}

// SetBackupUpstream configures or clears the failover static IP node. If the relay is on the
// previous one, the tunnels through it are cut.
func (r *RelayServer) SetBackupUpstream(u UpstreamConfig) {
	unsealUpstreamInPlace(&u)
	r.mu.Lock()
	changed := r.backup.Key() != u.Key()
	inUse := r.usingBackup && r.backendMode != BackendLocalAuto
	if changed {
		r.backupDetectedProto = ""
		r.backupChainDetectedProto = ""
		r.backupChainFailedAt = time.Time{}
		r.backupChainFailCount = 0
	}
	r.backup = u
	if !u.IsValid() {
		r.usingBackup = false
		r.backupSince = time.Time{}
	}
	r.mu.Unlock()
	if changed && inUse {
		r.CloseAllTunnels()
	}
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

// SetNonClaudeLocalOffload toggles offloading non-Claude traffic to an available local/system proxy.
func (r *RelayServer) SetNonClaudeLocalOffload(enable bool) {
	r.mu.Lock()
	r.nonClaudeLocalOffload = enable
	r.mu.Unlock()
}

// NonClaudeLocalOffload reports whether non-Claude traffic offloads to an available local/system proxy.
func (r *RelayServer) NonClaudeLocalOffload() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.nonClaudeLocalOffload
}

func (r *RelayServer) shouldOffloadNonClaude(target string) bool {
	return r.BackendMode() == BackendUpstream && r.NonClaudeLocalOffload() && !IsClaudeEcosystemHost(target)
}

func ensureTargetPort(hostPort, defaultPort string) string {
	h := strings.TrimSpace(hostPort)
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") && len(h) > 2 {
		h = h[1 : len(h)-1]
	}
	return net.JoinHostPort(h, defaultPort)
}

var (
	localInterfaceAddrsMu    sync.Mutex
	localInterfaceAddrsAt    time.Time
	localInterfaceAddrsCache []netip.Addr
)

func isLocalInterfaceIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = unwrapIPAddr(ip)
	localInterfaceAddrsMu.Lock()
	if time.Since(localInterfaceAddrsAt) > 15*time.Second || localInterfaceAddrsAt.IsZero() {
		var addrs []netip.Addr
		if ifAddrs, err := net.InterfaceAddrs(); err == nil {
			for _, a := range ifAddrs {
				switch v := a.(type) {
				case *net.IPNet:
					if addr, ok := netip.AddrFromSlice(v.IP); ok {
						addrs = append(addrs, unwrapIPAddr(addr))
					}
				case *net.IPAddr:
					if addr, ok := netip.AddrFromSlice(v.IP); ok {
						addrs = append(addrs, unwrapIPAddr(addr))
					}
				}
			}
		}
		localInterfaceAddrsCache = addrs
		localInterfaceAddrsAt = time.Now()
	}
	cached := localInterfaceAddrsCache
	localInterfaceAddrsMu.Unlock()

	for _, local := range cached {
		if local == ip {
			return true
		}
	}
	return false
}

func isStrictDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func isStrictDNSHostname(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return false
	}
	// Reject non-canonical loose inet_aton IPv4 forms (e.g. 0xa04f6801, 2689558529, 160.79.26625, 127.1, 0177.0.0.1).
	if _, loose := parseLooseIPv4(host); loose {
		return false
	}
	labels := strings.Split(host, ".")
	for _, lbl := range labels {
		if !isStrictDNSLabel(lbl) {
			return false
		}
	}
	return true
}

// isDisallowedRelayTarget rejects malformed hosts/ports, loopback, unspecified (0.0.0.0/::),
// link-local unicast/multicast & cloud metadata (169.254.0.0/16, fe80::/10), non-canonical
// loose IPv4 literals, percent/userinfo/whitespace/CTL injection, and self-loop (port == selfPort
// on any local interface IP). RFC 1918 LAN IPs (10/8, 172.16/12, 192.168/16) remain allowed
// so LAN/VPN SSH keeps working.
func isDisallowedRelayTarget(host string, port int, selfPort int) bool {
	if port <= 0 || port > 65535 {
		return true
	}
	if host == "" || hasUnsafeHostChars(host) || strings.ContainsAny(host, "%@[]/\\?#") {
		return true
	}
	if strings.HasPrefix(host, ".") || strings.Contains(host, "..") {
		return true
	}
	// Reject multiple trailing dots (e.g. "claude.ai..")
	if strings.HasSuffix(host, "..") {
		return true
	}
	// Strip at most one canonical root trailing dot for validation.
	h := strings.TrimSuffix(host, ".")
	if h == "" || strings.HasSuffix(h, ".") {
		return true
	}
	if isLoopbackHost(h) {
		return true
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" {
			return true
		}
		norm := unwrapIPAddr(ip)
		if norm.IsLoopback() || norm.IsUnspecified() || norm.IsLinkLocalUnicast() || norm.IsLinkLocalMulticast() {
			return true
		}
		if selfPort > 0 && port == selfPort && isLocalInterfaceIP(norm) {
			return true
		}
		return false
	}
	// Non-canonical IPv4 literals (127.1, 0xa04f6801, 2689558529, 0177.0.0.1, etc.) are rejected.
	if _, loose := parseLooseIPv4(h); loose {
		return true
	}
	if !isStrictDNSHostname(h) {
		return true
	}
	return false
}

func parseRelayHostPort(hostPort, defaultPort string) (host string, port int, canonical string, ok bool) {
	if hostPort == "" || hasUnsafeHostChars(hostPort) || strings.ContainsAny(hostPort, "%@/\\?#") {
		return "", 0, "", false
	}
	if strings.HasPrefix(hostPort, "[") {
		end := strings.IndexByte(hostPort, ']')
		if end <= 1 {
			return "", 0, "", false
		}
		host = hostPort[1:end]
		rest := hostPort[end+1:]
		if rest == "" {
			if defaultPort == "" {
				return "", 0, "", false
			}
			p, err := parsePortStrict(defaultPort)
			if err != nil {
				return "", 0, "", false
			}
			port = p
		} else {
			if !strings.HasPrefix(rest, ":") {
				return "", 0, "", false
			}
			p, err := parsePortStrict(rest[1:])
			if err != nil {
				return "", 0, "", false
			}
			port = p
		}
		return host, port, net.JoinHostPort(host, strconv.Itoa(port)), true
	}
	if h, pStr, err := net.SplitHostPort(hostPort); err == nil {
		p, pErr := parsePortStrict(pStr)
		if pErr != nil {
			return "", 0, "", false
		}
		return h, p, net.JoinHostPort(h, strconv.Itoa(p)), true
	}
	// If it contains a colon without brackets, it is either an unbracketed IPv6 or malformed host:port.
	if strings.ContainsRune(hostPort, ':') {
		return "", 0, "", false
	}
	if defaultPort == "" {
		return "", 0, "", false
	}
	p, err := parsePortStrict(defaultPort)
	if err != nil {
		return "", 0, "", false
	}
	return hostPort, p, net.JoinHostPort(hostPort, strconv.Itoa(p)), true
}

func parsePortStrict(s string) (int, error) {
	if s == "" || len(s) > 5 {
		return 0, errors.New("invalid port")
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, errors.New("invalid port")
		}
	}
	p, err := strconv.Atoi(s)
	if err != nil || p <= 0 || p > 65535 {
		return 0, errors.New("port out of range")
	}
	return p, nil
}

func isValidConnectHostPort(targetAddr string) bool {
	if targetAddr == "" || hasUnsafeHostChars(targetAddr) || strings.ContainsAny(targetAddr, "%@/\\?#") {
		return false
	}
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil || host == "" {
		return false
	}
	if _, err := parsePortStrict(portStr); err != nil {
		return false
	}
	return true
}

func stripHopByHopAndInternalResponseHeaders(dst http.Header, src http.Header) {
	hopByHop := map[string]struct{}{
		"connection":          {},
		"keep-alive":          {},
		"proxy-authenticate":  {},
		"proxy-authorization": {},
		"proxy-connection":    {},
		"te":                  {},
		"trailer":             {},
		"transfer-encoding":   {},
		"upgrade":             {},
	}
	for _, connVal := range src.Values("Connection") {
		for _, tok := range strings.Split(connVal, ",") {
			if name := strings.ToLower(strings.TrimSpace(tok)); name != "" {
				hopByHop[name] = struct{}{}
			}
		}
	}
	for k, vv := range src {
		low := strings.ToLower(k)
		if _, skip := hopByHop[low]; skip {
			continue
		}
		if strings.HasPrefix(low, "x-furci-") {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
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
	if err == nil {
		r.lastDialOKAt.Store(time.Now().UnixNano())
		r.consecDialFails.Store(0)
	} else {
		r.consecDialFails.Add(1)
	}
}

// recordDialOutcome is recordDialResult for a dial of targetAddr. A refusal of any site but
// Claude's own is kept for diagnosis and counts as no failure: whoever sent it is up.
func (r *RelayServer) recordDialOutcome(err error, targetAddr string) {
	if isSiteError(err) && !isClaudeCoreHost(targetAddr) {
		r.mu.Lock()
		r.lastDialErr = err
		r.mu.Unlock()
		return
	}
	r.recordDialResult(err)
}

func (r *RelayServer) noteActiveRoute(key, summary, localHost string, localPort int) {
	r.mu.Lock()
	if r.activeRouteKey != key {
		r.activeRouteKey = key
		r.routeGeneration.Add(1)
	}
	r.activeRouteSummary = summary
	r.activeLocalHost = localHost
	r.activeLocalPort = localPort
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
	oldPort := r.port
	r.srv = nil
	r.ln = nil
	r.port = 0
	r.mu.Unlock()
	if oldPort > 0 {
		activeRelayPorts.Delete(oldPort)
	}

	r.tunnelsMu.Lock()
	r.stopped.Store(true)
	conns := make([]net.Conn, 0, len(r.openTunnels))
	for c := range r.openTunnels {
		conns = append(conns, c)
	}
	clear(r.openTunnels)
	r.tunnelsMu.Unlock()

	for _, c := range conns {
		_ = c.Close()
	}

	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		_ = srv.Shutdown(ctx)
		cancel()
	}
	r.CloseAllTunnels()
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

func (r *RelayServer) writeRelayError(w http.ResponseWriter, err error) {
	w.Header().Set("X-Furci-Relay", "1")
	if isProxyAuthError(err) {
		w.Header().Set("X-Furci-Auth-Error", "1")
		http.Error(w, "Furci Relay Auth Error: "+err.Error(), http.StatusProxyAuthRequired)
		return
	}
	code := http.StatusBadGateway
	if errors.As(err, &exitRefusedError{}) {
		code = http.StatusServiceUnavailable
	}
	http.Error(w, "Furci Relay Error: "+err.Error(), code)
}

func (r *RelayServer) serveHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodConnect {
		r.handleConnect(w, req)
		return
	}
	r.handlePlainHTTP(w, req)
}

func (r *RelayServer) handleConnect(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("X-Furci-Relay", "1")
	if blocked, reason := r.IsSoftBlocked(); blocked {
		msg := "Furci Gateway Fail-Closed"
		if reason != "" {
			msg += ": " + reason
		}
		http.Error(w, msg, http.StatusServiceUnavailable)
		return
	}

	// RFC 9110 §9.3.6: CONNECT MUST use authority-form request-target (host:port) with empty path.
	if req.URL == nil || req.URL.Host == "" || req.URL.Path != "" || req.URL.Scheme != "" || req.URL.User != nil {
		http.Error(w, "Furci: invalid CONNECT authority target", http.StatusBadRequest)
		return
	}
	if req.Host != "" && !strings.EqualFold(req.Host, req.URL.Host) {
		http.Error(w, "Furci: mismatched CONNECT Host header", http.StatusBadRequest)
		return
	}
	targetHost, targetPort, target, ok := parseRelayHostPort(req.URL.Host, "")
	if !ok {
		http.Error(w, "Furci: invalid CONNECT host:port", http.StatusBadRequest)
		return
	}
	if isDisallowedRelayTarget(targetHost, targetPort, r.Port()) {
		http.Error(w, "Furci: disallowed relay target", http.StatusForbidden)
		return
	}

	offload := r.shouldOffloadNonClaude(target)
	if !offload && !r.checkHostAllowed(target) {
		http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
		return
	}
	r.activeTunnels.Add(1)
	defer r.activeTunnels.Add(-1)

	epoch := r.tunnelEpoch.Load()
	ownProbe := isValidProbeHeaderValue(req.Header.Get(probeHeader))

	var upConn net.Conn
	var err error
	offloaded := false

	if offload {
		ctx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
		var hadLocalProxy bool
		upConn, hadLocalProxy, err = r.dialSidecarLocalProxy(ctx, target)
		cancel()
		if err == nil {
			offloaded = true
		} else if isCallerCanceled(req.Context()) {
			return
		} else if hadLocalProxy {
			r.writeRelayError(w, err)
			return
		} else if r.AllowClaudeOnly() {
			r.activeMeter().RecordBlocked()
			http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
			return
		} else {
			r.activeMeter().RecordAllowed()
			fbCtx, fbCancel := context.WithTimeout(req.Context(), 12*time.Second)
			upConn, err = r.dialTarget(fbCtx, target, false)
			fbCancel()
			if err != nil {
				r.writeRelayError(w, err)
				return
			}
		}
	} else {
		ctx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
		upConn, err = r.dialTarget(ctx, target, !ownProbe)
		cancel()
		if err != nil {
			r.writeRelayError(w, err)
			return
		}
	}

	if !offloaded {
		if tracked, ok := upConn.(*healthTrackedConn); ok {
			tracked.ownProbe = ownProbe
			if tracked.switchedRoute {
				epoch = tracked.epoch
			}
		}
		upConn = r.activeMeter().WrapConn(upConn)
	}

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

	if r.trackTunnel(epoch, clientConn, upConn) != nil {
		return
	}
	defer r.untrackConn(clientConn)
	defer r.untrackConn(upConn)

	if _, err := clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\nX-Furci-Relay: 1\r\n\r\n")); err != nil {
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

func isWebSocketUpgrade(req *http.Request) bool {
	if req == nil {
		return false
	}
	if !strings.EqualFold(strings.TrimSpace(req.Header.Get("Upgrade")), "websocket") {
		return false
	}
	for _, v := range req.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
				return true
			}
		}
	}
	return false
}

func (r *RelayServer) handleLocalStatusOrOpenLink(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == openLinkPath {
		r.handleOpenLink(w, req)
		return
	}
	if req.Header.Get("Origin") != "" {
		http.Error(w, "Furci: not allowed", http.StatusForbidden)
		return
	}
	host := req.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "" || !isLoopbackHost(host) {
		http.Error(w, "Furci: not allowed", http.StatusForbidden)
		return
	}
	if req.Method == http.MethodHead && req.URL.Path == "/" && r.openLink != nil {
		if blocked, _ := r.IsSoftBlocked(); !blocked {
			w.Header().Set(openLinkHeader, "1")
		}
	}
	http.Error(w, "Furci Local Relay Ready", http.StatusOK)
}

func (r *RelayServer) handlePlainHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("X-Furci-Relay", "1")
	if req.URL.Host == "" {
		r.handleLocalStatusOrOpenLink(w, req)
		return
	}
	if blocked, reason := r.IsSoftBlocked(); blocked {
		msg := "Furci Gateway Fail-Closed"
		if reason != "" {
			msg += ": " + reason
		}
		http.Error(w, msg, http.StatusServiceUnavailable)
		return
	}

	if isWebSocketUpgrade(req) {
		r.handlePlainWebSocketUpgrade(w, req)
		return
	}

	defaultPort := "80"
	if strings.EqualFold(req.URL.Scheme, "https") {
		defaultPort = "443"
	}
	targetHost, targetPort, _, ok := parseRelayHostPort(req.URL.Host, defaultPort)
	if !ok {
		http.Error(w, "Furci: invalid target host", http.StatusBadRequest)
		return
	}
	if isDisallowedRelayTarget(targetHost, targetPort, r.Port()) {
		http.Error(w, "Furci: disallowed relay target", http.StatusForbidden)
		return
	}

	offload := r.shouldOffloadNonClaude(req.URL.Host)
	if !offload && !r.checkHostAllowed(req.URL.Host) {
		http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
		return
	}
	r.activeTunnels.Add(1)
	defer r.activeTunnels.Add(-1)

	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Connection", probeHeader} {
		outReq.Header.Del(h)
	}

	meter := r.activeMeter()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			epoch := r.tunnelEpoch.Load()
			if offload {
				dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
				conn, hadLocalProxy, err := r.dialSidecarLocalProxy(dialCtx, addr)
				cancel()
				if err == nil {
					if err := r.trackTunnel(epoch, conn); err != nil {
						return nil, err
					}
					return &trackedRelayConn{
						Conn: conn,
						untrack: func() {
							r.untrackConn(conn)
						},
					}, nil
				}
				if isCallerCanceled(ctx) {
					return nil, ctx.Err()
				}
				if hadLocalProxy {
					return nil, err
				}
				if r.AllowClaudeOnly() {
					meter.RecordBlocked()
					return nil, errBlockedByAllowClaudeOnly
				}
				meter.RecordAllowed()
				fbCtx, fbCancel := context.WithTimeout(ctx, 12*time.Second)
				conn, err = r.dialTarget(fbCtx, addr, false)
				fbCancel()
				if err != nil {
					return nil, err
				}
				if tracked, ok := conn.(*healthTrackedConn); ok && tracked.switchedRoute {
					epoch = tracked.epoch
				}
				wrapped := meter.WrapConn(conn)
				if err := r.trackTunnel(epoch, wrapped); err != nil {
					return nil, err
				}
				return &trackedRelayConn{
					Conn: wrapped,
					untrack: func() {
						r.untrackConn(wrapped)
					},
				}, nil
			}
			conn, err := r.dialTarget(ctx, addr, true)
			if err != nil {
				return nil, err
			}
			if tracked, ok := conn.(*healthTrackedConn); ok && tracked.switchedRoute {
				epoch = tracked.epoch
			}
			wrapped := meter.WrapConn(conn)
			if err := r.trackTunnel(epoch, wrapped); err != nil {
				return nil, err
			}
			return &trackedRelayConn{
				Conn: wrapped,
				untrack: func() {
					r.untrackConn(wrapped)
				},
			}, nil
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		if errors.Is(err, errBlockedByAllowClaudeOnly) {
			http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
			return
		}
		var sbErr softBlockedError
		if errors.As(err, &sbErr) {
			http.Error(w, sbErr.Error(), http.StatusServiceUnavailable)
			return
		}
		if errors.Is(err, errGatewaySoftBlocked) {
			http.Error(w, errGatewaySoftBlocked.Error(), http.StatusServiceUnavailable)
			return
		}
		r.writeRelayError(w, err)
		return
	}
	defer resp.Body.Close()

	stripHopByHopAndInternalResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	copyWithFlush(w, resp.Body)
}

func (r *RelayServer) handlePlainWebSocketUpgrade(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("X-Furci-Relay", "1")
	if blocked, reason := r.IsSoftBlocked(); blocked {
		msg := "Furci Gateway Fail-Closed"
		if reason != "" {
			msg += ": " + reason
		}
		http.Error(w, msg, http.StatusServiceUnavailable)
		return
	}

	if strings.EqualFold(req.URL.Scheme, "https") || strings.EqualFold(req.URL.Scheme, "wss") {
		http.Error(w, "Furci: proxy-form https/wss WebSocket upgrade requires CONNECT", http.StatusBadRequest)
		return
	}
	targetHost, targetPort, targetAddr, ok := parseRelayHostPort(req.URL.Host, "80")
	if !ok {
		http.Error(w, "Furci: invalid WebSocket target host", http.StatusBadRequest)
		return
	}
	if isDisallowedRelayTarget(targetHost, targetPort, r.Port()) {
		http.Error(w, "Furci: disallowed relay target", http.StatusForbidden)
		return
	}

	offload := r.shouldOffloadNonClaude(targetAddr)
	if !offload && !r.checkHostAllowed(targetAddr) {
		http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
		return
	}
	r.activeTunnels.Add(1)
	defer r.activeTunnels.Add(-1)

	epoch := r.tunnelEpoch.Load()
	var upConn net.Conn
	var err error
	offloaded := false

	if offload {
		dialCtx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
		var hadLocalProxy bool
		upConn, hadLocalProxy, err = r.dialSidecarLocalProxy(dialCtx, targetAddr)
		cancel()
		if err == nil {
			offloaded = true
		} else if isCallerCanceled(req.Context()) {
			return
		} else if hadLocalProxy {
			r.writeRelayError(w, err)
			return
		} else if r.AllowClaudeOnly() {
			r.activeMeter().RecordBlocked()
			http.Error(w, "Furci: Blocked non-Claude domain by AllowClaudeOnly policy", http.StatusForbidden)
			return
		} else {
			r.activeMeter().RecordAllowed()
			fbCtx, fbCancel := context.WithTimeout(req.Context(), 12*time.Second)
			upConn, err = r.dialTarget(fbCtx, targetAddr, false)
			fbCancel()
			if err != nil {
				r.writeRelayError(w, err)
				return
			}
		}
	} else {
		dialCtx, cancel := context.WithTimeout(req.Context(), 12*time.Second)
		upConn, err = r.dialTarget(dialCtx, targetAddr, true)
		cancel()
		if err != nil {
			r.writeRelayError(w, err)
			return
		}
	}

	if !offloaded {
		if tracked, ok := upConn.(*healthTrackedConn); ok && tracked.switchedRoute {
			epoch = tracked.epoch
		}
		upConn = r.activeMeter().WrapConn(upConn)
	}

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

	if r.trackTunnel(epoch, clientConn, upConn) != nil {
		return
	}
	defer r.untrackConn(clientConn)
	defer r.untrackConn(upConn)

	// Rewrite proxy-form URL to origin-form while strictly preserving Upgrade / Connection / Sec-WebSocket-*.
	outReq := req.Clone(context.Background())
	outReq.RequestURI = ""
	outReq.Host = req.URL.Host
	if outReq.Host == "" {
		outReq.Host = req.Host
	}
	outReq.URL.Scheme = ""
	outReq.URL.Host = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", probeHeader} {
		outReq.Header.Del(h)
	}
	if err := outReq.Write(upConn); err != nil {
		_ = clientConn.Close()
		_ = upConn.Close()
		return
	}
	if clientBuf != nil && clientBuf.Reader.Buffered() > 0 {
		buffered := make([]byte, clientBuf.Reader.Buffered())
		n, _ := clientBuf.Read(buffered)
		if n > 0 {
			_, _ = upConn.Write(buffered[:n])
		}
	}

	spliceBidirectional(clientConn, upConn)
}

func copyWithFlush(w http.ResponseWriter, src io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	if !canFlush {
		_, _ = io.Copy(w, src)
		return
	}
	buf := make([]byte, 32*1024)
	for {
		n, rErr := src.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				return
			}
			flusher.Flush()
		}
		if rErr != nil {
			return
		}
	}
}

// dialTarget opens a connection to targetAddr. With checkExit, one to Claude's sites has to pass the
// ExitJudge first. A dedicated IP is its own exit, there is nothing to ask.
func (r *RelayServer) dialTarget(ctx context.Context, targetAddr string, checkExit bool) (net.Conn, error) {
	if r.BackendMode() == BackendLocalAuto {
		return r.dialLocalGatewayTarget(ctx, targetAddr, checkExit)
	}
	return r.dialUpstreamTarget(ctx, targetAddr)
}

func (r *RelayServer) wrapHealthConn(conn net.Conn, targetAddr, routeKey string, isBackup, isChain bool, localAddr string) net.Conn {
	if conn == nil {
		return nil
	}
	return &healthTrackedConn{
		Conn:      conn,
		relay:     r,
		epoch:     r.tunnelEpoch.Load(),
		toClaude:  isClaudeCoreHost(targetAddr),
		routeKey:  routeKey,
		isBackup:  isBackup,
		isChain:   isChain,
		localAddr: localAddr,
	}
}

type healthTrackedConn struct {
	net.Conn
	relay         *RelayServer
	epoch         uint64 // the relay's tunnelEpoch when this was dialed
	switchedRoute bool   // true only when THIS dial itself triggered failover/failback CloseAllTunnels
	toClaude      bool   // one of Claude's own sites, the only ones that tell on a route
	ownProbe      bool   // a check of Furci's
	routeKey      string
	isBackup      bool
	isChain       bool
	localAddr     string
	clientSent    atomic.Int64
	upstreamRx    atomic.Int64
	rxNoted       atomic.Bool
	closed        atomic.Bool
}

func (c *healthTrackedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.upstreamRx.Add(int64(n))
		now := time.Now().UnixNano()
		c.relay.lastUpstreamRxAt.Store(now)
		if c.toClaude && !c.ownProbe {
			c.relay.lastClaudeRxAt.Store(now)
		}
		c.relay.zeroByteTunnels.Store(0)
		if c.rxNoted.CompareAndSwap(false, true) && (c.routeKey != "" || c.localAddr != "" || c.isChain) {
			c.relay.noteRoutePayloadRx(c.routeKey, c.toClaude, c.isBackup, c.isChain, c.localAddr)
		}
	}
	return n, err
}

func (c *healthTrackedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.clientSent.Add(int64(n))
	}
	return n, err
}

func (c *healthTrackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *healthTrackedConn) Close() error {
	err := c.Conn.Close()
	if c.closed.CompareAndSwap(false, true) {
		cutByRelay := c.relay.tunnelEpoch.Load() != c.epoch
		if c.clientSent.Load() >= zeroByteMinClientBytes && c.upstreamRx.Load() == 0 && !cutByRelay {
			c.relay.zeroByteTunnels.Add(1)
			// Clash answers CONNECT before it tries the site, so a site it blocks or cannot
			// reach also ends like this: only Claude's own say anything about the route.
			if c.routeKey != "" && c.toClaude {
				c.relay.noteRouteZeroByte(c.routeKey, c.isBackup, c.isChain, c.localAddr)
			}
		}
	}
	return err
}

func (r *RelayServer) discoverLocalProfiles(ctx context.Context, selfPort int) []ProxyProfile {
	r.mu.RLock()
	backendMode := r.backendMode
	pinManualPort := r.pinManualPort
	sysEndpointsFn := r.sysEndpointsFn
	sysPortFn := r.sysPortFn
	customPortFn := r.customPortFn
	reg := r.registry
	r.mu.RUnlock()

	if reg == nil {
		r.mu.Lock()
		if r.registry == nil {
			r.registry = NewLocalProxyRegistry(selfPort)
		}
		reg = r.registry
		r.mu.Unlock()
	} else if selfPort > 0 {
		reg.SetExcludePort(selfPort)
	}

	// Keep discovery independent of ultra-short caller cancellation unless already canceled,
	// bounded strictly by registryProbeBudget (<300ms).
	if ctx != nil && ctx.Err() != nil {
		return nil
	}
	discCtx := context.Background()

	// Strict manual local port pinning in BackendLocalAuto: probe ONLY 127.0.0.1:<pinManualPort>.
	if backendMode == BackendLocalAuto && pinManualPort > 0 {
		return reg.DiscoverPinned(discCtx, pinManualPort)
	}

	var sysEndpoints []LocalProxyEndpoint
	if sysEndpointsFn != nil {
		sysEndpoints = sysEndpointsFn()
	} else if sysPortFn != nil {
		if p := sysPortFn(); p > 0 && p <= 65535 && p != selfPort && !IsGuardRelayPort(p) {
			sysEndpoints = []LocalProxyEndpoint{{Host: "127.0.0.1", Port: p, Source: "system"}}
		}
	}
	customPort := 0
	if customPortFn != nil {
		customPort = customPortFn()
	}

	return reg.Discover(discCtx, sysEndpoints, customPort)
}

func (r *RelayServer) isLocalProxyBackedOff(addr string) bool {
	r.mu.RLock()
	until := r.localProxyBackoff[addr]
	r.mu.RUnlock()
	return !until.IsZero() && time.Now().Before(until)
}

func (r *RelayServer) markLocalProxyBackoff(addr string) {
	r.mu.Lock()
	if r.localProxyBackoff == nil {
		r.localProxyBackoff = make(map[string]time.Time)
	}
	r.localProxyBackoff[addr] = time.Now().Add(localProxyCooldownDuration)
	r.mu.Unlock()
}

func (r *RelayServer) clearLocalProxyBackoff(addr string) {
	r.mu.Lock()
	delete(r.localProxyBackoff, addr)
	r.mu.Unlock()
}

// clearLocalProxyDialBackoff clears dial-failure cooldown for addr unless the route currently
// has Claude refused or answered with nothing (in which case only Claude's own payload clears it).
func (r *RelayServer) clearLocalProxyDialBackoff(routeKey, addr string) {
	r.mu.Lock()
	st := r.routeStats[routeKey]
	if st == nil || (st.zeroBytes == 0 && st.refusals < claudeRefusalThreshold) {
		delete(r.localProxyBackoff, addr)
	}
	r.mu.Unlock()
}

// noteRoutePayloadRx clears the zero-byte and refusal counters and the backoff of a route once
// real payload bytes (n > 0) came back from one of Claude's own sites, which are what the counters
// are about. For the way through a local proxy to a node, bytes from any site show that it works.
func (r *RelayServer) noteRoutePayloadRx(routeKey string, toClaude, isBackup, isChain bool, localAddr string) {
	r.mu.Lock()
	if routeKey != "" && toClaude {
		if st := r.routeStats[routeKey]; st != nil {
			st.zeroBytes = 0
			st.refusals = 0
			st.backoffUntil = time.Time{}
		}
		if !isBackup && !r.usingBackup {
			r.primaryFailures = 0
		}
	}
	if isChain {
		if isBackup {
			r.backupChainFailedAt = time.Time{}
			r.backupChainFailCount = 0
		} else {
			r.chainFailedAt = time.Time{}
			r.chainFailCount = 0
		}
	}
	if localAddr != "" && toClaude {
		delete(r.localProxyBackoff, localAddr)
	}
	r.mu.Unlock()
}

// blamesLocalProxy reports whether a failed dial of targetAddr counts against the local proxy it
// went through, for the gateway to move on to another one, and with it to another exit. A proxy
// that cannot be used at all is at fault whatever the site. Once it took the request, only Claude's
// own sites tell, as any other may simply be down or blocked: no answer until the time was up counts
// at once, being refused or dropped only after a few times in a row, as it also happens in passing,
// say while the user switches the proxy to another node.
func (r *RelayServer) blamesLocalProxy(routeKey string, err error, timedOut bool, targetAddr string) bool {
	var down proxyDownError
	if errors.As(err, &down) || isProxyAuthError(err) {
		return true
	}
	if !isClaudeCoreHost(targetAddr) {
		return false
	}
	if timedOut {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.routeStats == nil {
		r.routeStats = make(map[string]*routeHealthState)
	}
	st := r.routeStats[routeKey]
	if st == nil {
		st = &routeHealthState{}
		r.routeStats[routeKey] = st
	}
	st.refusals++
	return st.refusals >= claudeRefusalThreshold
}

// orderLocalProfiles returns the usable ones of profiles in the order the gateway tries them: those
// that failed a moment ago come last.
func (r *RelayServer) orderLocalProfiles(profiles []ProxyProfile) []ProxyProfile {
	var ordered, cooled []ProxyProfile
	for _, p := range profiles {
		switch {
		case !p.IsUsable():
		case r.isLocalProxyBackedOff(p.Addr()):
			cooled = append(cooled, p)
		default:
			ordered = append(ordered, p)
		}
	}
	return append(ordered, cooled...)
}

// NextLocalProxy returns the local proxy ("host:port") the gateway would try first for a new
// connection now, "" if there is none.
func (r *RelayServer) NextLocalProxy() string {
	ordered := r.orderLocalProfiles(r.discoverLocalProfiles(context.Background(), r.Port()))
	if len(ordered) == 0 {
		return ""
	}
	return ordered[0].Addr()
}

// dialSidecarLocalProxy attempts to dial targetAddr through a discovered non-Furci local/system
// proxy without mutating activeRoute, lastDialErr, lastChainPort, TrafficMeter, or Claude route
// health / watchdog state.
//
// Returns (conn, true, nil) on success; (nil, true, err) when a reachable local proxy answered
// with a site-level error (e.g., target refused/blocked/unreachable); and (nil, false, err) when
// no usable local proxy exists or all candidates failed as down/unreachable.
func (r *RelayServer) dialSidecarLocalProxy(ctx context.Context, targetAddr string) (net.Conn, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	selfPort := r.Port()
	profiles := r.discoverLocalProfiles(ctx, selfPort)
	if ctx.Err() != nil {
		return nil, false, ctx.Err()
	}

	ordered := r.orderLocalProfiles(profiles)
	if len(ordered) == 0 {
		return nil, false, errors.New("未检测到可用的本地代理端口")
	}

	var lastErr error
	triedAny := false
	for _, prof := range ordered {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, false, lastErr
			}
			return nil, false, ctx.Err()
		}
		if prof.SelfLoop || (prof.IsLoopback() && (prof.Port == selfPort || IsGuardRelayPort(prof.Port))) {
			continue
		}
		triedAny = true
		conn, err := dialViaLocalProxyProfile(ctx, prof, targetAddr)
		if err == nil {
			return conn, true, nil
		}
		if isCallerCanceled(ctx) {
			return nil, false, ctx.Err()
		}
		err = asSiteError(err)
		lastErr = err
		if isSiteError(err) {
			return nil, true, err
		}
		var down proxyDownError
		if errors.As(err, &down) || isProxyAuthError(err) {
			continue
		}
	}

	if triedAny && !isCallerCanceled(ctx) {
		if r.registry != nil {
			r.registry.Invalidate()
		}
	}
	if lastErr == nil {
		lastErr = errors.New("未检测到可用的本地代理端口")
	}
	return nil, false, lastErr
}

func (r *RelayServer) dialLocalGatewayTarget(ctx context.Context, targetAddr string, checkExit bool) (net.Conn, error) {
	selfPort := r.Port()
	profiles := r.discoverLocalProfiles(ctx, selfPort)
	if ctx.Err() != nil {
		if !isCallerCanceled(ctx) {
			r.recordDialResult(ctx.Err())
		}
		return nil, ctx.Err()
	}

	ordered := r.orderLocalProfiles(profiles)
	if len(ordered) == 0 {
		needsAuth := func(p ProxyProfile) bool { return p.RequiresAuth && !p.SelfLoop }
		if i := slices.IndexFunc(profiles, needsAuth); i >= 0 {
			err := fmt.Errorf("本地代理 %s 需要账号密码认证", profiles[i].Addr())
			if !isCallerCanceled(ctx) {
				r.recordDialResult(err)
			}
			return nil, err
		}
		err := errors.New("未检测到可用的本地代理端口")
		if !isCallerCanceled(ctx) {
			r.recordDialResult(err)
		}
		return nil, err
	}

	var lastErr error
	for i, prof := range ordered {
		if ctx.Err() != nil {
			lastErr = ctx.Err()
			break
		}
		addr := prof.Addr()
		rKey := "local:" + addr
		started := time.Now()
		if checkExit {
			if check := r.checkExit(prof, targetAddr); check != nil {
				if refusal := check.wait(ctx); refusal != nil {
					return nil, refusal
				}
			}
		}
		conn, err := dialViaLocalProxyProfile(ctx, prof, targetAddr)
		if err == nil {
			r.clearLocalProxyDialBackoff(rKey, addr)
			r.lastChainPort.Store(int32(prof.Port))
			summary := fmt.Sprintf("本地代理 %s (%s)", addr, prof.Proto)
			r.noteActiveRoute(rKey, summary, prof.Host, prof.Port)
			r.recordDialResult(nil)
			return r.wrapHealthConn(conn, targetAddr, rKey, false, false, addr), nil
		}
		timedOut := ctx.Err() != nil || isTimeout(err)
		if i > 0 && timedOut && time.Since(started) < fairProxyDialTime {
			break
		}
		err = asSiteError(err)
		lastErr = err
		if isCallerCanceled(ctx) {
			break
		}
		if !r.blamesLocalProxy(rKey, err, timedOut, targetAddr) {
			// The site's own trouble, or a passing one: tell the caller, and keep the exit.
			r.recordDialOutcome(err, targetAddr)
			return nil, err
		}
		r.markLocalProxyBackoff(addr)
	}

	if lastErr == nil {
		lastErr = errors.New("本地代理转发失败")
	}
	if !isCallerCanceled(ctx) {
		if r.registry != nil {
			r.registry.Invalidate()
		}
		r.recordDialResult(lastErr)
	}
	return nil, lastErr
}

// dialUpstreamTarget reaches targetAddr through the dedicated IP: the primary node, or the backup
// once the primary failed Claude's own sites a few times in a row. Other sites use the same node
// and have no say in which, as they may be down, slow or blocked by themselves.
func (r *RelayServer) dialUpstreamTarget(ctx context.Context, targetAddr string) (net.Conn, error) {
	now := time.Now()
	toClaude := isClaudeCoreHost(targetAddr)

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
			if err == nil || !isCallerCanceled(ctx) {
				r.recordDialOutcome(err, targetAddr)
			}
			return conn, err
		}
		err := fmt.Errorf("专属 IP 未配置")
		if !isCallerCanceled(ctx) {
			r.recordDialResult(err)
		}
		return nil, err
	}

	hasBackup := backup.IsValid()

	// Sticky backup mode: stay on BackupUpstream until the 5-minute primary retry window elapses.
	// Single-flight guard ensures only one concurrent Claude dial probes the primary so dials
	// do not stampede or clobber a concurrent UpdateUpstream swap.
	if usingBackup && hasBackup {
		primaryKey := primary.Key()
		shouldProbePrimary := false
		if toClaude && now.Sub(backupSince) >= retryInterval {
			r.mu.Lock()
			if r.usingBackup && r.upstream.Key() == primaryKey && !r.primaryRecoveryProbing && time.Since(r.backupSince) >= retryInterval {
				r.primaryRecoveryProbing = true
				shouldProbePrimary = true
			}
			r.mu.Unlock()
		}
		if !shouldProbePrimary {
			conn, err := r.dialSingleNode(ctx, backup, true, selfPort, targetAddr)
			if err == nil || !isCallerCanceled(ctx) {
				r.recordDialOutcome(err, targetAddr)
			}
			return conn, err
		}

		epochBeforeDial := r.tunnelEpoch.Load()
		conn, err := r.dialSingleNode(ctx, primary, false, selfPort, targetAddr)
		if err == nil {
			if failedBack := r.notePrimaryReachedClaudeForKey(primaryKey, true); failedBack {
				if tracked, ok := conn.(*healthTrackedConn); ok && r.tunnelEpoch.Load() == epochBeforeDial+1 {
					tracked.epoch = epochBeforeDial + 1
					tracked.switchedRoute = true
				}
			}
			r.recordDialResult(nil)
			return conn, nil
		}
		if isCallerCanceled(ctx) {
			r.mu.Lock()
			r.primaryRecoveryProbing = false
			r.mu.Unlock()
			return nil, err
		}
		r.mu.Lock()
		r.primaryRecoveryProbing = false
		if r.upstream.Key() == primaryKey && r.backup.IsValid() {
			r.usingBackup = true
			r.backupSince = time.Now()
		}
		r.mu.Unlock()
		if ctx.Err() != nil {
			r.recordDialResult(err)
			return nil, err
		}
		bConn, bErr := r.dialSingleNode(ctx, backup, true, selfPort, targetAddr)
		if bErr == nil || !isCallerCanceled(ctx) {
			r.recordDialResult(bErr)
		}
		return bConn, bErr
	}

	// Normal mode: 100% sticky to primary static IP
	primaryKey := primary.Key()
	conn, err := r.dialSingleNode(ctx, primary, false, selfPort, targetAddr)
	if err == nil {
		// Only reset primaryFailures on dial success when there is no active primary
		// blackhole streak; optimistic CONNECT 200 on a blackholed primary must not
		// clear zero-byte primaryFailures (real payload bytes clear it via noteRoutePayloadRx).
		if toClaude && r.zeroByteTunnels.Load() == 0 {
			r.notePrimaryReachedClaudeForKey(primaryKey, false)
		}
		r.recordDialResult(nil)
		return conn, nil
	}

	if isCallerCanceled(ctx) {
		return nil, err
	}
	if !toClaude {
		r.recordDialOutcome(err, targetAddr)
		return nil, err
	}

	r.mu.Lock()
	var transitionedToBackup bool
	var alreadyUsingBackup bool
	if r.upstream.Key() == primaryKey {
		if r.usingBackup && r.backup.IsValid() {
			alreadyUsingBackup = true
		} else {
			r.primaryFailures++
			fails := r.primaryFailures
			if hasBackup && r.backup.IsValid() && !r.usingBackup && fails >= defaultPrimaryFailoverThreshold {
				r.usingBackup = true
				r.backupSince = time.Now()
				r.routeGeneration.Add(1)
				transitionedToBackup = true
			}
		}
	}
	r.mu.Unlock()

	if transitionedToBackup {
		r.CloseAllTunnels()
		AppendEvent("warn", "主静态 IP 连续异常，已切换备用节点", backup.MaskedSummary())
	}
	if transitionedToBackup || alreadyUsingBackup {
		if ctx.Err() != nil {
			r.recordDialResult(err)
			return nil, err
		}
		epochBeforeBackupDial := r.tunnelEpoch.Load()
		bConn, bErr := r.dialSingleNode(ctx, backup, true, selfPort, targetAddr)
		if bErr == nil {
			if transitionedToBackup {
				if tracked, ok := bConn.(*healthTrackedConn); ok && r.tunnelEpoch.Load() == epochBeforeBackupDial {
					tracked.epoch = epochBeforeBackupDial
					tracked.switchedRoute = true
				}
			}
			r.recordDialResult(nil)
			return bConn, nil
		}
		combErr := fmt.Errorf("主节点与备用节点均连接失败 (主: %v; 备: %v)", err, bErr)
		if !isCallerCanceled(ctx) {
			r.recordDialResult(combErr)
		}
		return nil, combErr
	}
	r.recordDialResult(err)
	return nil, err
}

// notePrimaryReachedClaudeForKey puts the primary node, which just reached Claude, back in use
// if primaryKey still matches the configured primary upstream, cutting stale backup tunnels on failback.
func (r *RelayServer) notePrimaryReachedClaudeForKey(primaryKey string, clearRecoveryProbe bool) bool {
	r.mu.Lock()
	if clearRecoveryProbe {
		r.primaryRecoveryProbing = false
	}
	failedBack := false
	if r.upstream.Key() == primaryKey {
		r.primaryFailures = 0
		if r.usingBackup {
			r.usingBackup = false
			r.backupSince = time.Time{}
			r.routeGeneration.Add(1)
			failedBack = true
		}
	}
	r.mu.Unlock()
	if failedBack {
		r.CloseAllTunnels()
	}
	return failedBack
}

// notePrimaryReachedClaude puts the primary node, which just reached Claude, back in use.
func (r *RelayServer) notePrimaryReachedClaude() {
	r.mu.RLock()
	pk := r.upstream.Key()
	r.mu.RUnlock()
	r.notePrimaryReachedClaudeForKey(pk, false)
}

// DialUpstream connects to addr through the active backend (dedicated IP or local gateway),
// without the Claude-only domain lock (for the guard's own internal requests like updates).
// Its signature matches http.Transport's DialContext; network is always TCP.
func (r *RelayServer) DialUpstream(ctx context.Context, _ string, addr string) (net.Conn, error) {
	return r.dialTarget(ctx, addr, false)
}

func (r *RelayServer) noteRouteZeroByte(routeKey string, isBackup, isChain bool, localAddr string) {
	var transitionedToBackup bool
	var backupSummary string

	r.mu.Lock()
	if r.routeStats == nil {
		r.routeStats = make(map[string]*routeHealthState)
	}
	st := r.routeStats[routeKey]
	if st == nil {
		st = &routeHealthState{}
		r.routeStats[routeKey] = st
	}
	st.zeroBytes++
	zb := st.zeroBytes
	if zb >= zeroByteTripThreshold {
		if !isChain && localAddr == "" {
			st.backoffUntil = time.Now().Add(directRouteZeroByteBackoff)
		}
		if r.backendMode != BackendLocalAuto && !isBackup && !r.usingBackup {
			r.primaryFailures++
			if r.backup.IsValid() && r.primaryFailures >= defaultPrimaryFailoverThreshold {
				r.usingBackup = true
				r.backupSince = time.Now()
				r.routeGeneration.Add(1)
				transitionedToBackup = true
				backupSummary = r.backup.MaskedSummary()
			}
		}
	}
	r.mu.Unlock()

	if zb >= zeroByteTripThreshold {
		if isChain {
			r.noteChainRoute(isBackup, false)
		}
		if localAddr != "" {
			r.markLocalProxyBackoff(localAddr)
		}
	}
	if transitionedToBackup {
		r.CloseAllTunnels()
		AppendEvent("warn", "主静态 IP 连续黑洞无回包，已切换备用节点", backupSummary)
	}
}

func (r *RelayServer) noteRouteSuccess(routeKey string, elapsed time.Duration) {
	ms := float64(elapsed.Milliseconds())
	if ms < 1 {
		ms = 1
	}
	r.mu.Lock()
	if r.routeStats == nil {
		r.routeStats = make(map[string]*routeHealthState)
	}
	st := r.routeStats[routeKey]
	if st == nil {
		st = &routeHealthState{ewmaMs: ms}
		r.routeStats[routeKey] = st
	} else {
		if st.ewmaMs == 0 {
			st.ewmaMs = ms
		} else {
			st.ewmaMs = 0.7*st.ewmaMs + 0.3*ms
		}
		st.consecFails = 0
		// Do NOT reset st.zeroBytes or zero-byte backoff on dial/CONNECT 200 alone;
		// only real upstream payload bytes (noteRoutePayloadRx) clear blackhole state.
		if st.zeroBytes == 0 {
			st.backoffUntil = time.Time{}
		}
	}
	r.mu.Unlock()
}

func (r *RelayServer) isDirectOSPenalized(key string) bool {
	r.mu.RLock()
	st := r.routeStats[key]
	var until time.Time
	if st != nil {
		until = st.backoffUntil
	}
	r.mu.RUnlock()
	return !until.IsZero() && time.Now().Before(until)
}

// dialSingleNode connects to node u using RouteRacer:
//   - RouteChain (healthy local proxies from LocalProxyRegistry) stays primary in DialAuto
//     unless currently in exponential backoff, when the direct routes go first.
//   - Staggered concurrent fallback (1.8s default per critic #9, or test chainAttemptTimeout)
//     launches RouteDirectOS / RouteDirectBypass if RouteChain stalls, or immediately on fast error.
//   - An answer of the node itself, about the account or the site, short-circuits all routes.
func (r *RelayServer) dialSingleNode(ctx context.Context, u UpstreamConfig, isBackup bool, selfPort int, targetAddr string) (net.Conn, error) {
	dialMode := strings.ToLower(strings.TrimSpace(u.DialMode))
	if dialMode == "" {
		dialMode = DialAuto
	}

	isLoopbackUpstream := isLoopbackHost(u.Host)
	if isLoopbackUpstream || dialMode == DialDirect {
		conn, summary, routeKey, err := r.dialDirectRoutes(ctx, u, isBackup, isLoopbackUpstream, targetAddr)
		r.lastChainPort.Store(0)
		if err != nil {
			return nil, err
		}
		if isBackup {
			summary = "备用节点 · " + summary
		}
		r.noteActiveRoute(routeKey, summary, "", 0)
		return r.wrapHealthConn(conn, targetAddr, routeKey, isBackup, false, ""), nil
	}

	profiles := r.discoverChainProfiles(ctx, selfPort)
	if dialMode == DialChain {
		if len(profiles) == 0 {
			r.lastChainPort.Store(0)
			return nil, fmt.Errorf("未检测到运行中的本地代理软件，无法借道连接专属 IP")
		}
		conn, prof, err := r.dialChainProfiles(ctx, u, isBackup, profiles, targetAddr)
		if err != nil {
			r.lastChainPort.Store(int32(profiles[0].Port))
			return nil, err
		}
		r.lastChainPort.Store(int32(prof.Port))
		summary := fmt.Sprintf("借道 :%d", prof.Port)
		if !prof.IsLoopback() {
			summary = fmt.Sprintf("借道 %s", prof.Addr())
		}
		if isBackup {
			summary = "备用节点 · " + summary
		}
		rKey := fmt.Sprintf("chain:%s:%s", u.Key(), prof.Addr())
		r.noteActiveRoute(rKey, summary, prof.Host, prof.Port)
		return r.wrapHealthConn(conn, targetAddr, rKey, isBackup, true, prof.Addr()), nil
	}

	// DialAuto with no local proxy available: go direct directly.
	if len(profiles) == 0 {
		conn, summary, routeKey, err := r.dialDirectRoutes(ctx, u, isBackup, false, targetAddr)
		r.lastChainPort.Store(0)
		if err != nil {
			return nil, err
		}
		if isBackup {
			summary = "备用节点 · " + summary
		}
		r.noteActiveRoute(routeKey, summary, "", 0)
		return r.wrapHealthConn(conn, targetAddr, routeKey, isBackup, false, ""), nil
	}

	if r.isChainBackedOff(isBackup) {
		return r.raceDirectPrimaryAuto(ctx, u, isBackup, profiles, targetAddr)
	}

	// RouteChain is primary: race against direct fallback using staggered delay.
	return r.raceChainPrimaryAuto(ctx, u, isBackup, profiles, targetAddr)
}

type chainOutcome struct {
	conn net.Conn
	prof ProxyProfile
	err  error
}

type directOutcome struct {
	conn     net.Conn
	summary  string
	routeKey string
	err      error
}

// startChainDial dials the node through the local proxies. That is bounded by deadline and detached from
// ctx, so even if a short-timeout probe gives up, the relay still learns whether the local proxy route
// can reach the node.
func (r *RelayServer) startChainDial(
	ctx context.Context,
	deadline time.Time,
	u UpstreamConfig,
	isBackup bool,
	profiles []ProxyProfile,
	targetAddr string,
) <-chan chainOutcome {
	done := make(chan chainOutcome, 1)
	go func() {
		attemptCtx, cancel := context.WithDeadline(context.WithoutCancel(ctx), deadline)
		defer cancel()
		conn, prof, err := r.dialChainProfiles(attemptCtx, u, isBackup, profiles, targetAddr)
		if err == nil {
			r.noteChainDialSuccess(fmt.Sprintf("chain:%s:%s", u.Key(), prof.Addr()), isBackup)
		} else if !nodeAnswered(err) {
			r.noteChainRoute(isBackup, false)
		}
		done <- chainOutcome{conn: conn, prof: prof, err: err}
	}()
	return done
}

// raceDirectPrimaryAuto dials the node while the way through the local proxy rests after failures:
// directly first, and through the local proxy as well once that fails or takes longer than the stagger.
// A direct dial may hang until the caller has given up, as it does behind a VPN interface. Were the
// local proxy to wait for its end, one that works again would go unnoticed until its rest is over.
func (r *RelayServer) raceDirectPrimaryAuto(
	ctx context.Context,
	u UpstreamConfig,
	isBackup bool,
	profiles []ProxyProfile,
	targetAddr string,
) (net.Conn, error) {
	primaryChainPort := profiles[0].Port
	named := func(summary string) string {
		if isBackup {
			return "备用节点 · " + summary
		}
		return summary
	}

	directCtx, cancelDirect := context.WithCancel(ctx)
	defer cancelDirect()
	directDone := make(chan directOutcome, 1)
	go func() {
		conn, summary, rKey, err := r.dialDirectRoutes(directCtx, u, isBackup, false, targetAddr)
		directDone <- directOutcome{conn: conn, summary: summary, routeKey: rKey, err: err}
	}()

	var chainDone <-chan chainOutcome // nil until that dial begins
	startChain := func() {
		if chainDone != nil {
			return
		}
		// It has the caller's time, and in any case what the race it leads otherwise gives it.
		deadline := time.Now().Add(r.autoChainAttemptTimeout())
		if d, ok := ctx.Deadline(); ok && d.After(deadline) {
			deadline = d
		}
		chainDone = r.startChainDial(ctx, deadline, u, isBackup, profiles, targetAddr)
	}

	var directErr, chainErr error
	// leave closes what the dials that are still under way open.
	leave := func(direct, chain bool) {
		cancelDirect()
		if direct {
			go func() {
				if d := <-directDone; d.conn != nil {
					_ = d.conn.Close()
				}
			}()
		}
		if chain && chainDone != nil {
			go func() {
				if c := <-chainDone; c.conn != nil {
					_ = c.conn.Close()
				}
			}()
		}
	}

	stagger := time.NewTimer(r.autoChainStagger())
	defer stagger.Stop()

	for directErr == nil || chainErr == nil {
		pendingDirect, pendingChain := directDone, chainDone
		if directErr != nil {
			pendingDirect = nil
		}
		if chainErr != nil {
			pendingChain = nil
		}
		select {
		case <-ctx.Done():
			leave(directErr == nil, chainErr == nil)
			if chainDone == nil {
				r.lastChainPort.Store(0)
			}
			return nil, ctx.Err()

		case <-stagger.C:
			startChain()

		case d := <-pendingDirect:
			if d.err == nil {
				leave(false, chainErr == nil)
				if ctx.Err() != nil {
					_ = d.conn.Close()
					return nil, ctx.Err()
				}
				r.lastChainPort.Store(0)
				r.noteActiveRoute(d.routeKey, named(d.summary), "", 0)
				return r.wrapHealthConn(d.conn, targetAddr, d.routeKey, isBackup, false, ""), nil
			}
			if nodeAnswered(d.err) || ctx.Err() != nil {
				leave(false, chainErr == nil)
				r.lastChainPort.Store(0)
				return nil, d.err
			}
			directErr = d.err
			startChain()

		case c := <-pendingChain:
			if c.err == nil {
				leave(directErr == nil, false)
				if ctx.Err() != nil {
					_ = c.conn.Close()
					return nil, ctx.Err()
				}
				r.lastChainPort.Store(int32(c.prof.Port))
				summary := fmt.Sprintf("借道 :%d", c.prof.Port)
				if !c.prof.IsLoopback() {
					summary = fmt.Sprintf("借道 %s", c.prof.Addr())
				}
				rKey := fmt.Sprintf("chain:%s:%s", u.Key(), c.prof.Addr())
				r.noteActiveRoute(rKey, named(summary), c.prof.Host, c.prof.Port)
				return r.wrapHealthConn(c.conn, targetAddr, rKey, isBackup, true, c.prof.Addr()), nil
			}
			if nodeAnswered(c.err) {
				leave(directErr == nil, false)
				r.lastChainPort.Store(int32(primaryChainPort))
				return nil, c.err
			}
			chainErr = c.err
		}
	}

	r.lastChainPort.Store(int32(primaryChainPort))
	return nil, fmt.Errorf("借道本地代理 :%d 与直连均无法连接专属 IP（借道：%w；直连：%w）", primaryChainPort, chainErr, directErr)
}

func (r *RelayServer) raceChainPrimaryAuto(
	ctx context.Context,
	u UpstreamConfig,
	isBackup bool,
	profiles []ProxyProfile,
	targetAddr string,
) (net.Conn, error) {
	primaryChainPort := profiles[0].Port
	chainDone := r.startChainDial(ctx, time.Now().Add(r.autoChainAttemptTimeout()), u, isBackup, profiles, targetAddr)

	stagger := r.autoChainStagger()
	staggerTimer := time.NewTimer(stagger)
	defer staggerTimer.Stop()

	var chainErr error
	chainFinished := false

	// Phase 1: Wait for RouteChain until it finishes, stagger fires, or caller cancels.
	select {
	case res := <-chainDone:
		chainFinished = true
		if res.err == nil {
			if ctx.Err() != nil {
				_ = res.conn.Close()
				return nil, ctx.Err()
			}
			r.lastChainPort.Store(int32(res.prof.Port))
			summary := fmt.Sprintf("借道 :%d", res.prof.Port)
			if !res.prof.IsLoopback() {
				summary = fmt.Sprintf("借道 %s", res.prof.Addr())
			}
			if isBackup {
				summary = "备用节点 · " + summary
			}
			rKey := fmt.Sprintf("chain:%s:%s", u.Key(), res.prof.Addr())
			r.noteActiveRoute(rKey, summary, res.prof.Host, res.prof.Port)
			return r.wrapHealthConn(res.conn, targetAddr, rKey, isBackup, true, res.prof.Addr()), nil
		}
		if nodeAnswered(res.err) {
			r.lastChainPort.Store(int32(primaryChainPort))
			return nil, res.err
		}
		chainErr = res.err
	case <-staggerTimer.C:
		// Stagger elapsed while RouteChain is still pending -> start direct fallback concurrently.
	case <-ctx.Done():
		go func() {
			if res := <-chainDone; res.conn != nil {
				_ = res.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}

	if ctx.Err() != nil {
		if !chainFinished {
			go func() {
				if res := <-chainDone; res.conn != nil {
					_ = res.conn.Close()
				}
			}()
		}
		return nil, ctx.Err()
	}

	// Phase 2: Run direct fallback (concurrently with RouteChain if RouteChain is still pending).
	directCtx, cancelDirect := context.WithCancel(ctx)
	defer cancelDirect()
	directDone := make(chan directOutcome, 1)
	go func() {
		conn, summary, rKey, err := r.dialDirectRoutes(directCtx, u, isBackup, false, targetAddr)
		directDone <- directOutcome{conn: conn, summary: summary, routeKey: rKey, err: err}
	}()

	var directErr error
	directFinished := false

	for !chainFinished || !directFinished {
		if chainFinished && directFinished {
			break
		}
		if chainFinished {
			select {
			case dRes := <-directDone:
				directFinished = true
				if dRes.err == nil {
					if ctx.Err() != nil {
						_ = dRes.conn.Close()
						return nil, ctx.Err()
					}
					r.lastChainPort.Store(0)
					summary := dRes.summary
					if isBackup {
						summary = "备用节点 · " + summary
					}
					r.noteActiveRoute(dRes.routeKey, summary, "", 0)
					return r.wrapHealthConn(dRes.conn, targetAddr, dRes.routeKey, isBackup, false, ""), nil
				}
				if nodeAnswered(dRes.err) {
					r.lastChainPort.Store(0)
					return nil, dRes.err
				}
				directErr = dRes.err
			case <-ctx.Done():
				cancelDirect()
				go func() {
					if dRes := <-directDone; dRes.conn != nil {
						_ = dRes.conn.Close()
					}
				}()
				return nil, ctx.Err()
			}
			continue
		}

		// Both RouteChain and direct fallback are in flight.
		select {
		case cRes := <-chainDone:
			chainFinished = true
			if cRes.err == nil {
				cancelDirect()
				go func() {
					if dRes := <-directDone; dRes.conn != nil {
						_ = dRes.conn.Close()
					}
				}()
				if ctx.Err() != nil {
					_ = cRes.conn.Close()
					return nil, ctx.Err()
				}
				r.lastChainPort.Store(int32(cRes.prof.Port))
				summary := fmt.Sprintf("借道 :%d", cRes.prof.Port)
				if isBackup {
					summary = "备用节点 · " + summary
				}
				rKey := fmt.Sprintf("chain:%s:%s", u.Key(), cRes.prof.Addr())
				r.noteActiveRoute(rKey, summary, cRes.prof.Host, cRes.prof.Port)
				return r.wrapHealthConn(cRes.conn, targetAddr, rKey, isBackup, true, cRes.prof.Addr()), nil
			}
			if nodeAnswered(cRes.err) {
				cancelDirect()
				go func() {
					if dRes := <-directDone; dRes.conn != nil {
						_ = dRes.conn.Close()
					}
				}()
				r.lastChainPort.Store(int32(primaryChainPort))
				return nil, cRes.err
			}
			chainErr = cRes.err

		case dRes := <-directDone:
			directFinished = true
			if dRes.err == nil {
				// Direct won the race against a stalled RouteChain: clean up late chain conn asynchronously.
				go func() {
					if cRes := <-chainDone; cRes.conn != nil {
						_ = cRes.conn.Close()
					}
				}()
				if ctx.Err() != nil {
					_ = dRes.conn.Close()
					return nil, ctx.Err()
				}
				r.lastChainPort.Store(0)
				summary := dRes.summary
				if isBackup {
					summary = "备用节点 · " + summary
				}
				r.noteActiveRoute(dRes.routeKey, summary, "", 0)
				return r.wrapHealthConn(dRes.conn, targetAddr, dRes.routeKey, isBackup, false, ""), nil
			}
			if nodeAnswered(dRes.err) {
				go func() {
					if cRes := <-chainDone; cRes.conn != nil {
						_ = cRes.conn.Close()
					}
				}()
				r.lastChainPort.Store(0)
				return nil, dRes.err
			}
			directErr = dRes.err

		case <-ctx.Done():
			cancelDirect()
			go func() {
				if cRes := <-chainDone; cRes.conn != nil {
					_ = cRes.conn.Close()
				}
			}()
			go func() {
				if dRes := <-directDone; dRes.conn != nil {
					_ = dRes.conn.Close()
				}
			}()
			return nil, ctx.Err()
		}
	}

	r.lastChainPort.Store(int32(primaryChainPort))
	switch {
	case chainErr != nil && directErr != nil:
		return nil, fmt.Errorf("借道本地代理 :%d 与直连均无法连接专属 IP（借道：%w；直连：%w）", primaryChainPort, chainErr, directErr)
	case chainErr != nil:
		return nil, chainErr
	case directErr != nil:
		return nil, directErr
	default:
		return nil, ctx.Err()
	}
}

func (r *RelayServer) dialChainProfiles(
	ctx context.Context,
	u UpstreamConfig,
	isBackup bool,
	profiles []ProxyProfile,
	targetAddr string,
) (net.Conn, ProxyProfile, error) {
	var lastErr error
	for _, prof := range profiles {
		if ctx.Err() != nil {
			if lastErr != nil {
				return nil, ProxyProfile{}, lastErr
			}
			return nil, ProxyProfile{}, ctx.Err()
		}
		start := time.Now()
		conn, err := r.dialNodeViaProfile(ctx, u, isBackup, prof, targetAddr)
		if err == nil {
			r.noteRouteSuccess(fmt.Sprintf("chain:%s:%s", u.Key(), prof.Addr()), time.Since(start))
			return conn, prof, nil
		}
		lastErr = err
		if nodeAnswered(err) {
			return nil, prof, err
		}
	}
	if lastErr == nil {
		lastErr = errors.New("无法通过本地代理连接专属 IP")
	}
	return nil, ProxyProfile{}, lastErr
}

func (r *RelayServer) dialDirectRoutes(
	ctx context.Context,
	u UpstreamConfig,
	isBackup bool,
	isLoopback bool,
	targetAddr string,
) (net.Conn, string, string, error) {
	osKey := "direct_os:" + u.Key()
	bypassKey := "direct_bypass:" + u.Key()

	bypassEligible := false
	if r.dialBypassFn != nil {
		bypassEligible = true
	} else if r.dialDirectFn == nil && !isLoopback {
		if r.isTunActive() || DetectFakeIPDNS(ctx) {
			bypassEligible = true
		}
	}

	tryOS := func() (net.Conn, error) {
		start := time.Now()
		conn, err := r.dialNodeVia(ctx, u, isBackup, 0, targetAddr)
		if err == nil {
			r.noteRouteSuccess(osKey, time.Since(start))
		}
		return conn, err
	}
	tryBypass := func() (net.Conn, error) {
		start := time.Now()
		conn, err := r.dialNodeViaBypass(ctx, u, isBackup, targetAddr)
		if err == nil {
			r.noteRouteSuccess(bypassKey, time.Since(start))
		}
		return conn, err
	}

	if !bypassEligible {
		conn, err := tryOS()
		return conn, "直连", osKey, err
	}

	// If RouteDirectOS was penalized by zero-byte TUN/GFW blackholes, prefer RouteDirectBypass first.
	if r.isDirectOSPenalized(osKey) {
		conn, bErr := tryBypass()
		if bErr == nil {
			return conn, "直连 (物理网卡)", bypassKey, nil
		}
		if nodeAnswered(bErr) || ctx.Err() != nil {
			return nil, "", bypassKey, bErr
		}
		conn, oErr := tryOS()
		if oErr == nil {
			return conn, "直连", osKey, nil
		}
		return nil, "", osKey, oErr
	}

	conn, oErr := tryOS()
	if oErr == nil {
		return conn, "直连", osKey, nil
	}
	if nodeAnswered(oErr) || ctx.Err() != nil {
		return nil, "", osKey, oErr
	}

	bConn, bErr := tryBypass()
	if bErr == nil {
		return bConn, "直连 (物理网卡)", bypassKey, nil
	}
	if nodeAnswered(bErr) {
		return nil, "", bypassKey, bErr
	}
	return nil, "", osKey, oErr
}

// nodeRoutes lists the legacy route order (local proxy port or 0 for direct) used by tests and diagnostics.
func (r *RelayServer) nodeRoutes(u UpstreamConfig, isBackup bool, selfPort int) ([]int, error) {
	dialMode := strings.ToLower(strings.TrimSpace(u.DialMode))
	if dialMode == "" {
		dialMode = DialAuto
	}

	if isLoopbackHost(u.Host) || dialMode == DialDirect {
		return []int{0}, nil
	}

	chainPort := r.localChainPort(selfPort)
	if dialMode == DialChain {
		if chainPort <= 0 {
			return nil, fmt.Errorf("未检测到运行中的本地代理软件，无法借道连接专属 IP")
		}
		return []int{chainPort}, nil
	}

	if chainPort <= 0 {
		return []int{0}, nil
	}
	if r.isChainBackedOff(isBackup) {
		return []int{0, chainPort}, nil
	}
	return []int{chainPort, 0}, nil
}

func (r *RelayServer) isChainBackedOff(isBackup bool) bool {
	r.mu.RLock()
	failedAt := r.chainFailedAt
	fails := r.chainFailCount
	if isBackup {
		failedAt = r.backupChainFailedAt
		fails = r.backupChainFailCount
	}
	r.mu.RUnlock()
	if failedAt.IsZero() {
		return false
	}
	return time.Since(failedAt) < r.chainBackoffDuration(fails)
}

func (r *RelayServer) chainBackoffDuration(failCount int) time.Duration {
	if r.chainRetryInterval > 0 {
		return r.chainRetryInterval
	}
	if failCount <= 1 {
		return chainBackoffSteps[0]
	}
	idx := failCount - 1
	if idx >= len(chainBackoffSteps) {
		idx = len(chainBackoffSteps) - 1
	}
	return chainBackoffSteps[idx]
}

// noteChainDialSuccess resets RouteChain exponential backoff after a successful dial
// ONLY when the route has no unrecovered zero-byte blackhole failures (st.zeroBytes == 0).
// When st.zeroBytes > 0, only real upstream payload bytes (noteRoutePayloadRx) clear backoff.
func (r *RelayServer) noteChainDialSuccess(routeKey string, isBackup bool) {
	r.mu.Lock()
	st := r.routeStats[routeKey]
	if st == nil || st.zeroBytes == 0 {
		if isBackup {
			r.backupChainFailedAt = time.Time{}
			r.backupChainFailCount = 0
		} else {
			r.chainFailedAt = time.Time{}
			r.chainFailCount = 0
		}
	}
	r.mu.Unlock()
}

// noteChainRoute records whether the route through the local proxy reached the node,
// updating exponential backoff state (15s -> 30s -> 60s -> 120s, reset on success).
func (r *RelayServer) noteChainRoute(isBackup, ok bool) {
	r.mu.Lock()
	if ok {
		if isBackup {
			r.backupChainFailedAt = time.Time{}
			r.backupChainFailCount = 0
		} else {
			r.chainFailedAt = time.Time{}
			r.chainFailCount = 0
		}
	} else {
		now := time.Now()
		if isBackup {
			r.backupChainFailedAt = now
			r.backupChainFailCount++
		} else {
			r.chainFailedAt = now
			r.chainFailCount++
		}
	}
	r.mu.Unlock()
}

func (r *RelayServer) autoChainAttemptTimeout() time.Duration {
	if r.chainAttemptTimeout > 0 {
		return r.chainAttemptTimeout
	}
	return autoChainAttemptTimeout
}

func (r *RelayServer) autoChainStagger() time.Duration {
	if r.chainAttemptTimeout > 0 {
		return r.chainAttemptTimeout
	}
	return autoChainStaggerDelay
}

func (r *RelayServer) autoChainRetryInterval() time.Duration {
	r.mu.RLock()
	fails := r.chainFailCount
	r.mu.RUnlock()
	return r.chainBackoffDuration(fails)
}

func (r *RelayServer) dialNodeViaProfile(ctx context.Context, u UpstreamConfig, isBackup bool, prof ProxyProfile, targetAddr string) (net.Conn, error) {
	return r.dialNodeWithCarrier(ctx, u, isBackup, prof.Port, targetAddr, func(c context.Context) (net.Conn, error) {
		return r.dialCarrierViaProfile(c, u, prof)
	})
}

func (r *RelayServer) dialNodeViaBypass(ctx context.Context, u UpstreamConfig, isBackup bool, targetAddr string) (net.Conn, error) {
	return r.dialNodeWithCarrier(ctx, u, isBackup, 0, targetAddr, func(c context.Context) (net.Conn, error) {
		return r.dialDirectBypassTCP(c, u)
	})
}

// dialNodeVia connects to node u over one route: through the local proxy on
// chainPort, or directly when chainPort is 0.
func (r *RelayServer) dialNodeVia(ctx context.Context, u UpstreamConfig, isBackup bool, chainPort int, targetAddr string) (net.Conn, error) {
	return r.dialNodeWithCarrier(ctx, u, isBackup, chainPort, targetAddr, func(c context.Context) (net.Conn, error) {
		return r.dialCarrier(c, u, chainPort)
	})
}

func (r *RelayServer) dialNodeWithCarrier(
	ctx context.Context,
	u UpstreamConfig,
	isBackup bool,
	chainPort int,
	targetAddr string,
	carrierFn func(context.Context) (net.Conn, error),
) (net.Conn, error) {
	proto := strings.ToLower(strings.TrimSpace(u.Protocol))
	if proto == "" || proto == UpstreamProtoAuto {
		cachedProto := r.loadCachedProto(isBackup, chainPort)
		if cachedProto == "" {
			return r.dialAutoNegotiateWithCarrier(ctx, u, isBackup, chainPort, targetAddr, carrierFn)
		}
		carrier, dialErr := carrierFn(ctx)
		if dialErr != nil {
			return nil, dialErr
		}
		conn, err := r.handshakeCarrierWithProto(ctx, carrier, u, cachedProto, targetAddr)
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || nodeAnswered(err) {
			return nil, err
		}
		altProto := alternateAutoProto(cachedProto)
		altCarrier, altDialErr := carrierFn(ctx)
		if altDialErr != nil {
			return nil, err
		}
		altConn, altErr := r.handshakeCarrierWithProto(ctx, altCarrier, u, altProto, targetAddr)
		if altErr == nil {
			r.cacheDetectedProto(isBackup, chainPort, altProto)
			return altConn, nil
		}
		if isProxyAuthError(altErr) {
			return nil, altErr
		}
		return nil, err
	}
	carrier, err := carrierFn(ctx)
	if err != nil {
		return nil, err
	}
	return r.handshakeCarrierWithProto(ctx, carrier, u, proto, targetAddr)
}

func alternateAutoProto(proto string) string {
	switch proto {
	case UpstreamProtoSOCKS5:
		return UpstreamProtoHTTP
	case UpstreamProtoHTTPS:
		return UpstreamProtoSOCKS5S
	case UpstreamProtoSOCKS5S:
		return UpstreamProtoHTTPS
	default:
		return UpstreamProtoSOCKS5
	}
}

func shouldTryTLSAuto(u UpstreamConfig) bool {
	if u.Port == 443 || u.Port == 8443 {
		return true
	}
	return strings.TrimSpace(u.SNI) != "" || strings.TrimSpace(u.SPKIPin) != ""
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

// isFakeIPAddr reports whether ip falls inside RFC 2544 IPv4 Fake-IP (198.18.0.0/15)
// or Mihomo/Clash/Sing-box IPv6 Fake-IP (fc00::/18).
func isFakeIPAddr(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip4 := ip.To4(); ip4 != nil {
		return ip4[0] == 198 && (ip4[1]&0xfe) == 18
	}
	ip16 := ip.To16()
	return ip16 != nil && ip16[0] == 0xfc && ip16[1] == 0x00 && (ip16[2]&0xc0) == 0x00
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

func (r *RelayServer) dialAutoNegotiateWithCarrier(
	ctx context.Context,
	u UpstreamConfig,
	isBackup bool,
	chainPort int,
	targetAddr string,
	carrierFn func(context.Context) (net.Conn, error),
) (net.Conn, error) {
	// If port is 443/8443 or SNI/SPKIPin is configured, probe TLS-encrypted protocols first.
	tlsPinned := strings.TrimSpace(u.SNI) != "" || strings.TrimSpace(u.SPKIPin) != ""
	hasCreds := u.Username != "" || u.Password != ""
	if shouldTryTLSAuto(u) {
		tlsCtx, cancelTLS := context.WithTimeout(ctx, 6500*time.Millisecond)
		carrier, dialErr := carrierFn(tlsCtx)
		if dialErr != nil {
			cancelTLS()
			return nil, dialErr
		}
		tlsConn, tlsErr := r.wrapUpstreamTLS(tlsCtx, carrier, u)
		if tlsErr == nil {
			// TLS succeeded: try HTTPS CONNECT first; if non-auth failure, try SOCKS5-over-TLS.
			hConn, hErr := handshakeHTTPConnect(tlsCtx, tlsConn, u.Username, u.Password, targetAddr)
			hErr = asSiteError(hErr)
			cancelTLS()
			if hErr == nil {
				r.cacheDetectedProto(isBackup, chainPort, UpstreamProtoHTTPS)
				return hConn, nil
			}
			_ = tlsConn.Close()
			if isProxyAuthError(hErr) {
				return nil, hErr
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			sCarrier, sDialErr := carrierFn(ctx)
			if sDialErr == nil {
				sConn, sErr := r.handshakeCarrierWithProto(ctx, sCarrier, u, UpstreamProtoSOCKS5S, targetAddr)
				if sErr == nil {
					r.cacheDetectedProto(isBackup, chainPort, UpstreamProtoSOCKS5S)
					return sConn, nil
				}
				if nodeAnswered(sErr) {
					return nil, sErr
				}
				// Once TLS handshake succeeded on 443/8443 and credentials are present, site error occurred,
				// or TLS is pinned, never silently downgrade to plaintext TCP.
				if tlsPinned || hasCreds || isSiteError(hErr) {
					return nil, fmt.Errorf("连接加密专属 IP 失败 (HTTPS: %w; SOCKS5S: %w)", hErr, sErr)
				}
			} else if tlsPinned || hasCreds || isSiteError(hErr) {
				return nil, fmt.Errorf("连接加密专属 IP 失败 (HTTPS: %w; SOCKS5S: %w)", hErr, sDialErr)
			}
		} else {
			cancelTLS()
			// Never silently downgrade to plaintext when TLS is pinned OR when credentials
			// are present on TLS ports (443/8443), preventing active MITM TLS-reset downgrade.
			if tlsPinned || (hasCreds && (u.Port == 443 || u.Port == 8443)) {
				return nil, tlsErr
			}
		}
		// Belt-and-suspenders anti-downgrade guard: never fall through to plaintext when TLS is
		// pinned or when credentials are set on TLS ports (443/8443).
		if tlsPinned || (hasCreds && (u.Port == 443 || u.Port == 8443)) {
			return nil, errors.New("连接加密专属 IP 失败：禁止在加密端口上降级为明文凭据传输")
		}
	}

	tryCtx, cancel := context.WithTimeout(ctx, 6500*time.Millisecond)
	carrier, dialErr := carrierFn(tryCtx)
	if dialErr != nil {
		cancel()
		return nil, dialErr
	}

	// When dialing directly/under TUN (chainPort == 0), Clash/Shadowrocket TUN hijacks
	// plaintext HTTP CONNECT (both on Fake-IP and real-IP targets via HTTP Host sniffing)
	// while letting binary SOCKS5 pass cleanly — so negotiate SOCKS5 first whenever Fake-IP
	// or an active OS TUN interface is detected.
	firstProto, secondProto := UpstreamProtoHTTP, UpstreamProtoSOCKS5
	if chainPort == 0 && (r.isFakeIPTarget(tryCtx, u.Host, carrier) || r.isTunActive()) {
		firstProto, secondProto = UpstreamProtoSOCKS5, UpstreamProtoHTTP
	}

	conn, err := r.handshakeCarrierWithProto(tryCtx, carrier, u, firstProto, targetAddr)
	cancel()
	if err == nil {
		r.cacheDetectedProto(isBackup, chainPort, firstProto)
		return conn, nil
	}
	if nodeAnswered(err) {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	secondCarrier, sDialErr := carrierFn(ctx)
	if sDialErr != nil {
		return nil, fmt.Errorf("连接专属 IP 失败 (%s: %w; %s: %w)", strings.ToUpper(firstProto), err, strings.ToUpper(secondProto), sDialErr)
	}
	sConn, sErr := r.handshakeCarrierWithProto(ctx, secondCarrier, u, secondProto, targetAddr)
	if sErr == nil {
		r.cacheDetectedProto(isBackup, chainPort, secondProto)
		return sConn, nil
	}
	if nodeAnswered(sErr) {
		return nil, sErr
	}
	return nil, fmt.Errorf("连接专属 IP 失败 (%s: %w; %s: %w)", strings.ToUpper(firstProto), err, strings.ToUpper(secondProto), sErr)
}

func (r *RelayServer) dialWithProtocol(ctx context.Context, u UpstreamConfig, chainPort int, proto, targetAddr string) (net.Conn, error) {
	carrier, err := r.dialCarrier(ctx, u, chainPort)
	if err != nil {
		return nil, err
	}
	return r.handshakeCarrierWithProto(ctx, carrier, u, proto, targetAddr)
}

func (r *RelayServer) wrapUpstreamTLS(ctx context.Context, carrier net.Conn, u UpstreamConfig) (*tls.Conn, error) {
	cfg := r.buildUpstreamTLSConfig(u)
	tlsConn := tls.Client(carrier, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = carrier.Close()
		return nil, fmt.Errorf("专属代理 TLS 握手失败: %w", err)
	}
	return tlsConn, nil
}

func (r *RelayServer) buildUpstreamTLSConfig(u UpstreamConfig) *tls.Config {
	serverName := strings.TrimSpace(u.SNI)
	if serverName == "" {
		serverName = strings.TrimSpace(u.Host)
	}
	pin := strings.TrimSpace(u.SPKIPin)

	r.mu.RLock()
	rootCAs := r.tlsRootCAs
	r.mu.RUnlock()

	cfg := &tls.Config{
		ServerName: serverName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    rootCAs,
	}

	if pin != "" {
		// When pinning SPKI against an IP-literal upstream without a domain SNI,
		// bypass hostname/CA matching and strictly enforce the pinned SPKI hash.
		if strings.TrimSpace(u.SNI) == "" && net.ParseIP(strings.TrimSpace(u.Host)) != nil {
			cfg.InsecureSkipVerify = true
		}
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if !matchesSPKIPin(cs.PeerCertificates, pin) {
				return fmt.Errorf("专属代理证书 SPKI 指纹不匹配")
			}
			return nil
		}
	}
	return cfg
}

// matchesSPKIPin reports whether pin is that of the server's own certificate, the first of certs, or
// of one among them that issued it. The server had to show that it holds the key of its own only;
// any other it sends along proves nothing by itself, as certificates are public.
func matchesSPKIPin(certs []*x509.Certificate, pin string) bool {
	want, ok := decodeSPKIPin(pin)
	if !ok {
		return false
	}
	i := slices.IndexFunc(certs, func(cert *x509.Certificate) bool {
		sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		return slices.Equal(sum[:], want)
	})
	if i <= 0 {
		return i == 0
	}
	issuer, others := x509.NewCertPool(), x509.NewCertPool()
	issuer.AddCert(certs[i])
	for _, cert := range certs[1:] {
		others.AddCert(cert)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{
		Roots:         issuer,
		Intermediates: others,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err == nil
}

func decodeSPKIPin(pin string) ([]byte, bool) {
	s := strings.TrimSpace(pin)
	s = strings.TrimPrefix(s, "pin-sha256=")
	s = strings.TrimPrefix(s, "sha256/")
	s = strings.TrimPrefix(s, "SHA256:")
	s = strings.Trim(s, "\"'")
	if s == "" {
		return nil, false
	}
	if len(s) == 64 {
		if raw, err := hex.DecodeString(s); err == nil && len(raw) == 32 {
			return raw, true
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == 32 {
			return raw, true
		}
	}
	return nil, false
}

func (r *RelayServer) handshakeCarrierWithProto(ctx context.Context, carrier net.Conn, u UpstreamConfig, proto, targetAddr string) (net.Conn, error) {
	if proto == UpstreamProtoHTTPS || proto == UpstreamProtoSOCKS5S {
		tlsConn, err := r.wrapUpstreamTLS(ctx, carrier, u)
		if err != nil {
			return nil, err
		}
		carrier = tlsConn
	}

	switch proto {
	case UpstreamProtoSOCKS5, UpstreamProtoSOCKS5S:
		conn, err := handshakeSOCKS5(ctx, carrier, u.Username, u.Password, targetAddr)
		if err != nil {
			_ = carrier.Close()
			return nil, asSiteError(err)
		}
		return conn, nil
	default: // http or https
		conn, err := handshakeHTTPConnect(ctx, carrier, u.Username, u.Password, targetAddr)
		if err != nil {
			_ = carrier.Close()
			return nil, asSiteError(err)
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

func (r *RelayServer) dialDirectBypassTCP(ctx context.Context, u UpstreamConfig) (net.Conn, error) {
	host := strings.TrimSpace(u.Host)
	portStr := strconv.Itoa(u.Port)
	targetAddr := net.JoinHostPort(host, portStr)

	// IP-literal upstreams pay zero DNS cost; domain upstreams resolve via IP-literal DoH :443
	// ONLY when Fake-IP DNS is detected so TUN cannot poison upstream gateway resolution.
	if net.ParseIP(host) == nil && (r.isFakeIPTarget(ctx, host, nil) || DetectFakeIPDNS(ctx)) {
		resolver := r.directDNS
		if resolver == nil {
			resolver = DefaultDirectDNSResolver()
		}
		ips, err := resolver.ResolveHost(ctx, host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("物理网卡直连解析上游域名失败: %w", err)
		}
		targetAddr = net.JoinHostPort(ips[0].String(), portStr)
	}

	if r.dialBypassFn != nil {
		return r.dialBypassFn(ctx, targetAddr)
	}
	return DialPhysicalBypass(ctx, targetAddr)
}

func (r *RelayServer) dialCarrierViaProfile(ctx context.Context, u UpstreamConfig, prof ProxyProfile) (net.Conn, error) {
	upstreamAddr := net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
	chainCtx := ctx
	if !strings.EqualFold(strings.TrimSpace(u.DialMode), DialChain) {
		var cancel context.CancelFunc
		chainCtx, cancel = context.WithTimeout(ctx, 4500*time.Millisecond)
		defer cancel()
	}
	conn, err := dialViaLocalProxyProfile(chainCtx, prof, upstreamAddr)
	if err != nil {
		if !isCallerCanceled(ctx) {
			// Local proxy listener itself failed to accept/connect: clear discovery cache only
			// (do NOT erase chainFailedAt backoff).
			r.invalidateLocalDiscoveryOnly()
		}
		return nil, err
	}
	return conn, nil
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
		var cancel context.CancelFunc
		chainCtx, cancel = context.WithTimeout(ctx, 4500*time.Millisecond)
		defer cancel()
	}
	conn, err := dialViaLocalHTTPProxy(chainCtx, chainPort, upstreamAddr)
	if err != nil {
		if !isCallerCanceled(ctx) {
			r.invalidateLocalDiscoveryOnly()
		}
		return nil, err
	}
	return conn, nil
}

func (r *RelayServer) invalidateLocalDiscoveryOnly() {
	r.chainMu.Lock()
	r.chainAt = time.Time{}
	r.chainProfiles = nil
	r.chainMu.Unlock()
	if r.registry != nil {
		r.registry.Invalidate()
	}
}

func (r *RelayServer) discoverChainProfilesLocked(ctx context.Context, selfPort int) []ProxyProfile {
	ttl := chainPortTTL
	if r.chainPort <= 0 {
		ttl = noChainPortTTL
	}
	if !r.chainAt.IsZero() && time.Since(r.chainAt) < ttl {
		return slices.Clone(r.chainProfiles)
	}

	profiles := r.discoverLocalProfiles(ctx, selfPort)
	usable := make([]ProxyProfile, 0, len(profiles))
	for _, p := range profiles {
		if p.IsUsable() {
			usable = append(usable, p)
		}
	}
	r.chainProfiles = slices.Clone(usable)
	if len(usable) > 0 {
		r.chainPort = usable[0].Port
	} else {
		r.chainPort = 0
	}
	r.chainAt = time.Now()
	return usable
}

func (r *RelayServer) discoverChainProfiles(ctx context.Context, selfPort int) []ProxyProfile {
	r.chainMu.Lock()
	defer r.chainMu.Unlock()
	return r.discoverChainProfilesLocked(ctx, selfPort)
}

// localChainPort returns the local proxy port to tunnel through, or 0 for
// none, looking again only once the last look is older than its TTL.
func (r *RelayServer) localChainPort(selfPort int) int {
	r.chainMu.Lock()
	defer r.chainMu.Unlock()
	profiles := r.discoverChainProfilesLocked(context.Background(), selfPort)
	if len(profiles) > 0 {
		return profiles[0].Port
	}
	return 0
}

// FoundLocalProxyPort is the local proxy port the last look for one found, 0
// for none or when no connection has looked yet (as in direct mode).
func (r *RelayServer) FoundLocalProxyPort() int {
	r.chainMu.Lock()
	defer r.chainMu.Unlock()
	return r.chainPort
}

// ForgetLocalProxy clears all cached local proxy discovery, chain backoff timers,
// per-route protocol caches, failure counters, and physical interface caches so
// the next connection starts fresh after a network change or proxy restart.
func (r *RelayServer) ForgetLocalProxy() {
	r.chainMu.Lock()
	r.chainAt = time.Time{}
	r.chainPort = 0
	r.chainProfiles = nil
	r.chainMu.Unlock()

	r.mu.Lock()
	r.chainFailedAt = time.Time{}
	r.backupChainFailedAt = time.Time{}
	r.chainFailCount = 0
	r.backupChainFailCount = 0
	r.chainDetectedProto = ""
	r.backupChainDetectedProto = ""
	r.primaryFailures = 0
	r.routeStats = make(map[string]*routeHealthState)
	r.localProxyBackoff = make(map[string]time.Time)
	r.zeroByteTunnels.Store(0)
	r.mu.Unlock()

	r.exitChecksMu.Lock()
	clear(r.exitChecks)
	r.exitChecksMu.Unlock()

	if r.registry != nil {
		r.registry.Invalidate()
	} else {
		InvalidateProxyProtocolCache()
	}
	InvalidatePhysicalInterfaceCache()
}

// DetectLocalProxyExcluding finds an open local proxy port (OS proxy or CommonProxyPorts) concurrently
// while strictly excluding Furci's own relay port range to guarantee zero self-loop conflict.
func DetectLocalProxyExcluding(excludePort int, sysPortFn func() int) int {
	isExcluded := func(p int) bool {
		return p <= 0 || p > 65535 || p == excludePort || IsGuardRelayPort(p)
	}
	var sysEndpoints []LocalProxyEndpoint
	if sysPortFn != nil {
		if sp := sysPortFn(); !isExcluded(sp) {
			sysEndpoints = append(sysEndpoints, LocalProxyEndpoint{Host: "127.0.0.1", Port: sp, Source: "system"})
		}
	}
	reg := NewLocalProxyRegistry(excludePort)
	profiles := reg.Discover(context.Background(), sysEndpoints, 0)
	for _, p := range profiles {
		if p.IsUsable() && p.IsLoopback() {
			return p.Port
		}
	}
	// Fallback to plain port check only when nothing answered protocol probes (preserves compatibility with bare TCP mocks).
	var candidates []int
	for _, ep := range sysEndpoints {
		candidates = append(candidates, ep.Port)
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

// httpProxyStatusError is an HTTP proxy's answer to CONNECT other than 200 or 407.
type httpProxyStatusError struct {
	code int
}

func (e httpProxyStatusError) Error() string {
	return fmt.Sprintf("代理握手返回状态码 %d", e.code)
}

// refusesSite reports whether the status is about the site: it is down, blocked or slow. The
// others are about the request or the account (400, 402, 405, 501), as from a server that is
// no proxy at all.
func (e httpProxyStatusError) refusesSite() bool {
	switch e.code {
	case http.StatusForbidden, http.StatusNotFound, http.StatusRequestTimeout,
		http.StatusTooManyRequests, http.StatusUnavailableForLegalReasons:
		return true
	}
	return e.code >= 500 && e.code != http.StatusNotImplemented
}

// socksReplyError is a SOCKS5 proxy's answer to CONNECT other than success (RFC 1928, 6).
type socksReplyError struct {
	code byte
}

func (e socksReplyError) Error() string {
	return fmt.Sprintf("SOCKS5 连接目标失败 (code=0x%02x)", e.code)
}

// refusesSite reports whether the reply is about the site, from a general failure (1) to an
// expired TTL (6), rather than about the command (7) or address type (8).
func (e socksReplyError) refusesSite() bool { return e.code >= 0x01 && e.code <= 0x06 }

func dialViaLocalProxyProfile(ctx context.Context, prof ProxyProfile, targetAddr string) (net.Conn, error) {
	addr := prof.Addr()
	d := net.Dialer{Timeout: 2500 * time.Millisecond}

	proto := prof.Proto
	if proto == ProtoUnknown {
		probed := ProbeProxyEndpoint(ctx, prof.Host, prof.Port)
		if probed.SelfLoop {
			return nil, proxyDownError{errors.New("检测到本地回环自环代理端口")}
		}
		if probed.RequiresAuth {
			return nil, proxyDownError{fmt.Errorf("本地代理 %s 需要账号密码认证", addr)}
		}
		proto = probed.Proto
	}

	// Pure SOCKS5 port (e.g. v2rayN :10808, Surge :6153): speak SOCKS5h directly on byte 0!
	if proto == ProtoSOCKS5 {
		sConn, err := d.DialContext(ctx, "tcp", addr)
		if err != nil {
			return nil, proxyDownError{err}
		}
		sTun, err := handshakeSOCKS5(ctx, sConn, "", "", targetAddr)
		if err != nil {
			_ = sConn.Close()
			return nil, err
		}
		return sTun, nil
	}

	// HTTP or Mixed port: speak HTTP CONNECT first.
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, proxyDownError{err}
	}
	tunneled, err := handshakeHTTPConnect(ctx, conn, "", "", targetAddr)
	if err == nil {
		return tunneled, nil
	}
	_ = conn.Close()

	// Do NOT blindly retry SOCKS5 if the port is pure HTTP or returned an explicit HTTP proxy error (407/403/502/503).
	if proto == ProtoHTTP || isProxyAuthError(err) || ctx.Err() != nil {
		return nil, err
	}
	var stErr httpProxyStatusError
	if errors.As(err, &stErr) && (stErr.code == http.StatusForbidden || stErr.code == http.StatusBadGateway || stErr.code == http.StatusServiceUnavailable) {
		return nil, err
	}

	// Mixed or Unknown fallback to SOCKS5h.
	sConn, sErr := d.DialContext(ctx, "tcp", addr)
	if sErr != nil {
		return nil, err
	}
	sTun, sErr := handshakeSOCKS5(ctx, sConn, "", "", targetAddr)
	if sErr != nil {
		_ = sConn.Close()
		return nil, sErr
	}
	return sTun, nil
}

func dialViaLocalHTTPProxy(ctx context.Context, localPort int, targetAddr string) (net.Conn, error) {
	prof := ProbeProxyEndpoint(ctx, "127.0.0.1", localPort)
	if prof.Proto == ProtoUnknown {
		prof = ProxyProfile{Host: "127.0.0.1", Port: localPort, Proto: ProtoUnknown}
	}
	return dialViaLocalProxyProfile(ctx, prof, targetAddr)
}

// DialViaLoopbackProxy dials targetHost:targetPort directly when targetHost is a loopback address,
// and otherwise tunnels through 127.0.0.1:proxyPort using HTTP CONNECT or SOCKS5 CONNECT.
func DialViaLoopbackProxy(ctx context.Context, proxyPort int, proto ProxyProtocol, targetHost string, targetPort int) (net.Conn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(targetHost) == "" {
		return nil, errors.New("目标主机不能为空")
	}
	if hasUnsafeHostChars(targetHost) || strings.ContainsAny(targetHost, "%@/\\?#") {
		return nil, errors.New("目标主机包含非法字符")
	}
	if targetPort <= 0 || targetPort > 65535 {
		return nil, fmt.Errorf("目标端口无效: %d", targetPort)
	}
	host := normalizeProxyHost(targetHost)
	if hasUnsafeHostChars(host) || strings.ContainsAny(host, "%@/\\?#") {
		return nil, errors.New("目标主机包含非法字符")
	}
	targetAddr := net.JoinHostPort(host, strconv.Itoa(targetPort))
	if isLoopbackHost(host) {
		d := net.Dialer{Timeout: 5 * time.Second}
		return d.DialContext(ctx, "tcp", targetAddr)
	}
	if proxyPort <= 0 || proxyPort > 65535 {
		return nil, fmt.Errorf("本地代理端口无效: %d", proxyPort)
	}
	switch proto {
	case ProtoHTTP, ProtoSOCKS5, ProtoMixed:
	default:
		proto = ProtoHTTP
	}
	prof := ProxyProfile{
		Host:  "127.0.0.1",
		Port:  proxyPort,
		Proto: proto,
	}
	return dialViaLocalProxyProfile(ctx, prof, targetAddr)
}

const (
	maxHTTPConnectResponseHeaderBytes = 64 * 1024
	defaultHTTPConnectHandshakeWait   = 15 * time.Second
)

// readBoundedHTTPConnectResponse reads an HTTP CONNECT response header block from br capped at
// maxHTTPConnectResponseHeaderBytes without consuming or corrupting any pipelined tunnel bytes
// that follow the header terminator.
func readBoundedHTTPConnectResponse(br *bufio.Reader) (*http.Response, error) {
	var hdrBuf bytes.Buffer
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			if hdrBuf.Len()+len(line) > maxHTTPConnectResponseHeaderBytes {
				return nil, errors.New("代理 CONNECT 响应头超出 64 KiB 安全上限")
			}
			hdrBuf.Write(line)
			continue
		}
		if len(line) > 0 {
			if hdrBuf.Len()+len(line) > maxHTTPConnectResponseHeaderBytes {
				return nil, errors.New("代理 CONNECT 响应头超出 64 KiB 安全上限")
			}
			hdrBuf.Write(line)
		}
		if err != nil {
			return nil, err
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			break
		}
	}
	return http.ReadResponse(bufio.NewReader(bytes.NewReader(hdrBuf.Bytes())), &http.Request{Method: http.MethodConnect})
}

func handshakeHTTPConnect(ctx context.Context, conn net.Conn, user, pass, targetAddr string) (net.Conn, error) {
	if !isValidConnectHostPort(targetAddr) {
		return nil, errors.New("CONNECT 目标地址包含非法字符或格式无效")
	}
	if hasUnsafeHostChars(user) || hasUnsafeHostChars(pass) {
		return nil, errors.New("代理凭据包含非法控制或空白字符")
	}

	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(defaultHTTPConnectHandshakeWait)
	}
	_ = conn.SetDeadline(dl)
	defer func() { _ = conn.SetDeadline(time.Time{}) }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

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
	resp, err := readBoundedHTTPConnectResponse(br)
	if err != nil {
		return nil, err
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, errHTTPProxyAuth
	}
	if resp.StatusCode != http.StatusOK {
		return nil, httpProxyStatusError{code: resp.StatusCode}
	}
	_ = conn.SetDeadline(time.Time{})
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
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()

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
		if !hasAuth {
			return nil, errSOCKS5ProxyAuth
		}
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
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("非 SOCKS5 协议响应")
	}
	if hdr[1] != 0x00 {
		return nil, socksReplyError{code: hdr[1]}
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

type trackedRelayConn struct {
	net.Conn
	untrack   func()
	closeOnce sync.Once
}

func (c *trackedRelayConn) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(func() {
		if c.untrack != nil {
			c.untrack()
		}
	})
	return err
}

func (c *trackedRelayConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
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

// spliceHalfCloseDeadline bounds how long spliceBidirectional waits for the opposite side
// after one direction finishes and half-closes, preventing silent blackholes or stalled
// optimistic-200 tunnels from leaking sockets/goroutines and defeating zero-byte accounting.
var spliceHalfCloseDeadline = 15 * time.Second

func spliceBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	pipe := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		if d := spliceHalfCloseDeadline; d > 0 {
			_ = dst.SetReadDeadline(time.Now().Add(d))
		}
	}
	go pipe(a, b)
	go pipe(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}
