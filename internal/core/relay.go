package core

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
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

// IsGuardRelayPort reports whether port falls inside Claude Guard's dedicated loopback relay range.
func IsGuardRelayPort(port int) bool {
	return port >= RelayPortStart && port <= RelayPortEnd
}

// RelayServer runs a zero-system-intrusion loopback HTTP/CONNECT proxy on 127.0.0.1
// that forwards Claude traffic to a configured HTTP/HTTPS/SOCKS5 upstream static IP.
type RelayServer struct {
	mu            sync.RWMutex
	upstream      UpstreamConfig
	sysPortFn     func() int
	detectedProto string
	lastChainPort atomic.Int32

	ln   net.Listener
	srv  *http.Server
	port int
}

// NewRelayServer constructs a local loopback relay for the given upstream configuration.
func NewRelayServer(upstream UpstreamConfig, sysPortFn func() int) *RelayServer {
	return &RelayServer{
		upstream:  upstream,
		sysPortFn: sysPortFn,
	}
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
	r.srv = &http.Server{
		Handler:           http.HandlerFunc(r.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}

	go func() {
		_ = r.srv.Serve(ln)
	}()
	return r.port, nil
}

// UpdateUpstream hot-swaps the upstream target without dropping the listener port.
func (r *RelayServer) UpdateUpstream(u UpstreamConfig) {
	r.mu.Lock()
	if r.upstream.Key() != u.Key() {
		r.detectedProto = ""
	}
	r.upstream = u
	r.mu.Unlock()
}

func (r *RelayServer) Port() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.port
}

func (r *RelayServer) LastChainPort() int {
	return int(r.lastChainPort.Load())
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

	ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
	upConn, err := r.dialUpstreamTarget(ctx, target)
	cancel()
	if err != nil {
		http.Error(w, "Claude Guard Relay Error: "+err.Error(), http.StatusBadGateway)
		return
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
		http.Error(w, "Claude Guard Local Relay Ready", http.StatusOK)
		return
	}

	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	for _, h := range []string{"Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization", "Connection"} {
		outReq.Header.Del(h)
	}

	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return r.dialUpstreamTarget(ctx, addr)
		},
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   6 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	defer tr.CloseIdleConnections()

	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, "Claude Guard Relay Error: "+err.Error(), http.StatusBadGateway)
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
	r.mu.RLock()
	u := r.upstream
	cachedProto := r.detectedProto
	selfPort := r.port
	r.mu.RUnlock()

	if !u.IsValid() {
		return nil, fmt.Errorf("专属 IP 未配置")
	}

	proto := strings.ToLower(strings.TrimSpace(u.Protocol))
	if proto == "" || proto == UpstreamProtoAuto {
		if cachedProto != "" {
			proto = cachedProto
		} else {
			return r.dialAutoNegotiate(ctx, u, selfPort, targetAddr)
		}
	}

	return r.dialWithProtocol(ctx, u, selfPort, proto, targetAddr)
}

func (r *RelayServer) dialAutoNegotiate(ctx context.Context, u UpstreamConfig, selfPort int, targetAddr string) (net.Conn, error) {
	// 1. Try HTTP CONNECT first (most common for Decodo / IPRoyal / Oxylabs / Webshare)
	tryCtx, cancel := context.WithTimeout(ctx, 4500*time.Millisecond)
	conn, err := r.dialWithProtocol(tryCtx, u, selfPort, UpstreamProtoHTTP, targetAddr)
	cancel()
	if err == nil {
		r.mu.Lock()
		r.detectedProto = UpstreamProtoHTTP
		r.mu.Unlock()
		return conn, nil
	}
	// Do not fallback if HTTP explicitly returned 407 wrong credentials
	if strings.Contains(err.Error(), "407") {
		return nil, err
	}

	// 2. Fallback to SOCKS5
	sConn, sErr := r.dialWithProtocol(ctx, u, selfPort, UpstreamProtoSOCKS5, targetAddr)
	if sErr == nil {
		r.mu.Lock()
		r.detectedProto = UpstreamProtoSOCKS5
		r.mu.Unlock()
		return sConn, nil
	}
	return nil, fmt.Errorf("连接专属 IP 失败 (HTTP: %v; SOCKS5: %v)", err, sErr)
}

func (r *RelayServer) dialWithProtocol(ctx context.Context, u UpstreamConfig, selfPort int, proto, targetAddr string) (net.Conn, error) {
	carrier, err := r.dialCarrier(ctx, u, selfPort)
	if err != nil {
		return nil, err
	}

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

func (r *RelayServer) dialCarrier(ctx context.Context, u UpstreamConfig, selfPort int) (net.Conn, error) {
	upstreamAddr := net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
	dialMode := strings.ToLower(strings.TrimSpace(u.DialMode))
	if dialMode == "" {
		dialMode = DialAuto
	}

	// Never chain if the upstream itself is already on loopback
	isLoopbackUpstream := u.Host == "127.0.0.1" || strings.EqualFold(u.Host, "localhost") || u.Host == "::1"
	if isLoopbackUpstream || dialMode == DialDirect {
		r.lastChainPort.Store(0)
		d := net.Dialer{Timeout: 4500 * time.Millisecond}
		return d.DialContext(ctx, "tcp", upstreamAddr)
	}

	chainPort := DetectLocalProxyExcluding(selfPort, r.sysPortFn)

	if dialMode == DialChain {
		if chainPort <= 0 {
			r.lastChainPort.Store(0)
			return nil, fmt.Errorf("未检测到运行中的本地代理软件，无法借道连接专属 IP")
		}
		conn, err := dialViaLocalHTTPProxy(ctx, chainPort, upstreamAddr)
		if err == nil {
			r.lastChainPort.Store(int32(chainPort))
		}
		return conn, err
	}

	// DialAuto: if a local proxy (e.g. Shadowrocket / Clash / v2rayN) is open, try tunneling through it first
	// so overseas static residential IPs connect reliably without fighting TUN; otherwise dial directly.
	if chainPort > 0 {
		chainCtx, cancel := context.WithTimeout(ctx, 2800*time.Millisecond)
		conn, err := dialViaLocalHTTPProxy(chainCtx, chainPort, upstreamAddr)
		cancel()
		if err == nil {
			r.lastChainPort.Store(int32(chainPort))
			return conn, nil
		}
	}

	r.lastChainPort.Store(0)
	d := net.Dialer{Timeout: 4500 * time.Millisecond}
	return d.DialContext(ctx, "tcp", upstreamAddr)
}

// DetectLocalProxyExcluding finds an open local proxy port (OS proxy or CommonProxyPorts) concurrently
// while strictly excluding Claude Guard's own relay port range to guarantee zero self-loop conflict.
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
		return nil, fmt.Errorf("专属 IP 账号或密码认证失败 (407)")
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
			return nil, fmt.Errorf("专属 IP SOCKS5 账号或密码验证失败")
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
