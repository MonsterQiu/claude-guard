package core

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"time"
)

// ProxyProtocol is what a local proxy port speaks.
type ProxyProtocol string

const (
	ProtoUnknown ProxyProtocol = ""
	ProtoHTTP    ProxyProtocol = "http"
	ProtoSOCKS5  ProxyProtocol = "socks5"
	ProtoMixed   ProxyProtocol = "mixed" // HTTP and SOCKS5 on one port
)

// SupportsHTTP reports whether HTTP_PROXY-style clients (Claude Code) can use the port.
func (p ProxyProtocol) SupportsHTTP() bool { return p != ProtoSOCKS5 }

// DetectProxyProtocol asks the port, over loopback only, whether it answers
// a SOCKS5 greeting and an HTTP request. Neither probe sends traffic out:
// the HTTP probe CONNECTs to 127.0.0.1:1, which the proxy refuses locally.
func DetectProxyProtocol(port int) ProxyProtocol {
	httpCh, socksCh := make(chan bool, 1), make(chan bool, 1)
	go func() { httpCh <- speaksHTTPProxy(port) }()
	go func() { socksCh <- speaksSOCKS5(port) }()
	httpOK, socksOK := <-httpCh, <-socksCh
	switch {
	case httpOK && socksOK:
		return ProtoMixed
	case httpOK:
		return ProtoHTTP
	case socksOK:
		return ProtoSOCKS5
	default:
		return ProtoUnknown
	}
}

func dialLoopback(port int) (net.Conn, error) {
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(900 * time.Millisecond))
	return conn, nil
}

// speaksSOCKS5 sends a SOCKS5 greeting offering "no authentication" and
// checks for a SOCKS5 reply (any method but 0xFF, "no acceptable methods").
func speaksSOCKS5(port int) bool {
	conn, err := dialLoopback(port)
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return false
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		return false
	}
	return reply[0] == 0x05 && reply[1] != 0xFF
}

// speaksHTTPProxy sends a CONNECT to a closed loopback port and checks that
// the answer is HTTP, whatever its status (502, 403…).
func speaksHTTPProxy(port int) bool {
	conn, err := dialLoopback(port)
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n"); err != nil {
		return false
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(conn, head); err != nil {
		return false
	}
	return bytes.Equal(head, []byte("HTTP/"))
}

// ProxyURL is the URL clients use for the port, socks5h:// when it speaks only SOCKS5.
func ProxyURL(port int, proto ProxyProtocol) string {
	if proto == ProtoSOCKS5 {
		return fmt.Sprintf("socks5h://127.0.0.1:%d", port)
	}
	return fmt.Sprintf("http://127.0.0.1:%d", port)
}
