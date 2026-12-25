package platform

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"furci/internal/core"
)

const (
	proxyConnectDialTimeout  = 15 * time.Second
	sshConfigInspectTimeout  = 2 * time.Second
	proxyConnectMaxLineBytes = 8192
	proxyConnectMaxHdrBytes  = 65536
	proxyConnectMaxHdrLines  = 128
)

var (
	sshSandboxTools = []string{"ssh", "scp", "sftp"}
	sshExecFn       = execPassthrough
)

// SandboxBinDir returns the directory holding sandbox-only CLI wrappers (ssh/scp/sftp)
// that are only placed on PATH inside a Furci-protected macOS Seatbelt session.
func SandboxBinDir() string {
	return filepath.Join(core.HomeDir(), "sandbox-bin")
}

func posixSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sshProxyCommandQuote(exe string) string {
	return strings.ReplaceAll(posixSingleQuote(exe), "%", "%%")
}

func normalizedProxyConnectProto(proto core.ProxyProtocol) string {
	switch strings.ToLower(strings.TrimSpace(string(proto))) {
	case "socks5", "socks5h":
		return "socks5"
	default:
		return "http"
	}
}

func prependPathDir(pathEnv, dir string) string {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return pathEnv
	}
	if pathEnv == "" {
		return dir
	}
	parts := filepath.SplitList(pathEnv)
	if len(parts) > 0 && filepath.Clean(parts[0]) == filepath.Clean(dir) {
		return pathEnv
	}
	return dir + string(os.PathListSeparator) + pathEnv
}

// EnsureDarwinSandboxSSHShims atomically installs POSIX /bin/sh wrappers for
// ssh, scp, and sftp into SandboxBinDir(), forwarding to `furciCoreExe __ssh-wrap <tool>`.
func EnsureDarwinSandboxSSHShims(furciCoreExe string) error {
	exe := strings.TrimSpace(furciCoreExe)
	if exe == "" {
		return errors.New("empty furci-core executable path")
	}
	if !filepath.IsAbs(exe) {
		if abs, err := filepath.Abs(exe); err == nil {
			exe = abs
		}
	}

	homeDir := core.HomeDir()
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(homeDir, 0o700)

	dir := SandboxBinDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(dir, 0o700)

	quotedExe := posixSingleQuote(exe)
	for _, tool := range sshSandboxTools {
		dst := filepath.Join(dir, tool)
		script := fmt.Sprintf("#!/bin/sh\nexec %s __ssh-wrap %s \"$@\"\n", quotedExe, tool)
		if info, err := os.Lstat(dst); err == nil && info.Mode().IsRegular() && info.Mode().Perm() == 0o755 {
			if existing, readErr := os.ReadFile(dst); readErr == nil && string(existing) == script {
				continue
			}
		}
		if err := writeExecutableAtomically(dir, dst, tool, script); err != nil {
			return err
		}
	}
	return nil
}

func writeExecutableAtomically(dir, dst, prefix, content string) error {
	tmp, err := os.CreateTemp(dir, prefix+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := tmp.WriteString(content); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return nil
}

// RunProxyConnect implements `furci-core __proxy-connect --port <p> [--proto <http|socks5>] <host> <port>`,
// bridging OpenSSH ProxyCommand stdin/stdout over Furci's loopback gateway.
func RunProxyConnect(args []string) int {
	return runProxyConnectIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runProxyConnectIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	proxyPort, proxyProto, host, targetPort, err := parseProxyConnectArgs(args)
	if err != nil {
		fmt.Fprintf(stderr, "furci __proxy-connect: %v\n", err)
		return 1
	}

	var (
		conn         net.Conn
		remoteReader io.Reader
	)
	if isSSHLoopbackHost(host) {
		conn, err = net.DialTimeout("tcp", net.JoinHostPort(host, targetPort), proxyConnectDialTimeout)
		if err != nil {
			fmt.Fprintf(stderr, "furci __proxy-connect: direct loopback dial %s failed: %v\n", net.JoinHostPort(host, targetPort), err)
			return 1
		}
		remoteReader = conn
	} else {
		if proxyPort <= 0 || proxyPort > 65535 {
			fmt.Fprintf(stderr, "furci __proxy-connect: missing or invalid proxy port (use --port or FURCI_PROXY_PORT)\n")
			return 1
		}
		proxyAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(proxyPort))
		conn, err = net.DialTimeout("tcp", proxyAddr, proxyConnectDialTimeout)
		if err != nil {
			fmt.Fprintf(stderr, "furci __proxy-connect: dial loopback proxy %s failed: %v\n", proxyAddr, err)
			return 1
		}
		_ = conn.SetDeadline(time.Now().Add(proxyConnectDialTimeout))
		var br *bufio.Reader
		if proxyProto == "socks5" {
			br, err = handshakeSOCKS5Connect(conn, host, targetPort)
		} else {
			br, err = handshakeHTTPConnect(conn, host, targetPort)
		}
		if err != nil {
			_ = conn.Close()
			fmt.Fprintf(stderr, "furci __proxy-connect: %v\n", err)
			return 1
		}
		_ = conn.SetDeadline(time.Time{})
		remoteReader = br
	}

	go func() {
		_, _ = io.Copy(conn, stdin)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()

	_, copyErr := io.Copy(stdout, remoteReader)
	_ = conn.Close()
	if copyErr != nil && !errors.Is(copyErr, net.ErrClosed) {
		return 1
	}
	return 0
}

func parseProxyConnectArgs(args []string) (proxyPort int, proxyProto, host, targetPort string, err error) {
	var (
		portSet  bool
		protoSet bool
		pos      []string
	)
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		switch {
		case arg == "--port":
			if i+1 >= len(args) {
				return 0, "", "", "", errors.New("--port requires a value")
			}
			i++
			p, pErr := strconv.Atoi(strings.TrimSpace(args[i]))
			if pErr != nil || p <= 0 || p > 65535 {
				return 0, "", "", "", fmt.Errorf("invalid --port %q", args[i])
			}
			proxyPort = p
			portSet = true
		case strings.HasPrefix(arg, "--port="):
			raw := strings.TrimSpace(strings.TrimPrefix(arg, "--port="))
			p, pErr := strconv.Atoi(raw)
			if pErr != nil || p <= 0 || p > 65535 {
				return 0, "", "", "", fmt.Errorf("invalid --port %q", raw)
			}
			proxyPort = p
			portSet = true
		case arg == "--proto":
			if i+1 >= len(args) {
				return 0, "", "", "", errors.New("--proto requires a value")
			}
			i++
			proxyProto = args[i]
			protoSet = true
		case strings.HasPrefix(arg, "--proto="):
			proxyProto = strings.TrimPrefix(arg, "--proto=")
			protoSet = true
		case strings.HasPrefix(arg, "-"):
			return 0, "", "", "", fmt.Errorf("unknown flag %q", arg)
		default:
			pos = append(pos, arg)
		}
	}

	if len(pos) != 2 {
		return 0, "", "", "", errors.New("usage: __proxy-connect --port <p> [--proto <http|socks5>] -- <host> <port>")
	}
	host = trimHostBrackets(strings.TrimSpace(pos[0]))
	targetPort = strings.TrimSpace(pos[1])
	if !isValidProxyConnectHost(host) || !isValidProxyConnectPort(targetPort) {
		return 0, "", "", "", errors.New("invalid target host or port")
	}

	if !portSet {
		if envPort := strings.TrimSpace(os.Getenv("FURCI_PROXY_PORT")); envPort != "" {
			if p, pErr := strconv.Atoi(envPort); pErr == nil && p > 0 && p <= 65535 {
				proxyPort = p
			}
		}
	}
	if !protoSet {
		proxyProto = os.Getenv("FURCI_PROXY_PROTO")
	}
	switch strings.ToLower(strings.TrimSpace(proxyProto)) {
	case "", "http", "mixed":
		proxyProto = "http"
	case "socks5", "socks5h":
		proxyProto = "socks5"
	default:
		return 0, "", "", "", fmt.Errorf("unsupported proxy protocol %q", proxyProto)
	}
	return proxyPort, proxyProto, host, targetPort, nil
}

func trimHostBrackets(host string) string {
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") && len(host) > 2 {
		return host[1 : len(host)-1]
	}
	return host
}

func isValidProxyConnectHost(host string) bool {
	if len(host) == 0 || len(host) > 255 {
		return false
	}
	if strings.HasPrefix(host, "-") {
		return false
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c >= 0x7f {
			return false
		}
		switch c {
		case '/', '?', '#', '@', '\\':
			return false
		}
	}
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		isAlpha := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
		isDigit := c >= '0' && c <= '9'
		if !(isAlpha || isDigit || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func isValidProxyConnectPort(port string) bool {
	if len(port) == 0 || len(port) > 5 {
		return false
	}
	for i := 0; i < len(port); i++ {
		if port[i] < '0' || port[i] > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

func isSSHLoopbackHost(host string) bool {
	h := strings.TrimSuffix(trimHostBrackets(strings.TrimSpace(host)), ".")
	if h == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func handshakeHTTPConnect(conn net.Conn, host, port string) (*bufio.Reader, error) {
	target := net.JoinHostPort(host, port)
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Connection: Keep-Alive\r\n\r\n", target, target)
	if _, err := io.WriteString(conn, req); err != nil {
		return nil, fmt.Errorf("write HTTP CONNECT %s: %w", target, err)
	}

	br := bufio.NewReader(conn)
	statusRaw, err := readBoundedLine(br, proxyConnectMaxLineBytes)
	if err != nil {
		return nil, fmt.Errorf("read HTTP CONNECT status for %s: %w", target, err)
	}
	statusLine := strings.TrimRight(statusRaw, "\r\n")
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		return nil, fmt.Errorf("malformed HTTP CONNECT response %q", statusLine)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code < 200 || code >= 300 {
		return nil, fmt.Errorf("HTTP CONNECT %s rejected: %s", target, statusLine)
	}

	totalBytes := len(statusRaw)
	for i := 0; i < proxyConnectMaxHdrLines; i++ {
		line, err := readBoundedLine(br, proxyConnectMaxLineBytes)
		if err != nil {
			return nil, fmt.Errorf("read HTTP CONNECT headers for %s: %w", target, err)
		}
		totalBytes += len(line)
		if totalBytes > proxyConnectMaxHdrBytes {
			return nil, errors.New("HTTP CONNECT response headers exceeded limit")
		}
		if strings.TrimRight(line, "\r\n") == "" {
			return br, nil
		}
	}
	return nil, errors.New("HTTP CONNECT response had too many headers")
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	var sb strings.Builder
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		if sb.Len()+len(frag) > maxLen {
			return "", errors.New("proxy response line too long")
		}
		sb.Write(frag)
		if !isPrefix {
			return sb.String(), nil
		}
	}
}

func handshakeSOCKS5Connect(conn net.Conn, host, port string) (*bufio.Reader, error) {
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid SOCKS5 target port %q", port)
	}

	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, fmt.Errorf("write SOCKS5 greeting: %w", err)
	}
	br := bufio.NewReader(conn)
	var methodResp [2]byte
	if _, err := io.ReadFull(br, methodResp[:]); err != nil {
		return nil, fmt.Errorf("read SOCKS5 greeting reply: %w", err)
	}
	if methodResp[0] != 0x05 || methodResp[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 no-auth rejected (ver=%d method=0x%02x)", methodResp[0], methodResp[1])
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid SOCKS5 host %q", host)
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	req = append(req, byte(portNum>>8), byte(portNum))

	if _, err := conn.Write(req); err != nil {
		return nil, fmt.Errorf("write SOCKS5 CONNECT request: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("read SOCKS5 CONNECT reply: %w", err)
	}
	if hdr[0] != 0x05 {
		return nil, fmt.Errorf("unexpected SOCKS5 reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 CONNECT %s rejected (rep=0x%02x)", net.JoinHostPort(host, port), hdr[1])
	}

	switch hdr[3] {
	case 0x01:
		var discard [6]byte
		if _, err := io.ReadFull(br, discard[:]); err != nil {
			return nil, fmt.Errorf("read SOCKS5 IPv4 bind addr: %w", err)
		}
	case 0x04:
		var discard [18]byte
		if _, err := io.ReadFull(br, discard[:]); err != nil {
			return nil, fmt.Errorf("read SOCKS5 IPv6 bind addr: %w", err)
		}
	case 0x03:
		lenByte, err := br.ReadByte()
		if err != nil {
			return nil, fmt.Errorf("read SOCKS5 domain bind len: %w", err)
		}
		discard := make([]byte, int(lenByte)+2)
		if _, err := io.ReadFull(br, discard); err != nil {
			return nil, fmt.Errorf("read SOCKS5 domain bind addr: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported SOCKS5 ATYP 0x%02x", hdr[3])
	}
	return br, nil
}

// RunSSHWrap implements `furci-core __ssh-wrap <ssh|scp|sftp> [args...]`, transparently
// tunneling OpenSSH invocations inside Furci's sandbox through the loopback gateway.
func RunSSHWrap(selfExe string, args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "furci __ssh-wrap: missing tool name (ssh|scp|sftp)")
		return 2
	}
	tool := args[0]
	if tool != "ssh" && tool != "scp" && tool != "sftp" {
		fmt.Fprintf(os.Stderr, "furci __ssh-wrap: unsupported tool %q\n", tool)
		return 2
	}
	toolArgs := args[1:]

	if strings.TrimSpace(selfExe) == "" {
		selfExe, _ = os.Executable()
	}
	realTool := findRealSSHTool(tool, selfExe)
	if realTool == "" {
		fmt.Fprintf(os.Stderr, "furci __ssh-wrap: could not locate real %s executable\n", tool)
		return 127
	}

	proxyPort, err := strconv.Atoi(strings.TrimSpace(os.Getenv("FURCI_PROXY_PORT")))
	if err != nil || proxyPort <= 0 || proxyPort > 65535 {
		return sshExecFn(realTool, toolArgs)
	}
	proxyProto := normalizedProxyConnectProto(core.ProxyProtocol(os.Getenv("FURCI_PROXY_PROTO")))

	finalArgs := buildSSHWrapArgs(tool, realTool, selfExe, proxyPort, proxyProto, toolArgs)
	return sshExecFn(realTool, finalArgs)
}

func buildSSHWrapArgs(tool, realTool, selfExe string, proxyPort int, proxyProto string, toolArgs []string) []string {
	if len(toolArgs) == 0 {
		return toolArgs
	}
	switch tool {
	case "scp", "sftp":
		if scpOrSFTPHasCustomSSH(tool, toolArgs) {
			return toolArgs
		}
		out := make([]string, 0, len(toolArgs)+2)
		out = append(out, "-S", filepath.Join(SandboxBinDir(), "ssh"))
		out = append(out, toolArgs...)
		return out
	case "ssh":
		if sshArgsShouldPassthrough(toolArgs) {
			return toolArgs
		}
		if sshConfigHasProxy(realTool, toolArgs) {
			return toolArgs
		}
		proxyCmd := fmt.Sprintf("%s __proxy-connect --port %d --proto %s -- %%h %%p", sshProxyCommandQuote(selfExe), proxyPort, proxyProto)
		out := make([]string, 0, len(toolArgs)+2)
		out = append(out, "-o", "ProxyCommand="+proxyCmd)
		out = append(out, toolArgs...)
		return out
	default:
		return toolArgs
	}
}

func sshArgsShouldPassthrough(args []string) bool {
	const sshArgOpts = "BbcDEeFIiJLlmOopPQRSwW"
	hasDest := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				hasDest = true
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			hasDest = true
			break
		}
		for j := 1; j < len(arg); j++ {
			ch := arg[j]
			switch ch {
			case 'G', 'V', 'Q', 'J':
				return true
			case 'o':
				var val string
				if j+1 < len(arg) {
					val = arg[j+1:]
				} else if i+1 < len(args) {
					i++
					val = args[i]
				}
				if isSSHProxyOption(val, true) {
					return true
				}
				j = len(arg)
			default:
				if strings.IndexByte(sshArgOpts, ch) >= 0 {
					if j+1 == len(arg) && i+1 < len(args) {
						i++
					}
					j = len(arg)
				}
			}
		}
	}
	return !hasDest
}

func scpOrSFTPHasCustomSSH(tool string, args []string) bool {
	argOpts := "cDFiJloPSX"
	if tool == "sftp" {
		argOpts = "BbcDFiJloPRSsX"
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		for j := 1; j < len(arg); j++ {
			ch := arg[j]
			switch ch {
			case 'S':
				return true
			case 'o':
				var val string
				if j+1 < len(arg) {
					val = arg[j+1:]
				} else if i+1 < len(args) {
					i++
					val = args[i]
				}
				if isSSHProxyOption(val, false) {
					return true
				}
				j = len(arg)
			default:
				if strings.IndexByte(argOpts, ch) >= 0 {
					if j+1 == len(arg) && i+1 < len(args) {
						i++
					}
					j = len(arg)
				}
			}
		}
	}
	return false
}

func isSSHProxyOption(opt string, checkJump bool) bool {
	s := strings.TrimSpace(opt)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	} else {
		s = strings.TrimLeft(s, `"'`)
	}
	lower := strings.ToLower(s)
	matchesNonEmpty := func(key string) bool {
		if !strings.HasPrefix(lower, key) || len(lower) <= len(key) {
			return false
		}
		next := lower[len(key)]
		if next != '=' && next != ' ' && next != '\t' {
			return false
		}
		val := strings.TrimSpace(s[len(key)+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = strings.TrimSpace(val[1 : len(val)-1])
		}
		return val != "" && !strings.EqualFold(val, "none")
	}
	if matchesNonEmpty("proxycommand") {
		return true
	}
	return checkJump && matchesNonEmpty("proxyjump")
}

func sshArgsHasCustomConfigFile(args []string) bool {
	const sshArgOpts = "BbcDEeFIiJLlmOopPQRSwW"
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		for j := 1; j < len(arg); j++ {
			ch := arg[j]
			if ch == 'F' {
				return true
			}
			if strings.IndexByte(sshArgOpts, ch) >= 0 {
				if j+1 == len(arg) && i+1 < len(args) {
					i++
				}
				break
			}
		}
	}
	return false
}

func sshConfigHasProxy(realSSH string, args []string) bool {
	// Never invoke `ssh -G` when the caller supplies a custom `-F <file>` config,
	// because OpenSSH evaluates `Match exec` directives even under `-G`.
	if sshArgsHasCustomConfigFile(args) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), sshConfigInspectTimeout)
	defer cancel()

	gArgs := make([]string, 0, len(args)+1)
	gArgs = append(gArgs, "-G")
	gArgs = append(gArgs, args...)
	cmd := exec.CommandContext(ctx, realSSH, gArgs...)
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	return parseSSHConfigHasProxy(string(out))
}

func parseSSHConfigHasProxy(out string) bool {
	for _, rawLine := range strings.Split(out, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(key))
		v := strings.TrimSpace(val)
		if (k == "proxycommand" || k == "proxyjump") && v != "" && !strings.EqualFold(v, "none") {
			return true
		}
	}
	return false
}

func findRealSSHTool(tool, selfExe string) string {
	return findRealSSHToolInPath(tool, os.Getenv("PATH"), SandboxBinDir(), core.BinDir(), selfExe)
}

func findRealSSHToolInPath(tool, pathEnv, sandboxDir, binDir, selfExe string) string {
	sandboxClean := filepath.Clean(sandboxDir)
	binClean := filepath.Clean(binDir)
	sandboxReal := canonicalPath(sandboxDir)
	binReal := canonicalPath(binDir)
	sandboxInfo, _ := os.Stat(sandboxDir)
	binInfo, _ := os.Stat(binDir)
	wrapperInfo, _ := os.Stat(filepath.Join(sandboxDir, tool))
	selfClean := ""
	selfReal := ""
	var selfInfo os.FileInfo
	if strings.TrimSpace(selfExe) != "" {
		selfClean = filepath.Clean(selfExe)
		selfReal = canonicalPath(selfExe)
		selfInfo, _ = os.Stat(selfExe)
	}

	isExcludedDir := func(dir string) bool {
		c := filepath.Clean(dir)
		if (sandboxClean != "" && c == sandboxClean) || (binClean != "" && c == binClean) {
			return true
		}
		r := canonicalPath(dir)
		if (sandboxReal != "" && r == sandboxReal) || (binReal != "" && r == binReal) {
			return true
		}
		if dirInfo, err := os.Stat(dir); err == nil {
			if sandboxInfo != nil && os.SameFile(dirInfo, sandboxInfo) {
				return true
			}
			if binInfo != nil && os.SameFile(dirInfo, binInfo) {
				return true
			}
		}
		return false
	}

	isExcludedFile := func(cand string, candInfo os.FileInfo) bool {
		c := filepath.Clean(cand)
		if selfClean != "" && c == selfClean {
			return true
		}
		r := canonicalPath(cand)
		if selfReal != "" && r == selfReal {
			return true
		}
		if pathWithinDir(r, sandboxReal) || pathWithinDir(r, binReal) {
			return true
		}
		if candInfo != nil {
			if selfInfo != nil && os.SameFile(candInfo, selfInfo) {
				return true
			}
			if wrapperInfo != nil && os.SameFile(candInfo, wrapperInfo) {
				return true
			}
		}
		return false
	}

	statExecutableFile := func(cand string) (os.FileInfo, bool) {
		info, err := os.Stat(cand)
		if err != nil || info.IsDir() {
			return nil, false
		}
		if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
			return nil, false
		}
		return info, true
	}

	for _, rawDir := range filepath.SplitList(pathEnv) {
		dir := strings.TrimSpace(rawDir)
		if dir == "" || !filepath.IsAbs(dir) || isExcludedDir(dir) {
			continue
		}
		cand := filepath.Join(dir, tool)
		info, ok := statExecutableFile(cand)
		if !ok || isExcludedFile(cand, info) {
			continue
		}
		return cand
	}

	if runtime.GOOS != "windows" {
		fallback := filepath.Join("/usr/bin", tool)
		if info, ok := statExecutableFile(fallback); ok && !isExcludedFile(fallback, info) {
			return fallback
		}
	}
	return ""
}

func canonicalPath(p string) string {
	if strings.TrimSpace(p) == "" {
		return ""
	}
	if r, err := filepath.EvalSymlinks(p); err == nil && r != "" {
		return filepath.Clean(r)
	}
	return filepath.Clean(p)
}

func pathWithinDir(path, dir string) bool {
	if path == "" || dir == "" {
		return false
	}
	if path == dir {
		return true
	}
	sep := string(os.PathSeparator)
	if !strings.HasSuffix(dir, sep) {
		dir += sep
	}
	return strings.HasPrefix(path, dir)
}
