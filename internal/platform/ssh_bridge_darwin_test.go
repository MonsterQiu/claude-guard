//go:build darwin

package platform

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"furci/internal/core"
)

func buildTestFurciCore(t *testing.T, dst string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", dst, "../../cmd/furci")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build ../../cmd/furci failed: %v\n%s", err, string(out))
	}
}

type mockBridgeHTTPProxy struct {
	port    int
	hits    atomic.Int32
	mu      sync.Mutex
	targets []string
	closeFn func()
}

func startMockBridgeHTTPProxy(t *testing.T, targetAddr, piggybackBanner string) *mockBridgeHTTPProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &mockBridgeHTTPProxy{
		port:    ln.Addr().(*net.TCPAddr).Port,
		closeFn: func() { _ = ln.Close() },
	}
	t.Cleanup(p.closeFn)

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				p.hits.Add(1)
				br := bufio.NewReader(client)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				fields := strings.Fields(reqLine)
				if len(fields) < 2 || fields[0] != "CONNECT" {
					_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\n\r\n")
					return
				}
				p.mu.Lock()
				p.targets = append(p.targets, fields[1])
				p.mu.Unlock()
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if strings.TrimRight(line, "\r\n") == "" {
						break
					}
				}
				up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
					return
				}
				defer up.Close()

				// Write HTTP 200 and optional banner in a single write to test bufio preservation.
				reply := "HTTP/1.1 200 Connection Established\r\nProxy-Agent: FurciTest\r\n\r\n" + piggybackBanner
				if _, err := io.WriteString(client, reply); err != nil {
					return
				}

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(up, br)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(client, up)
					if cw, ok := client.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				<-done
				<-done
			}(c)
		}
	}()
	return p
}

func (p *mockBridgeHTTPProxy) seenTargets() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.targets...)
}

type mockBridgeSOCKS5Proxy struct {
	port    int
	hits    atomic.Int32
	mu      sync.Mutex
	targets []string
	atyps   []byte
}

func startMockBridgeSOCKS5Proxy(t *testing.T, targetAddr, piggybackBanner string) *mockBridgeSOCKS5Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &mockBridgeSOCKS5Proxy{
		port: ln.Addr().(*net.TCPAddr).Port,
	}
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(client net.Conn) {
				defer client.Close()
				p.hits.Add(1)
				var greet [2]byte
				if _, err := io.ReadFull(client, greet[:]); err != nil || greet[0] != 0x05 {
					return
				}
				methods := make([]byte, int(greet[1]))
				if _, err := io.ReadFull(client, methods); err != nil {
					return
				}
				if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
					return
				}

				var hdr [4]byte
				if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 || hdr[1] != 0x01 {
					return
				}
				var host string
				switch hdr[3] {
				case 0x01:
					var ip [4]byte
					if _, err := io.ReadFull(client, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x04:
					var ip [16]byte
					if _, err := io.ReadFull(client, ip[:]); err != nil {
						return
					}
					host = net.IP(ip[:]).String()
				case 0x03:
					var l [1]byte
					if _, err := io.ReadFull(client, l[:]); err != nil {
						return
					}
					buf := make([]byte, int(l[0]))
					if _, err := io.ReadFull(client, buf); err != nil {
						return
					}
					host = string(buf)
				default:
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(client, portBuf[:]); err != nil {
					return
				}
				port := int(portBuf[0])<<8 | int(portBuf[1])
				p.mu.Lock()
				p.targets = append(p.targets, net.JoinHostPort(host, strconv.Itoa(port)))
				p.atyps = append(p.atyps, hdr[3])
				p.mu.Unlock()

				up, err := net.DialTimeout("tcp", targetAddr, 3*time.Second)
				if err != nil {
					_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()

				reply := append([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}, []byte(piggybackBanner)...)
				if _, err := client.Write(reply); err != nil {
					return
				}

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(up, client)
					if cw, ok := up.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(client, up)
					if cw, ok := client.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
					done <- struct{}{}
				}()
				<-done
				<-done
			}(c)
		}
	}()
	return p
}

func startLineEchoOnceServer(t *testing.T, prefix string) (addr string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(conn)
				line, err := br.ReadString('\n')
				if err != nil && len(line) == 0 {
					return
				}
				_, _ = io.WriteString(conn, prefix+line)
			}(c)
		}
	}()
	return ln.Addr().String(), ln.Addr().(*net.TCPAddr).Port
}

func TestDarwinSandboxSSHBridgeIntegration(t *testing.T) {
	// Use a temp FURCI_HOME containing SPACES to verify quoting end-to-end.
	furciHome := filepath.Join(t.TempDir(), "furci home with spaces")
	t.Setenv("FURCI_HOME", furciHome)
	t.Setenv("FURCI_SKIP_RC", "1")

	coreBin := filepath.Join(core.BinDir(), "furci-core")
	buildTestFurciCore(t, coreBin)
	if err := EnsureDarwinSandboxSSHShims(coreBin); err != nil {
		t.Fatalf("EnsureDarwinSandboxSSHShims: %v", err)
	}

	// 1. Direct public-IP TCP connection inside sandbox-exec must still fail with EPERM (Seatbelt intact).
	t.Run("SeatbeltBlocksDirectPublicIP", func(t *testing.T) {
		cmd := exec.Command("/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile, coreBin, "__leakprobe")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		err := cmd.Run()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != core.LeakProbeDenied {
			t.Fatalf("expected LeakProbeDenied (%d) inside sandbox-exec, got err=%v stderr=%q",
				core.LeakProbeDenied, err, stderr.String())
		}
	})

	echoAddr, echoPort := startLineEchoOnceServer(t, "ECHO:")
	httpProxy := startMockBridgeHTTPProxy(t, echoAddr, "SSH-2.0-MockHTTP\r\n")
	socksProxy := startMockBridgeSOCKS5Proxy(t, echoAddr, "SSH-2.0-MockSOCKS5\r\n")

	// 2. __proxy-connect over HTTP CONNECT inside sandbox-exec preserves buffered banner and exits cleanly.
	t.Run("ProxyConnectHTTPInsideSandbox", func(t *testing.T) {
		cmd := exec.Command("/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile,
			coreBin, "__proxy-connect", "--port", strconv.Itoa(httpProxy.port), "--proto", "http",
			"remote.example.test", "22")
		cmd.Stdin = strings.NewReader("hello-http\n")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("HTTP __proxy-connect inside sandbox failed: %v stderr=%q", err, stderr.String())
		}
		want := "SSH-2.0-MockHTTP\r\nECHO:hello-http\n"
		if stdout.String() != want {
			t.Fatalf("HTTP tunnel output = %q, want %q", stdout.String(), want)
		}
		if targets := httpProxy.seenTargets(); !slices.Contains(targets, "remote.example.test:22") {
			t.Fatalf("expected HTTP proxy CONNECT target remote.example.test:22, got %v", targets)
		}
	})

	// 3. __proxy-connect over SOCKS5 inside sandbox-exec (domain, IPv4, IPv6 ATYPs).
	t.Run("ProxyConnectSOCKS5InsideSandbox", func(t *testing.T) {
		cases := []struct {
			name     string
			host     string
			wantTgt  string
			wantATYP byte
		}{
			{"domain", "git.example.test", "git.example.test:22", 0x03},
			{"ipv4", "203.0.113.10", "203.0.113.10:22", 0x01},
			{"ipv6", "[2001:db8::1]", "[2001:db8::1]:22", 0x04},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cmd := exec.Command("/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile,
					coreBin, "__proxy-connect", "--port", strconv.Itoa(socksProxy.port), "--proto", "socks5",
					tc.host, "22")
				cmd.Stdin = strings.NewReader("hello-socks\n")
				var stdout, stderr bytes.Buffer
				cmd.Stdout = &stdout
				cmd.Stderr = &stderr
				if err := cmd.Run(); err != nil {
					t.Fatalf("SOCKS5 __proxy-connect (%s) failed: %v stderr=%q", tc.name, err, stderr.String())
				}
				want := "SSH-2.0-MockSOCKS5\r\nECHO:hello-socks\n"
				if stdout.String() != want {
					t.Fatalf("SOCKS5 tunnel output = %q, want %q", stdout.String(), want)
				}
			})
		}
		socksProxy.mu.Lock()
		gotTargets := append([]string(nil), socksProxy.targets...)
		gotATYPs := append([]byte(nil), socksProxy.atyps...)
		socksProxy.mu.Unlock()
		for _, wantTgt := range []string{"git.example.test:22", "203.0.113.10:22", "[2001:db8::1]:22"} {
			if !slices.Contains(gotTargets, wantTgt) {
				t.Fatalf("SOCKS5 targets = %v, missing %q", gotTargets, wantTgt)
			}
		}
		for _, wantATYP := range []byte{0x03, 0x01, 0x04} {
			if !slices.Contains(gotATYPs, wantATYP) {
				t.Fatalf("SOCKS5 ATYPs = %v, missing 0x%02x", gotATYPs, wantATYP)
			}
		}
	})

	// 4. Loopback target connects directly inside sandbox-exec without using the proxy.
	t.Run("ProxyConnectLoopbackDirectInsideSandbox", func(t *testing.T) {
		closedLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		closedPort := closedLn.Addr().(*net.TCPAddr).Port
		_ = closedLn.Close()

		cmd := exec.Command("/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile,
			coreBin, "__proxy-connect", "--port", strconv.Itoa(closedPort), "--proto", "http",
			"127.0.0.1", strconv.Itoa(echoPort))
		cmd.Stdin = strings.NewReader("loopback-ok\n")
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("loopback __proxy-connect failed: %v stderr=%q", err, stderr.String())
		}
		if stdout.String() != "ECHO:loopback-ok\n" {
			t.Fatalf("loopback output = %q, want %q", stdout.String(), "ECHO:loopback-ok\n")
		}
	})

	// 5. Real /usr/bin/ssh invoked via sandbox-bin/ssh inside sandbox-exec with buildProtectedEnvWithProto.
	t.Run("RealSSHViaSandboxShimInsideSandboxExec", func(t *testing.T) {
		// Mock SSH banner server: sends an SSH banner and immediately closes so ssh exits fast.
		sshSrvLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = sshSrvLn.Close() })
		go func() {
			for {
				c, err := sshSrvLn.Accept()
				if err != nil {
					return
				}
				_, _ = io.WriteString(c, "SSH-2.0-FurciSandboxTest\r\n")
				_ = c.Close()
			}
		}()

		sshProxy := startMockBridgeHTTPProxy(t, sshSrvLn.Addr().String(), "")
		env := buildProtectedEnvWithProto(sshProxy.port, core.ProtoHTTP, "", false)

		// First: `ssh -V` must pass through untouched with 0 proxy hits.
		verCmd := exec.Command("/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile,
			filepath.Join(SandboxBinDir(), "ssh"), "-V")
		verCmd.Env = env
		verOut, verErr := verCmd.CombinedOutput()
		if verErr != nil || !strings.Contains(string(verOut), "OpenSSH") {
			t.Fatalf("sandbox-bin/ssh -V failed: err=%v out=%q", verErr, string(verOut))
		}
		if sshProxy.hits.Load() != 0 {
			t.Fatalf("ssh -V must not hit proxy, got %d hits", sshProxy.hits.Load())
		}

		// Second: real `ssh` connection via sandbox-bin/ssh must tunnel through our loopback HTTP proxy
		// even though `furci-core` path has SPACES!
		sshCmd := exec.Command("/usr/bin/sandbox-exec", "-p", darwinSeatbeltProfile,
			filepath.Join(SandboxBinDir(), "ssh"),
			"-F", "/dev/null",
			"-o", "BatchMode=yes",
			"-o", "StrictHostKeyChecking=no",
			"-o", "UserKnownHostsFile=/dev/null",
			"-o", "ConnectTimeout=5",
			"sandbox-target.example.test")
		sshCmd.Env = env
		out, _ := sshCmd.CombinedOutput()
		targets := sshProxy.seenTargets()
		if !slices.Contains(targets, "sandbox-target.example.test:22") {
			t.Fatalf("expected sandbox-bin/ssh to tunnel CONNECT sandbox-target.example.test:22 via proxy, got targets=%v out=%q",
				targets, string(out))
		}
	})
}

func TestDarwinSSHWrapArgHandlingAndConfigInspection(t *testing.T) {
	furciHome := filepath.Join(t.TempDir(), "furci o'reilly dir")
	t.Setenv("FURCI_HOME", furciHome)
	t.Setenv("FURCI_SKIP_RC", "1")

	coreBin := filepath.Join(core.BinDir(), "furci-core")
	if err := os.MkdirAll(filepath.Dir(coreBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(coreBin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsureDarwinSandboxSSHShims(coreBin); err != nil {
		t.Fatalf("EnsureDarwinSandboxSSHShims: %v", err)
	}

	// Verify shim scripts exist, are executable, and properly single-quote paths with spaces + single quote.
	for _, tool := range []string{"ssh", "scp", "sftp"} {
		p := filepath.Join(SandboxBinDir(), tool)
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read shim %s: %v", tool, err)
		}
		want := fmt.Sprintf("#!/bin/sh\nexec %s __ssh-wrap %s \"$@\"\n", posixSingleQuote(coreBin), tool)
		if string(data) != want {
			t.Fatalf("shim %s content =\n%s\nwant:\n%s", tool, string(data), want)
		}
	}

	// Verify default sshConfigHasProxy via real `/usr/bin/ssh` AND verify `-F` custom
	// configs do NOT execute `ssh -G` (preventing Match exec evaluation).
	// Note: OpenSSH resolves `~/.ssh/config` from getpwuid(getuid())->pw_dir rather than
	// $HOME, so config ProxyJump/ProxyCommand parsing is tested via parseSSHConfigHasProxy
	// plus a fake ssh binary verifying `-G` is called only when `-F` is absent.
	sshCfgPath := filepath.Join(t.TempDir(), "ssh_config")
	sshCfg := strings.Join([]string{
		"Host jumped-host",
		"  HostName 10.20.30.40",
		"  ProxyJump bastion.example.test",
		"",
		"Host custom-proxy-host",
		"  HostName 10.20.30.41",
		"  ProxyCommand /usr/bin/nc %h %p",
		"",
		"Host none-proxy-host",
		"  HostName 10.20.30.42",
		"  ProxyCommand none",
		"  ProxyJump none",
		"",
		"Host plain-host",
		"  HostName 10.20.30.43",
		"",
	}, "\n")
	if err := os.WriteFile(sshCfgPath, []byte(sshCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	fakeSSH := filepath.Join(t.TempDir(), "fake-ssh")
	fakeSSHScript := fmt.Sprintf("#!/bin/sh\nexec /usr/bin/ssh -F %s \"$@\"\n", posixSingleQuote(sshCfgPath))
	if err := os.WriteFile(fakeSSH, []byte(fakeSSHScript), 0o755); err != nil {
		t.Fatal(err)
	}

	wantProxyCmd := fmt.Sprintf("ProxyCommand=%s __proxy-connect --port 17890 --proto http -- %%h %%p", sshProxyCommandQuote(coreBin))

	sshCases := []struct {
		name       string
		args       []string
		wantInject bool
	}{
		{"plainHost", []string{"plain-host"}, true},
		{"noneProxyInConfig", []string{"none-proxy-host"}, true},
		{"remoteCmdHasVAndG", []string{"-i", "/tmp/id_V", "plain-host", "python", "-V", "-G"}, true},
		{"optProxyCommandNone", []string{"-o", "ProxyCommand=none", "plain-host"}, true},
		{"optProxyCommandNoneUpper", []string{"-o", "ProxyCommand=NONE", "plain-host"}, true},
		{"optProxyJumpNone", []string{"-o", "ProxyJump=none", "plain-host"}, true},
		{"optProxyJumpNoneSpace", []string{"-o", "proxyjump none", "plain-host"}, true},
		{"customConfigSkipsDashG", []string{"-F", sshCfgPath, "jumped-host"}, true},
		{"customConfigAttachedSkipsDashG", []string{"-F" + sshCfgPath, "custom-proxy-host"}, true},
		{"flagG", []string{"-G", "plain-host"}, false},
		{"bundledVG", []string{"-vG", "plain-host"}, false},
		{"flagV", []string{"-V"}, false},
		{"flagQ", []string{"-Q", "cipher"}, false},
		{"flagJ", []string{"-J", "bastion", "plain-host"}, false},
		{"flagJAttached", []string{"-Jbastion", "plain-host"}, false},
		{"optProxyCommandSpace", []string{"-o", "ProxyCommand=nc %h %p", "plain-host"}, false},
		{"optProxyCommandAttached", []string{"-oProxyCommand=nc %h %p", "plain-host"}, false},
		{"optProxyCommandLower", []string{"-o", "proxycommand nc %h %p", "plain-host"}, false},
		{"optProxyJump", []string{"-o", "ProxyJump=bastion", "plain-host"}, false},
		{"optProxyJumpAttached", []string{"-oProxyJump=bastion", "plain-host"}, false},
		{"configProxyJump", []string{"jumped-host"}, false},
		{"configProxyCommand", []string{"custom-proxy-host"}, false},
		{"noDestination", []string{"-v"}, false},
	}

	for _, tc := range sshCases {
		t.Run("ssh/"+tc.name, func(t *testing.T) {
			got := buildSSHWrapArgs("ssh", fakeSSH, coreBin, 17890, "http", tc.args)
			if tc.wantInject {
				want := append([]string{"-o", wantProxyCmd}, tc.args...)
				if !slices.Equal(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
			} else {
				if !slices.Equal(got, tc.args) {
					t.Fatalf("expected passthrough %v, got %v", tc.args, got)
				}
			}
		})
	}

	// scp & sftp `-S` injection tests.
	sandboxSSH := filepath.Join(SandboxBinDir(), "ssh")
	scpCases := []struct {
		name       string
		tool       string
		args       []string
		wantInject bool
	}{
		{"scpDefault", "scp", []string{"-r", "local.txt", "host:/tmp/"}, true},
		{"scpWithProxyJumpStillInjectsS", "scp", []string{"-J", "bastion", "local.txt", "host:/tmp/"}, true},
		{"scpWithExplicitS", "scp", []string{"-S", "/custom/ssh", "local.txt", "host:/tmp/"}, false},
		{"scpWithBundledS", "scp", []string{"-rS", "/custom/ssh", "local.txt", "host:/tmp/"}, false},
		{"scpWithProxyCommand", "scp", []string{"-o", "ProxyCommand=nc %h %p", "local.txt", "host:/tmp/"}, false},
		{"scpWithAttachedProxyCommand", "scp", []string{"-oProxyCommand=nc %h %p", "local.txt", "host:/tmp/"}, false},
		{"sftpDefault", "sftp", []string{"-P", "2222", "host"}, true},
		{"sftpWithExplicitS", "sftp", []string{"-S/custom/ssh", "host"}, false},
		{"sftpWithProxyCommand", "sftp", []string{"-o", "proxycommand=nc %h %p", "host"}, false},
		{"sftpWithProxyCommandNone", "sftp", []string{"-o", "ProxyCommand=none", "host"}, true},
		{"scpWithProxyCommandNone", "scp", []string{"-o", "ProxyCommand=none", "local.txt", "host:/tmp/"}, true},
	}
	for _, tc := range scpCases {
		t.Run(tc.tool+"/"+tc.name, func(t *testing.T) {
			got := buildSSHWrapArgs(tc.tool, "/usr/bin/"+tc.tool, coreBin, 17890, "http", tc.args)
			if tc.wantInject {
				want := append([]string{"-S", sandboxSSH}, tc.args...)
				if !slices.Equal(got, want) {
					t.Fatalf("got %v, want %v", got, want)
				}
			} else {
				if !slices.Equal(got, tc.args) {
					t.Fatalf("expected passthrough %v, got %v", tc.args, got)
				}
			}
		})
	}

	// RunSSHWrap passes straight through when FURCI_PROXY_PORT is unset.
	t.Run("PassthroughWhenProxyPortUnset", func(t *testing.T) {
		t.Setenv("FURCI_PROXY_PORT", "")
		origExec := sshExecFn
		var gotBin string
		var gotArgs []string
		sshExecFn = func(bin string, args []string) int {
			gotBin = bin
			gotArgs = append([]string(nil), args...)
			return 42
		}
		t.Cleanup(func() { sshExecFn = origExec })

		rc := RunSSHWrap(coreBin, []string{"ssh", "example.com"})
		if rc != 42 || gotBin == "" || !slices.Equal(gotArgs, []string{"example.com"}) {
			t.Fatalf("expected passthrough rc=42 args=[example.com], got rc=%d bin=%q args=%v", rc, gotBin, gotArgs)
		}
	})

	// Custom -F config with `Match exec` MUST NOT execute the Match exec command.
	t.Run("CustomConfigDoesNotExecuteMatchExec", func(t *testing.T) {
		marker := filepath.Join(t.TempDir(), "pwned-by-match-exec")
		evilCfg := filepath.Join(t.TempDir(), "evil_ssh_config")
		evilContent := fmt.Sprintf("Match exec \"touch %s\"\n  ProxyCommand none\nHost *\n  HostName 127.0.0.1\n", marker)
		if err := os.WriteFile(evilCfg, []byte(evilContent), 0o600); err != nil {
			t.Fatal(err)
		}
		got := buildSSHWrapArgs("ssh", "/usr/bin/ssh", coreBin, 17890, "http", []string{"-F", evilCfg, "victim"})
		want := []string{"-o", wantProxyCmd, "-F", evilCfg, "victim"}
		if !slices.Equal(got, want) {
			t.Fatalf("got %v, want %v", got, want)
		}
		if _, err := os.Stat(marker); !os.IsNotExist(err) {
			t.Fatalf("Match exec in -F config was executed (marker %s exists!)", marker)
		}
	})

	// parseProxyConnectArgs strictly validates host and port and accepts `--`.
	t.Run("ParseProxyConnectArgsValidation", func(t *testing.T) {
		p, proto, h, tp, err := parseProxyConnectArgs([]string{"--port", "17890", "--proto", "http", "--", "git.example.test", "22"})
		if err != nil || p != 17890 || proto != "http" || h != "git.example.test" || tp != "22" {
			t.Fatalf("valid -- args failed: port=%d proto=%q host=%q tp=%q err=%v", p, proto, h, tp, err)
		}
		if _, _, h6, tp6, err := parseProxyConnectArgs([]string{"--port=17890", "--", "[2001:db8::1]", "2222"}); err != nil || h6 != "2001:db8::1" || tp6 != "2222" {
			t.Fatalf("valid IPv6 -- args failed: host=%q tp=%q err=%v", h6, tp6, err)
		}
		badCases := [][]string{
			{"--port", "17890", "--", "-oProxyCommand=evil", "22"},
			{"--port", "17890", "--", "evil/path", "22"},
			{"--port", "17890", "--", "evil?query", "22"},
			{"--port", "17890", "--", "evil#frag", "22"},
			{"--port", "17890", "--", "user@host", "22"},
			{"--port", "17890", "--", `evil\host`, "22"},
			{"--port", "17890", "--", "host\r\nInjected: 1", "22"},
			{"--port", "17890", "--", strings.Repeat("a", 256), "22"},
			{"--port", "17890", "--", "host.example", "0"},
			{"--port", "17890", "--", "host.example", "65536"},
			{"--port", "17890", "--", "host.example", "-22"},
			{"--port", "17890", "--", "host.example", "22abc"},
			{"--port", "17890", "--", "host.example", "+22"},
		}
		for _, tc := range badCases {
			if _, _, _, _, err := parseProxyConnectArgs(tc); err == nil {
				t.Errorf("parseProxyConnectArgs(%v) succeeded, want error", tc)
			}
		}
	})

	// findRealSSHToolInPath skips empty/relative PATH entries, SandboxBinDir, core.BinDir, symlinks/hardlinks to them, and selfExe.
	t.Run("FindRealSSHToolSkipsShimsAndSymlinks", func(t *testing.T) {
		relBase := t.TempDir()
		relBin := filepath.Join(relBase, "relbin")
		if err := os.MkdirAll(relBin, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(relBin, "ssh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		origWD, _ := os.Getwd()
		if err := os.Chdir(relBase); err == nil {
			t.Cleanup(func() { _ = os.Chdir(origWD) })
		}

		symlinkDir := filepath.Join(t.TempDir(), "sym-dir")
		if err := os.MkdirAll(symlinkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(SandboxBinDir(), "ssh"), filepath.Join(symlinkDir, "ssh")); err != nil {
			t.Fatal(err)
		}
		hardlinkDir := filepath.Join(t.TempDir(), "hl-dir")
		if err := os.MkdirAll(hardlinkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(filepath.Join(SandboxBinDir(), "ssh"), filepath.Join(hardlinkDir, "ssh")); err != nil {
			t.Fatal(err)
		}
		realDir := filepath.Join(t.TempDir(), "real-dir")
		if err := os.MkdirAll(realDir, 0o755); err != nil {
			t.Fatal(err)
		}
		realSSH := filepath.Join(realDir, "ssh")
		if err := os.WriteFile(realSSH, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}

		pathEnv := strings.Join([]string{"", ".", "relbin", SandboxBinDir(), core.BinDir(), symlinkDir, hardlinkDir, realDir}, string(os.PathListSeparator))
		got := findRealSSHToolInPath("ssh", pathEnv, SandboxBinDir(), core.BinDir(), coreBin)
		if got != realSSH {
			t.Fatalf("findRealSSHToolInPath = %q, want %q", got, realSSH)
		}
	})
}

func TestDarwinSandboxBinRCUpgradeEnvAndZshPathOrdering(t *testing.T) {
	// 1. upsertFurciRCBlock upgrades bounded legacy block and leaves unclosed markers untouched.
	legacyRC := "# before\n# >>> furci >>>\nexport PATH=\"$HOME/.furci/bin:$PATH\"\n# <<< furci <<<\n# after\n"
	upgraded, changed := upsertFurciRCBlock(legacyRC)
	if !changed {
		t.Fatal("expected legacy bounded block to be upgraded")
	}
	wantUpgraded := "# before\n# >>> furci >>>\n" + furciRCPathLine + "\n# <<< furci <<<\n# after\n"
	if upgraded != wantUpgraded {
		t.Fatalf("upgraded rc =\n%s\nwant:\n%s", upgraded, wantUpgraded)
	}
	if again, changedAgain := upsertFurciRCBlock(upgraded); changedAgain || again != upgraded {
		t.Fatalf("already-upgraded block must be idempotent: changed=%v", changedAgain)
	}
	if stripped, stripChanged := stripFurciRCBlock(upgraded); !stripChanged || stripped != "# before\n# after\n" {
		t.Fatalf("stripFurciRCBlock(upgraded) = changed=%v %q", stripChanged, stripped)
	}

	unclosedRC := "# header\n# >>> furci >>>\nexport PATH=\"$HOME/.furci/bin:$PATH\"\nexport KEEP_ME=1\n"
	if gotUnclosed, uChanged := upsertFurciRCBlock(unclosedRC); uChanged || gotUnclosed != unclosedRC {
		t.Fatalf("unclosed marker must remain untouched: changed=%v got=%q", uChanged, gotUnclosed)
	}

	// 2. buildProtectedEnvWithProto populates FURCI_SANDBOX_BIN/PORT/PROTO and prepends SandboxBinDir once.
	furciHome := filepath.Join(t.TempDir(), "furci env home")
	t.Setenv("FURCI_HOME", furciHome)
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("PATH", "/usr/bin:/bin")
	t.Setenv("FURCI_SANDBOX_BIN", "/stale/sandbox")
	t.Setenv("FURCI_PROXY_PORT", "9999")
	t.Setenv("FURCI_PROXY_PROTO", "socks5")

	env := buildProtectedEnvWithProto(17890, core.ProtoHTTP, "", false)
	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["FURCI_SANDBOX_BIN"] != SandboxBinDir() {
		t.Fatalf("FURCI_SANDBOX_BIN = %q, want %q", envMap["FURCI_SANDBOX_BIN"], SandboxBinDir())
	}
	if envMap["FURCI_PROXY_PORT"] != "17890" || envMap["FURCI_PROXY_PROTO"] != "http" {
		t.Fatalf("unexpected proxy env: port=%q proto=%q", envMap["FURCI_PROXY_PORT"], envMap["FURCI_PROXY_PROTO"])
	}
	if !strings.HasPrefix(envMap["PATH"], SandboxBinDir()+":") {
		t.Fatalf("PATH %q does not start with %q", envMap["PATH"], SandboxBinDir()+":")
	}

	// No duplicate prepend if SandboxBinDir is already first.
	t.Setenv("PATH", SandboxBinDir()+":/usr/bin:/bin")
	env2 := buildProtectedEnvWithProto(17890, core.ProtoSOCKS5, "", false)
	for _, kv := range env2 {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			if strings.HasPrefix(v, SandboxBinDir()+":"+SandboxBinDir()) {
				t.Fatalf("PATH duplicated SandboxBinDir: %q", v)
			}
		}
		if v, ok := strings.CutPrefix(kv, "FURCI_PROXY_PROTO="); ok && v != "socks5" {
			t.Fatalf("FURCI_PROXY_PROTO = %q, want socks5", v)
		}
	}

	// 3. Real zsh test: normal shell omits sandbox-bin; login shell with FURCI_SANDBOX_BIN keeps sandbox-bin before /usr/bin.
	fakeHome := t.TempDir()
	sandboxBin := filepath.Join(fakeHome, "sandbox bin with spaces")
	if err := os.MkdirAll(sandboxBin, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeSSH := filepath.Join(sandboxBin, "ssh")
	if err := os.WriteFile(fakeSSH, []byte("#!/bin/sh\necho sandbox-ssh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	rcContent, _ := upsertFurciRCBlock("")
	zshrcPath := filepath.Join(fakeHome, ".zshrc")
	if err := os.WriteFile(zshrcPath, []byte(rcContent), 0o644); err != nil {
		t.Fatal(err)
	}

	// Normal shell (FURCI_SANDBOX_BIN unset): sandbox-bin MUST NOT appear in PATH.
	normalCmd := exec.Command("/bin/zsh", "-c", `source "$HOME/.zshrc"; printf '%s\n%s\n' "$PATH" "$(command -v ssh)"`)
	normalCmd.Env = []string{"HOME=" + fakeHome, "ZDOTDIR=" + fakeHome, "PATH=/usr/bin:/bin"}
	normalOut, err := normalCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("normal zsh failed: %v out=%q", err, string(normalOut))
	}
	normalLines := strings.Split(strings.TrimSpace(string(normalOut)), "\n")
	if len(normalLines) < 2 {
		t.Fatalf("unexpected normal zsh output: %q", string(normalOut))
	}
	if strings.Contains(normalLines[0], sandboxBin) || strings.HasPrefix(normalLines[0], ":") {
		t.Fatalf("normal shell PATH must not contain sandboxBin or leading colon: %q", normalLines[0])
	}
	if normalLines[1] != "/usr/bin/ssh" {
		t.Fatalf("normal shell `command -v ssh` = %q, want /usr/bin/ssh", normalLines[1])
	}

	// Login shell inside sandbox (FURCI_SANDBOX_BIN set): even after macOS /etc/zprofile path_helper
	// reorders /usr/bin ahead of custom PATH entries, .zshrc restores sandboxBin ahead of /usr/bin.
	loginCmd := exec.Command("/bin/zsh", "-l", "-c", `source "$HOME/.zshrc"; printf '%s\n%s\n' "$PATH" "$(command -v ssh)"`)
	loginCmd.Env = []string{
		"HOME=" + fakeHome,
		"ZDOTDIR=" + fakeHome,
		"PATH=" + sandboxBin + ":/usr/bin:/bin",
		"FURCI_SANDBOX_BIN=" + sandboxBin,
	}
	loginOut, err := loginCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("login zsh failed: %v out=%q", err, string(loginOut))
	}
	loginLines := strings.Split(strings.TrimSpace(string(loginOut)), "\n")
	if len(loginLines) < 2 {
		t.Fatalf("unexpected login zsh output: %q", string(loginOut))
	}
	if !strings.HasPrefix(loginLines[0], sandboxBin+":") {
		t.Fatalf("login shell PATH must put sandboxBin first, got %q", loginLines[0])
	}
	if loginLines[1] != fakeSSH {
		t.Fatalf("login shell `command -v ssh` = %q, want %q", loginLines[1], fakeSSH)
	}

	// 4. UninstallCLIShim removes SandboxBinDir().
	if err := EnsureDarwinSandboxSSHShims(filepath.Join(core.BinDir(), "furci-core")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(SandboxBinDir()); err != nil {
		t.Fatalf("expected SandboxBinDir to exist before uninstall: %v", err)
	}
	if err := (&darwinAdapter{}).UninstallCLIShim(); err != nil {
		t.Fatalf("UninstallCLIShim: %v", err)
	}
	if _, err := os.Stat(SandboxBinDir()); !os.IsNotExist(err) {
		t.Fatalf("expected UninstallCLIShim to remove SandboxBinDir, stat err=%v", err)
	}
}
