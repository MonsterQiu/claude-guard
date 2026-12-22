//go:build realclaude

package platform

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"furci/internal/core"
)

func realRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Logf("%s %s: %v", name, strings.Join(args, " "), err)
	}
	return string(out)
}

// asRoot starts a program that ends when the function it returns is called.
func asRoot(t *testing.T, stdout, stderr io.Writer, name string, args ...string) (stop func()) {
	t.Helper()
	pidFile := filepath.Join(t.TempDir(), "pid")
	cmd := exec.Command("sudo", append([]string{"-n", "sh", "-c", `echo $$ > "$0"; exec "$@"`, pidFile, name}, args...)...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return func() {
		pid, _ := os.ReadFile(pidFile)
		realRun(t, "sudo", "-n", "kill", "-INT", strings.TrimSpace(string(pid)))
		done := make(chan struct{})
		go func() { _ = cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			realRun(t, "sudo", "-n", "kill", "-KILL", strings.TrimSpace(string(pid)))
			<-done
		}
	}
}

// watchMachine records what leaves this machine, with the process each packet comes from, and
// every process that starts. The function it returns ends that and reads it.
func watchMachine(t *testing.T) func() *realLog {
	t.Helper()
	file := filepath.Join(t.TempDir(), "packets.pcapng")
	var dumpSays, execs, esSays bytes.Buffer
	stopDump := asRoot(t, nil, &dumpSays, "tcpdump", "-i", "pktap,all", "-n", "-U", "-w", file,
		"not net 127.0.0.0/8 and not host ::1")
	stopES := asRoot(t, &execs, &esSays, "eslogger", "exec")
	time.Sleep(3 * time.Second)

	return func() *realLog {
		time.Sleep(time.Second)
		stopDump()
		stopES()
		t.Logf("tcpdump: %s\neslogger: %s", dumpSays.String(), esSays.String())
		l := &realLog{}
		sc := bufio.NewScanner(&execs)
		sc.Buffer(nil, 16<<20)
		for sc.Scan() {
			var e struct {
				Time  time.Time `json:"time"`
				Event struct {
					Exec struct {
						Target struct {
							Token struct {
								PID int `json:"pid"`
							} `json:"audit_token"`
							PPID       int `json:"ppid"`
							Executable struct {
								Path string `json:"path"`
							} `json:"executable"`
						} `json:"target"`
						Args []string `json:"args"`
					} `json:"exec"`
				} `json:"event"`
			}
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				t.Logf("eslogger: %v", err)
				continue
			}
			target := e.Event.Exec.Target
			l.procs = append(l.procs, realProc{at: e.Time, pid: target.Token.PID, parent: target.PPID, path: target.Executable.Path, args: strings.Join(e.Event.Exec.Args, " ")})
		}
		t.Logf("%d processes started", len(l.procs))
		realRun(t, "sudo", "-n", "chmod", "a+r", file)
		packets, err := readPackets(file)
		if err != nil {
			t.Errorf("reading the packets: %v", err)
		}
		t.Logf("%d packets", len(packets))
		save(t, t.Name()+"-tcpdump", realRun(t, "sh", "-c", `tcpdump -n -k -r "$0" 'udp or tcp[tcpflags] & tcp-syn != 0' 2>/dev/null | head -400`, file))
		l.readFlows(packets)
		return l
	}
}

// A packet is one of a capture from pktap, which tells the process a packet belongs to and, if that
// is a system service, the one it works for.
type packet struct {
	at           time.Time
	pid, forPID  int
	proc, forWho string
	ip           []byte
}

// readPackets reads the pcapng file that Apple's tcpdump writes for pktap, with its own additions:
// blocks that name a process, and options on each packet that refer to them.
func readPackets(path string) ([]packet, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	le := binary.LittleEndian
	options := func(b []byte, each func(code uint16, value []byte)) {
		for len(b) >= 4 {
			code, n := le.Uint16(b), int(le.Uint16(b[2:]))
			if code == 0 || 4+n > len(b) {
				return
			}
			each(code, b[4:4+n])
			b = b[min(len(b), 4+(n+3)&^3):]
		}
	}
	type process struct {
		pid  int
		name string
	}
	var links []uint16
	var procs []process
	var packets []packet
	for len(data) >= 12 {
		kind, size := le.Uint32(data), int(le.Uint32(data[4:]))
		if size < 12 || size > len(data) {
			return packets, fmt.Errorf("a block of %d bytes with %d left", size, len(data))
		}
		body := data[8 : size-4]
		data = data[size:]
		switch kind {
		case 1: // interface
			links = append(links, le.Uint16(body))
		case 0x80000001: // process
			p := process{pid: int(le.Uint32(body))}
			options(body[4:], func(code uint16, value []byte) {
				if code == 2 {
					p.name = string(bytes.TrimRight(value, "\x00"))
				}
			})
			procs = append(procs, p)
		case 6: // packet
			n := int(le.Uint32(body[12:]))
			micros := int64(le.Uint32(body[4:]))<<32 | int64(le.Uint32(body[8:]))
			p := packet{at: time.UnixMicro(micros)}
			options(body[20+(n+3)&^3:], func(code uint16, value []byte) {
				if (code != 0x8001 && code != 0x8003) || len(value) < 4 || int(le.Uint32(value)) >= len(procs) {
					return
				}
				who := procs[le.Uint32(value)]
				if code == 0x8001 {
					p.pid, p.proc = who.pid, who.name
				} else {
					p.forPID, p.forWho = who.pid, who.name
				}
			})
			frame := body[20 : 20+n]
			switch links[le.Uint32(body)] {
			case 0: // loopback and tunnels
				p.ip = frame[min(4, n):]
			case 1: // Ethernet
				if n < 14 || (frame[12] != 0x08 && frame[12] != 0x86) {
					continue
				}
				p.ip = frame[14:]
			default:
				p.ip = frame
			}
			packets = append(packets, p)
		}
	}
	return packets, nil
}

func (l *realLog) readFlows(packets []packet) {
	var own []netip.Addr
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			own = append(own, p.Addr())
		}
	}
	type flow struct {
		proto string
		port  uint16
		to    netip.AddrPort
	}
	index := make(map[flow]int)
	sent := make(map[flow][]byte)
	names := make(map[netip.Addr]string)
	for _, p := range packets {
		proto, from, to, flags, payload, ok := transport(p.ip)
		if !ok {
			continue
		}
		who := realProc{pid: p.pid, path: p.proc}
		if p.forWho != "" && p.forPID != p.pid {
			who = realProc{pid: p.forPID, path: p.forWho + " via " + p.proc}
		}
		if from.Port() == 53 {
			var m dnsmessage.Message
			if m.Unpack(payload) == nil && len(m.Questions) > 0 {
				for _, a := range m.Answers {
					switch r := a.Body.(type) {
					case *dnsmessage.AResource:
						names[netip.AddrFrom4(r.A)] = strings.TrimSuffix(m.Questions[0].Name.String(), ".")
					case *dnsmessage.AAAAResource:
						names[netip.AddrFrom16(r.AAAA)] = strings.TrimSuffix(m.Questions[0].Name.String(), ".")
					}
				}
			}
			continue
		}
		if !slices.Contains(own, from.Addr()) {
			continue
		}
		if to.Port() == 53 {
			var m dnsmessage.Message
			if m.Unpack(payload) == nil && len(m.Questions) > 0 {
				l.queries = append(l.queries, realQuery{at: p.at, pid: who.pid, program: who.path, name: strings.TrimSuffix(m.Questions[0].Name.String(), ".")})
			}
		}
		key := flow{proto, from.Port(), to}
		i, known := index[key]
		if !known || flags&0x12 == 0x02 {
			if proto == "tcp" && flags&0x12 != 0x02 {
				continue // opened before the capture began
			}
			i = len(l.conns)
			index[key] = i
			delete(sent, key)
			l.conns = append(l.conns, realConn{at: p.at, pid: who.pid, program: who.path, proto: proto, addr: to})
		}
		if proto == "tcp" && len(payload) > 0 && l.conns[i].host == "" && len(sent[key]) < 32<<10 {
			sent[key] = append(sent[key], payload...)
			l.conns[i].host = serverName(sent[key])
		}
	}
	for i := range l.conns {
		if l.conns[i].host == "" {
			l.conns[i].host = names[l.conns[i].addr.Addr()]
		}
	}
}

func transport(ip []byte) (proto string, from, to netip.AddrPort, flags byte, payload []byte, ok bool) {
	var src, dst netip.Addr
	var next byte
	switch {
	case len(ip) >= 20 && ip[0]>>4 == 4:
		src, dst = netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20]))
		next = ip[9]
		total, head := int(binary.BigEndian.Uint16(ip[2:])), int(ip[0]&15)*4
		if total == 0 || total > len(ip) {
			total = len(ip)
		}
		if head > total {
			return
		}
		payload = ip[head:total]
	case len(ip) >= 40 && ip[0]>>4 == 6:
		src, dst = netip.AddrFrom16([16]byte(ip[8:24])), netip.AddrFrom16([16]byte(ip[24:40]))
		next, payload = ip[6], ip[40:]
	default:
		return
	}
	if len(payload) < 8 {
		return
	}
	from = netip.AddrPortFrom(src, binary.BigEndian.Uint16(payload))
	to = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(payload[2:]))
	switch next {
	case 6:
		if len(payload) < 20 || int(payload[12]>>4)*4 > len(payload) {
			return
		}
		return "tcp", from, to, payload[13], payload[int(payload[12]>>4)*4:], true
	case 17:
		return "udp", from, to, 0, payload[8:], true
	}
	return
}

// serverName returns the name in the TLS ClientHello that sent starts with, once that is complete.
func serverName(sent []byte) (name string) {
	stop := errors.New("only the name is wanted")
	_ = tls.Server(helloConn{bytes.NewReader(sent)}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name = h.ServerName
		return nil, stop
	}}).Handshake()
	return name
}

type helloConn struct{ io.Reader }

func (helloConn) Write(b []byte) (int, error)      { return len(b), nil }
func (helloConn) Close() error                     { return nil }
func (helloConn) LocalAddr() net.Addr              { return nil }
func (helloConn) RemoteAddr() net.Addr             { return nil }
func (helloConn) SetDeadline(time.Time) error      { return nil }
func (helloConn) SetReadDeadline(time.Time) error  { return nil }
func (helloConn) SetWriteDeadline(time.Time) error { return nil }

func screenshot(t *testing.T, name string) {
	t.Helper()
	realRun(t, "/usr/sbin/screencapture", "-x", filepath.Join(realOut, name+".png"))
}

// pageText lists what a screen reader would find in Claude's window.
func pageText(t *testing.T) string {
	t.Helper()
	return osascript(t, `tell application "System Events" to tell process "Claude"
	set frontmost to true
	try
		set value of attribute "AXManualAccessibility" to true
	end try
	delay 3
	set out to ""
	repeat with w in windows
		set out to out & "window: " & (name of w) & linefeed
		repeat with e in entire contents of w
			try
				set out to out & (role of e) & " | " & (name of e) & " | " & (value of e as text) & linefeed
			on error
				try
					set out to out & (role of e) & " | " & (name of e) & linefeed
				end try
			end try
		end repeat
	end repeat
	return out
end tell`)
}

// press presses the button of that name in Claude's window.
func press(t *testing.T, name string) {
	t.Helper()
	t.Logf("pressing %q: %s", name, osascript(t, `tell application "System Events" to tell process "Claude"
	set frontmost to true
	repeat with w in windows
		repeat with e in entire contents of w
			try
				if role of e is "AXButton" and name of e is "`+name+`" then
					perform action "AXPress" of e
					return "pressed"
				end if
			end try
		end repeat
	end repeat
	return "not found"
end tell`))
}

func osascript(t *testing.T, script string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "osascript", "-e", script).CombinedOutput()
	if err != nil {
		t.Logf("osascript: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func isClaudeProgram(path string) bool {
	return strings.Contains(path, "/Claude.app/") || strings.HasPrefix(path, "Claude") || strings.HasPrefix(filepath.Base(path), "claude") || strings.HasPrefix(path, "ShipIt")
}

func TestRealDetectorDarwin(t *testing.T) {
	realMachine(t)
	start := time.Now()
	stop := watchMachine(t)
	realRun(t, "curl", "--noproxy", "*", "-sS", "-o", "/dev/null", "https://example.com/")
	realRun(t, "nslookup", "example.org", "1.1.1.1")
	l := stop()
	writeTables(t, "detector", start, l, startRecorder(t), func(p string) bool {
		return strings.HasPrefix(filepath.Base(p), "curl") || strings.HasPrefix(filepath.Base(p), "nslookup")
	})
}

func TestRealDesktopDarwin(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	d := c.adapter.(*darwinAdapter)
	app := d.FindClaudeDesktopApp()
	if app == "" {
		t.Fatal("Claude Desktop is not installed")
	}
	t.Cleanup(func() { d.TerminateClaudeDesktop() })
	rec.take()
	start := time.Now()
	stop := watchMachine(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	outcome, err := c.OpenClaudeDesktopInteractive(ctx, true)
	t.Logf("opened Claude: %+v, %v", outcome, err)
	for i, wait := range []time.Duration{10 * time.Second, 20 * time.Second, 50 * time.Second, 80 * time.Second, 50 * time.Second} {
		time.Sleep(wait)
		screenshot(t, fmt.Sprintf("desktop-%d", i+1))
		t.Logf("after %v: %+v", time.Since(start).Round(time.Second), d.InspectClaudeDesktop(app, core.RelayPortStart, ""))
	}
	save(t, "desktop-processes", realRun(t, "sh", "-c", `ps -axo pid,ppid,stat,command | grep -i claude | grep -v grep`))

	save(t, "desktop-page", pageText(t))
	press(t, "Get started")
	time.Sleep(12 * time.Second)
	screenshot(t, "desktop-sign-in")
	save(t, "desktop-page-2", pageText(t))
	for _, browser := range []string{"Safari", "Google Chrome"} {
		if strings.TrimSpace(realRun(t, "pgrep", "-x", browser)) != "" {
			ask := map[string]string{"Safari": "URL of every document", "Google Chrome": "URL of active tab of every window"}[browser]
			t.Logf("%s shows %s", browser, queryRe.ReplaceAllString(osascript(t, `tell application "`+browser+`" to get `+ask), "$1?…"))
		}
	}

	froze := d.FreezeClaudeDesktop()
	t.Logf("froze %v\n%s", froze, realRun(t, "sh", "-c", `ps -axo pid,stat,comm | grep -i "claude.app" | grep -v grep`))
	time.Sleep(3 * time.Second)
	thawed := d.ThawClaudeDesktop()
	t.Logf("thawed %v\n%s", thawed, realRun(t, "sh", "-c", `ps -axo pid,stat,comm | grep -i "claude.app" | grep -v grep`))
	time.Sleep(3 * time.Second)
	screenshot(t, "desktop-thawed")
	writeTables(t, "desktop", start, stop(), rec, isClaudeProgram)
}

func TestRealTerminalDarwin(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, buildFurci(t, "Furci"))
	cli := c.adapter.FindRealClaudeCLI(core.BinDir())
	t.Logf("claude is at %q", cli)
	if cli == "" {
		t.Fatal("claude is not installed")
	}
	rec.take()
	start := time.Now()
	stop := watchMachine(t)
	run := func(name string, env []string, command ...string) {
		ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, command[0], command[1:]...)
		cmd.Env = append(os.Environ(), env...)
		cmd.WaitDelay = 2 * time.Second
		cmd.Cancel = func() error {
			screenshot(t, "terminal-"+name)
			return cmd.Process.Signal(os.Interrupt)
		}
		if name == "interactive" { // Enter takes the first choice of each question
			keys, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				for range 6 {
					time.Sleep(5 * time.Second)
					_, _ = io.WriteString(keys, "\r")
				}
			}()
		}
		out, err := cmd.CombinedOutput()
		t.Logf("%s (%s): %v\n%s", name, strings.Join(command[1:], " "), err, queryRe.ReplaceAll(out, []byte("$1?…")))
	}
	shim := protectedShim("")
	run("version", nil, shim, "--version")
	run("ask", nil, shim, "-p", "hi")
	run("login", nil, shim, "auth", "login")
	realRun(t, "pkill", "-x", "Safari")
	run("login-browser", []string{"BROWSER=/bin/echo"}, shim, "auth", "login")
	run("interactive", []string{"TERM=xterm-256color"}, "script", "-q", filepath.Join(realOut, "terminal-interactive.txt"), shim)
	writeTables(t, "terminal", start, stop(), rec, isClaudeProgram)
	save(t, "terminal-sandbox", realRun(t, "sh", "-c", `log show --last `+strconv.Itoa(int(time.Since(start).Minutes())+1)+`m --style compact --predicate 'eventMessage CONTAINS "network-outbound" OR eventMessage CONTAINS "network-bind"' | tail -200`))
}
