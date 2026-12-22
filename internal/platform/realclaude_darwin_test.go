//go:build realclaude

package platform

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/binary"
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
	"golang.org/x/sys/unix"

	"furci/internal/core"
)

// isClaudeProgram also goes by the bare names that the packets come with.
func isClaudeProgram(path string) bool {
	name := strings.ToLower(filepath.Base(path))
	return strings.Contains(path, "/Claude.app/") || strings.HasPrefix(name, "claude") || strings.HasPrefix(name, "shipit")
}

// watchMachine records the packets that leave this machine, each with the process it comes from, and
// the processes that start. The function it returns ends that and reads it. The connections of
// Claude's updater do not show up among the sockets that lsof lists.
func watchMachine(t *testing.T) func() *realLog {
	t.Helper()
	dir := t.TempDir()
	file, pidFile := filepath.Join(dir, "packets.pcapng"), filepath.Join(dir, "pid")
	var says bytes.Buffer
	dump := exec.Command("sudo", "-n", "sh", "-c", `echo $$ > "$1"; exec tcpdump -i pktap -n -w "$2"`, "sh", pidFile, file)
	dump.Stderr = &says
	if err := dump.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- dump.Wait() }()
	select {
	case err := <-ended:
		t.Fatalf("tcpdump: %v, %s", err, says.String())
	case <-time.After(3 * time.Second):
	}
	enough, procs := make(chan struct{}), make(chan []realProc)
	go watchProcesses(enough, procs)

	return func() *realLog {
		time.Sleep(time.Second)
		pid, _ := os.ReadFile(pidFile)
		if out, err := exec.Command("sudo", "-n", "sh", "-c", `kill -INT "$1"; chmod a+r "$2"`, "sh", strings.TrimSpace(string(pid)), file).CombinedOutput(); err != nil {
			t.Fatalf("ending tcpdump: %v, %s", err, out)
		}
		<-ended
		close(enough)
		l := &realLog{procs: <-procs}
		packets, err := readPackets(file)
		if err != nil {
			t.Errorf("reading the packets: %v", err)
		}
		l.readFlows(packets)
		return l
	}
}

// watchProcesses asks for the running processes so often that it misses next to none.
func watchProcesses(enough <-chan struct{}, done chan<- []realProc) {
	type running struct {
		pid  int32
		name string
	}
	var procs []realProc
	seen := make(map[running]bool)
	for {
		list, _ := unix.SysctlKinfoProcSlice("kern.proc.all")
		for i := range list {
			p := &list[i]
			id := running{p.Proc.P_pid, unix.ByteSliceToString(p.Proc.P_comm[:])}
			if seen[id] {
				continue
			}
			seen[id] = true
			path, args := commandLine(int(id.pid))
			procs = append(procs, realProc{at: time.Now(), pid: int(id.pid), parent: int(p.Eproc.Ppid), path: cmp.Or(path, id.name), args: args})
		}
		select {
		case <-enough:
			done <- procs
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// commandLine returns the program and the arguments of a process of this user.
func commandLine(pid int) (path, args string) {
	raw, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil || len(raw) < 4 {
		return "", ""
	}
	argc := int(binary.LittleEndian.Uint32(raw))
	exe, rest, _ := bytes.Cut(raw[4:], []byte{0})
	list := bytes.SplitN(bytes.TrimLeft(rest, "\x00"), []byte{0}, argc+1) // the environment follows
	return string(exe), string(bytes.Join(list[:min(argc, len(list))], []byte(" ")))
}

// A packet is one of a capture from pktap, which tells the process that it belongs to and, if that
// is a service of the system, the one it is for.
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
			p := packet{at: time.UnixMicro(int64(le.Uint32(body[4:]))<<32 | int64(le.Uint32(body[8:])))}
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
			p.ip = body[20 : 20+n]
			if links[le.Uint32(body)] == 1 { // Ethernet
				p.ip = p.ip[min(14, n):]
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
	names := make(realNames)
	for _, p := range packets {
		proto, from, to, flags, payload, ok := transport(p.ip)
		if !ok {
			continue
		}
		pid, program := p.pid, p.proc
		if p.forWho != "" && p.forPID != p.pid {
			pid, program = p.forPID, p.forWho+" via "+p.proc
		}
		var m dnsmessage.Message
		dns := (from.Port() == 53 || to.Port() == 53) && m.Unpack(payload) == nil && len(m.Questions) > 0
		if from.Port() == 53 && dns {
			name := m.Questions[0].Name.String()
			for _, a := range m.Answers {
				switch r := a.Body.(type) {
				case *dnsmessage.AResource:
					names.add(pid, netip.AddrFrom4(r.A), name)
				case *dnsmessage.AAAAResource:
					names.add(pid, netip.AddrFrom16(r.AAAA), name)
				}
			}
		}
		if !slices.Contains(own, from.Addr()) {
			continue
		}
		if dns && p.proc == "mDNSResponder" {
			l.queries = append(l.queries, realQuery{at: p.at, pid: pid, program: program, name: strings.TrimSuffix(m.Questions[0].Name.String(), ".")})
			continue
		}
		key := flow{proto, from.Port(), to}
		i, known := index[key]
		if opens := proto == "udp" && !known || proto == "tcp" && flags&0x12 == 0x02; opens {
			i = len(l.conns)
			index[key] = i
			delete(sent, key)
			l.conns = append(l.conns, realConn{at: p.at, pid: pid, program: program, proto: proto, addr: to})
		} else if !known {
			continue // opened before the capture began
		}
		if proto == "tcp" && len(payload) > 0 && l.conns[i].host == "" && len(sent[key]) < 32<<10 {
			sent[key] = append(sent[key], payload...)
			if l.conns[i].host = serverName(sent[key]); l.conns[i].host != "" {
				names.add(pid, to.Addr(), l.conns[i].host)
			}
		}
	}
	for i := range l.conns {
		l.conns[i].host = cmp.Or(l.conns[i].host, names.of(l.conns[i].pid, l.conns[i].addr.Addr()))
	}
}

func transport(ip []byte) (proto string, from, to netip.AddrPort, flags byte, payload []byte, ok bool) {
	var src, dst netip.Addr
	var next byte
	switch {
	case len(ip) >= 20 && ip[0]>>4 == 4:
		src, dst = netip.AddrFrom4([4]byte(ip[12:16])), netip.AddrFrom4([4]byte(ip[16:20]))
		total, head := int(binary.BigEndian.Uint16(ip[2:])), int(ip[0]&15)*4
		if total == 0 || total > len(ip) { // left to the network card
			total = len(ip)
		}
		if head > total {
			return
		}
		next, payload = ip[9], ip[head:total]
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
	_ = tls.Server(helloConn{r: bytes.NewReader(sent)}, &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		name = h.ServerName
		return nil, stop
	}}).Handshake()
	return name
}

type helloConn struct {
	net.Conn
	r io.Reader
}

func (c helloConn) Read(b []byte) (int, error)     { return c.r.Read(b) }
func (helloConn) Write(b []byte) (int, error)      { return len(b), nil }
func (helloConn) Close() error                     { return nil }
func (helloConn) SetWriteDeadline(time.Time) error { return nil }

func screenshot(t *testing.T, name string) {
	t.Helper()
	if out, err := exec.Command("/usr/sbin/screencapture", "-x", filepath.Join(realOut, name+".png")).CombinedOutput(); err != nil {
		t.Logf("screencapture: %v, %s", err, out)
	}
}

func TestRealDesktopDarwin(t *testing.T) {
	realMachine(t)
	checkDetector(t, "/dev/null")
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	d := c.adapter.(*darwinAdapter)
	app := d.FindClaudeDesktopApp()
	if app == "" {
		t.Fatal("Claude Desktop is not installed")
	}
	port, _ := c.resolveActiveChannelPort(core.LoadConfig())
	t.Cleanup(func() { d.TerminateClaudeDesktop() })
	rec.take()
	start := time.Now()
	stop := watchMachine(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	if _, err := c.OpenClaudeDesktopInteractive(ctx, true); err != nil {
		t.Errorf("opening Claude: %v", err)
	}
	time.Sleep(150 * time.Second) // it looks for updates after half a minute or more
	screenshot(t, "desktop")

	st := d.InspectClaudeDesktop(app, port, core.ProxyURL(port, core.ProtoHTTP))
	t.Logf("%s: %+v", app, st)
	if !st.SameProxy || st.Unprotected || len(st.MainPIDs) != 1 {
		t.Error("this is not one Claude, opened by Furci")
	}
	stopped := func() bool {
		return !slices.ContainsFunc(st.MainTreePIDs, func(pid int) bool {
			out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
			return err == nil && !strings.HasPrefix(string(out), "T")
		})
	}
	if froze := d.FreezeClaudeDesktop(); !froze || !stopped() {
		t.Errorf("Claude was not frozen (said it was: %v)", froze)
	}
	if thawed := d.ThawClaudeDesktop(); !thawed || stopped() {
		t.Errorf("Claude was not thawed (said it was: %v)", thawed)
	}
	if hosts := judge(t, start, stop(), rec, false); hosts["claude.ai:443"] == 0 {
		t.Error("Claude did not load its page through the gateway")
	}
}

func TestRealTerminalDarwin(t *testing.T) {
	realMachine(t)
	checkDetector(t, "/dev/null")
	rec := startRecorder(t)
	c := startFurci(t, rec, buildFurci(t, "Furci"))
	t.Logf("claude is %s", c.adapter.FindRealClaudeCLI(core.BinDir()))
	browser, opened := filepath.Join(t.TempDir(), "browser"), filepath.Join(t.TempDir(), "opened")
	if err := os.WriteFile(browser, []byte("#!/bin/sh\nprintf %s \"$1\" > '"+opened+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tryTerminal(t, rec, c, false, browser, func(*realLog) string {
		link, _ := os.ReadFile(opened)
		return string(link)
	}, func(cmd *exec.Cmd) error { return cmd.Process.Signal(os.Interrupt) })
}

func TestRealSignInDarwin(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, buildFurci(t, "Furci"))
	trySignIn(t, rec, c, func(cmd *exec.Cmd) error { return cmd.Process.Signal(os.Interrupt) })
}
