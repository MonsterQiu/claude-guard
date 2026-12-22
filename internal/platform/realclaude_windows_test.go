//go:build realclaude

package platform

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"furci/internal/core"
)

func isClaudeProgram(path string) bool {
	p := strings.ToLower(path)
	return strings.HasSuffix(p, `\claude.exe`) || strings.Contains(p, `\windowsapps\claude_`) || strings.Contains(p, `\anthropicclaude\`)
}

func realRun(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v, %s", name, strings.Join(args, " "), err, out)
	}
}

func powershell(t *testing.T, script string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
	if err != nil {
		t.Logf("PowerShell: %v, %s", err, out)
	}
	return string(out)
}

const dnsLog = "Microsoft-Windows-DNS-Client/Operational"

// watchMachine has Windows note every process that starts, every connection that its filtering
// platform lets through or blocks, and every name looked up, each with the process it comes from.
// The function it returns reads what was noted since. Compared once with the trace of the provider
// Microsoft-Windows-Kernel-Network, the log of connections missed none.
func watchMachine(t *testing.T) func() *realLog {
	t.Helper()
	const connections, processCreation = "{0CCE9226-69AE-11D9-BED3-505054503030}", "{0CCE922B-69AE-11D9-BED3-505054503030}"
	realRun(t, "auditpol", "/set", "/subcategory:"+connections, "/success:enable", "/failure:enable")
	realRun(t, "auditpol", "/set", "/subcategory:"+processCreation, "/success:enable")
	realRun(t, "reg", "add", `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit`, "/v", "ProcessCreationIncludeCmdLine_Enabled", "/t", "REG_DWORD", "/d", "1", "/f")
	realRun(t, "wevtutil", "sl", "Security", "/ms:1073741824")
	realRun(t, "wevtutil", "sl", dnsLog, "/e:true", "/q:true")
	start := time.Now()

	return func() *realLog {
		time.Sleep(2 * time.Second) // the logs lag a little
		l := &realLog{}
		for _, e := range readEvents(t, "Security", "EventID=4688 or EventID=5156 or EventID=5157", start) {
			if e.id == 4688 {
				pid, _ := strconv.ParseInt(e.data["NewProcessId"], 0, 64)
				parent, _ := strconv.ParseInt(e.data["ProcessId"], 0, 64)
				l.procs = append(l.procs, realProc{at: e.at, pid: int(pid), parent: int(parent), path: e.data["NewProcessName"], args: e.data["CommandLine"]})
				continue
			}
			addr, err := netip.ParseAddr(e.data["DestAddress"])
			if err != nil || addr.IsLoopback() || e.data["Direction"] != "%%14593" { // outbound
				continue
			}
			port, _ := strconv.Atoi(e.data["DestPort"])
			pid, _ := strconv.Atoi(e.data["ProcessID"])
			proto := map[string]string{"6": "tcp", "17": "udp"}[e.data["Protocol"]]
			l.conns = append(l.conns, realConn{
				at: e.at, pid: pid, program: e.data["Application"], proto: cmp.Or(proto, "protocol "+e.data["Protocol"]),
				addr: netip.AddrPortFrom(addr, uint16(port)), blocked: e.id == 5157,
			})
		}

		names := make(realNames)
		for line := range strings.Lines(powershell(t, `Get-DnsClientCache | ForEach-Object { "$($_.Data) $($_.Entry)" }`)) {
			data, name, _ := strings.Cut(strings.TrimSpace(line), " ")
			if addr, err := netip.ParseAddr(data); err == nil {
				names.add(0, addr, name)
			}
		}
		for _, e := range readEvents(t, dnsLog, "EventID=3006 or EventID=3008", start) {
			if e.id == 3006 {
				q := realQuery{at: e.at, pid: e.pid, name: e.data["QueryName"]}
				if p := l.process(e.pid, e.at); p != nil {
					q.program = p.path
				} else {
					q.program = queryProcessImagePath(uint32(e.pid))
				}
				l.queries = append(l.queries, q)
				continue
			}
			for r := range strings.SplitSeq(e.data["QueryResults"], ";") {
				if addr, err := netip.ParseAddr(strings.TrimSpace(r)); err == nil {
					names.add(e.pid, addr, e.data["QueryName"])
				}
			}
		}
		for i := range l.conns {
			l.conns[i].host = names.of(l.conns[i].pid, l.conns[i].addr.Addr())
		}
		return l
	}
}

type winEvent struct {
	id, pid int
	at      time.Time
	data    map[string]string
}

func readEvents(t *testing.T, log, ids string, since time.Time) []winEvent {
	t.Helper()
	query := fmt.Sprintf("*[System[(%s) and TimeCreated[@SystemTime>='%s']]]", ids, since.UTC().Format("2006-01-02T15:04:05.000Z"))
	cmd := exec.Command("wevtutil", "qe", log, "/q:"+query, "/f:xml", "/uni:true")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("reading the log %s: %v, %s", log, err, stderr.String())
	}
	if len(out) > 1 && (out[1] == 0 || bytes.HasPrefix(out, []byte{0xff, 0xfe})) {
		units := make([]uint16, len(out)/2)
		for i := range units {
			units[i] = binary.LittleEndian.Uint16(out[2*i:])
		}
		out = []byte(strings.TrimPrefix(string(utf16.Decode(units)), "\ufeff"))
	}
	var events []winEvent
	dec := xml.NewDecoder(bytes.NewReader(out))
	for {
		var x struct {
			System struct {
				EventID     int
				TimeCreated struct {
					SystemTime string `xml:",attr"`
				}
				Execution struct {
					ProcessID int `xml:",attr"`
				}
			}
			EventData struct {
				Data []struct {
					Name  string `xml:",attr"`
					Value string `xml:",chardata"`
				}
			}
		}
		if err := dec.Decode(&x); errors.Is(err, io.EOF) {
			return events
		} else if err != nil {
			t.Fatalf("reading the log %s: %v after %d events", log, err, len(events))
		}
		e := winEvent{id: x.System.EventID, pid: x.System.Execution.ProcessID, data: make(map[string]string)}
		e.at, _ = time.Parse(time.RFC3339Nano, x.System.TimeCreated.SystemTime)
		for _, d := range x.EventData.Data {
			e.data[d.Name] = d.Value
		}
		events = append(events, e)
	}
}

func screenshot(t *testing.T, name string) {
	t.Helper()
	powershell(t, `Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$b = [System.Windows.Forms.SystemInformation]::VirtualScreen
$i = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$i.Save('`+filepath.Join(realOut, name+".png")+`')`)
}

type realWindow struct {
	hwnd  uintptr
	pid   int
	title string
}

var (
	windowsFound []realWindow
	windowsCB    = windows.NewCallback(func(hwnd, _ uintptr) uintptr {
		var pid uint32
		var title [256]uint16
		procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		modUser32.NewProc("GetWindowTextW").Call(hwnd, uintptr(unsafe.Pointer(&title[0])), uintptr(len(title)))
		if visible, _, _ := procIsWindowVisible.Call(hwnd); visible != 0 && title[0] != 0 {
			windowsFound = append(windowsFound, realWindow{hwnd, int(pid), windows.UTF16ToString(title[:])})
		}
		return 1
	})
)

// shown returns the windows that the user sees of the processes in pids.
func shown(pids []int) []realWindow {
	windowsFound = nil
	procEnumWindows.Call(windowsCB, 0)
	return slices.DeleteFunc(windowsFound, func(w realWindow) bool { return !slices.Contains(pids, w.pid) })
}

func responds(w realWindow) bool {
	const wmNull, smtoAbortIfHung = 0, 2
	var res uintptr
	ok, _, _ := procSendMessageTO.Call(w.hwnd, wmNull, 0, 0, smtoAbortIfHung, 3000, uintptr(unsafe.Pointer(&res)))
	return ok != 0
}

// useFilters mounts the kernel filters, or takes them down.
func useFilters(t *testing.T, c *Controller, on bool) {
	t.Helper()
	if on {
		c.applyKernelFirewall(0)
	} else {
		c.adapter.DisableKernelFirewall()
	}
	if got := c.adapter.IsKernelWFPActive(); got != on {
		t.Fatalf("the kernel filters are mounted: %v, want %v", got, on)
	}
}

func TestRealDesktopWindows(t *testing.T) {
	realMachine(t)
	checkDetector(t, "NUL")
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	w := c.adapter.(*windowsAdapter)
	app := w.FindClaudeDesktopApp()
	if app == "" {
		t.Fatal("Claude Desktop is not installed")
	}
	port, _ := c.resolveActiveChannelPort(core.LoadConfig())
	url := core.ProxyURL(port, core.ProtoHTTP)

	for _, filters := range []bool{false, true} {
		name := map[bool]string{false: "without-filters", true: "with-filters"}[filters]
		t.Run(name, func(t *testing.T) {
			useFilters(t, c, filters)
			covered := w.discoverClaudePaths()
			t.Cleanup(func() { w.TerminateClaudeDesktop() })
			rec.take()
			start := time.Now()
			stop := watchMachine(t)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			if _, err := c.OpenClaudeDesktopInteractive(ctx, true); err != nil {
				t.Errorf("opening Claude: %v", err)
			}
			time.Sleep(2 * time.Minute) // it looks for updates after half a minute
			screenshot(t, "desktop-"+name)

			for _, path := range w.findRunningClaudeDesktopExePaths() {
				if !slices.ContainsFunc(covered, func(p string) bool { return strings.EqualFold(p, path) }) {
					t.Errorf("the kernel filters would not have named %s before it ran: %q", path, covered)
				}
			}
			st := w.InspectClaudeDesktop(app, port, url)
			t.Logf("%s: %+v, windows %v", app, st, shown(st.MainPIDs))
			if wins := shown(st.MainPIDs); !st.SameProxy || st.Unprotected || len(st.MainPIDs) != 1 || len(wins) != 1 {
				t.Error("this is not one Claude with one window, opened by Furci")
			} else if !filters {
				tryFreezing(t, w, wins[0])
				tryTray(t, w, wins[0], app, port, url)
			}
			if hosts := judge(t, start, stop(), rec, filters); hosts["claude.ai:443"] == 0 {
				t.Error("Claude did not load its page through the gateway")
			}
		})
	}
}

func tryFreezing(t *testing.T, w *windowsAdapter, win realWindow) {
	t.Helper()
	if !responds(win) {
		t.Error("the window does not respond to begin with")
	}
	if froze := w.FreezeClaudeDesktop(); !froze || responds(win) {
		t.Errorf("Claude was not frozen (said it was: %v)", froze)
	}
	if thawed := w.ThawClaudeDesktop(); !thawed || !responds(win) {
		t.Errorf("Claude was not thawed (said it was: %v)", thawed)
	}
}

func tryTray(t *testing.T, w *windowsAdapter, win realWindow, app string, port int, url string) {
	t.Helper()
	const wmClose = 0x10
	modUser32.NewProc("PostMessageW").Call(win.hwnd, wmClose, 0, 0)
	time.Sleep(4 * time.Second)
	if st := w.InspectClaudeDesktop(app, port, url); !st.MainRunning || len(shown(st.MainPIDs)) != 0 {
		t.Errorf("closed, Claude should go on in the tray: %+v, windows %v", st, shown(st.MainPIDs))
	}
	if err := w.LaunchClaudeDesktopSafe(app, port, url, "", false); err != nil {
		t.Error(err)
	}
	time.Sleep(6 * time.Second)
	if wins := shown([]int{win.pid}); len(wins) != 1 {
		t.Errorf("Claude did not come back from the tray: %v", wins)
	}
}

func TestRealTerminalWindows(t *testing.T) {
	realMachine(t)
	checkDetector(t, "NUL")
	app := buildFurci(t, "Furci.exe", "-ldflags", "-H=windowsgui")
	browser := filepath.Join(t.TempDir(), "browser.exe")
	if data, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe")); err != nil || os.WriteFile(browser, data, 0o755) != nil {
		t.Fatal("no browser to give Claude")
	}
	for _, filters := range []bool{false, true} {
		t.Run(map[bool]string{false: "without-filters", true: "with-filters"}[filters], func(t *testing.T) {
			rec := startRecorder(t)
			c := startFurci(t, rec, app)
			useFilters(t, c, filters)
			cli := c.adapter.FindRealClaudeCLI(core.BinDir())
			t.Logf("claude is %s", cli)
			if !strings.HasSuffix(strings.ToLower(cli), `\claude.exe`) {
				t.Error("this is not the program that the kernel filters have to name")
			}
			tryTerminal(t, rec, c, filters, browser, func(l *realLog) string {
				for _, p := range l.procs {
					if strings.HasSuffix(p.path, `\browser.exe`) {
						return linkRe.FindString(p.args)
					}
				}
				return ""
			}, func(cmd *exec.Cmd) error { // Furci's claude and the real one
				return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
			})
		})
	}
}

func TestRealSignInWindows(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, buildFurci(t, "Furci.exe", "-ldflags", "-H=windowsgui"))
	trySignIn(t, rec, c, func(cmd *exec.Cmd) error { // Furci's claude and the real one
		return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
	})
}
