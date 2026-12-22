//go:build realclaude

package platform

import (
	"bytes"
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

func realRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v, %s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

const dnsLog = "Microsoft-Windows-DNS-Client/Operational"

// watchMachine has Windows note every process that starts, every connection the filtering platform
// lets through or blocks, and every name looked up, each with the process it comes from. The
// function it returns reads what was noted since.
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
			switch e.id {
			case 4688:
				pid, _ := strconv.ParseInt(e.data["NewProcessId"], 0, 64)
				parent, _ := strconv.ParseInt(e.data["ProcessId"], 0, 64)
				l.procs = append(l.procs, realProc{at: e.at, pid: int(pid), parent: int(parent), path: e.data["NewProcessName"], args: e.data["CommandLine"]})
			default:
				if e.data["Direction"] != "%%14593" { // outbound
					continue
				}
				addr, err := netip.ParseAddr(e.data["DestAddress"])
				port, _ := strconv.Atoi(e.data["DestPort"])
				pid, _ := strconv.Atoi(e.data["ProcessID"])
				if err != nil || addr.IsLoopback() {
					continue
				}
				proto := map[string]string{"6": "tcp", "17": "udp"}[e.data["Protocol"]]
				if proto == "" {
					proto = "protocol " + e.data["Protocol"]
				}
				l.conns = append(l.conns, realConn{
					at: e.at, pid: pid, program: e.data["Application"], proto: proto,
					addr: netip.AddrPortFrom(addr, uint16(port)), blocked: e.id == 5157,
				})
			}
		}
		names := make(map[netip.Addr]string)
		for _, e := range readEvents(t, dnsLog, "EventID=3006 or EventID=3008", start) {
			name := e.data["QueryName"]
			if e.id == 3006 {
				q := realQuery{at: e.at, pid: e.pid, name: name}
				if p, ok := l.started(e.pid, e.at); ok {
					q.program = p.path
				} else {
					q.program = queryProcessImagePath(uint32(e.pid))
				}
				l.queries = append(l.queries, q)
				continue
			}
			for _, r := range strings.Split(e.data["QueryResults"], ";") {
				if addr, err := netip.ParseAddr(strings.TrimSpace(r)); err == nil {
					names[addr.Unmap()] = name
				}
			}
		}
		for i := range l.conns {
			l.conns[i].host = names[l.conns[i].addr.Addr().Unmap()]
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

func screenshot(t *testing.T, name string) {
	t.Helper()
	powershell(t, `Add-Type -AssemblyName System.Windows.Forms,System.Drawing
$b = [System.Windows.Forms.SystemInformation]::VirtualScreen
$i = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($i).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$i.Save('`+filepath.Join(realOut, name+".png")+`')`)
}

var (
	procPostMessage   = modUser32.NewProc("PostMessageW")
	procGetWindowText = modUser32.NewProc("GetWindowTextW")
	procGetClassName  = modUser32.NewProc("GetClassNameW")
)

type realWindow struct {
	hwnd         uintptr
	pid          uint32
	title, class string
	visible      bool
}

func (w realWindow) String() string {
	return fmt.Sprintf("%#x of %d, %q (%s), visible %v", w.hwnd, w.pid, w.title, w.class, w.visible)
}

var (
	windowsFound []realWindow
	windowsCB    = windows.NewCallback(func(hwnd, _ uintptr) uintptr {
		w := realWindow{hwnd: hwnd}
		procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&w.pid)))
		var buf [256]uint16
		procGetWindowText.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		w.title = windows.UTF16ToString(buf[:])
		buf = [256]uint16{}
		procGetClassName.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		w.class = windows.UTF16ToString(buf[:])
		vis, _, _ := procIsWindowVisible.Call(hwnd)
		w.visible = vis != 0
		windowsFound = append(windowsFound, w)
		return 1
	})
)

func windowsOf(pids []int) []realWindow {
	windowsFound = nil
	procEnumWindows.Call(windowsCB, 0)
	return slices.DeleteFunc(windowsFound, func(w realWindow) bool { return !slices.Contains(pids, int(w.pid)) })
}

// shown returns the window that the user sees of the processes in pids.
func shown(pids []int) (realWindow, bool) {
	for _, w := range windowsOf(pids) {
		if w.visible && w.title != "" {
			return w, true
		}
	}
	return realWindow{}, false
}

func responds(hwnd uintptr) bool {
	const wmNull, smtoAbortIfHung = 0, 2
	var res uintptr
	ok, _, _ := procSendMessageTO.Call(hwnd, wmNull, 0, 0, smtoAbortIfHung, 3000, uintptr(unsafe.Pointer(&res)))
	return ok != 0
}

// pageText lists what a screen reader would find in the window.
func pageText(t *testing.T, hwnd uintptr) string {
	t.Helper()
	return powershell(t, fmt.Sprintf(`[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]%d)
foreach ($i in 1..3) {
  $all = $root.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
  if ($all.Count -gt 20) { break }
  Start-Sleep 3
}
foreach ($e in $all) { if ($e.Current.Name) { '{0} | {1} | {2}' -f $e.Current.ControlType.ProgrammaticName, $e.Current.Name, $e.Current.BoundingRectangle } }`, hwnd))
}

// press presses the button of that name in the window.
func press(t *testing.T, hwnd uintptr, name string) {
	t.Helper()
	t.Logf("pressing %q: %s", name, powershell(t, fmt.Sprintf(`Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$A = [System.Windows.Automation.AutomationElement]
$root = $A::FromHandle([IntPtr]%d)
$b = $root.FindFirst([System.Windows.Automation.TreeScope]::Descendants, (New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, '%s')))
if ($b) { $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); 'pressed' } else { 'not found' }`, hwnd, name)))
}

func isClaudeProgram(path string) bool {
	p := strings.ToLower(path)
	return strings.HasSuffix(p, `\claude.exe`) || strings.Contains(p, `\windowsapps\claude_`) || strings.Contains(p, `\anthropicclaude\`)
}

func TestRealDetectorWindows(t *testing.T) {
	realMachine(t)
	start := time.Now()
	stop := watchMachine(t)
	realRun(t, "curl.exe", "--noproxy", "*", "-sS", "-o", "NUL", "https://example.com/")
	_, _ = exec.Command("nslookup", "example.org", "1.1.1.1").CombinedOutput()
	l := stop()
	writeTables(t, "detector", start, l, startRecorder(t), func(p string) bool {
		return strings.HasSuffix(strings.ToLower(p), `\curl.exe`) || strings.HasSuffix(strings.ToLower(p), `\nslookup.exe`)
	})
}

func TestRealDesktopWindows(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	w := c.adapter.(*windowsAdapter)
	app := w.FindClaudeDesktopApp()
	t.Logf("Claude Desktop is at %q, all: %q", app, w.discoverClaudeDesktopExePaths())
	if app == "" {
		t.Fatal("Claude Desktop is not installed")
	}
	t.Logf("the filters name %q", w.discoverClaudePaths())
	t.Cleanup(func() {
		_ = exec.Command("taskkill", "/F", "/IM", "msedge.exe").Run()
	})

	for _, filters := range []bool{false, true} {
		name := map[bool]string{false: "desktop-without-filters", true: "desktop-with-filters"}[filters]
		t.Run(name, func(t *testing.T) {
			if filters {
				c.applyKernelFirewall(0)
			} else {
				w.DisableKernelFirewall()
			}
			if w.IsKernelWFPActive() != filters {
				t.Fatalf("the kernel filters are mounted: %v, want %v", !filters, filters)
			}
			t.Cleanup(func() { w.TerminateClaudeDesktop() })
			rec.take()
			start := time.Now()
			stop := watchMachine(t)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			outcome, err := c.OpenClaudeDesktopInteractive(ctx, true)
			t.Logf("opened Claude: %+v, %v", outcome, err)
			if err != nil {
				screenshot(t, name+"-failed")
				writeTables(t, name, start, stop(), rec, isClaudeProgram)
				t.FailNow()
			}
			for i, wait := range []time.Duration{10 * time.Second, 20 * time.Second, 45 * time.Second, 75 * time.Second} {
				time.Sleep(wait)
				screenshot(t, fmt.Sprintf("%s-%d", name, i+1))
				st := w.InspectClaudeDesktop(app, core.RelayPortStart, "")
				t.Logf("after %v: %+v", time.Since(start).Round(time.Second), st)
				for _, win := range windowsOf(st.MainTreePIDs) {
					if win.title != "" || win.visible {
						t.Logf("  window %v", win)
					}
				}
			}
			table, complete := readClaudeProcessTable()
			t.Logf("process table, complete %v:\n%s", complete, table)
			if win, ok := shown(w.InspectClaudeDesktop(app, 0, "").MainPIDs); ok {
				save(t, name+"-page", pageText(t, win.hwnd))
				press(t, win.hwnd, "Get started")
				time.Sleep(10 * time.Second)
				screenshot(t, name+"-sign-in")
				save(t, name+"-page-2", pageText(t, win.hwnd))
			}
			if !filters {
				tryTrayAndFreeze(t, c, w, app)
			}
			writeTables(t, name, start, stop(), rec, isClaudeProgram)
		})
	}
}

func tryTrayAndFreeze(t *testing.T, c *Controller, w *windowsAdapter, app string) {
	t.Helper()
	port, _ := c.resolveActiveChannelPort(core.LoadConfig())
	url := core.ProxyURL(port, core.ProtoHTTP)
	st := w.InspectClaudeDesktop(app, port, url)
	t.Logf("before: %+v", st)
	win, ok := shown(st.MainPIDs)
	if !ok {
		t.Errorf("no window of the main process %v is shown", st.MainPIDs)
		return
	}

	started := time.Now()
	froze := w.FreezeClaudeDesktop()
	t.Logf("froze: %v in %v, window still responds: %v", froze, time.Since(started), responds(win.hwnd))
	screenshot(t, "frozen")
	time.Sleep(5 * time.Second)
	thawed := w.ThawClaudeDesktop()
	time.Sleep(time.Second)
	t.Logf("thawed: %v, window responds: %v, running: %+v", thawed, responds(win.hwnd), w.InspectClaudeDesktop(app, port, url))

	const wmClose = 0x10
	procPostMessage.Call(win.hwnd, wmClose, 0, 0)
	time.Sleep(4 * time.Second)
	screenshot(t, "closed-to-tray")
	after := w.InspectClaudeDesktop(app, port, url)
	_, visible := shown(after.MainPIDs)
	t.Logf("closed the window: shown %v, running %+v", visible, after)

	err := w.LaunchClaudeDesktopSafe(app, port, url, "", false)
	time.Sleep(6 * time.Second)
	screenshot(t, "opened-again")
	again := w.InspectClaudeDesktop(app, port, url)
	win, visible = shown(again.MainPIDs)
	t.Logf("opened again: %v, shown %v (%v), running %+v", err, visible, win, again)
}

func TestRealTerminalWindows(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, buildFurci(t, "Furci.exe", "-ldflags", "-H=windowsgui"))
	w := c.adapter.(*windowsAdapter)
	cli := w.FindRealClaudeCLI(core.BinDir())
	t.Logf("claude is at %q, the filters name %q", cli, w.discoverClaudePaths())
	if cli == "" {
		t.Fatal("claude is not installed")
	}

	// A program that ends at once, to see what Claude makes of $BROWSER.
	browser := filepath.Join(t.TempDir(), "my-browser.exe")
	if data, err := os.ReadFile(filepath.Join(os.Getenv("SystemRoot"), "System32", "whoami.exe")); err != nil || os.WriteFile(browser, data, 0o755) != nil {
		t.Fatal("no browser to give Claude")
	}
	for _, filters := range []bool{false, true} {
		name := map[bool]string{false: "terminal-without-filters", true: "terminal-with-filters"}[filters]
		t.Run(name, func(t *testing.T) {
			if filters {
				c.applyKernelFirewall(0)
			} else {
				w.DisableKernelFirewall()
			}
			rec.take()
			start := time.Now()
			stop := watchMachine(t)
			run := func(what string, env []string, command ...string) {
				ctx, cancel := context.WithTimeout(t.Context(), 40*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, command[0], command[1:]...)
				cmd.Env = append(os.Environ(), env...)
				cmd.WaitDelay = 5 * time.Second
				cmd.Cancel = func() error { // the shim and Claude
					screenshot(t, name+"-"+what)
					return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid)).Run()
				}
				out, err := cmd.CombinedOutput()
				t.Logf("%s (%s): %v\n%s", what, strings.Join(command[1:], " "), err, queryRe.ReplaceAll(out, []byte("$1?…")))
			}
			shim := protectedShim(".exe")
			run("version", nil, shim, "--version")
			run("ask", nil, shim, "-p", "hi")
			run("login", nil, shim, "auth", "login")
			_ = exec.Command("taskkill", "/F", "/IM", "msedge.exe").Run()
			run("login-browser", []string{"BROWSER=" + browser}, shim, "auth", "login")
			// In a console window of its own, where Enter takes the first choice of each question.
			go func() {
				for range 6 {
					time.Sleep(5 * time.Second)
					powershell(t, `$s = New-Object -ComObject WScript.Shell; if ($s.AppActivate('Claude in a console')) { $s.SendKeys('{ENTER}') }`)
				}
			}()
			run("interactive", nil, "cmd", "/c", "start", "Claude in a console", "/wait", shim)
			writeTables(t, name, start, stop(), rec, isClaudeProgram)
			_ = exec.Command("taskkill", "/F", "/IM", "msedge.exe").Run()
			_ = exec.Command("taskkill", "/F", "/IM", "chrome.exe").Run()
		})
	}
}
