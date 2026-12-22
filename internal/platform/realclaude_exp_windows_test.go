//go:build realclaude

package platform

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func expPage(t *testing.T, hwnd uintptr, press string) string {
	return powershell(t, fmt.Sprintf(`[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName UIAutomationClient,UIAutomationTypes
$A = [System.Windows.Automation.AutomationElement]
$root = $A::FromHandle([IntPtr]%d)
$S = [System.Windows.Automation.TreeScope]::Descendants
foreach ($i in 1..4) {
  $b = $root.FindFirst($S, (New-Object System.Windows.Automation.PropertyCondition($A::NameProperty, '%s')))
  if ($b) { $b.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke(); 'pressed'; break }
  Start-Sleep 3
}`, hwnd, press))
}

func expKeys(t *testing.T, keys string) {
	powershell(t, `Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('`+strings.ReplaceAll(keys, "'", "''")+`')`)
}

func expProcs(t *testing.T, l *realLog, what string) {
	for _, p := range l.procs {
		if browserRe.MatchString(p.path) && !strings.Contains(p.args, "--type=") {
			var parent string
			for _, q := range l.procs {
				if q.pid == p.parent && !q.at.After(p.at) {
					parent = q.path
				}
			}
			t.Logf("%s: %d from %d %s started %s", what, p.pid, p.parent, parent, queryRe.ReplaceAllString(p.args, "$1?…"))
		}
	}
}

// How does the desktop app open the browser, and does WebRTC in its page stay behind the proxy?
func TestExpDesktopWindows(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	w := c.adapter.(*windowsAdapter)
	_ = os.WriteFile(filepath.Join(os.Getenv("APPDATA"), "Claude", "developer_settings.json"), []byte(`{"allowDevTools": true}`), 0o644)
	t.Setenv("CLAUDE_DEV_TOOLS", "detach")
	t.Cleanup(func() { w.TerminateClaudeDesktop() })
	for _, filters := range []bool{false, true} {
		name := fmt.Sprintf("exp-filters-%v", filters)
		for range 60 { // an update under way, seen to leave a version that does not start yet
			if out, _ := exec.Command("tasklist", "/FI", "IMAGENAME eq Update.exe").Output(); !strings.Contains(string(out), "Update.exe") {
				break
			}
			time.Sleep(2 * time.Second)
		}
		useFilters(t, c, filters)
		rec.take()
		start := time.Now()
		stop := watchMachine(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		_, err := c.OpenClaudeDesktopInteractive(ctx, true)
		cancel()
		t.Logf("opened: %v", err)
		time.Sleep(20 * time.Second)
		wins := shown(w.InspectClaudeDesktop("", 0, "").MainPIDs)
		t.Logf("windows %v", wins)
		if i := slices.IndexFunc(wins, func(w realWindow) bool { return strings.Contains(w.title, "Developer Tools") }); i >= 0 {
			procSetForegroundWindow.Call(wins[i].hwnd)
			time.Sleep(time.Second)
			expKeys(t, "^`")
			time.Sleep(3 * time.Second)
			js := `pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.cloudflare.com:3478'}]});pc.createDataChannel('a');pc.onicecandidate=e=>console.log(e.candidate&&e.candidate.type);pc.createOffer().then(o=>pc.setLocalDescription(o));1`
			expKeys(t, strings.NewReplacer("{", "{{}", "}", "{}}", "(", "{(}", ")", "{)}", "[", "{[}", "]", "{]}", "+", "{+}", "^", "{^}", "%", "{%}", "~", "{~}").Replace(js))
			time.Sleep(time.Second)
			expKeys(t, "{ENTER}")
			time.Sleep(8 * time.Second)
			screenshot(t, name+"-webrtc")
		}
		if i := slices.IndexFunc(wins, func(w realWindow) bool { return w.title == "Claude" }); i >= 0 && !filters {
			t.Logf("Get started: %s", expPage(t, wins[i].hwnd, "Get started"))
			time.Sleep(4 * time.Second)
			t.Logf("Continue with Google: %s", expPage(t, wins[i].hwnd, "Continue with Google"))
			time.Sleep(12 * time.Second)
			screenshot(t, name+"-google")
		}
		l := stop()
		expProcs(t, l, name)
		judge(t, start, l, rec, filters)
		for _, p := range l.procs { // the browser that this has opened
			if browserRe.MatchString(p.path) {
				_ = exec.Command("taskkill", "/F", "/PID", fmt.Sprint(p.pid)).Run()
			}
		}
		w.TerminateClaudeDesktop()
	}
}
