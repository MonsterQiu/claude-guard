//go:build realclaude

package platform

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Does --force-webrtc-ip-handling-policy keep a page of Claude from sending UDP past the proxy? The
// page is asked for a WebRTC connection through its developer tools.
func TestRealWebRTCWindows(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	w := c.adapter.(*windowsAdapter)
	app := w.FindClaudeDesktopApp()
	userData := filepath.Join(os.Getenv("APPDATA"), "Claude")
	if err := os.MkdirAll(userData, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userData, "developer_settings.json"), []byte(`{"allowDevTools": true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CLAUDE_DEV_TOOLS", "detach")
	t.Cleanup(func() { w.TerminateClaudeDesktop() })

	for _, filters := range []bool{false, true} {
		name := map[bool]string{false: "webrtc-without-filters", true: "webrtc-with-filters"}[filters]
		if filters {
			c.applyKernelFirewall(0)
		} else {
			w.DisableKernelFirewall()
		}
		start := time.Now()
		stop := watchMachine(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		outcome, err := c.OpenClaudeDesktopInteractive(ctx, true)
		cancel()
		t.Logf("opened Claude: %+v, %v", outcome, err)
		time.Sleep(15 * time.Second)
		screenshot(t, name+"-1")
		var tools realWindow
		for _, win := range windowsOf(w.InspectClaudeDesktop(app, 0, "").MainPIDs) {
			t.Logf("window %v", win)
			if win.visible && (strings.Contains(win.title, "Developer Tools") || strings.Contains(win.title, "DevTools")) {
				tools = win
			}
		}
		if tools.hwnd == 0 {
			if win, ok := shown(w.InspectClaudeDesktop(app, 0, "").MainPIDs); ok {
				procSetForegroundWindow.Call(win.hwnd)
				sendKeys(t, "^%i")
				time.Sleep(5 * time.Second)
				screenshot(t, name+"-2")
				for _, win := range windowsOf(w.InspectClaudeDesktop(app, 0, "").MainPIDs) {
					t.Logf("window %v", win)
					if win.visible && (strings.Contains(win.title, "Developer Tools") || strings.Contains(win.title, "DevTools")) {
						tools = win
					}
				}
			}
		}
		if tools.hwnd == 0 {
			t.Error("no developer tools")
		} else {
			procSetForegroundWindow.Call(tools.hwnd)
			time.Sleep(time.Second)
			sendKeys(t, "^+p")
			time.Sleep(time.Second)
			sendKeys(t, "show console{ENTER}")
			time.Sleep(2 * time.Second)
			js := `pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.cloudflare.com:3478'}]});pc.createDataChannel('a');pc.onicecandidate=e=>console.log(e.candidate&&e.candidate.type);pc.createOffer().then(o=>pc.setLocalDescription(o));document.title='asked'`
			sendKeys(t, strings.NewReplacer("{", "{{}", "}", "{}}", "(", "{(}", ")", "{)}", "[", "{[}", "]", "{]}", "+", "{+}", "^", "{^}", "%", "{%}", "~", "{~}").Replace(js))
			time.Sleep(time.Second)
			sendKeys(t, "{ENTER}")
			time.Sleep(8 * time.Second)
			screenshot(t, name+"-3")
		}
		writeTables(t, name, start, stop(), rec, isClaudeProgram)
		for range 60 { // an update under way
			if out, _ := exec.Command("tasklist", "/FI", "IMAGENAME eq Update.exe").Output(); !strings.Contains(string(out), "Update.exe") {
				break
			}
			time.Sleep(2 * time.Second)
		}
		w.TerminateClaudeDesktop()
		_ = exec.Command("taskkill", "/F", "/IM", "msedge.exe").Run()
	}
}

func sendKeys(t *testing.T, keys string) {
	t.Helper()
	powershell(t, `Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.SendKeys]::SendWait('`+strings.ReplaceAll(keys, "'", "''")+`')`)
}
