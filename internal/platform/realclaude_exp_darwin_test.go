//go:build realclaude

package platform

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"furci/internal/core"
)

func expSh(t *testing.T, script string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", append([]string{"-c", script, "sh"}, args...)...).CombinedOutput()
	if err != nil {
		t.Logf("%.60q: %v", script, err)
	}
	return strings.TrimSpace(string(out))
}

func expProcs(t *testing.T, l *realLog, what string) {
	for _, p := range l.procs {
		if p.at.After(l.procs[0].at.Add(2*time.Second)) && (browserRe.MatchString(p.path) || filepath.Base(p.path) == "open" || isClaudeProgram(p.path)) && !strings.Contains(p.args, "--type=") {
			t.Logf("%s: %d from %d: %s | %.300s", what, p.pid, p.parent, p.path, queryRe.ReplaceAllString(p.args, "$1?…"))
		}
	}
}

// expEndSafari ends the Safari that a test has opened.
func expEndSafari(l *realLog) {
	for _, p := range l.procs {
		if strings.HasSuffix(p.path, "/Safari") && p.at.After(l.procs[0].at.Add(2*time.Second)) {
			if proc, err := os.FindProcess(p.pid); err == nil {
				_ = proc.Kill()
			}
		}
	}
}

// expKeep leaves what Apple's own tcpdump makes of a capture, and how that is built, in case readPackets
// gets it wrong.
func expKeep(t *testing.T, file string) {
	name := filepath.Join(realOut, "packets-"+strings.ReplaceAll(t.Name(), "/", "-")+".txt")
	t.Log(expSh(t, `ls -l "$1"; tcpdump -n -k NP -tttt -r "$1" 2>&1 | grep -vE 'Flags \[([^S]|S\.)' | cut -c1-240 | head -8000 >> "$2"; wc -l "$2"`, file, name))
	data, _ := os.ReadFile(file)
	le, kinds := binary.LittleEndian, make(map[uint32]int)
	for len(data) >= 12 {
		kind, size := le.Uint32(data), int(le.Uint32(data[4:]))
		if size < 12 || size > len(data) {
			t.Logf("kind %#x says it has %d bytes, %d are left", kind, size, len(data))
			break
		}
		if kinds[kind]++; kinds[kind] <= 2 {
			end := data[max(8, size-4-60) : size-4]
			t.Logf("kind %#x, %d bytes: % x … % x", kind, size, data[8:min(size-4, 8+48)], end)
		}
		data = data[size:]
	}
	t.Logf("blocks by kind: %v", kinds)
}

const expPress = `tell application "System Events" to tell process "Claude"
	set frontmost to true
	try
		set value of attribute "AXManualAccessibility" to true
	end try
	repeat 4 times
		repeat with w in windows
			repeat with e in entire contents of w
				try
					if role of e is "AXButton" and (name of e is "%[1]s" or description of e is "%[1]s") then
						perform action "AXPress" of e
						return "pressed"
					end if
				end try
			end repeat
		end repeat
		delay 3
	end repeat
	return "not found"
end tell`

// How does the desktop app open the browser?
func TestExpBrowserDarwin(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	d := c.adapter.(*darwinAdapter)
	t.Cleanup(func() { d.TerminateClaudeDesktop() })
	_, err := c.OpenClaudeDesktopInteractive(t.Context(), true)
	t.Logf("opened: %v", err)
	time.Sleep(20 * time.Second)
	start := time.Now()
	stop := watchMachine(t)
	for _, name := range []string{"Get started", "Continue with Google"} {
		t.Logf("%s: %s", name, expSh(t, `osascript -e "$1" 2>&1`, fmt.Sprintf(expPress, name)))
		time.Sleep(8 * time.Second)
		screenshot(t, "exp-"+strings.ReplaceAll(name, " ", "-"))
	}
	time.Sleep(6 * time.Second)
	t.Logf("Safari shows %s", queryRe.ReplaceAllString(expSh(t, `pgrep -x Safari && osascript -e 'tell application "Safari" to get URL of every document' 2>&1`), "$1?…"))
	l := stop()
	expProcs(t, l, "desktop")
	judge(t, start, l, rec, false)
	expEndSafari(l)
}

// How does claude open the browser if $BROWSER does not say?
func TestExpLoginDarwin(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, buildFurci(t, "Furci"))
	_ = c
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "open"), []byte("#!/bin/sh\necho \"$0 $*\" >> '"+dir+"/log'\nexec /usr/bin/open \"$@\"\n"), 0o755)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	start := time.Now()
	stop := watchMachine(t)
	runClaude(t, nil, func(cmd *exec.Cmd) error { return cmd.Process.Signal(os.Interrupt) }, "auth", "login")
	screenshot(t, "exp-terminal-login")
	log, _ := os.ReadFile(filepath.Join(dir, "log"))
	t.Logf("open was started as %s", queryRe.ReplaceAllString(string(log), "$1?…"))
	l := stop()
	expProcs(t, l, "terminal")
	judge(t, start, l, rec, false)
	t.Logf("what the sandbox denied:\n%s", expSh(t, `log show --last 12m --style compact --predicate 'eventMessage CONTAINS "network-outbound" OR eventMessage CONTAINS "network-bind"' | grep -i deny | sed 's/.*Sandbox: //' | sort | uniq -c | tail -20`))
	expEndSafari(l)
}

// Does WebRTC in Claude's page stay behind the proxy, and where do updates go if the system has one?
func TestExpWebRTCDarwin(t *testing.T) {
	realMachine(t)
	rec, system := startRecorder(t), startRecorder(t)
	c := startFurci(t, rec, "")
	d := c.adapter.(*darwinAdapter)
	t.Cleanup(func() { d.TerminateClaudeDesktop() })
	home, _ := os.UserHomeDir()
	_ = os.WriteFile(filepath.Join(home, "Library", "Application Support", "Claude", "developer_settings.json"), []byte(`{"allowDevTools": true}`), 0o644)
	t.Log(expSh(t, `launchctl setenv CLAUDE_DEV_TOOLS detach; s=$(networksetup -listallnetworkservices | sed -n 2p); sudo -n networksetup -setsecurewebproxy "$s" 127.0.0.1 "$1"; scutil --proxy | grep HTTPS`, fmt.Sprint(system.port)))
	defer expSh(t, `launchctl unsetenv CLAUDE_DEV_TOOLS; s=$(networksetup -listallnetworkservices | sed -n 2p); sudo -n networksetup -setsecurewebproxystate "$s" off`)
	start := time.Now()
	stop := watchMachine(t)
	_, err := c.OpenClaudeDesktopInteractive(t.Context(), true)
	t.Logf("opened: %v", err)
	time.Sleep(20 * time.Second)
	js := `pc=new RTCPeerConnection({iceServers:[{urls:'stun:stun.cloudflare.com:3478'}]});pc.createDataChannel('a');pc.onicecandidate=e=>console.log(e.candidate&&e.candidate.type);pc.createOffer().then(o=>pc.setLocalDescription(o));1`
	t.Logf("developer tools: %s", expSh(t, `osascript -e 'on run argv
tell application "System Events" to tell process "Claude"
	set frontmost to true
	set names to name of windows
	perform action "AXRaise" of (first window whose name contains "Developer Tools")
	delay 1
	key code 50 using control down
	delay 2
	keystroke (item 1 of argv)
	delay 1
	key code 36
	return names
end tell
end run' "$1" 2>&1`, js))
	time.Sleep(8 * time.Second)
	screenshot(t, "exp-webrtc")
	time.Sleep(100 * time.Second)
	judge(t, start, stop(), rec, false)
	t.Logf("through the system's proxy: %v", system.take())
}

// Could the packet filter that comes with macOS hold back Claude alone, if it ran in a group of its own?
func TestExpGroupDarwin(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	d := c.adapter.(*darwinAdapter)
	d.TerminateClaudeDesktop()
	port, _ := c.resolveActiveChannelPort(core.LoadConfig())
	url := core.ProxyURL(port, core.ProtoHTTP)
	me, _ := user.Current()
	t.Log(expSh(t, `sudo -n dseditgroup -o create -i 7777 furciexp 2>&1
printf 'block drop out quick inet proto { tcp udp } from any to ! 127.0.0.0/8 group 7777\nblock drop out quick inet6 proto { tcp udp } from any to ! ::1 group 7777\n' | sudo -n pfctl -a com.apple/250.furciexp -f - 2>&1
sudo -n pfctl -E 2>&1; sudo -n pfctl -a com.apple/250.furciexp -sr 2>&1`))
	defer expSh(t, `sudo -n pfctl -a com.apple/250.furciexp -F all; sudo -n pfctl -d`)
	start := time.Now()
	stop := watchMachine(t)
	args := append([]string{"-n", "/usr/bin/env", "python3", "-c", `import os, sys
uid, user, home, tmp, url = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5]
os.initgroups(user, 7777); os.setregid(7777, 7777); os.setreuid(uid, uid)
env = {"HOME": home, "USER": user, "LOGNAME": user, "TMPDIR": tmp, "PATH": "/usr/bin:/bin", "HTTPS_PROXY": url, "HTTP_PROXY": url}
os.execve(sys.argv[6], sys.argv[6:], env)`, me.Uid, me.Username, me.HomeDir, os.Getenv("TMPDIR"), url, "/Applications/Claude.app/Contents/MacOS/Claude"}, claudeDesktopChromiumArgs(url, "")...)
	cmd := exec.Command("sudo", args...)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go cmd.Wait()
	time.Sleep(110 * time.Second)
	screenshot(t, "exp-group")
	t.Log(expSh(t, `ps -axo pid,gid,uid,comm | grep -i "claude" | grep -v grep; sudo -n pfctl -a com.apple/250.furciexp -vsr 2>&1; nc -z -w 3 example.com 443 && echo "others still go online"`))
	judge(t, start, stop(), rec, false)
	d.TerminateClaudeDesktop()
}
