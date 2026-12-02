package platform

import (
	"slices"
	"strings"
	"testing"
)

func TestClaudeDesktopChromiumArgsAvoidBlockedSwitches(t *testing.T) {
	blockedPrefixes := []string{
		"--" + "host-resolver" + "-rules",
		"--" + "host" + "-rules",
		"--remote-debugging-port",
		"--inspect",
	}

	mainArgs := claudeDesktopChromiumArgs("http://127.0.0.1:17890", "")
	wantMain := []string{
		"--proxy-server=http://127.0.0.1:17890",
		"--proxy-bypass-list=localhost;127.0.0.1;[::1]",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	if !slices.Equal(mainArgs, wantMain) {
		t.Fatalf("unexpected main chromium args:\n got: %v\nwant: %v", mainArgs, wantMain)
	}

	isoArgs := claudeDesktopChromiumArgs("socks5h://127.0.0.1:1080", "/tmp/cg-profile-1")
	wantIso := []string{
		"--user-data-dir=/tmp/cg-profile-1",
		"--proxy-server=socks5h://127.0.0.1:1080",
		"--proxy-bypass-list=localhost;127.0.0.1;[::1]",
		"--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
	}
	if !slices.Equal(isoArgs, wantIso) {
		t.Fatalf("unexpected isolated chromium args:\n got: %v\nwant: %v", isoArgs, wantIso)
	}

	openArgs := darwinOpenClaudeArgs("/Applications/Claude.app", "http://127.0.0.1:17890", "/tmp/cg-profile-1", "America/Los_Angeles", true, true)
	for _, arg := range openArgs {
		for _, blocked := range blockedPrefixes {
			if strings.HasPrefix(strings.ToLower(arg), blocked) {
				t.Fatalf("open arg %q matched blocked switch prefix %q", arg, blocked)
			}
		}
	}
	if openArgs[0] != "-n" || !slices.Contains(openArgs, "--proxy-bypass-list=localhost;127.0.0.1;[::1]") {
		t.Fatalf("unexpected darwinOpenClaudeArgs: %v", openArgs)
	}
}

func TestParseDarwinClaudeRunState(t *testing.T) {
	subs := []string{"/Applications/Claude.app/Contents/MacOS/", "/Claude.app/Contents/MacOS/Claude"}

	t.Run("same proxy running with helpers and isolated profile", func(t *testing.T) {
		ps := strings.Join([]string{
			"60707 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890 --proxy-bypass-list=localhost;127.0.0.1;[::1] --force-webrtc-ip-handling-policy=disable_non_proxied_udp",
			"60709 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=gpu-process",
			"60800 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.claude-guard/profiles/work --proxy-server=http://127.0.0.1:17891",
		}, "\n")
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if !st.mainRunning || !st.sameProxy || !st.isolatedRunning {
			t.Fatalf("unexpected state: %+v", st)
		}
		if !slices.Equal(st.mainPIDs, []int{60707}) {
			t.Fatalf("unexpected mainPIDs: %v", st.mainPIDs)
		}
	})

	t.Run("different proxy port detected", func(t *testing.T) {
		ps := "60707 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:7890 --proxy-bypass-list=localhost;127.0.0.1;[::1]"
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if !st.mainRunning || st.sameProxy {
			t.Fatalf("expected mainRunning=true sameProxy=false, got %+v", st)
		}
	})

	t.Run("only isolated profile running", func(t *testing.T) {
		ps := "60800 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.claude-guard/profiles/work --proxy-server=http://127.0.0.1:17891"
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if st.mainRunning || st.sameProxy || !st.isolatedRunning {
			t.Fatalf("expected only isolatedRunning=true, got %+v", st)
		}
	})
}
