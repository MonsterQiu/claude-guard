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
	for _, wantEnv := range []string{
		"HTTP_PROXY=http://127.0.0.1:17890",
		"HTTPS_PROXY=http://127.0.0.1:17890",
		"ALL_PROXY=http://127.0.0.1:17890",
		"NO_PROXY=localhost,127.0.0.1,::1",
		"http_proxy=http://127.0.0.1:17890",
		"https_proxy=http://127.0.0.1:17890",
		"all_proxy=http://127.0.0.1:17890",
		"no_proxy=localhost,127.0.0.1,::1",
	} {
		if !slices.Contains(openArgs, wantEnv) {
			t.Fatalf("darwinOpenClaudeArgs missing %q: %v", wantEnv, openArgs)
		}
	}
}

func TestParseDarwinClaudeRunState(t *testing.T) {
	subs := []string{"/Applications/Claude.app/Contents/MacOS/", "/Claude.app/Contents/MacOS/Claude"}

	t.Run("same proxy running with helpers and isolated profile", func(t *testing.T) {
		ps := strings.Join([]string{
			"60707 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890 --proxy-bypass-list=localhost;127.0.0.1;[::1] --force-webrtc-ip-handling-policy=disable_non_proxied_udp",
			"60709 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=gpu-process",
			"60800 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891",
		}, "\n")
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || !st.SameProxy || st.Unprotected || !st.IsolatedRunning {
			t.Fatalf("unexpected state: %+v", st)
		}
		if !slices.Equal(st.MainPIDs, []int{60707}) {
			t.Fatalf("unexpected MainPIDs: %v", st.MainPIDs)
		}
	})

	t.Run("different proxy port detected", func(t *testing.T) {
		ps := "60707 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:7890 --proxy-bypass-list=localhost;127.0.0.1;[::1]"
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || st.SameProxy || st.Unprotected || st.CurrentProxy != "http://127.0.0.1:7890" {
			t.Fatalf("expected MainRunning=true SameProxy=false CurrentProxy=7890, got %+v", st)
		}
	})

	t.Run("unprotected bare launch detected", func(t *testing.T) {
		ps := "60707 /Applications/Claude.app/Contents/MacOS/Claude"
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || st.SameProxy || !st.Unprotected {
			t.Fatalf("expected Unprotected=true, got %+v", st)
		}
	})

	t.Run("only isolated profile running", func(t *testing.T) {
		ps := "60800 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891"
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if st.MainRunning || st.SameProxy || !st.IsolatedRunning {
			t.Fatalf("expected only IsolatedRunning=true, got %+v", st)
		}
	})
}

func TestParseWindowsClaudeRunState(t *testing.T) {
	t.Run("same proxy with main children and isolated profile subtree excluded", func(t *testing.T) {
		cim := strings.Join([]string{
			`1001	500	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" --proxy-server=http://127.0.0.1:17890 --proxy-bypass-list=localhost;127.0.0.1;[::1]`,
			`1002	1001	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" --type=gpu-process`,
			`1003	1002	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" --type=renderer`,
			`2001	500	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" --user-data-dir=C:\Users\Demo\.furci\profiles\work --proxy-server=http://127.0.0.1:17891`,
			`2002	2001	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" --type=renderer`,
			`3001	500	"C:\OtherApp\Claude.exe"`,
		}, "\n")
		verified := map[int]bool{1001: true, 1002: true, 1003: true, 2001: true, 2002: true}
		st := parseWindowsClaudeRunState(cim, 9999, verified, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || !st.SameProxy || st.Unprotected || !st.IsolatedRunning {
			t.Fatalf("unexpected Windows state: %+v", st)
		}
		if !slices.Equal(st.MainPIDs, []int{1001}) {
			t.Fatalf("MainPIDs = %v, want [1001]", st.MainPIDs)
		}
		if !slices.Equal(st.MainTreePIDs, []int{1001, 1002, 1003}) {
			t.Fatalf("MainTreePIDs = %v, want [1001 1002 1003] (must exclude isolated profile 2001/2002)", st.MainTreePIDs)
		}
	})

	t.Run("different proxy port with quoted flag", func(t *testing.T) {
		cim := `1010	500	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" "--proxy-server=http://127.0.0.1:7890"`
		st := parseWindowsClaudeRunState(cim, 9999, nil, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || st.SameProxy || st.Unprotected || st.CurrentProxy != "http://127.0.0.1:7890" {
			t.Fatalf("unexpected Windows port-mismatch state: %+v", st)
		}
	})

	t.Run("unprotected Windows launch without proxy flag", func(t *testing.T) {
		cim := `1020	500	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe"`
		st := parseWindowsClaudeRunState(cim, 9999, nil, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || st.SameProxy || !st.Unprotected {
			t.Fatalf("expected Unprotected=true on Windows bare launch, got %+v", st)
		}
	})

	// Seen with 19.39161: taken for a Claude that the user had opened, it had Furci end the one in use
	// and start it anew, each time Claude updated itself in the background.
	t.Run("a new version setting itself up is no Claude opened without protection", func(t *testing.T) {
		cim := strings.Join([]string{
			`4940	5720	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-19.39161.4\Claude.exe" --proxy-server=http://127.0.0.1:17890`,
			`6132	8580	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-19.39161.7\claude.exe" --squirrel-updated 19.39161.7`,
			`9368	6132	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-19.39161.7\claude.exe" --type=renderer`,
		}, "\n")
		st := parseWindowsClaudeRunState(cim, 9999, nil, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || !st.SameProxy || st.Unprotected || !slices.Equal(st.MainPIDs, []int{4940}) {
			t.Errorf("while Claude updates itself: %+v", st)
		}
		first := parseWindowsClaudeRunState(`7000	500	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-19.39161.7\claude.exe" --squirrel-firstrun`, 9999, nil, 17890, "")
		if !first.Unprotected {
			t.Errorf("Claude opened by its installer counts as protected: %+v", first)
		}
	})

	t.Run("a command line that cannot be read says nothing", func(t *testing.T) {
		st := parseWindowsClaudeRunState("1030\t500\t\r\n", 9999, nil, 17890, "http://127.0.0.1:17890")
		if st.MainRunning || st.Unprotected {
			t.Fatalf("a process without a command line was taken for an unprotected Claude: %+v", st)
		}
	})
}
