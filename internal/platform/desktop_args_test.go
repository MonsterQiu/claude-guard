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
		if st.MainRunning || st.SameProxy || st.Unprotected || !st.IsolatedRunning {
			t.Fatalf("expected only IsolatedRunning=true, got %+v", st)
		}
	})

	t.Run("user-data-dir without proxy-server is flagged unprotected", func(t *testing.T) {
		ps := "60801 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/tmp/rogue-profile"
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || st.SameProxy || !st.Unprotected || st.IsolatedRunning {
			t.Fatalf("user-data-dir without --proxy-server must be flagged unprotected, got %+v", st)
		}
		if !slices.Equal(st.MainPIDs, []int{60801}) {
			t.Fatalf("MainPIDs = %v, want [60801]", st.MainPIDs)
		}
	})

	t.Run("user-data-dir with non-Furci or direct proxy-server is flagged unprotected", func(t *testing.T) {
		for _, proxyFlag := range []string{
			"--proxy-server=direct://",
			"--proxy-server=http://127.0.0.1:7890",
			"--proxy-server=http://198.51.100.10:8080",
		} {
			ps := "60802 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/tmp/rogue " + proxyFlag
			st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
			if !st.MainRunning || st.SameProxy || !st.Unprotected || st.IsolatedRunning {
				t.Fatalf("user-data-dir with %s must be flagged unprotected, got %+v", proxyFlag, st)
			}
		}
	})

	t.Run("user-data-dir pointing to active localhost Furci relay is accepted", func(t *testing.T) {
		ps := "60803 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://localhost:17890"
		st := parseDarwinClaudeRunState(ps, 99999, subs, 17890, "http://127.0.0.1:17890")
		if st.MainRunning || st.Unprotected || !st.IsolatedRunning {
			t.Fatalf("expected valid localhost Furci relay profile to be isolated & protected, got %+v", st)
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

	t.Run("ELECTRON_RUN_AS_NODE child of protected Claude is exempted from unprotected", func(t *testing.T) {
		cim := strings.Join([]string{
			`5000	100	"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe" --proxy-server=http://127.0.0.1:17890`,
			`5001	5000	"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe" C:\Users\Demo\AppData\Local\Temp\worker.js`,
			`5002	5001	"C:\Program Files\WindowsApps\Claude_1.0.0.0_x64__pzs8sxrjxfjjc\app\Claude.exe" C:\Users\Demo\AppData\Local\Temp\nested.js`,
		}, "\n")
		st := parseWindowsClaudeRunState(cim, 9999, nil, 17890, "http://127.0.0.1:17890")
		if !st.MainRunning || !st.SameProxy || st.Unprotected {
			t.Fatalf("descendants of protected Windows Claude must not be flagged unprotected: %+v", st)
		}
		if !slices.Equal(st.MainPIDs, []int{5000}) {
			t.Fatalf("MainPIDs = %v, want [5000]", st.MainPIDs)
		}
		if !slices.Equal(st.MainTreePIDs, []int{5000, 5001, 5002}) {
			t.Fatalf("MainTreePIDs = %v, want [5000 5001 5002]", st.MainTreePIDs)
		}
	})

	t.Run("ELECTRON_RUN_AS_NODE child of protected isolated profile is exempted", func(t *testing.T) {
		cim := strings.Join([]string{
			`6000	100	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe" --user-data-dir=C:\Users\Demo\.furci\profiles\work --proxy-server=http://127.0.0.1:17891`,
			`6001	6000	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe" worker.js`,
		}, "\n")
		st := parseWindowsClaudeRunState(cim, 9999, nil, 17890, "http://127.0.0.1:17890")
		if st.MainRunning || st.Unprotected || !st.IsolatedRunning {
			t.Fatalf("child of protected isolated profile must not be flagged unprotected main: %+v", st)
		}
	})

	t.Run("Windows user-data-dir without Furci proxy-server is flagged unprotected", func(t *testing.T) {
		for _, cmd := range []string{
			`7001	100	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe" --user-data-dir=C:\Temp\rogue`,
			`7002	100	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe" --user-data-dir=C:\Temp\rogue --proxy-server=direct://`,
			`7003	100	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe" --user-data-dir=C:\Temp\rogue --proxy-server=http://127.0.0.1:7890`,
		} {
			st := parseWindowsClaudeRunState(cmd, 9999, nil, 17890, "http://127.0.0.1:17890")
			if !st.MainRunning || !st.Unprotected || st.SameProxy || st.IsolatedRunning {
				t.Fatalf("Windows user-data-dir bypass must be flagged unprotected (%s): %+v", cmd, st)
			}
		}
	})

	t.Run("Windows user-data-dir with localhost Furci relay is accepted", func(t *testing.T) {
		cim := `7004	100	"C:\Users\Demo\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe" --user-data-dir=C:\Users\Demo\.furci\profiles\work --proxy-server=http://localhost:17890`
		st := parseWindowsClaudeRunState(cim, 9999, nil, 17890, "http://127.0.0.1:17890")
		if st.MainRunning || st.Unprotected || !st.IsolatedRunning {
			t.Fatalf("Windows localhost Furci relay profile should be protected isolated: %+v", st)
		}
	})
}

func TestDarwinBundleExecutableBoundaryAndProtectedDescendants(t *testing.T) {
	subs := []string{"/Applications/Claude.app/Contents/MacOS/Claude", "/Claude.app/Contents/MacOS/Claude"}

	// Sibling binaries in Contents/MacOS/ (e.g. ClaudeHelper, chrome-native-host, shipit) must NOT
	// match /Claude.app/Contents/MacOS/Claude.
	for _, reject := range []string{
		"/Applications/Claude.app/Contents/MacOS/ClaudeHelper",
		"/Applications/Claude.app/Contents/MacOS/Claude-Updater --check",
		"/Applications/Claude.app/Contents/MacOS/chrome-native-host",
		"/usr/bin/vim /Applications/Claude.app/Contents/MacOS/Claude",
	} {
		if isDarwinBundleExecutableMatch(reject, "/Claude.app/Contents/MacOS/Claude") {
			t.Errorf("isDarwinBundleExecutableMatch(%q) = true, want false", reject)
		}
	}
	for _, accept := range []string{
		"/Applications/Claude.app/Contents/MacOS/Claude",
		"/Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890",
		"/Users/John Doe/Applications/Claude.app/Contents/MacOS/Claude -psn_0_123",
	} {
		if !isDarwinBundleExecutableMatch(accept, "/Claude.app/Contents/MacOS/Claude") {
			t.Errorf("isDarwinBundleExecutableMatch(%q) = false, want true", accept)
		}
	}

	ps := strings.Join([]string{
		"1000 1 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890",
		"1001 1000 /Applications/Claude.app/Contents/MacOS/Claude /tmp/mcp-worker.js",
		"1002 1001 /Applications/Claude.app/Contents/MacOS/Claude /tmp/sub-worker.js",
		"1003 1000 /Applications/Claude.app/Contents/MacOS/ClaudeHelper --daemon",
		"1004 1 /Applications/Claude.app/Contents/MacOS/ClaudeExtra --standalone",
	}, "\n")
	st := parseDarwinClaudeRunState(ps, 9999, subs, 17890, "http://127.0.0.1:17890")
	if !st.MainRunning || !st.SameProxy || st.Unprotected {
		t.Fatalf("protected descendants and sibling binaries must not trigger Unprotected: %+v", st)
	}
	if !slices.Equal(st.MainPIDs, []int{1000}) {
		t.Fatalf("MainPIDs = %v, want [1000]", st.MainPIDs)
	}
}

func TestParseClaudeProfileRunStateAcrossPlatforms(t *testing.T) {
	dir := "/Users/demo/.furci/profiles/work"
	subs := []string{"/Applications/Claude.app/Contents/MacOS/Claude", "/Claude.app/Contents/MacOS/Claude"}
	ps := strings.Join([]string{
		"100 1 /Applications/Claude.app/Contents/MacOS/Claude --proxy-server=http://127.0.0.1:17890",
		"200 1 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/work --proxy-server=http://127.0.0.1:17891",
		"201 200 /Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper --type=renderer",
		"300 1 /Applications/Claude.app/Contents/MacOS/Claude --user-data-dir=/Users/demo/.furci/profiles/other --proxy-server=http://127.0.0.1:17892",
	}, "\n")

	stSame := parseDarwinClaudeProfileRunState(ps, 9999, subs, dir, 17891, "http://127.0.0.1:17891")
	if !stSame.Running || !stSame.SameProxy || !slices.Equal(stSame.TreePIDs, []int{200, 201}) {
		t.Fatalf("expected same-proxy profile state [200 201], got %+v", stSame)
	}
	stDiff := parseDarwinClaudeProfileRunState(ps, 9999, subs, dir, 17895, "http://127.0.0.1:17895")
	if !stDiff.Running || stDiff.SameProxy || stDiff.CurrentProxy != "http://127.0.0.1:17891" || !slices.Equal(stDiff.TreePIDs, []int{200, 201}) {
		t.Fatalf("expected different-proxy profile state [200 201], got %+v", stDiff)
	}

	winDir := `C:\Users\Demo\.furci\profiles\work`
	cim := strings.Join([]string{
		`400	10	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" "--user-data-dir=C:\Users\Demo\.furci\profiles\work" --proxy-server=http://127.0.0.1:17891`,
		`401	400	"C:\Users\Demo\AppData\Local\AnthropicClaude\Claude.exe" --type=renderer`,
	}, "\n")
	winDiff := parseWindowsClaudeProfileRunState(cim, 9999, nil, winDir, 17895, "http://127.0.0.1:17895")
	if !winDiff.Running || winDiff.SameProxy || !slices.Equal(winDiff.TreePIDs, []int{400, 401}) {
		t.Fatalf("expected Windows different-proxy profile state [400 401], got %+v", winDiff)
	}
}
