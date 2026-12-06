package platform

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf16"

	"furci/internal/core"
)

func TestBuildWFPScheduledTaskXMLStructureAndEscaping(t *testing.T) {
	exePath := `c:/Program Files/R&D Apps/Furci/./furci.exe`
	user := `CORP\alice&bob`

	doc, err := BuildWFPScheduledTaskXML(exePath, user)
	if err != nil {
		t.Fatalf("BuildWFPScheduledTaskXML: %v", err)
	}
	if !strings.HasPrefix(doc, `<?xml version="1.0" encoding="UTF-16"?>`) {
		t.Fatalf("missing UTF-16 XML declaration: %s", doc)
	}

	// Verify well-formed XML and exact XSD element ordering required by Windows schtasks.exe.
	newUTF8ReaderDecoder := func(s string) *xml.Decoder {
		d := xml.NewDecoder(strings.NewReader(s))
		d.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
		return d
	}
	dec := newUTF8ReaderDecoder(doc)
	var topOrder, logonOrder, principalOrder, settingsOrder []string
	var depth int
	var parentStack []string

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("malformed XML token: %v\nXML:\n%s", err, doc)
		}
		switch el := tok.(type) {
		case xml.StartElement:
			if depth == 1 {
				topOrder = append(topOrder, el.Name.Local)
			} else if len(parentStack) > 0 {
				switch parentStack[len(parentStack)-1] {
				case "LogonTrigger":
					logonOrder = append(logonOrder, el.Name.Local)
				case "Principal":
					principalOrder = append(principalOrder, el.Name.Local)
				case "Settings":
					settingsOrder = append(settingsOrder, el.Name.Local)
				}
			}
			parentStack = append(parentStack, el.Name.Local)
			depth++
		case xml.EndElement:
			depth--
			parentStack = parentStack[:len(parentStack)-1]
		}
	}

	wantTop := []string{"RegistrationInfo", "Triggers", "Principals", "Settings", "Actions"}
	if !reflect.DeepEqual(topOrder, wantTop) {
		t.Fatalf("top-level XSD order = %v, want %v", topOrder, wantTop)
	}
	wantLogon := []string{"Enabled", "UserId"}
	if !reflect.DeepEqual(logonOrder, wantLogon) {
		t.Fatalf("LogonTrigger XSD order = %v, want %v", logonOrder, wantLogon)
	}
	wantPrincipal := []string{"UserId", "LogonType", "RunLevel"}
	if !reflect.DeepEqual(principalOrder, wantPrincipal) {
		t.Fatalf("Principal XSD order = %v, want %v", principalOrder, wantPrincipal)
	}
	wantSettings := []string{
		"MultipleInstancesPolicy",
		"DisallowStartIfOnBatteries",
		"StopIfGoingOnBatteries",
		"AllowHardTerminate",
		"StartWhenAvailable",
		"RunOnlyIfNetworkAvailable",
		"AllowStartOnDemand",
		"Enabled",
		"Hidden",
		"RunOnlyIfIdle",
		"WakeToRun",
		"ExecutionTimeLimit",
		"Priority",
	}
	if !reflect.DeepEqual(settingsOrder, wantSettings) {
		t.Fatalf("Settings XSD order = %v, want %v", settingsOrder, wantSettings)
	}

	// Unmarshal values to confirm XML escaping round-trips cleanly.
	var parsed struct {
		Triggers struct {
			LogonTrigger struct {
				Enabled bool   `xml:"Enabled"`
				UserId  string `xml:"UserId"`
			} `xml:"LogonTrigger"`
		} `xml:"Triggers"`
		Principals struct {
			Principal struct {
				UserId    string `xml:"UserId"`
				LogonType string `xml:"LogonType"`
				RunLevel  string `xml:"RunLevel"`
			} `xml:"Principal"`
		} `xml:"Principals"`
		Settings struct {
			MultipleInstancesPolicy    string `xml:"MultipleInstancesPolicy"`
			DisallowStartIfOnBatteries bool   `xml:"DisallowStartIfOnBatteries"`
			StopIfGoingOnBatteries     bool   `xml:"StopIfGoingOnBatteries"`
			ExecutionTimeLimit         string `xml:"ExecutionTimeLimit"`
			Hidden                     bool   `xml:"Hidden"`
		} `xml:"Settings"`
		Actions struct {
			Exec struct {
				Command   string `xml:"Command"`
				Arguments string `xml:"Arguments"`
			} `xml:"Exec"`
		} `xml:"Actions"`
	}
	if err := newUTF8ReaderDecoder(doc).Decode(&parsed); err != nil {
		t.Fatalf("xml.Decode: %v", err)
	}
	if !parsed.Triggers.LogonTrigger.Enabled || parsed.Triggers.LogonTrigger.UserId != user {
		t.Fatalf("unexpected LogonTrigger: %+v", parsed.Triggers.LogonTrigger)
	}
	if parsed.Principals.Principal.UserId != user ||
		parsed.Principals.Principal.LogonType != "InteractiveToken" ||
		parsed.Principals.Principal.RunLevel != "HighestAvailable" {
		t.Fatalf("unexpected Principal: %+v", parsed.Principals.Principal)
	}
	if parsed.Settings.MultipleInstancesPolicy != "IgnoreNew" ||
		parsed.Settings.DisallowStartIfOnBatteries ||
		parsed.Settings.StopIfGoingOnBatteries ||
		parsed.Settings.ExecutionTimeLimit != "PT0S" ||
		!parsed.Settings.Hidden {
		t.Fatalf("unexpected Settings: %+v", parsed.Settings)
	}
	wantCmd := `"C:\Program Files\R&D Apps\Furci\furci.exe"`
	if parsed.Actions.Exec.Command != wantCmd || parsed.Actions.Exec.Arguments != "__wfp-daemon" {
		t.Fatalf("Exec = (%q, %q), want (%q, %q)", parsed.Actions.Exec.Command, parsed.Actions.Exec.Arguments, wantCmd, "__wfp-daemon")
	}
}

func TestBuildWFPScheduledTaskXMLRejectsUnsafeInputs(t *testing.T) {
	badCases := []struct {
		name string
		exe  string
		user string
	}{
		{"empty_exe", "", "S-1-5-21-1000-1001"},
		{"relative_exe", `furci.exe`, "S-1-5-21-1000-1001"},
		{"unc_path", `\\192.0.2.10\share\furci.exe`, "S-1-5-21-1000-1001"},
		{"root_escape", `C:\App\..\..\evil.exe`, "S-1-5-21-1000-1001"},
		{"script_cmd", `C:\Program Files\Furci\claude.cmd`, "S-1-5-21-1000-1001"},
		{"embedded_quote", `C:\Program Files\"evil\furci.exe`, "S-1-5-21-1000-1001"},
		{"nul_in_exe", "C:\\Claude\x00Guard\\furci.exe", "S-1-5-21-1000-1001"},
		{"empty_user", `C:\Program Files\Furci\furci.exe`, "   "},
		{"newline_in_user", `C:\Program Files\Furci\furci.exe`, "CORP\\user\nadmin"},
	}
	for _, tc := range badCases {
		if got, err := BuildWFPScheduledTaskXML(tc.exe, tc.user); err == nil {
			t.Errorf("%s: expected error for (%q, %q), got XML:\n%s", tc.name, tc.exe, tc.user, got)
		}
	}
}

func TestEncodeTaskXMLUTF16LEAndSchtasksArgs(t *testing.T) {
	doc, err := BuildWFPScheduledTaskXML(`C:\Program Files\Furci\furci.exe`, `S-1-5-21-3623811015-3361044348-30300820-1013`)
	if err != nil {
		t.Fatalf("BuildWFPScheduledTaskXML: %v", err)
	}
	encoded := EncodeTaskXMLUTF16LE(doc)
	if len(encoded) < 4 || len(encoded)%2 != 0 || !bytes.Equal(encoded[:2], []byte{0xFF, 0xFE}) {
		t.Fatalf("invalid UTF-16LE BOM output (len=%d)", len(encoded))
	}
	u16 := make([]uint16, (len(encoded)-2)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(encoded[2+i*2:])
	}
	decoded := strings.ReplaceAll(string(utf16.Decode(u16)), "\r\n", "\n")
	if decoded != doc {
		t.Fatalf("UTF-16LE decoded mismatch:\ngot:\n%s\nwant:\n%s", decoded, doc)
	}

	if WFPTaskName != "FurciWFPHelper" {
		t.Fatalf("WFPTaskName = %q, want FurciWFPHelper", WFPTaskName)
	}
	if got := schtasksCreateArgs(`C:\Temp\task.xml`); !reflect.DeepEqual(got, []string{"/Create", "/TN", "FurciWFPHelper", "/XML", `C:\Temp\task.xml`, "/F"}) {
		t.Fatalf("unexpected schtasksCreateArgs: %v", got)
	}
	if got := schtasksDeleteArgs(); !reflect.DeepEqual(got, []string{"/Delete", "/TN", "FurciWFPHelper", "/F"}) {
		t.Fatalf("unexpected schtasksDeleteArgs: %v", got)
	}
	if got := schtasksQueryArgs(); !reflect.DeepEqual(got, []string{"/Query", "/TN", "FurciWFPHelper"}) {
		t.Fatalf("unexpected schtasksQueryArgs: %v", got)
	}
}

func TestWFPDesiredStateValidationAndMissingHomeSafety(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "missing-home")
	t.Setenv("FURCI_HOME", missing)
	t.Setenv("FURCI_SKIP_RC", "1")

	if err := SaveWFPDesiredState(WFPDesiredState{Enabled: true, ClaudePaths: []string{`C:\Claude\Claude.exe`}}); err != nil {
		t.Fatalf("SaveWFPDesiredState on missing dir: %v", err)
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("SaveWFPDesiredState must not recreate missing HomeDir")
	}

	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)

	rawPaths := []string{
		`c:/Users/alice/AppData/Local/AnthropicClaude/app-1.0.0/Claude.exe`,
		`C:\Users\alice\AppData\Local\AnthropicClaude\app-1.0.0\claude.exe`, // duplicate case-insensitively
		`\\192.0.2.1\share\Claude.exe`,                                      // UNC rejected
		`C:\Windows\System32\svchost.exe`,                                   // non-Claude rejected
		`C:\Users\alice\AppData\Roaming\npm\claude.cmd`,                     // .cmd rejected
		`D:\Tools\ClaudeCode\claude.exe`,
	}
	if err := SaveWFPDesiredState(WFPDesiredState{Enabled: true, ClaudePaths: rawPaths}); err != nil {
		t.Fatalf("SaveWFPDesiredState: %v", err)
	}
	stInfo, err := os.Stat(WFPDesiredStatePath())
	if err != nil {
		t.Fatalf("stat wfp_desired.json: %v", err)
	}
	if runtime.GOOS != "windows" && stInfo.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", stInfo.Mode().Perm())
	}

	var cache wfpDesiredCache
	loaded, ok := cache.Get()
	if !ok || !loaded.Enabled {
		t.Fatalf("expected loaded enabled state, got (%+v, %v)", loaded, ok)
	}
	wantPaths := []string{
		`C:\Users\alice\AppData\Local\AnthropicClaude\app-1.0.0\Claude.exe`,
		`D:\Tools\ClaudeCode\claude.exe`,
	}
	if !reflect.DeepEqual(loaded.ClaudePaths, wantPaths) {
		t.Fatalf("filtered ClaudePaths = %v, want %v", loaded.ClaudePaths, wantPaths)
	}
}

type fastCLITestAdapter struct {
	stubAdapter
	sysPort  int
	lastPort int
	lastTZ   string
	execHits int32
}

func (a *fastCLITestAdapter) DetectSystemProxyPort() int { return a.sysPort }
func (a *fastCLITestAdapter) DetectSystemProxies() []OSProxyCandidate {
	if a.sysPort <= 0 {
		return nil
	}
	return []OSProxyCandidate{{Host: "127.0.0.1", Port: a.sysPort, Scheme: "http"}}
}
func (a *fastCLITestAdapter) ExecProtectedClaudeCLI(_ string, _ []string, proxyPort int, effectiveTZ string, _ bool, _ bool) int {
	a.lastPort = proxyPort
	a.lastTZ = effectiveTZ
	atomic.AddInt32(&a.execHits, 1)
	return 0
}

func TestFastTerminalLaunchPreflightAndInvalidationHooks(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)
	t.Setenv("FURCI_SKIP_RC", "1")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	var probeCalls int32
	origProbe := cliProbeExitFn
	cliProbeExitFn = func(_ context.Context, p int) core.ExitInfo {
		atomic.AddInt32(&probeCalls, 1)
		return core.ExitInfo{
			Reachable:     true,
			MaskedIP:      "203.0.113.*.*",
			CountryCode:   "JP",
			CountryName:   "日本",
			Timezone:      "Asia/Tokyo",
			Restricted:    false,
			Message:       "出口地区受支持",
			LatencyMillis: 45,
			Protocol:      core.ProtoMixed,
		}
	}
	defer func() { cliProbeExitFn = origProbe }()

	cfg := core.DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = core.ChannelLocal
	cfg.AutoPort = false
	cfg.CustomPort = port
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}

	adp := &fastCLITestAdapter{sysPort: port}
	ctrl := &Controller{
		adapter:       adp,
		selfExe:       "/tmp/fake-furci",
		profileRelays: make(map[string]*core.RelayServer),
	}

	// 1. Cold start probes once and caches verified_exit.json.
	if code := ctrl.runProtectedBinary("/bin/echo", []string{"prompt"}, false); code != 0 {
		t.Fatalf("first launch returned %d, want 0", code)
	}
	if got := atomic.LoadInt32(&probeCalls); got != 1 {
		t.Fatalf("expected 1 probe on cold start, got %d", got)
	}
	if adp.lastPort != port || adp.lastTZ != "Asia/Tokyo" {
		t.Fatalf("unexpected exec args: port=%d tz=%q", adp.lastPort, adp.lastTZ)
	}

	// 2. Second launch within 60s reuses verified_exit.json without probing external endpoints.
	start := time.Now()
	if code := ctrl.runProtectedBinary("/bin/echo", []string{"prompt"}, false); code != 0 {
		t.Fatalf("warm launch returned %d, want 0", code)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Fatalf("expected instant warm launch, took %v", elapsed)
	}
	if got := atomic.LoadInt32(&probeCalls); got != 1 {
		t.Fatalf("expected 0 extra probes on warm launch, probeCalls=%d", got)
	}

	// 3. Active freeze mark on disk forces fresh probe instead of trusting cached exit.
	core.MarkClaudeFrozen("simulated freeze")
	if code := ctrl.runProtectedBinary("/bin/echo", []string{"prompt"}, false); code != 0 {
		t.Fatalf("frozen-mark launch returned %d, want 0", code)
	}
	if got := atomic.LoadInt32(&probeCalls); got != 2 {
		t.Fatalf("expected freeze mark to bypass cache and probe again, probeCalls=%d", got)
	}
	core.ClearClaudeFrozen()

	// 4. Disabling FastTerminalLaunch clears verified_exit.json and forces full probe.
	if err := ctrl.SetFastTerminalLaunch(false); err != nil {
		t.Fatalf("SetFastTerminalLaunch(false): %v", err)
	}
	if _, err := os.Stat(core.VerifiedExitPath()); !os.IsNotExist(err) {
		t.Fatal("SetFastTerminalLaunch(false) must delete verified_exit.json")
	}
	if code := ctrl.runProtectedBinary("/bin/echo", []string{"prompt"}, false); code != 0 {
		t.Fatalf("launch with fast path disabled returned %d, want 0", code)
	}
	if got := atomic.LoadInt32(&probeCalls); got != 3 {
		t.Fatalf("expected probe when fast path disabled, probeCalls=%d", got)
	}

	// Re-enable FastTerminalLaunch, warm cache, then verify invalidation on port close & Disable().
	if err := ctrl.SetFastTerminalLaunch(true); err != nil {
		t.Fatalf("SetFastTerminalLaunch(true): %v", err)
	}
	_ = ctrl.runProtectedBinary("/bin/echo", []string{"prompt"}, false) // warms cache (probeCalls == 4)
	if _, err := os.Stat(core.VerifiedExitPath()); err != nil {
		t.Fatalf("expected verified_exit.json to exist after warm-up: %v", err)
	}

	ctrl.markFrozen("restricted region")
	if _, err := os.Stat(core.VerifiedExitPath()); !os.IsNotExist(err) {
		t.Fatal("markFrozen must immediately remove verified_exit.json")
	}
	ctrl.clearFrozen()

	// Warm cache again, then close the local proxy listener -> immediate block (exit 78).
	_ = ctrl.runProtectedBinary("/bin/echo", []string{"prompt"}, false)
	_ = ln.Close()
	if code := ctrl.runProtectedBinary("/bin/echo", []string{"prompt"}, false); code != 78 {
		t.Fatalf("expected exit code 78 when local proxy port closes, got %d", code)
	}
}
