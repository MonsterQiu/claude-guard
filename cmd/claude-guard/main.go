package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/png"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/egoist/mygo"

	"claude-guard-desktop/internal/core"
	"claude-guard-desktop/internal/platform"
	uiapp "claude-guard-desktop/internal/ui"
)

func main() {
	selfExe, _ := os.Executable()

	// Fast CLI / Shim / IDE Wrapper / Sandbox Leak Probe dispatch before initializing desktop runtime
	if len(os.Args) > 1 {
		sub := os.Args[1]
		rest := os.Args[2:]
		switch sub {
		case "__shim":
			ctrl := platform.NewController(selfExe, nil)
			os.Exit(ctrl.RunCLIShim(rest))
		case "__wrap":
			ctrl := platform.NewController(selfExe, nil)
			os.Exit(ctrl.RunIDEWrapper(rest))
		case "__leakprobe":
			if len(rest) > 0 && rest[0] == "-6" {
				os.Exit(core.RunLeakProbeV6())
			}
			os.Exit(core.RunLeakProbe())
		case "on", "off", "status", "test", "uninstall", "gen-preset", "--help", "-h", "help":
			os.Exit(runCLI(selfExe, sub, rest))
		case "--render-preview":
			outDir := "."
			if len(rest) > 0 {
				outDir = rest[0]
			}
			os.Exit(renderPreviewFiles(outDir))
		case "--render-icon":
			outPath := "icon.png"
			if len(rest) > 0 {
				outPath = rest[0]
			}
			if err := os.WriteFile(outPath, uiapp.AppIconPNG(512), 0o644); err != nil {
				log.Fatal(err)
			}
			os.Exit(0)
		}
	}

	showOnLaunch := true
	for _, arg := range os.Args[1:] {
		if arg == "--tray-only" || arg == "--silent" {
			showOnLaunch = false
		}
	}

	notifyFn := func(title, body string) {
		if mygo.NotificationsSupported() {
			_ = mygo.NewNotification(mygo.NotificationOptions{Title: title, Body: body}).Show()
		}
	}

	ctrl := platform.NewController(selfExe, notifyFn)
	desktop := uiapp.NewDesktopUI(ctrl, showOnLaunch)

	mygo.App.SetName("Claude Guard")
	mygo.App.SetVersion(core.Version)

	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	mygo.App.OnSecondInstance(func(_ []string, _ string) {
		desktop.ShowWindow()
	})
	mygo.App.OnActivate(func(_ bool) {
		desktop.ShowWindow()
	})
	mygo.App.OnBeforeQuit(func(*mygo.QuitEvent) {
		desktop.MarkQuitting()
		ctrl.Shutdown()
	})
	mygo.App.OnWindowAllClosed(func() {})
	mygo.App.WhenReady(desktop.Ready)

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

func runCLI(selfExe, sub string, args []string) int {
	jsonMode := false
	customPort := 0
	autoPort := true
	tzMode := ""
	upstreamRaw := ""
	upstreamLabel := ""
	dialMode := ""
	outFile := ""

	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			jsonMode = true
		case "--port":
			if i+1 < len(args) {
				i++
				customPort, _ = strconv.Atoi(args[i])
				autoPort = false
			}
		case "--tz":
			if i+1 < len(args) {
				i++
				tzMode = args[i]
			}
		case "--proxy", "--set-upstream":
			if i+1 < len(args) {
				i++
				upstreamRaw = args[i]
			}
		case "--label":
			if i+1 < len(args) {
				i++
				upstreamLabel = args[i]
			}
		case "--dial":
			if i+1 < len(args) {
				i++
				dialMode = args[i]
			}
		case "--out":
			if i+1 < len(args) {
				i++
				outFile = args[i]
			}
		}
	}

	if sub == "gen-preset" {
		return generatePresetBundle(upstreamRaw, upstreamLabel, dialMode, tzMode, outFile)
	}

	ctrl := platform.NewController(selfExe, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if tzMode != "" {
		_, _ = ctrl.UpdateTimezoneMode(ctx, tzMode)
	}
	if upstreamRaw != "" {
		u, err := core.ParseProxyLine(upstreamRaw)
		if err != nil {
			fmt.Fprintln(os.Stderr, "专属 IP 格式错误:", err)
			return 1
		}
		if upstreamLabel != "" {
			u.Label = upstreamLabel
		}
		if dialMode != "" {
			u.DialMode = dialMode
		}
		if _, err := ctrl.SaveUpstream(ctx, u, true); err != nil {
			fmt.Fprintln(os.Stderr, "保存专属 IP 失败:", err)
			return 1
		}
	}

	switch sub {
	case "on":
		snap, err := ctrl.Enable(ctx, customPort, autoPort)
		if err != nil {
			fmt.Fprintln(os.Stderr, "开启失败:", err)
			return 1
		}
		printOutput(snap, jsonMode)
	case "off":
		snap, err := ctrl.Disable(ctx)
		if err != nil {
			fmt.Fprintln(os.Stderr, "关闭失败:", err)
			return 1
		}
		printOutput(snap, jsonMode)
	case "status":
		snap := ctrl.RefreshStatus(ctx)
		printOutput(snap, jsonMode)
	case "test":
		res := ctrl.RunSelfTest(ctx)
		if jsonMode {
			enc, _ := json.MarshalIndent(res, "", "  ")
			fmt.Println(string(enc))
		} else {
			statusLabel := func(verified, ok bool) string {
				if !verified {
					return "UNVERIFIED"
				}
				if ok {
					return "PASS"
				}
				return "FAIL"
			}
			proxyLbl := "FAIL"
			if res.ProxyPassOK {
				proxyLbl = "PASS"
			}
			routeLbl := "FAIL"
			if res.RouteConsistent {
				routeLbl = "PASS"
			}
			fmt.Printf("[1/4] IPv4 直连阻断: %s — %s\n", statusLabel(res.DirectVerified, res.DirectLeakBlocked), res.DirectDetail)
			fmt.Printf("[2/4] IPv6 旁路阻断: %s — %s\n", statusLabel(res.IPv6Verified, res.IPv6LeakBlocked), res.IPv6Detail)
			fmt.Printf("[3/4] 代理出口核验: %s — %s\n", proxyLbl, res.ProxyDetail)
			fmt.Printf("[4/4] 分流路由一致: %s — %s\n", routeLbl, res.RouteDetail)
		}
	case "uninstall":
		if err := ctrl.UninstallAll(); err != nil {
			fmt.Fprintln(os.Stderr, "卸载失败:", err)
			return 1
		}
		fmt.Println("已彻底还原并清理 Claude Guard 配置。")
	default:
		fmt.Println("用法: claude-guard [on|off|status|test|uninstall|gen-preset] [--proxy LINE] [--port PORT] [--tz MODE] [--json]")
	}
	return 0
}

func generatePresetBundle(proxyLine, label, dialMode, tzMode, outFile string) int {
	u, err := core.ParseProxyLine(proxyLine)
	if err != nil {
		fmt.Fprintln(os.Stderr, "代理格式校验失败:", err)
		return 1
	}
	if label != "" {
		u.Label = label
	} else if u.Label == "" {
		u.Label = "专属静态 IP"
	}
	if dialMode != "" {
		u.DialMode = dialMode
	}
	u.Bundled = true

	var rnd [4]byte
	_, _ = rand.Read(rnd[:])
	bundleID := fmt.Sprintf("bundle-%s-%s", time.Now().Format("20060102"), hex.EncodeToString(rnd[:]))
	if tzMode == "" {
		tzMode = core.TimezoneAuto
	}
	tr := true
	bundle := core.PresetBundle{
		BundleID:             bundleID,
		AutoEnable:           true,
		ChannelMode:          core.ChannelUpstream,
		Upstream:             u,
		TimezoneMode:         tzMode,
		LocaleAlign:          &tr,
		AutoStart:            &tr,
		GuardDesktopLaunch:   &tr,
		ProtectIDEExtensions: &tr,
	}
	data, err := json.Marshal(bundle)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if outFile != "" {
		if err := os.WriteFile(outFile, data, 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	fmt.Println(string(data))
	return 0
}

func printOutput(snap core.StatusSnapshot, asJSON bool) {
	if asJSON {
		enc, _ := json.MarshalIndent(snap, "", "  ")
		fmt.Println(string(enc))
		return
	}
	state := "OFF (未启用)"
	if snap.Enabled {
		state = "ON (防直连保护中)"
	}
	fmt.Printf("Claude Guard v%s [%s] 模式=%s\n", snap.Version, state, snap.ChannelMode)
	fmt.Printf("  本地通道 : 127.0.0.1:%d (就绪=%v)\n", snap.ProxyPort, snap.ProxyPortOpen)
	fmt.Printf("  出口地区 : %s (%s %s) — %s\n", snap.ExitCountryName, snap.ExitIPMasked, snap.ExitNodeLabel, snap.StatusNote)
}

func renderPreviewFiles(outDir string) int {
	_ = os.MkdirAll(outDir, 0o755)
	snapOn := core.StatusSnapshot{
		Version:              core.Version,
		Platform:             "darwin",
		Enabled:              true,
		ChannelMode:          core.ChannelLocal,
		WatchdogActive:       true,
		ProxyPort:            7890,
		ProxyPortOpen:        true,
		ProxyProtocol:        "mixed",
		AutoPort:             true,
		TunInterface:         "utun5",
		TunActive:            true,
		ExitReachable:        true,
		ExitIPMasked:         "179.253.*.*",
		ExitCountry:          "US",
		ExitCountryName:      "美国",
		ExitNodeType:         "isp",
		ExitNodeLabel:        "ISP 住宅",
		ExitTimezone:         "America/Los_Angeles",
		TimezoneMode:         core.TimezoneAuto,
		EffectiveTimezone:    "America/Los_Angeles",
		LocaleAlign:          true,
		AutoStart:            true,
		GuardDesktopLaunch:   true,
		ProtectIDEExtensions: true,
		ProtectedIDEs:        []string{"Cursor", "VS Code"},
		ExitRestricted:       false,
		ExitLatencyMs:        128,
		StatusNote:           "出口地区受支持",
		ClaudeCLIPath:        "/Users/user/.local/bin/claude",
		ClaudeAppPath:        "/Applications/Claude.app",
		ClaudeAppInstalled:   true,
		ClaudeAppRunning:     true,
		KernelLockMode:       "macOS Seatbelt 内核级防直连 + 路由断连急停",
		UpdatedAt:            "19:18:00",
	}

	snapUpstream := snapOn
	snapUpstream.ChannelMode = core.ChannelUpstream
	snapUpstream.UpstreamConfigured = true
	snapUpstream.UpstreamSummary = "美西原生 ISP · us-west.isp.example:10002"
	snapUpstream.UpstreamDialMode = core.DialAuto
	snapUpstream.RelayPort = 17890
	snapUpstream.RelayActive = true
	snapUpstream.LocalChainPort = 7890
	snapUpstream.ProxyPort = 17890

	snapOff := snapOn
	snapOff.Enabled = false
	snapOff.AutoPort = false

	snapBlocked := snapOn
	snapBlocked.ProxyPortOpen = false
	snapBlocked.ExitReachable = false
	snapBlocked.TunActive = false

	test := &core.SelfTestResult{
		DirectLeakBlocked: true,
		DirectVerified:    true,
		IPv6LeakBlocked:   true,
		IPv6Verified:      true,
		ProxyPassOK:       true,
		RouteConsistent:   true,
		ProxyPort:         7890,
		DirectDetail:      "Seatbelt 内核已拒绝沙盒内直连 1.1.1.1:443 (operation not permitted)",
		IPv6Detail:        "Seatbelt 内核已拒绝沙盒内直连 IPv6 [2606:4700:4700::1111]:443 (operation not permitted)",
		ProxyDetail:       "经 127.0.0.1:7890 → 美国 (179.253.*.* · ISP 住宅) · America/Los_Angeles",
		RouteDetail:       "claude.ai 路由出口与主节点一致",
	}
	unverified := &core.SelfTestResult{
		DirectVerified:  false,
		IPv6Verified:    false,
		ProxyPassOK:     true,
		RouteConsistent: true,
		ProxyPort:       7890,
		DirectDetail:    "未启用 WFP 内核拦截，仅依靠代理参数与启动预检，无法验证裸连阻断（以管理员身份运行可启用 WFP）",
		IPv6Detail:      "未启用 WFP 内核拦截（以管理员身份运行可激活 ALEConnectV6 内核级封锁）",
		ProxyDetail:     "经 127.0.0.1:7890 → 美国 (179.253.*.* · ISP 住宅)",
		RouteDetail:     "claude.ai 路由出口与主节点一致",
	}
	events := [][3]string{
		{"19:12:04", "ok", "已开启防直连保护，终端、桌面端与编辑器插件即刻生效"},
		{"19:14:37", "warn", "代理通道已断开，已阻断 Claude 联网"},
		{"19:14:41", "ok", "代理通道已恢复监听 (127.0.0.1:7890)"},
		{"19:16:02", "", "已切换至 Claude 专属静态 IP 通道（与本机梯子零冲突）"},
		{"19:18:00", "ok", "自检通过 · 裸连已阻断 · 经 127.0.0.1:17890 → 美国 (179.253.*.*)"},
	}
	okMsg := "自检通过 · 裸连已阻断 · 经 127.0.0.1:7890 → 美国 (179.253.*.*)"

	previews := []struct {
		name string
		pv   uiapp.Preview
	}{
		{"overview", uiapp.Preview{Snap: snapOn, Page: "overview", Feedback: okMsg, Tone: 1, Events: events}},
		{"overview_dark", uiapp.Preview{Snap: snapUpstream, Page: "overview", Feedback: okMsg, Tone: 1, Events: events, Dark: true}},
		{"overview_blocked", uiapp.Preview{Snap: snapBlocked, Page: "overview", Feedback: "已阻止启动：未检测到运行中的代理软件", Tone: 3, Events: events}},
		{"network", uiapp.Preview{Snap: snapOn, Page: "network", Events: events}},
		{"network_upstream", uiapp.Preview{Snap: snapUpstream, Page: "network", Events: events}},
		{"network_modal", uiapp.Preview{Snap: snapUpstream, Page: "network", OpenUpstreamModal: true, Events: events}},
		{"network_manual_dark", uiapp.Preview{Snap: snapOff, Page: "network", PortMode: 1, Dark: true}},
		{"guard", uiapp.Preview{Snap: snapOn, Page: "guard", Events: events}},
		{"diagnostics", uiapp.Preview{Snap: snapOn, Page: "diagnostics", Feedback: okMsg, Tone: 1, Test: test, Events: events}},
		{"diagnostics_dark", uiapp.Preview{Snap: snapOn, Page: "diagnostics", Test: test, Events: events, Dark: true}},
		{"diagnostics_unverified", uiapp.Preview{Snap: snapOn, Page: "diagnostics", Test: unverified, Events: events,
			Feedback: "裸连阻断未验证 · " + unverified.DirectDetail, Tone: 2}},
		{"system", uiapp.Preview{Snap: snapOn, Page: "system"}},
	}
	for _, p := range previews {
		if err := savePNG(outDir+"/"+p.name+".png", uiapp.RenderPreview(p.pv)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	return 0
}

func savePNG(path string, img image.Image) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return png.Encode(f, img)
}
