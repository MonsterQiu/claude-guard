package main

import (
	"context"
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

	// Fast CLI / Shim dispatch before initializing desktop runtime
	if len(os.Args) > 1 {
		sub := os.Args[1]
		rest := os.Args[2:]
		switch sub {
		case "__shim":
			ctrl := platform.NewController(selfExe, nil)
			os.Exit(ctrl.RunCLIShim(rest))
		case "__leakprobe":
			// Runs inside the protection sandbox during the self-test.
			os.Exit(core.RunLeakProbe())
		case "on", "off", "status", "test", "uninstall", "--help", "-h", "help":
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
	// Stay resident in system tray when control window is closed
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
		}
	}

	ctrl := platform.NewController(selfExe, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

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
			direct := "FAIL"
			switch {
			case !res.DirectVerified:
				direct = "UNVERIFIED"
			case res.DirectLeakBlocked:
				direct = "PASS"
			}
			proxy := "FAIL"
			if res.ProxyPassOK {
				proxy = "PASS"
			}
			fmt.Printf("[1/2] 直连阻断测试: %s — %s\n", direct, res.DirectDetail)
			fmt.Printf("[2/2] 代理通道测试: %s — %s\n", proxy, res.ProxyDetail)
		}
	case "uninstall":
		if err := ctrl.UninstallAll(); err != nil {
			fmt.Fprintln(os.Stderr, "卸载失败:", err)
			return 1
		}
		fmt.Println("已彻底还原并清理 Claude Guard 配置。")
	default:
		fmt.Println("用法: claude-guard [on|off|status|test|uninstall] [--port PORT] [--json]")
	}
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
	fmt.Printf("Claude Guard v%s [%s]\n", snap.Version, state)
	fmt.Printf("  本地端口 : 127.0.0.1:%d (监听=%v)\n", snap.ProxyPort, snap.ProxyPortOpen)
	fmt.Printf("  出口地区 : %s (%s) — %s\n", snap.ExitCountryName, snap.ExitIPMasked, snap.StatusNote)
}

func renderPreviewFiles(outDir string) int {
	_ = os.MkdirAll(outDir, 0o755)
	snapOn := core.StatusSnapshot{
		Version:            core.Version,
		Platform:           "darwin",
		Enabled:            true,
		WatchdogActive:     true,
		ProxyPort:          7890,
		ProxyPortOpen:      true,
		ProxyProtocol:      "mixed",
		AutoPort:           true,
		TunInterface:       "utun5",
		TunActive:          true,
		ExitReachable:      true,
		ExitIPMasked:       "179.253.*.*",
		ExitCountry:        "US",
		ExitCountryName:    "美国",
		ExitRestricted:     false,
		ExitLatencyMs:      128,
		StatusNote:         "出口地区受支持",
		ClaudeCLIPath:      "/Users/user/.local/bin/claude",
		ClaudeAppPath:      "/Applications/Claude.app",
		ClaudeAppInstalled: true,
		ClaudeAppRunning:   true,
		KernelLockMode:     "macOS Seatbelt 内核级防直连 + 路由断连急停",
		UpdatedAt:          "19:18:00",
	}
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
		ProxyPassOK:       true,
		ProxyPort:         7890,
		DirectDetail:      "Seatbelt 内核拒绝了沙盒内的直连 1.1.1.1:443 (operation not permitted)",
		ProxyDetail:       "经 127.0.0.1:7890 正常出网 → 美国 (179.253.*.*)",
	}
	unverified := &core.SelfTestResult{
		DirectVerified: false,
		ProxyPassOK:    true,
		ProxyPort:      7890,
		DirectDetail:   "未启用 WFP 内核拦截，仅依靠代理参数与启动预检，无法验证裸连阻断（以管理员身份运行可启用 WFP）",
		ProxyDetail:    "经 127.0.0.1:7890 正常出网 → 美国 (179.253.*.*)",
	}
	events := [][3]string{
		{"19:12:04", "ok", "已开启防直连保护，所有终端即刻生效"},
		{"19:14:37", "warn", "本地代理端口已断开，已阻断 Claude 联网"},
		{"19:14:41", "ok", "本地代理端口已恢复监听 (127.0.0.1:7890)"},
		{"19:16:02", "", "已关闭防直连保护，恢复默认直通"},
		{"19:18:00", "ok", "自检通过 · 裸连已阻断 · 经 127.0.0.1:7890 正常出网 → 美国 (179.253.*.*)"},
	}
	okMsg := "自检通过 · 裸连已阻断 · 经 127.0.0.1:7890 正常出网 → 美国 (179.253.*.*)"

	previews := []struct {
		name string
		pv   uiapp.Preview
	}{
		{"overview", uiapp.Preview{Snap: snapOn, Page: "overview", Feedback: okMsg, Tone: 1, Events: events}},
		{"overview_dark", uiapp.Preview{Snap: snapOn, Page: "overview", Feedback: okMsg, Tone: 1, Events: events, Dark: true}},
		{"overview_blocked", uiapp.Preview{Snap: snapBlocked, Page: "overview", Feedback: "已阻止启动：未检测到运行中的代理软件", Tone: 3, Events: events}},
		{"network", uiapp.Preview{Snap: snapOn, Page: "network", Events: events}},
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
