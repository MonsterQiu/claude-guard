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
	tzMode := ""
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
		}
	}

	ctrl := platform.NewController(selfExe, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	if tzMode != "" {
		_, _ = ctrl.UpdateTimezoneMode(ctx, tzMode)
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
			fmt.Printf("[1/2] 直连阻断测试: %v — %s\n", res.DirectLeakBlocked, res.DirectDetail)
			fmt.Printf("[2/2] 代理通道测试: %v — %s\n", res.ProxyPassOK, res.ProxyDetail)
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
		AutoPort:           true,
		TunInterface:       "utun5",
		TunActive:          true,
		ExitReachable:      true,
		ExitIPMasked:       "179.253.*.*",
		ExitCountry:        "US",
		ExitCountryName:    "美国",
		ExitTimezone:       "America/Los_Angeles",
		TimezoneMode:       core.TimezoneAuto,
		EffectiveTimezone:  "America/Los_Angeles",
		ExitRestricted:     false,
		StatusNote:         "出口地区受支持",
		ClaudeCLIPath:      "/Users/user/.local/bin/claude",
		ClaudeAppInstalled: true,
		UpdatedAt:          "21:42:00",
	}
	snapOff := snapOn
	snapOff.Enabled = false
	snapOff.AutoPort = false
	snapOff.TimezoneMode = "America/New_York"
	snapOff.EffectiveTimezone = "America/New_York"

	snapBlocked := snapOn
	snapBlocked.ProxyPortOpen = false
	snapBlocked.ExitReachable = false
	snapBlocked.TunActive = false

	previews := []struct {
		name     string
		snap     core.StatusSnapshot
		portMode int
		feedback string
		level    int
		dark     bool
	}{
		{"panel_on", snapOn, 0, "✓ 裸连已阻断 · 经 127.0.0.1:7890 正常出网 → 美国 (179.253.*.*)", 1, false},
		{"panel_off_manual", snapOff, 1, "代理未运行或已手动指定端口", 0, false},
		{"panel_blocked", snapBlocked, 0, "已阻止启动：未检测到本地代理端口", 2, false},
		{"panel_on_dark", snapOn, 0, "✓ 裸连已阻断 · 经 127.0.0.1:7890 正常出网 → 美国 (179.253.*.*)", 1, true},
		{"panel_off_dark", snapOff, 1, "", 0, true},
	}
	for _, p := range previews {
		img := uiapp.RenderPreview(p.snap, p.portMode, p.feedback, p.level, p.dark)
		if err := savePNG(outDir+"/"+p.name+".png", img); err != nil {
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
