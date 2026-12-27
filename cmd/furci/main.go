package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"

	"furci/internal/core"
	"furci/internal/platform"
	uiapp "furci/internal/ui"
)

func main() {
	selfExe, _ := os.Executable()

	// Fast exe-basename dispatch (Windows/macOS shim or IDE wrapper invoked via link/copy)
	base := strings.TrimSuffix(strings.ToLower(filepath.Base(os.Args[0])), ".exe")
	if base == "claude" && !(len(os.Args) > 1 && os.Args[1] == "__shim") {
		attachParentConsoleIfNeeded()
		ctrl := platform.NewController(selfExe, nil)
		os.Exit(ctrl.RunCLIShim(os.Args[1:]))
	}
	if base == "claude-ide-wrapper" && !(len(os.Args) > 1 && os.Args[1] == "__wrap") {
		ctrl := platform.NewController(selfExe, nil)
		os.Exit(ctrl.RunIDEWrapper(os.Args[1:]))
	}

	// Fast CLI / Shim / IDE Wrapper / Sandbox Leak Probe dispatch before initializing desktop runtime
	if len(os.Args) > 1 {
		sub := os.Args[1]
		rest := os.Args[2:]
		switch sub {
		case "__shim":
			attachParentConsoleIfNeeded()
			ctrl := platform.NewController(selfExe, nil)
			os.Exit(ctrl.RunCLIShim(rest))
		case "__wrap":
			ctrl := platform.NewController(selfExe, nil)
			os.Exit(ctrl.RunIDEWrapper(rest))
		case "__ssh-wrap":
			os.Exit(platform.RunSSHWrap(selfExe, rest))
		case "__proxy-connect":
			os.Exit(platform.RunProxyConnect(rest))
		case "__wfp-hold":
			os.Exit(platform.RunWFPHolder(rest))
		case "__wfp-daemon":
			os.Exit(platform.RunWFPDaemon(rest))
		case "__leakprobe":
			if len(rest) > 0 && rest[0] == "-6" {
				os.Exit(core.RunLeakProbeV6())
			}
			os.Exit(core.RunLeakProbe())
		case "on", "off", "status", "test", "uninstall", "gen-preset", "gen-token", "import-token", "gen-update-key", "sign-release", "--help", "-h", "help":
			attachParentConsoleIfNeeded()
			os.Exit(runCLI(selfExe, sub, rest))
		case "--render-preview":
			outDir := "."
			if len(rest) > 0 {
				outDir = rest[0]
			}
			os.Exit(renderPreviewFiles(outDir))
		case "--render-icon":
			// --render-icon [out.png] [size]: the app icon, 1024 px unless a size is given.
			outPath, size := "icon.png", 1024
			if len(rest) > 0 {
				outPath = rest[0]
			}
			if len(rest) > 1 {
				if n, err := strconv.Atoi(rest[1]); err == nil && n > 0 {
					size = n
				}
			}
			if err := os.WriteFile(outPath, uiapp.AppIconPNG(size), 0o644); err != nil {
				log.Fatal(err)
			}
			os.Exit(0)
		}
	}

	if len(os.Args) == 2 && platform.CalledAsBrowser(os.Args[1]) {
		os.Exit(platform.NewController(selfExe, nil).OpenLink(os.Args[1]))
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

	mygo.App.SetName("Furci")
	mygo.App.SetVersion(core.Version)
	if runtime.GOOS == "darwin" {
		if !showOnLaunch {
			mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
		}
		mygo.App.SetMenu(buildMacOSMenu(desktop))
	}

	if !mygo.App.RequestSingleInstanceLock() {
		return
	}
	mygo.App.OnSecondInstance(func(_ []string, _ string) {
		desktop.ShowWindow()
	})
	mygo.App.OnActivate(func(_ bool) {
		desktop.ShowWindow()
	})
	mygo.App.OnBeforeQuit(func(e *mygo.QuitEvent) {
		if e != nil && !e.SessionEnding && !desktop.IsQuitting() && desktop.ShouldConfirmQuit() {
			e.PreventDefault()
			desktop.RequestQuit()
			return
		}
		desktop.MarkQuitting()
		ctrl.Shutdown()
	})
	mygo.App.OnWindowAllClosed(func() {})
	mygo.App.WhenReady(desktop.Ready)

	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}

func buildMacOSMenu(desktop *uiapp.DesktopUI) *mygo.Menu {
	return mygo.NewMenu([]*mygo.MenuItem{
		{
			Label: "Furci",
			Submenu: []*mygo.MenuItem{
				{Role: mygo.RoleAbout},
				mygo.Separator(),
				{Role: mygo.RoleHide},
				{Role: mygo.RoleHideOthers},
				{Role: mygo.RoleUnhide},
				mygo.Separator(),
				{
					Label:       "退出 Furci",
					Accelerator: "CmdOrCtrl+Q",
					Click: func(*mygo.MenuItem, *mygo.Window) {
						desktop.RequestQuit()
					},
				},
			},
		},
		{
			Label: "编辑",
			Submenu: []*mygo.MenuItem{
				{Role: mygo.RoleUndo},
				{Role: mygo.RoleRedo},
				mygo.Separator(),
				{Role: mygo.RoleCut},
				{Role: mygo.RoleCopy},
				{Role: mygo.RolePaste},
				{Role: mygo.RoleSelectAll},
			},
		},
		{
			Label: "显示",
			Submenu: []*mygo.MenuItem{
				{
					Label:       "刷新状态",
					Accelerator: "CmdOrCtrl+R",
					Click: func(*mygo.MenuItem, *mygo.Window) {
						desktop.TriggerRefresh()
					},
				},
			},
		},
		{
			Label: "窗口",
			Role:  mygo.RoleWindowMenu,
			Submenu: []*mygo.MenuItem{
				{
					Label:       "关闭窗口",
					Accelerator: "CmdOrCtrl+W",
					Click: func(*mygo.MenuItem, *mygo.Window) {
						desktop.HandleCloseShortcut()
					},
				},
				{Role: mygo.RoleMinimize},
				{Role: mygo.RoleZoom},
				mygo.Separator(),
				{Role: mygo.RoleFront},
			},
		},
	})
}

func runCLI(selfExe, sub string, args []string) int {
	jsonMode := false
	customPort := 0
	autoPort := true
	tzMode := ""
	upstreamRaw := ""
	backupRaw := ""
	var poolRawLines []string
	upstreamLabel := ""
	dialMode := ""
	expiresAt := ""
	subURL := ""
	updateURL := ""
	updatePubKey := ""
	tokenArg := ""
	allowClaudeOnly := true
	outFile := ""
	relVersion := ""
	distDir := "dist"
	baseURL := ""
	relNotes := ""
	privKey := ""
	privKeyEnv := ""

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
		case "--backup-proxy":
			if i+1 < len(args) {
				i++
				backupRaw = args[i]
			}
		case "--pool-proxy":
			if i+1 < len(args) {
				i++
				if line := strings.TrimSpace(args[i]); line != "" {
					poolRawLines = append(poolRawLines, line)
				}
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
		case "--expires":
			if i+1 < len(args) {
				i++
				expiresAt = args[i]
			}
		case "--sub-url":
			if i+1 < len(args) {
				i++
				subURL = args[i]
			}
		case "--update-url":
			if i+1 < len(args) {
				i++
				updateURL = args[i]
			}
		case "--update-pubkey":
			if i+1 < len(args) {
				i++
				updatePubKey = args[i]
			}
		case "--token":
			if i+1 < len(args) {
				i++
				tokenArg = args[i]
			}
		case "--allow-all-domains":
			allowClaudeOnly = false
		case "--out":
			if i+1 < len(args) {
				i++
				outFile = args[i]
			}
		case "--version":
			if i+1 < len(args) {
				i++
				relVersion = args[i]
			}
		case "--dist":
			if i+1 < len(args) {
				i++
				distDir = args[i]
			}
		case "--base-url":
			if i+1 < len(args) {
				i++
				baseURL = args[i]
			}
		case "--notes":
			if i+1 < len(args) {
				i++
				relNotes = args[i]
			}
		case "--privkey":
			if i+1 < len(args) {
				i++
				privKey = args[i]
			}
		case "--privkey-env":
			if i+1 < len(args) {
				i++
				privKeyEnv = strings.TrimSpace(args[i])
			}
		default:
			if sub == "import-token" && tokenArg == "" && !strings.HasPrefix(args[i], "-") {
				tokenArg = args[i]
			}
		}
	}

	switch sub {
	case "gen-preset":
		return generatePresetBundle(upstreamRaw, backupRaw, poolRawLines, upstreamLabel, dialMode, tzMode, expiresAt, subURL, updateURL, updatePubKey, allowClaudeOnly, outFile)
	case "gen-token":
		return generateActivationTokenCLI(upstreamRaw, backupRaw, poolRawLines, upstreamLabel, dialMode, expiresAt, subURL, allowClaudeOnly)
	case "gen-update-key":
		return generateUpdateKeyCLI(jsonMode, outFile)
	case "sign-release":
		return signReleaseCLI(relVersion, distDir, baseURL, relNotes, privKey, privKeyEnv, updatePubKey, outFile, jsonMode)
	}

	ctrl := platform.NewCLIController(selfExe)
	timeout := 15 * time.Second
	if sub == "test" {
		timeout = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if sub == "import-token" {
		if strings.TrimSpace(tokenArg) == "" {
			fmt.Fprintln(os.Stderr, "用法: furci import-token <cg1://...> [--json]")
			return 1
		}
		snap, err := ctrl.ImportActivationToken(ctx, tokenArg)
		if err != nil {
			fmt.Fprintln(os.Stderr, "导入激活码失败:", err)
			return 1
		}
		printOutput(snap, jsonMode)
		return 0
	}

	if tzMode != "" {
		_, _ = ctrl.UpdateTimezoneMode(ctx, tzMode)
	}
	if upstreamRaw != "" {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(upstreamRaw)), core.ActivationTokenPrefix) {
			if _, err := ctrl.ImportActivationToken(ctx, upstreamRaw); err != nil {
				fmt.Fprintln(os.Stderr, "导入专属激活码失败:", err)
				return 1
			}
		} else {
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
			var bu core.UpstreamConfig
			if strings.TrimSpace(backupRaw) != "" {
				bu, err = core.ParseProxyLine(backupRaw)
				if err != nil {
					fmt.Fprintln(os.Stderr, "备用 IP 格式错误:", err)
					return 1
				}
				if dialMode != "" {
					bu.DialMode = dialMode
				}
			}
			if _, err := ctrl.SaveUpstreamWithBackup(ctx, u, bu, allowClaudeOnly, true); err != nil {
				fmt.Fprintln(os.Stderr, "保存专属 IP 失败:", err)
				return 1
			}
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
			proxyLbl := proxyTestLabel(res)
			routeLbl := routeTestLabel(res)
			purityLbl := "SKIP"
			purityDetail := "代理未就绪或受限，未执行纯净度探测"
			if res.Purity != nil {
				if !res.Purity.Checked {
					purityLbl = "SKIP"
					if res.Purity.Summary != "" {
						purityDetail = res.Purity.Summary
					}
				} else {
					switch {
					case res.Purity.Score >= 75 && len(res.Purity.RiskFlags) == 0:
						purityLbl = "PASS"
					case res.Purity.Score >= 50:
						purityLbl = "WARN"
					default:
						purityLbl = "FAIL"
					}
					purityDetail = res.Purity.Summary
					if purityDetail == "" {
						purityDetail = fmt.Sprintf("%s (%d/100)", res.Purity.Grade, res.Purity.Score)
					}
				}
			}
			fmt.Printf("[1/5] IPv4 直连阻断: %s — %s\n", statusLabel(res.DirectVerified, res.DirectLeakBlocked), res.DirectDetail)
			fmt.Printf("[2/5] IPv6 旁路阻断: %s — %s\n", statusLabel(res.IPv6Verified, res.IPv6LeakBlocked), res.IPv6Detail)
			fmt.Printf("[3/5] 代理出口核验: %s — %s\n", proxyLbl, res.ProxyDetail)
			fmt.Printf("[4/5] 分流路由一致: %s — %s\n", routeLbl, res.RouteDetail)
			fmt.Printf("[5/5] 节点纯净评级: %s — %s\n", purityLbl, purityDetail)
			if res.DesktopDetail != "" {
				fmt.Printf("Claude 桌面端: %s — %s\n", statusLabel(true, res.DesktopCovered), res.DesktopDetail)
			}
			if res.DuetDetail != "" {
				fmt.Printf("Claude Duet: %s — %s\n", duetLabel(res.DuetStatus), res.DuetDetail)
			}
		}
	case "uninstall":
		if err := ctrl.UninstallAll(); err != nil {
			fmt.Fprintln(os.Stderr, "卸载失败:", err)
			return 1
		}
		fmt.Println("已彻底还原并清理 Furci 配置。")
	default:
		fmt.Println("用法: furci [on|off|status|test|uninstall|gen-preset|gen-token|import-token|gen-update-key|sign-release] [--proxy LINE] [--backup-proxy LINE] [--pool-proxy LINE]... [--expires YYYY-MM-DD] [--sub-url URL] [--update-url URL] [--update-pubkey KEY] [--port PORT] [--tz MODE] [--json]")
	}
	return 0
}

func proxyTestLabel(res core.SelfTestResult) string {
	switch {
	case res.ProxyPassOK:
		return "PASS"
	case res.ExitRestricted:
		return "FAIL"
	case strings.Contains(res.ProxyDetail, "未开启"), strings.Contains(res.ProxyDetail, "未配置"):
		return "SKIP"
	default:
		return "UNVERIFIED"
	}
}

func routeTestLabel(res core.SelfTestResult) string {
	switch {
	case res.RouteConsistent:
		return "PASS"
	case strings.Contains(res.RouteDetail, "跳过"):
		return "SKIP"
	case strings.Contains(res.RouteDetail, "未能核验"),
		strings.Contains(res.RouteDetail, "无法核验"),
		strings.Contains(res.RouteDetail, "未能完成分流核验"):
		return "UNVERIFIED"
	case !res.ProxyPassOK && !res.ExitRestricted:
		return "SKIP"
	default:
		return "FAIL"
	}
}

func duetLabel(status string) string {
	switch status {
	case core.DuetStatusMatched:
		return "PASS"
	case core.DuetStatusMismatch, core.DuetStatusFallback:
		return "WARN"
	case core.DuetStatusUnverified:
		return "UNVERIFIED"
	}
	return "FAIL"
}

func parseBundledPoolArgs(primary core.UpstreamConfig, backup *core.UpstreamConfig, poolLines []string, dialMode string) ([]core.UpstreamConfig, error) {
	if len(poolLines) == 0 {
		return nil, nil
	}
	parsed, err := core.ParsePoolLines(strings.Join(poolLines, "\n"))
	if err != nil {
		return nil, err
	}
	var out []core.UpstreamConfig
	seen := make(map[string]bool, len(parsed)+2)
	add := func(u core.UpstreamConfig) {
		if !u.IsValid() {
			return
		}
		if dialMode != "" {
			u.DialMode = dialMode
		}
		u.Bundled = true
		k := u.Key()
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, u)
	}
	add(primary)
	if backup != nil {
		add(*backup)
	}
	for _, item := range parsed {
		add(item)
	}
	return out, nil
}

func generateActivationTokenCLI(proxyLine, backupLine string, poolLines []string, label, dialMode, expiresAt, subURL string, allowClaudeOnly bool) int {
	if strings.TrimSpace(proxyLine) == "" && len(poolLines) > 0 {
		parsedPool, pErr := core.ParsePoolLines(strings.Join(poolLines, "\n"))
		if pErr != nil || len(parsedPool) == 0 {
			fmt.Fprintln(os.Stderr, "节点池代理格式校验失败:", pErr)
			return 1
		}
		u := parsedPool[0]
		if label != "" {
			u.Label = label
		} else if u.Label == "" {
			u.Label = "专属静态 IP"
		}
		if dialMode != "" {
			u.DialMode = dialMode
		}
		u.Bundled = true
		var backupPtr *core.UpstreamConfig
		if strings.TrimSpace(backupLine) != "" {
			bu, bErr := core.ParseProxyLine(backupLine)
			if bErr != nil {
				fmt.Fprintln(os.Stderr, "备用代理格式校验失败:", bErr)
				return 1
			}
			if dialMode != "" {
				bu.DialMode = dialMode
			}
			bu.Bundled = true
			backupPtr = &bu
		} else if len(parsedPool) > 1 {
			bu := parsedPool[1]
			if dialMode != "" {
				bu.DialMode = dialMode
			}
			bu.Bundled = true
			backupPtr = &bu
		}
		pool, err := parseBundledPoolArgs(u, backupPtr, poolLines, dialMode)
		if err != nil {
			fmt.Fprintln(os.Stderr, "节点池校验失败:", err)
			return 1
		}
		token, err := core.EncodeActivationToken(core.TokenPayload{
			Upstream:        u,
			BackupUpstream:  backupPtr,
			UpstreamPool:    pool,
			Label:           u.Label,
			ExpiresAt:       strings.TrimSpace(expiresAt),
			SubscriptionURL: strings.TrimSpace(subURL),
			AllowClaudeOnly: allowClaudeOnly,
		})
		if err != nil {
			fmt.Fprintln(os.Stderr, "生成激活码失败:", err)
			return 1
		}
		fmt.Println(token)
		return 0
	}

	u, err := core.ParseProxyLine(proxyLine)
	if err != nil {
		fmt.Fprintln(os.Stderr, "主代理格式校验失败:", err)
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

	var backupPtr *core.UpstreamConfig
	if strings.TrimSpace(backupLine) != "" {
		bu, bErr := core.ParseProxyLine(backupLine)
		if bErr != nil {
			fmt.Fprintln(os.Stderr, "备用代理格式校验失败:", bErr)
			return 1
		}
		if dialMode != "" {
			bu.DialMode = dialMode
		}
		bu.Bundled = true
		backupPtr = &bu
	}

	pool, err := parseBundledPoolArgs(u, backupPtr, poolLines, dialMode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "节点池代理格式校验失败:", err)
		return 1
	}

	token, err := core.EncodeActivationToken(core.TokenPayload{
		Upstream:        u,
		BackupUpstream:  backupPtr,
		UpstreamPool:    pool,
		Label:           u.Label,
		ExpiresAt:       strings.TrimSpace(expiresAt),
		SubscriptionURL: strings.TrimSpace(subURL),
		AllowClaudeOnly: allowClaudeOnly,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "生成激活码失败:", err)
		return 1
	}
	fmt.Println(token)
	return 0
}

func generatePresetBundle(proxyLine, backupLine string, poolLines []string, label, dialMode, tzMode, expiresAt, subURL, updateURL, updatePubKey string, allowClaudeOnly bool, outFile string) int {
	var u core.UpstreamConfig
	var err error
	if strings.TrimSpace(proxyLine) == "" && len(poolLines) > 0 {
		parsedPool, pErr := core.ParsePoolLines(strings.Join(poolLines, "\n"))
		if pErr != nil || len(parsedPool) == 0 {
			fmt.Fprintln(os.Stderr, "节点池格式校验失败:", pErr)
			return 1
		}
		u = parsedPool[0]
		if strings.TrimSpace(backupLine) == "" && len(parsedPool) > 1 {
			bu := parsedPool[1]
			if dialMode != "" {
				bu.DialMode = dialMode
			}
			return finishPresetBundle(u, &bu, poolLines, label, dialMode, tzMode, expiresAt, subURL, updateURL, updatePubKey, allowClaudeOnly, outFile)
		}
	} else {
		u, err = core.ParseProxyLine(proxyLine)
		if err != nil {
			fmt.Fprintln(os.Stderr, "代理格式校验失败:", err)
			return 1
		}
	}

	var backupPtr *core.UpstreamConfig
	if strings.TrimSpace(backupLine) != "" {
		bu, bErr := core.ParseProxyLine(backupLine)
		if bErr != nil {
			fmt.Fprintln(os.Stderr, "备用代理格式校验失败:", bErr)
			return 1
		}
		backupPtr = &bu
	}
	return finishPresetBundle(u, backupPtr, poolLines, label, dialMode, tzMode, expiresAt, subURL, updateURL, updatePubKey, allowClaudeOnly, outFile)
}

func finishPresetBundle(u core.UpstreamConfig, backupPtr *core.UpstreamConfig, poolLines []string, label, dialMode, tzMode, expiresAt, subURL, updateURL, updatePubKey string, allowClaudeOnly bool, outFile string) int {
	if label != "" {
		u.Label = label
	} else if u.Label == "" {
		u.Label = "专属静态 IP"
	}
	if dialMode != "" {
		u.DialMode = dialMode
	}
	sealedPrimary, err := core.SealBundledUpstream(u)
	if err != nil {
		fmt.Fprintln(os.Stderr, "加密主节点凭证失败:", err)
		return 1
	}

	var sealedBackup core.UpstreamConfig
	if backupPtr != nil && backupPtr.IsValid() {
		bu := *backupPtr
		if dialMode != "" {
			bu.DialMode = dialMode
		}
		sealedBackup, err = core.SealBundledUpstream(bu)
		if err != nil {
			fmt.Fprintln(os.Stderr, "加密备用节点凭证失败:", err)
			return 1
		}
	}

	var sealedPool []core.UpstreamConfig
	if len(poolLines) > 0 {
		rawPool, pErr := parseBundledPoolArgs(u, backupPtr, poolLines, dialMode)
		if pErr != nil {
			fmt.Fprintln(os.Stderr, "节点池代理格式校验失败:", pErr)
			return 1
		}
		sealedPool, err = core.SealBundledUpstreamPool(rawPool)
		if err != nil {
			fmt.Fprintln(os.Stderr, "加密节点池凭证失败:", err)
			return 1
		}
	}

	trimmedPub := strings.TrimSpace(updatePubKey)
	if trimmedPub != "" {
		if _, kErr := core.ParseUpdatePublicKey(trimmedPub); kErr != nil {
			fmt.Fprintln(os.Stderr, kErr)
			return 1
		}
	}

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
		Upstream:             sealedPrimary,
		BackupUpstream:       sealedBackup,
		UpstreamPool:         sealedPool,
		AllowClaudeOnly:      allowClaudeOnly,
		ExpiresAt:            strings.TrimSpace(expiresAt),
		SubscriptionURL:      strings.TrimSpace(subURL),
		UpdateURL:            core.NormalizeManifestURL(strings.TrimSpace(updateURL)),
		UpdatePublicKey:      trimmedPub,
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

func generateUpdateKeyCLI(asJSON bool, outFile string) int {
	pubKey, privKey, err := core.GenerateUpdateKeypair()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var out string
	if asJSON {
		payload := struct {
			PublicKey  string `json:"publicKey"`
			PrivateKey string `json:"privateKey"`
		}{PublicKey: pubKey, PrivateKey: privKey}
		enc, _ := json.MarshalIndent(payload, "", "  ")
		out = string(enc) + "\n"
	} else {
		out = fmt.Sprintf("FURCI_UPDATE_PUBKEY=%s\nFURCI_UPDATE_PRIVKEY=%s\n", pubKey, privKey)
	}
	if strings.TrimSpace(outFile) != "" {
		if err := os.WriteFile(outFile, []byte(out), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	fmt.Print(out)
	return 0
}

const envReleaseSigningPrivKey = "FURCI_RELEASE_SIGNING_PRIVATE_KEY"

func resolveSigningPrivKey(privKey, privKeyEnv string) (string, error) {
	if envName := strings.TrimSpace(privKeyEnv); envName != "" {
		v := strings.TrimSpace(os.Getenv(envName))
		if v == "" {
			return "", fmt.Errorf("环境变量 %s 未设置签名私钥", envName)
		}
		return v, nil
	}
	p := strings.TrimSpace(privKey)
	if p == "" || strings.EqualFold(p, "env") {
		if v := strings.TrimSpace(os.Getenv(envReleaseSigningPrivKey)); v != "" {
			return v, nil
		}
		if v := strings.TrimSpace(os.Getenv(core.EnvUpdatePrivKey)); v != "" {
			return v, nil
		}
		return "", nil
	}
	if strings.HasPrefix(strings.ToLower(p), "env:") {
		envName := strings.TrimSpace(p[4:])
		if envName == "" {
			return "", errors.New("--privkey env:<环境变量名> 缺少环境变量名")
		}
		v := strings.TrimSpace(os.Getenv(envName))
		if v == "" {
			return "", fmt.Errorf("环境变量 %s 未设置签名私钥", envName)
		}
		return v, nil
	}
	return p, nil
}

// signReleaseCLI signs the packages in distDir into an update manifest (core.SignRelease). With
// expectedPub (or FURCI_UPDATE_PUBKEY), the public key built into the apps, it refuses a
// private key that does not match it.
func signReleaseCLI(version, distDir, baseURL, notes, privKey, privKeyEnv, expectedPub, outFile string, asJSON bool) int {
	resolvedKey, err := resolveSigningPrivKey(privKey, privKeyEnv)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	privKey = resolvedKey
	if strings.TrimSpace(expectedPub) == "" {
		expectedPub = strings.TrimSpace(os.Getenv(core.EnvUpdatePubKey))
	}
	if strings.TrimSpace(distDir) == "" {
		distDir = "dist"
	}
	toStdout := strings.TrimSpace(outFile) == "-"
	if toStdout {
		outFile = ""
	} else if strings.TrimSpace(outFile) == "" {
		outFile = filepath.Join(distDir, "latest.json")
	}
	manifest, err := core.SignRelease(version, distDir, baseURL, notes, privKey, expectedPub, outFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if toStdout || asJSON {
		enc, _ := json.MarshalIndent(manifest, "", "  ")
		fmt.Println(string(enc))
	}
	return 0
}

func isSensitiveQueryParam(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "token", "key", "secret", "password", "passwd", "pwd", "pass", "auth", "sig", "signature", "apikey", "authorization":
		return true
	}
	for _, kw := range []string{"token", "key", "secret", "password", "passwd", "auth", "sig"} {
		if strings.HasSuffix(lower, "_"+kw) || strings.HasSuffix(lower, "-"+kw) ||
			strings.HasPrefix(lower, kw+"_") || strings.HasPrefix(lower, kw+"-") {
			return true
		}
	}
	return false
}

func redactQuerySegment(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	var b strings.Builder
	start := 0
	for start <= len(rawQuery) {
		end := start
		for end < len(rawQuery) && rawQuery[end] != '&' && rawQuery[end] != ';' {
			end++
		}
		part := rawQuery[start:end]
		if part != "" {
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				rawKey := part[:eq]
				decodedKey, err := url.QueryUnescape(rawKey)
				if err != nil {
					decodedKey = rawKey
				}
				if isSensitiveQueryParam(decodedKey) || isSensitiveQueryParam(rawKey) {
					b.WriteString(rawKey)
					b.WriteString("=REDACTED")
				} else {
					b.WriteString(part)
				}
			} else {
				b.WriteString(part)
			}
		}
		if end < len(rawQuery) {
			b.WriteByte(rawQuery[end])
		}
		start = end + 1
	}
	return b.String()
}

func redactSubscriptionURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return core.SanitizeDiagText(trimmed)
	}
	if u.User != nil {
		u.User = url.User("REDACTED")
	}
	if u.RawQuery != "" {
		u.RawQuery = redactQuerySegment(u.RawQuery)
	}
	if u.Fragment != "" && strings.Contains(u.Fragment, "=") {
		u.Fragment = redactQuerySegment(u.Fragment)
	}
	return u.String()
}

func sanitizeStatusSnapshotForJSON(snap core.StatusSnapshot) core.StatusSnapshot {
	snap.SubscriptionURL = redactSubscriptionURL(snap.SubscriptionURL)
	return snap
}

func printOutput(snap core.StatusSnapshot, asJSON bool) {
	if asJSON {
		enc, _ := json.MarshalIndent(sanitizeStatusSnapshotForJSON(snap), "", "  ")
		fmt.Println(string(enc))
		return
	}
	state := "OFF (未启用)"
	if snap.Enabled {
		state = "ON (防直连保护中)"
	}
	fmt.Printf("Furci v%s [%s] 模式=%s\n", snap.Version, state, snap.ChannelMode)
	fmt.Printf("  本地通道 : 127.0.0.1:%d (就绪=%v)\n", snap.ProxyPort, snap.ProxyPortOpen)
	if snap.RoutePathSummary != "" {
		fmt.Printf("  路由链路 : %s\n", snap.RoutePathSummary)
	}
	fmt.Printf("  出口地区 : %s (%s %s) — %s\n", snap.ExitCountryName, snap.DisplayExitIP(), snap.ExitNodeLabel, snap.StatusNote)
	if snap.RouteDiagReason != "" {
		fmt.Printf("  诊断提示 : %s\n", snap.RouteDiagReason)
	}
}

func renderPreviewFiles(outDir string) int {
	_ = os.MkdirAll(outDir, 0o755)
	_ = os.Setenv("FURCI_HOME", "/Users/user/.furci")
	snapOn := core.StatusSnapshot{
		Version:                 core.Version,
		Platform:                "darwin",
		Enabled:                 true,
		ChannelMode:             core.ChannelUpstream,
		UpstreamConfigured:      true,
		UpstreamSummary:         "美西原生独享 · 预置加密节点",
		UpstreamDialMode:        core.DialAuto,
		BackupConfigured:        true,
		AllowClaudeOnly:         true,
		ExpiresAt:               "2026-12-31",
		DaysRemaining:           32,
		ExpiryStatus:            core.ExpiryStatusActive,
		SubscriptionURL:         "https://sub.isp.example/v1/token",
		TodayTrafficBytes:       18_432_000,
		TotalTrafficBytes:       642_880_000,
		BlockedDomainCount:      14,
		RelayPort:               17890,
		RelayActive:             true,
		LocalChainPort:          7890,
		WatchdogActive:          true,
		ProxyPort:               17890,
		ProxyPortOpen:           true,
		ProxyProtocol:           "http",
		AutoPort:                true,
		TunInterface:            "utun5",
		TunActive:               true,
		ExitReachable:           true,
		ExitIP:                  "198.51.100.24",
		ExitIPMasked:            "198.51.*.*",
		ExitCountry:             "US",
		ExitCountryName:         "美国",
		ExitNodeType:            "isp",
		ExitNodeLabel:           "ISP 住宅",
		ExitTimezone:            "America/Los_Angeles",
		TimezoneMode:            core.TimezoneAuto,
		EffectiveTimezone:       "America/Los_Angeles",
		LocaleAlign:             true,
		AutoStart:               true,
		GuardDesktopLaunch:      true,
		ProtectIDEExtensions:    true,
		FastTerminalLaunch:      true,
		PoolCount:               3,
		UpdateURL:               "https://updates.furci.example/latest.json",
		UpdateConfigured:        true,
		AutoUpdate:              true,
		UpdateStatus:            "已是最新版本（12-02 09:30 检查）",
		ProtectedIDEs:           []string{"Cursor", "VS Code"},
		ExitRestricted:          false,
		ExitLatencyMs:           118,
		StatusNote:              "出口地区受支持",
		ClaudeCLIPath:           "/Users/user/.local/bin/claude",
		ClaudeAppPath:           "/Applications/Claude.app",
		ClaudeAppInstalled:      true,
		ClaudeAppRunning:        true,
		BrowserName:             "Chrome",
		KernelLockMode:          "macOS Seatbelt 内核级防直连（终端 claude）+ 路由断连急停",
		UpdatedAt:               "19:18:00",
		ProxyAppName:            "Shadowrocket",
		RoutePathSummary:        "经 Shadowrocket (:7890) 借道",
		WatchdogState:           "healthy",
		RouteConsistentVerified: true,
	}

	snapSoon := snapOn
	snapSoon.ExpiresAt = "2026-12-01"
	snapSoon.DaysRemaining = 2
	snapSoon.ExpiryStatus = core.ExpiryStatusSoon

	snapLocal := snapOn
	snapLocal.ChannelMode = core.ChannelLocal
	snapLocal.ProxyPort = 17890
	snapLocal.RelayPort = 17890
	snapLocal.RelayActive = true
	snapLocal.LocalChainPort = 7897
	snapLocal.ProxyProtocol = "http"
	snapLocal.ProxyAppName = "Clash Verge"
	snapLocal.RoutePathSummary = "经 Clash Verge (:7897) 转发"
	snapLocal.ExpiresAt = ""
	snapLocal.ExpiryStatus = ""
	snapLocal.SubscriptionURL = ""

	snapOff := snapLocal
	snapOff.Enabled = false
	snapOff.AutoPort = false
	snapOff.WatchdogState = ""

	snapNew := snapOff
	snapNew.UpstreamConfigured = false
	snapNew.UpstreamSummary = ""
	snapNew.ProxyPortOpen = false
	snapNew.ExitReachable = false
	snapNew.ProxyAppName = ""
	snapNew.RoutePathSummary = ""
	snapNew.TotalTrafficBytes, snapNew.TodayTrafficBytes = 0, 0

	snapNewLocal := snapOff
	snapNewLocal.UpstreamConfigured = false
	snapNewLocal.UpstreamSummary = ""

	snapNoBrowser := snapOn
	snapNoBrowser.BrowserName = ""

	snapDuet := snapOn
	snapDuet.DuetAppInstalled = true
	snapDuetNoBrowser := snapNoBrowser
	snapDuetNoBrowser.DuetAppInstalled = true

	snapElevate := snapOn
	snapElevate.Platform = "windows"
	snapElevate.ElevationAvailable = true
	snapElevate.KernelAutoTask = true

	snapUpdateAvail := snapOn
	snapUpdateAvail.AutoUpdate = false
	snapUpdateAvail.UpdateAvailableVersion = "1.5.0"
	snapUpdateAvail.UpdateNotes = "· 新增：后台自动更新，重启后生效\n· 修复：Windows 上同一次运行中第二次更新失败"
	snapUpdateAvail.UpdateStatus = "已通过签名校验（12-02 09:30 检查）"

	snapUpdateReady := snapOn
	snapUpdateReady.UpdateReadyVersion = "1.5.0"
	snapUpdateReady.UpdateNotes = snapUpdateAvail.UpdateNotes
	snapUpdateReady.UpdateStatus = "已下载并通过签名校验，重启后生效"

	snapBlocked := snapLocal
	snapBlocked.ProxyPortOpen = false
	snapBlocked.ExitReachable = false
	snapBlocked.TunActive = false
	snapBlocked.ProxyAppName = ""
	snapBlocked.RoutePathSummary = ""
	snapBlocked.RouteDiagReason = "未检测到运行中的本地代理软件，请先启动代理客户端或改用专属 IP"
	snapBlocked.RouteDiagAction = "refresh"

	purityGood := &core.PurityResult{
		Checked:      true,
		Score:        97,
		Grade:        core.PurityGradeNative,
		IsNative:     true,
		NativeDetail: "家庭住宅 IP · 无 VPN/代理/滥用记录",
		ASNType:      "isp",
		LatencyMs:    118,
		JitterMs:     9,
		Summary:      "原生住宅 · 优 (97/100) · 家庭住宅 IP · 无 VPN/代理/滥用记录 · 延迟 118ms / 抖动 9ms",
		Source:       core.PuritySourceIPNetCoffee,
	}
	test := &core.SelfTestResult{
		DirectLeakBlocked: true,
		DirectVerified:    true,
		IPv6LeakBlocked:   true,
		IPv6Verified:      true,
		ProxyPassOK:       true,
		RouteConsistent:   true,
		ProxyPort:         17890,
		DirectDetail:      "Seatbelt 内核已拒绝沙盒内直连 1.1.1.1:443 (operation not permitted)",
		IPv6Detail:        "Seatbelt 内核已拒绝沙盒内直连 IPv6 [2606:4700:4700::1111]:443 (operation not permitted)",
		ProxyDetail:       "经 127.0.0.1:17890 → 美国 (198.51.100.24 · ISP 住宅) · America/Los_Angeles",
		RouteDetail:       "claude.ai 路由出口与主节点一致",
		Purity:            purityGood,
	}
	macTest := *test
	macTest.DesktopDetail = "它检查更新时只认系统代理，会用真实 IP 直连，macOS 拦不住。请在代理软件里打开「系统代理」或「虚拟网卡」"
	macTest.DuetStatus = core.DuetStatusUnprotected
	macTest.DuetDetail = "Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连。请在代理软件里打开「系统代理」或「虚拟网卡」，或者点「打开 Duet」用网页版"
	snapMac := snapLocal
	snapMac.Platform = "darwin"
	unverified := &core.SelfTestResult{
		DirectVerified:  false,
		IPv6Verified:    false,
		ProxyPassOK:     true,
		RouteConsistent: true,
		ProxyPort:       7890,
		DirectDetail:    "未启用 WFP 内核拦截，仅依靠代理参数与启动预检，无法验证裸连阻断（以管理员身份运行可启用 WFP）",
		IPv6Detail:      "未启用 WFP 内核拦截（以管理员身份运行可激活 ALEConnectV6 内核级封锁）",
		ProxyDetail:     "经 127.0.0.1:7890 → 美国 (198.51.100.24 · ISP 住宅)",
		RouteDetail:     "claude.ai 路由出口与主节点一致",
		Purity:          purityGood,
	}

	profiles := []core.AccountProfile{
		{
			ID:          "prof-main01",
			Name:        "主力账号",
			ChannelMode: core.ProfileChannelUpstream,
			Upstream: core.UpstreamConfig{
				Protocol: core.UpstreamProtoSOCKS5,
				Host:     "us-west.isp.example",
				Port:     10002,
				Label:    "美西原生独享",
				Bundled:  true,
			},
			TimezoneMode: "America/Los_Angeles",
			CreatedAt:    "2026-11-20 10:00",
			LastUsedAt:   "2026-11-29 19:10",
		},
		{
			ID:           "prof-work02",
			Name:         "工作账号",
			ChannelMode:  core.ProfileChannelDefault,
			TimezoneMode: core.TimezoneAuto,
			CreatedAt:    "2026-11-24 14:30",
			LastUsedAt:   "2026-11-29 18:42",
		},
	}

	events := [][3]string{
		{"19:12:04", "ok", "已开启防直连保护，终端、桌面端与编辑器插件即刻生效"},
		{"19:14:37", "warn", "拦截非 Claude 域名旁路请求，保护专属静态 IP 流量"},
		{"19:16:02", "ok", "已加载加密预置节点（主备容灾就绪 · 凭证已脱敏保护）"},
		{"19:18:00", "ok", "五合一自检通过 · 原生住宅 96/100 · 经 127.0.0.1:17890 → 美国 (198.51.100.24)"},
	}
	today := time.Now().Format("01-02 ")
	guardEvents := []core.GuardEvent{
		{Time: today + "19:17:59", Level: "info", Title: "防漏自检完成", Detail: "经 127.0.0.1:17890 → 美国 (198.51.100.24 · ISP 住宅) · America/Los_Angeles"},
		{Time: today + "19:15:20", Level: "block", Title: "拦截 Claude Code 裸连启动", Detail: "未检测到运行中的本地代理或专属 IP 通道"},
		{Time: today + "19:14:36", Level: "warn", Title: "通道异常，网关软急停", Detail: "代理通道断开，本地守护网关已暂停新连接"},
		{Time: "11-28 21:40:12", Level: "block", Title: "地域红线拦截 Claude Code", Detail: "中国香港 (203.0.113.88)"},
	}
	okMsg := "自检通过，直连已阻断"
	history := []core.SelfTestRecord{
		{Time: "2026-11-29 19:18", Passed: 5, Total: 5, Worst: "ok", Country: "US", LatencyMs: 118, PurityScore: 96},
		{Time: "2026-11-29 09:02", Passed: 5, Total: 5, Worst: "ok", Country: "US", LatencyMs: 124, PurityScore: 95},
		{Time: "2026-11-28 21:40", Passed: 4, Total: 5, Worst: "warn", Country: "US", LatencyMs: 310, PurityScore: 61},
	}

	usExit := core.ExitInfo{Reachable: true, RawIP: "198.51.100.24", CountryCode: "US", CountryName: "美国", NodeType: "isp", NodeLabel: "ISP 住宅", LatencyMillis: 118}
	testOK := core.UpstreamTestResult{Exit: usExit, ChainPort: 7890, LocalProxy: 7890, DialMode: core.DialAuto,
		Purity: core.PurityResult{Checked: true, Score: 97, Grade: core.PurityGradeNative, IsNative: true, NativeDetail: "家庭住宅 IP · 无 VPN/代理/滥用记录", Source: core.PuritySourceIPNetCoffee}}
	core.ExplainUpstreamTest(&testOK, nil, false)
	testDirect := core.UpstreamTestResult{Exit: usExit, LocalProxy: 7890, DialMode: core.DialAuto,
		Purity: core.PurityResult{Checked: true, Score: 88, Grade: core.PurityGradeBroadcast, NativeDetail: "广播住宅 IP · 无 VPN/代理/滥用记录", Source: core.PuritySourceIPNetCoffee}}
	core.ExplainUpstreamTest(&testDirect, nil, false)
	testFail := core.UpstreamTestResult{DialMode: core.DialAuto}
	core.ExplainUpstreamTest(&testFail, errors.New("dial tcp 198.51.100.24:10002: i/o timeout"), true)
	hostingExit := usExit
	hostingExit.NodeType, hostingExit.NodeLabel, hostingExit.LatencyMillis = "hosting", "机房节点", 204
	testHosting := core.UpstreamTestResult{Exit: hostingExit, DialMode: core.DialDirect,
		Purity: core.PurityResult{Checked: true, Score: 42, Grade: core.PurityGradeHosting, ASNType: "hosting", RiskFlags: []string{"VPN", "代理"}, NativeDetail: "数据中心机房 IP · 检测到风险标记：VPN、代理", Source: core.PuritySourceIPNetCoffee}}
	core.ExplainUpstreamTest(&testHosting, nil, false)

	previews := []struct {
		name string
		pv   uiapp.Preview
	}{
		{"overview", uiapp.Preview{Snap: snapSoon, Page: "overview", Feedback: okMsg, Tone: 1, Events: events}},
		{"overview_dark", uiapp.Preview{Snap: snapOn, Page: "overview", Feedback: okMsg, Tone: 1, Events: events, Dark: true}},
		{"overview_blocked", uiapp.Preview{Snap: snapBlocked, Page: "overview", Feedback: "已阻止启动：未检测到运行中的代理软件", Tone: 3, Events: events}},
		{"overview_local", uiapp.Preview{Snap: snapLocal, Page: "overview", Events: events}},
		{"overview_onboarding", uiapp.Preview{Snap: snapNew, Page: "overview"}},
		{"overview_onboarding_local", uiapp.Preview{Snap: snapNewLocal, Page: "overview"}},
		{"overview_onboarding_tested", uiapp.Preview{Snap: snapNew, Page: "overview", OnboardingLine: "cg1://example", UpstreamTest: &testOK}},
		{"overview_onboarding_fail_dark", uiapp.Preview{Snap: snapNew, Page: "overview", OnboardingLine: "cg1://example", UpstreamTest: &testFail, Dark: true}},
		{"overview_update", uiapp.Preview{Snap: snapUpdateAvail, Page: "overview", Events: events}},
		{"overview_update_ready", uiapp.Preview{Snap: snapUpdateReady, Page: "overview", Events: events}},
		{"overview_update_ready_dark", uiapp.Preview{Snap: snapUpdateReady, Page: "overview", Events: events, Dark: true}},
		{"quit_confirm", uiapp.Preview{Snap: snapOn, Page: "overview", Events: events, ConfirmQuitWithClaude: true, CutOff: "Claude 桌面端、终端里的 2 个 Claude、编辑器里的 1 个 Claude"}},
		{"quit_confirm_duet", uiapp.Preview{Snap: snapMac, Page: "overview", Events: events, ConfirmQuitWithClaude: true, DuetStopped: true}},
		{"quit_confirm_both_dark", uiapp.Preview{Snap: snapMac, Page: "overview", Events: events, ConfirmQuitWithClaude: true, CutOff: "Claude 桌面端、终端里的 2 个 Claude", DuetStopped: true, Dark: true}},
		{"update_confirm_dark", uiapp.Preview{Snap: snapUpdateReady, Page: "overview", Events: events, ConfirmRestartUpdate: true, CutOff: "终端里的 1 个 Claude", Dark: true}},
		{"network", uiapp.Preview{Snap: snapLocal, Page: "network", Events: events}},
		{"network_upstream", uiapp.Preview{Snap: snapOn, Page: "network", Feedback: "择优完成：主用 美西原生独享 · 预置加密节点（US · 原生住宅 · 96分 · 118ms） · 同国备用 美西备选 · 预置加密节点", Tone: 1, Events: events}},
		{"network_modal", uiapp.Preview{Snap: snapOn, Page: "network", OpenUpstreamModal: true, BundledUpstream: true, AdvancedOpen: true, Events: events, UpstreamTest: &testOK}},
		{"network_modal_direct_dark", uiapp.Preview{Snap: snapOn, Page: "network", OpenUpstreamModal: true, Events: events, UpstreamTest: &testDirect, Dark: true}},
		{"network_modal_fail", uiapp.Preview{Snap: snapOn, Page: "network", OpenUpstreamModal: true, Events: events, UpstreamTest: &testFail}},
		{"network_modal_hosting", uiapp.Preview{Snap: snapOn, Page: "network", OpenUpstreamModal: true, Events: events, UpstreamTest: &testHosting}},
		{"network_manual_dark", uiapp.Preview{Snap: snapOff, Page: "network", PortMode: 1, Dark: true}},
		{"profiles", uiapp.Preview{Snap: snapOn, Page: "profiles", Profiles: profiles, Feedback: "已保存分身「工作账号」", Tone: 1, Events: events}},
		{"profiles_modal", uiapp.Preview{Snap: snapOn, Page: "profiles", Profiles: profiles, OpenProfileModal: true, Events: events}},
		{"profiles_dark", uiapp.Preview{Snap: snapOn, Page: "profiles", Profiles: profiles, Dark: true, Events: events}},
		{"guard", uiapp.Preview{Snap: snapOn, Page: "guard", Events: events}},
		{"guard_windows_elevate", uiapp.Preview{Snap: snapElevate, Page: "guard", Events: events}},
		{"guard_duet_app", uiapp.Preview{Snap: snapDuet, Page: "guard", Events: events, Height: 860}},
		{"guard_duet_app_no_browser", uiapp.Preview{Snap: snapDuetNoBrowser, Page: "guard", Events: events, Height: 860}},
		{"guard_no_browser_dark", uiapp.Preview{Snap: snapNoBrowser, Page: "guard", Events: events, Dark: true}},
		{"diagnostics", uiapp.Preview{Snap: snapOn, Page: "diagnostics", Feedback: okMsg, Tone: 1, Test: test, Events: events, History: history}},
		{"diagnostics_dark", uiapp.Preview{Snap: snapOn, Page: "diagnostics", Test: test, Events: events, Dark: true}},
		{"diagnostics_unverified", uiapp.Preview{Snap: snapLocal, Page: "diagnostics", Test: unverified, Events: events,
			Feedback: "裸连阻断未验证 · " + unverified.DirectDetail, Tone: 2}},
		{"diagnostics_mac", uiapp.Preview{Snap: snapMac, Page: "diagnostics", Test: &macTest, Events: events, History: history}},
		{"diagnostics_events", uiapp.Preview{Snap: snapLocal, Page: "diagnostics", Events: events, GuardEvents: guardEvents}},
		{"diagnostics_events_none_dark", uiapp.Preview{Snap: snapLocal, Page: "diagnostics", Events: events[:1], EventKind: 1, Dark: true}},
		{"system", uiapp.Preview{Snap: snapOn, Page: "system"}},
		{"system_update", uiapp.Preview{Snap: snapUpdateAvail, Page: "system", Feedback: "发现新版本 v1.5.0（签名校验通过）", Tone: 1}},
		{"system_update_ready", uiapp.Preview{Snap: snapUpdateReady, Page: "system"}},
		{"system_update_ready_dark", uiapp.Preview{Snap: snapUpdateReady, Page: "system", Dark: true}},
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
