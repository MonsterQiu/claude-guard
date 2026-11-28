package uiapp

import (
	"context"
	"fmt"
	"image"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"
	_ "github.com/egoist/mygo/locales/zh-Hans"
	"github.com/egoist/mygo/ui"

	"claude-guard-desktop/internal/core"
	"claude-guard-desktop/internal/platform"
)

const (
	PanelWidth  = 416
	PanelHeight = 626
)

// DesktopUI manages the system tray icon, native context menu, and single-focus control window.
// When the control window is closed, it is destroyed so GPU/window buffers are freed completely while idle in tray.
type DesktopUI struct {
	ctrl       *platform.Controller
	win        *mygo.Window
	tray       *mygo.Tray
	quitting   bool
	startShown bool

	// UI-thread state
	snap             core.StatusSnapshot
	switchOn         bool
	portMode         int // 0 = 自动识别, 1 = 手动指定
	portInput        string
	tzMode           string
	busy             bool
	feedback         string
	feedbackLevel    int // 0 = neutral, 1 = success, 2 = danger
	confirmUninstall bool
}

func NewDesktopUI(ctrl *platform.Controller, showOnLaunch bool) *DesktopUI {
	cfg := core.LoadConfig()
	mode := 0
	if !cfg.AutoPort {
		mode = 1
	}
	return &DesktopUI{
		ctrl:       ctrl,
		startShown: showOnLaunch,
		switchOn:   cfg.Enabled,
		portMode:   mode,
		portInput:  strconv.Itoa(cfg.CustomPort),
		tzMode:     cfg.TimezoneMode,
	}
}

// RenderPreview generates an offscreen @2x Retina image of the control panel for visual verification.
func RenderPreview(snap core.StatusSnapshot, portMode int, feedback string, level int, dark bool) *image.RGBA {
	tzm := snap.TimezoneMode
	if tzm == "" {
		tzm = core.TimezoneAuto
	}
	d := &DesktopUI{
		snap:          snap,
		switchOn:      snap.Enabled,
		portMode:      portMode,
		portInput:     strconv.Itoa(snap.ProxyPort),
		tzMode:        tzm,
		feedback:      feedback,
		feedbackLevel: level,
	}
	view := d.View
	if dark {
		view = func(c *ui.Context) {
			c.SetTheme(ui.DarkTheme())
			d.View(c)
		}
	}
	return ui.Render(view, PanelWidth, PanelHeight, 2.0)
}

func (d *DesktopUI) Ready() {
	mygo.App.SetLocale("zh-Hans")

	var err error
	d.tray, err = mygo.NewTray(mygo.TrayOptions{
		Icon:           TrayIconPNG(d.switchOn),
		IconIsTemplate: runtime.GOOS == "darwin",
		ToolTip:        "Claude Guard — 防直连保护",
	})
	if err != nil {
		d.tray = nil
	}

	if d.tray != nil {
		if runtime.GOOS == "linux" {
			d.tray.SetMenu(d.buildTrayMenu())
		} else {
			d.tray.OnClick(d.ToggleWindow)
			d.tray.OnRightClick(func() {
				menu := d.buildTrayMenu()
				d.tray.SetMenu(menu)
				defer d.tray.SetMenu(nil)
				d.tray.PopUpMenu()
			})
		}
		mygo.App.OnWillQuit(func(*mygo.QuitEvent) {
			d.tray.Destroy()
		})
	}

	d.ctrl.SetOnUpdate(func(snap core.StatusSnapshot) {
		d.dispatchUI(func() {
			d.applySnapshot(snap)
		})
	})

	// Initial background status sync
	go func() {
		snap := d.ctrl.Init(context.Background())
		d.dispatchUI(func() {
			d.applySnapshot(snap)
		})
	}()

	if d.startShown || d.tray == nil {
		d.ShowWindow()
	}
}

func (d *DesktopUI) dispatchUI(fn func()) {
	if d.win != nil && !d.win.IsDestroyed() {
		d.win.Update(fn)
		return
	}
	// When no window is open, still update cached snapshot and tray icon safely
	fn()
}

func (d *DesktopUI) ensureWindow() *mygo.Window {
	if d.win != nil && !d.win.IsDestroyed() {
		return d.win
	}
	opts := mygo.WindowOptions{
		Title:             "Claude Guard",
		Width:             PanelWidth,
		Height:            PanelHeight,
		Hidden:            true,
		DisableResize:     true,
		DisableMaximize:   true,
		DisableFullScreen: true,
		Content:           ui.View(d.View),
	}
	if runtime.GOOS == "darwin" {
		// Unified, full-height content as modern macOS utilities: the view draws its
		// own title row beside the traffic lights (see titleBar).
		opts.TitleBarStyle = mygo.TitleBarHidden
		opts.TrafficLightPosition = &mygo.Point{X: 16, Y: 16}
	}
	win := mygo.NewWindow(opts)
	_ = win.SetIcon(AppIconPNG(256))
	win.OnClosed(func() {
		d.win = nil
		go func() {
			time.Sleep(150 * time.Millisecond)
			runtime.GC()
			debug.FreeOSMemory()
		}()
	})
	d.win = win
	return win
}

func (d *DesktopUI) closeWindowToTray() {
	if d.win == nil || d.win.IsDestroyed() {
		return
	}
	if d.tray == nil {
		d.win.Hide()
		return
	}
	d.win.Close()
}

func (d *DesktopUI) applySnapshot(snap core.StatusSnapshot) {
	d.snap = snap
	d.switchOn = snap.Enabled
	if snap.AutoPort {
		d.portMode = 0
	} else {
		d.portMode = 1
	}
	if snap.ProxyPort > 0 && d.portMode == 0 {
		d.portInput = strconv.Itoa(snap.ProxyPort)
	}
	if snap.TimezoneMode != "" {
		d.tzMode = snap.TimezoneMode
	}
	if d.tray != nil {
		d.tray.SetIcon(TrayIconPNG(snap.Enabled), runtime.GOOS == "darwin")
		d.tray.SetToolTip(d.trayStatusLine())
	}
}

func (d *DesktopUI) trayStatusLine() string {
	if !d.snap.Enabled {
		return "Claude Guard：未启用保护"
	}
	if !d.snap.ProxyPortOpen {
		return "Claude Guard：已开启（未检测到代理，已阻断联网）"
	}
	if d.snap.ExitReachable {
		return fmt.Sprintf("Claude Guard：保护中 · %s (%s)", d.snap.ExitCountryName, d.snap.ExitIPMasked)
	}
	return "Claude Guard：已开启 · " + d.snap.StatusNote
}

func (d *DesktopUI) buildTrayMenu() *mygo.Menu {
	toggleLabel := "开启防直连保护"
	if d.snap.Enabled {
		toggleLabel = "关闭防直连保护"
	}
	var tzItems []*mygo.MenuItem
	for _, opt := range core.TimezoneOptions {
		val := opt.Value
		tzItems = append(tzItems, &mygo.MenuItem{
			Label:   opt.Label,
			Type:    mygo.MenuItemRadio,
			Checked: d.tzMode == val || (d.tzMode == "" && val == core.TimezoneAuto),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerTimezoneChange(val)
			},
		})
	}

	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: d.trayStatusLine(), Disabled: true},
		mygo.Separator(),
		{Label: toggleLabel, Click: func(*mygo.MenuItem, *mygo.Window) {
			d.triggerToggle(!d.snap.Enabled)
		}},
		{Label: "虚拟时区", Submenu: tzItems},
		{Label: "安全打开 Claude", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.triggerOpenClaude()
		}},
		{Label: "运行防漏自检", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.ShowWindow()
			d.triggerSelfTest()
		}},
		{Label: "打开控制面板", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.ShowWindow()
		}},
		mygo.Separator(),
		{Label: "退出 Claude Guard", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.quitting = true
			mygo.App.Quit()
		}},
	})
}

func (d *DesktopUI) ShowWindow() {
	win := d.ensureWindow()
	if !win.IsVisible() {
		win.Center()
	}
	win.Show()
	mygo.App.Focus()
}

func (d *DesktopUI) ToggleWindow() {
	if d.win != nil && !d.win.IsDestroyed() && d.win.IsVisible() && d.win.IsFocused() {
		d.closeWindowToTray()
	} else {
		d.ShowWindow()
	}
}

func (d *DesktopUI) MarkQuitting() {
	d.quitting = true
}

// View renders the Apple-style single-focus utility panel: a hero card with the
// master switch, inset-grouped settings lists, a feedback banner and capsule actions.
func (d *DesktopUI) View(c *ui.Context) {
	base := *c.Theme()
	p := applePalette(base.Dark)
	t := p.theme(base)
	c.SetTheme(&t)
	c.Root().Background(p.canvas)

	if c.Shortcut(ui.Cmd, ui.KeyW) || c.Shortcut(0, ui.KeyEscape) {
		d.closeWindowToTray()
	}
	c.OnShortcut(ui.Cmd, ui.KeyQ, func() {
		d.quitting = true
		mygo.App.Quit()
	})

	if choice := ui.AlertDialog(c, &d.confirmUninstall,
		"还原并清除保护配置？",
		"将关闭防直连保护、移除终端 claude 环境变量垫片并清空本地设置，恢复电脑初始状态。",
		"取消", "确认还原",
	); choice == 1 {
		d.triggerUninstall()
	}

	ui.Column(c).Fill().Children(func() {
		d.titleBar(c, p)

		ui.Column(c).Grow(1).Padding(2, 16, 12, 16).Children(func() {
			d.heroCard(c, p)

			sectionHeader(c, p, "代理通道")
			d.proxyGroup(c, p)

			sectionHeader(c, p, "网络环境")
			groupCard(c, p).Children(func() {
				exitTint := p.blue
				if d.snap.ExitRestricted {
					exitTint = p.red
				}
				d.infoRow(c, p, "exit", GlobeSVG, exitTint, "出口地区", d.exitDisplayText(), d.snap.ExitRestricted)
				rowSeparator(c, p, rowInset)
				d.timezoneRow(c, p)
				rowSeparator(c, p, rowInset)
				d.infoRow(c, p, "tun", NetworkSVG, p.indigo, "虚拟网卡", d.tunDisplayText(), false)
				rowSeparator(c, p, rowInset)
				d.infoRow(c, p, "cli", TerminalSVG, p.gray, "终端 CLI", d.cliDisplayText(), false)
			})

			if d.feedback != "" {
				d.feedbackBanner(c, p)
			}

			// Flexible spacer keeps the action bar & footer pinned to the bottom.
			ui.Spacer(c)

			ui.Row(c).Gap(8).Padding(14, 0, 0, 0).Children(func() {
				if capsuleButton(c, p, buttonPlain, RefreshSVG, "刷新状态", d.busy).Clicked() {
					d.triggerRefresh()
				}
				if capsuleButton(c, p, buttonPlain, PulseSVG, "防漏自检", d.busy).Clicked() {
					d.triggerSelfTest()
				}
				if capsuleButton(c, p, buttonPrimary, LaunchSVG, "安全打开 Claude", d.busy).Grow(1).Clicked() {
					d.triggerOpenClaude()
				}
			})

			ui.Row(c).AlignItems(ui.Center).Gap(4).Padding(12, 0, 0, 0).Children(func() {
				if textLink(c, "还原并卸载", p.secondary, p.redText) {
					d.confirmUninstall = true
				}
				ui.Spacer(c)
				if d.snap.UpdatedAt != "" {
					ui.Text(c, "更新于 "+d.snap.UpdatedAt).FontSize(11.5).TextColor(p.tertiary).SingleLine()
				}
				ui.Spacer(c)
				if textLink(c, "退出", p.secondary, p.label) {
					d.quitting = true
					mygo.App.Quit()
				}
			})
		})
	})
}

// rowInset aligns row separators with the labels, past the icon tiles.
const rowInset = 14 + 26 + 11

// titleBar draws the unified title bar. On macOS the window's own title bar is
// hidden and this row sits beside the traffic lights and drags the window.
func (d *DesktopUI) titleBar(c *ui.Context, p palette) {
	bar := c.TitleBar()
	height := bar.Height
	if height < 40 {
		height = 40
	}
	left := float32(18)
	if bar.Left > 0 {
		left = bar.Left + 12
	}
	ui.Row(c).Height(height).Padding(0, 18+bar.Right, 0, left).AlignItems(ui.Center).Gap(8).DragWindow().Children(func() {
		ui.Text(c, "Claude Guard").FontSize(13).FontWeight(semibold).TextColor(p.label).SingleLine()
		ui.Spacer(c)
		d.statusCapsule(c, p)
	})
}

// statusCapsule is a tinted pill with a status dot, as iOS status badges.
func (d *DesktopUI) statusCapsule(c *ui.Context, p palette) {
	tn, text := d.statusTone()
	base, fg := p.tint(tn)
	pill := ui.Row(c).Key("status-pill").AlignItems(ui.Center).Gap(6).Padding(3, 10, 3, 8).Radius(999)
	bg := pill.AnimateColor("bg", base.Alpha(0.14), colorEase)
	pill.Background(bg).Children(func() {
		dot := ui.Box(c).Size(6, 6).Radius(3)
		dot.Background(dot.AnimateColor("dot", base, colorEase))
		ui.Text(c, text).FontSize(11.5).FontWeight(500).TextColor(fg).SingleLine()
	})
}

// heroCard is the System Settings–style header: a large lit icon tile, title,
// state description and the master switch.
func (d *DesktopUI) heroCard(c *ui.Context, p palette) {
	tn, _ := d.statusTone()
	base, _ := p.tint(tn)
	icon := ShieldOffSVG
	switch tn {
	case toneGood:
		icon = ShieldSVG
	case toneWarn, toneBad:
		icon = ShieldAlertSVG
	}

	groupCard(c, p).Padding(14, 14, 14, 14).Children(func() {
		ui.Row(c).AlignItems(ui.Center).Gap(12).Children(func() {
			iconTile(c, "hero-tile", icon, base, 48, 12, 27)
			ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
				ui.Text(c, "防直连保护").FontSize(15).FontWeight(semibold).TextColor(p.label).SingleLine()
				ui.Text(c, d.primarySubtitle()).FontSize(12).LineHeight(1.35).TextColor(d.subtitleColor(p)).MaxLines(2)
			})
			if appleSwitch(c, p, &d.switchOn, "防直连保护", d.busy).Changed() {
				d.triggerToggle(d.switchOn)
			}
		})
	})
}

// proxyGroup holds the port-detection mode and the live proxy channel.
func (d *DesktopUI) proxyGroup(c *ui.Context, p palette) {
	groupCard(c, p).Children(func() {
		settingsRow(c, "port-mode", PlugSVG, p.blue, "端口识别", p, func() {
			if appleSegmented(c, p, &d.portMode, "端口识别方式", "自动识别", "手动指定") {
				if d.portMode == 0 {
					d.triggerPortSave(0, true)
				}
			}
		})
		rowSeparator(c, p, rowInset)

		if d.portMode == 1 {
			settingsRow(c, "channel", LinkSVG, p.teal, "本地端口", p, func() {
				ui.Text(c, "127.0.0.1 :").FontSize(12.5).TextColor(p.secondary).SingleLine()
				field := ui.TextInput(c, &d.portInput).Width(78).FontSize(12.5).Padding(4, 10).Radius(7).
					Background(p.fill).Border(1, p.fill).Placeholder("7890").Label("本地代理端口")
				apply := ui.ButtonBase(c).Label("应用").Padding(4, 12).Radius(999).Disabled(d.busy).Cursor(ui.CursorPointer)
				applyBg := p.blue.Alpha(0.12)
				if apply.Pressed() {
					applyBg = p.blue.Alpha(0.24)
				} else if apply.Hovered() {
					applyBg = p.blue.Alpha(0.18)
				}
				apply.Background(applyBg).Children(func() {
					ui.Text(c, "应用").FontSize(12.5).FontWeight(semibold).TextColor(p.blue).SingleLine()
				})
				if apply.Clicked() || field.Submitted() {
					if port, err := strconv.Atoi(strings.TrimSpace(d.portInput)); err == nil && port > 0 && port <= 65535 {
						d.triggerPortSave(port, false)
					} else {
						d.feedback = "端口号需在 1 ~ 65535 之间"
						d.feedbackLevel = 2
					}
				}
			})
		} else {
			portLabel := "未检测到监听端口"
			if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
				portLabel = fmt.Sprintf("127.0.0.1:%d · 正常监听", d.snap.ProxyPort)
			}
			warn := !d.snap.ProxyPortOpen && d.snap.Enabled
			tint := p.teal
			if warn {
				tint = p.red
			}
			d.infoRow(c, p, "channel", LinkSVG, tint, "当前通道", portLabel, warn)
		}
	})
}

// settingsRow lays out a grouped-list row: icon tile, label and trailing content.
func settingsRow(c *ui.Context, key string, icon *ui.SVG, tint ui.Color, label string, p palette, trailing func()) {
	ui.Row(c).MinHeight(44).Padding(7, 14).AlignItems(ui.Center).Gap(11).Children(func() {
		iconTile(c, key, icon, tint, 26, 7, 15)
		ui.Text(c, label).FontSize(13).TextColor(p.label).SingleLine().Shrink(0)
		ui.Spacer(c)
		trailing()
	})
}

// infoRow is a read-only row whose value sits right-aligned in secondary text.
func (d *DesktopUI) infoRow(c *ui.Context, p palette, key string, icon *ui.SVG, tint ui.Color, label, value string, warn bool) {
	valCol := p.secondary
	if warn {
		valCol = p.redText
	}
	settingsRow(c, key, icon, tint, label, p, func() {
		ui.Text(c, value).FontSize(12.5).TextColor(valCol).SingleLine().Shrink(1).TextAlign(ui.End)
	})
}

// timezoneRow renders an Apple System Settings–style pop-up selector for process timezone.
func (d *DesktopUI) timezoneRow(c *ui.Context, p palette) {
	settingsRow(c, "tz", ClockSVG, p.purple, "虚拟时区", p, func() {
		btn := ui.ButtonBase(c).Label("选择虚拟时区").Padding(4, 10, 4, 11).Gap(5).Radius(7).
			AlignItems(ui.Center).Disabled(d.busy).Cursor(ui.CursorPointer)
		bg := p.fill
		if !d.busy {
			if btn.Pressed() {
				bg = p.elevatedLo
			} else if btn.Hovered() {
				bg = p.elevatedHi
			}
		}
		btn.Background(bg).Children(func() {
			ui.Text(c, d.timezoneSummaryText()).FontSize(12).TextColor(p.label).SingleLine()
			ui.Icon(c, UpDownSVG).FontSize(12).TextColor(p.secondary)
		})
		if btn.Clicked() {
			d.popTimezoneMenu()
		}
	})
}

func (d *DesktopUI) timezoneSummaryText() string {
	mode := d.tzMode
	if mode == "" {
		mode = core.TimezoneAuto
	}
	if mode == core.TimezoneAuto {
		if d.snap.EffectiveTimezone != "" {
			return "自动 · " + d.snap.EffectiveTimezone
		}
		return "自动跟随节点"
	}
	if mode == core.TimezoneSystem {
		return "保持系统默认"
	}
	return core.TimezoneOptionLabel(mode)
}

func (d *DesktopUI) popTimezoneMenu() {
	if d.win == nil || d.win.IsDestroyed() {
		return
	}
	var items []*mygo.MenuItem
	for _, opt := range core.TimezoneOptions {
		val := opt.Value
		sub := ""
		if val == core.TimezoneAuto && d.snap.EffectiveTimezone != "" {
			sub = "当前匹配: " + d.snap.EffectiveTimezone
		} else if val != core.TimezoneAuto && val != core.TimezoneSystem {
			sub = val
		}
		items = append(items, &mygo.MenuItem{
			Label:    opt.Label,
			Subtitle: sub,
			Type:     mygo.MenuItemRadio,
			Checked:  d.tzMode == val || (d.tzMode == "" && val == core.TimezoneAuto),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerTimezoneChange(val)
			},
		})
	}
	mygo.NewMenu(items).Popup(d.win)
}

// feedbackBanner shows the latest action result with a status glyph or spinner.
func (d *DesktopUI) feedbackBanner(c *ui.Context, p palette) {
	tn := toneNeutral
	icon := InfoSVG
	switch d.feedbackLevel {
	case 1:
		tn, icon = toneGood, CheckSVG
	case 2:
		tn, icon = toneBad, WarnSVG
	}
	base, fg := p.tint(tn)
	bg := base.Alpha(0.12)
	if tn == toneNeutral {
		bg, fg = p.card, p.secondary
	}
	text := strings.TrimSpace(strings.TrimPrefix(d.feedback, "✓"))

	banner := ui.Row(c).Key("feedback").AlignItems(ui.Center).Gap(8).Padding(9, 12).Radius(10).Margin(12, 0, 0, 0)
	banner.Background(banner.AnimateColor("bg", bg, colorEase))
	if tn == toneNeutral {
		banner.Border(0.5, p.cardEdge)
	}
	if len([]rune(text)) > 40 {
		banner.Tooltip(text)
	}
	banner.Children(func() {
		if d.busy {
			ui.Spinner(c).TextColor(p.secondary).Size(14, 14)
		} else {
			ui.Icon(c, icon).FontSize(15).TextColor(fg)
		}
		ui.Text(c, text).FontSize(12).FontWeight(500).LineHeight(1.35).TextColor(fg).Grow(1).Shrink(1).MaxLines(2)
	})
}

// statusTone summarizes protection state for the hero tile and status capsule.
func (d *DesktopUI) statusTone() (tone, string) {
	if !d.snap.Enabled {
		return toneNeutral, "未启用"
	}
	if d.snap.ClaudeAppFrozen {
		return toneBad, "急停保护中"
	}
	if !d.snap.ProxyPortOpen || !d.snap.ExitReachable || d.snap.ExitRestricted {
		return toneWarn, "已阻断风险连接"
	}
	return toneGood, "防直连已生效"
}

func (d *DesktopUI) primarySubtitle() string {
	if !d.snap.Enabled {
		return "已关闭 · Claude 终端与桌面端按默认直通"
	}
	if !d.snap.ProxyPortOpen {
		return "代理未运行 · 已自动阻断 Claude 联网防泄漏"
	}
	if d.snap.ExitRestricted {
		return fmt.Sprintf("受限出口（%s）· 已阻止启动 Claude", d.snap.ExitCountryName)
	}
	if d.snap.ExitReachable {
		return "代理断开即自动阻断，杜绝回退宽带直连"
	}
	return d.snap.StatusNote
}

func (d *DesktopUI) subtitleColor(p palette) ui.Color {
	if d.snap.Enabled && (!d.snap.ProxyPortOpen || d.snap.ExitRestricted) {
		return p.orangeText
	}
	return p.secondary
}

func (d *DesktopUI) exitDisplayText() string {
	if !d.snap.ProxyPortOpen {
		return "代理未开启"
	}
	if !d.snap.ExitReachable {
		return "不可达"
	}
	return fmt.Sprintf("%s · %s", d.snap.ExitCountryName, d.snap.ExitIPMasked)
}

func (d *DesktopUI) tunDisplayText() string {
	if d.snap.TunActive && d.snap.TunInterface != "" {
		return d.snap.TunInterface + " · 已接管默认路由"
	}
	if d.snap.ProxyPortOpen {
		return "仅本地代理端口"
	}
	return "未激活"
}

func (d *DesktopUI) cliDisplayText() string {
	if d.snap.ClaudeCLIPath == "" {
		return "未检测到 claude 命令"
	}
	if d.snap.Enabled {
		return "已挂载防直连沙盒"
	}
	return "已安装 · 当前直通"
}

// Async UI triggers

func (d *DesktopUI) triggerToggle(enable bool) {
	d.busy = true
	d.feedback = "正在切换保护状态…"
	d.feedbackLevel = 0
	customPort, _ := strconv.Atoi(strings.TrimSpace(d.portInput))
	auto := d.portMode == 0

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		var snap core.StatusSnapshot
		var err error
		if enable {
			snap, err = d.ctrl.Enable(ctx, customPort, auto)
		} else {
			snap, err = d.ctrl.Disable(ctx)
		}
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.feedback = "操作失败：" + err.Error()
				d.feedbackLevel = 2
			} else if enable {
				d.feedback = "已开启防直连保护，所有终端即刻生效"
				d.feedbackLevel = 1
			} else {
				d.feedback = "已关闭防直连保护，恢复默认直通"
				d.feedbackLevel = 0
			}
		})
	}()
}

func (d *DesktopUI) triggerPortSave(port int, auto bool) {
	d.busy = true
	d.feedback = "正在检测代理通道…"
	d.feedbackLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdatePortPreference(ctx, port, auto)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.feedback = "保存失败：" + err.Error()
				d.feedbackLevel = 2
			} else if auto {
				d.feedback = fmt.Sprintf("已切换为自动识别端口 (127.0.0.1:%d)", snap.ProxyPort)
				d.feedbackLevel = 1
			} else {
				d.feedback = fmt.Sprintf("已锁定本地端口 127.0.0.1:%d", port)
				d.feedbackLevel = 1
			}
		})
	}()
}

func (d *DesktopUI) triggerTimezoneChange(mode string) {
	d.tzMode = mode
	d.busy = true
	d.feedback = "正在更新虚拟时区设置…"
	d.feedbackLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdateTimezoneMode(ctx, mode)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.feedback = "时区保存失败：" + err.Error()
				d.feedbackLevel = 2
			} else if mode == core.TimezoneSystem {
				d.feedback = "已切换为保持电脑系统默认时区"
				d.feedbackLevel = 0
			} else if mode == core.TimezoneAuto {
				d.feedback = fmt.Sprintf("已开启自动匹配节点时区 → %s", snap.EffectiveTimezone)
				d.feedbackLevel = 1
			} else {
				d.feedback = fmt.Sprintf("已固定 Claude 运行时区 → %s", snap.EffectiveTimezone)
				d.feedbackLevel = 1
			}
		})
	}()
}

func (d *DesktopUI) triggerRefresh() {
	d.busy = true
	d.feedback = "正在刷新网络与出口状态…"
	d.feedbackLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap := d.ctrl.RefreshStatus(ctx)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			d.feedback = "状态已更新"
			d.feedbackLevel = 0
		})
	}()
}

func (d *DesktopUI) triggerSelfTest() {
	d.busy = true
	d.feedback = "正在执行防直连自检（不访问 Anthropic）…"
	d.feedbackLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		res := d.ctrl.RunSelfTest(ctx)
		d.dispatchUI(func() {
			d.busy = false
			if !res.DirectLeakBlocked {
				d.feedback = "自检未通过：" + res.DirectDetail
				d.feedbackLevel = 2
			} else if res.ProxyPassOK {
				d.feedback = fmt.Sprintf("✓ 裸连已阻断 · %s", res.ProxyDetail)
				d.feedbackLevel = 1
			} else {
				d.feedback = fmt.Sprintf("裸连已阻断 · %s", res.ProxyDetail)
				if res.ExitRestricted {
					d.feedbackLevel = 2
				} else {
					d.feedbackLevel = 0
				}
			}
		})
	}()
}

func (d *DesktopUI) triggerOpenClaude() {
	d.busy = true
	d.feedback = "正在核验代理出口并启动 Claude…"
	d.feedbackLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		err := d.ctrl.OpenClaudeDesktop(ctx)
		d.dispatchUI(func() {
			d.busy = false
			if err != nil {
				d.feedback = "已阻止启动：" + err.Error()
				d.feedbackLevel = 2
			} else {
				d.feedback = "已按防直连参数安全启动 Claude 桌面客户端"
				d.feedbackLevel = 1
			}
		})
	}()
}

func (d *DesktopUI) triggerUninstall() {
	d.busy = true
	go func() {
		_ = d.ctrl.UninstallAll()
		snap := d.ctrl.RefreshStatus(context.Background())
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			d.feedback = "已还原全部终端配置并清除本地数据"
			d.feedbackLevel = 0
		})
	}()
}
