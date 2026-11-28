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
	PanelWidth  = 800
	PanelHeight = 640

	minPanelWidth  = 720
	minPanelHeight = 520

	sidebarWidth = 212
	maxEvents    = 60
)

// Pages of the control window.
const (
	pageOverview = "overview"
	pageNetwork  = "network"
	pageGuard    = "guard"
	pageDiag     = "diagnostics"
	pageSystem   = "system"
)

type navEntry struct {
	id, title, desc string
	icon            *ui.SVG
}

type navGroup struct {
	title string
	items []navEntry
}

var navGroups = []navGroup{
	{"MONITOR", []navEntry{
		{pageOverview, "概览", "实时防护状态与网络环境总览", NavOverviewSVG},
		{pageNetwork, "网络", "本地代理端口、出口节点与虚拟网卡", NavNetworkSVG},
	}},
	{"DEFENSE", []navEntry{
		{pageGuard, "防护", "终端 CLI 与桌面端的防直连接管", NavGuardSVG},
		{pageDiag, "诊断", "防漏自检与运行事件日志", NavDiagSVG},
	}},
	{"SYSTEM", []navEntry{
		{pageSystem, "系统", "版本信息、受限地区与维护操作", NavSystemSVG},
	}},
}

// navOrder lists pages in sidebar order, for the ⌘1…⌘5 shortcuts.
var navOrder = func() []navEntry {
	var all []navEntry
	for _, g := range navGroups {
		all = append(all, g.items...)
	}
	return all
}()

// logEvent is one line of the activity log.
type logEvent struct {
	at   string
	tone tone
	text string
}

// DesktopUI manages the system tray icon, native context menu, and the control window.
// When the control window is closed, it is destroyed so GPU/window buffers are freed completely while idle in tray.
type DesktopUI struct {
	ctrl       *platform.Controller
	win        *mygo.Window
	tray       *mygo.Tray
	quitting   bool
	startShown bool

	// UI-thread state
	page             string
	snap             core.StatusSnapshot
	hasSnap          bool
	snapAt           time.Time
	cfg              core.Config
	switchOn         bool
	portMode         int // 0 = 自动识别, 1 = 手动指定
	portInput        string
	busy             bool
	testing          bool
	feedback         string
	feedbackTone     tone
	events           []logEvent
	lastTest         *core.SelfTestResult
	lastTestAt       string
	lastTestDuration time.Duration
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
		page:       pageOverview,
		cfg:        cfg,
		switchOn:   cfg.Enabled,
		portMode:   mode,
		portInput:  strconv.Itoa(cfg.CustomPort),
		events:     loadEventLog(),
	}
}

// Preview describes one offscreen rendering of the control window.
type Preview struct {
	Snap     core.StatusSnapshot
	Page     string
	PortMode int
	Feedback string
	Tone     int // 0 = neutral, 1 = success, 2 = warning, 3 = danger
	Dark     bool
	Test     *core.SelfTestResult
	Events   [][3]string // time, tone ("ok"/"warn"/"err"/""), text
}

// RenderPreview generates an offscreen @2x Retina image of the control window for visual verification.
func RenderPreview(pv Preview) *image.RGBA {
	d := &DesktopUI{
		page:         pv.Page,
		snap:         pv.Snap,
		hasSnap:      true,
		cfg:          core.DefaultConfig(),
		switchOn:     pv.Snap.Enabled,
		portMode:     pv.PortMode,
		portInput:    strconv.Itoa(pv.Snap.ProxyPort),
		feedback:     pv.Feedback,
		feedbackTone: tone(pv.Tone),
		lastTest:     pv.Test,
	}
	if d.page == "" {
		d.page = pageOverview
	}
	if pv.Test != nil {
		d.lastTestAt, d.lastTestDuration = pv.Snap.UpdatedAt, 1240*time.Millisecond
	}
	for _, e := range pv.Events {
		tn := map[string]tone{"ok": toneGood, "warn": toneWarn, "err": toneBad}[e[1]]
		d.events = append(d.events, logEvent{at: e[0], tone: tn, text: e[2]})
	}
	view := d.View
	if pv.Dark {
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

// dispatchUI runs fn on the main thread, which owns all UI state, and redraws
// the window if one is open. Background goroutines must never touch d directly.
func (d *DesktopUI) dispatchUI(fn func()) {
	mygo.App.WhenReady(func() {
		if d.win != nil && !d.win.IsDestroyed() {
			d.win.Update(fn)
			return
		}
		fn()
	})
}

func (d *DesktopUI) ensureWindow() *mygo.Window {
	if d.win != nil && !d.win.IsDestroyed() {
		return d.win
	}
	width, height := PanelWidth, PanelHeight
	if wa := mygo.Screen.PrimaryDisplay().WorkArea; wa.Width > 0 && wa.Height > 0 {
		// Leave room for the title bar and the window's shadow on small screens.
		width = max(min(width, wa.Width-48), minPanelWidth)
		height = max(min(height, wa.Height-64), minPanelHeight)
	}
	opts := mygo.WindowOptions{
		Title:             "Claude Guard",
		Width:             width,
		Height:            height,
		MinWidth:          minPanelWidth,
		MinHeight:         minPanelHeight,
		Hidden:            true,
		DisableFullScreen: true,
		Content:           ui.View(d.View),
	}
	if runtime.GOOS == "darwin" {
		// Unified, full-height content: the traffic lights float over the sidebar,
		// which with the page header drags the window.
		opts.TitleBarStyle = mygo.TitleBarHidden
		opts.TrafficLightPosition = &mygo.Point{X: 18, Y: 18}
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
	prev, had := d.snap, d.hasSnap
	d.snap, d.hasSnap, d.snapAt = snap, true, time.Now()
	d.cfg = core.LoadConfig()
	d.switchOn = snap.Enabled
	if snap.AutoPort {
		d.portMode = 0
	} else {
		d.portMode = 1
	}
	if snap.ProxyPort > 0 && d.portMode == 0 {
		d.portInput = strconv.Itoa(snap.ProxyPort)
	}

	// Log watchdog transitions the user did not trigger themselves.
	if had {
		switch {
		case !prev.ClaudeAppFrozen && snap.ClaudeAppFrozen:
			d.logEvent(toneBad, "检测到代理断开，已急停冻结 Claude 桌面端")
		case prev.ClaudeAppFrozen && !snap.ClaudeAppFrozen:
			d.logEvent(toneGood, "代理已恢复，Claude 桌面端已自动唤醒")
		}
		if snap.Enabled && prev.Enabled {
			switch {
			case prev.ProxyPortOpen && !snap.ProxyPortOpen:
				d.logEvent(toneWarn, "本地代理端口已断开，已阻断 Claude 联网")
			case !prev.ProxyPortOpen && snap.ProxyPortOpen:
				d.logEvent(toneGood, fmt.Sprintf("本地代理端口已恢复监听 (127.0.0.1:%d)", snap.ProxyPort))
			}
		}
	}

	if d.tray != nil {
		d.tray.SetIcon(TrayIconPNG(snap.Enabled), runtime.GOOS == "darwin")
		d.tray.SetToolTip(d.trayStatusLine())
	}
}

// progress shows an in-flight message in the status bar without logging it.
func (d *DesktopUI) progress(text string) {
	d.feedback, d.feedbackTone = text, toneNeutral
}

// report shows an action's outcome in the status bar and appends it to the log.
// When the window is not on screen (an action from the tray), it also posts a
// system notification, as nothing else would show the outcome.
func (d *DesktopUI) report(tn tone, text string) {
	d.feedback, d.feedbackTone = text, tn
	d.logEvent(tn, text)
	if d.win == nil || d.win.IsDestroyed() || !d.win.IsVisible() {
		title := map[tone]string{toneGood: "Claude Guard ✓", toneWarn: "Claude Guard · 注意", toneBad: "Claude Guard · 已拦截"}[tn]
		if title == "" {
			title = "Claude Guard"
		}
		if mygo.NotificationsSupported() {
			_ = mygo.NewNotification(mygo.NotificationOptions{Title: title, Body: text}).Show()
		}
	}
}

func (d *DesktopUI) logEvent(tn tone, text string) {
	now := time.Now()
	d.events = append(d.events, logEvent{at: now.Format("15:04:05"), tone: tn, text: text})
	if len(d.events) > maxEvents {
		d.events = d.events[len(d.events)-maxEvents:]
	}
	appendEventLog(now, tn, text)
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
	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: d.trayStatusLine(), Disabled: true},
		mygo.Separator(),
		{Label: toggleLabel, Click: func(*mygo.MenuItem, *mygo.Window) {
			d.triggerToggle(!d.snap.Enabled)
		}},
		{Label: "安全打开 Claude", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.triggerOpenClaude()
		}},
		{Label: "运行防漏自检", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.page = pageDiag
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
	// The panel may have been closed for a while: don't show stale facts.
	if d.hasSnap && !d.busy && time.Since(d.snapAt) > 30*time.Second {
		d.triggerRefresh()
	}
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

// View renders the control window: a sidebar of grouped pages, the current
// page under its header, and a status bar along the bottom.
func (d *DesktopUI) View(c *ui.Context) {
	base := *c.Theme()
	p := newPalette(base.Dark)
	t := p.theme(base)
	c.SetTheme(&t)
	c.Root().Background(p.window)

	if c.Shortcut(ui.Cmd, ui.KeyW) || c.Shortcut(0, ui.KeyEscape) {
		d.closeWindowToTray()
	}
	c.OnShortcut(ui.Cmd, ui.KeyQ, func() {
		d.quitting = true
		mygo.App.Quit()
	})
	for i, e := range navOrder {
		if c.Shortcut(ui.Cmd, ui.Key1+ui.Key(i)) {
			d.page = e.id
		}
	}
	if c.Shortcut(ui.Cmd, ui.KeyR) && !d.busy {
		d.triggerRefresh()
	}

	if choice := ui.AlertDialog(c, &d.confirmUninstall,
		"还原并清除保护配置？",
		"将关闭防直连保护、移除终端 claude 环境变量垫片并清空本地设置，恢复电脑初始状态。",
		"取消", "确认还原",
	); choice == 1 {
		d.triggerUninstall()
	}

	ui.Column(c).Fill().Children(func() {
		ui.Row(c).Grow(1).AlignItems(ui.Stretch).Children(func() {
			d.sidebar(c, p)
			ui.Column(c).Grow(1).Shrink(1).Children(func() {
				d.pageHeader(c, p)
				ui.Scroll(c.Key("scroll-"+d.page)).Grow(1).Padding(2, 24, 22, 24).Gap(14).Children(func() {
					switch d.page {
					case pageNetwork:
						d.networkPage(c, p)
					case pageGuard:
						d.guardPage(c, p)
					case pageDiag:
						d.diagnosticsPage(c, p)
					case pageSystem:
						d.systemPage(c, p)
					default:
						d.overviewPage(c, p)
					}
				})
			})
		})
		d.statusBar(c, p)
	})
}

func (d *DesktopUI) currentEntry() navEntry {
	for _, e := range navOrder {
		if e.id == d.page {
			return e
		}
	}
	return navOrder[0]
}

// modKey is the shortcut modifier as the platform writes it.
func modKey() string {
	if runtime.GOOS == "darwin" {
		return "⌘"
	}
	return "Ctrl+"
}

// shortcutLabel renders ⌘N on macOS and Ctrl+N elsewhere.
func shortcutLabel(n int) string {
	return fmt.Sprintf("%s%d", modKey(), n)
}

// sidebar draws the brand, the grouped navigation and the live status widget.
func (d *DesktopUI) sidebar(c *ui.Context, p palette) {
	bar := c.TitleBar()
	top := float32(18)
	if bar.Bottom > 0 {
		top = bar.Bottom + 16
	}
	sb := ui.Column(c).Width(sidebarWidth).Shrink(0).Background(p.sidebar).
		BorderWidth(0, 1, 0, 0).BorderColor(p.edge).Padding(top, 10, 12, 10)
	if bar.Height > 0 {
		sb.DragWindow()
	}
	sb.Children(func() {
		// Brand
		ui.Row(c).Gap(10).Padding(0, 6, 6, 6).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(30, 30).Radius(8).Shrink(0).Center().
				Gradient(p.accent, p.neon, 135).Shadow(0, 3, 10, 0, p.accent.Alpha(0.35)).Children(func() {
				ui.Icon(c, PromptSVG).FontSize(16).TextColor(ui.RGB(255, 255, 255))
			})
			ui.Column(c).Gap(1).Children(func() {
				ui.Text(c, "Claude Guard").FontSize(13.5).FontWeight(semibold).TextColor(p.label).SingleLine()
				mono(c, "v"+core.Version+" · "+runtime.GOOS, 10.5, p.tertiary)
			})
		})

		n := 0
		for _, g := range navGroups {
			eyebrow(c, g.title, p.tertiary).Padding(16, 8, 6, 8)
			for _, e := range g.items {
				n++
				d.navItem(c, p, e, n)
			}
		}

		ui.Spacer(c)
		d.sidebarStatus(c, p)
	})
}

// navItem is one sidebar entry: glyph, title, alert dot and shortcut hint.
func (d *DesktopUI) navItem(c *ui.Context, p palette, e navEntry, n int) {
	selected := d.page == e.id
	b := ui.ButtonBase(c).Key("nav-"+e.id).Label(e.title).Height(32).Padding(0, 8).Gap(10).Radius(7).
		AlignItems(ui.Center).Cursor(ui.CursorPointer).Margin(1, 0)
	bg := ui.Transparent
	switch {
	case selected:
		bg = p.accent.Alpha(0.14)
	case b.Hovered():
		bg = p.hover
	}
	b.Background(bg).Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})

	iconCol, textCol, weight := p.secondary, p.secondary, 400
	if selected {
		iconCol, textCol, weight = p.accent, p.label, 500
	}
	b.Children(func() {
		ui.Icon(c, e.icon).FontSize(16).TextColor(iconCol)
		ui.Text(c, e.title).FontSize(13).FontWeight(weight).TextColor(textCol).SingleLine().Grow(1)
		if tn := d.navAlert(e.id); tn != toneNeutral {
			base, _ := p.tint(tn)
			ui.Box(c).Size(6, 6).Radius(1).Background(base)
		}
		mono(c, shortcutLabel(n), 10.5, p.tertiary)
	})
	if b.Clicked() {
		d.page = e.id
	}
}

// navAlert flags pages that need attention.
func (d *DesktopUI) navAlert(id string) tone {
	switch id {
	case pageNetwork:
		if d.snap.Enabled && (!d.snap.ProxyPortOpen || d.snap.ExitRestricted) {
			return toneWarn
		}
	case pageGuard:
		if d.snap.ClaudeAppFrozen {
			return toneBad
		}
	case pageDiag:
		switch {
		case d.lastTest == nil:
		case d.lastTest.DirectVerified && !d.lastTest.DirectLeakBlocked:
			return toneBad
		case !d.lastTest.DirectVerified:
			return toneWarn
		}
	}
	return toneNeutral
}

// sidebarStatus is a compact live readout of the protection state.
func (d *DesktopUI) sidebarStatus(c *ui.Context, p palette) {
	tn, word, text := d.statusTone()
	base, fg := p.tint(tn)
	b := ui.ButtonBase(c).Key("sidebar-status").Label("防护状态："+text).Padding(10, 12).Radius(9).
		Cursor(ui.CursorPointer).Border(1, p.cardEdge)
	bg := b.AnimateColor("bg", base.Alpha(0.08), colorEase)
	if b.Hovered() {
		bg = base.Alpha(0.14)
	}
	b.Background(bg).Children(func() {
		ui.Column(c).Grow(1).Gap(5).Children(func() {
			ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
				dot := ui.Box(c).Size(7, 7).Radius(1)
				dot.Background(dot.AnimateColor("dot", base, colorEase))
				eyebrow(c, word, fg).FontWeight(600)
			})
			ui.Text(c, text).FontSize(12).TextColor(p.label).SingleLine()
			channel := "proxy: offline"
			if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
				channel = fmt.Sprintf("proxy: %d", d.snap.ProxyPort)
				if d.snap.ExitCountry != "" {
					channel += " → " + d.snap.ExitCountry
				}
			}
			mono(c, channel, 10.5, p.tertiary)
		})
	})
	if b.Clicked() {
		d.page = pageOverview
	}
}

// pageHeader shows the page's mono path, title, description and its actions.
func (d *DesktopUI) pageHeader(c *ui.Context, p palette) {
	e := d.currentEntry()
	h := ui.Row(c).Padding(20, 24, 14, 24).AlignItems(ui.End).Gap(12)
	if c.TitleBar().Height > 0 {
		h.DragWindow()
	}
	h.Children(func() {
		ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
			mono(c, "~/claude-guard/"+e.id, 11, p.neon)
			ui.Text(c, e.title).FontSize(21).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Text(c, e.desc).FontSize(12.5).TextColor(p.secondary).SingleLine()
		})
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			switch d.page {
			case pageOverview, pageNetwork:
				if button(c, p, buttonPlain, RefreshSVG, "刷新", d.busy).Tooltip("刷新状态 (" + modKey() + "R)").Clicked() {
					d.triggerRefresh()
				}
				if d.page == pageOverview {
					if button(c, p, buttonPrimary, LaunchSVG, "安全打开 Claude", d.busy).Clicked() {
						d.triggerOpenClaude()
					}
				}
			case pageGuard:
				if button(c, p, buttonPrimary, LaunchSVG, "安全打开 Claude", d.busy).Clicked() {
					d.triggerOpenClaude()
				}
			case pageDiag:
				if button(c, p, buttonPrimary, PlaySVG, "运行自检", d.busy).Clicked() {
					d.triggerSelfTest()
				}
			}
		})
	})
}

// statusBar is the editor-style strip along the bottom: the latest message on
// the left, live channel facts in mono on the right.
func (d *DesktopUI) statusBar(c *ui.Context, p palette) {
	ui.Row(c).Height(28).Padding(0, 14).Gap(14).AlignItems(ui.Center).Shrink(0).
		Background(p.sidebar).BorderWidth(1, 0, 0, 0).BorderColor(p.edge).Children(func() {
		base, fg := p.tint(d.feedbackTone)
		msg := strings.TrimSpace(strings.TrimPrefix(d.feedback, "✓"))
		if msg == "" {
			msg, fg = "就绪", p.tertiary
		}
		ui.Row(c).Grow(1).Shrink(1).Gap(7).AlignItems(ui.Center).Children(func() {
			if d.busy {
				ui.Spinner(c).Size(12, 12).TextColor(p.secondary)
			} else {
				ui.Box(c).Size(6, 6).Radius(1).Background(base)
			}
			text := ui.Text(c, msg).FontSize(11.5).TextColor(fg).SingleLine().Shrink(1)
			if len([]rune(msg)) > 36 {
				text.Tooltip(msg)
			}
		})

		segment := func(icon *ui.SVG, s string) {
			ui.Row(c).Gap(5).AlignItems(ui.Center).Shrink(0).Children(func() {
				ui.Icon(c, icon).FontSize(12).TextColor(p.tertiary)
				mono(c, s, 11, p.secondary)
			})
		}
		port := "offline"
		if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
			port = fmt.Sprintf("127.0.0.1:%d", d.snap.ProxyPort)
		}
		segment(LinkSVG, port)
		exit := "—"
		if d.snap.ExitReachable && d.snap.ExitCountry != "" {
			exit = d.snap.ExitCountry
			if d.snap.ExitLatencyMs > 0 {
				exit += fmt.Sprintf(" %dms", d.snap.ExitLatencyMs)
			}
		}
		segment(GlobeSVG, exit)
		if d.snap.UpdatedAt != "" {
			segment(ClockSVG, d.snap.UpdatedAt)
		}
	})
}

// statusTone summarizes protection state: tone, mono keyword and Chinese label.
func (d *DesktopUI) statusTone() (tone, string, string) {
	if !d.snap.Enabled {
		return toneNeutral, "DISARMED", "防直连保护未开启"
	}
	if d.snap.ClaudeAppFrozen {
		return toneBad, "FROZEN", "急停保护中"
	}
	if !d.snap.ProxyPortOpen || !d.snap.ExitReachable || d.snap.ExitRestricted {
		return toneWarn, "BLOCKING", "已阻断风险连接"
	}
	return toneGood, "ARMED", "防直连保护已生效"
}

// Async UI triggers

// Every trigger ignores a second request while one is in flight: the tray
// menu has no disabled state to stop repeated clicks.

func (d *DesktopUI) triggerToggle(enable bool) {
	if d.busy {
		d.switchOn = d.snap.Enabled
		return
	}
	d.busy = true
	d.progress("正在切换保护状态…")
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
				d.report(toneBad, "操作失败："+err.Error())
			} else if enable {
				d.report(toneGood, "已开启防直连保护，所有终端即刻生效")
			} else {
				d.report(toneNeutral, "已关闭防直连保护，恢复默认直通")
			}
		})
	}()
}

func (d *DesktopUI) triggerPortSave(port int, auto bool) {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在检测代理通道…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdatePortPreference(ctx, port, auto)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "保存失败："+err.Error())
			} else if auto {
				d.report(toneGood, fmt.Sprintf("已切换为自动识别端口 (127.0.0.1:%d)", snap.ProxyPort))
			} else {
				d.report(toneGood, fmt.Sprintf("已锁定本地端口 127.0.0.1:%d", port))
			}
		})
	}()
}

func (d *DesktopUI) triggerRefresh() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在刷新网络与出口状态…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap := d.ctrl.RefreshStatus(ctx)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			d.progress("状态已更新")
		})
	}()
}

func (d *DesktopUI) triggerSelfTest() {
	if d.busy {
		return
	}
	d.busy, d.testing = true, true
	d.progress("正在执行防直连自检（不访问 Anthropic）…")
	start := time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		res := d.ctrl.RunSelfTest(ctx)
		d.dispatchUI(func() {
			d.busy, d.testing = false, false
			d.lastTest = &res
			d.lastTestAt = time.Now().Format("15:04:05")
			d.lastTestDuration = time.Since(start)
			switch {
			case res.DirectVerified && !res.DirectLeakBlocked:
				d.report(toneBad, "自检未通过："+res.DirectDetail)
			case !res.DirectVerified:
				d.report(toneWarn, "裸连阻断未验证 · "+res.DirectDetail)
			case res.ProxyPassOK:
				d.report(toneGood, "自检通过 · 裸连已阻断 · "+res.ProxyDetail)
			case res.ExitRestricted:
				d.report(toneBad, "裸连已阻断 · "+res.ProxyDetail)
			default:
				d.report(toneWarn, "裸连已阻断 · "+res.ProxyDetail)
			}
		})
	}()
}

func (d *DesktopUI) triggerOpenClaude() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在核验代理出口并启动 Claude…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		err := d.ctrl.OpenClaudeDesktop(ctx)
		d.dispatchUI(func() {
			d.busy = false
			if err != nil {
				d.report(toneBad, "已阻止启动："+err.Error())
			} else {
				d.report(toneGood, "已按防直连参数安全启动 Claude 桌面客户端")
			}
		})
	}()
}

func (d *DesktopUI) triggerUninstall() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在还原配置…")
	go func() {
		_ = d.ctrl.UninstallAll()
		snap := d.ctrl.RefreshStatus(context.Background())
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			d.report(toneNeutral, "已还原全部终端配置并清除本地数据")
		})
	}()
}
