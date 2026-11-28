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
	PanelWidth  = 424
	PanelHeight = 668
)

// DesktopUI manages the system tray icon, native context menu, and single-focus control window.
// When closed, the window is destroyed so GPU buffers are completely freed while resident in tray.
type DesktopUI struct {
	ctrl       *platform.Controller
	win        *mygo.Window
	tray       *mygo.Tray
	quitting   bool
	startShown bool

	// Main panel UI state
	snap             core.StatusSnapshot
	switchOn         bool
	channelSeg       int // 0 = 本地代理, 1 = 专属 IP
	portMode         int // 0 = 自动识别, 1 = 手动指定
	portInput        string
	tzMode           string
	busy             bool
	feedback         string
	feedbackLevel    int // 0 = neutral, 1 = success, 2 = danger
	confirmUninstall bool

	// Dedicated IP modal state
	showUpstreamModal bool
	upQuickLine       string
	upLabel           string
	upHost            string
	upPort            string
	upUser            string
	upPass            string
	upProtoSeg        int // 0=自动, 1=HTTP, 2=SOCKS5, 3=HTTPS
	upDialSeg         int // 0=智能兼容, 1=借道梯子, 2=强制直连
	modalBusy         bool
	modalFeedback     string
	modalLevel        int

	// Events log modal state
	showEventsModal bool
	cachedEvents    []core.GuardEvent
}

func NewDesktopUI(ctrl *platform.Controller, showOnLaunch bool) *DesktopUI {
	cfg := core.LoadConfig()
	pmode := 0
	if !cfg.AutoPort {
		pmode = 1
	}
	cseg := 0
	if cfg.ChannelMode == core.ChannelUpstream {
		cseg = 1
	}
	d := &DesktopUI{
		ctrl:       ctrl,
		startShown: showOnLaunch,
		switchOn:   cfg.Enabled,
		channelSeg: cseg,
		portMode:   pmode,
		portInput:  strconv.Itoa(cfg.CustomPort),
		tzMode:     cfg.TimezoneMode,
	}
	d.loadUpstreamDraft(cfg.Upstream)
	return d
}

// RenderPreview generates an offscreen @2x Retina image of the control panel for visual verification.
func RenderPreview(snap core.StatusSnapshot, portMode int, feedback string, level int, dark bool, openUpstreamModal bool) *image.RGBA {
	tzm := snap.TimezoneMode
	if tzm == "" {
		tzm = core.TimezoneAuto
	}
	cseg := 0
	if snap.ChannelMode == core.ChannelUpstream {
		cseg = 1
	}
	pport := snap.ProxyPort
	if pport <= 0 {
		pport = 7890
	}
	d := &DesktopUI{
		snap:              snap,
		switchOn:          snap.Enabled,
		channelSeg:        cseg,
		portMode:          portMode,
		portInput:         strconv.Itoa(pport),
		tzMode:            tzm,
		feedback:          feedback,
		feedbackLevel:     level,
		showUpstreamModal: openUpstreamModal,
		upLabel:           "美西原生 ISP",
		upHost:            "gate.decodo.com",
		upPort:            "10002",
		upUser:            "sp_user_01",
		upPass:            "hidden_secret",
		upProtoSeg:        0,
		upDialSeg:         0,
	}
	if openUpstreamModal {
		d.modalFeedback = "✓ 连通正常：美国 · 179.253.*.* · ISP 住宅 (借道 :7890)"
		d.modalLevel = 1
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

func (d *DesktopUI) loadUpstreamDraft(u core.UpstreamConfig) {
	d.upLabel = u.Label
	d.upHost = u.Host
	if u.Port > 0 {
		d.upPort = strconv.Itoa(u.Port)
	} else {
		d.upPort = ""
	}
	d.upUser = u.Username
	d.upPass = u.Password
	switch strings.ToLower(u.Protocol) {
	case core.UpstreamProtoHTTP:
		d.upProtoSeg = 1
	case core.UpstreamProtoSOCKS5:
		d.upProtoSeg = 2
	case core.UpstreamProtoHTTPS:
		d.upProtoSeg = 3
	default:
		d.upProtoSeg = 0
	}
	switch strings.ToLower(u.DialMode) {
	case core.DialChain:
		d.upDialSeg = 1
	case core.DialDirect:
		d.upDialSeg = 2
	default:
		d.upDialSeg = 0
	}
}

func (d *DesktopUI) buildUpstreamFromDraft() (core.UpstreamConfig, error) {
	// If quick-paste line is non-empty and host is still blank, parse it first
	if strings.TrimSpace(d.upHost) == "" && strings.TrimSpace(d.upQuickLine) != "" {
		if parsed, err := core.ParseProxyLine(d.upQuickLine); err == nil {
			d.applyParsedUpstream(parsed)
		} else {
			return core.UpstreamConfig{}, err
		}
	}
	host := strings.TrimSpace(d.upHost)
	port, err := strconv.Atoi(strings.TrimSpace(d.upPort))
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return core.UpstreamConfig{}, fmt.Errorf("请填写有效的主机地址与端口号 (1~65535)")
	}
	proto := core.UpstreamProtoAuto
	switch d.upProtoSeg {
	case 1:
		proto = core.UpstreamProtoHTTP
	case 2:
		proto = core.UpstreamProtoSOCKS5
	case 3:
		proto = core.UpstreamProtoHTTPS
	}
	dial := core.DialAuto
	switch d.upDialSeg {
	case 1:
		dial = core.DialChain
	case 2:
		dial = core.DialDirect
	}
	return core.UpstreamConfig{
		Protocol: proto,
		Host:     host,
		Port:     port,
		Username: strings.TrimSpace(d.upUser),
		Password: d.upPass,
		Label:    strings.TrimSpace(d.upLabel),
		DialMode: dial,
	}, nil
}

func (d *DesktopUI) applyParsedUpstream(u core.UpstreamConfig) {
	d.upHost = u.Host
	d.upPort = strconv.Itoa(u.Port)
	d.upUser = u.Username
	d.upPass = u.Password
	switch u.Protocol {
	case core.UpstreamProtoHTTP:
		d.upProtoSeg = 1
	case core.UpstreamProtoSOCKS5:
		d.upProtoSeg = 2
	case core.UpstreamProtoHTTPS:
		d.upProtoSeg = 3
	default:
		d.upProtoSeg = 0
	}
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

	go func() {
		snap := d.ctrl.Init(context.Background())
		cfg := core.LoadConfig()
		d.dispatchUI(func() {
			d.loadUpstreamDraft(cfg.Upstream)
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
	if snap.ChannelMode == core.ChannelUpstream {
		d.channelSeg = 1
	} else {
		d.channelSeg = 0
	}
	if snap.AutoPort {
		d.portMode = 0
	} else {
		d.portMode = 1
	}
	if snap.ProxyPort > 0 && d.portMode == 0 && snap.ChannelMode == core.ChannelLocal {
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
	if d.snap.ClaudeAppFrozen {
		return "Claude Guard：急停保护中（已暂停发包）"
	}
	if !d.snap.ProxyPortOpen {
		return "Claude Guard：已开启（通道未就绪，已阻断联网）"
	}
	if d.snap.ExitReachable {
		tag := ""
		if d.snap.ChannelMode == core.ChannelUpstream {
			tag = "专属IP · "
		}
		return fmt.Sprintf("Claude Guard：%s%s (%s)", tag, d.snap.ExitCountryName, d.snap.ExitIPMasked)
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

	chanItems := []*mygo.MenuItem{
		{
			Label:   "复用本地代理软件",
			Type:    mygo.MenuItemRadio,
			Checked: d.snap.ChannelMode != core.ChannelUpstream,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerChannelChange(core.ChannelLocal)
			},
		},
		{
			Label:   "使用专属静态 IP",
			Type:    mygo.MenuItemRadio,
			Checked: d.snap.ChannelMode == core.ChannelUpstream,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				if !d.snap.UpstreamConfigured {
					d.ShowWindow()
					d.openUpstreamEditor()
					return
				}
				d.triggerChannelChange(core.ChannelUpstream)
			},
		},
		mygo.Separator(),
		{
			Label: "配置专属静态 IP…",
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.ShowWindow()
				d.openUpstreamEditor()
			},
		},
	}

	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: d.trayStatusLine(), Disabled: true},
		mygo.Separator(),
		{Label: toggleLabel, Click: func(*mygo.MenuItem, *mygo.Window) {
			d.triggerToggle(!d.snap.Enabled)
		}},
		{Label: "连接通道", Submenu: chanItems},
		{Label: "虚拟时区", Submenu: tzItems},
		{
			Label:   "开机自动启动",
			Type:    mygo.MenuItemCheckbox,
			Checked: d.snap.AutoStart,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerPolicyToggle("autoStart", !d.snap.AutoStart)
			},
		},
		mygo.Separator(),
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

func (d *DesktopUI) openUpstreamEditor() {
	cfg := core.LoadConfig()
	d.loadUpstreamDraft(cfg.Upstream)
	d.upQuickLine = ""
	d.modalFeedback = ""
	d.modalLevel = 0
	d.showUpstreamModal = true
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

// View renders the Apple-style single-focus utility panel with clean modal sheets for Dedicated IP & Event Logs.
func (d *DesktopUI) View(c *ui.Context) {
	base := *c.Theme()
	p := applePalette(base.Dark)
	t := p.theme(base)
	c.SetTheme(&t)
	c.Root().Background(p.canvas)

	if !d.showUpstreamModal && !d.showEventsModal {
		if c.Shortcut(ui.Cmd, ui.KeyW) || c.Shortcut(0, ui.KeyEscape) {
			d.closeWindowToTray()
		}
	}
	c.OnShortcut(ui.Cmd, ui.KeyQ, func() {
		d.quitting = true
		mygo.App.Quit()
	})

	if choice := ui.AlertDialog(c, &d.confirmUninstall,
		"还原并清除保护配置？",
		"将关闭防直连保护、移除终端与编辑器包装器、取消开机自启并清空本地设置，恢复电脑初始状态。",
		"取消", "确认还原",
	); choice == 1 {
		d.triggerUninstall()
	}

	d.upstreamModal(c, p)
	d.eventsModal(c, p)

	ui.Column(c).Fill().Children(func() {
		d.titleBar(c, p)

		ui.Column(c).Grow(1).Padding(2, 16, 12, 16).Children(func() {
			d.heroCard(c, p)

			sectionHeader(c, p, "连接通道")
			d.channelGroup(c, p)

			sectionHeader(c, p, "环境与守护")
			groupCard(c, p).Children(func() {
				exitTint := p.blue
				if d.snap.ExitRestricted {
					exitTint = p.red
				}
				d.infoRow(c, p, "exit", GlobeSVG, exitTint, "出口地区", d.exitDisplayText(), d.snap.ExitRestricted)
				rowSeparator(c, p, rowInset)
				d.timezoneRow(c, p)
				rowSeparator(c, p, rowInset)
				d.policyRow(c, p)
				rowSeparator(c, p, rowInset)
				d.eventsRow(c, p)
			})

			if d.feedback != "" {
				d.feedbackBanner(c, p)
			}

			ui.Spacer(c)

			ui.Row(c).Gap(8).Padding(12, 0, 0, 0).Children(func() {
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

			ui.Row(c).AlignItems(ui.Center).Gap(4).Padding(11, 0, 0, 0).Children(func() {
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

const rowInset = 14 + 26 + 11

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

	groupCard(c, p).Padding(13, 14, 13, 14).Children(func() {
		ui.Row(c).AlignItems(ui.Center).Gap(12).Children(func() {
			iconTile(c, "hero-tile", icon, base, 46, 12, 26)
			ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
				ui.Text(c, "Claude 专属防直连保护").FontSize(15).FontWeight(semibold).TextColor(p.label).SingleLine()
				ui.Text(c, d.primarySubtitle()).FontSize(11.5).LineHeight(1.35).TextColor(d.subtitleColor(p)).MaxLines(2)
			})
			if appleSwitch(c, p, &d.switchOn, "防直连保护", d.busy).Changed() {
				d.triggerToggle(d.switchOn)
			}
		})
	})
}

// channelGroup renders the 3-row Connection Channel card (Local Proxy vs Dedicated Static IP).
func (d *DesktopUI) channelGroup(c *ui.Context, p palette) {
	groupCard(c, p).Children(func() {
		settingsRow(c, "chan-mode", PlugSVG, p.blue, "通道模式", p, func() {
			if appleSegmented(c, p, &d.channelSeg, "连接通道模式", "本地代理", "专属 IP") {
				if d.channelSeg == 1 {
					if !d.snap.UpstreamConfigured {
						d.openUpstreamEditor()
					} else {
						d.triggerChannelChange(core.ChannelUpstream)
					}
				} else {
					d.triggerChannelChange(core.ChannelLocal)
				}
			}
		})
		rowSeparator(c, p, rowInset)

		if d.channelSeg == 1 {
			// Dedicated Static IP mode (3 rows total, zero height jump)
			settingsRow(c, "up-node", ServerSVG, p.indigo, "专属节点", p, func() {
				summary := d.snap.UpstreamSummary
				if !d.snap.UpstreamConfigured || summary == "" {
					summary = "未配置静态 IP"
				}
				ui.Text(c, summary).FontSize(12).TextColor(p.secondary).SingleLine().Shrink(1)
				d.pillActionButton(c, p, "配置", func() {
					d.openUpstreamEditor()
				})
			})
			rowSeparator(c, p, rowInset)

			relayText := "待配置节点后自动启动"
			warn := false
			if d.snap.UpstreamConfigured {
				if d.snap.RelayActive && d.snap.RelayPort > 0 {
					if d.snap.LocalChainPort > 0 {
						relayText = fmt.Sprintf("127.0.0.1:%d · 借道本地 :%d", d.snap.RelayPort, d.snap.LocalChainPort)
					} else if d.snap.UpstreamDialMode == core.DialDirect {
						relayText = fmt.Sprintf("127.0.0.1:%d · 独立直连", d.snap.RelayPort)
					} else {
						relayText = fmt.Sprintf("127.0.0.1:%d · 零冲突隔离", d.snap.RelayPort)
					}
				} else {
					relayText = "本地中转未就绪"
					warn = d.snap.Enabled
				}
			} else if d.snap.Enabled {
				warn = true
			}
			d.infoRow(c, p, "up-relay", LinkSVG, p.teal, "本地中转", relayText, warn)
			return
		}

		// Local Proxy Software mode
		settingsRow(c, "port-mode", NetworkSVG, p.indigo, "端口识别", p, func() {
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
				field := ui.TextInput(c, &d.portInput).Width(76).FontSize(12.5).Padding(4, 10).Radius(7).
					Background(p.fill).Border(1, p.fill).Placeholder("7890").Label("本地代理端口")
				clicked := d.pillActionButton(c, p, "应用", nil)
				if clicked || field.Submitted() {
					if port, err := strconv.Atoi(strings.TrimSpace(d.portInput)); err == nil && port > 0 && port <= 65535 && !core.IsGuardRelayPort(port) {
						d.triggerPortSave(port, false)
					} else {
						d.feedback = "请填写有效代理端口（避开 17890~17899 内部保留段）"
						d.feedbackLevel = 2
					}
				}
			})
		} else {
			portLabel := "未检测到监听端口"
			if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
				if d.snap.TunActive && d.snap.TunInterface != "" {
					portLabel = fmt.Sprintf("127.0.0.1:%d · %s", d.snap.ProxyPort, d.snap.TunInterface)
				} else {
					portLabel = fmt.Sprintf("127.0.0.1:%d · 正常监听", d.snap.ProxyPort)
				}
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

func (d *DesktopUI) pillActionButton(c *ui.Context, p palette, text string, onClick func()) bool {
	btn := ui.ButtonBase(c).Label(text).Padding(4, 11).Radius(999).Disabled(d.busy).Cursor(ui.CursorPointer).Shrink(0)
	bg := p.blue.Alpha(0.12)
	if !d.busy {
		if btn.Pressed() {
			bg = p.blue.Alpha(0.24)
		} else if btn.Hovered() {
			bg = p.blue.Alpha(0.18)
		}
	}
	btn.Background(bg).Children(func() {
		ui.Text(c, text).FontSize(12).FontWeight(semibold).TextColor(p.blue).SingleLine()
	})
	if btn.Clicked() {
		if onClick != nil {
			onClick()
		}
		return true
	}
	return false
}

func settingsRow(c *ui.Context, key string, icon *ui.SVG, tint ui.Color, label string, p palette, trailing func()) {
	ui.Row(c).MinHeight(43).Padding(6, 14).AlignItems(ui.Center).Gap(11).Children(func() {
		iconTile(c, key, icon, tint, 26, 7, 15)
		ui.Text(c, label).FontSize(13).TextColor(p.label).SingleLine().Shrink(0)
		ui.Spacer(c)
		trailing()
	})
}

func (d *DesktopUI) infoRow(c *ui.Context, p palette, key string, icon *ui.SVG, tint ui.Color, label, value string, warn bool) {
	valCol := p.secondary
	if warn {
		valCol = p.redText
	}
	settingsRow(c, key, icon, tint, label, p, func() {
		ui.Text(c, value).FontSize(12.5).TextColor(valCol).SingleLine().Shrink(1).TextAlign(ui.End)
	})
}

func (d *DesktopUI) timezoneRow(c *ui.Context, p palette) {
	settingsRow(c, "tz", ClockSVG, p.purple, "虚拟时区", p, func() {
		d.popupPillButton(c, p, "选择虚拟时区", d.timezoneSummaryText(), d.popTimezoneMenu)
	})
}

func (d *DesktopUI) policyRow(c *ui.Context, p palette) {
	enabledCount := 0
	if d.snap.AutoStart {
		enabledCount++
	}
	if d.snap.GuardDesktopLaunch {
		enabledCount++
	}
	if d.snap.ProtectIDEExtensions {
		enabledCount++
	}
	if d.snap.LocaleAlign {
		enabledCount++
	}
	summary := fmt.Sprintf("已启用 %d/4 项", enabledCount)
	if len(d.snap.ProtectedIDEs) > 0 && d.snap.Enabled && d.snap.ProtectIDEExtensions {
		summary = fmt.Sprintf("已启用 %d/4 · 含编辑器", enabledCount)
	}
	settingsRow(c, "policy", SlidersSVG, p.green, "守护策略", p, func() {
		d.popupPillButton(c, p, "配置守护策略", summary, d.popPolicyMenu)
	})
}

func (d *DesktopUI) eventsRow(c *ui.Context, p palette) {
	settingsRow(c, "events", ListSVG, p.gray, "守护记录", p, func() {
		text := "暂无拦截异常"
		if d.snap.LastEventSummary != "" {
			text = d.snap.LastEventSummary
		}
		btn := ui.ButtonBase(c).Label("查看守护记录").Padding(4, 8, 4, 10).Gap(4).Radius(7).
			AlignItems(ui.Center).Cursor(ui.CursorPointer)
		if btn.Hovered() {
			btn.Background(p.fill)
		}
		btn.Children(func() {
			ui.Text(c, text).FontSize(12).TextColor(p.secondary).SingleLine()
			ui.Icon(c, ChevronSVG).FontSize(12).TextColor(p.tertiary)
		})
		if btn.Clicked() {
			d.cachedEvents = core.LoadEvents()
			d.showEventsModal = true
		}
	})
}

func (d *DesktopUI) popupPillButton(c *ui.Context, p palette, ariaLabel, text string, onClick func()) {
	btn := ui.ButtonBase(c).Label(ariaLabel).Padding(4, 10, 4, 11).Gap(5).Radius(7).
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
		ui.Text(c, text).FontSize(12).TextColor(p.label).SingleLine()
		ui.Icon(c, UpDownSVG).FontSize(12).TextColor(p.secondary)
	})
	if btn.Clicked() && onClick != nil {
		onClick()
	}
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

func (d *DesktopUI) popPolicyMenu() {
	if d.win == nil || d.win.IsDestroyed() {
		return
	}
	ideSub := "同步保护 VS Code / Cursor / Windsurf 内置插件"
	if len(d.snap.ProtectedIDEs) > 0 {
		ideSub = "当前已绑定: " + strings.Join(d.snap.ProtectedIDEs, ", ")
	}
	items := []*mygo.MenuItem{
		{
			Label:    "开机自动启动并驻留托盘",
			Subtitle: "登录系统后静默后台守护，不弹窗打扰",
			Type:     mygo.MenuItemCheckbox,
			Checked:  d.snap.AutoStart,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerPolicyToggle("autoStart", !d.snap.AutoStart)
			},
		},
		{
			Label:    "桌面端裸开自动安全接管",
			Subtitle: "从 Dock/桌面直接点开 Claude 时自动重启注入保护",
			Type:     mygo.MenuItemCheckbox,
			Checked:  d.snap.GuardDesktopLaunch,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerPolicyToggle("guardDesktop", !d.snap.GuardDesktopLaunch)
			},
		},
		{
			Label:    "保护编辑器 Claude Code 插件",
			Subtitle: ideSub,
			Type:     mygo.MenuItemCheckbox,
			Checked:  d.snap.ProtectIDEExtensions,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerPolicyToggle("protectIDE", !d.snap.ProtectIDEExtensions)
			},
		},
		{
			Label:    "英文环境指纹对齐 (en_US)",
			Subtitle: "仅作用于 Claude 进程变量，不影响中文输入与回答",
			Type:     mygo.MenuItemCheckbox,
			Checked:  d.snap.LocaleAlign,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerPolicyToggle("localeAlign", !d.snap.LocaleAlign)
			},
		},
	}
	mygo.NewMenu(items).Popup(d.win)
}

// upstreamModal renders the clean single-layer Dedicated Static IP configuration sheet.
func (d *DesktopUI) upstreamModal(c *ui.Context, p palette) {
	ui.DialogBase(c, &d.showUpstreamModal, func(backdrop, panel ui.Element) {
		backdrop.Background(ui.RGBA(0, 0, 0, 0.44))
		panel.Width(392).Padding(16).Gap(10).Radius(14).Background(p.card).Border(0.5, p.cardEdge)
		if !p.dark {
			panel.Shadow(0, 14, 34, 0, ui.RGBA(0, 0, 0, 0.18))
		}

		ui.Row(c).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "配置 Claude 专属静态 IP").FontSize(14.5).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Spacer(c)
			if textLink(c, "关闭", p.secondary, p.label) {
				d.showUpstreamModal = false
			}
		})

		ui.Text(c, "仅转发 Claude 流量，不改动系统代理，与本地梯子零冲突。").FontSize(11.5).TextColor(p.secondary)

		// 1. One-click smart paste bar
		ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
			inp := ui.TextInput(c, &d.upQuickLine).Grow(1).FontSize(12).Padding(6, 10).Radius(8).
				Background(p.fill).Border(1, p.fill).Placeholder("粘贴 host:port:账号:密码 或 socks5://...").Label("一键粘贴代理串")
			pasteClicked := d.pillActionButton(c, p, "粘贴识别", func() {
				clip := strings.TrimSpace(mygo.Clipboard.ReadText())
				if clip != "" {
					d.upQuickLine = clip
				}
				if u, err := core.ParseProxyLine(d.upQuickLine); err == nil {
					d.applyParsedUpstream(u)
					d.modalFeedback = fmt.Sprintf("✓ 已自动填充 %s:%d", u.Host, u.Port)
					d.modalLevel = 1
				} else {
					d.modalFeedback = err.Error()
					d.modalLevel = 2
				}
			})
			if !pasteClicked && inp.Submitted() && strings.TrimSpace(d.upQuickLine) != "" {
				if u, err := core.ParseProxyLine(d.upQuickLine); err == nil {
					d.applyParsedUpstream(u)
					d.modalFeedback = fmt.Sprintf("✓ 已识别 %s:%d", u.Host, u.Port)
					d.modalLevel = 1
				} else {
					d.modalFeedback = err.Error()
					d.modalLevel = 2
				}
			}
		})

		// 2. Structured fields
		ui.Column(c).Gap(8).Padding(4, 0, 2, 0).Children(func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "节点备注").Width(58).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.upLabel).Grow(1).FontSize(12.5).Padding(5, 10).Radius(7).
					Background(p.fill).Border(1, p.fill).Placeholder("选填，如 美西原生独享").Label("节点备注")
			})

			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "主机端口").Width(58).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.upHost).Grow(1).FontSize(12.5).Padding(5, 10).Radius(7).
					Background(p.fill).Border(1, p.fill).Placeholder("如 gate.decodo.com").Label("代理主机")
				ui.Text(c, ":").FontSize(12.5).TextColor(p.tertiary)
				ui.TextInput(c, &d.upPort).Width(70).FontSize(12.5).Padding(5, 8).Radius(7).
					Background(p.fill).Border(1, p.fill).Placeholder("10002").Label("代理端口")
			})

			ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "账号密码").Width(58).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.upUser).Grow(1).FontSize(12.5).Padding(5, 10).Radius(7).
					Background(p.fill).Border(1, p.fill).Placeholder("账号 (无密可空)").Label("代理账号")
				ui.TextInput(c, &d.upPass).Grow(1).FontSize(12.5).Padding(5, 10).Radius(7).
					Background(p.fill).Border(1, p.fill).Placeholder("密码 (已掩码)").Password().Label("代理密码")
			})

			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "代理协议").Width(58).FontSize(12.5).TextColor(p.secondary).SingleLine()
				appleSegmented(c, p, &d.upProtoSeg, "代理协议", "自动", "HTTP", "SOCKS5", "HTTPS")
			})

			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "拨号兼容").Width(58).FontSize(12.5).TextColor(p.secondary).SingleLine()
				appleSegmented(c, p, &d.upDialSeg, "本地梯子兼容方式", "智能兼容", "借道梯子", "强制直连")
			})

			dialHint := "有本地代理时自动借道穿墙（不受香港节点影响），无代理则直连"
			switch d.upDialSeg {
			case 1:
				dialHint = "强制经本机小火箭/Clash 端口前置中转后再落地该静态 IP"
			case 2:
				dialHint = "绕过本地代理端口，直接连接该中转专线静态 IP"
			}
			ui.Text(c, dialHint).FontSize(11).TextColor(p.tertiary).Padding(0, 0, 0, 66)
		})

		if d.modalFeedback != "" {
			col := p.secondary
			if d.modalLevel == 1 {
				col = p.greenText
			} else if d.modalLevel == 2 {
				col = p.redText
			}
			ui.Text(c, d.modalFeedback).FontSize(11.5).FontWeight(500).TextColor(col).MaxLines(2)
		}

		ui.Row(c).Gap(8).Padding(4, 0, 0, 0).Children(func() {
			if capsuleButton(c, p, buttonPlain, PulseSVG, "测试连通", d.modalBusy).Clicked() {
				d.triggerTestUpstreamModal()
			}
			if capsuleButton(c, p, buttonPrimary, CheckSVG, "保存并启用专属 IP", d.modalBusy).Grow(1).Clicked() {
				d.triggerSaveUpstreamModal()
			}
		})
	})
}

// eventsModal renders recent interception, emergency freeze, and self-test logs.
func (d *DesktopUI) eventsModal(c *ui.Context, p palette) {
	ui.DialogBase(c, &d.showEventsModal, func(backdrop, panel ui.Element) {
		backdrop.Background(ui.RGBA(0, 0, 0, 0.44))
		panel.Width(388).Height(380).Padding(16).Gap(10).Radius(14).Background(p.card).Border(0.5, p.cardEdge)
		if !p.dark {
			panel.Shadow(0, 14, 34, 0, ui.RGBA(0, 0, 0, 0.18))
		}

		ui.Row(c).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "最近守护记录").FontSize(14.5).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Spacer(c)
			if len(d.cachedEvents) > 0 {
				if textLink(c, "清空", p.secondary, p.redText) {
					core.ClearEvents()
					d.cachedEvents = nil
					d.snap.LastEventSummary = ""
					d.snap.EventCount = 0
				}
			}
			if textLink(c, "关闭", p.secondary, p.label) {
				d.showEventsModal = false
			}
		})

		if len(d.cachedEvents) == 0 {
			ui.Column(c).Grow(1).Center().Children(func() {
				ui.Text(c, "暂无拦截或急停异常记录").FontSize(12.5).TextColor(p.tertiary)
			})
			return
		}

		ui.Scroll(c).Grow(1).Children(func() {
			ui.Column(c).Gap(8).Children(func() {
				for _, ev := range d.cachedEvents {
					dotCol := p.blue
					switch ev.Level {
					case "block":
						dotCol = p.red
					case "warn":
						dotCol = p.orange
					}
					ui.Column(c).Padding(8, 10).Gap(3).Radius(9).Background(p.fill).Children(func() {
						ui.Row(c).AlignItems(ui.Center).Gap(6).Children(func() {
							ui.Box(c).Size(6, 6).Radius(3).Background(dotCol)
							ui.Text(c, ev.Title).FontSize(12.5).FontWeight(500).TextColor(p.label).SingleLine().Grow(1)
							ui.Text(c, ev.Time).FontSize(11).TextColor(p.tertiary).SingleLine()
						})
						if ev.Detail != "" {
							ui.Text(c, ev.Detail).FontSize(11.5).TextColor(p.secondary).MaxLines(2)
						}
					})
				}
			})
		})
	})
}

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

	banner := ui.Row(c).Key("feedback").AlignItems(ui.Center).Gap(8).Padding(8, 12).Radius(10).Margin(10, 0, 0, 0)
	banner.Background(banner.AnimateColor("bg", bg, colorEase))
	if tn == toneNeutral {
		banner.Border(0.5, p.cardEdge)
	}
	if len([]rune(text)) > 38 {
		banner.Tooltip(text)
	}
	banner.Children(func() {
		if d.busy {
			ui.Spinner(c).TextColor(p.secondary).Size(14, 14)
		} else {
			ui.Icon(c, icon).FontSize(15).TextColor(fg)
		}
		ui.Text(c, text).FontSize(12).FontWeight(500).LineHeight(1.32).TextColor(fg).Grow(1).Shrink(1).MaxLines(2)
	})
}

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
		return "已关闭 · 仅对 Claude 生效，当前保持默认直通"
	}
	if d.snap.ClaudeAppFrozen {
		return "检测到节点受限或断连，已冻结桌面端防发包"
	}
	if !d.snap.ProxyPortOpen {
		if d.snap.ChannelMode == core.ChannelUpstream && !d.snap.UpstreamConfigured {
			return "请点击下方「配置」添加专属静态 IP"
		}
		return "代理通道未就绪 · 已自动阻断 Claude 联网防漏"
	}
	if d.snap.ExitRestricted {
		return fmt.Sprintf("受限出口（%s）· 已拦截 Claude 启动与发包", d.snap.ExitCountryName)
	}
	if d.snap.ExitReachable {
		if d.snap.ChannelMode == core.ChannelUpstream {
			return "仅接管 Claude 走专属 IP，不影响其他软件"
		}
		return "断梯或切香港节点即阻断，杜绝真实 IP 暴露"
	}
	return d.snap.StatusNote
}

func (d *DesktopUI) subtitleColor(p palette) ui.Color {
	if d.snap.Enabled && (!d.snap.ProxyPortOpen || d.snap.ExitRestricted || d.snap.ClaudeAppFrozen) {
		return p.orangeText
	}
	return p.secondary
}

func (d *DesktopUI) exitDisplayText() string {
	if !d.snap.ProxyPortOpen {
		if d.snap.ChannelMode == core.ChannelUpstream && !d.snap.UpstreamConfigured {
			return "待配置专属 IP"
		}
		return "通道未开启"
	}
	if !d.snap.ExitReachable {
		return "不可达"
	}
	if d.snap.ExitNodeLabel != "" {
		return fmt.Sprintf("%s · %s · %s", d.snap.ExitCountryName, d.snap.ExitIPMasked, d.snap.ExitNodeLabel)
	}
	return fmt.Sprintf("%s · %s", d.snap.ExitCountryName, d.snap.ExitIPMasked)
}

// Async UI triggers

func (d *DesktopUI) triggerToggle(enable bool) {
	d.busy = true
	d.feedback = "正在切换防直连状态…"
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
				d.feedback = "已开启保护（终端、桌面端与编辑器插件同步生效）"
				d.feedbackLevel = 1
			} else {
				d.feedback = "已关闭保护，恢复默认直通"
				d.feedbackLevel = 0
			}
		})
	}()
}

func (d *DesktopUI) triggerChannelChange(mode string) {
	d.busy = true
	d.feedback = "正在切换连接通道…"
	d.feedbackLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := d.ctrl.SetChannelMode(ctx, mode)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.feedback = "通道切换失败：" + err.Error()
				d.feedbackLevel = 2
			} else if mode == core.ChannelUpstream {
				d.feedback = "已切换至 Claude 专属静态 IP 通道（与本机梯子零冲突）"
				d.feedbackLevel = 1
			} else {
				d.feedback = fmt.Sprintf("已切换为复用本地代理端口 (127.0.0.1:%d)", snap.ProxyPort)
				d.feedbackLevel = 1
			}
		})
	}()
}

func (d *DesktopUI) triggerTestUpstreamModal() {
	u, err := d.buildUpstreamFromDraft()
	if err != nil {
		d.modalFeedback = err.Error()
		d.modalLevel = 2
		return
	}
	d.modalBusy = true
	d.modalFeedback = "正在验证专属 IP 连通性与节点属性…"
	d.modalLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		info, chainPort, err := d.ctrl.TestUpstreamCandidate(ctx, u)
		d.dispatchUI(func() {
			d.modalBusy = false
			if err != nil {
				d.modalFeedback = "测试失败：" + err.Error()
				d.modalLevel = 2
				return
			}
			if !info.Reachable {
				d.modalFeedback = "无法连通：" + info.Message
				d.modalLevel = 2
				return
			}
			via := "直连"
			if chainPort > 0 {
				via = fmt.Sprintf("借道 :%d", chainPort)
			}
			if info.Restricted {
				d.modalFeedback = fmt.Sprintf("警告：该 IP 位于受限区 %s (%s)", info.CountryName, info.MaskedIP)
				d.modalLevel = 2
				return
			}
			nodeTag := info.NodeLabel
			if nodeTag == "" {
				nodeTag = "合规节点"
			}
			d.modalFeedback = fmt.Sprintf("✓ 连通正常：%s · %s · %s (%s)", info.CountryName, info.MaskedIP, nodeTag, via)
			d.modalLevel = 1
		})
	}()
}

func (d *DesktopUI) triggerSaveUpstreamModal() {
	u, err := d.buildUpstreamFromDraft()
	if err != nil {
		d.modalFeedback = err.Error()
		d.modalLevel = 2
		return
	}
	d.modalBusy = true
	d.modalFeedback = "正在保存并启动本地零冲突中转…"
	d.modalLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		snap, err := d.ctrl.SaveUpstream(ctx, u, true)
		d.dispatchUI(func() {
			d.modalBusy = false
			d.applySnapshot(snap)
			if err != nil {
				d.modalFeedback = "保存失败：" + err.Error()
				d.modalLevel = 2
				return
			}
			d.showUpstreamModal = false
			if snap.ExitReachable && !snap.ExitRestricted {
				d.feedback = fmt.Sprintf("✓ 专属 IP 已就绪：%s (%s)", snap.ExitCountryName, snap.ExitIPMasked)
				d.feedbackLevel = 1
			} else {
				d.feedback = "已保存专属 IP：" + snap.StatusNote
				d.feedbackLevel = 2
			}
		})
	}()
}

func (d *DesktopUI) triggerPortSave(port int, auto bool) {
	d.busy = true
	d.feedback = "正在检测本地代理通道…"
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

func (d *DesktopUI) triggerPolicyToggle(key string, enabled bool) {
	d.busy = true
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdateGuardPolicy(ctx, key, enabled)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.feedback = "策略更新失败：" + err.Error()
				d.feedbackLevel = 2
				return
			}
			d.feedback = "守护策略已更新"
			d.feedbackLevel = 1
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
	d.feedback = "正在执行四合一防漏体检（IPv4/IPv6/节点属性/分流一致性）…"
	d.feedbackLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		res := d.ctrl.RunSelfTest(ctx)
		d.dispatchUI(func() {
			d.busy = false
			if !res.DirectLeakBlocked || !res.IPv6LeakBlocked {
				d.feedback = "自检未通过：" + res.DirectDetail
				d.feedbackLevel = 2
			} else if !res.RouteConsistent {
				d.feedback = res.RouteDetail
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
	d.feedback = "正在核验出口并启动受保护的 Claude…"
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
				d.feedback = "已按防直连与虚拟时区参数安全启动 Claude"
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
			d.feedback = "已彻底还原终端、编辑器与本地配置"
			d.feedbackLevel = 0
		})
	}()
}
