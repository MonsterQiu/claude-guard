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
	PanelWidth  = 408
	PanelHeight = 488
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
	}
}

// RenderPreview generates an offscreen @2x Retina image of the control panel for visual verification.
func RenderPreview(snap core.StatusSnapshot, portMode int, feedback string, level int) *image.RGBA {
	d := &DesktopUI{
		snap:          snap,
		switchOn:      snap.Enabled,
		portMode:      portMode,
		portInput:     strconv.Itoa(snap.ProxyPort),
		feedback:      feedback,
		feedbackLevel: level,
	}
	return ui.Render(d.View, PanelWidth, PanelHeight, 2.0)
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
	win := mygo.NewWindow(mygo.WindowOptions{
		Title:             "Claude Guard",
		Width:             PanelWidth,
		Height:            PanelHeight,
		Hidden:            true,
		DisableResize:     true,
		DisableMaximize:   true,
		DisableFullScreen: true,
		Content:           ui.View(d.View),
	})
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

// View renders the restrained single-focus utility panel.
func (d *DesktopUI) View(c *ui.Context) {
	t, canvasBg, cardBg := d.tunedPalette(*c.Theme())
	c.SetTheme(&t)
	c.Root().Background(canvasBg)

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

	ui.Column(c).Fill().Padding(18, 20, 14, 20).Children(func() {
		// Top section stack
		ui.Column(c).Gap(12).Children(func() {
			// 1. Header bar
			ui.Row(c).AlignItems(ui.Center).Gap(9).Children(func() {
				icon := ShieldOffSVG
				iconCol := t.TextMuted
				if d.snap.Enabled {
					icon = ShieldSVG
					iconCol = t.Success
				}
				ui.Icon(c, icon).FontSize(19).TextColor(iconCol)
				ui.Text(c, "Claude Guard").FontSize(15).Bold().Grow(1)

				dotCol, badgeText := d.statusPillColors(t)
				ui.Row(c).AlignItems(ui.Center).Gap(6).Padding(4, 10).Radius(6).
					Background(cardBg).Border(1, t.Border).Children(func() {
					ui.Box(c).Size(7, 7).Radius(4).Background(dotCol)
					ui.Text(c, badgeText).FontSize(11.5).TextColor(t.Text)
				})
			})

			// 2. Primary Focus Card: Master Anti-Leak Switch
			ui.Column(c).Padding(14, 16).Gap(6).Radius(10).
				Background(cardBg).Border(1, t.Border).Children(func() {
				ui.Row(c).AlignItems(ui.Center).Gap(12).Children(func() {
					ui.Column(c).Grow(1).Gap(3).Children(func() {
						ui.Text(c, "防直连保护").FontSize(14).Bold()
						ui.Text(c, d.primarySubtitle()).FontSize(12).TextColor(d.subtitleColor(t)).SingleLine()
					})
					if ui.Switch(c, &d.switchOn).Disabled(d.busy).Label("防直连保护").Changed() {
						d.triggerToggle(d.switchOn)
					}
				})
			})

			// 3. Connection & Environment Facts Card
			ui.Column(c).Padding(12, 16).Gap(10).Radius(10).
				Background(cardBg).Border(1, t.Border).Children(func() {
				ui.Row(c).AlignItems(ui.Center).Gap(8).Children(func() {
					ui.Text(c, "代理端口").FontSize(12).TextColor(t.TextMuted).Grow(1)
					if ui.Segmented(c, &d.portMode, "自动识别", "手动指定").FontSize(11.5).Changed() {
						if d.portMode == 0 {
							d.triggerPortSave(0, true)
						}
					}
				})

				if d.portMode == 1 {
					ui.Row(c).AlignItems(ui.Center).Gap(8).Children(func() {
						ui.Text(c, "127.0.0.1 :").FontSize(12).TextColor(t.TextMuted)
						sub := ui.TextInput(c, &d.portInput).Grow(1).FontSize(12).Placeholder("例如 7890").Label("本地代理端口")
						saveClicked := ui.Button(c, "应用").FontSize(12).Disabled(d.busy).Clicked()
						if saveClicked || sub.Submitted() {
							if p, err := strconv.Atoi(strings.TrimSpace(d.portInput)); err == nil && p > 0 && p <= 65535 {
								d.triggerPortSave(p, false)
							} else {
								d.feedback = "端口号需在 1 ~ 65535 之间"
								d.feedbackLevel = 2
							}
						}
					})
				} else {
					portLabel := "未检测到监听端口"
					if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
						portLabel = fmt.Sprintf("127.0.0.1:%d (正常监听)", d.snap.ProxyPort)
					}
					d.kvRow(c, t, "当前通道", portLabel, !d.snap.ProxyPortOpen && d.snap.Enabled)
				}

				ui.Divider(c)
				d.kvRow(c, t, "出口地区", d.exitDisplayText(), d.snap.ExitRestricted)
				d.kvRow(c, t, "虚拟网卡", d.tunDisplayText(), false)
				d.kvRow(c, t, "终端 CLI", d.cliDisplayText(), false)
			})

			// 4. Concise Status / Self-Test Strip
			if d.feedback != "" {
				stripBg := cardBg
				stripBorder := t.Border
				fbCol := t.TextMuted
				if d.feedbackLevel == 1 {
					stripBg = ui.RGBA(22, 163, 74, 0.07)
					stripBorder = ui.RGBA(22, 163, 74, 0.25)
					fbCol = t.Success
				} else if d.feedbackLevel == 2 {
					stripBg = ui.RGBA(220, 38, 38, 0.07)
					stripBorder = ui.RGBA(220, 38, 38, 0.25)
					fbCol = t.Danger
				}
				ui.Row(c).Padding(8, 12).Radius(8).Background(stripBg).Border(1, stripBorder).Children(func() {
					ui.Text(c, d.feedback).FontSize(11.5).TextColor(fbCol).Grow(1)
				})
			}
		})

		// Unconditional flexible spacer keeps action bar & footer pinned steadily at the bottom
		ui.Spacer(c)

		// Bottom Actions & Quiet Footer
		ui.Column(c).Gap(10).Children(func() {
			ui.Row(c).Gap(8).Children(func() {
				if ui.Button(c, "刷新状态").Background(cardBg).Disabled(d.busy).Clicked() {
					d.triggerRefresh()
				}
				if ui.Button(c, "防漏自检").Background(cardBg).Disabled(d.busy).Clicked() {
					d.triggerSelfTest()
				}
				ui.Spacer(c)
				if ui.PrimaryButton(c, "安全打开 Claude").Disabled(d.busy).Clicked() {
					d.triggerOpenClaude()
				}
			})

			ui.Divider(c)
			ui.Row(c).AlignItems(ui.Center).Gap(10).Children(func() {
				if ui.ButtonBase(c).Padding(2, 4).Radius(4).Children(func() {
					ui.Text(c, "还原并卸载").FontSize(11).TextColor(t.TextMuted)
				}).Clicked() {
					d.confirmUninstall = true
				}
				ui.Spacer(c)
				if d.snap.UpdatedAt != "" {
					ui.Text(c, "更新于 "+d.snap.UpdatedAt).FontSize(11).TextColor(t.TextMuted)
				}
				if ui.ButtonBase(c).Padding(2, 4).Radius(4).Children(func() {
					ui.Text(c, "退出").FontSize(11).TextColor(t.TextMuted)
				}).Clicked() {
					d.quitting = true
					mygo.App.Quit()
				}
			})
		})
	})
}

func (d *DesktopUI) kvRow(c *ui.Context, t ui.Theme, k, v string, warn bool) {
	valCol := t.Text
	if warn {
		valCol = t.Danger
	}
	ui.Row(c).AlignItems(ui.Center).Gap(12).Children(func() {
		ui.Text(c, k).FontSize(12).TextColor(t.TextMuted)
		ui.Spacer(c)
		ui.Text(c, v).FontSize(12).TextColor(valCol).SingleLine()
	})
}

func (d *DesktopUI) tunedPalette(base ui.Theme) (t ui.Theme, canvasBg ui.Color, cardBg ui.Color) {
	t = base
	t.Radius = 8
	t.FontSize = 12.5
	if t.Dark {
		canvasBg = ui.RGB(20, 20, 23)
		cardBg = ui.RGB(28, 28, 32)
		t.Background = ui.RGB(28, 28, 32)
		t.Surface = ui.RGB(38, 38, 44)
		t.SurfaceHover = ui.RGB(48, 48, 55)
		t.SurfacePressed = ui.RGB(56, 56, 64)
		t.Border = ui.RGB(56, 56, 62)
		t.Text = ui.RGB(242, 242, 244)
		t.TextMuted = ui.RGB(154, 154, 164)
		t.Accent = ui.RGB(37, 99, 235)
		t.AccentHover = ui.RGB(59, 130, 246)
		t.AccentPressed = ui.RGB(29, 78, 216)
		t.AccentText = ui.RGB(255, 255, 255)
		t.Success = ui.RGB(34, 197, 94)
		t.Danger = ui.RGB(239, 68, 68)
	} else {
		canvasBg = ui.RGB(245, 245, 247)
		cardBg = ui.RGB(255, 255, 255)
		// Keep t.Background = #ffffff and t.Surface = #f2f2f5 so Segmented & TextInput render crisp recessed tracks
		t.Background = ui.RGB(255, 255, 255)
		t.Surface = ui.RGB(242, 242, 245)
		t.SurfaceHover = ui.RGB(232, 232, 237)
		t.SurfacePressed = ui.RGB(222, 222, 228)
		t.Border = ui.RGB(226, 226, 231)
		t.Text = ui.RGB(24, 24, 27)
		t.TextMuted = ui.RGB(113, 113, 122)
		t.Accent = ui.RGB(37, 99, 235)
		t.AccentHover = ui.RGB(29, 78, 216)
		t.AccentPressed = ui.RGB(30, 64, 175)
		t.AccentText = ui.RGB(255, 255, 255)
		t.Success = ui.RGB(22, 163, 74)
		t.Danger = ui.RGB(220, 38, 38)
	}
	return t, canvasBg, cardBg
}

func (d *DesktopUI) statusPillColors(t ui.Theme) (ui.Color, string) {
	if !d.snap.Enabled {
		return t.TextMuted, "未启用"
	}
	if d.snap.ClaudeAppFrozen {
		return t.Danger, "急停保护中"
	}
	if !d.snap.ProxyPortOpen || !d.snap.ExitReachable || d.snap.ExitRestricted {
		return t.Danger, "已阻断风险连接"
	}
	return t.Success, "防直连已生效"
}

func (d *DesktopUI) primarySubtitle() string {
	if !d.snap.Enabled {
		return "关闭状态 · Claude 终端与桌面端按系统默认直通"
	}
	if !d.snap.ProxyPortOpen {
		return "代理未运行 · 已自动阻断 Claude 联网防泄漏"
	}
	if d.snap.ExitRestricted {
		return fmt.Sprintf("受限出口 (%s) · 已阻止启动 Claude", d.snap.ExitCountryName)
	}
	if d.snap.ExitReachable {
		return "代理断开时自动阻断连接，防止回退国内宽带直连"
	}
	return d.snap.StatusNote
}

func (d *DesktopUI) subtitleColor(t ui.Theme) ui.Color {
	if d.snap.Enabled && (!d.snap.ProxyPortOpen || d.snap.ExitRestricted) {
		return t.Danger
	}
	return t.TextMuted
}

func (d *DesktopUI) exitDisplayText() string {
	if !d.snap.ProxyPortOpen {
		return "代理未开启"
	}
	if !d.snap.ExitReachable {
		return "不可达"
	}
	return fmt.Sprintf("%s (%s)", d.snap.ExitCountryName, d.snap.ExitIPMasked)
}

func (d *DesktopUI) tunDisplayText() string {
	if d.snap.TunActive && d.snap.TunInterface != "" {
		return d.snap.TunInterface + " (已接管默认路由)"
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
	return "已安装 (当前直通)"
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
