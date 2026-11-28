package uiapp

import (
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"claude-guard-desktop/internal/core"
)

// ── 概览 Overview ────────────────────────────────────────────────────────────

func (d *DesktopUI) overviewPage(c *ui.Context, p palette) {
	d.heroCard(c, p)

	portTone, exitTone, tunTone, cliTone := toneNeutral, toneNeutral, toneNeutral, toneNeutral
	portValue, portCaption := "—", "未检测到监听端口"
	if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
		portValue, portTone = fmt.Sprintf("127.0.0.1:%d", d.snap.ProxyPort), toneGood
		portCaption = "自动识别 · 监听中"
		if !d.snap.AutoPort {
			portCaption = "手动指定 · 监听中"
		}
	} else if d.snap.Enabled {
		portTone = toneWarn
	}

	exitValue, exitCaption := "—", "代理未开启"
	switch {
	case d.snap.ExitReachable:
		exitValue = d.snap.ExitCountry + " · " + d.snap.ExitIPMasked
		exitCaption, exitTone = d.snap.ExitCountryName+" · 受支持地区", toneGood
		if d.snap.ExitRestricted {
			exitCaption, exitTone = d.snap.ExitCountryName+" · 受限高危地区", toneBad
		}
		if d.snap.ExitLatencyMs > 0 {
			exitCaption += fmt.Sprintf(" · %dms", d.snap.ExitLatencyMs)
		}
	case d.snap.ProxyPortOpen:
		exitCaption, exitTone = "出口不可达", toneWarn
	}

	tunValue, tunCaption := "—", "未激活"
	if d.snap.TunActive && d.snap.TunInterface != "" {
		tunValue, tunCaption, tunTone = d.snap.TunInterface, "已接管默认路由", toneGood
	} else if d.snap.ProxyPortOpen {
		tunCaption = "仅本地代理端口"
	}

	cliValue, cliCaption := "MISSING", "未检测到 claude 命令"
	if d.snap.ClaudeCLIPath != "" {
		cliValue, cliCaption = "PASSTHRU", "已安装 · 当前直通"
		if d.snap.Enabled {
			cliValue, cliCaption, cliTone = "SANDBOXED", "已挂载防直连沙盒", toneGood
		}
	} else if d.snap.Enabled {
		cliTone = toneWarn
	}

	ui.Row(c).Gap(12).Children(func() {
		statTile(c, p, LinkSVG, "本地代理", "PROXY", portValue, portCaption, portTone)
		statTile(c, p, GlobeSVG, "出口节点", "EXIT", exitValue, exitCaption, exitTone)
	})
	ui.Row(c).Gap(12).Children(func() {
		statTile(c, p, ChipSVG, "虚拟网卡", "TUN", tunValue, tunCaption, tunTone)
		statTile(c, p, PromptSVG, "终端 CLI", "SHIM", cliValue, cliCaption, cliTone)
	})

	cardX(c, p, LogSVG, "最近活动", func() {
		link := ui.ButtonBase(c).Label("查看全部日志").Padding(2, 6).Gap(5).Radius(5).AlignItems(ui.Center).Cursor(ui.CursorPointer)
		col := p.secondary
		if link.Hovered() {
			col = p.accent
			link.Background(p.hover)
		}
		link.Children(func() {
			ui.Text(c, "全部日志").FontSize(12).TextColor(col).SingleLine()
			ui.Icon(c, ArrowSVG).FontSize(12).TextColor(col)
		})
		if link.Clicked() {
			d.page = pageDiag
		}
	}, func() {
		recent := d.events
		if len(recent) > 3 {
			recent = recent[len(recent)-3:]
		}
		if len(recent) == 0 {
			emptyState(c, p, "暂无活动 · 开关保护、自检或启动 Claude 后会记录在这里")
		}
		for i := len(recent) - 1; i >= 0; i-- {
			if i < len(recent)-1 {
				rowSeparator(c, p)
			}
			eventRow(c, p, recent[i])
		}
	})
}

// heroCard is the protection state over a blueprint dot grid, with the master switch.
func (d *DesktopUI) heroCard(c *ui.Context, p palette) {
	tn, word, title := d.statusTone()
	base, fg := p.tint(tn)
	icon := GuardOffSVG
	switch tn {
	case toneGood:
		icon = GuardOnSVG
	case toneWarn, toneBad:
		icon = GuardAlertSVG
	}
	ui.Row(c).Padding(16, 18).Gap(16).AlignItems(ui.Center).Radius(12).Background(p.card).Border(1, p.cardEdge).
		Draw(dotGrid(p.label.Alpha(0.07), 14)).Children(func() {
		glyphTile(c, p, "hero-tile", icon, &base, 56, 14, 30)
		ui.Column(c).Grow(1).Shrink(1).Gap(4).Children(func() {
			eyebrow(c, "STATUS · "+word, fg).FontWeight(600)
			ui.Text(c, title).FontSize(17).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Text(c, d.primarySubtitle()).FontSize(12.5).LineHeight(1.35).TextColor(d.subtitleColor(p)).MaxLines(2)
		})
		if toggleSwitch(c, p, &d.switchOn, "防直连保护", d.busy).Changed() {
			d.triggerToggle(d.switchOn)
		}
	})
}

// statTile is one metric: label and mono tag, a mono value, and a status caption.
func statTile(c *ui.Context, p palette, icon *ui.SVG, label, tag, value, caption string, tn tone) {
	base, _ := p.tint(tn)
	valCol := p.label
	if tn == toneBad {
		valCol = p.redText
	}
	ui.Column(c).Grow(1).Basis(0).Shrink(1).Padding(12, 14).Gap(7).Radius(10).Background(p.card).Border(1, p.cardEdge).Children(func() {
		ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon).FontSize(14).TextColor(p.secondary)
			ui.Text(c, label).FontSize(12).TextColor(p.secondary).SingleLine()
			ui.Spacer(c)
			eyebrow(c, tag, p.tertiary)
		})
		mono(c, value, 15, valCol).FontWeight(600).TruncateMiddle()
		ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(6, 6).Radius(1).Background(base)
			ui.Text(c, caption).FontSize(11.5).TextColor(p.secondary).SingleLine().Shrink(1)
		})
	})
}

func emptyState(c *ui.Context, p palette, text string) {
	ui.Row(c).Padding(14).Children(func() {
		ui.Text(c, text).FontSize(12).TextColor(p.tertiary)
	})
}

// eventRow is one activity line: mono time, level tag and message.
func eventRow(c *ui.Context, p palette, e logEvent) {
	_, fg := p.tint(e.tone)
	tag := map[tone]string{toneGood: "OK", toneWarn: "WARN", toneBad: "ERR", toneNeutral: "INFO"}[e.tone]
	ui.Row(c).Padding(8, 14).Gap(12).AlignItems(ui.Center).Children(func() {
		mono(c, e.at, 11.5, p.tertiary).Shrink(0)
		ui.Row(c).Width(40).Padding(1, 0).Radius(4).Background(fg.Alpha(0.12)).Shrink(0).Justify(ui.Center).Children(func() {
			mono(c, tag, 10, fg).FontWeight(600).Shrink(0)
		})
		ui.Text(c, e.text).FontSize(12.5).TextColor(p.label).SingleLine().Grow(1).Shrink(1).Tooltip(e.text)
	})
}

// ── 网络 Network ─────────────────────────────────────────────────────────────

func (d *DesktopUI) networkPage(c *ui.Context, p palette) {
	card(c, p, PortSVG, "本地代理端口", "PROXY", func() {
		row(c, p, "识别方式", func() {
			if segmented(c, p, &d.portMode, "端口识别方式", "自动识别", "手动指定") && d.portMode == 0 {
				d.triggerPortSave(0, true)
			}
		})
		rowSeparator(c, p)
		if d.portMode == 1 {
			row(c, p, "手动端口", func() {
				mono(c, "127.0.0.1:", 12.5, p.secondary)
				field := ui.TextInput(c, &d.portInput).Width(80).Font(monoFont).FontSize(12.5).Padding(4, 9).Radius(6).
					Background(p.fill).Border(1, p.cardEdge).Placeholder("7890").Label("本地代理端口")
				if button(c, p, buttonPrimary, nil, "应用", d.busy).Clicked() || field.Submitted() {
					if port, err := strconv.Atoi(strings.TrimSpace(d.portInput)); err == nil && port > 0 && port <= 65535 {
						d.triggerPortSave(port, false)
					} else {
						d.report(toneBad, "端口号需在 1 ~ 65535 之间")
					}
				}
			})
		} else {
			value := "—"
			if d.snap.ProxyPort > 0 {
				value = fmt.Sprintf("127.0.0.1:%d", d.snap.ProxyPort)
			}
			kvRow(c, p, "当前通道", value, true, p.label)
		}
		rowSeparator(c, p)
		row(c, p, "监听状态", func() {
			switch {
			case d.snap.ProxyPortOpen:
				badge(c, p, toneGood, "监听中")
			case d.snap.Enabled:
				badge(c, p, toneWarn, "未监听 · 已阻断联网")
			default:
				badge(c, p, toneNeutral, "未监听")
			}
		})
		rowSeparator(c, p)
		row(c, p, "端口协议", func() {
			switch core.ProxyProtocol(d.snap.ProxyProtocol) {
			case core.ProtoMixed:
				badge(c, p, toneGood, "HTTP + SOCKS5")
			case core.ProtoHTTP:
				badge(c, p, toneGood, "HTTP")
			case core.ProtoSOCKS5:
				badge(c, p, toneWarn, "仅 SOCKS5 · 终端 claude 需 HTTP 端口")
			default:
				badge(c, p, toneNeutral, "未识别")
			}
		})
	})

	card(c, p, GlobeSVG, "出口节点", "EXIT NODE", func() {
		ip, region, latency := "—", "—", "—"
		if d.snap.ExitReachable {
			ip = d.snap.ExitIPMasked
			region = fmt.Sprintf("%s (%s)", d.snap.ExitCountryName, d.snap.ExitCountry)
			if d.snap.ExitLatencyMs > 0 {
				latency = fmt.Sprintf("%d ms", d.snap.ExitLatencyMs)
			}
		}
		kvRow(c, p, "出口 IP", ip, true, p.label)
		rowSeparator(c, p)
		kvRow(c, p, "国家 / 地区", region, false, p.label)
		rowSeparator(c, p)
		row(c, p, "地区策略", func() {
			switch {
			case !d.snap.ExitReachable:
				badge(c, p, toneNeutral, "未探测")
			case d.snap.ExitRestricted:
				badge(c, p, toneBad, "受限高危地区")
			default:
				badge(c, p, toneGood, "受支持地区")
			}
		})
		rowSeparator(c, p)
		kvRow(c, p, "探测延迟", latency, true, p.label)
		if note := strings.TrimSpace(d.snap.StatusNote); note != "" {
			rowSeparator(c, p)
			kvRow(c, p, "探测说明", note, false, p.secondary)
		}
	})

	card(c, p, ChipSVG, "虚拟网卡", "TUN", func() {
		iface := "—"
		if d.snap.TunInterface != "" {
			iface = d.snap.TunInterface
		}
		kvRow(c, p, "接口", iface, true, p.label)
		rowSeparator(c, p)
		row(c, p, "默认路由", func() {
			switch {
			case d.snap.TunActive:
				badge(c, p, toneGood, "已接管")
			case d.snap.ProxyPortOpen:
				badge(c, p, toneNeutral, "仅本地代理端口")
			default:
				badge(c, p, toneNeutral, "未激活")
			}
		})
	})
}

// ── 防护 Guard ───────────────────────────────────────────────────────────────

func (d *DesktopUI) guardPage(c *ui.Context, p palette) {
	card(c, p, NavGuardSVG, "防护引擎", "ENGINE", func() {
		row(c, p, "防直连保护", func() {
			if toggleSwitch(c, p, &d.switchOn, "防直连保护", d.busy).Changed() {
				d.triggerToggle(d.switchOn)
			}
		})
		rowSeparator(c, p)
		row(c, p, "急停守护进程", func() {
			if d.snap.WatchdogActive {
				badge(c, p, toneGood, "运行中")
			} else {
				badge(c, p, toneNeutral, "未运行")
			}
		})
		rowSeparator(c, p)
		lock := d.snap.KernelLockMode
		if lock == "" {
			lock = "—"
		}
		stackRow(c, p, "内核锁模式", lock)
	})

	card(c, p, PromptSVG, "终端 · Claude Code", "CLI", func() {
		path := d.snap.ClaudeCLIPath
		if path == "" {
			path = "未检测到 claude 命令"
		}
		kvRow(c, p, "可执行文件", path, d.snap.ClaudeCLIPath != "", p.label)
		rowSeparator(c, p)
		row(c, p, "接管状态", func() {
			switch {
			case d.snap.ClaudeCLIPath == "":
				badge(c, p, toneNeutral, "未安装")
			case d.snap.Enabled:
				badge(c, p, toneGood, "已挂载防直连沙盒")
			default:
				badge(c, p, toneNeutral, "当前直通")
			}
		})
	})

	card(c, p, AppSVG, "桌面端 · Claude", "DESKTOP", func() {
		path := d.snap.ClaudeAppPath
		if path == "" {
			path = "未安装"
		}
		kvRow(c, p, "安装位置", path, d.snap.ClaudeAppPath != "", p.label)
		rowSeparator(c, p)
		row(c, p, "运行状态", func() {
			switch {
			case d.snap.ClaudeAppFrozen:
				badge(c, p, toneBad, "已急停冻结")
			case d.snap.ClaudeAppRunning:
				badge(c, p, toneGood, "运行中")
			case d.snap.ClaudeAppInstalled:
				badge(c, p, toneNeutral, "未运行")
			default:
				badge(c, p, toneNeutral, "未安装")
			}
		})
	})

	leakDesc := "终端 claude 由 Seatbelt 内核沙盒锁死本地代理端口；桌面端断梯瞬间 SIGSTOP 冻结，恢复后自动唤醒"
	if runtime.GOOS == "windows" {
		leakDesc = "claude.cmd 垫片与桌面端代理硬锁；断网瞬间挂起桌面端，管理员模式追加 WFP 动态内核规则"
	}
	card(c, p, ScanSVG, "防护机制", "HOW IT WORKS", func() {
		mechanism(c, p, "m1", ScanSVG, "启动前地域预检", "未开代理或节点位于受限地区时，直接阻止启动终端 claude 与桌面端 Claude")
		rowSeparator(c, p)
		mechanism(c, p, "m2", KillSVG, "运行中断梯防漏", leakDesc)
		rowSeparator(c, p)
		mechanism(c, p, "m3", RestoreSVG, "随时开关 · 无痕还原", "关闭保护即恢复直通；「系统」页可一键清除垫片与本地配置")
	})
}

func mechanism(c *ui.Context, p palette, key string, icon *ui.SVG, title, desc string) {
	ui.Row(c).Padding(12, 14).Gap(12).AlignItems(ui.Start).Children(func() {
		glyphTile(c, p, key, icon, nil, 30, 7, 16)
		ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
			ui.Text(c, title).FontSize(13).FontWeight(500).TextColor(p.label).SingleLine()
			ui.Text(c, desc).FontSize(12).LineHeight(1.45).TextColor(p.secondary)
		})
	})
}

// ── 诊断 Diagnostics ─────────────────────────────────────────────────────────

func (d *DesktopUI) diagnosticsPage(c *ui.Context, p palette) {
	d.terminal(c, p)

	card(c, p, LogSVG, "事件日志", fmt.Sprintf("%d EVENTS", len(d.events)), func() {
		if len(d.events) == 0 {
			emptyState(c, p, "暂无事件")
			return
		}
		for i := len(d.events) - 1; i >= 0; i-- {
			if i < len(d.events)-1 {
				rowSeparator(c, p)
			}
			eventRow(c, p, d.events[i])
		}
	})
}

// terminal shows the leak drill as a CLI session, dark in either appearance.
func (d *DesktopUI) terminal(c *ui.Context, p palette) {
	prompt := ui.Hex("#3ee6c4")
	ui.Column(c).Radius(10).Background(p.termBg).Border(1, p.termEdge).Clip().Children(func() {
		// Title bar
		ui.Row(c).Padding(9, 12).Gap(10).AlignItems(ui.Center).Background(ui.RGBA(255, 255, 255, 0.03)).Children(func() {
			ui.Row(c).Gap(6).Children(func() {
				for _, col := range []string{"#ff5f57", "#febc2e", "#28c840"} {
					ui.Box(c).Size(9, 9).Radius(5).Background(ui.Hex(col).Alpha(0.85))
				}
			})
			mono(c, "zsh — claude-guard test", 11, p.termDim).Grow(1).TextAlign(ui.Center)
			stamp := "never run"
			if d.lastTestAt != "" {
				stamp = "last run " + d.lastTestAt
			}
			mono(c, stamp, 10.5, p.termDim)
		})
		ui.Box(c).Height(1).Background(p.termEdge)

		ui.Column(c).Padding(12, 14, 14, 14).Gap(5).Children(func() {
			line := func(parts ...termSpan) {
				spans := make([]ui.Span, len(parts))
				for i, s := range parts {
					spans[i] = ui.Span{Text: s.text, Color: s.color}
				}
				ui.RichText(c, spans...).Font(monoFont).FontSize(12).LineHeight(1.5).PreserveSpaces()
			}
			line(termSpan{"$ ", prompt}, termSpan{"claude-guard test --leak-drill", p.termText})

			switch {
			case d.testing:
				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Spinner(c).Size(12, 12).TextColor(prompt)
					mono(c, "running leak drill… (不访问 Anthropic)", 12, p.termDim)
				})
			case d.lastTest == nil:
				line(termSpan{"# 模拟一次裸连并验证代理通道与出口地区，全程不访问 Anthropic", p.termDim})
				line(termSpan{"# 点击右上角「运行自检」开始", p.termDim})
			default:
				res := d.lastTest
				direct, proxy := toneBad, toneWarn
				switch {
				case !res.DirectVerified:
					direct = toneWarn
				case res.DirectLeakBlocked:
					direct = toneGood
				}
				switch {
				case res.ProxyPassOK:
					proxy = toneGood
				case res.ExitRestricted:
					proxy = toneBad
				}
				status := func(tn tone) string {
					return map[tone]string{toneGood: "PASS", toneWarn: "WARN", toneBad: "FAIL"}[tn]
				}
				check := func(n int, name, label string, tn tone, detail string) {
					line(termSpan{fmt.Sprintf("[%d/2] ", n), p.termDim}, termSpan{name, p.termText},
						termSpan{" ········ ", p.termDim}, termSpan{label, termTint(tn)})
					line(termSpan{"      ↳ ", p.termDim}, termSpan{detail, p.termDim})
				}
				directLabel := status(direct)
				if !res.DirectVerified {
					directLabel = "UNVERIFIED"
				}
				check(1, "direct-leak", directLabel, direct, res.DirectDetail)
				check(2, "proxy-pass ", status(proxy), proxy, res.ProxyDetail)

				passed, worst := 0, toneGood
				for _, tn := range []tone{direct, proxy} {
					if tn == toneGood {
						passed++
					}
					if tn > worst {
						worst = tn
					}
				}
				sum := map[tone]string{toneGood: "✓", toneWarn: "!", toneBad: "✗"}[worst]
				line(termSpan{fmt.Sprintf("%s %d/2 checks passed · %.2fs", sum, passed, d.lastTestDuration.Seconds()), termTint(worst)})
			}
			if !d.testing {
				ui.Box(c).Size(7, 14).Background(prompt.Alpha(0.85)).Margin(2, 0, 0, 0)
			}
		})
	})
}

type termSpan struct {
	text  string
	color ui.Color
}

// ── 系统 System ──────────────────────────────────────────────────────────────

func (d *DesktopUI) systemPage(c *ui.Context, p palette) {
	card(c, p, AboutSVG, "关于", "ABOUT", func() {
		kvRow(c, p, "版本", "v"+core.Version, true, p.label)
		rowSeparator(c, p)
		kvRow(c, p, "平台", runtime.GOOS+"/"+runtime.GOARCH, true, p.label)
		rowSeparator(c, p)
		kvRow(c, p, "配置目录", core.HomeDir(), true, p.label)
		rowSeparator(c, p)
		kvRow(c, p, "安全时区", d.cfg.SafeTimezone, true, p.label)
		rowSeparator(c, p)
		row(c, p, "受限地区拦截", func() {
			if d.cfg.BlockRestrictedRegions {
				badge(c, p, toneGood, "已开启")
			} else {
				badge(c, p, toneNeutral, "已关闭")
			}
		})
	})

	codes := make([]string, 0, len(core.RestrictedRegions))
	for cc := range core.RestrictedRegions {
		codes = append(codes, cc)
	}
	sort.Strings(codes)
	card(c, p, FlagSVG, "受限地区清单", fmt.Sprintf("%d REGIONS", len(codes)), func() {
		ui.Row(c).Wrap().Gap(6).Padding(12, 14).Children(func() {
			for _, cc := range codes {
				ui.Row(c).Gap(6).Padding(3, 8).Radius(6).Background(p.fill).Border(1, p.cardEdge).AlignItems(ui.Center).Children(func() {
					mono(c, cc, 11, p.redText).FontWeight(600)
					ui.Text(c, core.RestrictedRegions[cc]).FontSize(12).TextColor(p.label).SingleLine()
				})
			}
		})
	})

	card(c, p, TrashSVG, "维护", "DANGER ZONE", func() {
		action(c, p, "还原并卸载", "关闭保护、移除终端 claude 垫片并清空本地配置", func() {
			if button(c, p, buttonDanger, TrashSVG, "还原并卸载", d.busy).Clicked() {
				d.confirmUninstall = true
			}
		})
		rowSeparator(c, p)
		action(c, p, "退出 Claude Guard", "关闭托盘常驻进程，内核规则与急停守护随之释放", func() {
			if button(c, p, buttonPlain, PowerSVG, "退出", false).Clicked() {
				d.quitting = true
				mygo.App.Quit()
			}
		})
	})
}

// action is a row with a title, a description and a trailing control.
func action(c *ui.Context, p palette, title, desc string, trailing func()) {
	ui.Row(c).Padding(12, 14).Gap(12).AlignItems(ui.Center).Children(func() {
		ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
			ui.Text(c, title).FontSize(13).FontWeight(500).TextColor(p.label).SingleLine()
			ui.Text(c, desc).FontSize(12).TextColor(p.secondary)
		})
		trailing()
	})
}

// ── Shared state text ────────────────────────────────────────────────────────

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
