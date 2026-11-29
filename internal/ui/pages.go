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
	if d.snap.ChannelMode == core.ChannelUpstream {
		if d.snap.RelayActive && d.snap.RelayPort > 0 {
			portValue, portTone = fmt.Sprintf("127.0.0.1:%d", d.snap.RelayPort), toneGood
			if d.snap.LocalChainPort > 0 {
				portCaption = fmt.Sprintf("专属 IP · 借道本地 :%d", d.snap.LocalChainPort)
			} else {
				portCaption = "专属 IP · 零冲突隔离"
			}
		} else {
			portCaption = "待配置专属静态 IP"
			if d.snap.Enabled {
				portTone = toneWarn
			}
		}
	} else if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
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
		exitCaption, exitTone = d.snap.ExitCountryName, toneGood
		if d.snap.ExitNodeLabel != "" {
			exitCaption += " · " + d.snap.ExitNodeLabel
		} else {
			exitCaption += " · 受支持地区"
		}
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
	if d.snap.EffectiveTimezone != "" {
		tunCaption += " · " + d.snap.EffectiveTimezone
	}

	cliValue, cliCaption := "MISSING", "未检测到 claude 命令"
	if d.snap.ClaudeCLIPath != "" {
		cliValue, cliCaption = "PASSTHRU", "已安装 · 当前直通"
		if d.snap.Enabled {
			cliValue, cliCaption, cliTone = "SANDBOXED", "已挂载防直连沙盒", toneGood
			if len(d.snap.ProtectedIDEs) > 0 && d.snap.ProtectIDEExtensions {
				cliCaption += " + IDE"
			}
		}
	} else if d.snap.Enabled {
		cliTone = toneWarn
	}

	ui.Row(c).Gap(12).Children(func() {
		statTile(c, p, LinkSVG, "连接通道", "CHANNEL", portValue, portCaption, portTone)
		statTile(c, p, GlobeSVG, "出口节点", "EXIT", exitValue, exitCaption, exitTone)
	})
	ui.Row(c).Gap(12).Children(func() {
		statTile(c, p, ChipSVG, "网卡与时区", "TUN & TZ", tunValue, tunCaption, tunTone)
		statTile(c, p, PromptSVG, "终端与插件", "SHIM", cliValue, cliCaption, cliTone)
	})

	d.trafficAndExpiryBar(c, p)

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

func (d *DesktopUI) trafficAndExpiryBar(c *ui.Context, p palette) {
	ui.Row(c).Padding(9, 14).Gap(8).AlignItems(ui.Center).Radius(10).Background(p.card).Border(1, p.cardEdge).Children(func() {
		ui.Icon(c, UpDownSVG).FontSize(14).TextColor(p.secondary).Shrink(0)
		ui.Text(c, "守护流量").FontSize(12.5).TextColor(p.secondary).SingleLine().Shrink(0)
		mono(c, fmt.Sprintf("今日 %s / 累计 %s", core.FormatBytes(d.snap.TodayTrafficBytes), core.FormatBytes(d.snap.TotalTrafficBytes)), 12.5, p.label).FontWeight(500).Shrink(0)
		if d.snap.BlockedDomainCount > 0 {
			mono(c, fmt.Sprintf("· 拦截旁路 %d", d.snap.BlockedDomainCount), 11.5, p.tertiary).Shrink(0)
		}
		ui.Spacer(c)
		if d.snap.UsingBackupIP {
			badge(c, p, toneWarn, "备用节点容灾")
		}
		if d.snap.ExpiresAt != "" {
			d.expiryBadge(c, p)
		} else if d.snap.ChannelMode == core.ChannelUpstream && d.snap.AllowClaudeOnly {
			badge(c, p, toneGood, "仅 Claude 域名放行")
		}
	})
}

func (d *DesktopUI) expiryBadge(c *ui.Context, p palette) {
	if d.snap.ExpiresAt == "" {
		return
	}
	switch d.snap.ExpiryStatus {
	case core.ExpiryStatusExpired:
		badge(c, p, toneBad, "已到期: "+d.snap.ExpiresAt)
	case core.ExpiryStatusSoon:
		if d.snap.DaysRemaining <= 0 {
			badge(c, p, toneWarn, "今日到期: "+d.snap.ExpiresAt)
		} else {
			badge(c, p, toneWarn, fmt.Sprintf("到期: %s (%d天)", d.snap.ExpiresAt, d.snap.DaysRemaining))
		}
	default:
		badge(c, p, toneNeutral, "到期: "+d.snap.ExpiresAt)
	}
}

// ── 网络 Network ─────────────────────────────────────────────────────────────

func (d *DesktopUI) networkPage(c *ui.Context, p palette) {
	card(c, p, PortSVG, "Claude 连接通道", "CHANNEL", func() {
		row(c, p, "通道来源", func() {
			if segmented(c, p, &d.channelSeg, "连接通道来源", "本地代理", "专属 IP") {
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
		rowSeparator(c, p)

		if d.channelSeg == 1 {
			row(c, p, "专属静态节点", func() {
				summary := d.snap.UpstreamSummary
				if !d.snap.UpstreamConfigured || summary == "" {
					summary = "尚未配置专属静态 IP"
				}
				ui.Text(c, summary).FontSize(12.5).TextColor(p.label).SingleLine().Shrink(1)
				if button(c, p, buttonPrimary, ServerSVG, "配置专属 IP", d.busy).Clicked() {
					d.openUpstreamEditor()
				}
			})
			rowSeparator(c, p)
			relayVal := "—"
			if d.snap.RelayActive && d.snap.RelayPort > 0 {
				relayVal = fmt.Sprintf("127.0.0.1:%d", d.snap.RelayPort)
			}
			kvRow(c, p, "本地隔离中转", relayVal, true, p.label)
			rowSeparator(c, p)
			row(c, p, "防冲突拨号状态", func() {
				if d.snap.UsingBackupIP {
					badge(c, p, toneWarn, "已自动切换备用 IP")
				} else if d.snap.BackupConfigured {
					badge(c, p, toneNeutral, "主备双节点就绪")
				}
				switch {
				case !d.snap.UpstreamConfigured:
					badge(c, p, toneWarn, "待配置专属 IP")
				case d.snap.RelayActive && d.snap.LocalChainPort > 0:
					badge(c, p, toneGood, fmt.Sprintf("已借道本地 :%d 穿墙 · 零冲突", d.snap.LocalChainPort))
				case d.snap.RelayActive && d.snap.UpstreamDialMode == core.DialDirect:
					badge(c, p, toneGood, "独立直连 · 不改系统代理")
				case d.snap.RelayActive:
					badge(c, p, toneGood, "零冲突隔离运行中")
				default:
					badge(c, p, toneNeutral, "未启动")
				}
			})
			rowSeparator(c, p)
			row(c, p, "仅允许 Claude 相关域名通过 (防跑流量)", func() {
				if toggleSwitch(c, p, &d.allowClaudeOnlyOn, "仅允许 Claude 相关域名通过", d.busy).Changed() {
					d.triggerPolicyToggle("allowClaudeOnly", d.allowClaudeOnlyOn)
				}
			})
			rowSeparator(c, p)
			trafficDesc := fmt.Sprintf("今日 %s / 累计 %s", core.FormatBytes(d.snap.TodayTrafficBytes), core.FormatBytes(d.snap.TotalTrafficBytes))
			if d.snap.BlockedDomainCount > 0 {
				trafficDesc += fmt.Sprintf(" · 阻断非白名单 %d 次", d.snap.BlockedDomainCount)
			}
			kvRow(c, p, "专属通道流量", trafficDesc, true, p.label)
			if d.snap.ExpiresAt != "" || d.snap.SubscriptionURL != "" {
				rowSeparator(c, p)
				row(c, p, "套餐周期与远程订阅", func() {
					d.expiryBadge(c, p)
					if d.snap.SubscriptionURL != "" {
						if button(c, p, buttonPlain, RefreshSVG, "刷新远程订阅", d.busy).Clicked() {
							d.triggerRefreshSubscription()
						}
					}
				})
			}
			return
		}

		// Local Proxy mode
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
					if port, err := strconv.Atoi(strings.TrimSpace(d.portInput)); err == nil && port > 0 && port <= 65535 && !core.IsGuardRelayPort(port) {
						d.triggerPortSave(port, false)
					} else {
						d.report(toneBad, "请填写有效端口号（1~65535，避开 17890~17899 内部中转段）")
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

	card(c, p, GlobeSVG, "出口节点与进程环境", "EXIT & TIMEZONE", func() {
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
		row(c, p, "节点属性与地区策略", func() {
			if d.snap.ExitReachable && d.snap.ExitNodeLabel != "" {
				nt := toneGood
				if d.snap.ExitNodeType == "hosting" {
					nt = toneNeutral
				}
				badge(c, p, nt, d.snap.ExitNodeLabel)
			}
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
		rowSeparator(c, p)
		row(c, p, "进程虚拟时区 (仅 Claude)", func() {
			btn := button(c, p, buttonPlain, ClockSVG, d.timezoneSummaryText(), d.busy)
			if btn.Clicked() {
				d.popTimezoneMenu()
			}
		})
		rowSeparator(c, p)
		row(c, p, "英文环境指纹对齐 (en_US)", func() {
			if toggleSwitch(c, p, &d.localeOn, "英文环境指纹对齐", d.busy).Changed() {
				d.triggerPolicyToggle("localeAlign", d.localeOn)
			}
		})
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

// ── 分身 Profiles ────────────────────────────────────────────────────────────

func profileTimezoneText(mode string) string {
	m := strings.TrimSpace(mode)
	if m == "" || m == core.TimezoneAuto {
		return "自动跟随节点"
	}
	if m == core.TimezoneSystem {
		return "系统默认"
	}
	return m
}

func (d *DesktopUI) profilesPage(c *ui.Context, p palette) {
	card(c, p, NavProfilesSVG, "独立账号分身", fmt.Sprintf("%d PROFILES", len(d.profiles)), func() {
		if len(d.profiles) == 0 {
			action(c, p, "尚未创建独立账号分身", "每个分身使用独立数据目录与专属出口，支持主力号与工作号并行在线", func() {
				if button(c, p, buttonPrimary, PlusSVG, "新建分身", d.busy).Clicked() {
					d.openProfileCreator()
				}
			})
			return
		}
		for i, prof := range d.profiles {
			if i > 0 {
				rowSeparator(c, p)
			}
			item := prof
			ui.Column(c).Key("prof-row-"+item.ID).Padding(12, 14).Gap(8).Children(func() {
				ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
					glyphTile(c, p, "prof-tile-"+item.ID, AppSVG, nil, 32, 8, 16)
					ui.Column(c).Grow(1).Shrink(1).Gap(2).Children(func() {
						ui.Text(c, item.Name).FontSize(13.5).FontWeight(semibold).TextColor(p.label).SingleLine()
						dirMeta := "隔离目录: profiles/" + item.ID
						if item.LastUsedAt != "" {
							dirMeta += " · 最近启动 " + item.LastUsedAt
						}
						mono(c, dirMeta, 11, p.tertiary).Shrink(1)
					})
					ui.Row(c).Gap(6).AlignItems(ui.Center).Shrink(0).Children(func() {
						if button(c, p, buttonGhost, nil, "编辑", d.busy).Clicked() {
							d.openProfileEditor(item)
						}
						if button(c, p, buttonDanger, TrashSVG, "删除", d.busy).Clicked() {
							d.triggerDeleteProfile(item.ID)
						}
						if button(c, p, buttonPrimary, LaunchSVG, "启动独立 Claude", d.busy).Clicked() {
							d.triggerLaunchProfile(item.ID)
						}
					})
				})
				ui.Row(c).Padding(0, 0, 0, 42).Gap(8).AlignItems(ui.Center).Children(func() {
					chanTone := toneNeutral
					if item.ChannelMode == core.ProfileChannelUpstream && item.Upstream.IsValid() {
						chanTone = toneGood
					}
					badge(c, p, chanTone, item.ChannelSummary())
					badge(c, p, toneNeutral, "时区 · "+profileTimezoneText(item.TimezoneMode))
				})
			})
		}
	})

	card(c, p, LockSVG, "环境隔离规格", "ISOLATION", func() {
		mechanism(c, p, "iso-storage", FolderSVG, "独立会话与本地存储目录", "每个分身挂载独立 user-data 目录，Cookie、登录态与缓存物理隔离，避免多账号本地指纹交叉")
		rowSeparator(c, p)
		mechanism(c, p, "iso-net", GlobeSVG, "独立出口 IP 与时区对齐", "支持跟随主防护通道，或为单个分身单独绑定静态住宅 IP / cg1:// 激活码及虚拟时区")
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
		row(c, p, "开机静默启动并驻留托盘", func() {
			if toggleSwitch(c, p, &d.autoStartOn, "开机自动启动", d.busy).Changed() {
				d.triggerPolicyToggle("autoStart", d.autoStartOn)
			}
		})
		rowSeparator(c, p)
		lock := d.snap.KernelLockMode
		if lock == "" {
			lock = "—"
		}
		stackRow(c, p, "内核锁模式", lock)
	})

	card(c, p, PromptSVG, "终端与编辑器 · Claude Code", "CLI & IDE", func() {
		path := d.snap.ClaudeCLIPath
		if path == "" {
			path = "未检测到 claude 命令"
		}
		kvRow(c, p, "可执行文件", path, d.snap.ClaudeCLIPath != "", p.label)
		rowSeparator(c, p)
		row(c, p, "终端接管状态", func() {
			switch {
			case d.snap.ClaudeCLIPath == "":
				badge(c, p, toneNeutral, "未安装")
			case d.snap.Enabled:
				badge(c, p, toneGood, "已挂载防直连沙盒")
			default:
				badge(c, p, toneNeutral, "当前直通")
			}
		})
		rowSeparator(c, p)
		row(c, p, "保护 VS Code / Cursor / Windsurf 插件", func() {
			if toggleSwitch(c, p, &d.ideProtectOn, "保护编辑器 Claude Code 插件", d.busy).Changed() {
				d.triggerPolicyToggle("protectIDE", d.ideProtectOn)
			}
		})
		if len(d.snap.ProtectedIDEs) > 0 {
			rowSeparator(c, p)
			kvRow(c, p, "已绑定编辑器", strings.Join(d.snap.ProtectedIDEs, ", "), false, p.secondary)
		}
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
		rowSeparator(c, p)
		row(c, p, "Dock / 桌面裸开自动安全接管", func() {
			if toggleSwitch(c, p, &d.guardDeskOn, "桌面端裸开自动接管", d.busy).Changed() {
				d.triggerPolicyToggle("guardDesktop", d.guardDeskOn)
			}
		})
	})

	leakDesc := "终端与编辑器插件由 Seatbelt 沙盒锁死本地通道；断梯或误切香港等受限节点瞬间 SIGSTOP 冻结桌面端，恢复后自动唤醒"
	if runtime.GOOS == "windows" {
		leakDesc = "claude.cmd 与编辑器包装器锁定代理；断网或切受限节点瞬间挂起桌面端，管理员模式追加 WFP 动态内核规则"
	}
	card(c, p, ScanSVG, "防护机制", "HOW IT WORKS", func() {
		mechanism(c, p, "m1", ServerSVG, "仅接管 Claude · 零冲突专属中转", "内置本地回环中转可单独为 Claude 接入静态住宅 IP，不改动系统代理，与本地梯子并存无冲突")
		rowSeparator(c, p)
		mechanism(c, p, "m2", KillSVG, "启动拦截与中途急停", leakDesc)
		rowSeparator(c, p)
		mechanism(c, p, "m3", RestoreSVG, "随时开关 · 无痕还原", "关闭保护即恢复直通；「系统」页可一键清除垫片、编辑器包装器与本地配置")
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

	cardX(c, p, LogSVG, "事件日志", func() {
		eyebrow(c, fmt.Sprintf("%d EVENTS", len(d.events)), p.tertiary)
		if len(d.events) > 0 {
			if button(c, p, buttonGhost, nil, "清空", d.busy).Clicked() {
				d.clearAllLogs()
			}
		}
	}, func() {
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

func (d *DesktopUI) terminal(c *ui.Context, p palette) {
	prompt := ui.Hex("#3ee6c4")
	ui.Column(c).Radius(10).Background(p.termBg).Border(1, p.termEdge).Clip().Children(func() {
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
					mono(c, "running 5-point anti-leak & purity check…", 12, p.termDim)
				})
			case d.lastTest == nil:
				line(termSpan{"# 实测 IPv4/IPv6 裸连内核阻断、出口节点属性、分流路由与 IP 纯净度评级", p.termDim})
				line(termSpan{"# 点击右上角「运行自检」开始，或点击「复制脱敏诊断单」导出客服摘要", p.termDim})
			default:
				res := d.lastTest
				v4Tone, v6Tone, proxyTone, routeTone := toneBad, toneBad, toneWarn, toneGood
				switch {
				case !res.DirectVerified:
					v4Tone = toneWarn
				case res.DirectLeakBlocked:
					v4Tone = toneGood
				}
				switch {
				case !res.IPv6Verified:
					v6Tone = toneWarn
				case res.IPv6LeakBlocked:
					v6Tone = toneGood
				}
				switch {
				case res.ProxyPassOK:
					proxyTone = toneGood
				case res.ExitRestricted:
					proxyTone = toneBad
				}
				if !res.RouteConsistent {
					routeTone = toneBad
				} else if !res.ProxyPassOK {
					routeTone = toneWarn
				}

				status := func(tn tone, verified bool) string {
					if !verified {
						return "UNVERIFIED"
					}
					return map[tone]string{toneGood: "PASS", toneWarn: "WARN", toneBad: "FAIL"}[tn]
				}
				check := func(n int, name, label string, tn tone, detail string) {
					if detail == "" {
						return
					}
					line(termSpan{fmt.Sprintf("[%d/5] ", n), p.termDim}, termSpan{name, p.termText},
						termSpan{" ········ ", p.termDim}, termSpan{label, termTint(tn)})
					line(termSpan{"      ↳ ", p.termDim}, termSpan{detail, p.termDim})
				}
				check(1, "direct-ipv4", status(v4Tone, res.DirectVerified), v4Tone, res.DirectDetail)
				if res.IPv6Detail != "" {
					check(2, "direct-ipv6", status(v6Tone, res.IPv6Verified), v6Tone, res.IPv6Detail)
				}
				check(3, "proxy-exit ", status(proxyTone, true), proxyTone, res.ProxyDetail)
				if res.RouteDetail != "" {
					check(4, "split-route", status(routeTone, true), routeTone, res.RouteDetail)
				}

				checks := []tone{v4Tone, proxyTone}
				if res.IPv6Detail != "" {
					checks = append(checks, v6Tone)
				}
				if res.RouteDetail != "" {
					checks = append(checks, routeTone)
				}
				if res.Purity != nil {
					purityTone := toneWarn
					purityLabel := "SKIP"
					purityDetail := res.Purity.Summary
					if res.Purity.Checked {
						switch {
						case res.Purity.Score >= 75:
							purityTone = toneGood
						case res.Purity.Score >= 50:
							purityTone = toneWarn
						default:
							purityTone = toneBad
						}
						purityLabel = fmt.Sprintf("%s (%d/100)", res.Purity.Grade, res.Purity.Score)
						if res.Purity.NativeDetail != "" {
							purityDetail = fmt.Sprintf("%s · 延迟 %dms / 抖动 %dms", res.Purity.NativeDetail, res.Purity.LatencyMs, res.Purity.JitterMs)
						}
					}
					if purityDetail == "" {
						purityDetail = "未完成节点纯净度探测"
					}
					check(5, "ip-purity  ", purityLabel, purityTone, purityDetail)
					checks = append(checks, purityTone)
				} else if !res.ProxyPassOK {
					check(5, "ip-purity  ", "SKIP", toneWarn, "代理出口未就绪或位于受限区，跳过纯净度评估")
				}

				passed, worst := 0, toneGood
				for _, tn := range checks {
					if tn == toneGood {
						passed++
					}
					if tn > worst {
						worst = tn
					}
				}
				sum := map[tone]string{toneGood: "✓", toneWarn: "!", toneBad: "✗"}[worst]
				line(termSpan{fmt.Sprintf("%s %d/%d checks passed · %.2fs", sum, passed, len(checks), d.lastTestDuration.Seconds()), termTint(worst)})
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
		tzLabel := d.snap.EffectiveTimezone
		if tzLabel == "" {
			tzLabel = "系统默认"
		}
		kvRow(c, p, "生效虚拟时区", tzLabel, true, p.label)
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
		action(c, p, "还原并卸载", "关闭保护、移除终端与编辑器包装器、取消开机自启并清空本地配置", func() {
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

func action(c *ui.Context, p palette, title, desc string, trailing func()) {
	ui.Row(c).Padding(12, 14).Gap(12).AlignItems(ui.Center).Children(func() {
		ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
			ui.Text(c, title).FontSize(13).FontWeight(500).TextColor(p.label).SingleLine()
			ui.Text(c, desc).FontSize(12).TextColor(p.secondary)
		})
		trailing()
	})
}

// ── 专属静态 IP 配置弹窗 Dedicated Static IP Modal ────────────────────────────

func (d *DesktopUI) handleQuickPasteInput() {
	raw := strings.TrimSpace(d.upQuickLine)
	if raw == "" {
		return
	}
	if strings.HasPrefix(strings.ToLower(raw), core.ActivationTokenPrefix) {
		payload, err := core.DecodeActivationToken(raw)
		if err != nil {
			d.modalFeedback = err.Error()
			d.modalLevel = 2
			return
		}
		d.upBundled = true
		d.upHost, d.upPort, d.upUser, d.upPass = "", "", "", ""
		if payload.Label != "" {
			d.upLabel = payload.Label
		} else if payload.Upstream.Label != "" {
			d.upLabel = payload.Upstream.Label
		}
		d.upAllowClaudeOnly = payload.AllowClaudeOnly
		d.upBackupConfigured = payload.BackupUpstream != nil && payload.BackupUpstream.IsValid()
		d.upClearBackup = false
		expNote := ""
		if payload.ExpiresAt != "" {
			expNote = " · 到期 " + payload.ExpiresAt
		}
		d.modalFeedback = "✓ 已识别加密激活码：" + payload.Upstream.MaskedSummary() + expNote
		d.modalLevel = 1
		return
	}
	u, err := core.ParseProxyLine(raw)
	if err != nil {
		d.modalFeedback = err.Error()
		d.modalLevel = 2
		return
	}
	d.applyParsedUpstream(u)
	d.modalFeedback = fmt.Sprintf("✓ 已识别节点 %s:%d", u.Host, u.Port)
	d.modalLevel = 1
}

func (d *DesktopUI) upstreamModal(c *ui.Context, p palette) {
	ui.DialogBase(c, &d.showUpstreamModal, func(backdrop, panel ui.Element) {
		backdrop.Background(ui.RGBA(0, 0, 0, 0.48))
		panel.Width(496).Padding(16, 18).Gap(9).Radius(12).Background(p.card).Border(1, p.cardEdge)
		if !p.dark {
			panel.Shadow(0, 14, 34, 0, ui.RGBA(0, 0, 0, 0.18))
		}

		ui.Row(c).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "配置 Claude 专属静态 IP").FontSize(15).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Spacer(c)
			if button(c, p, buttonGhost, nil, "关闭", false).Clicked() {
				d.showUpstreamModal = false
			}
		})

		if d.upBundled {
			ui.Row(c).Padding(8, 11).Gap(8).Radius(8).Background(p.accent.Alpha(0.09)).Border(1, p.accent.Alpha(0.22)).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, LockSVG).FontSize(14).TextColor(p.accent).Shrink(0)
				ui.Text(c, "当前为加密预置节点，凭证已受保护；可粘贴新 cg1:// 激活码或填入自定义节点覆盖").
					FontSize(11.5).LineHeight(1.35).TextColor(p.label).Grow(1).Shrink(1)
			})
		} else {
			ui.Text(c, "仅转发 Claude 流量，不改动系统全局代理，支持 cg1:// 激活码与标准代理串。").FontSize(12).TextColor(p.secondary)
		}

		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			inp := ui.TextInput(c, &d.upQuickLine).Grow(1).Font(monoFont).FontSize(12).Padding(5, 10).Radius(7).
				Background(p.fill).Border(1, p.cardEdge).Placeholder("粘贴 cg1:// 激活码 或 host:port:账号:密码").Label("一键粘贴激活码或代理串")
			pasteClicked := button(c, p, buttonPlain, nil, "粘贴识别", d.modalBusy).Clicked()
			if pasteClicked {
				clip := strings.TrimSpace(mygo.Clipboard.ReadText())
				if clip != "" {
					d.upQuickLine = clip
				}
				d.handleQuickPasteInput()
			} else if inp.Submitted() && strings.TrimSpace(d.upQuickLine) != "" {
				d.handleQuickPasteInput()
			}
		})

		ui.Column(c).Gap(7).Padding(2, 0, 1, 0).Children(func() {
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "节点备注").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.upLabel).Grow(1).FontSize(12.5).Padding(4, 10).Radius(7).
					Background(p.fill).Border(1, p.cardEdge).Placeholder("选填，如 美西原生独享").Label("节点备注")
			})

			hostPlaceholder := "如 gate.isp.example"
			portPlaceholder := "10002"
			passPlaceholder := "密码 (已掩码)"
			if d.upBundled {
				hostPlaceholder = "加密保护中 (填入新地址覆盖)"
				portPlaceholder = "端口"
				passPlaceholder = "凭证已加密保护"
			}

			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "主机端口").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.upHost).Grow(1).Font(monoFont).FontSize(12.5).Padding(4, 10).Radius(7).
					Background(p.fill).Border(1, p.cardEdge).Placeholder(hostPlaceholder).Label("代理主机")
				mono(c, ":", 12.5, p.tertiary)
				ui.TextInput(c, &d.upPort).Width(76).Font(monoFont).FontSize(12.5).Padding(4, 8).Radius(7).
					Background(p.fill).Border(1, p.cardEdge).Placeholder(portPlaceholder).Label("代理端口")
			})

			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "账号密码").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.upUser).Grow(1).Font(monoFont).FontSize(12.5).Padding(4, 10).Radius(7).
					Background(p.fill).Border(1, p.cardEdge).Placeholder("账号 (无密可空)").Label("代理账号")
				ui.TextInput(c, &d.upPass).Grow(1).FontSize(12.5).Padding(4, 10).Radius(7).
					Background(p.fill).Border(1, p.cardEdge).Placeholder(passPlaceholder).Password().Label("代理密码")
			})

			backupPlaceholder := "选填 host:port:账号:密码（主节点异常自动切换）"
			if d.upBackupConfigured && !d.upClearBackup {
				backupPlaceholder = "已配置备用节点（留空保持不变，填入新串覆盖）"
			}
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "备用静态 IP").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.upBackupLine).Grow(1).Font(monoFont).FontSize(12).Padding(4, 10).Radius(7).
					Background(p.fill).Border(1, p.cardEdge).Placeholder(backupPlaceholder).Label("备用静态 IP")
				if d.upBackupConfigured && !d.upClearBackup && strings.TrimSpace(d.upBackupLine) == "" {
					if button(c, p, buttonGhost, nil, "清除", d.modalBusy).Clicked() {
						d.upClearBackup = true
						d.upBackupConfigured = false
					}
				}
			})

			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "代理协议").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				segmented(c, p, &d.upProtoSeg, "代理协议", "自动", "HTTP", "SOCKS5", "HTTPS")
			})

			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "拨号兼容").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				segmented(c, p, &d.upDialSeg, "本地梯子兼容方式", "智能兼容", "借道梯子", "强制直连")
			})

			ui.Row(c).Gap(10).Padding(2, 0, 0, 0).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "仅允许 Claude 相关域名通过 (防跑流量)").FontSize(12.5).TextColor(p.label).SingleLine().Grow(1)
				toggleSwitch(c, p, &d.upAllowClaudeOnly, "仅允许 Claude 相关域名通过", d.modalBusy)
			})
		})

		if d.modalFeedback != "" {
			col := p.secondary
			if d.modalLevel == 1 {
				col = p.greenText
			} else if d.modalLevel == 2 {
				col = p.redText
			}
			ui.Text(c, d.modalFeedback).FontSize(12).FontWeight(500).TextColor(col).MaxLines(2)
		}

		ui.Row(c).Gap(8).Padding(2, 0, 0, 0).Children(func() {
			if button(c, p, buttonPlain, PlaySVG, "测试连通", d.modalBusy).Clicked() {
				d.triggerTestUpstreamModal()
			}
			if d.snap.SubscriptionURL != "" {
				if button(c, p, buttonPlain, RefreshSVG, "刷新远程订阅", d.modalBusy).Clicked() {
					d.triggerRefreshSubscription()
				}
			}
			if button(c, p, buttonPrimary, CheckSVG, "保存并启用专属 IP", d.modalBusy).Grow(1).Clicked() {
				d.triggerSaveUpstreamModal()
			}
		})
	})
}

// ── 多账号分身弹窗 Isolated Account Profile Modal ──────────────────────────────

func (d *DesktopUI) profileModal(c *ui.Context, p palette) {
	ui.DialogBase(c, &d.showProfileModal, func(backdrop, panel ui.Element) {
		backdrop.Background(ui.RGBA(0, 0, 0, 0.48))
		panel.Width(468).Padding(16, 18).Gap(10).Radius(12).Background(p.card).Border(1, p.cardEdge)
		if !p.dark {
			panel.Shadow(0, 14, 34, 0, ui.RGBA(0, 0, 0, 0.18))
		}

		title := "新建独立账号分身"
		if d.profEditID != "" {
			title = "编辑账号分身"
		}
		ui.Row(c).AlignItems(ui.Center).Children(func() {
			ui.Text(c, title).FontSize(15).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Spacer(c)
			if button(c, p, buttonGhost, nil, "关闭", false).Clicked() {
				d.showProfileModal = false
			}
		})

		ui.Text(c, "为不同 Claude 账号分配独立本地存储目录与专属出口时区，互不干扰。").FontSize(12).TextColor(p.secondary)

		ui.Column(c).Gap(9).Padding(2, 0).Children(func() {
			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "分身名称").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				ui.TextInput(c, &d.profName).Grow(1).FontSize(12.5).Padding(5, 10).Radius(7).
					Background(p.fill).Border(1, p.cardEdge).Placeholder("如 主力账号 / 工作账号").Label("分身名称")
			})

			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "虚拟时区").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				tzLabel := core.TimezoneOptionLabel(d.profTZMode)
				if d.profTZMode == "" || d.profTZMode == core.TimezoneAuto {
					tzLabel = "自动跟随节点"
				}
				if button(c, p, buttonPlain, ClockSVG, tzLabel, false).Clicked() {
					if d.win != nil && !d.win.IsDestroyed() {
						d.popProfileTimezoneMenu()
					}
				}
			})

			ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
				ui.Text(c, "网络通道").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
				segmented(c, p, &d.profChanSeg, "分身网络通道", "跟随主通道", "独立静态 IP")
			})

			if d.profChanSeg == 1 {
				if d.profExistingUpstream.IsValid() && strings.TrimSpace(d.profProxyLine) == "" {
					ui.Row(c).Padding(7, 10).Gap(8).Radius(7).Background(p.fill).Border(1, p.cardEdge).AlignItems(ui.Center).Children(func() {
						ui.Icon(c, LockSVG).FontSize(13).TextColor(p.secondary).Shrink(0)
						ui.Text(c, "当前已绑定节点："+d.profExistingUpstream.MaskedSummary()+"（留空保持不变）").
							FontSize(11.5).TextColor(p.secondary).SingleLine().Shrink(1)
					})
				}

				ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "专属节点").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
					ui.TextInput(c, &d.profProxyLine).Grow(1).Font(monoFont).FontSize(12).Padding(5, 10).Radius(7).
						Background(p.fill).Border(1, p.cardEdge).Placeholder("粘贴 cg1:// 激活码 或 host:port:账号:密码").Label("分身专属节点")
					if button(c, p, buttonPlain, nil, "粘贴", false).Clicked() {
						if clip := strings.TrimSpace(mygo.Clipboard.ReadText()); clip != "" {
							d.profProxyLine = clip
						}
					}
				})

				ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
					ui.Text(c, "节点备注").Width(68).FontSize(12.5).TextColor(p.secondary).SingleLine()
					ui.TextInput(c, &d.profUpstreamLabel).Grow(1).FontSize(12.5).Padding(5, 10).Radius(7).
						Background(p.fill).Border(1, p.cardEdge).Placeholder("选填，如 工作号美东原生").Label("分身节点备注")
				})
			}
		})

		if d.profModalFeedback != "" {
			col := p.secondary
			if d.profModalLevel == 1 {
				col = p.greenText
			} else if d.profModalLevel == 2 {
				col = p.redText
			}
			ui.Text(c, d.profModalFeedback).FontSize(12).FontWeight(500).TextColor(col).MaxLines(2)
		}

		ui.Row(c).Gap(8).Padding(4, 0, 0, 0).Children(func() {
			if button(c, p, buttonPlain, nil, "取消", false).Clicked() {
				d.showProfileModal = false
			}
			if button(c, p, buttonPrimary, CheckSVG, "保存分身", false).Grow(1).Clicked() {
				d.triggerSaveProfileModal()
			}
		})
	})
}

// ── Shared state text ────────────────────────────────────────────────────────

func (d *DesktopUI) primarySubtitle() string {
	if !d.snap.Enabled {
		return "已关闭 · 仅对 Claude 生效，当前按默认直通"
	}
	if d.snap.ClaudeAppFrozen {
		return "检测到节点受限或断连，已冻结桌面端防发包"
	}
	if !d.snap.ProxyPortOpen {
		if d.snap.ChannelMode == core.ChannelUpstream && !d.snap.UpstreamConfigured {
			return "请在「网络」页添加 Claude 专属静态 IP"
		}
		return "代理通道未就绪 · 已自动阻断 Claude 联网防泄漏"
	}
	if d.snap.ExitRestricted {
		return fmt.Sprintf("受限出口（%s）· 已阻止启动 Claude", d.snap.ExitCountryName)
	}
	if d.snap.ExitReachable {
		if d.snap.ChannelMode == core.ChannelUpstream {
			return "仅接管 Claude 走专属静态 IP，不影响本机其他软件"
		}
		return "断梯或误切香港节点即阻断，杜绝回退宽带直连"
	}
	return d.snap.StatusNote
}

func (d *DesktopUI) subtitleColor(p palette) ui.Color {
	if d.snap.Enabled && (!d.snap.ProxyPortOpen || d.snap.ExitRestricted || d.snap.ClaudeAppFrozen) {
		return p.orangeText
	}
	return p.secondary
}
