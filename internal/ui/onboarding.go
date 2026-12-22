package uiapp

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"furci/internal/core"
)

// The first-use guide takes a new user from nothing to protected in three
// steps on the overview: paste the activation code, test the node, turn
// protection on. It uses the node editor's draft and actions, so a code
// pasted here is parsed, tested and saved exactly as in the editor.

// showOnboarding reports whether the overview shows the guide: until it is
// finished or skipped, while no node is configured and protection is off.
func (d *DesktopUI) showOnboarding() bool {
	return !d.obDone && !d.snap.OnboardingDone && !d.snap.UpstreamConfigured && !d.snap.Enabled
}

// hasHealthyLocalProxy reports whether a usable, non-restricted local proxy was detected.
func (d *DesktopUI) hasHealthyLocalProxy() bool {
	return d.snap.ProxyPortOpen && d.snap.ExitReachable && !d.snap.ExitRestricted
}

// onboardingLocalButtonLabel returns the 1-click primary CTA label when a healthy local proxy is detected.
func (d *DesktopUI) onboardingLocalButtonLabel() string {
	if app := strings.TrimSpace(d.snap.ProxyAppName); app != "" {
		return "用 " + app + " 开启保护"
	}
	return "用本地代理开启保护"
}

// finishOnboarding hides the guide for good.
func (d *DesktopUI) finishOnboarding() {
	d.obDone = true
	if d.ctrl != nil {
		go func() { _ = d.ctrl.FinishOnboarding() }()
	}
}

func (d *DesktopUI) onboardingCard(c *ui.Context, p palette) {
	if !d.obDraftLoaded {
		d.obDraftLoaded = true
		if d.ctrl != nil {
			d.loadUpstreamDraft(core.LoadConfig())
		}
	}
	tested := d.upTest != nil && d.upTest.OK
	step := 1
	switch {
	case tested:
		step = 3
	case d.obParsed:
		step = 2
	}

	healthyLocal := d.hasHealthyLocalProxy()
	subtitle := "三步让 Claude 走专属 IP，不暴露你的真实 IP"
	if healthyLocal {
		subtitle = "已检测到可用的本地代理，可一键开启保护"
	}

	panel(c, p).Key("onboarding").Padding(18, 20).Gap(16).Children(func() {
		ui.Row(c).Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Image(c, BrandMarkSVG).Size(44, 44).Shrink(0)
			ui.Column(c).Gap(3).Grow(1).Shrink(1).Children(func() {
				ui.Text(c, "欢迎使用 Furci").FontSize(18).FontWeight(bold).TextColor(p.label).SingleLine()
				ui.Text(c, subtitle).FontSize(13).TextColor(p.secondary).SingleLine()
			})
			if linkButton(c, p, "跳过") {
				d.finishOnboarding()
			}
		})

		if healthyLocal {
			d.onboardingLocalTrack(c, p)
			rowSeparator(c, p)
			ui.Column(c).Gap(10).Children(func() {
				ui.Column(c).Gap(2).Children(func() {
					ui.Text(c, "或者配置专属静态 IP / 激活码").FontSize(textBody).FontWeight(bold).TextColor(p.label).SingleLine()
					ui.Text(c, "粘贴 cg1:// 激活码或 host:port:账号:密码，为 Claude 单独指定出口").FontSize(textSmall).TextColor(p.secondary).MaxLines(2)
				})
				d.onboardingQuickPasteRow(c, p)
				if step >= 2 {
					d.onboardingTestAndEnableRows(c, p, tested)
				}
			})
			return
		}

		onboardingStep(c, p, 1, step, "填入激活码", "卖家发给你的 cg1:// 开头的一串字符，也可以是 host:port:账号:密码", func() {
			d.onboardingQuickPasteRow(c, p)
		})

		onboardingStep(c, p, 2, step, "测试节点", "看看节点能不能连上、IP 是否干净", func() {
			if step < 2 {
				return
			}
			d.onboardingTestRow(c, p)
		})

		onboardingStep(c, p, 3, step, "开启防护", "保存节点并打开防直连保护。还没登录 Claude 的话，点右上角「登录 / 网页版」", func() {
			if step < 2 {
				return
			}
			d.onboardingSaveRow(c, p, tested)
		})

		rowSeparator(c, p)
		ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
			msg := "已经在用 Clash、v2rayN 等代理软件，不需要专属 IP？"
			if d.snap.ProxyPortOpen && d.snap.ExitRestricted {
				app := d.localProxyDisplayName()
				msg = fmt.Sprintf("已检测到 %s，但当前出口在受限地区（%s），请切换节点后刷新", app, d.snap.ExitCountryName)
			}
			ui.Text(c, msg).FontSize(13).TextColor(p.secondary).SingleLine().Shrink(1).Tooltip(msg)
			if linkButton(c, p, "改用本地代理") {
				d.finishOnboarding()
				d.page = pageNetwork
				d.report(toneNeutral, "已改用本地代理：打开代理软件后，回到概览打开防护开关")
			}
		})
	})
}

func (d *DesktopUI) onboardingLocalTrack(c *ui.Context, p palette) {
	base, fg := p.tint(toneGood)
	app := d.localProxyDisplayName()
	headline := "已检测到 " + app
	if lp := displayLocalProxyPort(d.snap); lp > 0 {
		headline = fmt.Sprintf("已检测到 %s (:%d)", app, lp)
	}
	var meta []string
	if d.snap.ExitCountryName != "" {
		meta = append(meta, "出口 "+d.snap.ExitCountryName)
	}
	if ip := d.snap.DisplayExitIP(); ip != "" {
		meta = append(meta, ip)
	}
	if d.snap.ExitLatencyMs > 0 {
		meta = append(meta, fmt.Sprintf("%d ms", d.snap.ExitLatencyMs))
	}
	sub := strings.Join(meta, " · ")
	if sub == "" {
		sub = "出口地区合规，开启后自动保护桌面端与终端 Claude"
	}

	ui.Column(c).Key("onboarding-local-track").Padding(12, 14).Gap(10).Radius(10).
		Background(p.card.MixOklab(base, 0.07)).Border(1, base.Alpha(0.28)).Children(func() {
		ui.Row(c).Gap(10).AlignItems(ui.Start).Children(func() {
			ui.Icon(c, PassSVG).FontSize(18).TextColor(fg).Shrink(0).Margin(1, 0, 0, 0)
			ui.Column(c).Gap(2).Grow(1).Shrink(1).Children(func() {
				ui.Text(c, headline).FontSize(textBody).FontWeight(bold).TextColor(p.label).SingleLine()
				tabular(c, sub, textSmall, p.secondary).Shrink(1).Tooltip(sub)
			})
		})
		ui.Row(c).Padding(0, 0, 0, 28).AlignItems(ui.Center).Children(func() {
			label := d.onboardingLocalButtonLabel()
			if d.busy {
				label = "正在开启…"
			}
			if button(c, p, buttonPrimary, nil, label, d.busy || d.modalBusy).Clicked() {
				d.triggerOnboardingLocalEnable()
			}
		})
		ui.Text(c, "开启后，登录 Claude 请点右上角「登录 / 网页版」").FontSize(textSmall).TextColor(p.secondary).
			MaxLines(2).Padding(0, 0, 0, 28)
	})
}

func (d *DesktopUI) onboardingQuickPasteRow(c *ui.Context, p palette) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		in := field(c, p, &d.upQuickLine, "粘贴激活码或代理串", "激活码", false).Grow(1)
		if in.Changed() {
			d.obParsed = false
			d.upTest = nil
			d.obAction = ""
		}
		if button(c, p, buttonPlain, nil, "粘贴", d.modalBusy).Clicked() {
			if clip := strings.TrimSpace(mygo.Clipboard.ReadText()); clip != "" {
				d.upQuickLine = clip
			}
			d.parseOnboardingLine()
		} else if in.Submitted() {
			d.parseOnboardingLine()
		}
	})
	if d.obAction == "parse" {
		dialogFeedback(c, p, d.modalFeedback, d.modalLevel)
	}
}

func (d *DesktopUI) onboardingTestRow(c *ui.Context, p palette) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		label := "测试"
		if d.upTest != nil {
			label = "重新测试"
		}
		if d.modalBusy && d.obAction == "test" {
			label = "正在测试…"
		}
		if button(c, p, buttonPlain, nil, label, d.modalBusy).Clicked() {
			d.obAction = "test"
			d.triggerTestUpstreamModal()
		}
	})
	if d.upTest != nil {
		testResultCard(c, p, *d.upTest, d.snap.ProxyAppName)
	} else if d.obAction == "test" {
		dialogFeedback(c, p, d.modalFeedback, d.modalLevel)
	}
}

func (d *DesktopUI) onboardingSaveRow(c *ui.Context, p palette, tested bool) {
	label, kind := "开启防护", buttonPrimary
	if !tested {
		label, kind = "跳过测试，直接开启", buttonPlain
	}
	if d.modalBusy && d.obAction == "save" {
		label = "正在开启…"
	}
	ui.Row(c).Children(func() {
		if button(c, p, kind, nil, label, d.modalBusy).MinWidth(104).Clicked() {
			d.obAction = "save"
			d.obEnableAfterSave = true
			d.triggerSaveUpstreamModal()
			if !d.modalBusy { // refused before starting, as for a malformed backup node
				d.obEnableAfterSave = false
			}
		}
	})
	if d.obAction == "save" {
		dialogFeedback(c, p, d.modalFeedback, d.modalLevel)
	}
}

func (d *DesktopUI) onboardingTestAndEnableRows(c *ui.Context, p palette, tested bool) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		testLabel := "测试节点"
		if d.upTest != nil {
			testLabel = "重新测试"
		}
		if d.modalBusy && d.obAction == "test" {
			testLabel = "正在测试…"
		}
		if button(c, p, buttonPlain, nil, testLabel, d.modalBusy).Clicked() {
			d.obAction = "test"
			d.triggerTestUpstreamModal()
		}
		saveLabel, kind := "保存并开启防护", buttonPlain
		if tested {
			kind = buttonPrimary
		}
		if d.modalBusy && d.obAction == "save" {
			saveLabel = "正在开启…"
		}
		if button(c, p, kind, nil, saveLabel, d.modalBusy).Clicked() {
			d.obAction = "save"
			d.obEnableAfterSave = true
			d.triggerSaveUpstreamModal()
			if !d.modalBusy {
				d.obEnableAfterSave = false
			}
		}
	})
	if d.upTest != nil {
		testResultCard(c, p, *d.upTest, d.snap.ProxyAppName)
	} else if d.obAction == "test" || d.obAction == "save" {
		dialogFeedback(c, p, d.modalFeedback, d.modalLevel)
	}
}

func (d *DesktopUI) parseOnboardingLine() {
	d.obAction = "parse"
	d.upTest = nil
	if strings.TrimSpace(d.upQuickLine) == "" {
		d.obParsed = false
		d.modalFeedback, d.modalLevel = "请先粘贴激活码", 2
		return
	}
	d.handleQuickPasteInput()
	d.obParsed = d.modalLevel == 1
}

// onboardingStep is one numbered step of the guide: done steps show a check,
// the current one is in the accent color, later ones are dimmed.
func onboardingStep(c *ui.Context, p palette, n, current int, title, hint string, body func()) {
	ui.Row(c).Gap(12).AlignItems(ui.Start).Children(func() {
		badgeCol, textCol := p.fill, p.tertiary
		switch {
		case n < current:
			badgeCol, textCol = p.green, p.window
		case n == current:
			badgeCol, textCol = p.accent, p.accentText
		}
		ui.Row(c).Size(24, 24).Radius(12).Background(badgeCol).Shrink(0).
			AlignItems(ui.Center).Justify(ui.Center).Margin(1, 0, 0, 0).Children(func() {
			if n < current {
				ui.Icon(c, CheckSVG).FontSize(14).TextColor(textCol)
			} else {
				ui.Text(c, fmt.Sprint(n)).FontSize(13).FontWeight(bold).TextColor(textCol).SingleLine()
			}
		})
		ui.Column(c).Gap(8).Grow(1).Shrink(1).Children(func() {
			ui.Column(c).Gap(2).Children(func() {
				titleCol := p.label
				if n > current {
					titleCol = p.secondary
				}
				ui.Text(c, title).FontSize(textBody).FontWeight(bold).TextColor(titleCol).SingleLine()
				ui.Text(c, hint).FontSize(textSmall).TextColor(p.secondary).MaxLines(2)
			})
			body()
		})
	})
}
