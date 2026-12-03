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

	panel(c, p).Key("onboarding").Padding(18, 20).Gap(16).Children(func() {
		ui.Row(c).Gap(14).AlignItems(ui.Center).Children(func() {
			ui.Image(c, BrandMarkSVG).Size(44, 44).Shrink(0)
			ui.Column(c).Gap(3).Grow(1).Shrink(1).Children(func() {
				ui.Text(c, "欢迎使用 Furci").FontSize(18).FontWeight(bold).TextColor(p.label).SingleLine()
				ui.Text(c, "三步让 Claude 走专属 IP，不暴露你的真实 IP").FontSize(13).TextColor(p.secondary).SingleLine()
			})
			if linkButton(c, p, "跳过") {
				d.finishOnboarding()
			}
		})

		onboardingStep(c, p, 1, step, "填入激活码", "卖家发给你的 cg1:// 开头的一串字符，也可以是 host:port:账号:密码", func() {
			ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
				in := field(c, p, &d.upQuickLine, "粘贴激活码", "激活码", false).Grow(1)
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
		})

		onboardingStep(c, p, 2, step, "测试节点", "看看节点能不能连上、IP 是否干净", func() {
			if step < 2 {
				return
			}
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
				testResultCard(c, p, *d.upTest)
			} else if d.obAction == "test" {
				dialogFeedback(c, p, d.modalFeedback, d.modalLevel)
			}
		})

		onboardingStep(c, p, 3, step, "开启防护", "保存节点并打开防直连保护，之后打开 Claude 即可使用", func() {
			if step < 2 {
				return
			}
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
		})

		rowSeparator(c, p)
		ui.Row(c).Gap(6).AlignItems(ui.Center).Children(func() {
			ui.Text(c, "已经在用 Clash、v2rayN 等代理软件，不需要专属 IP？").FontSize(13).TextColor(p.secondary).SingleLine().Shrink(1)
			if linkButton(c, p, "改用本地代理") {
				d.finishOnboarding()
				d.page = pageNetwork
				d.report(toneNeutral, "已改用本地代理：打开代理软件后，回到概览打开防护开关")
			}
		})
	})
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
