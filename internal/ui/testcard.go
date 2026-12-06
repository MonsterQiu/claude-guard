package uiapp

import (
	"fmt"
	"strings"

	"github.com/egoist/mygo/ui"

	"furci/internal/core"
)

// testResultCard shows what testing a node found: where it exits, its latency,
// purity and route when it works; in plain words what went wrong and what to do
// when it does not.
func testResultCard(c *ui.Context, p palette, r core.UpstreamTestResult, proxyAppName string) {
	tn := toneGood
	switch {
	case !r.OK:
		tn = toneBad
	case r.Problem != "":
		tn = toneWarn
	}
	base, text := p.tint(tn)

	ui.Column(c).Key("test-card").Padding(10, 12).Gap(8).Radius(10).Shrink(0).
		Background(p.card.MixOklab(base, 0.07)).Border(1, base.Alpha(0.28)).Children(func() {
		if !r.Exit.Reachable {
			failureBody(c, p, r, text)
			return
		}
		ui.Row(c).Gap(10).AlignItems(ui.Center).Children(func() {
			icon := PassSVG
			if tn != toneGood {
				icon = WarnSVG
			}
			ui.Icon(c, icon).FontSize(18).TextColor(text).Shrink(0)
			ui.Column(c).Gap(2).Grow(1).Shrink(1).Children(func() {
				title := "连通正常"
				if !r.OK {
					title = strings.TrimSpace(r.Problem)
					if title == "" {
						title = "节点不可用"
					}
				}
				ui.Text(c, title).FontSize(textBody).FontWeight(bold).TextColor(p.label).SingleLine()
				where := strings.TrimSpace(r.Exit.CountryName)
				if ip := r.Exit.DisplayIP(); ip != "" {
					if where != "" {
						where += " · "
					}
					where += ip
				}
				if where != "" {
					tabular(c, where, textSmall, p.secondary).Shrink(1)
				}
			})
			if r.Exit.NodeLabel != "" {
				nt := toneGood
				if r.Exit.NodeType == "hosting" {
					nt = toneNeutral
				}
				badge(c, p, nt, r.Exit.NodeLabel)
			}
		})

		ui.Row(c).Gap(8).Children(func() {
			latency := "—"
			if r.Exit.LatencyMillis > 0 {
				latency = fmt.Sprintf("%d ms", r.Exit.LatencyMillis)
			}
			metric(c, p, "延迟", latency, p.label, "")
			purity, col := "—", p.label
			tip := r.Purity.Grade
			if d := strings.TrimSpace(r.Purity.NativeDetail); d != "" {
				if tip != "" {
					tip += " · " + d
				} else {
					tip = d
				}
			}
			if r.Purity.Checked && (r.Purity.Score > 0 || r.Purity.Grade == core.PurityGradeRestricted) {
				purity = fmt.Sprintf("%d 分", r.Purity.Score)
				switch {
				case r.Purity.Grade == core.PurityGradeRestricted:
					col = p.redText
				case r.Purity.Score >= 80 && len(r.Purity.RiskFlags) == 0:
					col = p.greenText
				case r.Purity.Score < 60 || len(r.Purity.RiskFlags) > 0:
					col = p.orangeText
				}
			}
			metric(c, p, "纯净度", purity, col, tip)
			routeVal, routeTip := r.RouteText(), ""
			if r.ChainPort > 0 {
				if app := strings.TrimSpace(proxyAppName); app != "" {
					routeVal = "借道 " + app
					routeTip = fmt.Sprintf("借道 %s (:%d)", app, r.ChainPort)
				}
			}
			metric(c, p, "线路", routeVal, p.label, routeTip)
		})

		if r.OK && r.Problem != "" {
			cardNote(c, p, WarnSVG, p.orangeText, r.Problem, r.Fix)
		} else if !r.OK && r.Fix != "" {
			cardNote(c, p, InfoSVG, p.secondary, r.Fix, "")
		} else if r.OK && strings.TrimSpace(r.Purity.NativeDetail) != "" {
			ui.Text(c, r.Purity.NativeDetail).FontSize(textSmall).TextColor(p.secondary).SingleLine()
		}
		if note := r.RouteNote(); note != "" {
			cardNote(c, p, InfoSVG, p.secondary, note, "")
		}
	})
}

func failureBody(c *ui.Context, p palette, r core.UpstreamTestResult, text ui.Color) {
	problem := strings.TrimSpace(r.Problem)
	if problem == "" {
		problem = "节点连接失败"
	}
	ui.Row(c).Gap(10).AlignItems(ui.Start).Children(func() {
		ui.Icon(c, WarnSVG).FontSize(18).TextColor(text).Shrink(0).Margin(1, 0, 0, 0)
		ui.Column(c).Gap(4).Grow(1).Shrink(1).Children(func() {
			ui.Text(c, problem).FontSize(textBody).FontWeight(bold).TextColor(p.label).MaxLines(2)
			if r.Fix != "" {
				ui.Text(c, r.Fix).FontSize(13).LineHeight(1.45).TextColor(p.secondary).MaxLines(3)
			}
			if r.Detail != "" {
				ui.Text(c, "详情："+r.Detail).FontSize(textSmall).LineHeight(1.4).TextColor(p.tertiary).MaxLines(2).Tooltip(r.Detail)
			}
		})
	})
}

// metric is one figure of the result card: a small label over a value, which
// explains itself in tip when hovered.
func metric(c *ui.Context, p palette, label, value string, col ui.Color, tip string) {
	m := ui.Column(c).Grow(1).Basis(0).Shrink(1).Gap(1).Padding(6, 10).Radius(8).Background(p.card.Alpha(0.7))
	if tip != "" {
		m.Tooltip(tip)
	}
	m.Children(func() {
		ui.Text(c, label).FontSize(textSmall).TextColor(p.secondary).SingleLine()
		tabular(c, value, textBody, col).FontWeight(bold)
	})
}

func cardNote(c *ui.Context, p palette, icon *ui.SVG, col ui.Color, head, body string) {
	ui.Row(c).Gap(7).AlignItems(ui.Start).Children(func() {
		ui.Icon(c, icon).FontSize(14).TextColor(col).Shrink(0).Margin(1, 0, 0, 0)
		s := head
		if body != "" {
			s += "。" + body
		}
		ui.Text(c, s).FontSize(13).LineHeight(1.4).TextColor(col).MaxLines(3).Grow(1).Shrink(1)
	})
}
