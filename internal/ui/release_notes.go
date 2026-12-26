package uiapp

import (
	"slices"
	"strings"
	"sync"

	"github.com/egoist/mygo/ui"

	"furci/docs/releases"
	"furci/internal/core"
)

type releaseEntry struct {
	version, notes string
}

// Read once, on the first visit. Use semantic ordering for e.g. 1.6.10 vs 1.6.9.
var releaseHistory = sync.OnceValue(func() []releaseEntry {
	files, _ := releases.Notes.ReadDir(".")
	var entries []releaseEntry
	for _, file := range files {
		version := core.NormalizeSemver(strings.TrimSuffix(file.Name(), ".md"))
		if core.CompareSemver(version, core.Version) > 0 {
			continue
		}
		if body, err := releases.Notes.ReadFile(file.Name()); err == nil {
			entries = append(entries, releaseEntry{version, strings.TrimSpace(string(body))})
		}
	}
	slices.SortFunc(entries, func(a, b releaseEntry) int { return core.CompareSemver(b.version, a.version) })
	return entries
})

func (d *DesktopUI) historyDialog(c *ui.Context, p palette) {
	open := &d.showUpdateHistory
	ui.DialogBase(c, open, func(backdrop, pnl ui.Element) {
		dialogPanel(c, p, backdrop, pnl, 598, "更新日志", open)
		entries := releaseHistory()
		if len(entries) == 0 {
			ui.Text(c, "暂无历史版本说明").TextColor(p.secondary)
			return
		}
		ui.Row(c).Gap(16).Height(350).MinHeight(0).Shrink(1).AlignItems(ui.Stretch).Children(func() {
			ui.Scroll(c.Key("versions")).Width(104).Gap(3).KeepScrollbars(true).Padding(0, 10, 0, 0).Children(func() {
				for i, entry := range entries {
					label := "v" + entry.version
					b := ui.ButtonBase(c.Key(label)).Label(label).MinHeight(32).Shrink(0).Radius(7).Padding(6, 10).Cursor(ui.CursorPointer)
					if b.Clicked() {
						d.releaseIndex = i
					}
					col := p.secondary
					if d.releaseIndex == i {
						b.Background(p.accent.Alpha(0.12))
						col = p.accent
					} else if b.Hovered() {
						b.Background(p.hover)
					}
					b.Children(func() { ui.Text(c, label).FontSize(13).FontWeight(medium).TextColor(col) })
				}
			})
			entry := entries[d.releaseIndex]
			ui.Column(c).Grow(1).Basis(0).Shrink(1).MinHeight(0).Gap(10).Children(func() {
				ui.Row(c).AlignItems(ui.Center).Gap(10).Shrink(0).Children(func() {
					ui.Text(c, "Furci v"+entry.version).FontSize(16).FontWeight(bold).TextColor(p.label)
					if entry.version == core.Version {
						badge(c, p, toneGood, "当前版本")
					}
				})
				ui.Scroll(c.Key("history-"+entry.version)).MinHeight(0).Grow(1).KeepScrollbars(true).Padding(0, 14, 4, 0).Children(func() {
					releaseText(c, p, entry.version, entry.notes)
				})
			})
		})
	})
}

// Only style plain headings and list items. Signed text never creates links,
// triggers network loads or executes embedded markup. Bound the number of nodes.
func releaseText(c *ui.Context, p palette, version, notes string) {
	notes = strings.TrimSpace(strings.ReplaceAll(notes, "\r\n", "\n"))
	if notes == "" {
		notes = "此版本暂未提供更新说明。"
	}
	if !strings.HasPrefix(notes, "v"+version+"：") && !strings.Contains(notes, "\n- ") && !strings.HasPrefix(notes, "- ") && !strings.HasPrefix(notes, "## ") && !strings.Contains(notes, "\n## ") {
		ui.Text(c, notes).FontSize(textBody).LineHeight(1.55).TextColor(p.label).Shrink(0)
		return
	}
	ui.Column(c).Gap(7).Shrink(0).Children(func() {
		for i, line := range strings.SplitN(notes, "\n", 121) {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			isTitle := i == 0 && strings.HasPrefix(line, "v"+version+"：")
			if isTitle || (i < 120 && (strings.HasPrefix(line, "## ") || (len(line) < 128 && strings.HasSuffix(line, "：") && !strings.HasPrefix(line, "- ")))) {
				title := strings.TrimPrefix(strings.TrimPrefix(line, "v"+version+"："), "## ")
				col := p.accent
				switch {
				case isTitle:
					col = p.label
				case strings.HasPrefix(title, "新增"):
					col = p.greenText
				case strings.HasPrefix(title, "修复") || strings.HasPrefix(title, "安全"):
					col = p.orangeText
				}
				ui.Text(c, strings.TrimSuffix(title, "：")).TextColor(col).FontWeight(bold).FontSize(14).LineHeight(1.4).Margin(2, 0, 0, 0).Shrink(0)
			} else if item, ok := strings.CutPrefix(line, "- "); ok && i < 120 {
				ui.Row(c).Gap(9).AlignItems(ui.Start).Shrink(0).Children(func() {
					ui.Box(c).Size(5, 5).Radius(3).Background(p.accent).Margin(8, 0, 0, 0).Shrink(0)
					ui.Text(c, item).FontSize(textBody).LineHeight(1.5).TextColor(p.label).Grow(1).Shrink(1)
				})
			} else {
				ui.Text(c, line).FontSize(textBody).LineHeight(1.5).TextColor(p.label).Shrink(0)
			}
		}
	})
}
