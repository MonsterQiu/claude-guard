package uiapp

import (
	"strings"

	"github.com/egoist/mygo/ui"

	"furci/internal/core"
)

// Keep the decision tied to what was visible when the dialog opened.
type updateReview struct {
	version, notes, manifestID string
	ready                      bool
}

func reviewOf(s core.StatusSnapshot) updateReview {
	if s.UpdateReadyVersion != "" {
		return updateReview{version: s.UpdateReadyVersion, notes: s.UpdateNotes, ready: true}
	}
	return updateReview{version: s.UpdateAvailableVersion, notes: s.UpdateNotes, manifestID: s.UpdateManifestID}
}

func (d *DesktopUI) openUpdateReview() {
	if _, ok := d.updateButtonLabel(); !ok || d.busy || d.quitting || d.hasOpenModal() {
		return
	}
	if d.snap.UpdateReadyVersion != "" {
		d.triggerRestartToUpdate()
		return
	}
	d.review = reviewOf(d.snap)
	d.confirmDownloadUpdate = true
	d.focusConfirmWindow()
}

func (d *DesktopUI) updateDialog(c *ui.Context, p palette) {
	open := &d.confirmDownloadUpdate
	if d.confirmRestartUpdate {
		open = &d.confirmRestartUpdate
	}
	if !*open {
		return
	}
	r := d.review
	notes := strings.TrimSpace(strings.ReplaceAll(r.notes, "\r\n", "\n"))
	if notes == "" {
		notes = "此版本暂未提供更新说明。"
	}
	status, action := "签名已验证", "下载更新"
	message, color := "下载并验证后，下次启动 Furci 时生效。", p.secondary
	if r.ready {
		status, action = "已下载并验证", "重启并更新"
		message = "可以立即重启，也可以等下次启动 Furci 时再生效。"
		if d.restartCutOff != "" || d.restartDuetStopped {
			message, color = d.quitWarning(true), p.orangeText
		}
	}
	stale := r != reviewOf(d.snap)
	if stale {
		message, color = "更新状态已变化，请关闭后重新查看。", p.orangeText
	}

	ui.DialogBase(c, open, func(backdrop, pnl ui.Element) {
		dialogPanel(c, p, backdrop, pnl, 502, "更新内容", open)
		ui.Row(c).AlignItems(ui.Center).Gap(10).Shrink(0).Children(func() {
			ui.Icon(c, UpgradeSVG).FontSize(18).TextColor(p.accent)
			ui.Text(c, "Furci v"+core.Version+" → v"+r.version).FontSize(15).FontWeight(medium).
				TextColor(p.label).SingleLine().Grow(1).Shrink(1)
			badge(c, p, toneGood, status)
		})
		// Only the release notes scroll. A long changelog must never push the
		// restart warning or either decision out of the smallest window.
		ui.Scroll(c.Key("update-notes-"+r.version)).KeepScrollbars(true).MinHeight(0).MaxHeight(260).Shrink(1).
			Padding(12, 16).Radius(9).Background(p.fill).Children(func() {
			ui.Text(c, notes).FontSize(textBody).LineHeight(1.55).TextColor(p.label).Shrink(0)
		})
		ui.Text(c, message).FontSize(13).LineHeight(1.45).TextColor(color).Shrink(0)
		ui.Row(c).Gap(8).Padding(4, 0, 0, 0).Shrink(0).Children(func() {
			ui.Spacer(c)
			if button(c, p, buttonPlain, nil, "稍后再说", false).Clicked() {
				*open = false
			}
			disabled := stale || d.busy || d.snap.UpdateBusy || d.quitting
			if button(c, p, buttonPrimary, nil, action, disabled).MinWidth(104).Clicked() && *open && !disabled {
				if r.ready {
					// Recheck after reading the notes: a new session may have started.
					who, paused := d.cutOffByQuit(), d.quitResumesDuet()
					if (who != "" && who != d.restartCutOff) || (paused && !d.restartDuetStopped) {
						d.restartCutOff, d.restartDuetStopped = who, paused
						return
					}
					*open = false
					d.performRestartToUpdate()
				} else {
					*open = false
					d.triggerApplyUpdate(r.manifestID)
				}
			}
		})
	})
}
