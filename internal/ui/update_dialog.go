package uiapp

import (
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/egoist/mygo"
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
		return updateReview{version: s.UpdateReadyVersion, notes: s.UpdateNotes, manifestID: s.UpdateManifestID, ready: true}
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
	d.updateError = ""
	d.confirmDownloadUpdate = true
	d.focusConfirmWindow()
}

func updatePercent(info core.UpdateDetail) int64 {
	if info.Size <= 0 {
		return 0
	}
	return min(100, max(0, info.Received*100/info.Size))
}

func transferSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1024:
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func packageSummary(detail core.UpdateDetail) string {
	platform := detail.Target
	if platform == "" {
		platform = runtime.GOOS + "/" + runtime.GOARCH
	}
	switch platform {
	case "darwin/universal":
		platform = "macOS 通用版"
	case "darwin/arm64":
		platform = "macOS Apple 芯片"
	case "darwin/amd64":
		platform = "macOS Intel"
	case "windows/amd64":
		platform = "Windows x64"
	}
	parts := []string{platform}
	if detail.Size > 0 {
		parts = append(parts, transferSize(detail.Size))
	}
	if at, err := time.Parse(time.RFC3339, detail.PublishedAt); err == nil {
		parts = append(parts, at.Local().Format("2006-01-02 15:04")+" 发布")
	}
	return strings.Join(parts, "  ·  ")
}

func (d *DesktopUI) updateDialog(c *ui.Context, p palette) {
	if !d.confirmDownloadUpdate && !d.confirmRestartUpdate {
		return
	}
	current := reviewOf(d.snap)
	if d.confirmDownloadUpdate && current.ready && current.version == d.review.version && current.notes == d.review.notes && current.manifestID == d.review.manifestID {
		d.review = current
		d.restartCutOff, d.restartDuetStopped = d.cutOffByQuit(), d.quitResumesDuet()
		d.confirmDownloadUpdate, d.confirmRestartUpdate = false, true
	}
	open := &d.confirmDownloadUpdate
	if d.confirmRestartUpdate {
		open = &d.confirmRestartUpdate
	}
	r, detail := d.review, d.snap.UpdateDetail
	stale := r != current
	progress := !stale && (detail.Phase.CanCancel() || detail.Phase == core.UpdatePreparing)
	title, status, statusTone := "更新内容", "清单签名有效", toneGood
	if r.ready {
		title, status = "更新已就绪", "已下载并验证"
	} else if progress {
		title = "更新进度"
	} else if !stale && detail.Phase == core.UpdateManual {
		title, status = "手动安装", "已下载并验证"
		if d.updateError != "" {
			status, statusTone = "需重新检查", toneBad
		}
	} else if !stale && detail.Phase == core.UpdateFailed {
		status, statusTone = "更新失败", toneBad
	}
	ui.DialogBase(c, open, func(backdrop, pnl ui.Element) {
		dialogPanel(c, p, backdrop, pnl, 526, title, open)
		ui.Row(c).AlignItems(ui.Center).Gap(12).Shrink(0).Children(func() {
			ui.Box(c).Size(40, 40).Radius(11).Background(p.accent.Alpha(0.11)).Justify(ui.Center).AlignItems(ui.Center).Children(func() {
				ui.Icon(c, UpgradeSVG).FontSize(24).TextColor(p.accent)
			})
			ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
				ui.Text(c, "Furci v"+core.Version+" → v"+r.version).FontSize(16).FontWeight(bold).TextColor(p.label).SingleLine()
				if !stale {
					ui.Text(c, packageSummary(detail)).FontSize(textSmall).TextColor(p.secondary).SingleLine()
				}
			})
			if !stale {
				badge(c, p, statusTone, status)
			}
		})
		if progress {
			d.transferPanel(c, p, open, detail)
			return
		}
		ui.Scroll(c.Key("update-notes-"+r.version)).KeepScrollbars(true).MinHeight(0).MaxHeight(243).Shrink(1).
			Padding(12, 16).Radius(9).Background(p.fill).Children(func() {
			releaseText(c, p, r.version, r.notes)
		})
		message, col := "下载并验证后，下次启动 Furci 时生效。", p.secondary
		action := "下载更新"
		switch {
		case stale:
			message, col = "更新状态已变化，请关闭后重新查看。", p.orangeText
		case r.ready:
			action = "重启并更新"
			message = "可以立即重启，也可以等下次启动 Furci 时再生效。"
			if d.restartCutOff != "" || d.restartDuetStopped {
				message, col = d.quitWarning(true), p.orangeText
			}
		case detail.Phase == core.UpdateManual:
			message = "安装包已保存，请打开所在文件夹进行手动安装。"
			action = "打开所在文件夹"
		case detail.Phase == core.UpdateFailed:
			message, col = d.snap.UpdateStatus, p.redText
			action = "重试下载"
		case detail.Phase == core.UpdateCanceled:
			message = "已取消下载，当前版本保持不变。"
			action = "重新下载"
		}
		if d.updateError != "" && !stale {
			message, col = d.updateError, p.redText
		}
		note := ui.Text(c, message).FontSize(13).LineHeight(1.45).TextColor(col).Shrink(0)
		if !r.ready {
			note.MaxLines(3).Tooltip(message)
		}
		disabled := stale || d.busy || d.snap.UpdateBusy || d.quitting
		ui.Row(c).Gap(6).Padding(4, 0, 0, 0).Shrink(0).Children(func() {
			if !r.ready && !stale && detail.Phase != core.UpdateManual {
				if button(c, p, buttonGhost, nil, "跳过此版本", disabled).Clicked() {
					d.deferReview(false)
				}
				if button(c, p, buttonGhost, ClockSVG, "明天提醒", disabled).Tooltip("明天上午 9 点再次提醒").Clicked() {
					d.deferReview(true)
				}
			}
			ui.Spacer(c)
			if button(c, p, buttonPlain, nil, "稍后再说", false).Clicked() {
				*open = false
			}
			if !button(c.Key(action), p, buttonPrimary, nil, action, disabled).MinWidth(104).Clicked() || !*open || disabled {
				return
			}
			switch {
			case r.ready:
				// Recheck after reading the notes: a new session may have started.
				who, paused := d.cutOffByQuit(), d.quitResumesDuet()
				if (who != "" && who != d.restartCutOff) || (paused && !d.restartDuetStopped) {
					d.restartCutOff, d.restartDuetStopped = who, paused
					return
				}
				*open = false
				d.performRestartToUpdate()
			case detail.Phase == core.UpdateManual:
				d.revealUpdate(r, detail)
			default:
				d.triggerApplyUpdate(r.manifestID)
			}
		})
	})
}

func (d *DesktopUI) transferPanel(c *ui.Context, p palette, open *bool, info core.UpdateDetail) {
	label, value := "正在核对更新…", float64(-1)
	switch info.Phase {
	case core.UpdateDownloading:
		label = "正在下载"
		if info.Size > 0 {
			value = float64(info.Received) / float64(info.Size)
		}
	case core.UpdatePreparing:
		label, value = "正在校验并准备更新…", 1
	}
	ui.Column(c).Padding(14, 16).Gap(10).Background(p.fill).Radius(10).Children(func() {
		ui.Row(c).AlignItems(ui.Center).Children(func() {
			ui.Text(c, label).FontSize(textBody).FontWeight(medium).TextColor(p.label)
			ui.Spacer(c)
			if value >= 0 {
				ui.Text(c, fmt.Sprintf("%d%%", updatePercent(info))).FontWeight(bold).TextColor(p.accent)
			}
		})
		ui.Progress(c, value).Height(7).Background(p.switchOff).TextColor(p.accent).Label("下载进度")
		if info.Phase == core.UpdateDownloading {
			ui.Row(c).AlignItems(ui.Center).Children(func() {
				ui.Text(c, transferSize(info.Received)+" / "+transferSize(info.Size)).TextColor(p.secondary).FontSize(13)
				ui.Spacer(c)
				if info.BytesPerSecond > 0 {
					ui.Text(c, transferSize(info.BytesPerSecond)+"/s").TextColor(p.secondary).FontSize(13)
				}
			})
		}
	})
	hint := "关闭窗口后仍会继续下载，完成后会通知你。退出 Furci 会中断下载。"
	if info.Phase == core.UpdatePreparing {
		hint = "下载完成，正在验证安装包。可以关闭窗口，准备好后会通知你。"
	}
	ui.Text(c, hint).FontSize(13).TextColor(p.secondary)
	ui.Row(c).Gap(8).Children(func() {
		ui.Spacer(c)
		if info.Phase.CanCancel() && button(c, p, buttonPlain, nil, "取消下载", false).Clicked() && d.ctrl != nil {
			d.ctrl.CancelAppUpdate(d.review.manifestID)
		}
		label := "后台下载"
		if info.Phase == core.UpdatePreparing {
			label = "转到后台"
		}
		if button(c, p, buttonPrimary, nil, label, false).Clicked() {
			*open = false
		}
	})
}

func (d *DesktopUI) deferReview(tomorrow bool) {
	if d.ctrl == nil || d.busy {
		return
	}
	review := d.review
	d.busy = true
	go func() {
		err := d.ctrl.DeferAppUpdate(review.manifestID, tomorrow)
		d.dispatchUI(func() {
			d.busy = false
			if err != nil {
				d.updateError = err.Error()
			} else if d.review == review {
				d.confirmDownloadUpdate = false
			}
		})
	}()
}

func (d *DesktopUI) revealUpdate(review updateReview, detail core.UpdateDetail) {
	d.busy = true
	go func() {
		ok := core.MatchesUpdateFile(detail.ManualPath, detail.Size, detail.ManualSHA256)
		d.dispatchUI(func() {
			d.busy = false
			if !d.confirmDownloadUpdate || review != reviewOf(d.snap) {
				return
			}
			if !ok {
				d.updateError = "安装包已被移除或更改，请关闭后重新检查更新。"
				return
			}
			mygo.Shell.ShowItemInFolder(detail.ManualPath)
			d.confirmDownloadUpdate = false
		})
	}()
}
