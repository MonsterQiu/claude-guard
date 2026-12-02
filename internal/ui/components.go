package uiapp

import (
	"time"

	"github.com/egoist/mygo/ui"
)

// Type scale. Everything a user reads is at least textSmall; there are no
// decorative captions below it.
const (
	textTitle  = 20   // page title
	textValue  = 17   // stat tile value
	textBody   = 13.5 // row labels, values, buttons
	textSmall  = 12.5 // secondary lines, badges, timestamps
	rowPadX    = 16   // horizontal inset of rows and separators
	sectionGap = 20   // space between sections of a page
)

// tabular is technical text, as ports, addresses, paths and times, in the
// UI font with digits of one width, so that numbers line up and do not
// jitter as they change.
func tabular(c *ui.Context, s string, size float32, col ui.Color) ui.Element {
	return ui.Text(c, s).FontSize(size).FontFeatures("tnum").TextColor(col).SingleLine()
}

// section is a group of rows: an optional heading with trailing content
// above a rounded panel holding body.
func section(c *ui.Context, p palette, title string, trailing func(), body func()) {
	ui.Column(c).Gap(8).Children(func() {
		if title != "" || trailing != nil {
			ui.Row(c).Padding(0, 4).MinHeight(24).Gap(8).AlignItems(ui.Center).Children(func() {
				ui.Text(c, title).FontSize(13).FontWeight(medium).TextColor(p.secondary).SingleLine()
				ui.Spacer(c)
				if trailing != nil {
					trailing()
				}
			})
		}
		panel(c, p).Children(body)
	})
}

// panel is the rounded surface that sections and tiles sit on.
func panel(c *ui.Context, p palette) ui.Element {
	return ui.Column(c).Radius(12).Background(p.card).Border(1, p.cardEdge).Clip()
}

// rowSeparator is a hairline between rows, inset from both edges.
func rowSeparator(c *ui.Context, p palette) {
	ui.Row(c).Padding(0, rowPadX).Children(func() {
		ui.Box(c).Height(1).Grow(1).Background(p.separator)
	})
}

// row lays out a labeled row with trailing content.
func row(c *ui.Context, p palette, label string, trailing func()) {
	ui.Row(c).MinHeight(48).Padding(8, rowPadX).AlignItems(ui.Center).Gap(12).Children(func() {
		ui.Text(c, label).FontSize(textBody).TextColor(p.label).SingleLine().Shrink(0)
		ui.Spacer(c)
		trailing()
	})
}

// descRow lays out a labeled row with a concise secondary description beneath the title.
func descRow(c *ui.Context, p palette, label, desc string, trailing func()) {
	ui.Row(c).MinHeight(54).Padding(10, rowPadX).AlignItems(ui.Center).Gap(12).Children(func() {
		ui.Column(c).Grow(1).Shrink(1).Gap(2).Children(func() {
			ui.Text(c, label).FontSize(textBody).TextColor(p.label).SingleLine()
			if desc != "" {
				ui.Text(c, desc).FontSize(textSmall).TextColor(p.secondary).MaxLines(2)
			}
		})
		trailing()
	})
}

// valueText is the read-only value at the end of a row; a technical one
// (an address, a path) has tabular digits and loses its middle when long.
func valueText(c *ui.Context, p palette, s string, technical bool, col ui.Color) ui.Element {
	if technical {
		return tabular(c, s, textBody, col).Shrink(1).TruncateMiddle().TextAlign(ui.End)
	}
	return ui.Text(c, s).FontSize(textBody).TextColor(col).SingleLine().Shrink(1).TextAlign(ui.End)
}

// kvRow is a read-only row whose value sits right-aligned.
func kvRow(c *ui.Context, p palette, label, value string, technical bool) {
	row(c, p, label, func() {
		valueText(c, p, value, technical, p.secondary)
	})
}

// badge is a status pill: a dot and a label in the tone's tint.
func badge(c *ui.Context, p palette, tn tone, text string) ui.Element {
	base, fg := p.tint(tn)
	b := ui.Row(c).AlignItems(ui.Center).Gap(6).Padding(3, 10, 3, 8).Radius(999).Background(base.Alpha(0.12)).Shrink(0)
	b.Children(func() {
		ui.Box(c).Size(6, 6).Radius(3).Background(base)
		ui.Text(c, text).FontSize(textSmall).FontWeight(medium).TextColor(fg).SingleLine()
	})
	return b
}

// pillButton is a badge that can be clicked: a notice that is also its own
// action, such as an update ready to install.
func pillButton(c *ui.Context, p palette, tn tone, icon *ui.SVG, label string, disabled bool) ui.Element {
	base, fg := p.tint(tn)
	b := ui.ButtonBase(c).Label(label).MinHeight(32).Padding(5, 12, 5, 10).Gap(6).Radius(999).
		AlignItems(ui.Center).Disabled(disabled).Cursor(ui.CursorPointer).Shrink(0)
	alpha := float32(0.12)
	if !disabled && b.Pressed() {
		alpha = 0.24
	} else if !disabled && b.Hovered() {
		alpha = 0.18
	}
	b.Background(base.Alpha(alpha)).Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
	pressPose(b, disabled)
	b.Children(func() {
		ui.Icon(c, icon).FontSize(15).TextColor(fg)
		ui.Text(c, label).FontSize(13).FontWeight(medium).TextColor(fg).SingleLine()
	})
	return b
}

// glyphTile is a square tile holding a glyph. With a tint it is lit with a
// gradient (the hero state); otherwise neutral.
func glyphTile(c *ui.Context, p palette, key string, icon *ui.SVG, tint *ui.Color, size, radius, glyphSize float32) {
	tile := ui.Box(c).Key(key).Size(size, size).Radius(radius).Shrink(0).Center()
	iconCol := p.secondary
	if tint != nil {
		top := tile.AnimateColor("top", tint.MixOklab(ui.RGB(255, 255, 255), 0.12), colorEase)
		bottom := tile.AnimateColor("bottom", tint.MixOklab(ui.RGB(0, 0, 0), 0.12), colorEase)
		tile.Gradient(top, bottom, 160).Shadow(0, 4, 14, 0, tint.Alpha(0.3))
		iconCol = ui.RGB(255, 255, 255)
	} else {
		tile.Background(p.fill)
	}
	tile.Children(func() {
		ui.Icon(c, icon).FontSize(glyphSize).TextColor(iconCol)
	})
}

// toggleSwitch is a capsule switch that turns green, its white knob gliding across.
func toggleSwitch(c *ui.Context, p palette, on *bool, label string, disabled bool) ui.Element {
	sw := ui.SwitchBase(c, on).Size(42, 24).Radius(12).Label(label).Disabled(disabled).Cursor(ui.CursorPointer)
	pos := sw.Spring("knob", b2f(*on), ui.SpringOptions{Duration: 260 * time.Millisecond, Bounce: 0.15})
	sw.Background(p.switchOff.MixOklab(p.green, min(max(pos, 0), 1)))
	sw.Draw(func(pt *ui.Painter, r ui.Rect) {
		const in = 2
		d := r.H - 2*in
		knob := ui.Rect{X: r.X + in + pos*(r.W-r.H), Y: r.Y + in, W: d, H: d}
		pt.Shadow(knob, d/2, 0, 1.5, 4, 0, ui.RGBA(0, 0, 0, 0.22))
		pt.Fill(knob, ui.RGB(255, 255, 255), d/2)
	})
	return sw
}

// segmented is a segmented control with a recessed track and a raised thumb.
func segmented(c *ui.Context, p palette, selected *int, label string, labels ...string) bool {
	parts := ui.SegmentedBase(c, selected, len(labels))
	track := parts.Track.Label(label).Padding(2).Gap(2).Radius(8).Background(p.fill)
	track.Children(func() {
		for i, text := range labels {
			s := parts.Segment(i).Padding(5, 14).Radius(6).MinWidth(64).Justify(ui.Center).Cursor(ui.CursorPointer)
			weight, col := 400, p.secondary
			if i == *selected {
				weight, col = medium, p.label
				s.Background(p.segSelected).Shadow(0, 1, 3, 0, ui.RGBA(0, 0, 0, 0.12))
			} else if s.Hovered() {
				s.Background(p.hover)
			}
			s.Transition(ui.ElementTransition{Colors: true, Shadows: true, Duration: 160 * time.Millisecond})
			s.Children(func() {
				ui.Text(c, text).FontSize(13).FontWeight(weight).TextColor(col).SingleLine()
			})
		}
	})
	return track.Changed()
}

// buttonKind selects the look of a button.
type buttonKind int

const (
	buttonPlain   buttonKind = iota // outlined, on the card color
	buttonPrimary                   // filled with the accent
	buttonDanger                    // outlined, red
	buttonGhost                     // no face until hovered
)

// pressPose sinks a control slightly while it is pressed: a pose only
// repaints, so the feedback is immediate and cheap.
func pressPose(b ui.Element, disabled bool) {
	pose := ui.Pose{}
	if !disabled && b.Pressed() {
		pose.Scale = 0.97
	}
	b.AnimatePose(pose, ui.Snappy)
}

// button is a rectangular button with an optional leading glyph.
func button(c *ui.Context, p palette, kind buttonKind, icon *ui.SVG, label string, disabled bool) ui.Element {
	b := ui.ButtonBase(c).Label(label).MinHeight(32).Padding(6, 14).Gap(7).Radius(8).
		AlignItems(ui.Center).Justify(ui.Center).Disabled(disabled).Cursor(ui.CursorPointer).Shrink(0)

	var face, fg, iconCol, border ui.Color
	switch kind {
	case buttonPrimary:
		face, fg, iconCol = p.accent, p.accentText, p.accentText
		if !disabled && b.Pressed() {
			face = p.accentPressed
		} else if !disabled && b.Hovered() {
			face = p.accentHover
		}
		b.InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.14)).Shadow(0, 2, 8, 0, p.accent.Alpha(0.25))
	case buttonDanger:
		face, fg, iconCol, border = p.card, p.redText, p.redText, p.red.Alpha(0.3)
		if !disabled && b.Pressed() {
			face = p.red.Alpha(0.16)
		} else if !disabled && b.Hovered() {
			face = p.red.Alpha(0.08)
		}
	case buttonGhost:
		face, fg, iconCol = ui.Transparent, p.secondary, p.secondary
		if !disabled && b.Pressed() {
			face, fg, iconCol = p.hover.Mix(p.label, 0.06), p.label, p.label
		} else if !disabled && b.Hovered() {
			face, fg, iconCol = p.hover, p.label, p.label
		}
	default:
		face, fg, iconCol, border = p.card, p.label, p.secondary, p.cardEdge
		if !disabled && b.Pressed() {
			face = p.fill.Mix(p.label, 0.06)
		} else if !disabled && b.Hovered() {
			face = p.fill
		}
	}
	b.Background(face)
	if border.A > 0 {
		b.Border(1, border)
	}
	b.Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
	pressPose(b, disabled)
	b.Children(func() {
		if icon != nil {
			ui.Icon(c, icon).FontSize(15).TextColor(iconCol)
		}
		if label != "" {
			ui.Text(c, label).FontSize(13).FontWeight(medium).TextColor(fg).SingleLine()
		}
	})
	return b
}

// iconButton is a square ghost button holding only a glyph; label names it
// for assistive technology and shows as its tooltip.
func iconButton(c *ui.Context, p palette, icon *ui.SVG, label string, danger, disabled bool) ui.Element {
	b := ui.ButtonBase(c).Label(label).Size(32, 32).Radius(8).Center().
		Disabled(disabled).Cursor(ui.CursorPointer).Shrink(0).Tooltip(label)
	face, col := ui.Transparent, p.secondary
	hot := p.label
	if danger {
		hot = p.redText
	}
	switch {
	case disabled:
	case b.Pressed():
		face, col = p.hover.Mix(p.label, 0.06), hot
	case b.Hovered():
		face, col = p.hover, hot
	}
	b.Background(face).Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})
	pressPose(b, disabled)
	b.Children(func() {
		ui.Icon(c, icon).FontSize(16).TextColor(col)
	})
	return b
}

// linkButton is a quiet text link with a trailing arrow.
func linkButton(c *ui.Context, p palette, label string) bool {
	link := ui.ButtonBase(c).Label(label).Padding(3, 8).Gap(4).Radius(6).AlignItems(ui.Center).Cursor(ui.CursorPointer)
	col := p.secondary
	if link.Hovered() {
		col = p.accent
	}
	link.Children(func() {
		ui.Text(c, label).FontSize(textSmall).TextColor(col).SingleLine()
		ui.Icon(c, ChevronSVG).FontSize(12).TextColor(col)
	})
	return link.Clicked()
}

// fieldRow is a form line in a dialog: a fixed-width label and its inputs.
func fieldRow(c *ui.Context, p palette, label string, fields func()) {
	ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
		ui.Text(c, label).Width(72).FontSize(13).TextColor(p.secondary).SingleLine().Shrink(0)
		fields()
	})
}

// field is a styled single-line text input.
func field(c *ui.Context, p palette, value *string, placeholder, label string, isMono bool) ui.Element {
	in := ui.TextInput(c, value).FontSize(13).Padding(6, 10).Radius(8).
		Background(p.fill).Border(1, p.cardEdge).Placeholder(placeholder).Label(label)
	if isMono {
		in.Font(monoFont)
	}
	return in
}

// textArea is a styled compact multi-line text input.
func textArea(c *ui.Context, p palette, value *string, placeholder, label string, height float32, isMono bool) ui.Element {
	in := ui.TextArea(c, value).FontSize(12.5).Padding(7, 10).Radius(8).Height(height).
		Background(p.fill).Border(1, p.cardEdge).Placeholder(placeholder).Label(label)
	if isMono {
		in.Font(monoFont)
	}
	return in
}

func b2f(v bool) float32 {
	if v {
		return 1
	}
	return 0
}
