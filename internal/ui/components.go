package uiapp

import (
	"time"

	"github.com/egoist/mygo/ui"
)

// mono is technical text in the coding font.
func mono(c *ui.Context, s string, size float32, col ui.Color) ui.Element {
	return ui.Text(c, s).Font(monoFont).FontSize(size).TextColor(col).SingleLine()
}

// eyebrow is a small uppercase mono caption, as `// NETWORK`.
func eyebrow(c *ui.Context, s string, col ui.Color) ui.Element {
	return mono(c, s, 10.5, col).LetterSpacing(0.6)
}

// card is a bordered panel with a header row (glyph, title, mono tag) above body.
func card(c *ui.Context, p palette, icon *ui.SVG, title, tag string, body func()) {
	cardX(c, p, icon, title, func() {
		if tag != "" {
			eyebrow(c, tag, p.tertiary)
		}
	}, body)
}

// cardX is card with custom trailing content in its header.
func cardX(c *ui.Context, p palette, icon *ui.SVG, title string, trailing, body func()) {
	ui.Column(c).Radius(10).Background(p.card).Border(1, p.cardEdge).Clip().Children(func() {
		ui.Row(c).MinHeight(40).Padding(8, 14).Gap(8).AlignItems(ui.Center).Children(func() {
			if icon != nil {
				ui.Icon(c, icon).FontSize(14).TextColor(p.secondary)
			}
			ui.Text(c, title).FontSize(13).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Spacer(c)
			trailing()
		})
		ui.Box(c).Height(1).Background(p.separator)
		body()
	})
}

// rowSeparator is a hairline between rows, inset from both edges.
func rowSeparator(c *ui.Context, p palette) {
	ui.Row(c).Padding(0, 14).Children(func() {
		ui.Box(c).Height(1).Grow(1).Background(p.separator)
	})
}

// row lays out a labeled row with trailing content.
func row(c *ui.Context, p palette, label string, trailing func()) {
	ui.Row(c).MinHeight(42).Padding(8, 14).AlignItems(ui.Center).Gap(12).Children(func() {
		ui.Text(c, label).FontSize(13).TextColor(p.secondary).SingleLine().Shrink(0)
		ui.Spacer(c)
		trailing()
	})
}

// kvRow is a read-only row whose value sits right-aligned, mono when technical.
func kvRow(c *ui.Context, p palette, label, value string, isMono bool, col ui.Color) {
	row(c, p, label, func() {
		if isMono {
			mono(c, value, 12.5, col).Shrink(1).TruncateMiddle().TextAlign(ui.End)
		} else {
			ui.Text(c, value).FontSize(13).TextColor(col).SingleLine().Shrink(1).TextAlign(ui.End)
		}
	})
}

// stackRow puts a long value under its label, for text that wraps.
func stackRow(c *ui.Context, p palette, label, value string) {
	ui.Column(c).Padding(10, 14).Gap(4).Children(func() {
		ui.Text(c, label).FontSize(13).TextColor(p.secondary).SingleLine()
		ui.Text(c, value).FontSize(12.5).LineHeight(1.4).TextColor(p.label)
	})
}

// badge is a status pill: a dot and a label in the tone's tint.
func badge(c *ui.Context, p palette, tn tone, text string) {
	base, fg := p.tint(tn)
	ui.Row(c).AlignItems(ui.Center).Gap(6).Padding(2, 9, 2, 7).Radius(999).Background(base.Alpha(0.13)).Shrink(0).Children(func() {
		ui.Box(c).Size(6, 6).Radius(1).Background(base)
		ui.Text(c, text).FontSize(11.5).FontWeight(500).TextColor(fg).SingleLine()
	})
}

// keycap is a keyboard shortcut hint.
func keycap(c *ui.Context, p palette, s string) {
	ui.Row(c).Padding(1, 5).Radius(4).Border(1, p.cardEdge).Shrink(0).Children(func() {
		mono(c, s, 10, p.tertiary)
	})
}

// glyphTile is a square tile holding a glyph. With a tint it is lit with a
// gradient (the hero state); otherwise neutral, as row icons in dev tools.
func glyphTile(c *ui.Context, p palette, key string, icon *ui.SVG, tint *ui.Color, size, radius, glyphSize float32) {
	tile := ui.Box(c).Key(key).Size(size, size).Radius(radius).Shrink(0).Center()
	iconCol := p.secondary
	if tint != nil {
		top := tile.AnimateColor("top", tint.MixOklab(ui.RGB(255, 255, 255), 0.12), colorEase)
		bottom := tile.AnimateColor("bottom", tint.MixOklab(ui.RGB(0, 0, 0), 0.12), colorEase)
		tile.Gradient(top, bottom, 160).Shadow(0, 4, 14, 0, tint.Alpha(0.35))
		iconCol = ui.RGB(255, 255, 255)
	} else {
		tile.Background(p.fill).Border(1, p.cardEdge)
	}
	tile.Children(func() {
		ui.Icon(c, icon).FontSize(glyphSize).TextColor(iconCol)
	})
}

// dotGrid paints a faint blueprint dot grid over an element's box.
func dotGrid(col ui.Color, step float32) func(pt *ui.Painter, r ui.Rect) {
	return func(pt *ui.Painter, r ui.Rect) {
		for y := r.Y + step/2; y < r.Y+r.H; y += step {
			for x := r.X + step/2; x < r.X+r.W; x += step {
				pt.Fill(ui.Rect{X: x, Y: y, W: 1.2, H: 1.2}, col, 0)
			}
		}
	}
}

// toggleSwitch is the master switch: a capsule track that turns green, with a
// white knob gliding across.
func toggleSwitch(c *ui.Context, p palette, on *bool, label string, disabled bool) ui.Element {
	sw := ui.SwitchBase(c, on).Size(42, 24).Radius(12).Label(label).Disabled(disabled).Cursor(ui.CursorPointer)
	pos := sw.Animate("knob", b2f(*on), 200*time.Millisecond)
	sw.Background(p.switchOff.MixOklab(p.green, pos))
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
	track := parts.Track.Label(label).Padding(2).Gap(2).Radius(7).Background(p.fill).Border(1, p.cardEdge)
	track.Children(func() {
		for i, text := range labels {
			s := parts.Segment(i).Padding(3, 12).Radius(5).MinWidth(64).Cursor(ui.CursorPointer)
			weight, col := 400, p.secondary
			if i == *selected {
				weight, col = 500, p.label
				s.Background(p.segSelected).Shadow(0, 1, 2, 0, ui.RGBA(0, 0, 0, 0.12))
			} else if s.Hovered() {
				s.Background(p.hover)
			}
			s.Transition(ui.ElementTransition{Colors: true, Shadows: true, Duration: 140 * time.Millisecond})
			s.Children(func() {
				ui.Text(c, text).FontSize(12).FontWeight(weight).TextColor(col).SingleLine()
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

// button is a compact rectangular button with an optional leading glyph.
func button(c *ui.Context, p palette, kind buttonKind, icon *ui.SVG, label string, disabled bool) ui.Element {
	b := ui.ButtonBase(c).Label(label).Padding(6, 12).Gap(7).Radius(7).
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
		b.InsetShadow(0, 1, 0, 0, ui.RGBA(255, 255, 255, 0.16)).Shadow(0, 2, 8, 0, p.accent.Alpha(0.3))
	case buttonDanger:
		face, fg, iconCol, border = p.card, p.redText, p.redText, p.red.Alpha(0.35)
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
	b.Transition(ui.ElementTransition{Colors: true, Duration: 110 * time.Millisecond})
	b.Children(func() {
		if icon != nil {
			ui.Icon(c, icon).FontSize(14).TextColor(iconCol)
		}
		if label != "" {
			ui.Text(c, label).FontSize(12.5).FontWeight(500).TextColor(fg).SingleLine()
		}
	})
	return b
}

func b2f(v bool) float32 {
	if v {
		return 1
	}
	return 0
}
