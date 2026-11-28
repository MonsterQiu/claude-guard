package uiapp

import (
	"runtime"
	"time"

	"github.com/egoist/mygo/ui"
)

// palette holds Apple Human Interface Guidelines system colors (iOS / macOS),
// resolved for the current light or dark appearance.
type palette struct {
	dark bool

	// Grouped backgrounds, as System Settings and iOS inset-grouped lists.
	canvas     ui.Color // systemGroupedBackground
	card       ui.Color // secondarySystemGroupedBackground
	cardEdge   ui.Color // hairline that lifts a card off the canvas
	separator  ui.Color
	elevated   ui.Color // push-button face
	elevatedHi ui.Color
	elevatedLo ui.Color

	// Labels
	label     ui.Color
	secondary ui.Color
	tertiary  ui.Color

	// Fills for tracks and fields
	fill        ui.Color
	segSelected ui.Color
	switchOff   ui.Color

	// System tints
	blue, green, red, orange, indigo, purple, teal, gray ui.Color
	blueHover, bluePressed                               ui.Color

	// Accessible tints for small text on light/dark backgrounds
	greenText, redText, orangeText ui.Color
}

func applePalette(dark bool) palette {
	if dark {
		return palette{
			dark:        true,
			canvas:      ui.Hex("#1c1c1e"),
			card:        ui.Hex("#2c2c2e"),
			cardEdge:    ui.RGBA(255, 255, 255, 0.06),
			separator:   ui.RGBA(84, 84, 88, 0.65),
			elevated:    ui.Hex("#3a3a3c"),
			elevatedHi:  ui.Hex("#444446"),
			elevatedLo:  ui.Hex("#4e4e50"),
			label:       ui.Hex("#f5f5f7"),
			secondary:   ui.Hex("#98989d"),
			tertiary:    ui.Hex("#7c7c80"),
			fill:        ui.Hex("#3a3a3c"),
			segSelected: ui.Hex("#636366"),
			switchOff:   ui.Hex("#48484a"),
			blue:        ui.Hex("#0a84ff"),
			blueHover:   ui.Hex("#2a95ff"),
			bluePressed: ui.Hex("#0070e0"),
			green:       ui.Hex("#30d158"),
			red:         ui.Hex("#ff453a"),
			orange:      ui.Hex("#ff9f0a"),
			indigo:      ui.Hex("#5e5ce6"),
			purple:      ui.Hex("#bf5af2"),
			teal:        ui.Hex("#40c8e0"),
			gray:        ui.Hex("#8e8e93"),
			greenText:   ui.Hex("#30db5b"),
			redText:     ui.Hex("#ff6961"),
			orangeText:  ui.Hex("#ffb340"),
		}
	}
	return palette{
		canvas:      ui.Hex("#f2f2f7"),
		card:        ui.Hex("#ffffff"),
		cardEdge:    ui.RGBA(0, 0, 0, 0.05),
		separator:   ui.RGBA(60, 60, 67, 0.16),
		elevated:    ui.Hex("#ffffff"),
		elevatedHi:  ui.Hex("#f7f7f9"),
		elevatedLo:  ui.Hex("#ececf0"),
		label:       ui.Hex("#1d1d1f"),
		secondary:   ui.Hex("#6e6e73"),
		tertiary:    ui.Hex("#8e8e93"),
		fill:        ui.Hex("#eeeef0"),
		segSelected: ui.Hex("#ffffff"),
		switchOff:   ui.Hex("#e3e3e8"),
		blue:        ui.Hex("#007aff"),
		blueHover:   ui.Hex("#0a6fe6"),
		bluePressed: ui.Hex("#0062cc"),
		green:       ui.Hex("#34c759"),
		red:         ui.Hex("#ff3b30"),
		orange:      ui.Hex("#ff9500"),
		indigo:      ui.Hex("#5856d6"),
		purple:      ui.Hex("#af52de"),
		teal:        ui.Hex("#30b0c7"),
		gray:        ui.Hex("#8e8e93"),
		greenText:   ui.Hex("#248a3d"),
		redText:     ui.Hex("#d70015"),
		orangeText:  ui.Hex("#c93400"),
	}
}

// theme maps the palette onto mygo's widget theme, so built-in controls
// (text field, alert dialog, focus ring, tooltips) match the custom ones.
func (p palette) theme(base ui.Theme) ui.Theme {
	t := base
	t.Radius = 8
	t.FontSize = 13
	t.Background = p.card
	t.Surface = p.fill
	t.SurfaceHover = p.elevatedHi
	t.SurfacePressed = p.elevatedLo
	t.Border = p.separator
	t.Text = p.label
	t.TextMuted = p.secondary
	t.Accent = p.blue
	t.AccentHover = p.blueHover
	t.AccentPressed = p.bluePressed
	t.AccentText = ui.RGB(255, 255, 255)
	t.Success = p.green
	t.Danger = p.red
	t.Warning = p.orange
	t.Focus = p.blue.Alpha(0.5)
	t.FocusRingWidth = 3
	t.FocusRingOffset = 0
	t.Selection = p.blue.Alpha(0.28)
	return t
}

// semibold is the heading weight: PingFang SC / SF Pro ship a true Semibold on
// macOS, while Microsoft YaHei on Windows only has Regular and Bold.
var semibold = func() int {
	if runtime.GOOS == "darwin" {
		return 600
	}
	return 700
}()

// tone is the overall protection state, which drives the hero tile, the status
// capsule and the feedback banner.
type tone int

const (
	toneNeutral tone = iota
	toneGood
	toneWarn
	toneBad
)

// tint returns the base tint of a tone and its accessible text color.
func (p palette) tint(tn tone) (base, text ui.Color) {
	switch tn {
	case toneGood:
		return p.green, p.greenText
	case toneWarn:
		return p.orange, p.orangeText
	case toneBad:
		return p.red, p.redText
	default:
		return p.gray, p.secondary
	}
}

// tileGradient returns top and bottom colors for a Settings-style icon tile:
// the tint lightened toward the top, as Apple's app and settings icons are lit.
func tileGradient(base ui.Color) (top, bottom ui.Color) {
	return base.MixOklab(ui.RGB(255, 255, 255), 0.18), base.MixOklab(ui.RGB(0, 0, 0), 0.06)
}

var colorEase = ui.Animation{Duration: 260 * time.Millisecond, Oklab: true}

// iconTile draws a rounded-square tile filled with a lit gradient of tint and a
// white glyph, as the rows of macOS System Settings.
func iconTile(c *ui.Context, key string, icon *ui.SVG, tint ui.Color, size, radius, glyph float32) {
	tile := ui.Box(c).Key(key).Size(size, size).Radius(radius).Shrink(0).Center()
	top, bottom := tileGradient(tint)
	top = tile.AnimateColor("top", top, colorEase)
	bottom = tile.AnimateColor("bottom", bottom, colorEase)
	tile.Gradient(top, bottom, 180).Children(func() {
		ui.Icon(c, icon).FontSize(glyph).TextColor(ui.RGB(255, 255, 255))
	})
}

// groupCard is an inset-grouped list container.
func groupCard(c *ui.Context, p palette) ui.Element {
	card := ui.Column(c).Radius(12).Background(p.card).Border(0.5, p.cardEdge)
	if !p.dark {
		card.Shadow(0, 1, 2, 0, ui.RGBA(0, 0, 0, 0.04))
	}
	return card
}

// rowSeparator is a hairline inset to the start of the row labels and from the
// trailing edge, as macOS System Settings draws between grouped rows.
func rowSeparator(c *ui.Context, p palette, inset float32) {
	ui.Row(c).PaddingStart(inset).PaddingEnd(14).Children(func() {
		ui.Box(c).Height(0.5).Grow(1).Background(p.separator)
	})
}

// sectionHeader is the small caption above a group.
func sectionHeader(c *ui.Context, p palette, title string) {
	ui.Text(c, title).FontSize(11.5).FontWeight(500).TextColor(p.secondary).Padding(16, 14, 6, 14)
}

// appleSwitch is an iOS-style switch: a green capsule track with a white knob that
// glides across with a soft shadow.
func appleSwitch(c *ui.Context, p palette, on *bool, label string, disabled bool) ui.Element {
	sw := ui.SwitchBase(c, on).Size(44, 26).Radius(13).Label(label).Disabled(disabled).Cursor(ui.CursorPointer)
	pos := sw.Animate("knob", b2f(*on), 220*time.Millisecond)
	sw.Background(p.switchOff.MixOklab(p.green, pos))
	sw.Draw(func(pt *ui.Painter, r ui.Rect) {
		const in = 2
		d := r.H - 2*in
		knob := ui.Rect{X: r.X + in + pos*(r.W-r.H), Y: r.Y + in, W: d, H: d}
		pt.Shadow(knob, d/2, 0, 2, 5, 0, ui.RGBA(0, 0, 0, 0.18))
		pt.Shadow(knob, d/2, 0, 0, 1, 0, ui.RGBA(0, 0, 0, 0.08))
		pt.Fill(knob, ui.RGB(255, 255, 255), d/2)
	})
	return sw
}

// appleSegmented is a segmented control with a recessed track and a raised
// white thumb, as UISegmentedControl and NSSegmentedControl draw it.
func appleSegmented(c *ui.Context, p palette, selected *int, label string, labels ...string) bool {
	parts := ui.SegmentedBase(c, selected, len(labels))
	track := parts.Track.Label(label).Padding(2).Gap(2).Radius(8).Background(p.fill)
	track.Children(func() {
		for i, text := range labels {
			s := parts.Segment(i).Padding(3, 12).Radius(6).MinWidth(64).Cursor(ui.CursorPointer)
			weight := 400
			col := p.secondary
			if i == *selected {
				weight, col = 500, p.label
				s.Background(p.segSelected).
					Shadow(0, 1, 3, 0, ui.RGBA(0, 0, 0, 0.10)).
					Shadow(0, 0, 0, 0.5, ui.RGBA(0, 0, 0, 0.04))
			} else if s.Hovered() {
				s.Background(p.label.Alpha(0.04))
			}
			s.Transition(ui.ElementTransition{Colors: true, Shadows: true, Duration: 160 * time.Millisecond})
			s.Children(func() {
				ui.Text(c, text).FontSize(12).FontWeight(weight).TextColor(col).SingleLine()
			})
		}
	})
	return track.Changed()
}

// buttonKind selects the look of a capsule button.
type buttonKind int

const (
	buttonPlain   buttonKind = iota // raised face, as a macOS push button
	buttonPrimary                   // filled with the accent
)

// capsuleButton is a rounded capsule button with an optional leading glyph.
func capsuleButton(c *ui.Context, p palette, kind buttonKind, icon *ui.SVG, label string, disabled bool) ui.Element {
	b := ui.ButtonBase(c).Label(label).Padding(8, 15).Gap(6).Radius(999).
		AlignItems(ui.Center).Justify(ui.Center).Disabled(disabled).Cursor(ui.CursorPointer)

	face, hover, pressed, fg, iconCol := p.elevated, p.elevatedHi, p.elevatedLo, p.label, p.blue
	if kind == buttonPrimary {
		face, hover, pressed, fg, iconCol = p.blue, p.blueHover, p.bluePressed, ui.RGB(255, 255, 255), ui.RGB(255, 255, 255)
	}
	bg := face
	if !disabled {
		if b.Pressed() {
			bg = pressed
		} else if b.Hovered() {
			bg = hover
		}
	}
	b.Background(bg)
	if kind == buttonPrimary {
		b.Shadow(0, 2, 8, 0, p.blue.Alpha(0.28))
	} else {
		b.Border(0.5, p.cardEdge)
		if !p.dark {
			b.Shadow(0, 1, 2, 0, ui.RGBA(0, 0, 0, 0.06))
		}
	}
	b.Transition(ui.ElementTransition{Colors: true, Shadows: true, Duration: 120 * time.Millisecond})
	b.Children(func() {
		if icon != nil {
			ui.Icon(c, icon).FontSize(14).TextColor(iconCol)
		}
		ui.Text(c, label).FontSize(13).FontWeight(500).TextColor(fg).SingleLine()
	})
	return b
}

// textLink is a quiet footer action that brightens on hover.
func textLink(c *ui.Context, label string, col, hover ui.Color) bool {
	b := ui.ButtonBase(c).Label(label).Padding(3, 6).Radius(6).Cursor(ui.CursorPointer)
	textCol := col
	if b.Hovered() {
		textCol = hover
		b.Background(hover.Alpha(0.08))
	}
	b.Children(func() {
		ui.Text(c, label).FontSize(11.5).TextColor(textCol).SingleLine()
	})
	return b.Clicked()
}

func b2f(v bool) float32 {
	if v {
		return 1
	}
	return 0
}
