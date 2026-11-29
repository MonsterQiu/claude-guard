package uiapp

import (
	"runtime"
	"time"

	"github.com/egoist/mygo/ui"
)

// monoFont renders technical values — ports, IPs, paths, shortcuts, logs — in
// the platform's best coding font, falling back down the list.
const monoFont = "SF Mono, Menlo, Cascadia Mono, Consolas, monospace"

// semibold is the heading weight: PingFang SC / SF Pro ship a true Semibold on
// macOS, while Microsoft YaHei on Windows only has Regular and Bold.
var semibold = func() int {
	if runtime.GOOS == "darwin" {
		return 600
	}
	return 700
}()

// palette is a dev-tool color system (graphite neutrals, an indigo accent, an
// aqua "terminal" highlight and semantic status tints) for light and dark.
type palette struct {
	dark bool

	window, sidebar, edge, card, cardEdge, separator, hover ui.Color
	label, secondary, tertiary                              ui.Color
	fill, segSelected, switchOff                            ui.Color

	accent, accentHover, accentPressed, accentText ui.Color
	neon                                           ui.Color

	green, orange, red, gray ui.Color
	greenText, orangeText    ui.Color
	redText                  ui.Color

	// Terminal panels stay dark in both appearances.
	termBg, termEdge, termText, termDim ui.Color
}

func newPalette(dark bool) palette {
	p := palette{
		termBg:   ui.Hex("#0c0c10"),
		termEdge: ui.RGBA(255, 255, 255, 0.08),
		termText: ui.Hex("#d6d6de"),
		termDim:  ui.Hex("#6c6c78"),
	}
	if dark {
		p.dark = true
		p.window = ui.Hex("#131317")
		p.sidebar = ui.Hex("#0e0e11")
		p.edge = ui.RGBA(255, 255, 255, 0.06)
		p.card = ui.Hex("#1a1a1f")
		p.cardEdge = ui.RGBA(255, 255, 255, 0.07)
		p.separator = ui.RGBA(255, 255, 255, 0.06)
		p.hover = ui.RGBA(255, 255, 255, 0.05)
		p.label = ui.Hex("#ececf1")
		p.secondary = ui.Hex("#9a9aa8")
		p.tertiary = ui.Hex("#64646f")
		p.fill = ui.Hex("#24242b")
		p.segSelected = ui.Hex("#3a3a45")
		p.switchOff = ui.Hex("#34343d")
		p.accent = ui.Hex("#7c7cff")
		p.accentHover = ui.Hex("#8e8eff")
		p.accentPressed = ui.Hex("#6a6af0")
		p.neon = ui.Hex("#3ee6c4")
		p.green = ui.Hex("#30d158")
		p.orange = ui.Hex("#ff9f0a")
		p.red = ui.Hex("#ff453a")
		p.gray = ui.Hex("#8e8e93")
		p.greenText = ui.Hex("#4ade80")
		p.orangeText = ui.Hex("#ffb340")
		p.redText = ui.Hex("#ff6b6b")
	} else {
		p.window = ui.Hex("#fafafb")
		p.sidebar = ui.Hex("#f2f2f5")
		p.edge = ui.RGBA(0, 0, 0, 0.07)
		p.card = ui.Hex("#ffffff")
		p.cardEdge = ui.RGBA(0, 0, 0, 0.08)
		p.separator = ui.RGBA(0, 0, 0, 0.06)
		p.hover = ui.RGBA(0, 0, 0, 0.045)
		p.label = ui.Hex("#17171c")
		p.secondary = ui.Hex("#62626e")
		p.tertiary = ui.Hex("#9a9aa6")
		p.fill = ui.Hex("#efeff3")
		p.segSelected = ui.Hex("#ffffff")
		p.switchOff = ui.Hex("#dcdce3")
		p.accent = ui.Hex("#5b5bd6")
		p.accentHover = ui.Hex("#4e4ec8")
		p.accentPressed = ui.Hex("#4242b5")
		p.neon = ui.Hex("#0c8f7d")
		p.green = ui.Hex("#34c759")
		p.orange = ui.Hex("#ff9500")
		p.red = ui.Hex("#ff3b30")
		p.gray = ui.Hex("#8e8e93")
		p.greenText = ui.Hex("#1f8a3a")
		p.orangeText = ui.Hex("#c25e00")
		p.redText = ui.Hex("#d70015")
	}
	p.accentText = ui.RGB(255, 255, 255)
	return p
}

// theme maps the palette onto mygo's widget theme, so built-in controls
// (text field, alert dialog, focus ring, tooltips, scroll bars) match.
func (p palette) theme(base ui.Theme) ui.Theme {
	t := base
	t.Radius = 7
	t.FontSize = 13
	t.Background = p.card
	t.Surface = p.fill
	t.SurfaceHover = p.fill.Mix(p.label, 0.06)
	t.SurfacePressed = p.fill.Mix(p.label, 0.12)
	t.Border = p.cardEdge
	t.Text = p.label
	t.TextMuted = p.secondary
	t.Accent = p.accent
	t.AccentHover = p.accentHover
	t.AccentPressed = p.accentPressed
	t.AccentText = p.accentText
	t.InactiveAccent = p.accent
	t.Success = p.green
	t.Danger = p.red
	t.Warning = p.orange
	t.Focus = p.accent.Alpha(0.55)
	t.FocusRingWidth = 2
	t.FocusRingOffset = 1
	t.Selection = p.accent.Alpha(0.3)
	t.Scrollbar = p.label.Alpha(0.18)
	return t
}

// tone is a semantic state that drives tiles, badges and log entries.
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

// terminal tints for the dark log/terminal panels, whatever the appearance.
func termTint(tn tone) ui.Color {
	switch tn {
	case toneGood:
		return ui.Hex("#4ade80")
	case toneWarn:
		return ui.Hex("#fbbf24")
	case toneBad:
		return ui.Hex("#ff6b6b")
	default:
		return ui.Hex("#8a8a96")
	}
}

var colorEase = ui.Animation{Duration: 260 * time.Millisecond, Oklab: true}
