package uiapp

import (
	"fmt"
	"math"
	"strings"

	"github.com/egoist/mygo/ui"
)

// glyph builds a line icon on a 24×24 grid: 1.75pt strokes with round caps and
// joins and softened corners, drawn to sit with the rounded UI typeface.
func glyph(body string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">` + body + `</svg>`))
}

// shieldPath is the shield of the protection icons: flat shoulders and a
// curved point, as in the app icon's mark.
const shieldPath = `<path d="M12 2.75 4.75 5.6v5.65c0 4.55 3.05 8.5 7.25 9.95 4.2-1.45 7.25-5.4 7.25-9.95V5.6z"/>`

// gearPath outlines a gear of n teeth around (12, 12): the teeth's tops on a
// circle of radius outer, the gaps between them on one of radius inner.
func gearPath(n int, outer, inner float64) string {
	step := 2 * math.Pi / float64(n)
	top, base := step*0.19, step*0.31 // half-widths of a tooth, as angles, at its top and base
	pt := func(r, a float64) (float64, float64) { return 12 + r*math.Sin(a), 12 - r*math.Cos(a) }
	var b strings.Builder
	for i := 0; i < n; i++ {
		a := float64(i) * step
		x0, y0 := pt(inner, a-base)
		x1, y1 := pt(outer, a-top)
		x2, y2 := pt(outer, a+top)
		x3, y3 := pt(inner, a+base)
		if i == 0 {
			fmt.Fprintf(&b, "M%.2f %.2f", x0, y0)
		} else {
			fmt.Fprintf(&b, "A%.2f %.2f 0 0 1 %.2f %.2f", inner, inner, x0, y0)
		}
		fmt.Fprintf(&b, "L%.2f %.2fA%.2f %.2f 0 0 1 %.2f %.2fL%.2f %.2f", x1, y1, outer, outer, x2, y2, x3, y3)
	}
	x0, y0 := pt(inner, -base)
	fmt.Fprintf(&b, "A%.2f %.2f 0 0 1 %.2f %.2fZ", inner, inner, x0, y0)
	return `<path d="` + b.String() + `"/>`
}

var (
	// Protection state
	GuardOnSVG    = glyph(shieldPath + `<path d="m8.75 12.1 2.3 2.3 4.2-4.6"/>`)
	GuardOffSVG   = glyph(shieldPath + `<path d="M9.25 12h5.5"/>`)
	GuardAlertSVG = glyph(shieldPath + `<path d="M12 8.25v4.25"/><path d="M12 15.6h.01"/>`)

	// Navigation
	NavOverviewSVG = glyph(`<rect x="3.75" y="3.75" width="7" height="7" rx="2"/><rect x="13.25" y="3.75" width="7" height="7" rx="2"/><rect x="3.75" y="13.25" width="7" height="7" rx="2"/><rect x="13.25" y="13.25" width="7" height="7" rx="2"/>`)
	NavNetworkSVG  = glyph(`<rect x="9.25" y="3" width="5.5" height="5.5" rx="1.6"/><rect x="3" y="15.5" width="5.5" height="5.5" rx="1.6"/><rect x="15.5" y="15.5" width="5.5" height="5.5" rx="1.6"/><path d="M12 8.5V12M5.75 15.5V14a2 2 0 0 1 2-2h8.5a2 2 0 0 1 2 2v1.5"/>`)
	NavProfilesSVG = glyph(`<circle cx="9" cy="8.25" r="3.25"/><path d="M3.25 19.5c.55-3.2 2.9-5.25 5.75-5.25s5.2 2.05 5.75 5.25"/><path d="M15.4 5.2a3.25 3.25 0 0 1 0 6.1"/><path d="M17.5 14.6c1.65.7 2.75 2.4 3.1 4.9"/>`)
	NavGuardSVG    = glyph(shieldPath)
	NavDiagSVG     = glyph(`<path d="M2.75 12h3.35l2.6-6.5 4.3 13 2.75-8.25 1.6 1.75h3.9"/>`)
	NavSystemSVG   = glyph(gearPath(8, 9.4, 7.2) + `<circle cx="12" cy="12" r="2.9"/>`)

	// Data rows
	LinkSVG   = glyph(`<path d="M10.5 13.5a3.75 3.75 0 0 0 5.3 0l3.2-3.2a3.75 3.75 0 0 0-5.3-5.3l-1.15 1.15"/><path d="M13.5 10.5a3.75 3.75 0 0 0-5.3 0L5 13.7a3.75 3.75 0 0 0 5.3 5.3l1.15-1.15"/>`)
	GlobeSVG  = glyph(`<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.45 2.55 3.7 5.55 3.7 9s-1.25 6.45-3.7 9c-2.45-2.55-3.7-5.55-3.7-9S9.55 5.55 12 3z"/>`)
	ChatSVG   = glyph(`<path d="M6.75 4.5h10.5a3 3 0 0 1 3 3v6a3 3 0 0 1-3 3h-4.9l-4.1 3.35v-3.35h-1.5a3 3 0 0 1-3-3v-6a3 3 0 0 1 3-3z"/><path d="M8.5 9h7M8.5 12h4.25"/>`)
	PromptSVG = glyph(`<rect x="3" y="4.5" width="18" height="15" rx="3.25"/><path d="m7.25 9.5 2.75 2.5-2.75 2.5"/><path d="M12.5 14.75h4.25"/>`)
	LockSVG   = glyph(`<rect x="5" y="10.25" width="14" height="10.25" rx="2.5"/><path d="M8.25 10.25V7.5a3.75 3.75 0 0 1 7.5 0v2.75"/><path d="M12 14.25v2.25"/>`)
	ClockSVG  = glyph(`<circle cx="12" cy="12" r="9"/><path d="M12 7.25V12l3.25 2.1"/>`)
	ScanSVG   = glyph(`<path d="M4.85 17.15A8.25 8.25 0 1 1 19.15 17.15"/><path d="m12 13 3.6-3.9"/><circle cx="12" cy="13" r="1.1"/>`) // a speed gauge: 测速
	KillSVG   = glyph(`<path d="M12 3.5v7.75"/><path d="M7.05 6.55a7.75 7.75 0 1 0 9.9 0"/>`)

	// Actions & feedback
	RefreshSVG       = glyph(`<path d="M19.25 9.75A7.75 7.75 0 0 0 5.4 7.6"/><path d="M4.75 3.75v4.1h4.1"/><path d="M4.75 14.25a7.75 7.75 0 0 0 13.85 2.15"/><path d="M19.25 20.25v-4.1h-4.1"/>`)
	PlusSVG          = glyph(`<path d="M12 5.25v13.5M5.25 12h13.5"/>`)
	CopySVG          = glyph(`<rect x="8.75" y="8.75" width="11.75" height="11.75" rx="2.5"/><path d="M15.25 8.75v-2.5a2.5 2.5 0 0 0-2.5-2.5h-6.5a2.5 2.5 0 0 0-2.5 2.5v6.5a2.5 2.5 0 0 0 2.5 2.5h2.5"/>`)
	PlaySVG          = glyph(`<path d="M7.75 5.6v12.8a1 1 0 0 0 1.52.85l10.2-6.4a1 1 0 0 0 0-1.7L9.27 4.75a1 1 0 0 0-1.52.85z"/>`)
	DownloadSVG      = glyph(`<path d="M12 3.75v10.5"/><path d="m7.75 10.25 4.25 4.25 4.25-4.25"/><path d="M4.75 16.75v1.5a2 2 0 0 0 2 2h10.5a2 2 0 0 0 2-2v-1.5"/>`)
	UpgradeSVG       = glyph(`<circle cx="12" cy="12" r="9"/><path d="M12 16.25v-8"/><path d="m8.5 11.5 3.5-3.5 3.5 3.5"/>`)
	LaunchSVG        = glyph(`<path d="M13.75 4H20v6.25"/><path d="M20 4l-8.25 8.25"/><path d="M18 13.75V18a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h4.25"/>`)
	TrashSVG         = glyph(`<path d="M4.5 6.75h15"/><path d="M9.25 6.75v-1.5a1.5 1.5 0 0 1 1.5-1.5h2.5a1.5 1.5 0 0 1 1.5 1.5v1.5"/><path d="m6.25 6.75.8 11.85a2 2 0 0 0 2 1.85h5.9a2 2 0 0 0 2-1.85l.8-11.85"/><path d="M10.25 10.75v5.5M13.75 10.75v5.5"/>`)
	PowerSVG         = KillSVG
	CheckSVG         = glyph(`<path d="m5.5 12.75 4.25 4.25 8.75-9.5"/>`)
	WarnSVG          = glyph(`<path d="M10.27 4.75 3.3 16.9a2 2 0 0 0 1.73 3h13.94a2 2 0 0 0 1.73-3L13.73 4.75a2 2 0 0 0-3.46 0z"/><path d="M12 9.5v4"/><path d="M12 16.6h.01"/>`)
	InfoSVG          = glyph(`<circle cx="12" cy="12" r="9"/><path d="M12 11v5.25"/><path d="M12 7.75h.01"/>`)
	EditSVG          = glyph(`<path d="M4.5 19.5h4L18.6 9.4a2.83 2.83 0 0 0-4-4L4.5 15.5z"/><path d="m13.25 6.75 4 4"/>`)
	CloseSVG         = glyph(`<path d="m6.75 6.75 10.5 10.5M17.25 6.75 6.75 17.25"/>`)
	ChevronSVG       = glyph(`<path d="m9.5 5.75 6.25 6.25-6.25 6.25"/>`)
	ChevronUpDownSVG = glyph(`<path d="m8.25 9.75 3.75-3.75 3.75 3.75"/><path d="m8.25 14.25 3.75 3.75 3.75-3.75"/>`)
	PassSVG          = glyph(`<circle cx="12" cy="12" r="9"/><path d="m8.25 12.25 2.5 2.5 5-5.25"/>`)
	FailSVG          = glyph(`<circle cx="12" cy="12" r="9"/><path d="m9.25 9.25 5.5 5.5M14.75 9.25l-5.5 5.5"/>`)
)
