package uiapp

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"math"
	"runtime"

	"github.com/egoist/mygo/ui"
)

// glyph builds a geek-style line icon: a 24×24 grid, 1.6pt strokes with square
// caps and miter joins, drawn from straight runs and right angles like a
// schematic. Zero-length runs ("h.01") render as square pixels.
func glyph(body string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="square" stroke-linejoin="miter">` + body + `</svg>`))
}

// shieldPath is the angular crest shared by every shield glyph and the
// tray/app icons (see shieldPolygon).
const shieldPath = `<path d="M12 2.5 20 5.5v7L12 21.5 4 12.5v-7z"/>`

var (
	// Protection state
	GuardOnSVG    = glyph(shieldPath + `<path d="m8.5 12 2.5 2.5 4.5-5"/>`)
	GuardOffSVG   = glyph(shieldPath + `<path d="M9 12h6"/>`)
	GuardAlertSVG = glyph(shieldPath + `<path d="M12 8v4.5"/><path d="M12 15.5h.01"/>`)

	// Navigation
	NavOverviewSVG = glyph(`<rect x="3.5" y="3.5" width="7" height="7"/><rect x="13.5" y="3.5" width="7" height="7"/><rect x="3.5" y="13.5" width="7" height="7"/><path d="M17 13.5v7M13.5 17h7"/>`)
	NavNetworkSVG  = glyph(`<rect x="9.5" y="2.5" width="5" height="5"/><rect x="2.5" y="16.5" width="5" height="5"/><rect x="16.5" y="16.5" width="5" height="5"/><path d="M12 7.5V12M5 16.5V12h14v4.5"/>`)
	NavGuardSVG    = glyph(shieldPath + `<rect x="10" y="9.5" width="4" height="4"/>`)
	NavDiagSVG     = glyph(`<rect x="2.5" y="4" width="19" height="16"/><path d="m6.5 9 3 3-3 3"/><path d="M12.5 15h5"/>`)
	NavSystemSVG   = glyph(`<path d="M3.5 6H13M17 6h3.5M3.5 12H7M11 12h9.5M3.5 18H15M19 18h1.5"/><rect x="13" y="4" width="4" height="4"/><rect x="7" y="10" width="4" height="4"/><rect x="15" y="16" width="4" height="4"/>`)

	// Data rows
	PortSVG    = glyph(`<path d="M3.5 4.5h17v11h-3.5v3h-3v2h-4v-2h-3v-3H3.5z"/><path d="M8.5 8v3.5M12 8v3.5M15.5 8v3.5"/>`)
	LinkSVG    = glyph(`<path d="M9 7H7a5 5 0 0 0 0 10h2"/><path d="M15 7h2a5 5 0 0 1 0 10h-2"/><path d="M8.5 12h7"/>`)
	GlobeSVG   = glyph(`<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="3.8" ry="9"/><path d="M3 12h18"/>`)
	ChipSVG    = glyph(`<rect x="6.5" y="6.5" width="11" height="11"/><rect x="10" y="10" width="4" height="4"/><path d="M9.5 3v3.5M14.5 3v3.5M9.5 17.5V21M14.5 17.5V21M3 9.5h3.5M3 14.5h3.5M17.5 9.5H21M17.5 14.5H21"/>`)
	PromptSVG  = glyph(`<path d="m4.5 6.5 5.5 5.5-5.5 5.5"/><path d="M12.5 17.5h7"/>`)
	AppSVG     = glyph(`<rect x="2.5" y="4" width="19" height="16"/><path d="M2.5 8.5h19"/><path d="M5.5 6.25h.01M8 6.25h.01M10.5 6.25h.01"/>`)
	LockSVG    = glyph(`<rect x="4.5" y="10.5" width="15" height="10"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/><path d="M12 14.5v2"/>`)
	RadarSVG   = glyph(`<path d="M12 3a9 9 0 1 0 9 9"/><path d="M12 7.5a4.5 4.5 0 1 0 4.5 4.5"/><path d="m12 12 6.5-6.5"/><path d="M12 12h.01"/>`)
	RouteSVG   = glyph(`<rect x="3" y="16" width="4.5" height="4.5"/><rect x="16.5" y="3.5" width="4.5" height="4.5"/><path d="M7.5 18.25H15a3.25 3.25 0 0 0 0-6.5H9a3.25 3.25 0 0 1 0-6.5h7.5"/>`)
	LatencySVG = glyph(`<circle cx="12" cy="13" r="8"/><path d="M12 13l3.5-3.5"/><path d="M10 2.5h4"/>`)
	FlagSVG    = glyph(`<path d="M5 21V3.5h13l-3 4.25 3 4.25H5"/>`)
	ClockSVG   = glyph(`<circle cx="12" cy="12" r="9"/><path d="M12 7v5h4"/>`)
	FolderSVG  = glyph(`<path d="M3 5h6.5l2 2.5H21v12H3z"/><path d="M3 10.5h18"/>`)
	TagSVG     = glyph(`<path d="M3.5 3.5h8l9 9-8 8-9-9z"/><path d="M8 8h.01"/>`)
	ScanSVG    = glyph(`<path d="M3.5 8V3.5H8M16 3.5h4.5V8M20.5 16v4.5H16M8 20.5H3.5V16"/><path d="M7 12h10"/>`)
	KillSVG    = glyph(`<path d="M12 3v8"/><path d="M6.6 6.6a7.6 7.6 0 1 0 10.8 0"/>`)
	RestoreSVG = glyph(`<path d="M4.5 12a7.5 7.5 0 1 0 2.2-5.3L4 9.5"/><path d="M4 4.5v5h5"/>`)
	LogSVG     = glyph(`<path d="M9 6h11.5M9 12h11.5M9 18h11.5"/><path d="M4 6h.01M4 12h.01M4 18h.01"/>`)
	AboutSVG   = glyph(`<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5"/><path d="M12 7.75h.01"/>`)

	// Actions & feedback
	RefreshSVG = glyph(`<path d="M19.5 10A8 8 0 0 0 5.2 7.5"/><path d="M4.5 3.5v4.5H9"/><path d="M4.5 14a8 8 0 0 0 14.3 2.5"/><path d="M19.5 20.5V16H15"/>`)
	PlaySVG    = glyph(`<path d="M7 4.5v15L19 12z"/>`)
	LaunchSVG  = glyph(`<path d="M13.5 3.5h7v7"/><path d="M20.5 3.5 11 13"/><path d="M18 14v6.5H3.5V6H10"/>`)
	ArrowSVG   = glyph(`<path d="M4 12h15"/><path d="M13.5 6.5 19 12l-5.5 5.5"/>`)
	TrashSVG   = glyph(`<path d="M4 6.5h16"/><path d="M9.5 6.5v-3h5v3"/><path d="M6 6.5l1 14h10l1-14"/><path d="M10 10.5v6M14 10.5v6"/>`)
	PowerSVG   = KillSVG
	CheckSVG   = glyph(`<rect x="3.5" y="3.5" width="17" height="17"/><path d="m8 12.5 3 3 5-6"/>`)
	WarnSVG    = glyph(`<path d="M12 3.5 21.5 20h-19z"/><path d="M12 10v4"/><path d="M12 17h.01"/>`)
	InfoSVG    = glyph(`<rect x="3.5" y="3.5" width="17" height="17"/><path d="M12 11v5.5"/><path d="M12 7.75h.01"/>`)
)

// shieldPolygon is shieldPath's crest on the 24×24 glyph grid.
var shieldPolygon = [][2]float64{{12, 2.5}, {20, 5.5}, {20, 12.5}, {12, 21.5}, {4, 12.5}, {4, 5.5}}

// shieldInside reports whether (px, py) lies inside the shield (even-odd rule).
func shieldInside(px, py float64) bool {
	in := false
	n := len(shieldPolygon)
	for i, j := 0, n-1; i < n; j, i = i, i+1 {
		xi, yi := shieldPolygon[i][0], shieldPolygon[i][1]
		xj, yj := shieldPolygon[j][0], shieldPolygon[j][1]
		if (yi > py) != (yj > py) && px < (xj-xi)*(py-yi)/(yj-yi)+xi {
			in = !in
		}
	}
	return in
}

// shieldDistance returns the signed distance to the shield's edge: negative inside.
func shieldDistance(px, py float64) float64 {
	best := math.Inf(1)
	n := len(shieldPolygon)
	for i := 0; i < n; i++ {
		a, b := shieldPolygon[i], shieldPolygon[(i+1)%n]
		best = math.Min(best, distToSeg(px, py, a[0], a[1], b[0], b[1]))
	}
	if shieldInside(px, py) {
		return -best
	}
	return best
}

// TrayIconPNG renders a crisp 36x36 anti-aliased shield icon (18pt @2x menu bar).
// Filled crest with the check knocked out = ON; hollow crest = OFF.
func TrayIconPNG(enabled bool) []byte {
	const size = 36
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	baseColor := color.NRGBA{R: 91, G: 91, B: 214, A: 255} // accent indigo
	if !enabled {
		baseColor = color.NRGBA{R: 142, G: 142, B: 147, A: 255}
	}
	if runtime.GOOS == "darwin" {
		// Template icon uses black channel; macOS tints automatically for light/dark menu bars.
		baseColor = color.NRGBA{R: 0, G: 0, B: 0, A: 255}
	}

	const ss = 4 // 4×4 supersampling
	const stroke = 2.0
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var cov float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := (float64(x) + (float64(sx)+0.5)/ss) / float64(size) * 24.0
					py := (float64(y) + (float64(sy)+0.5)/ss) / float64(size) * 24.0
					if enabled {
						if shieldInside(px, py) && !inCheckmark(px, py) {
							cov++
						}
					} else if d := shieldDistance(px, py); d <= 0 && d >= -stroke {
						cov++
					}
				}
			}
			if cov > 0 {
				c := baseColor
				c.A = uint8(math.Round(float64(baseColor.A) * cov / (ss * ss)))
				img.SetNRGBA(x, y, c)
			}
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// AppIconPNG renders the application icon: a graphite squircle on the macOS
// icon grid with a faint blueprint dot grid, an angular shield traced in a
// neon indigo→aqua gradient with a soft glow, and a terminal prompt inside.
func AppIconPNG(size int) []byte {
	if size <= 0 {
		size = 256
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	s := float64(size)
	half := s / 2
	a := s * 824.0 / 1024.0 / 2.0 // macOS Big Sur+ icon grid: 824pt body on a 1024pt canvas
	cy := half - s*0.008
	glyphBox := a * 1.62

	bgTop := [3]float64{0x26, 0x26, 0x31}
	bgBot := [3]float64{0x0b, 0x0b, 0x10}
	neonA := [3]float64{0x8b, 0x7c, 0xff} // indigo
	neonB := [3]float64{0x3e, 0xe6, 0xc4} // aqua
	white := [3]float64{0xf4, 0xf4, 0xf8}
	const stroke = 1.55 // glyph units

	mix := func(x, y [3]float64, t float64) [3]float64 {
		return [3]float64{x[0] + (y[0]-x[0])*t, x[1] + (y[1]-x[1])*t, x[2] + (y[2]-x[2])*t}
	}

	const ss = 4 // 4×4 supersampling
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var pr, pg, pb, pa float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := float64(x) + (float64(sx)+0.5)/ss
					py := float64(y) + (float64(sy)+0.5)/ss
					dx, dy := px-half, py-cy

					if squircle(dx, dy, a) > 0 {
						// Soft shadow below the body
						if d := squircle(dx, dy-s*0.012, a); d < s*0.05 {
							f := 1 - math.Max(d, 0)/(s*0.05)
							pa += 0.25 * f * f
						}
						continue
					}

					gx := 12 + dx/glyphBox*24
					gy := 12 + dy/glyphBox*24
					col := mix(bgTop, bgBot, math.Min(math.Max((dy+a)/(2*a), 0), 1))

					// Blueprint dot grid
					fx, fy := math.Mod(gx+48, 2), math.Mod(gy+48, 2)
					if fx < 0.16 && fy < 0.16 {
						col = mix(col, white, 0.07)
					}

					d := shieldDistance(gx, gy)
					neon := mix(neonA, neonB, math.Min(math.Max((gx+gy-6)/30, 0), 1))
					if d < 0 {
						col = mix(col, neon, 0.07) // faint tint inside the crest
					}
					// Glow around the outline
					col = mix(col, neon, 0.42*math.Exp(-math.Pow(math.Abs(d)/1.9, 2)))
					if math.Abs(d) <= stroke/2 {
						col = neon
					}
					// Terminal prompt ">_"
					if onSegSquare(gx, gy, 8.4, 9.3, 10.9, 11.8, 0.72) || onSegSquare(gx, gy, 10.9, 11.8, 8.4, 14.3, 0.72) ||
						onSegSquare(gx, gy, 12.4, 14.3, 15.4, 14.3, 0.72) {
						col = white
					}

					pr += col[0]
					pg += col[1]
					pb += col[2]
					pa++
				}
			}
			if pa <= 0 {
				continue
			}
			n := float64(ss * ss)
			img.SetNRGBA(x, y, color.NRGBA{
				R: uint8(math.Round(pr / pa)),
				G: uint8(math.Round(pg / pa)),
				B: uint8(math.Round(pb / pa)),
				A: uint8(math.Round(math.Min(pa/n, 1) * 255)),
			})
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// squircle returns an approximate signed distance from (dx, dy) to a superellipse
// of radius a (exponent 5, close to Apple's continuous corner curve).
func squircle(dx, dy, a float64) float64 {
	const n = 5.0
	q := math.Pow(math.Pow(math.Abs(dx)/a, n)+math.Pow(math.Abs(dy)/a, n), 1/n)
	return (q - 1) * a
}

// onSegSquare reports whether (px, py) is within hw of the segment, with square caps.
func onSegSquare(px, py, x1, y1, x2, y2, hw float64) bool {
	vx, vy := x2-x1, y2-y1
	l := math.Hypot(vx, vy)
	ux, uy := vx/l, vy/l
	wx, wy := px-x1, py-y1
	along := wx*ux + wy*uy
	perp := math.Abs(-wx*uy + wy*ux)
	return along >= -hw && along <= l+hw && perp <= hw
}

// inCheckmark matches GuardOnSVG's check: (8.5, 12) → (11, 14.5) → (15.5, 9.5).
func inCheckmark(px, py float64) bool {
	return distToSeg(px, py, 8.5, 12, 11, 14.5) <= 1.1 ||
		distToSeg(px, py, 11, 14.5, 15.5, 9.5) <= 1.1
}

func distToSeg(px, py, x1, y1, x2, y2 float64) float64 {
	vx, vy := x2-x1, y2-y1
	wx, wy := px-x1, py-y1
	c1 := wx*vx + wy*vy
	if c1 <= 0 {
		return math.Hypot(px-x1, py-y1)
	}
	c2 := vx*vx + vy*vy
	if c2 <= c1 {
		return math.Hypot(px-x2, py-y2)
	}
	b := c1 / c2
	bx, by := x1+b*vx, y1+b*vy
	return math.Hypot(px-bx, py-by)
}
