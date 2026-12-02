package uiapp

import (
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
	"runtime"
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

// BrandMarkSVG is the app icon's mark at sidebar size: the neon shield and
// the prompt on a graphite tile.
var BrandMarkSVG = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 28 28">` +
	`<defs><linearGradient id="tile" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#2a2a36"/><stop offset="1" stop-color="#0d0d12"/></linearGradient>` +
	`<linearGradient id="neon" x1="0.15" y1="0.1" x2="0.85" y2="0.95"><stop offset="0" stop-color="#8b7cff"/><stop offset="1" stop-color="#3ee6c4"/></linearGradient></defs>` +
	`<rect width="28" height="28" rx="7.5" fill="url(#tile)"/>` +
	`<g transform="translate(2 2.2)" fill="none" stroke-linecap="round" stroke-linejoin="round">` +
	`<path d="M12 2.75 4.75 5.6v5.65c0 4.55 3.05 8.5 7.25 9.95 4.2-1.45 7.25-5.4 7.25-9.95V5.6z" stroke="url(#neon)" stroke-width="1.9"/>` +
	`<path d="m8.7 9.45 2.3 2.3-2.3 2.3M12.75 14.1h2.9" stroke="#f4f4f8" stroke-width="1.6"/>` +
	`</g></svg>`))

// shieldPolygon is the shield of the app and tray icons on the 24×24 grid:
// flat shoulders and a curved point, the curve of shieldPath sampled finely
// enough to draw smooth at 1024 px.
var shieldPolygon = sampleShield(4, 20, 2.5, 5.5, 11.5, 21.5)

// sampleShield samples a shield from left to right: its top at (center, top),
// its shoulders at y shoulder, straight sides down to y sideEnd, then cubic
// curves meeting at its point (center, bottom).
func sampleShield(left, right, top, shoulder, sideEnd, bottom float64) [][2]float64 {
	cx := (left + right) / 2
	w, h := right-cx, bottom-sideEnd
	cubic := func(p0, p1, p2, p3 [2]float64, t float64) [2]float64 {
		u := 1 - t
		a, b, c, d := u*u*u, 3*u*u*t, 3*u*t*t, t*t*t
		return [2]float64{a*p0[0] + b*p1[0] + c*p2[0] + d*p3[0], a*p0[1] + b*p1[1] + c*p2[1] + d*p3[1]}
	}
	const steps = 24
	pts := [][2]float64{{cx, top}, {right, shoulder}, {right, sideEnd}}
	for i := 1; i <= steps; i++ {
		pts = append(pts, cubic([2]float64{right, sideEnd}, [2]float64{right, sideEnd + h*0.46},
			[2]float64{cx + w*0.58, bottom - h*0.15}, [2]float64{cx, bottom}, float64(i)/steps))
	}
	for i := 1; i <= steps; i++ {
		pts = append(pts, cubic([2]float64{cx, bottom}, [2]float64{cx - w*0.58, bottom - h*0.15},
			[2]float64{left, sideEnd + h*0.46}, [2]float64{left, sideEnd}, float64(i)/steps))
	}
	return append(pts, [2]float64{left, shoulder})
}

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

func TrayIconPNG(enabled bool) []byte {
	const size = 36
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	baseColor := color.NRGBA{R: 91, G: 91, B: 214, A: 255}
	if !enabled {
		baseColor = color.NRGBA{R: 142, G: 142, B: 147, A: 255}
	}
	if runtime.GOOS == "darwin" {
		baseColor = color.NRGBA{R: 0, G: 0, B: 0, A: 255}
	}

	const ss = 4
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

func AppIconPNG(size int) []byte {
	if size <= 0 {
		size = 256
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	s := float64(size)
	half := s / 2
	a := s * 824.0 / 1024.0 / 2.0
	cy := half - s*0.008
	glyphBox := a * 1.62

	bgTop := [3]float64{0x26, 0x26, 0x31}
	bgBot := [3]float64{0x0b, 0x0b, 0x10}
	neonA := [3]float64{0x8b, 0x7c, 0xff}
	neonB := [3]float64{0x3e, 0xe6, 0xc4}
	white := [3]float64{0xf4, 0xf4, 0xf8}
	const stroke = 1.55

	mix := func(x, y [3]float64, t float64) [3]float64 {
		return [3]float64{x[0] + (y[0]-x[0])*t, x[1] + (y[1]-x[1])*t, x[2] + (y[2]-x[2])*t}
	}

	const ss = 4
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var pr, pg, pb, pa float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := float64(x) + (float64(sx)+0.5)/ss
					py := float64(y) + (float64(sy)+0.5)/ss
					dx, dy := px-half, py-cy

					if squircle(dx, dy, a) > 0 {
						if d := squircle(dx, dy-s*0.012, a); d < s*0.05 {
							f := 1 - math.Max(d, 0)/(s*0.05)
							pa += 0.25 * f * f
						}
						continue
					}

					gx := 12 + dx/glyphBox*24
					gy := 12 + dy/glyphBox*24
					col := mix(bgTop, bgBot, math.Min(math.Max((dy+a)/(2*a), 0), 1))

					fx, fy := math.Mod(gx+48, 2), math.Mod(gy+48, 2)
					if fx < 0.16 && fy < 0.16 {
						col = mix(col, white, 0.07)
					}

					d := shieldDistance(gx, gy)
					neon := mix(neonA, neonB, math.Min(math.Max((gx+gy-6)/30, 0), 1))
					if d < 0 {
						col = mix(col, neon, 0.07)
					}
					col = mix(col, neon, 0.42*math.Exp(-math.Pow(math.Abs(d)/1.9, 2)))
					if math.Abs(d) <= stroke/2 {
						col = neon
					}
					if distToSeg(gx, gy, 8.4, 9.3, 10.9, 11.8) <= 0.72 || distToSeg(gx, gy, 10.9, 11.8, 8.4, 14.3) <= 0.72 ||
						distToSeg(gx, gy, 12.4, 14.3, 15.4, 14.3) <= 0.72 {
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

func squircle(dx, dy, a float64) float64 {
	const n = 5.0
	q := math.Pow(math.Pow(math.Abs(dx)/a, n)+math.Pow(math.Abs(dy)/a, n), 1/n)
	return (q - 1) * a
}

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
