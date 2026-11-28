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

// SF Symbols–style line glyphs (24×24 grid, 1.9pt strokes) drawn in the current text color.
func glyph(body string) *ui.SVG {
	return ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">` + body + `</svg>`))
}

const shieldPath = `<path d="M12 21.5s7.5-3.6 7.5-9.6V5.4L12 2.6 4.5 5.4v6.5c0 6 7.5 9.6 7.5 9.6z"/>`

var (
	ShieldSVG      = glyph(shieldPath + `<path d="m8.9 12 2.2 2.2 4-4.4"/>`)
	ShieldOffSVG   = glyph(shieldPath)
	ShieldAlertSVG = glyph(shieldPath + `<path d="M12 7.8v4.6"/><path d="M12 16h.01"/>`)

	// Settings-style tile glyphs
	PlugSVG     = glyph(`<path d="M9 2.5v5"/><path d="M15 2.5v5"/><path d="M6.5 7.5h11v3.2a5.5 5.5 0 0 1-11 0z"/><path d="M12 16.2v5.3"/>`)
	LinkSVG     = glyph(`<path d="M10 13.5a4.6 4.6 0 0 0 6.9.5l2.8-2.8a4.6 4.6 0 0 0-6.5-6.5L11.6 6.3"/><path d="M14 10.5a4.6 4.6 0 0 0-6.9-.5l-2.8 2.8a4.6 4.6 0 0 0 6.5 6.5l1.6-1.6"/>`)
	GlobeSVG    = glyph(`<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.4 2.5 3.6 5.5 3.6 9s-1.2 6.5-3.6 9c-2.4-2.5-3.6-5.5-3.6-9S9.6 5.5 12 3z"/>`)
	ClockSVG    = glyph(`<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.2 2"/>`)
	UpDownSVG   = glyph(`<path d="m8.2 9.2 3.8-3.8 3.8 3.8"/><path d="m15.8 14.8-3.8 3.8-3.8-3.8"/>`)
	NetworkSVG  = glyph(`<rect x="9" y="2.5" width="6" height="5.5" rx="1.2"/><rect x="2.5" y="16" width="6" height="5.5" rx="1.2"/><rect x="15.5" y="16" width="6" height="5.5" rx="1.2"/><path d="M12 8v4"/><path d="M5.5 16v-2.5a1.5 1.5 0 0 1 1.5-1.5h10a1.5 1.5 0 0 1 1.5 1.5V16"/>`)
	TerminalSVG = glyph(`<path d="m5 7.5 4.5 4.5L5 16.5"/><path d="M12.5 17h6.5"/>`)

	// Action & feedback glyphs
	RefreshSVG = glyph(`<path d="M20.5 12a8.5 8.5 0 1 1-2.5-6"/><path d="M20.5 3.5V9H15"/>`)
	PulseSVG   = glyph(`<path d="M2.5 12h4l3-7.5 5 15 3-7.5h4"/>`)
	LaunchSVG  = glyph(`<path d="M7 17 17 7"/><path d="M8.5 7H17v8.5"/>`)
	CheckSVG   = glyph(`<circle cx="12" cy="12" r="9"/><path d="m8.3 12.2 2.6 2.6 4.8-5.3"/>`)
	WarnSVG    = glyph(`<path d="M10.3 4.1 2.6 17.6A2 2 0 0 0 4.3 20.5h15.4a2 2 0 0 0 1.7-2.9L13.7 4.1a2 2 0 0 0-3.4 0z"/><path d="M12 9.5v4"/><path d="M12 17h.01"/>`)
	InfoSVG    = glyph(`<circle cx="12" cy="12" r="9"/><path d="M12 16.2v-4.7"/><path d="M12 7.9h.01"/>`)
)

// TrayIconPNG renders a crisp 36x36 anti-aliased shield icon (18pt @2x menu bar).
// Filled shield with check knocked out = ON; hollow shield outline = OFF.
func TrayIconPNG(enabled bool) []byte {
	const size = 36
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	baseColor := color.NRGBA{R: 0, G: 122, B: 255, A: 255} // systemBlue
	if !enabled {
		baseColor = color.NRGBA{R: 142, G: 142, B: 147, A: 255} // systemGray
	}
	if runtime.GOOS == "darwin" {
		// Template icon uses black channel; macOS tints automatically for light/dark menu bars.
		baseColor = color.NRGBA{R: 0, G: 0, B: 0, A: 255}
	}

	const ss = 4 // 4×4 supersampling
	const stroke = 1.9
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

// AppIconPNG renders an Apple-style application icon: a continuous-corner squircle
// (superellipse) on the macOS icon grid, filled with a soft blue gradient and a
// white shield whose checkmark is knocked out, with a gentle drop shadow.
func AppIconPNG(size int) []byte {
	if size <= 0 {
		size = 256
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	s := float64(size)
	half := s / 2
	a := s * 824.0 / 1024.0 / 2.0 // macOS Big Sur+ icon grid: 824pt body on a 1024pt canvas
	cy := half - s*0.008
	glyphBox := a * 1.62 // the shield takes about half the body's width

	top := [3]float64{0x5A, 0xA6, 0xFF}
	bot := [3]float64{0x0F, 0x55, 0xE0}

	const ss = 4 // 4×4 supersampling
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var pr, pg, pb, pa float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					px := float64(x) + (float64(sx)+0.5)/ss
					py := float64(y) + (float64(sy)+0.5)/ss
					dx, dy := px-half, py-cy

					if squircle(dx, dy, a) <= 0 {
						gx := 12 + dx/glyphBox*24
						gy := 12.2 + dy/glyphBox*24
						var col [3]float64
						if shieldInside(gx, gy) && !inCheckmark(gx, gy) {
							col = [3]float64{255, 255, 255}
						} else {
							t := math.Min(math.Max((dy+a)/(2*a), 0), 1)
							for i := range col {
								col[i] = top[i] + (bot[i]-top[i])*t
							}
						}
						pr += col[0]
						pg += col[1]
						pb += col[2]
						pa++
						continue
					}

					// Soft shadow below the body
					d := squircle(dx, dy-s*0.012, a)
					if d < s*0.05 {
						f := 1 - math.Max(d, 0)/(s*0.05)
						pa += 0.22 * f * f
					}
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

// Shield geometry on the 24×24 glyph grid, matching shieldPath: a crest from
// (12, 2.6) down to the shoulders at (4.5|19.5, 5.4), straight sides to y = 11.9,
// then cubic curves (4.5,11.9)→(4.5,17.9)→(12,21.5)→(12,21.5) meeting at the tip.
const (
	shieldCX       = 12.0
	shieldHalfW    = 7.5
	shieldTop      = 2.6
	shieldShoulder = 5.4
	shieldWaist    = 11.9
	shieldTip      = 21.5
)

func cubic(p0, p1, p2, p3, t float64) float64 {
	u := 1 - t
	return u*u*u*p0 + 3*u*u*t*p1 + 3*u*t*t*p2 + t*t*t*p3
}

// shieldHalfWidthAt returns the half width of the shield's lower curve at y.
func shieldHalfWidthAt(y float64) float64 {
	lo, hi := 0.0, 1.0
	for i := 0; i < 28; i++ { // the curve's y rises monotonically with t
		mid := (lo + hi) / 2
		if cubic(shieldWaist, shieldWaist+6, shieldTip, shieldTip, mid) < y {
			lo = mid
		} else {
			hi = mid
		}
	}
	x := cubic(shieldCX-shieldHalfW, shieldCX-shieldHalfW, shieldCX, shieldCX, (lo+hi)/2)
	return shieldCX - x
}

// shieldInside reports whether (px, py) lies inside the filled shield.
func shieldInside(px, py float64) bool {
	dx := math.Abs(px - shieldCX)
	if py < shieldTop || py > shieldTip || dx > shieldHalfW {
		return false
	}
	switch {
	case py < shieldShoulder:
		return py >= shieldTop+dx/shieldHalfW*(shieldShoulder-shieldTop)
	case py <= shieldWaist:
		return true
	default:
		return dx <= shieldHalfWidthAt(py)
	}
}

// shieldOutline is the right half of the shield's boundary as a polyline,
// from the crest down to the tip; the left half mirrors it.
var shieldOutline = func() [][2]float64 {
	pts := [][2]float64{
		{shieldCX, shieldTop},
		{shieldCX + shieldHalfW, shieldShoulder},
		{shieldCX + shieldHalfW, shieldWaist},
	}
	const steps = 48
	for i := 1; i <= steps; i++ {
		t := float64(i) / steps
		x := cubic(shieldCX+shieldHalfW, shieldCX+shieldHalfW, shieldCX, shieldCX, t)
		y := cubic(shieldWaist, shieldWaist+6, shieldTip, shieldTip, t)
		pts = append(pts, [2]float64{x, y})
	}
	return pts
}()

// shieldDistance returns the signed distance to the shield's edge: negative inside.
func shieldDistance(px, py float64) float64 {
	mx := shieldCX + math.Abs(px-shieldCX) // fold onto the right half
	best := math.Inf(1)
	for i := 1; i < len(shieldOutline); i++ {
		a, b := shieldOutline[i-1], shieldOutline[i]
		best = math.Min(best, distToSeg(mx, py, a[0], a[1], b[0], b[1]))
	}
	if shieldInside(px, py) {
		return -best
	}
	return best
}

func inCheckmark(px, py float64) bool {
	// Segment 1: (8.8, 12.2) -> (11.1, 14.5)
	// Segment 2: (11.1, 14.5) -> (15.4, 9.8)
	return distToSeg(px, py, 8.8, 12.2, 11.1, 14.5) <= 1.05 ||
		distToSeg(px, py, 11.1, 14.5, 15.4, 9.8) <= 1.05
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
