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

var ShieldSVG = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/></svg>`))

var ShieldOffSVG = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>`))

// TrayIconPNG renders a crisp 36x36 anti-aliased shield icon.
// Filled shield with check = ON; hollow shield outline = OFF.
func TrayIconPNG(enabled bool) []byte {
	const size = 36
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	baseColor := color.NRGBA{R: 37, G: 99, B: 235, A: 255}
	if !enabled {
		baseColor = color.NRGBA{R: 113, G: 113, B: 122, A: 255}
	}
	if runtime.GOOS == "darwin" {
		// Template icon uses black channel; macOS tints automatically for light/dark menu bars.
		baseColor = color.NRGBA{R: 0, G: 0, B: 0, A: 255}
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			// Supersample 2x2 for smooth edges
			var cov float64
			for sy := 0; sy < 2; sy++ {
				for sx := 0; sx < 2; sx++ {
					px := (float64(x)+0.25+0.5*float64(sx))/float64(size)*24.0
					py := (float64(y)+0.25+0.5*float64(sy))/float64(size)*24.0
					d := shieldSDF(px, py)
					if enabled {
						if d <= 0 && !inCheckmark(px, py) {
							cov += 0.25
						}
					} else {
						if d <= 0 && d >= -1.85 {
							cov += 0.25
						}
					}
				}
			}
			if cov > 0 {
				c := baseColor
				c.A = uint8(math.Round(float64(baseColor.A) * cov))
				img.SetNRGBA(x, y, c)
			}
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// AppIconPNG renders a clean rounded-square application icon for packaging.
func AppIconPNG(size int) []byte {
	if size <= 0 {
		size = 256
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	bg := color.NRGBA{R: 24, G: 24, B: 27, A: 255}
	fg := color.NRGBA{R: 244, G: 244, B: 245, A: 255}
	accent := color.NRGBA{R: 22, G: 163, B: 74, A: 255}

	half := float64(size) / 2.0
	rad := float64(size) * 0.22
	box := half - float64(size)*0.06

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := math.Max(math.Abs(float64(x)+0.5-half)-(box-rad), 0)
			dy := math.Max(math.Abs(float64(y)+0.5-half)-(box-rad), 0)
			dist := math.Hypot(dx, dy) - rad
			if dist > 0.5 {
				continue
			}
			alpha := math.Min(math.Max(0.5-dist, 0), 1)
			px := (float64(x)+0.5)/float64(size)*24.0
			py := (float64(y)+0.5)/float64(size)*24.0

			col := bg
			sd := shieldSDF((px-12)*1.18+12, (py-12)*1.18+12)
			if inCheckmark((px-12)*1.18+12, (py-12)*1.18+12) && sd <= 0 {
				col = accent
			} else if sd <= 0 && sd >= -1.7 {
				col = fg
			}
			col.A = uint8(math.Round(255 * alpha))
			img.SetNRGBA(x, y, col)
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

func shieldSDF(px, py float64) float64 {
	// Normalized 24x24 coordinate space shield centered around (12, 12)
	if py < 3.2 || py > 21.2 {
		return 2.0
	}
	var halfW float64
	if py <= 11.5 {
		// Gentle crest taper from top
		halfW = 7.4 - math.Abs(py-5.0)*0.04
		topY := 2.8 + math.Abs(px-12.0)*0.26
		if py < topY {
			return py - topY + 1.2
		}
	} else {
		t := (py - 11.5) / (20.8 - 11.5)
		if t > 1.0 {
			return 2.0
		}
		halfW = 7.4 * (1.0 - t*t*0.96)
	}
	return math.Abs(px-12.0) - halfW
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
