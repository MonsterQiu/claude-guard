package uiapp

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/image/font/sfnt"
)

// bundledRanges are what Guard Rounded draws, as scripts/build-ui-font.py
// subsets it; everything else (hanzi, fullwidth punctuation, the ellipsis,
// emoji) is the system's to draw.
var bundledRanges = [][2]rune{
	{0x0020, 0x007E}, // Basic Latin
	{0x00A0, 0x00FF}, // Latin-1 Supplement
	{0x2013, 0x2013}, // en dash
	{0x2190, 0x2193}, // arrows
	{0x2212, 0x2212}, // minus
}

func bundled(r rune) bool {
	for _, rg := range bundledRanges {
		if r >= rg[0] && r <= rg[1] {
			return true
		}
	}
	return false
}

// TestUIFontCoversItsRanges checks that every face of Guard Rounded has a
// glyph for each character of its ranges, so that a Latin word never
// switches font halfway through, and that the panel registers it.
func TestUIFontCoversItsRanges(t *testing.T) {
	if !loadFonts() {
		t.Fatal("Guard Rounded did not register")
	}
	var buf sfnt.Buffer
	for _, face := range fontFaces {
		data, err := fontFiles.ReadFile("fonts/GuardRounded-" + face + ".ttf")
		if err != nil {
			t.Fatal(err)
		}
		f, err := sfnt.Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", face, err)
		}
		for _, rg := range bundledRanges {
			for r := rg[0]; r <= rg[1]; r++ {
				if r == 0x00AD { // soft hyphen: never drawn
					continue
				}
				if gi, err := f.GlyphIndex(&buf, r); err != nil || gi == 0 {
					t.Errorf("%s lacks %q (U+%04X): run scripts/build-ui-font.py", face, r, r)
				}
			}
		}
	}
}

func isStderrOnlyLine(trimmed string) bool {
	return strings.HasPrefix(trimmed, "fmt.Fprintf(os.Stderr,") ||
		strings.HasPrefix(trimmed, "fmt.Fprintln(os.Stderr,") ||
		strings.HasPrefix(trimmed, "fmt.Fprint(os.Stderr,")
}

// TestSourcesStayInBundledOrSystemFonts flags symbols the sources use that
// neither Guard Rounded nor the Chinese UI fonts set well, as box drawing
// or math signs outside a comment: add them to the font's ranges, or pick
// another character.
func TestSourcesStayInBundledOrSystemFonts(t *testing.T) {
	for _, dir := range []string{"../../internal/ui", "../../internal/core", "../../internal/platform"} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(src), "\n") {
				trimmed := strings.TrimSpace(line)
				if strings.HasPrefix(trimmed, "//") {
					continue
				}
				if dir == "../../internal/platform" && isStderrOnlyLine(trimmed) {
					continue
				}
				for _, r := range line {
					if r > 0x7F && !bundled(r) && !systemDrawn(r) {
						t.Errorf("%s:%d uses %q (U+%04X), which no UI font sets: add it to the font or choose another", filepath.Base(path), i+1, r, r)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// systemDrawn reports whether r is the Chinese UI font's to draw: hanzi,
// CJK and fullwidth punctuation, the em dash and the ellipsis as Chinese
// text sets them, the check mark, and the ⌘ of shortcuts.
func systemDrawn(r rune) bool {
	switch {
	case r >= 0x4E00 && r <= 0x9FFF, r >= 0x3400 && r <= 0x4DBF: // hanzi
		return true
	case r >= 0x3000 && r <= 0x303F, r >= 0xFF00 && r <= 0xFFEF: // CJK and fullwidth punctuation
		return true
	case r == 0x2014, r == 0x2026, r == 0x2713, r == 0x2318:
		return true
	}
	return false
}
