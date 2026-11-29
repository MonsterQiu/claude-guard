package uiapp

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/image/font/sfnt"
)

// TestUIFontCoversSourceStrings checks that Guard Rounded has a glyph for
// every character the app's sources hold, so no string the panel shows
// falls back to the system font halfway through. When it fails, run
// scripts/build-ui-font.py again to add the new characters.
func TestUIFontCoversSourceStrings(t *testing.T) {
	var buf sfnt.Buffer
	for _, face := range fontFaces {
		data, err := readFont("fonts/GuardRounded-" + face + ".ttf.gz")
		if err != nil {
			t.Fatal(err)
		}
		f, err := sfnt.Parse(data)
		if err != nil {
			t.Fatalf("%s: %v", face, err)
		}
		missing := map[rune][]string{}
		for _, dir := range []string{"../../internal", "../../cmd"} {
			err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
					return err
				}
				src, err := os.ReadFile(path)
				if err != nil {
					return err
				}
				for _, r := range string(src) {
					if r <= unicode.MaxASCII || unicode.IsSpace(r) || isEmoji(r) {
						continue
					}
					if gi, err := f.GlyphIndex(&buf, r); err != nil || gi == 0 {
						missing[r] = append(missing[r], filepath.Base(path))
					}
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		for r, files := range missing {
			t.Errorf("%s lacks %q (U+%04X), used in %s: run scripts/build-ui-font.py", face, r, r, files[0])
		}
	}
}

// isEmoji reports whether r is drawn by the system's color emoji font, as
// the terminal shim's messages use: no text font has those.
func isEmoji(r rune) bool {
	switch {
	case r >= 0x1F000, r == 0x200D, unicode.Is(unicode.Variation_Selector, r):
		return true
	case r >= 0x2600 && r <= 0x27BF: // miscellaneous symbols and dingbats
		return r < 0x2713 || r > 0x2717 // but the check and cross marks
	}
	return false
}
