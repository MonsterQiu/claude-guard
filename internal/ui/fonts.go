package uiapp

import (
	"bytes"
	"compress/gzip"
	"embed"
	"io"
	"log"
	"sync"

	"github.com/egoist/mygo/ui"
)

// uiFont is the panel's typeface: Guard Rounded, a rounded, open-spaced
// subset of Nowar Rounded CN (SIL OFL 1.1, see fonts/OFL.txt) holding Latin,
// punctuation, the GB2312 hanzi and every character of the app's strings.
// What it lacks, as a rare character in a profile name, the system's font
// draws. scripts/build-ui-font.py makes it.
const uiFont = "Guard Rounded"

//go:embed fonts/*.ttf.gz
var fontFiles embed.FS

var fontFaces = []string{"Regular", "Medium", "Bold"}

// loadFonts registers Guard Rounded once, the first time a window or a
// preview needs it, and reports whether every face registered. It is not
// done in init: the same binary runs as the terminal's claude shim, which
// must not spend time unpacking fonts it never draws.
var loadFonts = sync.OnceValue(func() bool {
	for _, face := range fontFaces {
		data, err := readFont("fonts/GuardRounded-" + face + ".ttf.gz")
		if err == nil {
			err = ui.RegisterFont(data, uiFont)
		}
		if err != nil {
			log.Printf("claude-guard: UI font %s unavailable, using the system font: %v", face, err)
			return false
		}
	}
	return true
})

func readFont(path string) ([]byte, error) {
	packed, err := fontFiles.ReadFile(path)
	if err != nil {
		return nil, err
	}
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}
