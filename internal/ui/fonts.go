package uiapp

import (
	"embed"
	"log"
	"sync"

	"github.com/egoist/mygo/ui"
)

// uiFonts is the panel's font list. Guard Rounded, the Latin part of Nowar
// Rounded CN (SIL OFL 1.1, see fonts/OFL.txt, 75 KB for three weights),
// draws letters, digits and Latin punctuation: rounded, open-spaced figures
// for ports, addresses and times. Hanzi and the fullwidth punctuation
// around them come from the system's Chinese UI font, as in other apps:
// PingFang SC on macOS, Microsoft YaHei UI on Windows (each skips the
// other's, which it does not have). scripts/build-ui-font.py makes the font.
const (
	uiFont  = "Guard Rounded"
	uiFonts = uiFont + ", PingFang SC, Microsoft YaHei UI"
)

//go:embed fonts/*.ttf
var fontFiles embed.FS

var fontFaces = []string{"Regular", "Medium", "Bold"}

// loadFonts registers Guard Rounded once, as the first window or preview
// draws, and reports whether every face registered; if one did not, the
// panel keeps the system's fonts. It is not done in init: the same binary
// runs as the terminal's claude shim, which draws nothing.
var loadFonts = sync.OnceValue(func() bool {
	for _, face := range fontFaces {
		data, err := fontFiles.ReadFile("fonts/GuardRounded-" + face + ".ttf")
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
