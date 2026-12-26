// Package releases bundles the published notes for offline viewing.
package releases

import "embed"

//go:embed v*.md
var Notes embed.FS
