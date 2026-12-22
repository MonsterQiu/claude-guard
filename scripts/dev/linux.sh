#!/usr/bin/env bash
# Test the UI and render its previews on Linux (as in a cloud session), which
# Furci does not support: a stub platform adapter is overlaid on
# internal/platform for these runs only, never for a real build.
#
#   scripts/dev/linux.sh check             vet every package against the stub (CI runs this, so
#                                          that a new Adapter method cannot leave the stub behind)
#   scripts/dev/linux.sh test              go test the core, platform and UI packages
#   scripts/dev/linux.sh preview [dir]     render every page to PNG (default dist/preview)
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/overlay.json" <<JSON
{"Replace": {"$root/internal/platform/stub_linux.go": "$root/scripts/dev/_linuxstub/stub_linux.go"}}
JSON
cd "$root"

case "${1:-test}" in
check)
	go vet -overlay "$tmp/overlay.json" ./...
	;;
test)
	go test -overlay "$tmp/overlay.json" ./internal/...
	;;
preview)
	out="${2:-$root/dist/preview}"
	mkdir -p "$out"
	go build -overlay "$tmp/overlay.json" -o "$tmp/furci" ./cmd/furci
	"$tmp/furci" --render-preview "$out"
	echo "previews in $out"
	;;
*)
	sed -n '2,9p' "$0"
	exit 2
	;;
esac
