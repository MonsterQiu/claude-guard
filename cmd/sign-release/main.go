// Command sign-release signs a release's packages into the update manifest (latest.json) that
// installed apps check. It does what `claude-guard sign-release` does, but builds on Linux too,
// where the release workflow publishes updates, and it takes the private key only from
// CLAUDE_GUARD_UPDATE_PRIVKEY, never from an argument that other processes could read.
//
//	CLAUDE_GUARD_UPDATE_PRIVKEY=… go run ./cmd/sign-release --version 1.4.3 \
//	  --base-url https://example.com/releases/v1.4.3 [--dist dist] [--notes-file notes.txt] \
//	  [--update-pubkey KEY] [--out dist/latest.json]
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"claude-guard-desktop/internal/core"
)

func main() {
	version := flag.String("version", "", "release version, such as 1.4.3")
	dist := flag.String("dist", "dist", "directory holding the release packages")
	baseURL := flag.String("base-url", "", "HTTPS URL of the directory the packages are published in")
	notes := flag.String("notes", "", "release notes shown in the app")
	notesFile := flag.String("notes-file", "", "file holding the release notes, in place of --notes")
	out := flag.String("out", "", "manifest to write (default <dist>/latest.json)")
	pub := flag.String("update-pubkey", os.Getenv(core.EnvUpdatePubKey),
		"public key built into the apps, which the private key must match (default $"+core.EnvUpdatePubKey+")")
	flag.Parse()

	privKey := strings.TrimSpace(os.Getenv(core.EnvUpdatePrivKey))
	if privKey == "" {
		fail("缺少签名私钥：请通过环境变量 %s 提供", core.EnvUpdatePrivKey)
	}
	text := *notes
	if *notesFile != "" {
		data, err := os.ReadFile(*notesFile)
		if err != nil {
			fail("读取更新说明失败: %v", err)
		}
		text = string(data)
	}
	outPath := *out
	if outPath == "" {
		outPath = filepath.Join(*dist, "latest.json")
	}
	m, err := core.SignRelease(*version, *dist, *baseURL, text, privKey, *pub, outPath)
	if err != nil {
		fail("%v", err)
	}
	fmt.Printf("已签名 v%s（%d 个平台）→ %s\n", m.Version, len(m.Platforms), outPath)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
