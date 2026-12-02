package core

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
)

func TestUpdateKeypairAndFlexibleParsing(t *testing.T) {
	pubB64, privB64, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatalf("GenerateUpdateKeypair failed: %v", err)
	}
	if pubB64 == "" || privB64 == "" || pubB64 == privB64 {
		t.Fatalf("unexpected keypair output: pub=%q privLen=%d", pubB64, len(privB64))
	}

	pub, err := ParseUpdatePublicKey(pubB64)
	if err != nil {
		t.Fatalf("ParseUpdatePublicKey(std base64) failed: %v", err)
	}
	priv, err := ParseUpdatePrivateKey(privB64)
	if err != nil {
		t.Fatalf("ParseUpdatePrivateKey(std base64) failed: %v", err)
	}
	if !bytes.Equal(priv.Public().(ed25519.PublicKey), pub) {
		t.Fatal("derived public key does not match generated public key")
	}

	// Verify hex & raw URL-safe base64 encodings are also accepted cleanly.
	if _, err := ParseUpdatePublicKey(hex.EncodeToString(pub)); err != nil {
		t.Fatalf("ParseUpdatePublicKey(hex) failed: %v", err)
	}
	if _, err := ParseUpdatePublicKey(base64.RawURLEncoding.EncodeToString(pub)); err != nil {
		t.Fatalf("ParseUpdatePublicKey(rawurl) failed: %v", err)
	}
	if _, err := ParseUpdatePrivateKey(hex.EncodeToString(priv)); err != nil {
		t.Fatalf("ParseUpdatePrivateKey(hex) failed: %v", err)
	}
	if _, err := ParseUpdatePrivateKey(hex.EncodeToString(priv.Seed())); err != nil {
		t.Fatalf("ParseUpdatePrivateKey(seed hex) failed: %v", err)
	}

	// Reject empty, truncated, or corrupted keys.
	if _, err := ParseUpdatePublicKey(""); err == nil {
		t.Fatal("expected empty public key to fail")
	}
	if _, err := ParseUpdatePublicKey("not-a-valid-key"); err == nil {
		t.Fatal("expected malformed public key to fail")
	}
	corruptedPriv := append([]byte(nil), priv...)
	corruptedPriv[len(corruptedPriv)-1] ^= 0xFF
	if _, err := ParseUpdatePrivateKey(base64.StdEncoding.EncodeToString(corruptedPriv)); err == nil {
		t.Fatal("expected corrupted private key public-half mismatch to fail")
	}
}

func TestCompareSemver(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"1.3.0", "1.4.0", -1},
		{"1.4.0", "1.3.0", 1},
		{"1.4.0", "1.4.0", 0},
		{"v1.4.0", "1.4.0", 0},
		{"V1.4.0", "v1.4.0", 0},
		{" 1.3.0 ", "v1.4.0", -1},
		{"1.4", "1.4.0", 0},
		{"1.4", "1.4.1", -1},
		{"1.2.0", "1.10.0", -1},
		{"2.0.0", "1.99.99", 1},
		{"1.4.0-alpha.1", "1.4.0", -1},
		{"1.4.0", "1.4.0-rc.1", 1},
		{"1.4.0-beta.2", "1.4.0-beta.10", -1},
		{"1.4.0-alpha", "1.4.0-beta", -1},
		{"1.4.0-alpha", "1.4.0-alpha.1", -1},
		{"1.4.0+20261201", "1.4.0+20261202", 0},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func cloneTestManifest(m UpdateManifest) UpdateManifest {
	raw, _ := json.Marshal(m)
	var cp UpdateManifest
	_ = json.Unmarshal(raw, &cp)
	return cp
}

func TestBuildAndVerifyUpdateManifest_TamperRejection(t *testing.T) {
	pubKey, privKey, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatalf("GenerateUpdateKeypair: %v", err)
	}
	otherPubKey, _, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatalf("GenerateUpdateKeypair(other): %v", err)
	}

	distDir := t.TempDir()
	macZipBytes := []byte("fake-macos-universal-bundle-archive-v1.4.0")
	winZipBytes := []byte("fake-windows-x64-archive-v1.4.0")
	if err := os.WriteFile(filepath.Join(distDir, "ClaudeGuard-macOS-Universal.zip"), macZipBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "ClaudeGuard-macOS-Universal.dmg"), []byte("fake-dmg"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "claude-guard-darwin-arm64"), []byte("intermediate-raw-bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "ClaudeGuard-Windows-x64.zip"), winZipBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "SHA256SUMS.txt"), []byte("ignored checksums"), 0o644); err != nil {
		t.Fatal(err)
	}

	baseURL := "https://updates.claude-guard.example/releases/v1.4.0/"
	manifest, err := BuildSignedManifest("v1.4.0", distDir, baseURL, "v1.4.0 签名自动更新与节点池择优", privKey)
	if err != nil {
		t.Fatalf("BuildSignedManifest failed: %v", err)
	}
	if manifest.Version != "1.4.0" {
		t.Fatalf("manifest.Version = %q, want 1.4.0", manifest.Version)
	}

	// Verify darwin/universal, darwin/arm64, darwin/amd64, and windows/amd64 are all populated properly.
	for _, plat := range []string{"darwin/universal", "darwin/arm64", "darwin/amd64"} {
		a, ok := manifest.Platforms[plat]
		if !ok {
			t.Fatalf("missing platform %s in manifest", plat)
		}
		if a.URL != "https://updates.claude-guard.example/releases/v1.4.0/ClaudeGuard-macOS-Universal.zip" {
			t.Fatalf("platform %s URL = %q", plat, a.URL)
		}
		if a.Size != int64(len(macZipBytes)) {
			t.Fatalf("platform %s Size = %d, want %d", plat, a.Size, len(macZipBytes))
		}
	}
	winAsset, ok := manifest.Platforms["windows/amd64"]
	if !ok {
		t.Fatal("missing windows/amd64 in manifest")
	}
	if winAsset.URL != "https://updates.claude-guard.example/releases/v1.4.0/ClaudeGuard-Windows-x64.zip" {
		t.Fatalf("windows/amd64 URL = %q", winAsset.URL)
	}

	if err := VerifyUpdateManifest(manifest, pubKey); err != nil {
		t.Fatalf("VerifyUpdateManifest failed on valid manifest: %v", err)
	}

	// File write + read round-trip
	manifestPath := filepath.Join(distDir, "latest.json")
	if err := WriteSignedManifestFile(manifestPath, manifest); err != nil {
		t.Fatalf("WriteSignedManifestFile: %v", err)
	}
	loaded, err := ReadUpdateManifestFile(manifestPath)
	if err != nil {
		t.Fatalf("ReadUpdateManifestFile: %v", err)
	}
	if err := VerifyUpdateManifest(loaded, pubKey); err != nil {
		t.Fatalf("VerifyUpdateManifest after disk round-trip failed: %v", err)
	}

	// 1. Wrong public key must be rejected
	if err := VerifyUpdateManifest(manifest, otherPubKey); err == nil {
		t.Fatal("expected wrong public key to be rejected")
	}

	// 2. Tampered version must be rejected
	mVer := cloneTestManifest(manifest)
	mVer.Version = "1.4.1"
	if err := VerifyUpdateManifest(mVer, pubKey); err == nil {
		t.Fatal("expected tampered Version to be rejected")
	}

	// 3. Tampered asset URL must be rejected
	mURL := cloneTestManifest(manifest)
	aURL := mURL.Platforms["darwin/universal"]
	aURL.URL = "https://mirror.claude-guard.example/releases/v1.4.0/tampered.zip"
	mURL.Platforms["darwin/universal"] = aURL
	if err := VerifyUpdateManifest(mURL, pubKey); err == nil {
		t.Fatal("expected tampered asset URL to be rejected")
	}

	// 4. Tampered asset SHA256 must be rejected
	mHash := cloneTestManifest(manifest)
	aHash := mHash.Platforms["windows/amd64"]
	if aHash.SHA256[0] == '0' {
		aHash.SHA256 = "1" + aHash.SHA256[1:]
	} else {
		aHash.SHA256 = "0" + aHash.SHA256[1:]
	}
	mHash.Platforms["windows/amd64"] = aHash
	if err := VerifyUpdateManifest(mHash, pubKey); err == nil {
		t.Fatal("expected tampered asset SHA256 to be rejected")
	}

	// 5. Tampered asset Size must be rejected
	mSize := cloneTestManifest(manifest)
	aSize := mSize.Platforms["windows/amd64"]
	aSize.Size++
	mSize.Platforms["windows/amd64"] = aSize
	if err := VerifyUpdateManifest(mSize, pubKey); err == nil {
		t.Fatal("expected tampered asset Size to be rejected")
	}

	// 6. Tampered release notes must be rejected
	mNotes := cloneTestManifest(manifest)
	mNotes.Notes = "tampered release notes"
	if err := VerifyUpdateManifest(mNotes, pubKey); err == nil {
		t.Fatal("expected tampered Notes to be rejected")
	}

	// 7. Unsigned manifest must be rejected
	mUnsigned := cloneTestManifest(manifest)
	mUnsigned.Signature = ""
	if err := VerifyUpdateManifest(mUnsigned, pubKey); err == nil {
		t.Fatal("expected unsigned manifest to be rejected")
	}

	// 8. Insecure plain HTTP remote baseURL must be rejected
	if _, err := BuildSignedManifest("1.4.0", distDir, "http://updates.claude-guard.example/releases/v1.4.0", "", privKey); err == nil {
		t.Fatal("expected plain HTTP non-loopback baseURL to be rejected")
	}
}

func TestCheckForUpdate_HTTPTestAndProxyRouting(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	t.Setenv("CLAUDE_GUARD_SKIP_RC", "1")

	pubKey, privKey, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	wrongPubKey, _, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}

	distDir := t.TempDir()
	macPayload := []byte("verified-macos-bundle-payload-1.4.0")
	winPayload := []byte("verified-windows-exe-payload-1.4.0")
	if err := os.WriteFile(filepath.Join(distDir, "ClaudeGuard-macOS-Universal.zip"), macPayload, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(distDir, "ClaudeGuard-Windows-x64.zip"), winPayload, 0o644); err != nil {
		t.Fatal(err)
	}

	var currentManifest atomic.Pointer[UpdateManifest]
	originSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.json":
			m := currentManifest.Load()
			if m == nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(m)
		case "/unsigned.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":"1.4.0","publishedAt":"2026-12-01T00:00:00Z","platforms":{"darwin/universal":{"url":"https://updates.claude-guard.example/a.zip","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","size":10}}}`))
		case "/ClaudeGuard-macOS-Universal.zip":
			_, _ = w.Write(macPayload)
		case "/ClaudeGuard-Windows-x64.zip":
			_, _ = w.Write(winPayload)
		default:
			http.NotFound(w, r)
		}
	}))
	defer originSrv.Close()

	manifest, err := BuildSignedManifest("1.4.0", distDir, originSrv.URL, "新增 Ed25519 签名校验", privKey)
	if err != nil {
		t.Fatalf("BuildSignedManifest(loopback origin): %v", err)
	}
	currentManifest.Store(&manifest)

	ctx := context.Background()

	// 1. Newer version available (1.3.0 -> 1.4.0)
	res, gotM, err := CheckForUpdate(ctx, originSrv.URL+"/latest.json", "1.3.0", pubKey, UpdateRoute{})
	if err != nil {
		t.Fatalf("CheckForUpdate(1.3.0 -> 1.4.0) failed: %v", err)
	}
	if !res.Available || !res.Verified || res.LatestVersion != "1.4.0" || res.CurrentVersion != "1.3.0" {
		t.Fatalf("unexpected CheckForUpdate result: %+v", res)
	}
	if res.AssetURL == "" || len(res.AssetSHA256) != 64 || gotM == nil {
		t.Fatalf("missing asset metadata in CheckForUpdate result: %+v", res)
	}

	// 2. Same version (1.4.0 -> 1.4.0) -> Available=false
	sameRes, _, err := CheckForUpdate(ctx, originSrv.URL+"/latest.json", "v1.4.0", pubKey, UpdateRoute{})
	if err != nil {
		t.Fatalf("CheckForUpdate(same version) failed: %v", err)
	}
	if sameRes.Available || !sameRes.Verified {
		t.Fatalf("expected Available=false, Verified=true on current version, got %+v", sameRes)
	}

	// 3. Wrong pubKey rejected
	if _, _, err := CheckForUpdate(ctx, originSrv.URL+"/latest.json", "1.3.0", wrongPubKey, UpdateRoute{}); err == nil {
		t.Fatal("expected CheckForUpdate with wrong pubKey to fail")
	}

	// 4. Unsigned manifest rejected even when pubKey == ""
	if _, _, err := CheckForUpdate(ctx, originSrv.URL+"/unsigned.json", "1.3.0", "", UpdateRoute{}); err == nil {
		t.Fatal("expected unsigned manifest to be rejected even when pubKey is empty")
	}

	// 5. Tampered manifest rejected
	tampered := cloneTestManifest(manifest)
	tampered.Version = "9.9.9"
	currentManifest.Store(&tampered)
	if _, _, err := CheckForUpdate(ctx, originSrv.URL+"/latest.json", "1.3.0", pubKey, UpdateRoute{}); err == nil {
		t.Fatal("expected tampered manifest from server to be rejected")
	}
	currentManifest.Store(&manifest)

	// 6. Proxy routing via 127.0.0.1:<localProxyPort> + fallback on 403/closed port
	var proxyHits atomic.Int32
	var rejectProxy atomic.Bool
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHits.Add(1)
		if rejectProxy.Load() {
			http.Error(w, "blocked by domain allowlist", http.StatusForbidden)
			return
		}
		outReq, reqErr := http.NewRequestWithContext(r.Context(), r.Method, r.RequestURI, nil)
		if reqErr != nil {
			http.Error(w, reqErr.Error(), http.StatusBadRequest)
			return
		}
		resp, doErr := http.DefaultClient.Do(outReq)
		if doErr != nil {
			http.Error(w, doErr.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	defer proxySrv.Close()
	proxyPort := proxySrv.Listener.Addr().(*net.TCPAddr).Port

	proxyRes, _, err := CheckForUpdate(ctx, originSrv.URL+"/latest.json", "1.3.0", pubKey, UpdateRoute{LocalProxyPort: proxyPort})
	if err != nil || !proxyRes.Available || !proxyRes.Verified {
		t.Fatalf("CheckForUpdate via local proxy failed: res=%+v err=%v", proxyRes, err)
	}
	if proxyHits.Load() == 0 {
		t.Fatal("expected CheckForUpdate to route through localProxyPort first")
	}

	// When local proxy blocks non-Claude host with 403, CheckForUpdate falls back to direct seamlessly.
	rejectProxy.Store(true)
	beforeHits := proxyHits.Load()
	fbRes, _, err := CheckForUpdate(ctx, originSrv.URL+"/latest.json", "1.3.0", pubKey, UpdateRoute{LocalProxyPort: proxyPort})
	if err != nil || !fbRes.Available || !fbRes.Verified {
		t.Fatalf("CheckForUpdate fallback after 403 failed: res=%+v err=%v", fbRes, err)
	}
	if proxyHits.Load() <= beforeHits {
		t.Fatal("expected proxy to be tried before direct fallback")
	}
}

func TestDownloadVerifiedAsset_VerifyAndMismatchCleanup(t *testing.T) {
	payload := bytes.Repeat([]byte("ClaudeGuard-Signed-Binary-Chunk-"), 512)
	sum := sha256.Sum256(payload)
	sumHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	outDir := t.TempDir()
	destPath := filepath.Join(outDir, "ClaudeGuard-macOS-Universal.zip")
	validAsset := UpdateAsset{
		URL:    srv.URL + "/ClaudeGuard-macOS-Universal.zip",
		SHA256: sumHex,
		Size:   int64(len(payload)),
	}

	ctx := context.Background()
	if err := DownloadVerifiedAsset(ctx, validAsset, destPath, UpdateRoute{}); err != nil {
		t.Fatalf("DownloadVerifiedAsset(valid) failed: %v", err)
	}
	gotBytes, err := os.ReadFile(destPath)
	if err != nil {
		t.Fatalf("ReadFile(destPath): %v", err)
	}
	if !bytes.Equal(gotBytes, payload) {
		t.Fatal("downloaded payload does not match expected bytes")
	}

	// Overwrite destPath with sentinel to ensure failed downloads never clobber existing file and leave zero temp files.
	sentinel := []byte("existing-v1.3.0-untouched")
	if err := os.WriteFile(destPath, sentinel, 0o644); err != nil {
		t.Fatal(err)
	}

	badHashAsset := validAsset
	badHashAsset.SHA256 = strings.Repeat("a", 64)
	if err := DownloadVerifiedAsset(ctx, badHashAsset, destPath, UpdateRoute{}); err == nil {
		t.Fatal("expected SHA256 mismatch to fail")
	}

	badSizeAsset := validAsset
	badSizeAsset.Size = int64(len(payload)) + 64
	if err := DownloadVerifiedAsset(ctx, badSizeAsset, destPath, UpdateRoute{}); err == nil {
		t.Fatal("expected Size mismatch to fail")
	}

	afterBytes, err := os.ReadFile(destPath)
	if err != nil || !bytes.Equal(afterBytes, sentinel) {
		t.Fatal("existing destination file was modified despite failed verification")
	}
	entries, err := os.ReadDir(outDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".part") || strings.HasPrefix(e.Name(), ".cg-update-") {
			t.Fatalf("leftover temporary download file was not cleaned up: %s", e.Name())
		}
	}
}

func createTestZip(t *testing.T, zipPath string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, content := range files {
		hdr := &zip.FileHeader{
			Name:   name,
			Method: zip.Deflate,
		}
		hdr.SetMode(0o755)
		w, wErr := zw.CreateHeader(hdr)
		if wErr != nil {
			t.Fatal(wErr)
		}
		if _, wErr := w.Write(content); wErr != nil {
			t.Fatal(wErr)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func createTestTarGz(t *testing.T, archivePath string, files map[string][]byte) {
	t.Helper()
	f, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	for name, content := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0o755,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestStageOrApplyUpdate_BundleAndWindowsExeSwap(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	t.Setenv("CLAUDE_GUARD_SKIP_RC", "1")

	// 1. macOS .app bundle zip replacement
	appsDir := t.TempDir()
	oldMacBin := filepath.Join(appsDir, "Claude Guard.app", "Contents", "MacOS", "Claude Guard")
	if err := os.MkdirAll(filepath.Dir(oldMacBin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(oldMacBin, []byte("mac-bin-v1.3.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	macZip := filepath.Join(t.TempDir(), "ClaudeGuard-macOS-Universal.zip")
	createTestZip(t, macZip, map[string][]byte{
		"Claude Guard.app/Contents/MacOS/Claude Guard": []byte("mac-bin-v1.4.0"),
		"Claude Guard.app/Contents/Info.plist":         []byte("<plist>1.4.0</plist>"),
	})

	macRes, err := StageOrApplyUpdate(macZip, "1.4.0", oldMacBin)
	if err != nil {
		t.Fatalf("StageOrApplyUpdate(macOS .app zip) failed: %v", err)
	}
	if !macRes.Applied {
		t.Fatalf("expected Applied=true for external .app bundle, got %+v", macRes)
	}
	updatedMacBin, err := os.ReadFile(oldMacBin)
	if err != nil || string(updatedMacBin) != "mac-bin-v1.4.0" {
		t.Fatalf("updated mac binary = %q, err=%v", string(updatedMacBin), err)
	}

	// 2. macOS .app tar.gz replacement
	macTarGz := filepath.Join(t.TempDir(), "ClaudeGuard-macOS-Universal.tar.gz")
	createTestTarGz(t, macTarGz, map[string][]byte{
		"Claude Guard.app/Contents/MacOS/Claude Guard": []byte("mac-bin-v1.4.1"),
	})
	if _, err := StageOrApplyUpdate(macTarGz, "1.4.1", oldMacBin); err != nil {
		t.Fatalf("StageOrApplyUpdate(macOS .app tar.gz) failed: %v", err)
	}
	updatedMacBin2, _ := os.ReadFile(oldMacBin)
	if string(updatedMacBin2) != "mac-bin-v1.4.1" {
		t.Fatalf("updated mac binary after tar.gz = %q", string(updatedMacBin2))
	}

	// 3. Windows .exe zip atomic swap + stale leftover cleanup
	winDir := t.TempDir()
	oldWinExe := filepath.Join(winDir, "ClaudeGuard.exe")
	staleLeftover := filepath.Join(winDir, ".ClaudeGuard.exe.old-99999")
	if err := os.WriteFile(oldWinExe, []byte("win-exe-v1.3.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleLeftover, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	winZip := filepath.Join(t.TempDir(), "ClaudeGuard-Windows-x64.zip")
	createTestZip(t, winZip, map[string][]byte{
		"ClaudeGuard-windows-amd64.exe": []byte("win-exe-v1.4.0"),
	})
	winRes, err := StageOrApplyUpdate(winZip, "1.4.0", oldWinExe)
	if err != nil || !winRes.Applied {
		t.Fatalf("StageOrApplyUpdate(Windows .exe zip) failed: res=%+v err=%v", winRes, err)
	}
	updatedWinExe, err := os.ReadFile(oldWinExe)
	if err != nil || string(updatedWinExe) != "win-exe-v1.4.0" {
		t.Fatalf("updated windows exe = %q, err=%v", string(updatedWinExe), err)
	}
	CleanupStaleUpdateFiles(oldWinExe)
	if _, err := os.Stat(staleLeftover); !os.IsNotExist(err) {
		t.Fatal("expected CleanupStaleUpdateFiles to remove .*.old-* file")
	}

	// 4. Zip-Slip path traversal rejection
	traversalZip := filepath.Join(t.TempDir(), "evil.zip")
	createTestZip(t, traversalZip, map[string][]byte{
		"../escaped.exe": []byte("evil"),
	})
	if _, err := StageOrApplyUpdate(traversalZip, "1.4.0", oldWinExe); err == nil {
		t.Fatal("expected path traversal zip to be rejected")
	}

	// 5. End-to-end DownloadAndStageUpdate + ResolveEffectiveUpdateSettings
	t.Setenv(EnvUpdateURL, "https://updates.claude-guard.example/")
	t.Setenv(EnvUpdatePubKey, "test-pub")
	gotURL, gotPub := ResolveEffectiveUpdateSettings("", "")
	if gotURL != "https://updates.claude-guard.example/latest.json" || gotPub != "test-pub" {
		t.Fatalf("ResolveEffectiveUpdateSettings = (%q, %q)", gotURL, gotPub)
	}

	pubKey, privKey, err := GenerateUpdateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	e2eDist := t.TempDir()
	e2eZipPath := filepath.Join(e2eDist, "ClaudeGuard-macOS-Universal.zip")
	createTestZip(t, e2eZipPath, map[string][]byte{
		"Claude Guard.app/Contents/MacOS/Claude Guard": []byte("mac-bin-v1.5.0-e2e"),
	})
	e2eWinZipPath := filepath.Join(e2eDist, "ClaudeGuard-Windows-x64.zip")
	createTestZip(t, e2eWinZipPath, map[string][]byte{
		"ClaudeGuard-windows-amd64.exe": []byte("win-exe-v1.5.0-e2e"),
	})

	var e2eManifest atomic.Pointer[UpdateManifest]
	e2eSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/latest.json":
			_ = json.NewEncoder(w).Encode(e2eManifest.Load())
		case "/ClaudeGuard-macOS-Universal.zip":
			http.ServeFile(w, r, e2eZipPath)
		case "/ClaudeGuard-Windows-x64.zip":
			http.ServeFile(w, r, e2eWinZipPath)
		default:
			http.NotFound(w, r)
		}
	}))
	defer e2eSrv.Close()

	builtE2E, err := BuildSignedManifest("1.5.0", e2eDist, e2eSrv.URL, "v1.5.0 E2E", privKey)
	if err != nil {
		t.Fatal(err)
	}
	e2eManifest.Store(&builtE2E)

	targetExe := oldMacBin
	wantUpdatedBytes := "mac-bin-v1.5.0-e2e"
	if runtime.GOOS == "windows" {
		targetExe = oldWinExe
		wantUpdatedBytes = "win-exe-v1.5.0-e2e"
	}

	stageRes, err := DownloadAndStageUpdate(context.Background(), e2eSrv.URL+"/latest.json", "1.4.0", pubKey, UpdateRoute{}, targetExe)
	if err != nil {
		t.Fatalf("DownloadAndStageUpdate failed: %v", err)
	}
	if !stageRes.Applied {
		t.Fatalf("expected DownloadAndStageUpdate Applied=true, got %+v", stageRes)
	}
	finalBin, err := os.ReadFile(targetExe)
	if err != nil || string(finalBin) != wantUpdatedBytes {
		t.Fatalf("finalBin = %q, want %q, err=%v", string(finalBin), wantUpdatedBytes, err)
	}
}
