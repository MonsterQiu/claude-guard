#!/bin/zsh
# 一键编译并打包 macOS (.app + .zip) 与 Windows (.exe + .zip) 分发包
emulate -L zsh
setopt ERR_EXIT PIPE_FAIL

ROOT_DIR="${0:A:h:h}"
cd "$ROOT_DIR"

mkdir -p dist
APP_BUNDLE="dist/Claude Guard.app"
rm -rf "$APP_BUNDLE"

print "==> [1/4] 编译 macOS Apple Silicon (arm64) 与 Intel (amd64) 通用二进制..."
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o dist/claude-guard-darwin-arm64 ./cmd/claude-guard
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o dist/claude-guard-darwin-amd64 ./cmd/claude-guard

mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
/usr/bin/lipo -create -output "$APP_BUNDLE/Contents/MacOS/Claude Guard" \
  dist/claude-guard-darwin-arm64 dist/claude-guard-darwin-amd64

# 生成高清 macOS AppIcon.icns
ICONSET_DIR="dist/AppIcon.iconset"
rm -rf "$ICONSET_DIR" && mkdir -p "$ICONSET_DIR"
./dist/claude-guard-darwin-arm64 --render-icon "$ICONSET_DIR/icon_512x512.png"
for sz in 16 32 128 256; do
  /usr/bin/sips -z $sz $sz "$ICONSET_DIR/icon_512x512.png" --out "$ICONSET_DIR/icon_${sz}x${sz}.png" >/dev/null
  sz2=$(( sz * 2 ))
  /usr/bin/sips -z $sz2 $sz2 "$ICONSET_DIR/icon_512x512.png" --out "$ICONSET_DIR/icon_${sz}x${sz}@2x.png" >/dev/null
done
cp "$ICONSET_DIR/icon_512x512.png" "$ICONSET_DIR/icon_512x512@2x.png"
/usr/bin/iconutil -c icns "$ICONSET_DIR" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
rm -rf "$ICONSET_DIR"

cat > "$APP_BUNDLE/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Claude Guard</string>
  <key>CFBundleDisplayName</key>
  <string>Claude Guard</string>
  <key>CFBundleIdentifier</key>
  <string>com.claudeguard.desktop</string>
  <key>CFBundleVersion</key>
  <string>1.2.0</string>
  <key>CFBundleShortVersionString</key>
  <string>1.2.0</string>
  <key>CFBundleExecutable</key>
  <string>Claude Guard</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>13.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

/usr/bin/codesign --force --deep -s - "$APP_BUNDLE"

print "==> [2/4] 交叉编译 Windows 64 位桌面版 (.exe)..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="-s -w -H=windowsgui" -o dist/ClaudeGuard-windows-amd64.exe ./cmd/claude-guard

print "==> [3/4] 生成可直接发给小伙伴的压缩包..."
rm -f dist/ClaudeGuard-macOS-Universal.zip dist/ClaudeGuard-Windows-x64.zip
(cd dist && /usr/bin/ditto -c -k --keepParent "Claude Guard.app" "ClaudeGuard-macOS-Universal.zip")
(cd dist && /usr/bin/zip -q -j "ClaudeGuard-Windows-x64.zip" "ClaudeGuard-windows-amd64.exe")

print "==> [4/4] 打包完成："
ls -lh dist/ClaudeGuard-macOS-Universal.zip dist/ClaudeGuard-Windows-x64.zip "$APP_BUNDLE/Contents/MacOS/Claude Guard" dist/ClaudeGuard-windows-amd64.exe
