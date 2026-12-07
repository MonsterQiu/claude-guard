#!/bin/zsh
# 一键编译并打包 macOS (.app + .dmg + .zip) 与 Windows (.exe + .zip) 分发包
#
# 版本号：优先取环境变量 VERSION，其次是当前提交上的 git tag（v1.2.3 → 1.2.3），
# 最后取 mygo.json 的 version；统一注入二进制（core.Version）、Info.plist 与 exe 版本信息。
#
# macOS 签名与公证（可选）：
#   CODESIGN_IDENTITY="Developer ID Application: 名字 (TEAMID)"  用开发者证书签名（启用 hardened runtime）
#   NOTARY_PROFILE="notary"  已用 `xcrun notarytool store-credentials notary` 保存的凭据，签名后自动公证并装订
# 不设置时使用临时签名（首次打开需右键「打开」）。
emulate -L zsh
setopt ERR_EXIT PIPE_FAIL

ROOT_DIR="${0:A:h:h}"
cd "$ROOT_DIR"

SYSO=""
DMG_STAGE=""
WINRES_DIR=""
cleanup() {
  rm -f "${SYSO:-}"
  if [[ -n "${DMG_STAGE:-}" && -d "$DMG_STAGE" ]]; then
    rm -rf "$DMG_STAGE"
  fi
  if [[ -n "${WINRES_DIR:-}" && -d "$WINRES_DIR" ]]; then
    rm -rf "$WINRES_DIR"
  fi
}
trap cleanup EXIT

VERSION="${VERSION:-}"
if [[ -z "$VERSION" && "${GITHUB_REF_TYPE:-}" == "tag" ]]; then
  VERSION="${GITHUB_REF_NAME#v}"
fi
if [[ -z "$VERSION" ]]; then
  VERSION="$(git describe --tags --exact-match 2>/dev/null | sed 's/^v//' || true)"
fi
if [[ -z "$VERSION" ]]; then
  VERSION="$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' mygo.json | head -1)"
fi
if [[ ! "$VERSION" =~ '^[0-9]+\.[0-9]+\.[0-9]+' ]]; then
  print -u2 "版本号无效：'$VERSION'（应形如 1.3.0）"
  exit 1
fi
LDFLAGS="-s -w -X furci/internal/core.Version=$VERSION"
print "==> 版本 $VERSION"

# 自动更新（可选）：UPDATE_MANIFEST_URL 为签名清单 latest.json 的 HTTPS 地址，UPDATE_PUBLIC_KEY 为
# `furci gen-update-key` 生成的公钥。两者都设置时写入二进制，应用即可后台自动更新；
# 都不设置时应用没有内置更新源。详见 docs/UPDATES.md。
if [[ -n "${UPDATE_MANIFEST_URL:-}" || -n "${UPDATE_PUBLIC_KEY:-}" ]]; then
  if [[ -z "${UPDATE_MANIFEST_URL:-}" || -z "${UPDATE_PUBLIC_KEY:-}" ]]; then
    print -u2 "UPDATE_MANIFEST_URL 与 UPDATE_PUBLIC_KEY 需要同时设置"
    exit 1
  fi
  if [[ "$UPDATE_MANIFEST_URL" != https://* || "$UPDATE_MANIFEST_URL$UPDATE_PUBLIC_KEY" == *[[:space:]\'\"]* ]]; then
    print -u2 "更新源地址须以 https:// 开头，且地址和公钥里不能有空格或引号"
    exit 1
  fi
  LDFLAGS="$LDFLAGS -X furci/internal/core.BuiltinUpdateURL=$UPDATE_MANIFEST_URL"
  LDFLAGS="$LDFLAGS -X furci/internal/core.BuiltinUpdatePublicKey=$UPDATE_PUBLIC_KEY"
  print "==> 内置更新源 $UPDATE_MANIFEST_URL"
else
  print "==> 未设置 UPDATE_MANIFEST_URL / UPDATE_PUBLIC_KEY，此版本不含内置更新源"
fi

mkdir -p dist
APP_BUNDLE="dist/Furci.app"
rm -rf "$APP_BUNDLE"

print "==> [1/5] 编译 macOS Apple Silicon (arm64) 与 Intel (amd64) 通用二进制..."
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -trimpath -ldflags="$LDFLAGS" -o dist/furci-darwin-arm64 ./cmd/furci
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -trimpath -ldflags="$LDFLAGS" -o dist/furci-darwin-amd64 ./cmd/furci

mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"
/usr/bin/lipo -create -output "$APP_BUNDLE/Contents/MacOS/Furci" \
  dist/furci-darwin-arm64 dist/furci-darwin-amd64

# 应用图标（用宿主机架构运行，Apple Silicon 与 Intel Mac 都可打包）：每个尺寸都从矢量直接绘制，
# 小尺寸会加粗线条，不靠缩小 1024 的图
ICON_PNG="dist/icon-1024.png"
go build -o dist/render-icon ./cmd/furci
dist/render-icon --render-icon "$ICON_PNG" 1024

ICONSET_DIR="dist/AppIcon.iconset"
rm -rf "$ICONSET_DIR" && mkdir -p "$ICONSET_DIR"
for sz in 16 32 128 256 512; do
  dist/render-icon --render-icon "$ICONSET_DIR/icon_${sz}x${sz}.png" $sz
  dist/render-icon --render-icon "$ICONSET_DIR/icon_${sz}x${sz}@2x.png" $(( sz * 2 ))
done
WINRES_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cg-winres.XXXXXX")"
for sz in 16 32 48 64 256; do
  dist/render-icon --render-icon "$WINRES_DIR/icon-${sz}.png" $sz
done
rm -f dist/render-icon
/usr/bin/iconutil -c icns "$ICONSET_DIR" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
rm -rf "$ICONSET_DIR"

cat > "$APP_BUNDLE/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Furci</string>
  <key>CFBundleDisplayName</key>
  <string>Furci</string>
  <key>CFBundleIdentifier</key>
  <string>com.furci.desktop</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleExecutable</key>
  <string>Furci</string>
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

print "==> [2/5] 签名 macOS 应用..."
if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  /usr/bin/codesign --force --deep --options runtime --timestamp -s "$CODESIGN_IDENTITY" "$APP_BUNDLE"
else
  print "    未设置 CODESIGN_IDENTITY，使用临时签名"
  /usr/bin/codesign --force --deep -s - "$APP_BUNDLE"
fi

print "==> [3/5] 交叉编译 Windows 64 位桌面版 (.exe，内嵌多尺寸加粗图标、版本信息与 DPI 清单)..."
SYSO="cmd/furci/rsrc_windows_amd64.syso"
cat > "$WINRES_DIR/winres.json" <<EOF
{
  "RT_GROUP_ICON": {
    "#1": {
      "0000": [
        "icon-256.png",
        "icon-64.png",
        "icon-48.png",
        "icon-32.png",
        "icon-16.png"
      ]
    }
  },
  "RT_MANIFEST": {
    "#1": {
      "0409": {
        "minimum-os": "win7",
        "execution-level": "as invoker",
        "dpi-awareness": "per monitor v2",
        "use-common-controls-v6": true
      }
    }
  },
  "RT_VERSION": {
    "#1": {
      "0000": {
        "fixed": {
          "file_version": "0.0.0.0",
          "product_version": "0.0.0.0"
        },
        "info": {
          "0409": {
            "FileDescription": "Furci 防直连保护",
            "FileVersion": "${VERSION}",
            "OriginalFilename": "Furci.exe",
            "ProductName": "Furci",
            "ProductVersion": "${VERSION}"
          }
        }
      }
    }
  }
}
EOF
go run github.com/tc-hib/go-winres@v0.3.3 make \
  --in "$WINRES_DIR/winres.json" \
  --arch amd64 \
  --product-version "$VERSION" --file-version "$VERSION" \
  --out cmd/furci/rsrc
rm -f dist/Furci-windows-amd64.exe
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$LDFLAGS -H=windowsgui" -o dist/Furci.exe ./cmd/furci
rm -f "$SYSO"
SYSO=""
rm -rf "$WINRES_DIR"
WINRES_DIR=""

print "==> [4/5] 生成 macOS 拖拽镜像 (.dmg) 与双端压缩包 (.zip)..."
rm -f dist/Furci-macOS-Universal.dmg dist/Furci-macOS-Universal.zip dist/Furci-Windows-x64.zip
(cd dist && /usr/bin/ditto -c -k --keepParent "Furci.app" "Furci-macOS-Universal.zip")
(cd dist && /usr/bin/zip -q -j "Furci-Windows-x64.zip" "Furci.exe")

if [[ -n "${CODESIGN_IDENTITY:-}" && -n "${NOTARY_PROFILE:-}" ]]; then
  print "==> 公证 macOS 应用（可能需要几分钟）..."
  /usr/bin/xcrun notarytool submit dist/Furci-macOS-Universal.zip --keychain-profile "$NOTARY_PROFILE" --wait
  /usr/bin/xcrun stapler staple "$APP_BUNDLE"
  rm -f dist/Furci-macOS-Universal.zip
  (cd dist && /usr/bin/ditto -c -k --keepParent "Furci.app" "Furci-macOS-Universal.zip")
fi

DMG_STAGE="$(mktemp -d "${TMPDIR:-/tmp}/cg-dmg.XXXXXX")"
cp -R "$APP_BUNDLE" "$DMG_STAGE/Furci.app"
ln -s /Applications "$DMG_STAGE/Applications"
/usr/bin/hdiutil create -volname "Furci" -srcfolder "$DMG_STAGE" -ov -format UDZO "dist/Furci-macOS-Universal.dmg" >/dev/null
rm -rf "$DMG_STAGE"
DMG_STAGE=""

if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  /usr/bin/codesign --force --timestamp -s "$CODESIGN_IDENTITY" dist/Furci-macOS-Universal.dmg
fi
if [[ -n "${CODESIGN_IDENTITY:-}" && -n "${NOTARY_PROFILE:-}" ]]; then
  /usr/bin/xcrun notarytool submit dist/Furci-macOS-Universal.dmg --keychain-profile "$NOTARY_PROFILE" --wait
  /usr/bin/xcrun stapler staple dist/Furci-macOS-Universal.dmg
fi

print "==> [5/5] 打包完成："
ls -lh \
  dist/Furci-macOS-Universal.dmg \
  dist/Furci-macOS-Universal.zip \
  dist/Furci-Windows-x64.zip \
  "$APP_BUNDLE/Contents/MacOS/Furci" \
  dist/Furci.exe
