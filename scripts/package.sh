#!/bin/zsh
# 一键编译并打包 macOS (.app + .dmg + .zip) 与 Windows (.exe + .zip) 分发包
#
# 版本号：优先取环境变量 VERSION，其次是当前提交上的 git tag（v1.2.3 → 1.2.3），
# 最后取 mygo.json 的 version；统一注入二进制（core.Version）、Info.plist 与 exe 版本信息。
#
# macOS 签名与公证（可选；正式发版由 GitHub Actions 设置，见 docs/SIGNING.md）：
#   CODESIGN_IDENTITY="Developer ID Application: 名字 (TEAMID)"  用开发者证书签名（启用 hardened runtime）；也可填证书的 SHA-1
#   NOTARY_PROFILE="notary"  已用 `xcrun notarytool store-credentials notary` 保存的凭据，签名后自动公证并装订
#   NOTARY_KEYCHAIN=<路径>   凭据不在登录钥匙串里时，那个钥匙串的路径
# 不设置时使用临时签名，用户第一次打开会被系统拦下。
#
# Windows 签名（可选）：打包前用 jsign 给 Furci.exe 签名并加时间戳，需要 Java。各项与 jsign 的同名选项相同：
#   WINDOWS_SIGN_STORETYPE   签名服务：CERTUMCLOUD（Certum）或 ESIGNER（SSL.com）
#   WINDOWS_SIGN_STOREPASS   登录签名服务的凭据
#   WINDOWS_SIGN_KEYSTORE、WINDOWS_SIGN_ALIAS、WINDOWS_SIGN_KEYPASS   签名服务需要时填写
# 不设置时 Furci.exe 没有签名。
emulate -L zsh
setopt ERR_EXIT PIPE_FAIL

ROOT_DIR="${0:A:h:h}"
cd "$ROOT_DIR"

DO_BUILD=1
DO_SIGN_PACKAGE=1
while (( $# > 0 )); do
  case "$1" in
    --build-only)
      DO_BUILD=1
      DO_SIGN_PACKAGE=0
      shift
      ;;
    --sign-and-package)
      DO_BUILD=0
      DO_SIGN_PACKAGE=1
      shift
      ;;
    *)
      print -u2 "未知参数: $1（支持 --build-only 或 --sign-and-package）"
      exit 1
      ;;
  esac
done

SYSO=""
DMG_STAGE=""
WINRES_DIR=""
JSIGN_DIR=""
cleanup() {
  rm -f "${SYSO:-}"
  if [[ -n "${DMG_STAGE:-}" && -d "$DMG_STAGE" ]]; then
    rm -rf "$DMG_STAGE"
  fi
  if [[ -n "${WINRES_DIR:-}" && -d "$WINRES_DIR" ]]; then
    rm -rf "$WINRES_DIR"
  fi
  if [[ -n "${JSIGN_DIR:-}" && -d "$JSIGN_DIR" ]]; then
    rm -rf "$JSIGN_DIR"
  fi
}
trap cleanup EXIT

# Submits $1 to Apple's notary service and staples the ticket to $2. Stapling is the test: there is
# a ticket only for what was accepted, whatever notarytool makes of a rejection.
notarize() {
  local log id
  local -a auth
  auth=(--keychain-profile "$NOTARY_PROFILE")
  if [[ -n "${NOTARY_KEYCHAIN:-}" ]]; then
    auth+=(--keychain "$NOTARY_KEYCHAIN")
  fi
  log="$(mktemp "${TMPDIR:-/tmp}/cg-notary.XXXXXX")"
  if /usr/bin/xcrun notarytool submit "$1" "${auth[@]}" --wait --timeout 1h --no-progress | tee "$log" &&
    /usr/bin/xcrun stapler staple "$2"; then
    rm -f "$log"
    return
  fi
  id="$(awk '$1 == "id:" { print $2; exit }' "$log")"
  rm -f "$log"
  if [[ -n "$id" ]]; then
    /usr/bin/xcrun notarytool log "$id" "${auth[@]}" || true
  fi
  print -u2 "公证没有通过，或者一小时内没有结果。原因见上面 Apple 的说明，处理办法见 docs/SIGNING.md"
  exit 1
}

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
if [[ ! "$VERSION" =~ '^[0-9]+\.[0-9]+\.[0-9]+$' ]]; then
  print -u2 "版本号无效：'$VERSION'（应形如 1.3.0）"
  exit 1
fi
LDFLAGS="-s -w -X furci/internal/core.Version=$VERSION"
print "==> 版本 $VERSION"

APP_BUNDLE="dist/Furci.app"

if (( DO_BUILD )); then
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

  if [[ -n "${WINDOWS_SIGN_STORETYPE:-}${WINDOWS_SIGN_STOREPASS:-}${WINDOWS_SIGN_KEYSTORE:-}${WINDOWS_SIGN_ALIAS:-}${WINDOWS_SIGN_KEYPASS:-}" ]]; then
    if [[ -z "${WINDOWS_SIGN_STORETYPE:-}" || -z "${WINDOWS_SIGN_STOREPASS:-}" ]]; then
      print -u2 "Windows 签名没有设置完整：WINDOWS_SIGN_STORETYPE 与 WINDOWS_SIGN_STOREPASS 都要有，见 docs/SIGNING.md"
      exit 1
    fi
    # Only jsign gets to see these, not the compilers and generators that run before it.
    typeset +x WINDOWS_SIGN_STOREPASS WINDOWS_SIGN_KEYPASS
  fi

  mkdir -p dist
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

  print "==> [2/5] 交叉编译 Windows 64 位桌面版 (.exe，内嵌多尺寸加粗图标、版本信息与 DPI 清单)..."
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
  if [[ -n "${GO_WINRES_BIN:-}" && -x "$GO_WINRES_BIN" ]]; then
    "$GO_WINRES_BIN" make \
      --in "$WINRES_DIR/winres.json" \
      --arch amd64 \
      --product-version "$VERSION" --file-version "$VERSION" \
      --out cmd/furci/rsrc
  else
    go run github.com/tc-hib/go-winres@v0.3.3 make \
      --in "$WINRES_DIR/winres.json" \
      --arch amd64 \
      --product-version "$VERSION" --file-version "$VERSION" \
      --out cmd/furci/rsrc
  fi
  rm -f dist/Furci-windows-amd64.exe
  CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags="$LDFLAGS -H=windowsgui" -o dist/Furci.exe ./cmd/furci
  rm -f "$SYSO"
  SYSO=""
  rm -rf "$WINRES_DIR"
  WINRES_DIR=""

  if [[ -n "${WINDOWS_SIGN_STORETYPE:-}" ]]; then
    print "    签名 Furci.exe..."
    # From Maven Central, where a published file never changes; jsign's own release has the same one.
    JSIGN_VERSION="7.7"
    JSIGN_SHA256="61045bff112a523422fc0a8aa90b45c3606666608ad07b180809adc25dea4db1"
    JSIGN_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cg-jsign.XXXXXX")"
    /usr/bin/curl -fsSL --retry 3 -o "$JSIGN_DIR/jsign.jar" \
      "https://repo1.maven.org/maven2/net/jsign/jsign/$JSIGN_VERSION/jsign-$JSIGN_VERSION.jar"
    print -r -- "$JSIGN_SHA256  $JSIGN_DIR/jsign.jar" | /usr/bin/shasum -a 256 -c - >/dev/null
    JSIGN_ARGS=(--storetype "$WINDOWS_SIGN_STORETYPE" --storepass env:WINDOWS_SIGN_STOREPASS)
    if [[ -n "${WINDOWS_SIGN_KEYSTORE:-}" ]]; then
      JSIGN_ARGS+=(--keystore "$WINDOWS_SIGN_KEYSTORE")
    fi
    if [[ -n "${WINDOWS_SIGN_ALIAS:-}" ]]; then
      JSIGN_ARGS+=(--alias "$WINDOWS_SIGN_ALIAS")
    fi
    if [[ -n "${WINDOWS_SIGN_KEYPASS:-}" ]]; then
      JSIGN_ARGS+=(--keypass env:WINDOWS_SIGN_KEYPASS)
    fi
    # The timestamp keeps the signature valid after the certificate has expired. --replace, because go
    # leaves the signed file of an earlier run in place when nothing has changed.
    WINDOWS_SIGN_STOREPASS="$WINDOWS_SIGN_STOREPASS" WINDOWS_SIGN_KEYPASS="${WINDOWS_SIGN_KEYPASS:-}" \
      java -jar "$JSIGN_DIR/jsign.jar" "${JSIGN_ARGS[@]}" --name Furci --replace \
      --tsaurl http://timestamp.digicert.com,http://timestamp.sectigo.com --tsmode RFC3161 dist/Furci.exe || {
      print -u2 "Furci.exe 签名失败。原因见上面 jsign 的说明，处理办法见 docs/SIGNING.md"
      exit 1
    }
    # jsign signs just as well with a certificate that has expired or that nobody trusts. The roots of
    # macOS stand in for those of Windows. In Java, because the openssl of macOS rejects Certum's root
    # for the format of its dates.
    cp dist/Furci.exe "$JSIGN_DIR/Furci.exe"
    java -jar "$JSIGN_DIR/jsign.jar" extract "$JSIGN_DIR/Furci.exe" >/dev/null
    /usr/bin/security find-certificate -a -p /System/Library/Keychains/SystemRootCertificates.keychain > "$JSIGN_DIR/roots.pem"
    cat > "$JSIGN_DIR/CheckChain.java" <<'EOF'
import java.io.FileInputStream;
import java.security.cert.*;
import java.util.*;

class CheckChain {
  public static void main(String[] args) throws Exception {
    CertificateFactory x509 = CertificateFactory.getInstance("X.509");
    Set<TrustAnchor> roots = new HashSet<>();
    for (Certificate c : x509.generateCertificates(new FileInputStream(args[0]))) {
      roots.add(new TrustAnchor((X509Certificate) c, null));
    }
    X509CertSelector signer = new X509CertSelector();
    signer.setBasicConstraints(-2); // not an authority
    signer.setExtendedKeyUsage(Set.of("1.3.6.1.5.5.7.3.3")); // code signing
    PKIXBuilderParameters params = new PKIXBuilderParameters(roots, signer);
    params.setRevocationEnabled(false);
    params.addCertStore(CertStore.getInstance("Collection",
        new CollectionCertStoreParameters(x509.generateCertificates(new FileInputStream(args[1])))));
    CertPathBuilder.getInstance("PKIX").build(params);
  }
}
EOF
    java "$JSIGN_DIR/CheckChain.java" "$JSIGN_DIR/roots.pem" "$JSIGN_DIR/Furci.exe.sig" || {
      print -u2 "Furci.exe 的签名证书不能用：它过期了，或者不是 Windows 信任的机构发的。处理办法见 docs/SIGNING.md"
      exit 1
    }
    rm -rf "$JSIGN_DIR"
    JSIGN_DIR=""
  fi
fi

if (( ! DO_SIGN_PACKAGE )); then
  print "==> 构建阶段完成（--build-only）"
  exit 0
fi

# Half a configuration must not pass for none, and an unsigned release for a signed one.
if [[ -n "${NOTARY_PROFILE:-}${NOTARY_KEYCHAIN:-}" && -z "${CODESIGN_IDENTITY:-}" ]]; then
  print -u2 "设置了 NOTARY_PROFILE 或 NOTARY_KEYCHAIN，但没有 CODESIGN_IDENTITY：没有签名的应用无法公证"
  exit 1
fi
if [[ ! -x "$APP_BUNDLE/Contents/MacOS/Furci" || ! -f dist/Furci.exe ]]; then
  print -u2 "缺少预构建产物（$APP_BUNDLE 或 dist/Furci.exe），请先运行 --build-only"
  exit 1
fi

print "==> [3/5] 签名 macOS 应用..."
if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  # No --deep: the bundle holds no other code, and Apple deprecates it for signing. No entitlements:
  # the app makes no executable memory and loads no libraries but the system's.
  /usr/bin/codesign --force --options runtime --timestamp -s "$CODESIGN_IDENTITY" "$APP_BUNDLE"
else
  print "    未设置 CODESIGN_IDENTITY，使用临时签名"
  /usr/bin/codesign --force --deep -s - "$APP_BUNDLE"
fi

print "==> [4/5] 生成 macOS 拖拽镜像 (.dmg) 与双端压缩包 (.zip)..."
rm -f dist/Furci-macOS-Universal.dmg dist/Furci-macOS-Universal.zip dist/Furci-Windows-x64.zip
(cd dist && /usr/bin/ditto -c -k --keepParent "Furci.app" "Furci-macOS-Universal.zip")
(cd dist && /usr/bin/zip -q -j "Furci-Windows-x64.zip" "Furci.exe")

if [[ -n "${CODESIGN_IDENTITY:-}" && -n "${NOTARY_PROFILE:-}" ]]; then
  print "==> 公证 macOS 应用（可能需要几分钟）..."
  notarize dist/Furci-macOS-Universal.zip "$APP_BUNDLE"
  # The zip that is released holds the stapled app. Installed apps check an update of theirs like
  # this and refuse it otherwise (internal/core/updater.go).
  /usr/bin/codesign --verify --deep --strict "$APP_BUNDLE"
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
  notarize dist/Furci-macOS-Universal.dmg dist/Furci-macOS-Universal.dmg
fi

print "==> [5/5] 打包完成："
ls -lh \
  dist/Furci-macOS-Universal.dmg \
  dist/Furci-macOS-Universal.zip \
  dist/Furci-Windows-x64.zip \
  "$APP_BUNDLE/Contents/MacOS/Furci" \
  dist/Furci.exe
