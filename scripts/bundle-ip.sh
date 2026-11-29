#!/bin/zsh
# 一键将专属静态 IP 预置进 macOS (.app) 与 Windows (.exe) 安装包，买家解压双击即开箱可用
# 用法示例：
#   ./scripts/bundle-ip.sh "gate.isp.example:10002:<账号>:<密码>" --label "美西原生独享"
#   ./scripts/bundle-ip.sh "socks5://<账号>:<密码>@198.51.100.10:1080" --label "日本原生ISP" --dial direct
emulate -L zsh
setopt ERR_EXIT PIPE_FAIL

if (( $# < 1 )); then
  print -u2 "用法: ./scripts/bundle-ip.sh <代理串> [--label 备注名] [--dial auto|chain|direct] [--tz auto|America/Los_Angeles|...]"
  print -u2 "示例: ./scripts/bundle-ip.sh \"gate.isp.example:10002:<账号>:<密码>\" --label \"美西原生ISP\""
  exit 1
fi

PROXY_LINE="$1"
shift

LABEL="专属静态 IP"
DIAL_MODE="auto"
TZ_MODE="auto"
OUT_DIR=""

while (( $# > 0 )); do
  case "$1" in
    --label)
      LABEL="${2:-$LABEL}"
      shift 2
      ;;
    --dial)
      DIAL_MODE="${2:-$DIAL_MODE}"
      shift 2
      ;;
    --tz)
      TZ_MODE="${2:-$TZ_MODE}"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="${2:-}"
      shift 2
      ;;
    *)
      print -u2 "未知参数: $1"
      exit 1
      ;;
  esac
done

ROOT_DIR="${0:A:h:h}"
cd "$ROOT_DIR"

if [[ ! -x "dist/claude-guard-darwin-arm64" || ! -d "dist/Claude Guard.app" || ! -f "dist/ClaudeGuard-windows-amd64.exe" ]]; then
  print "==> 未检测到基础构建产物，先执行双端编译..."
  ./scripts/package.sh
fi

BUNDLE_DIR="${OUT_DIR:-$ROOT_DIR/dist/bundle}"
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cg-bundle.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

PRESET_JSON="$STAGE_DIR/preset.json"
./dist/claude-guard-darwin-arm64 gen-preset \
  --proxy "$PROXY_LINE" \
  --label "$LABEL" \
  --dial "$DIAL_MODE" \
  --tz "$TZ_MODE" \
  --out "$PRESET_JSON"

mkdir -p "$BUNDLE_DIR"

print "==> [1/2] 生成预置专属 IP 的 macOS 通用版 (ClaudeGuard-macOS-Universal.zip)..."
cp -R "dist/Claude Guard.app" "$STAGE_DIR/Claude Guard.app"
cp "$PRESET_JSON" "$STAGE_DIR/Claude Guard.app/Contents/Resources/preset.json"
chmod 644 "$STAGE_DIR/Claude Guard.app/Contents/Resources/preset.json"
/usr/bin/codesign --force --deep -s - "$STAGE_DIR/Claude Guard.app"
rm -f "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.zip"
(cd "$STAGE_DIR" && /usr/bin/ditto -c -k --keepParent "Claude Guard.app" "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.zip")

print "==> [2/2] 生成单文件内嵌专属 IP 的 Windows 64位版 (ClaudeGuard-Windows-x64.zip)..."
WIN_EXE="$STAGE_DIR/ClaudeGuard.exe"
cp "dist/ClaudeGuard-windows-amd64.exe" "$WIN_EXE"
{
  printf '\n__CG_PRESET_START__'
  cat "$PRESET_JSON"
  printf '__CG_PRESET_END__'
} >> "$WIN_EXE"
rm -f "$BUNDLE_DIR/ClaudeGuard-Windows-x64.zip"
(cd "$STAGE_DIR" && /usr/bin/zip -q -j "$BUNDLE_DIR/ClaudeGuard-Windows-x64.zip" "ClaudeGuard.exe")

print "==> 专属 IP 分发包打包完成（买家解压双击即自动开启保护并接入该 IP）："
ls -lh "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.zip" "$BUNDLE_DIR/ClaudeGuard-Windows-x64.zip"
