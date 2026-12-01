#!/bin/zsh
# 一键将专属静态 IP 预置进 macOS (.dmg + .zip) 与 Windows (.exe/.zip) 安装包，并同步输出 cg1:// 激活码
# 用法示例：
#   ./scripts/bundle-ip.sh "gate.isp.example:10002:<账号>:<密码>" --label "美西原生ISP"
#   ./scripts/bundle-ip.sh "gate.isp.example:10002:<账号>:<密码>" \
#     --backup-proxy "198.51.100.10:10002:<账号>:<密码>" \
#     --label "美西双线ISP" --expires 2026-12-31 \
#     --sub-url "https://sub.isp.example/api/v1/token"
emulate -L zsh
setopt ERR_EXIT PIPE_FAIL

usage() {
  print -u2 "用法: ./scripts/bundle-ip.sh <代理串> [--backup-proxy 备用代理串] [--pool-proxy 候选代理串]... [--label 备注名] [--dial auto|chain|direct] [--tz auto|America/Los_Angeles|...] [--expires YYYY-MM-DD] [--sub-url HTTPS_URL] [--update-url HTTPS_URL] [--update-pubkey ED25519_PUBKEY] [--out-dir 输出目录]"
  print -u2 "示例: ./scripts/bundle-ip.sh \"gate.isp.example:10002:<账号>:<密码>\" --pool-proxy \"198.51.100.10:10002:<账号>:<密码>\" --label \"美西原生ISP\" --expires 2026-12-31"
}

if (( $# < 1 )); then
  usage
  exit 1
fi
if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

need_val() {
  if (( $2 < 2 )); then
    print -u2 "参数 $1 缺少取值"
    exit 1
  fi
}

PROXY_LINE=""
if [[ "$1" != --* ]]; then
  PROXY_LINE="$1"
  shift
fi

LABEL="专属静态 IP"
DIAL_MODE="auto"
TZ_MODE="auto"
BACKUP_PROXY=""
typeset -a POOL_PROXIES
POOL_PROXIES=()
EXPIRES_AT=""
SUB_URL=""
UPDATE_URL=""
UPDATE_PUBKEY=""
OUT_DIR=""

while (( $# > 0 )); do
  case "$1" in
    --proxy)
      need_val "$1" $#
      PROXY_LINE="$2"
      shift 2
      ;;
    --backup-proxy)
      need_val "$1" $#
      BACKUP_PROXY="$2"
      shift 2
      ;;
    --pool-proxy)
      need_val "$1" $#
      POOL_PROXIES+=("$2")
      shift 2
      ;;
    --label)
      need_val "$1" $#
      LABEL="${2:-$LABEL}"
      shift 2
      ;;
    --dial)
      need_val "$1" $#
      DIAL_MODE="${2:-$DIAL_MODE}"
      shift 2
      ;;
    --tz)
      need_val "$1" $#
      TZ_MODE="${2:-$TZ_MODE}"
      shift 2
      ;;
    --expires)
      need_val "$1" $#
      EXPIRES_AT="$2"
      shift 2
      ;;
    --sub-url)
      need_val "$1" $#
      SUB_URL="$2"
      shift 2
      ;;
    --update-url)
      need_val "$1" $#
      UPDATE_URL="$2"
      shift 2
      ;;
    --update-pubkey)
      need_val "$1" $#
      UPDATE_PUBKEY="$2"
      shift 2
      ;;
    --out-dir)
      need_val "$1" $#
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      print -u2 "未知参数: $1"
      exit 1
      ;;
  esac
done

if [[ -z "$PROXY_LINE" ]] && (( ${#POOL_PROXIES[@]} > 0 )); then
  PROXY_LINE="${POOL_PROXIES[1]}"
fi
if [[ -z "$PROXY_LINE" ]]; then
  print -u2 "错误: 必须提供主用代理串（<代理串>、--proxy <代理串> 或 --pool-proxy <代理串>）"
  usage
  exit 1
fi

CALLER_PWD="$PWD"
ROOT_DIR="${0:A:h:h}"
cd "$ROOT_DIR"

if [[ ! -x "dist/claude-guard-darwin-arm64" || ! -d "dist/Claude Guard.app" || ! -f "dist/ClaudeGuard-windows-amd64.exe" ]]; then
  print "==> 未检测到基础构建产物，先执行双端编译..."
  ./scripts/package.sh
fi

if [[ -n "$OUT_DIR" ]]; then
  if [[ "$OUT_DIR" == /* ]]; then
    BUNDLE_DIR="${OUT_DIR:a}"
  else
    BUNDLE_DIR="${CALLER_PWD}/${OUT_DIR}"
    BUNDLE_DIR="${BUNDLE_DIR:a}"
  fi
else
  BUNDLE_DIR="$ROOT_DIR/dist/bundle"
fi
STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/cg-bundle.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT

PRESET_JSON="$STAGE_DIR/preset.json"
GEN_PRESET_ARGS=(
  --proxy "$PROXY_LINE"
  --label "$LABEL"
  --dial "$DIAL_MODE"
  --tz "$TZ_MODE"
  --out "$PRESET_JSON"
)
if [[ -n "$BACKUP_PROXY" ]]; then
  GEN_PRESET_ARGS+=(--backup-proxy "$BACKUP_PROXY")
fi
if [[ -n "$EXPIRES_AT" ]]; then
  GEN_PRESET_ARGS+=(--expires "$EXPIRES_AT")
fi
if [[ -n "$SUB_URL" ]]; then
  GEN_PRESET_ARGS+=(--sub-url "$SUB_URL")
fi
for p in "${POOL_PROXIES[@]}"; do
  GEN_PRESET_ARGS+=(--pool-proxy "$p")
done
if [[ -n "$UPDATE_URL" ]]; then
  GEN_PRESET_ARGS+=(--update-url "$UPDATE_URL")
fi
if [[ -n "$UPDATE_PUBKEY" ]]; then
  GEN_PRESET_ARGS+=(--update-pubkey "$UPDATE_PUBKEY")
fi

CLAUDE_GUARD_SKIP_RC=1 ./dist/claude-guard-darwin-arm64 gen-preset "${GEN_PRESET_ARGS[@]}"

mkdir -p "$BUNDLE_DIR"
MAC_STAGE="$STAGE_DIR/macos"
mkdir -p "$MAC_STAGE"

print "==> [1/3] 生成预置专属 IP 的 macOS 通用压缩包 (ClaudeGuard-macOS-Universal.zip)..."
cp -R "dist/Claude Guard.app" "$MAC_STAGE/Claude Guard.app"
cp "$PRESET_JSON" "$MAC_STAGE/Claude Guard.app/Contents/Resources/preset.json"
chmod 644 "$MAC_STAGE/Claude Guard.app/Contents/Resources/preset.json"
if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  /usr/bin/codesign --force --deep --options runtime --timestamp -s "$CODESIGN_IDENTITY" "$MAC_STAGE/Claude Guard.app"
else
  /usr/bin/codesign --force --deep -s - "$MAC_STAGE/Claude Guard.app"
fi
rm -f "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.zip"
(cd "$MAC_STAGE" && /usr/bin/ditto -c -k --keepParent "Claude Guard.app" "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.zip")

print "==> [2/3] 生成预置专属 IP 的 macOS 拖拽镜像 (ClaudeGuard-macOS-Universal.dmg)..."
ln -s /Applications "$MAC_STAGE/Applications"
rm -f "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.dmg"
/usr/bin/hdiutil create -volname "Claude Guard" -srcfolder "$MAC_STAGE" -ov -format UDZO "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.dmg" >/dev/null
if [[ -n "${CODESIGN_IDENTITY:-}" ]]; then
  /usr/bin/codesign --force --timestamp -s "$CODESIGN_IDENTITY" "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.dmg"
fi

print "==> [3/3] 生成单文件内嵌专属 IP 的 Windows 64位版 (ClaudeGuard-Windows-x64.zip)..."
WIN_EXE="$STAGE_DIR/ClaudeGuard.exe"
cp "dist/ClaudeGuard-windows-amd64.exe" "$WIN_EXE"
{
  printf '\n__CG_PRESET_START__'
  cat "$PRESET_JSON"
  printf '__CG_PRESET_END__'
} >> "$WIN_EXE"
rm -f "$BUNDLE_DIR/ClaudeGuard-Windows-x64.zip"
(cd "$STAGE_DIR" && /usr/bin/zip -q -j "$BUNDLE_DIR/ClaudeGuard-Windows-x64.zip" "ClaudeGuard.exe")

print "==> 专属 IP 分发包打包完成（打开即自动开启保护并接入预置节点）："
ls -lh \
  "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.dmg" \
  "$BUNDLE_DIR/ClaudeGuard-macOS-Universal.zip" \
  "$BUNDLE_DIR/ClaudeGuard-Windows-x64.zip"

GEN_TOKEN_ARGS=(
  --proxy "$PROXY_LINE"
  --label "$LABEL"
)
if [[ -n "$BACKUP_PROXY" ]]; then
  GEN_TOKEN_ARGS+=(--backup-proxy "$BACKUP_PROXY")
fi
if [[ -n "$EXPIRES_AT" ]]; then
  GEN_TOKEN_ARGS+=(--expires "$EXPIRES_AT")
fi
if [[ -n "$SUB_URL" ]]; then
  GEN_TOKEN_ARGS+=(--sub-url "$SUB_URL")
fi
for p in "${POOL_PROXIES[@]}"; do
  GEN_TOKEN_ARGS+=(--pool-proxy "$p")
done

ACTIVATION_TOKEN=""
if [[ "$DIAL_MODE" != "auto" ]]; then
  ACTIVATION_TOKEN="$(CLAUDE_GUARD_SKIP_RC=1 ./dist/claude-guard-darwin-arm64 gen-token "${GEN_TOKEN_ARGS[@]}" --dial "$DIAL_MODE" 2>/dev/null || true)"
fi
if [[ "$ACTIVATION_TOKEN" != cg1://* ]]; then
  ACTIVATION_TOKEN="$(CLAUDE_GUARD_SKIP_RC=1 ./dist/claude-guard-darwin-arm64 gen-token "${GEN_TOKEN_ARGS[@]}" 2>/dev/null || true)"
fi
if [[ "$ACTIVATION_TOKEN" == cg1://* ]]; then
  print ""
  print "==> 配套加密激活码 / 续费码（可单独发送供一键导入续期）："
  print "$ACTIVATION_TOKEN"
fi
