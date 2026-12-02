#!/usr/bin/env bash
# 为构建产物生成 Ed25519 数字签名更新清单 (dist/latest.json)，用于发布至 S3 / Cloudflare R2 / OSS / Nginx 静态源。
#
# 用法示例：
#   ./scripts/sign-release.sh \
#     --version 1.4.0 \
#     --base-url "https://updates.claude-guard.example/releases/v1.4.0" \
#     [--privkey "$CLAUDE_GUARD_UPDATE_PRIVKEY"] \
#     [--pubkey "$CLAUDE_GUARD_UPDATE_PUBKEY"] \
#     [--dist dist] \
#     [--notes "修复问题并优化体验"] \
#     [--out dist/latest.json]
#
# 私钥优先从环境变量 CLAUDE_GUARD_UPDATE_PRIVKEY 读取（不会出现在进程列表里）。给出 --pubkey
# （应用内置的公钥）时，私钥与之不匹配会直接报错，避免发出所有已安装应用都会拒绝的更新。
# 发布流程见 docs/UPDATES.md；正式发版由 GitHub Actions 自动签名，一般不需要手动运行本脚本。

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
用法: ./scripts/sign-release.sh --version <版本号> --base-url <HTTPS基础URL> [--privkey <Ed25519私钥>] [--pubkey <应用内置公钥>] [--dist <目录>] [--notes <更新说明>] [--out <输出路径>]
示例: ./scripts/sign-release.sh --version 1.4.0 --base-url "https://updates.isp.example/releases/v1.4.0" --privkey "$CLAUDE_GUARD_UPDATE_PRIVKEY" --dist dist --notes "v1.4.0 正式版"
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

need_val() {
  if [[ $# -lt 2 || -z "${2:-}" ]]; then
    echo "错误: 参数 $1 缺少取值" >&2
    exit 1
  fi
}

VERSION="${VERSION:-}"
BASE_URL="${CLAUDE_GUARD_UPDATE_BASE_URL:-}"
PRIVKEY="${CLAUDE_GUARD_UPDATE_PRIVKEY:-}"
PUBKEY="${CLAUDE_GUARD_UPDATE_PUBKEY:-}"
DIST_DIR="dist"
NOTES=""
OUT_FILE=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      need_val "$1" "${2:-}"
      VERSION="$2"
      shift 2
      ;;
    --base-url)
      need_val "$1" "${2:-}"
      BASE_URL="$2"
      shift 2
      ;;
    --privkey)
      need_val "$1" "${2:-}"
      PRIVKEY="$2"
      shift 2
      ;;
    --pubkey)
      need_val "$1" "${2:-}"
      PUBKEY="$2"
      shift 2
      ;;
    --dist)
      need_val "$1" "${2:-}"
      DIST_DIR="$2"
      shift 2
      ;;
    --notes)
      NOTES="${2:-}"
      if [[ $# -lt 2 ]]; then
        echo "错误: 参数 --notes 缺少取值" >&2
        exit 1
      fi
      shift 2
      ;;
    --out)
      need_val "$1" "${2:-}"
      OUT_FILE="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "错误: 未知参数 $1" >&2
      usage
      exit 1
      ;;
  esac
done

VERSION="${VERSION#v}"
if [[ -z "$VERSION" ]]; then
  echo "错误: 必须指定 --version <版本号>（如 1.4.0）" >&2
  usage
  exit 1
fi
if [[ -z "$BASE_URL" ]]; then
  echo "错误: 必须指定 --base-url <HTTPS基础URL>" >&2
  usage
  exit 1
fi
if [[ -z "$PRIVKEY" ]]; then
  echo "错误: 必须通过 --privkey 或环境变量 CLAUDE_GUARD_UPDATE_PRIVKEY 提供 Ed25519 私钥" >&2
  usage
  exit 1
fi

CALLER_PWD="$(pwd)"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ "$DIST_DIR" != /* ]]; then
  DIST_DIR="$CALLER_PWD/$DIST_DIR"
fi
if [[ ! -d "$DIST_DIR" ]]; then
  echo "错误: 构建产物目录不存在: $DIST_DIR" >&2
  exit 1
fi

if [[ -z "$OUT_FILE" ]]; then
  OUT_FILE="$DIST_DIR/latest.json"
elif [[ "$OUT_FILE" != /* ]]; then
  OUT_FILE="$CALLER_PWD/$OUT_FILE"
fi

cd "$ROOT_DIR"

CMD_ARGS=(
  --version "$VERSION"
  --dist "$DIST_DIR"
  --base-url "$BASE_URL"
  --out "$OUT_FILE"
)
if [[ -n "$NOTES" ]]; then
  CMD_ARGS+=(--notes "$NOTES")
fi

CLAUDE_GUARD_UPDATE_PRIVKEY="$PRIVKEY" CLAUDE_GUARD_UPDATE_PUBKEY="$PUBKEY" \
  go run ./cmd/sign-release "${CMD_ARGS[@]}"

echo "==> 已生成签名更新清单: $OUT_FILE"
