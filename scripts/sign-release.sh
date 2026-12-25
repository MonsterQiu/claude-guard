#!/usr/bin/env bash
# 为构建产物生成 Ed25519 数字签名更新清单 (dist/latest.json)，用于发布至 S3 / Cloudflare R2 / OSS / Nginx 静态源。
#
# 用法示例：
#   FURCI_RELEASE_SIGNING_PRIVATE_KEY=... ./scripts/sign-release.sh \
#     --version 1.6.6 \
#     --base-url "https://updates.furci.example/releases/v1.6.6" \
#     [--privkey-env FURCI_RELEASE_SIGNING_PRIVATE_KEY] \
#     [--pubkey "$FURCI_UPDATE_PUBKEY"] \
#     [--dist dist] \
#     [--notes "修复问题并优化体验"] \
#     [--out dist/latest.json]
#
# 私钥默认从环境变量 FURCI_RELEASE_SIGNING_PRIVATE_KEY 或 FURCI_UPDATE_PRIVKEY 读取（不会出现在进程列表里），
# 也可通过 --privkey-env <环境变量名> 指定自定义变量名。给出 --pubkey
# （应用内置的公钥）时，私钥与之不匹配会直接报错，避免发出所有已安装应用都会拒绝的更新。
# 发布流程见 docs/UPDATES.md；正式发版由 GitHub Actions 自动签名，一般不需要手动运行本脚本。

set -euo pipefail

usage() {
  cat >&2 <<'EOF'
用法: ./scripts/sign-release.sh --version <版本号> --base-url <HTTPS基础URL> [--privkey-env <环境变量名>] [--pubkey <应用内置公钥>] [--dist <目录>] [--notes <更新说明>] [--out <输出路径>]
示例: FURCI_RELEASE_SIGNING_PRIVATE_KEY=... ./scripts/sign-release.sh --version 1.6.6 --base-url "https://updates.isp.example/releases/v1.6.6" --dist dist --notes "v1.6.6 正式版"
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
BASE_URL="${FURCI_UPDATE_BASE_URL:-}"
PRIVKEY="${FURCI_UPDATE_PRIVKEY:-${FURCI_RELEASE_SIGNING_PRIVATE_KEY:-}}"
PRIVKEY_ENV=""
PUBKEY="${FURCI_UPDATE_PUBKEY:-}"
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
    --privkey-env)
      need_val "$1" "${2:-}"
      PRIVKEY_ENV="$2"
      shift 2
      ;;
    --privkey)
      need_val "$1" "${2:-}"
      if [[ "$2" != "env" ]]; then
        echo "警告: 不建议通过 --privkey 参数传递私钥（会暴露在进程列表中），请改用 --privkey-env 或环境变量 FURCI_RELEASE_SIGNING_PRIVATE_KEY / FURCI_UPDATE_PRIVKEY" >&2
        PRIVKEY="$2"
      fi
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
if [[ -n "$PRIVKEY_ENV" ]]; then
  if [[ ! "$PRIVKEY_ENV" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
    echo "错误: --privkey-env 的环境变量名无效: $PRIVKEY_ENV" >&2
    exit 1
  fi
  PRIVKEY="${!PRIVKEY_ENV:-}"
  if [[ -z "$PRIVKEY" ]]; then
    echo "错误: 环境变量 $PRIVKEY_ENV 未设置 Ed25519 私钥" >&2
    exit 1
  fi
fi

if [[ -z "$PRIVKEY" ]]; then
  echo "错误: 必须通过环境变量 FURCI_RELEASE_SIGNING_PRIVATE_KEY / FURCI_UPDATE_PRIVKEY 或 --privkey-env 提供 Ed25519 私钥" >&2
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

FURCI_UPDATE_PRIVKEY="$PRIVKEY" \
FURCI_RELEASE_SIGNING_PRIVATE_KEY="$PRIVKEY" \
FURCI_UPDATE_PUBKEY="$PUBKEY" \
  go run ./cmd/sign-release "${CMD_ARGS[@]}"

echo "==> 已生成签名更新清单: $OUT_FILE"
