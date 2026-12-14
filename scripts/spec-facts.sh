#!/usr/bin/env bash
# scripts/spec-facts.sh —— 仓库事实表的唯一生成入口。
#
#   bash scripts/spec-facts.sh          # 写 docs/spec/_facts.md
#   bash scripts/spec-facts.sh --json   # 打印 JSON（给工具/CI 用）
#   bash scripts/spec-facts.sh --print  # 打印 Markdown 到 stdout
#
# 口径在 scripts/spec_lib.py；这个脚本只负责定位解释器和默认输出路径。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/docs/spec/_facts.md"
mkdir -p "$(dirname "$OUT")"

case "${1:-}" in
  --json)
    exec python3 "$ROOT/scripts/spec_lib.py" --json --root "$ROOT"
    ;;
  --print)
    exec python3 "$ROOT/scripts/spec_lib.py" --root "$ROOT"
    ;;
  "")
    python3 "$ROOT/scripts/spec_lib.py" --root "$ROOT" > "$OUT.tmp"
    mv "$OUT.tmp" "$OUT"
    printf 'written %s\n' "$OUT"
    ;;
  *)
    echo "usage: $0 [--json|--print]" >&2
    exit 2
    ;;
esac
