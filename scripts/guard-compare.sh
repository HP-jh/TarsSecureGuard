#!/usr/bin/env bash
# scripts/guard-compare.sh —— R1 影子对拍：Rust 守卫内核 vs Go 判定。
#
# 做三件事：
#   1. cargo 构建 guard/tsg-guardd（release）；
#   2. 起一个 UDS sidecar（临时 socket，退出即清理）；
#   3. 跑 TestRustGuardParity：236 条样本比判定、比延迟，再单独测长文本。
#
# 这条链路不参与 go test ./...：没有 Rust 工具链的环境不应该因此变红。
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
SOCK="${TSG_GUARD_SOCK:-/tmp/tsg-guardd-$$.sock}"
BIN="$ROOT/guard/tsg-guardd/target/release/tsg-guardd"

echo '== 构建 Rust 守卫 sidecar =='
"$CARGO" build --release --manifest-path "$ROOT/guard/tsg-guardd/Cargo.toml" || exit 1

"$BIN" "$SOCK" & PID=$!
cleanup() { kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; rm -f "$SOCK"; }
trap cleanup EXIT
for _ in $(seq 1 20); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo 'sidecar 未能监听'; exit 1; }

echo '== 影子对拍 =='
cd "$ROOT" && TSG_GUARD_SOCK="$SOCK" go test -run TestRustGuardParity -count=1 -v . | \
  grep -E '口径差异|样本|p50|长文本|PASS|FAIL'
