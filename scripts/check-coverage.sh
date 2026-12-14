#!/usr/bin/env bash
# check-coverage.sh —— 安全核心与密码基础包的覆盖率门禁（v5.5.86）
#
# 只给"改错了会直接削弱防护"的包设阈值；不给全仓设一个好看的数字。
# 基线写在 docs/spec/coverage-baseline.txt，实际值低于基线即 FAIL。
# 解析的是 go test 输出里的 `coverage: N% of statements`，不依赖第三方工具。
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO="${GO:-go}"
BASELINE="docs/spec/coverage-baseline.txt"
[ -f "$BASELINE" ] || { echo "FAIL 缺少 $BASELINE"; exit 2; }

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT

pkgs=""
while read -r pkg min; do
  [ -z "${pkg:-}" ] && continue
  case "$pkg" in \#*) continue ;; esac
  pkgs="$pkgs $pkg"
done < "$BASELINE"

# shellcheck disable=SC2086
if ! CGO_ENABLED=0 "$GO" test -count=1 -timeout 600s -cover $pkgs >"$tmp" 2>&1; then
  echo "FAIL 覆盖率测试未通过"
  grep -E "^--- FAIL|^FAIL|panic" "$tmp" | head -10
  exit 1
fi

fail=0
while read -r pkg min; do
  [ -z "${pkg:-}" ] && continue
  case "$pkg" in \#*) continue ;; esac
  got="$(grep -E "^ok[[:space:]]+$pkg[[:space:]]" "$tmp" | grep -oE 'coverage: [0-9.]+%' | head -1 | tr -dc '0-9.')"
  if [ -z "$got" ]; then
    echo "FAIL $pkg 没有覆盖率输出（被缓存或测试未跑？）"
    fail=1
    continue
  fi
  if awk -v g="$got" -v m="$min" 'BEGIN{exit !(g+0 < m+0)}'; then
    echo "FAIL $pkg 覆盖率 ${got}% < 基线 ${min}%"
    fail=1
  else
    echo "PASS $pkg 覆盖率 ${got}%（基线 ${min}%）"
  fi
done < "$BASELINE"

[ "$fail" -eq 0 ] && echo "覆盖率门禁：全部达标"
exit "$fail"
