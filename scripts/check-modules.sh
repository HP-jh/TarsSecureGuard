#!/usr/bin/env bash
# scripts/check-modules.sh —— 模块独立编译门禁
#
# 契约（v5.5.83 起）：
#   1. 每个 internal/* 与 pkg/* 包都必须能单独 `go build`（不靠根包顺手带过）；
#   2. 每个包都必须能单独编译测试（`go test -c`），不能只在整包测试时才成立；
#   3. pkg/* 依赖 internal/* 必须命中白名单，防止公开包被内部实现绑死；
#   4. 九个“重要模块”必须存在且可编，防止重构时把包搬走却忘了更新契约。
#
# 用法：bash scripts/check-modules.sh
# 退出码：0 全过；1 有失败（逐条打印）。

set -uo pipefail

GO="${GO:-go}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

failed=0
ok()  { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
bad() { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; failed=1; }

MODULES="$(go list ./internal/... ./pkg/... 2>/dev/null)"
if [ -z "$MODULES" ]; then
  bad "go list ./internal/... ./pkg/... 没有返回任何包"
  exit 1
fi

n=0
for m in $MODULES; do
  short="${m#github.com/HP-jh/TarsSecureGuard/}"
  if ! out="$("$GO" build "$m" 2>&1)"; then
    bad "build $short"
    echo "$out" | head -4 | sed 's/^/        /'
    continue
  fi
  if ! out="$("$GO" test -c -o /dev/null "$m" 2>&1)"; then
    bad "test-build $short"
    echo "$out" | head -4 | sed 's/^/        /'
    continue
  fi
  n=$((n + 1))
done
[ "$n" -gt 0 ] && ok "$n 个模块可独立编译（build + 测试编译）"

# pkg -> internal 依赖白名单。新增依赖必须同时改这里和 docs/BUILD.md。
check_pkg_deps() {
  local pkg="$1" allow="$2" deps d
  [ -d "pkg/$pkg" ] || return 0
  deps="$("$GO" list -deps "./pkg/$pkg" 2>/dev/null | grep "TarsSecureGuard/internal/" | sed 's|.*/internal/||' | sort -u)"
  for d in $deps; do
    if ! printf '%s\n' $allow | grep -qx "$d"; then
      bad "pkg/$pkg 依赖 internal/$d（不在白名单）"
    fi
  done
}
check_pkg_deps mcp "platform sandbox"
check_pkg_deps obsidian "kernel"
check_pkg_deps voicecorrection "kernel"
check_pkg_deps data ""
check_pkg_deps install ""
check_pkg_deps interop ""
check_pkg_deps kb ""
check_pkg_deps update ""
ok "pkg → internal 依赖边界"

# 重要模块：名字写死，缺一个就算失败。
REQUIRED="
internal/defense
internal/policy
internal/secret
internal/sandbox
internal/state
internal/kernel
internal/guard
internal/injection
internal/core/audit
"
missing=0
for m in $REQUIRED; do
  if ! go list "./$m" >/dev/null 2>&1; then
    bad "重要模块缺失：$m"
    missing=1
  fi
done
[ "$missing" -eq 0 ] && ok "重要模块清单齐全（9 个）"

if [ "$failed" -ne 0 ]; then
  echo "== 结果 =="
  echo "HAS FAILURE"
  exit 1
fi
echo "== 结果 =="
echo "ALL PASS"
