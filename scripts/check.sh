#!/usr/bin/env bash
# scripts/check.sh —— 提交门禁一条命令。
#
# 跑完七项检查：gofmt -s、go vet、零依赖、全量测试、六目标交叉编译、
# 事实表新鲜、规范回归；最后给工作区提示。
# 任何一项 FAIL 立即退出非零，CI 与本地共用同一份执行体。
#
# 用法：bash scripts/check.sh [--fast]
#   --fast 跳过交叉编译（本地迭代用，提交前不要用）

set -uo pipefail

GO="${GO:-go}"
if [ -x /opt/go/bin/go ]; then GO=/opt/go/bin/go; fi
GOFMT="$(dirname "$GO")/gofmt"
if [ ! -x "$GOFMT" ]; then GOFMT=gofmt; fi

FAST=0
[ "${1:-}" = "--fast" ] && FAST=1

failed=0
ok()   { printf '  \033[32mPASS\033[0m  %s\n' "$1"; }
bad()  { printf '  \033[31mFAIL\033[0m  %s\n' "$1"; failed=1; }

echo "== TSG check =="

# 1) 格式
if [ -z "$("$GOFMT" -s -l . 2>/dev/null)" ]; then ok "gofmt -s"; else bad "gofmt -s（上面列出的文件需要格式化）"; fi

# 2) 静态检查
if "$GO" vet ./... >/tmp/tsg_vet.log 2>&1; then ok "go vet ./..."; else bad "go vet ./..."; cat /tmp/tsg_vet.log | head -20; fi

# 3) 零依赖守门
if [ ! -s go.sum ]; then ok "go.sum 为空（零第三方依赖）"; else bad "go.sum 非空，依赖红线被破"; fi

# 4) 全量测试
if "$GO" test -count=1 ./... >/tmp/tsg_test.log 2>&1; then
  ok "go test ./...（含 pkg/ 子包）"
else
  bad "go test"; grep -E "^--- FAIL|^FAIL" /tmp/tsg_test.log | head -10
fi

# 5) 交叉编译（六目标）
if [ "$FAST" -eq 1 ]; then
  echo "  SKIP  交叉编译（--fast）"
else
  cross_fail=""
  for t in "linux amd64" "linux arm64" "windows amd64" "darwin amd64" "darwin arm64" "android arm64"; do
    set -- $t
    if ! out=$(GOOS=$1 GOARCH=$2 CGO_ENABLED=0 "$GO" build ./... 2>&1); then
      cross_fail="$cross_fail $1/$2"
      echo "$out" | head -3
    fi
  done
  if [ -z "$cross_fail" ]; then ok "六目标交叉编译"; else bad "交叉编译:$cross_fail"; fi
fi

# 6) 规范门禁：事实表必须与工作树一致，债务计数只减不增
if bash scripts/spec-facts.sh --print >/tmp/tsg_facts.md 2>/tmp/tsg_facts.err && \
   diff -q /tmp/tsg_facts.md docs/spec/_facts.md >/dev/null 2>&1; then
  ok "docs/spec/_facts.md 与工作树一致"
else
  bad "事实表过期：先跑 bash scripts/spec-facts.sh 并提交"
  head -5 /tmp/tsg_facts.err 2>/dev/null
fi
if python3 scripts/spec-check.py --baseline scripts/spec-baseline.txt >/tmp/tsg_spec.log 2>&1; then
  ok "spec-check 无回归"
else
  bad "spec-check 超基线"
  grep -E 'FAIL' /tmp/tsg_spec.log | head -8
fi

# 7) 工作区干净（防止漏提交）
if [ -n "$(git status --porcelain 2>/dev/null | grep -v 'state/tier1-cache.json')" ]; then
  printf '  \033[33mNOTE\033[0m  工作区有未提交改动\n'
else
  ok "工作区干净"
fi

echo "== 结果 =="
if [ "$failed" -eq 0 ]; then echo "ALL PASS"; exit 0; else echo "HAS FAILURE"; exit 1; fi
