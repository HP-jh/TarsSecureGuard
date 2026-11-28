#!/usr/bin/env bash
# 热路径基准（#31）。用法: bash scripts/bench.sh [次数，默认3]
# 输出可粘贴进 docs/PERF_BASELINE.md；与基线偏离 > 2x 必须解释，否则视为回归。
set -euo pipefail
cd "$(dirname "$0")/.."
GO="${GO:-go}"
COUNT="${1:-3}"
echo "== TSG bench（count=$COUNT）=="
"$GO" test -run "XXX" \
  -bench "Benchmark(SGClassify|GuardChain|Whitelist)" \
  -benchmem -count "$COUNT" ./ | tee /tmp/tsg_bench.log
echo
echo "== 结果摘要（中位数对比 docs/PERF_BASELINE.md）=="
awk '/^Benchmark/ {name=$1; sub(/-[0-9]+$/,"",name); ns[name]=$3} END {for (n in ns) printf "  %-40s %s ns/op\n", n, ns[n]}' /tmp/tsg_bench.log | sort
