#!/usr/bin/env bash
# scripts/check-bench.sh —— WAF / 字段扫描基准门禁（N6）。
#
# 跑根包 ^BenchmarkWAF 基准，与 docs/spec/bench-baseline.txt 的基线比：
#   - ns/op 先用同进程的独立标尺 BenchmarkWAFCalib 归一化（消除机器主频差异），
#     归一化后比基线上涨 >10% 报红；
#   - allocs/op 只展示不判定：-benchmem 的采样对短基准本身有 ±1 波动；
#   - 首轮超阈值时自动复测一轮、合并两轮样本取中位数再判定：真退化仍会红，
#     偶发噪声邻居/GC 抖动不会误红（check.sh 因此可默认挂这一步）。
#
# 用法：
#   bash scripts/check-bench.sh            # 判定（默认 -cpu=1 -benchtime=500ms -count=5）
#   bash scripts/check-bench.sh --write    # 重新采集并覆盖基线（确认是预期变化后再提交）
# 环境变量：BENCH_COUNT（默认 5）、BENCH_TIME（默认 500ms）、BENCH_TOL（默认 10，百分比）
# 退出码：0 通过；1 有退化或基线不齐；2 运行/环境错误。

set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GO="${GO:-go}"
if [ -x /opt/go/bin/go ]; then GO=/opt/go/bin/go; fi

BASELINE="docs/spec/bench-baseline.txt"
COUNT="${BENCH_COUNT:-5}"
BTIME="${BENCH_TIME:-500ms}"
TOL="${BENCH_TOL:-10}"
MODE="check"
case "${1:-}" in
  "") ;;
  --write) MODE="write" ;;
  *) echo "usage: $0 [--write]" >&2; exit 2 ;;
esac

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

run_samples() { # $1 = 输出文件
  CGO_ENABLED=0 "$GO" test -cpu=1 -run '^$' -bench '^BenchmarkWAF' -benchmem \
    -benchtime="$BTIME" -count="$COUNT" . >"$1" 2>&1
}

if ! run_samples "$tmpdir/run1.log"; then
  echo "FAIL go test 基准运行失败："
  tail -15 "$tmpdir/run1.log"
  exit 2
fi

# 解析 / 归一化 / 比对全部交给内嵌 Python（仅标准库）。
# 用法：compare <baseline> <tol> <samples-log>...
compare() {
  python3 - "$@" <<'PY'
import re
import statistics
import sys
from pathlib import Path

baseline_path, tol = Path(sys.argv[1]), float(sys.argv[2])
sample_logs = [Path(p) for p in sys.argv[3:]]

LINE = re.compile(r"^(Benchmark\w+?)(?:-\d+)?\s+\d+\s+([0-9.]+)\s+ns/op(?:\s+\d+\s+B/op\s+(\d+)\s+allocs/op)?")


def parse(paths):
    ns, allocs = {}, {}
    for p in paths:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            m = LINE.match(line.strip())
            if not m:
                continue
            name, t, a = m.group(1), float(m.group(2)), m.group(3)
            ns.setdefault(name, []).append(t)
            if a is not None:
                allocs.setdefault(name, []).append(int(a))
    return ({k: statistics.median(v) for k, v in ns.items()},
            {k: statistics.median(v) for k, v in allocs.items()})


base = {}
for line in baseline_path.read_text(encoding="utf-8").splitlines():
    line = line.strip()
    if not line or line.startswith("#"):
        continue
    parts = line.split()
    if len(parts) >= 2:
        try:
            base[parts[0]] = float(parts[1])
        except ValueError:
            pass

if "BenchmarkWAFCalib" not in base:
    print("FAIL 基线缺少标尺 BenchmarkWAFCalib")
    sys.exit(2)

med, med_a = parse(sample_logs)
calib_now = med.get("BenchmarkWAFCalib")
if not calib_now:
    print("FAIL 本次没有产出标尺 BenchmarkWAFCalib")
    sys.exit(2)
scale = base["BenchmarkWAFCalib"] / calib_now

targets = sorted(n for n in base if n != "BenchmarkWAFCalib")
missing = [n for n in targets if n not in med]
stale = sorted(n for n in med if n != "BenchmarkWAFCalib" and n not in base)
bad = []
for n in targets:
    if n in missing:
        print(f"FAIL 基线里的 {n} 本次没有产出（改名/删除基准要同步更新基线）")
        continue
    norm = med[n] * scale
    pct = (norm / base[n] - 1.0) * 100.0
    status = "PASS" if pct <= tol else "FAIL"
    alloc_now = int(med_a.get(n, 0))
    print(f"{status} {n:<28} {norm:>10.0f} ns/op（基线 {base[n]:.0f}，{pct:+.1f}%）  allocs={alloc_now}")
    if status == "FAIL":
        bad.append(n)
for n in stale:
    print(f"FAIL 基线过期：{n} 已不在本次基准输出中")
if missing or stale:
    sys.exit(2)
sys.exit(1 if bad else 0)
PY
}

if [ "$MODE" = "write" ]; then
  python3 - "$tmpdir/run1.log" "$BASELINE" "$COUNT" "$BTIME" <<'PY'
import re
import statistics
import sys
from pathlib import Path

log_path, baseline_path, count, btime = Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], sys.argv[4]
LINE = re.compile(r"^(Benchmark\w+?)(?:-\d+)?\s+\d+\s+([0-9.]+)\s+ns/op(?:\s+\d+\s+B/op\s+(\d+)\s+allocs/op)?")

ns, allocs = {}, {}
for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
    m = LINE.match(line.strip())
    if not m:
        continue
    name, t, a = m.group(1), float(m.group(2)), m.group(3)
    ns.setdefault(name, []).append(t)
    if a is not None:
        allocs.setdefault(name, []).append(int(a))
med = {k: statistics.median(v) for k, v in ns.items()}
med_a = {k: statistics.median(v) for k, v in allocs.items()}
if "BenchmarkWAFCalib" not in med:
    print("FAIL 没有产出标尺 BenchmarkWAFCalib，无法写基线")
    sys.exit(2)

order = ["BenchmarkWAFCalib", "BenchmarkWAFScanBodyStrict", "BenchmarkWAFScanBodyChat",
         "BenchmarkWAFScanJSONFields", "BenchmarkWAFScanFormFields", "BenchmarkWAFCheckURL"]
names = [n for n in order if n in med] + sorted(n for n in med if n not in order)
lines = [
    "# scripts/check-bench.sh 的基准（WAF / 字段扫描，N6）。",
    f"# 采集：CGO_ENABLED=0 go test -cpu=1 -run '^$' -bench '^BenchmarkWAF' -benchmem -benchtime={btime} -count={count} .",
    "# 格式：<benchmark> <ns/op 中位数> <allocs/op 中位数>",
    "# 判定：ns/op 先按 BenchmarkWAFCalib 归一化再比，上涨 >10% 报红；allocs/op 只展示。",
    "# 重新采集：bash scripts/check-bench.sh --write（确认是预期变化后才能提基线）。",
]
for n in names:
    lines.append(f"{n} {med[n]:.0f} {int(med_a.get(n, 0))}")
baseline_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
print(f"written {baseline_path}")
for n in names:
    print(f"  {n:<30} {med[n]:>10.0f} ns/op  {int(med_a.get(n, 0)):>4} allocs/op")
PY
  exit $?
fi

if [ ! -f "$BASELINE" ]; then
  echo "FAIL 缺少基线 $BASELINE；先运行 bash scripts/check-bench.sh --write"
  exit 2
fi

first_out="$tmpdir/first.txt"
compare "$BASELINE" "$TOL" "$tmpdir/run1.log" >"$first_out"
st=$?
if [ "$st" -eq 0 ] || [ "$st" -eq 2 ]; then
  cat "$first_out"
  exit "$st"
fi

echo "  NOTE  首轮有基准超阈值，自动复测一轮并合并两轮样本取中位数再判定"
if ! run_samples "$tmpdir/run2.log"; then
  echo "FAIL 复测运行失败："
  tail -15 "$tmpdir/run2.log"
  exit 2
fi
compare "$BASELINE" "$TOL" "$tmpdir/run1.log" "$tmpdir/run2.log"
exit $?