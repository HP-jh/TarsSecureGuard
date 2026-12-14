#!/usr/bin/env python3
"""spec-check.py —— 把“规范”变成可机检的门禁。

默认只报告；--fail-over RULE=N 或 --baseline FILE 时，任一指标超过阈值即退出 1。
数字全部来自 scripts/spec_lib.py，与 docs/spec/_facts.md 同源。
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import spec_lib  # noqa: E402

# rule id, 人话, 取值函数
RULES = [
    ("FILE-800", "超过 800 行的 Go 文件数", lambda f: len(f["long_files"])),
    ("HTTP-ERROR", "http.Error 调用数（应为 0 或只减不增）", lambda f: f["http_error"]),
    ("ERR-WRAP", "fmt.Errorf 未用 %w 包装数", lambda f: max(0, f["fmt_error"] - f["fmt_error_wrap"])),
    ("ENV-OS", "生产代码 os.Environ() 调用数（必须 0）", lambda f: f["os_environ"]),
    ("FMT-PRINT", "生产代码 fmt.Print* 调用数", lambda f: f["fmt_print"]),
    ("CTX-BG", "context.Background() 调用数", lambda f: f["ctx_background"]),
    ("ROLE-NAME", "锦衣卫/工部尚书等角色隐喻出现次数", lambda f: f["role_names"]),
    ("TEST-VM", "TestV/TestM 命名测试数", lambda f: f["test_vm"]),
]


def read_baseline(path: Path) -> dict[str, int]:
    out = {}
    if not path.is_file():
        return out
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        k, _, v = line.partition("=")
        try:
            out[k.strip()] = int(v.strip())
        except ValueError:
            pass
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--baseline", default="")
    ap.add_argument("--fail-over", action="append", default=[], metavar="RULE=N")
    args = ap.parse_args()

    facts = spec_lib.collect(Path(args.root))
    thresholds = read_baseline(Path(args.baseline)) if args.baseline else {}
    for item in args.fail_over:
        k, _, v = item.partition("=")
        try:
            thresholds[k.strip()] = int(v)
        except ValueError:
            print(f"bad --fail-over: {item}", file=sys.stderr)
            return 2

    failed = 0
    rows = []
    for rid, desc, fn in RULES:
        n = fn(facts)
        limit = thresholds.get(rid)
        status = "OK"
        if limit is not None and n > limit:
            status = f"FAIL(>{limit})"
            failed += 1
        rows.append((rid, desc, n, "" if limit is None else str(limit), status))

    if args.json:
        import json
        print(json.dumps({
            "facts": facts,
            "rows": [
                {"rule": r, "desc": d, "value": n, "limit": l, "status": s}
                for r, d, n, l, s in rows
            ],
            "failed": failed,
        }, ensure_ascii=False, indent=2))
    else:
        print("== spec-check ==")
        for rid, desc, n, limit, status in rows:
            print(f"  {status:12s} {rid:12s} {n:>6}  (limit {limit or '-'})  {desc}")
        if failed:
            print(f"== {failed} rule(s) exceeded ==")
        else:
            print("== no regression ==")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
