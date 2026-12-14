#!/usr/bin/env python3
"""从 routes.go 生成路由索引，防止"文档里的接口"和"真的注册了的接口"各走各的。

背景（v5.5.63）：routes.go 里有 170+ 条 mux.HandleFunc，docs/api-reference.md 是
手写散文，两者从来没有机制对齐。改一条路由、文档不动，谁也不会发现；
三个月后运维按文档调接口拿到 404，才是第一次发现。

这个脚本只做一件事：把 routes.go 里"真的注册了什么"原样导出成 docs/API_ROUTES.md。
没有手写空间，也就没有漂移空间。

用法：
    python3 scripts/gen-route-index.py          # 重新生成 docs/API_ROUTES.md
    python3 scripts/gen-route-index.py --check  # 只校验，不一致则退出码 1
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROUTES = ROOT / "routes.go"
OUT = ROOT / "docs" / "API_ROUTES.md"

RE_FUNC = re.compile(r"^func (\w+)\(", re.M)
CALL = "mux.HandleFunc("


def _calls(src: str) -> list[tuple[int, str, str]]:
    """扫描 mux.HandleFunc(...) 调用，返回 [(起始偏移, 路径, 处理器表达式)]。

    必须做括号配对扫描，不能用正则一把梭：真实注册里大量形如
    `mux.HandleFunc("/api/x", requireRole(handleX, "admin"))` 的包装调用，
    正则会把这类整条漏掉（v5.5.63 第一次生成时 171 条只捞到 103 条）。
    """
    out: list[tuple[int, str, str]] = []
    start = 0
    while True:
        i = src.find(CALL, start)
        if i < 0:
            return out
        j = i + len(CALL)
        depth = 1
        while j < len(src) and depth:
            if src[j] == "(":
                depth += 1
            elif src[j] == ")":
                depth -= 1
            j += 1
        body = src[i + len(CALL): j - 1].strip()
        # 路径是第一个引号串
        q1 = body.find('"')
        q2 = body.find('"', q1 + 1)
        if q1 < 0 or q2 < 0:
            start = j
            continue
        path = body[q1 + 1:q2]
        handler = body[body.find(",", q2) + 1:].strip()
        handler = " ".join(handler.split())
        out.append((i, path, handler))
        start = j


def collect() -> list[tuple[str, str, str]]:
    """返回 [(分组函数, 路径, 处理器)]，按源码出现顺序。"""
    src = ROUTES.read_text(encoding="utf-8")
    funcs = [(m.start(), m.group(1)) for m in RE_FUNC.finditer(src)]
    out: list[tuple[str, str, str]] = []
    for pos, path, handler in _calls(src):
        owner = "未分组"
        for start, name in funcs:
            if start < pos:
                owner = name
            else:
                break
        out.append((owner, path, handler))
    return out


def render(routes: list[tuple[str, str, str]]) -> str:
    lines = [
        "# 路由索引（自动生成，请勿手改）",
        "",
        "> 本文件由 `scripts/gen-route-index.py` 从 `routes.go` 生成，`scripts/check.sh` 会校验它与代码一致。",
        "> 要改路由：先改 `routes.go`，再跑一次生成脚本。手改本文件会在门禁里直接失败。",
        "",
        f"共 {len(routes)} 条路由，按注册函数分组。方法约束在各处理器内部实现（`kernel.RequireMethod`），",
        "本索引不做方法推断——宁可少写，也不写错。",
        "",
    ]
    groups: dict[str, list[tuple[str, str]]] = {}
    for owner, path, handler in routes:
        groups.setdefault(owner, []).append((path, handler))
    for owner, items in groups.items():
        lines.append(f"## {owner}")
        lines.append("")
        lines.append("| 路径 | 处理器 |")
        lines.append("|---|---|")
        for path, handler in items:
            lines.append(f"| `{path}` | `{handler}` |")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    routes = collect()
    if len(routes) < 50:
        print(f"只抽到 {len(routes)} 条路由，解析规则可能失效", file=sys.stderr)
        return 2
    doc = render(routes)
    if "--check" in sys.argv:
        if not OUT.is_file():
            print(f"缺少 {OUT.relative_to(ROOT)}，请运行 python3 scripts/gen-route-index.py", file=sys.stderr)
            return 1
        old = OUT.read_text(encoding="utf-8")
        if old != doc:
            print("路由索引与 routes.go 不一致：运行 python3 scripts/gen-route-index.py 重新生成", file=sys.stderr)
            return 1
        print(f"路由索引一致（{len(routes)} 条）")
        return 0
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(doc, encoding="utf-8")
    print(f"已写入 {OUT.relative_to(ROOT)}（{len(routes)} 条路由）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
