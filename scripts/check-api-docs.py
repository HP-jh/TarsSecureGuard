#!/usr/bin/env python3
"""check-api-docs.py —— 让"接口文档"和"真实路由"互为标尺（v5.5.65）。

问题：docs/API_ROUTES.md 是自动生成的权威清单（172 条），
docs/api-reference.md 是手工叙述。两者从无校验，于是叙述文档里
长期留着早已删除的接口（读者照抄必踩空），而新接口没人补。

本脚本做三件事：
  1. 幽灵路由：文档里写了 `/api/xxx`，但 routes.go 里根本没有 → 直接失败。
     这是最坏的文档缺陷（写了一条不存在的接口），绝不允许存在。
  2. 覆盖缺口：代码里有、文档没提 → 计入 uncovered，与基线比较，
     只许降不许升（防止"新加接口、没人写文档"悄悄滚雪球）。
  3. 生成 docs/API_COVERAGE.md：把 172 条逐条列出来，标"已叙述/未叙述"，
     缺口一眼可见，谁想补直接照表挑。

用法：
  python3 scripts/check-api-docs.py                 # 校验（门禁用）
  python3 scripts/check-api-docs.py --write         # 刷新覆盖表 + 基线
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUTES_MD = os.path.join(ROOT, "docs", "API_ROUTES.md")
REF_MD = os.path.join(ROOT, "docs", "api-reference.md")
COVER_MD = os.path.join(ROOT, "docs", "API_COVERAGE.md")
BASELINE = os.path.join(ROOT, "docs", "spec", "api-docs-uncovered.baseline")

PATH_RE = re.compile(
    r"(?<![\w>`/])(/api/[A-Za-z0-9_./{}\-]+|/v1beta/[A-Za-z0-9_./{}\-]+"
    r"|/v1(?:/[A-Za-z0-9_./{}\-]+)?|/oauth/[A-Za-z0-9_./{}\-]+"
    r"|/health|/ws/events|/mcp|/metrics)(?![\w])"
)
ROOT_INLINE = "`/`"


def registered_routes():
    """从自动生成的路由索引里读出 (路径, 处理器, 分组)。索引与代码的一致性由 check.sh 另一步保证。"""
    group = ""
    out = []
    for line in open(ROUTES_MD, encoding="utf-8"):
        if line.startswith("## "):
            group = line[3:].strip()
            continue
        m = re.match(r"\|\s*`(/[^`]*)`\s*\|\s*`([^`]*)`\s*\|", line)
        if m:
            out.append((m.group(1), m.group(2), group))
    return out


def documented_paths(text):
    """文档里出现的所有接口路径（行内代码与标题写法都算）。去掉参数与尾部标点后比对。"""
    paths = set()
    for m in PATH_RE.finditer(text):
        p = m.group(1).split("?")[0].rstrip("/").rstrip(".,;:，。")
        if len(p) > 1:
            paths.add(p)
    # 根路径单独认：`/` 太短，放进 PATH_RE 会把正文里所有斜杠都当接口。
    # 约定写成行内代码 `/`（通常出现在 `### GET `/`` 这种标题里），一处即可。
    if ROOT_INLINE in text:
        paths.add("/")
    return paths


def norm(p):
    return p.rstrip("/") or "/"


def compare(reg, doc_paths):
    """(幽灵路由, 未叙述路由)。两边都在归一化后的路径集合上比。"""
    phantom = sorted(p for p in doc_paths if p not in reg)
    uncovered = sorted(p for p in reg if p not in doc_paths)
    return phantom, uncovered


def self_test():
    """门禁自身的测试：喂构造数据，确认它真的抓得到两类问题。"""
    reg = {"/api/a": ("h1", "g"), "/api/b": ("h2", "g")}
    doc = {"/api/a", "/api/ghost"}
    phantom, uncovered = compare(reg, doc)
    if phantom != ["/api/ghost"]:
        print("[FAIL] 自测：幽灵路由漏报（得到 %s）" % phantom)
        return 1
    if uncovered != ["/api/b"]:
        print("[FAIL] 自测：覆盖缺口漏报（得到 %s）" % uncovered)
        return 1
    doc2 = {"/api/a", "/api/b"}
    if compare(reg, doc2) != ([], []):
        print("[FAIL] 自测：全叙述时误报")
        return 1
    # 根路径：只有行内代码 `/` 才算叙述过，正文里的斜杠不算
    got = documented_paths("见 ### GET /api/a 与 `/`，另见 a/b 与 http://x/y")
    if got != {"/", "/api/a"}:
        print("[FAIL] 自测：根路径识别不对（得到 %s）" % sorted(got))
        return 1
    print("[PASS] 自测：幽灵路由与覆盖缺口都能抓到，全叙述时零误报，根路径按 `/` 认")
    return 0


def main(argv):
    if "--self-test" in argv:
        return self_test()

    routes = registered_routes()
    if not routes:
        print("[FAIL] 读不出路由索引，去跑 bash scripts/gen-route-index.py")
        return 1
    reg = {norm(p): (h, g) for p, h, g in routes}

    doc = open(REF_MD, encoding="utf-8").read()
    doc_paths = {norm(p) for p in documented_paths(doc)}

    phantom, uncovered = compare(reg, doc_paths)

    if "--write" in argv:
        os.makedirs(os.path.dirname(BASELINE), exist_ok=True)
        with open(BASELINE, "w", encoding="utf-8") as f:
            f.write("# 未叙述路由数上限（只许降不许升）。改完 api-reference.md 后跑 --write 刷新。\n")
            f.write("%d\n" % len(uncovered))
        lines = [
            "# API 覆盖表（自动生成，请勿手改）",
            "",
            "> 由 `scripts/check-api-docs.py --write` 从 `docs/API_ROUTES.md` 与",
            "> `docs/api-reference.md` 交叉比对生成。补文档请改 `api-reference.md`，",
            "> 再跑一次本命令刷新本表与基线。",
            "",
            "共 %d 条路由（%d 条唯一路径，重复项为多方法注册），已叙述 %d 条，未叙述 **%d** 条。"
            % (len(routes), len(reg), len(reg) - len(uncovered), len(uncovered)),
            "",
        ]
        if uncovered:
            lines += ["## 未叙述（按分组）", "", "| 分组 | 路径 | 处理器 |", "|---|---|---|"]
            for grp in dict.fromkeys(g for _, _, g in routes):
                for p, h, g in routes:
                    if g == grp and norm(p) in set(uncovered):
                        lines.append("| %s | `%s` | `%s` |" % (grp, p, h))
            lines.append("")
        open(COVER_MD, "w", encoding="utf-8").write("\n".join(lines))
        print("[WRITE] 覆盖表已刷新：已叙述 %d / 未叙述 %d（基线写入 %s）"
              % (len(reg) - len(uncovered), len(uncovered), os.path.relpath(BASELINE, ROOT)))

    ok = True
    if phantom:
        ok = False
        print("[FAIL] 幽灵路由：文档写了 %d 条代码里不存在的接口（读者照抄必然失败）" % len(phantom))
        for p in phantom:
            print("  - %s" % p)

    limit = len(uncovered)
    if os.path.exists(BASELINE):
        for line in open(BASELINE, encoding="utf-8"):
            if line.strip().isdigit():
                limit = int(line.strip())
    if len(uncovered) > limit:
        ok = False
        print("[FAIL] 未叙述路由 %d 条，超过基线 %d —— 补文档后再提交（门禁只许降不许升）"
              % (len(uncovered), limit))
        for p in uncovered[:20]:
            print("  - %s" % p)

    if ok:
        print("[PASS] 接口文档：%d 条路由，幽灵 0，未叙述 %d（基线 %d）"
              % (len(reg), len(uncovered), limit))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
