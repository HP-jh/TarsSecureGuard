#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""根包"读 cfg 是否持锁"的现状台账（v5.5.78，ADR-0013 A 案）。

背景：cfg 是值变量，写侧现在有 publishCfg 门禁兜住；读侧分三种情况：
  1. 已持 cfgMu（RLock/Lock）或 withConfigSnapshot：一致，安全；
  2. 构建期（loadConfig 及其调用链、init）：单线程，安全；
  3. 其余：无锁读，热重载那一刻可能读到跨版本混搭 —— 这是要迁移到
     cfgSnapshot() 的目标清单。

用法：
  --write   重新生成 docs/CFG_READ_AUDIT.md 与 scripts/cfg_read_baseline.txt
  --check   与基线比对，新增"无锁读"函数即失败（防止边清边加）
  无参数    只打印摘要
"""
import os
import re
import sys

ROOT = "."
DOC = "docs/CFG_READ_AUDIT.md"
BASELINE = "scripts/cfg_read_baseline.txt"

FUNC_RE = re.compile(r"^func (\([^)]*\) )?([A-Za-z0-9_]+)\(")
# 排除 d.cfg. / dyna.cfg. / resp.cfg. 这类"自己的配置副本"字段访问
READ_RE = re.compile(r"(?<![.\w])cfg\.[A-Za-z0-9_]")
LOCAL_RE = re.compile(r"^\s*cfg(\s*,\s*[A-Za-z0-9_]+)*\s*:=")
LOCK_RE = re.compile(r"\bcfgMu\.(R?Lock)\(")

# 构建期：只从 loadConfig 调用链进入，单线程执行（依据见 ADR-0013 与 INDEX）
BOOT = {
    "loadConfig", "validateAndCorrectConfig", "resolvePaths",
    "applyModulesFromConfig", "applyTenantsFromLoad",
    "enforceDefaultKeyChannel", "wlValidateOnLoad",
    "saveConfig", "saveConfigChecked", "revertConfig",
    "publishCfg", "publishCfgLocked", "init", "main",
}


def scan():
    rows = []
    for fn in sorted(os.listdir(ROOT)):
        if not fn.endswith(".go") or fn.endswith("_test.go"):
            continue
        with open(os.path.join(ROOT, fn), "r", encoding="utf-8") as f:
            lines = f.read().split("\n")
        i, n = 0, len(lines)
        while i < n:
            m = FUNC_RE.match(lines[i])
            if not m:
                i += 1
                continue
            name = m.group(2)
            sig = lines[i]
            j = i
            while j < n and lines[j] != "}":
                j += 1
            body = lines[i : j + 1]
            i = j + 1
            if any(LOCAL_RE.match(l) for l in body):
                continue
            # 形参名叫 cfg 的（如 sgCachePut(fp, v, reason, cfg sgConfig)）不是全局 cfg
            params = sig.split("(", 1)[1] if "(" in sig else ""
            if re.search(r"(^|[,(\s])cfg\s+\*?\[?\]?[A-Za-z]", params):
                continue
            reads = [l for l in body if READ_RE.search(l)]
            if not reads:
                continue
            locked = any(LOCK_RE.search(l) or "withConfigSnapshot(" in l for l in body)
            boot = name in BOOT
            rows.append((fn, name, len(reads), locked, boot))
    return rows


def kind(r):
    _, _, _, locked, boot = r
    if boot:
        return "boot"
    if locked:
        return "locked"
    return "unlocked"


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    rows = scan()
    unlocked = [r for r in rows if kind(r) == "unlocked"]
    locked = [r for r in rows if kind(r) == "locked"]
    boot = [r for r in rows if kind(r) == "boot"]

    if mode == "--check":
        if not os.path.exists(BASELINE):
            print(f"缺基线 {BASELINE}，先跑 --write")
            return 1
        with open(BASELINE, "r", encoding="utf-8") as f:
            base = {l.strip() for l in f if l.strip()}
        cur = {f"{r[0]}:{r[1]}" for r in unlocked}
        added = sorted(cur - base)
        removed = sorted(base - cur)
        print(f"cfg-read 检查：无锁读 {len(cur)} 个（基线 {len(base)}），新增 {len(added)}，减少 {len(removed)}")
        for a in added:
            print("  ERROR 新增无锁读 " + a)
        return 1 if added else 0

    print(f"读 cfg 的函数：{len(rows)} 个 | 持锁 {len(locked)} | 构建期 {len(boot)} | 无锁 {len(unlocked)}")
    for r in unlocked:
        print(f"  UNLOCKED {r[0]}:{r[1]} ({r[2]} 处)")

    if mode != "--write":
        return 0

    os.makedirs("docs", exist_ok=True)
    with open(DOC, "w", encoding="utf-8") as f:
        f.write("# 根包读 cfg 的持锁台账（自动生成，勿手改）\n\n")
        f.write("由 `python3 scripts/gen-cfg-read-audit.py --write` 生成；`check.sh` 3.56 步只校验不新增无锁读。\n\n")
        f.write(f"汇总：读 `cfg` 的函数 **{len(rows)}** 个 —— 持锁 **{len(locked)}**、构建期 **{len(boot)}**、**无锁 {len(unlocked)}**。\n\n")
        f.write("## 无锁读（迁移到 cfgSnapshot 的目标）\n\n")
        f.write("| 文件 | 函数 | 读点 |\n| --- | --- | --- |\n")
        for r in sorted(unlocked):
            f.write(f"| `{r[0]}` | `{r[1]}` | {r[2]} |\n")
        f.write("\n## 持锁读（已一致，无需迁移）\n\n")
        f.write("| 文件 | 函数 | 读点 |\n| --- | --- | --- |\n")
        for r in sorted(locked):
            f.write(f"| `{r[0]}` | `{r[1]}` | {r[2]} |\n")
        f.write("\n## 构建期读（单线程，由 loadConfig 出口发布兜住）\n\n")
        for r in sorted(boot):
            f.write(f"- `{r[0]}` `{r[1]}`（{r[2]} 处）\n")
    with open(BASELINE, "w", encoding="utf-8") as f:
        for r in sorted(unlocked):
            f.write(f"{r[0]}:{r[1]}\n")
    print(f"written {DOC} / {BASELINE}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
