#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""配置写入点必须发布快照（v5.5.77，ADR-0013 A 案门禁）。

问题：cfg 是值变量，几十处原地写入。引入 state.Store 之后，
"改了 cfg 但没发布快照"是静默 bug——读方拿到旧配置，表现为"改了不生效"，
既不报错也不写日志。

规则：根包（非测试）里任何顶层函数，只要函数体里写了 `cfg.<字段> = ...`
或 `cfg = ...`，必须满足其一：
  1. 函数体内出现 publishCfg()；
  2. 函数体内出现 saveConfig() / saveConfigChecked()（它们内部发布）；
  3. 函数在白名单（构建期，或经由 loadConfig 的 defer 发布）。

实现用 gofmt 后的顶层结构做行扫描：函数以列 0 的 `func ` 开始、列 0 的 `}` 结束。
函数签名里带名为 cfg 的参数（局部变量）时跳过，避免误判。
"""
import os
import re
import sys

# 仓库根目录：按脚本位置解析，避免"从别的目录调用 → 扫到 0 个文件 → 0 违规 PASS"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 构建期函数：只从 loadConfig 调用，发布由 loadConfig 出口的 defer publishCfg 统一完成。
# 白名单不是豁免权——脚本会核对它们的调用点只在 config.go 里，见 check_whitelist_scope()。
WHITELIST = {
    "loadConfig", "saveConfig", "saveConfigChecked", "revertConfig",
    "publishCfg", "publishCfgLocked",
    "validateAndCorrectConfig", "resolvePaths",
    "applyModulesFromConfig", "applyTenantsFromLoad",
    "enforceDefaultKeyChannel", "wlValidateOnLoad",
}
PUBLISHERS = ("publishCfg(", "publishCfgLocked(", "saveConfig(", "saveConfigChecked(")

FUNC_RE = re.compile(r"^func (\([^)]*\) )?([A-Za-z0-9_]+)\(")
WRITE_RE = re.compile(r"^\s*cfg(\.[A-Za-z0-9_.\[\]]+)*\s*(=|\+=|-=)\s*[^=]")
# 函数体内声明了局部 cfg（`cfg := ...` / `cfg, err := ...`）时，本函数里的 cfg 不是全局
LOCAL_RE = re.compile(r"^\s*cfg(\s*,\s*[A-Za-z0-9_]+)*\s*:=")


def scan_file(path):
    with open(path, "r", encoding="utf-8") as f:
        lines = f.read().split("\n")
    out = []
    i = 0
    n = len(lines)
    while i < n:
        m = FUNC_RE.match(lines[i])
        if not m:
            i += 1
            continue
        name = m.group(2)
        sig = lines[i]
        j = i
        # 函数体结束：下一个列 0 的 "}"
        while j < n and not (lines[j] == "}"):
            j += 1
        body = lines[i : j + 1]
        text = "\n".join(body)
        # 局部 cfg 参数（sec_headers.go 之类）跳过
        has_param = re.search(r"cfg\s+\*?[A-Za-z]", sig.split("(", 1)[1] if "(" in sig else "")
        local = any(LOCAL_RE.match(l) for l in body)
        writes = [k for k, l in enumerate(body) if WRITE_RE.match(l)]
        if writes and not has_param and not local:
            ok = any(p in text for p in PUBLISHERS)
            if not ok and name not in WHITELIST:
                out.append((path, i + 1 + writes[0], name, body[writes[0]].strip()))
        i = j + 1
    return out


def check_lock_io():
    """locktiers 规则：TierConfig（cfgMu）内不做磁盘 IO——saveConfig 必须在锁外。

    这次真踩到：applyPersona 用 defer cfgMu.Unlock() 包住整个函数，里面调 saveConfig，
    加上 v5.5.79 让 saveConfig 自己取 cfgMu 后直接死锁（go test 超时）。
    """
    bad = []
    for fn in sorted(os.listdir(ROOT)):
        if not fn.endswith(".go") or fn.endswith("_test.go"):
            continue
        with open(os.path.join(ROOT, fn), "r", encoding="utf-8") as f:
            lines = f.read().split(chr(10))
        i, n = 0, len(lines)
        while i < n:
            if not FUNC_RE.match(lines[i]):
                i += 1
                continue
            name = FUNC_RE.match(lines[i]).group(2)
            j = i
            while j < n and lines[j] != "}":
                j += 1
            body = lines[i : j + 1]
            i = j + 1
            text = "\n".join(body)
            if "saveConfig(" not in text:
                continue
            if "defer cfgMu.Unlock()" in text:
                bad.append(f"{fn}:{name} 用 defer 持锁却在锁内 saveConfig")
                continue
            depth = 0
            for k, l in enumerate(body):
                if re.search(r"cfgMu\.Lock\(\)", l):
                    depth += 1
                elif re.search(r"cfgMu\.Unlock\(\)", l):
                    depth -= 1
                elif depth > 0 and "saveConfig(" in l:
                    bad.append(f"{fn}:{name} 在 cfgMu 锁内调用 saveConfig（第 {k + 1} 行）")
                    break
    return bad


def check_whitelist_scope(build_phase):
    """白名单函数若被 config.go 之外的地方调用，就不再受 loadConfig 的 defer 保护。"""
    calls = {}
    for fn in sorted(os.listdir(ROOT)):
        if not fn.endswith(".go") or fn.endswith("_test.go"):
            continue
        with open(os.path.join(ROOT, fn), "r", encoding="utf-8") as f:
            text = f.read()
        for name in build_phase:
            for m in re.finditer(r"\b" + name + r"\s*\(", text):
                # 跳过定义行 func name(
                line_start = text.rfind("\n", 0, m.start()) + 1
                if text[line_start:m.start()].lstrip().startswith("func "):
                    continue
                calls.setdefault(name, set()).add(fn)
    bad = []
    for name, files in sorted(calls.items()):
        outside = sorted(f for f in files if f != "config.go")
        if outside:
            bad.append(f"{name} 被 {', '.join(outside)} 调用（不在 loadConfig 保护下）")
    return bad


def main():
    bad = []
    total = 0
    for fn in sorted(os.listdir(ROOT)):
        if not fn.endswith(".go") or fn.endswith("_test.go"):
            continue
        for item in scan_file(os.path.join(ROOT, fn)):
            bad.append(item)
        total += 1
    for b in check_lock_io():
        bad.append(("./scripts", 0, "lock-io", b))
    scope_bad = check_whitelist_scope(
        ["validateAndCorrectConfig", "resolvePaths", "applyModulesFromConfig",
         "applyTenantsFromLoad", "enforceDefaultKeyChannel", "wlValidateOnLoad"])
    for b in scope_bad:
        bad.append(("./scripts", 0, "whitelist-scope", b))
    if total < 50:
        print(f"cfg-publish 检查：只扫到 {total} 个文件（仓库根目录解析失败？），拒绝给出 PASS")
        return 2
    print(f"cfg-publish 检查：根包 {total} 个文件，违规 {len(bad)} 处")
    for path, line, name, src in bad:
        print(f"  ERROR {path}:{line} func {name}  ({src})")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
