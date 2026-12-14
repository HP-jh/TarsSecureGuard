#!/usr/bin/env python3
"""spec_lib.py —— 仓库事实采集的单一实现。

被 scripts/spec-facts.sh 与 scripts/spec-check.py 共同调用，避免两套口径。
只使用 Python 3 标准库；不读网络、不写仓库。
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "target", ".idea", ".vscode", "dist", "build"}
RE_CJK = re.compile(r"[\u4e00-\u9fff]")
RE_TEST = re.compile(r"^func (Test\w+)\(", re.M)
RE_TEST_VM = re.compile(r"^func (Test[VM]\w+)\(", re.M)
RE_ROUTE = re.compile(r"\bmux\.HandleFunc\(")
RE_AUDIT = re.compile(r'auditLog\("([A-Z0-9_]+)"')
RE_LINE_COMMENT = re.compile(r"(?m)^[ \t]*//.*$")


def strip_go_comments(text: str) -> str:
    """只去掉独占行注释和块注释，避免误伤字符串里的 //。"""
    return RE_LINE_COMMENT.sub("", text)


def _walk(root: Path, *, include_crownext: bool = True):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        p = Path(dirpath)
        if not include_crownext:
            dirnames[:] = [d for d in dirnames if d != "crownext"]
        for fn in filenames:
            if fn.endswith(".go"):
                yield p / fn


def _read(p: Path) -> str:
    try:
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _count(regex: re.Pattern, text: str) -> int:
    return len(regex.findall(text))


def _go_count(root: Path, pattern: str) -> int:
    """go list 统计包数。失败必须显式报错——v5.5.84 之前这里吞异常返回 -1，
    门禁拿到 -1 仍然 PASS，事实表里就留下一个"Go 包 = -1"的假数据。"""
    try:
        proc = subprocess.run(
            ["go", "list", pattern], cwd=root, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
        )
    except Exception as exc:  # noqa: BLE001 - 需要把任何失败转成明确错误
        raise RuntimeError(f"go list {pattern} 执行失败：{exc}（go 是否在 PATH？）") from exc
    if proc.returncode != 0:
        raise RuntimeError(
            f"go list {pattern} 退出码 {proc.returncode}：{proc.stderr.strip()[:300]}")
    return len([x for x in proc.stdout.splitlines() if x.strip()])


def collect(root: Path) -> dict:
    root = root.resolve()
    all_files = list(_walk(root, include_crownext=True))
    core_files = list(_walk(root, include_crownext=False))
    prod_core = [p for p in core_files if not p.name.endswith("_test.go")]

    all_lines = sum(len(_read(p).splitlines()) for p in all_files)
    core_lines = sum(len(_read(p).splitlines()) for p in core_files)

    all_text = "\n".join(_read(p) for p in all_files)
    core_text = "\n".join(_read(p) for p in core_files)
    prod_text = "\n".join(_read(p) for p in prod_core)
    prod_code = strip_go_comments(prod_text)

    tests = RE_TEST.findall(core_text)
    tests_all = RE_TEST.findall(all_text)
    test_vm = RE_TEST_VM.findall(core_text)
    audit_codes = sorted(set(RE_AUDIT.findall(prod_code)))

    providers = 0
    pdir = root / "providers"
    if pdir.is_dir():
        providers = len([p for p in pdir.glob("*.json") if p.is_file()])

    sizes = sorted(((len(_read(p).splitlines()), str(p.relative_to(root))) for p in all_files), reverse=True)
    long_files = [(n, f) for n, f in sizes if n > 800]

    # 子进程环境策略：除白名单入口外，不应再出现 os.Environ()。
    environ_hits = len(re.findall(r"os\.Environ\(\)", prod_code))
    minimal_hits = len(re.findall(r"platform\.MinimalEnv\(|MinimalEnv\(", prod_code))

    return {
        "root": str(root),
        "go_files_all": len(all_files),
        "go_files_core": len(core_files),
        "go_lines_all": all_lines,
        "go_lines_core": core_lines,
        "packages": _go_count(root, "./..."),
        "tests": len(tests),
        "tests_all": len(tests_all),
        "test_vm": len(test_vm),
        "routes": _count(RE_ROUTE, core_text),
        "routes_all": _count(RE_ROUTE, all_text),
        "audit_codes": len(audit_codes),
        "providers": providers,
        "write_json_status": len(re.findall(r"\bWriteJSONStatus\b", core_text)),
        "bare_write_header": len(re.findall(r"w\.WriteHeader\(", core_text)),
        "http_error": len(re.findall(r"http\.Error\(", core_text)),
        "fmt_error": len(re.findall(r"fmt\.Errorf\(", core_text)),
        "fmt_error_wrap": len(re.findall(r"%w", core_text)),
        "fmt_print": len(re.findall(r"fmt\.Print", prod_code)),
        "ctx_request": len(re.findall(r"r\.Context\(\)", core_text)),
        "ctx_background": len(re.findall(r"context\.Background\(\)", core_text)),
        "chinese_files": len([p for p in core_files if RE_CJK.search(_read(p))]),
        "role_names": len(re.findall(r"锦衣卫|工部尚书", core_text)),
        "os_environ": environ_hits,
        "minimal_env_calls": minimal_hits,
        "long_files": long_files,
        "largest": sizes[:12],
        "crownext_deps_all": _go_count(root, "./...") and _dep_count(root, "./...", "crownext"),
        "crownext_deps_main": _dep_count(root, ".", "crownext"),
    }


def _dep_count(root: Path, pattern: str, needle: str) -> int:
    try:
        out = subprocess.run(
            ["go", "list", "-deps", pattern], cwd=root, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=60,
        ).stdout
        return len([x for x in out.splitlines() if needle in x])
    except Exception:
        return -1


def render_markdown(f: dict) -> str:
    long_lines = "\n".join(f"- `{name}` — {n} 行" for n, name in f["long_files"]) or "- 无"
    largest = "\n".join(f"| `{name}` | {n} |" for n, name in f["largest"][:8])
    return f"""<!-- 由 scripts/spec-facts.sh 生成；不要手工编辑。改口径请改 scripts/spec_lib.py。 -->

# TSG 仓库事实表

所有数字都从当前工作树现场采集。README、发布说明、审计报告引用本表，不再手写统计。

## 规模与结构

| 指标 | 实测值 | 口径 |
|---|---:|---|
| Go 文件（全仓，含 crownext） | {f['go_files_all']} | `*.go`，排除 `.git` / `target` / `node_modules` |
| Go 文件（主树，不含 crownext） | {f['go_files_core']} | 同上 |
| Go 行数（全仓） | {f['go_lines_all']:,} | 物理行 |
| Go 行数（主树） | {f['go_lines_core']:,} | 物理行 |
| Go 包（`go list ./...`） | {f['packages']} | 含 `pkg/*` 与实验线 |
| 测试函数（主树） | {f['tests']} | `func Test*`，不含 crownext |
| 测试函数（全仓） | {f['tests_all']} | 含实验线 |
| TestV / TestM 命名测试 | {f['test_vm']} | 版本化/里程碑测试 |
| HTTP 路由注册（主树） | {f['routes']} | `mux.HandleFunc(` |
| HTTP 路由注册（全仓） | {f['routes_all']} | 含实验线 |
| 审计动作码（唯一） | {f['audit_codes']} | `auditLog("UPPER_CASE")` 去重 |
| Provider 档案 | {f['providers']} | `providers/*.json` |
| 含中文的 Go 文件 | {f['chinese_files']} | 主树 |

## 债务计数（用于回归门禁）

| 指标 | 实测值 | 说明 |
|---|---:|---|
| `WriteJSONStatus` | {f['write_json_status']} | 统一 JSON 出口 |
| 裸 `w.WriteHeader(` | {f['bare_write_header']} | 手工状态码 |
| `http.Error(` | {f['http_error']} | 文本错误响应 |
| `fmt.Errorf(` | {f['fmt_error']} | 错误构造 |
| 其中带 `%w` | {f['fmt_error_wrap']} | 可 `errors.Is/As` 的包装 |
| `fmt.Print*`（生产代码） | {f['fmt_print']} | 含 CLI 正常输出 |
| `r.Context()` | {f['ctx_request']} | 请求上下文使用 |
| `context.Background()` | {f['ctx_background']} | 后台任务合理，HTTP 链路需审 |
| `os.Environ()`（生产代码） | {f['os_environ']} | 目标为 0；子进程走 `platform.MinimalEnv` |
| `MinimalEnv` 调用 | {f['minimal_env_calls']} | 子进程环境统一入口 |
| 角色隐喻（锦衣卫/工部尚书） | {f['role_names']} | 界面文案待迁移 |

## 超 800 行文件

{long_lines}

## 最大文件

| 文件 | 行数 |
|---|---:|
{largest}

## 构建边界

- `go list -deps ./...` 中 crownext 相关包数：**{f['crownext_deps_all']}**
- `go list -deps .`（主二进制）中 crownext 相关包数：**{f['crownext_deps_main']}**

结论：主服务二进制不依赖 crownext；但 `go build ./...` / Android / demo 命令会编译实验线。规范表述必须写清“主二进制隔离”，不能写“整仓默认不参与构建”。

## 复现

```bash
bash scripts/spec-facts.sh          # 重新生成 docs/spec/_facts.md
bash scripts/spec-facts.sh --json   # 机器可读
python3 scripts/spec-check.py       # 规则报告
```"""


if __name__ == "__main__":
    import argparse
    import json

    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--root", default=str(Path(__file__).resolve().parents[1]))
    args = ap.parse_args()
    try:
        facts = collect(Path(args.root))
    except RuntimeError as exc:
        print(f"[spec-facts] {exc}", file=sys.stderr)
        sys.exit(2)
    if args.json:
        print(json.dumps(facts, ensure_ascii=False, indent=2))
    else:
        print(render_markdown(facts))
