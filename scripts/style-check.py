#!/usr/bin/env python3
"""TarsSecureGuard 代码标准检查器。

对应 docs/CODE_STANDARD.md 里可机检的条目。默认为「报告模式」（永远返回 0），
加 --strict 时只要有 ERROR 级违规就返回 1，适合放进 CI。

用法：
    python3 scripts/style-check.py
    python3 scripts/style-check.py --strict
    python3 scripts/style-check.py --verbose   # 打印违规文件名
"""

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

ERROR = "ERROR"
WARN = "WARN"
INFO = "INFO"


def go_files():
    out = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in (".git", "crownext", "node_modules")]
        for f in files:
            if f.endswith(".go"):
                out.append(os.path.join(base, f))
    return sorted(out)


def read(path):
    with open(path, encoding="utf-8", errors="replace") as fh:
        return fh.read()


def is_test(path):
    return path.endswith("_test.go")


# ---------- 各项检查 ----------

def check_gofmt(files):
    if not files:
        return [], "无 Go 文件"
    try:
        out = subprocess.run(
            ["gofmt", "-s", "-l", "."], cwd=ROOT,
            capture_output=True, text=True, timeout=120,
        ).stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return [], "gofmt 不可用，跳过"
    bad = [l.strip() for l in out.splitlines() if l.strip()]
    return bad, "%d/%d 文件未格式化" % (len(bad), len(files))


def check_raw_method(files):
    pat = re.compile(r"if r\.Method != ")
    hits = []
    for p in files:
        if is_test(p):
            continue
        prev = ""
        for i, line in enumerate(read(p).splitlines(), 1):
            if pat.search(line) and "stylecheck:allow-method" not in line + prev:
                hits.append("%s:%d" % (os.path.relpath(p, ROOT), i))
            prev = line
    return hits, "%d 处手写方法校验（应使用 kernel.RequireMethod）" % len(hits)


def check_http_error(files):
    hits = []
    for p in files:
        if is_test(p):
            continue
        for i, line in enumerate(read(p).splitlines(), 1):
            if "http.Error(" in line:
                hits.append("%s:%d" % (os.path.relpath(p, ROOT), i))
    return hits, "%d 处裸 http.Error（仅允许非 JSON 端点）" % len(hits)


CLI_DIRS = ("cmd/", "tools/")
CLI_FILES = ("main.go", "doctor.go", "update_cli.go")


def is_cli_output(path):
    """CLI 入口的 stdout 就是产品界面，fmt.Print* 在这里是正当输出，不按日志违规算。"""
    rel = os.path.relpath(path, ROOT).replace(os.sep, "/")
    return rel.startswith(CLI_DIRS) or os.path.basename(path) in CLI_FILES


def check_fmt_print(files):
    hits = []
    for p in files:
        if is_test(p) or is_cli_output(p):
            continue
        for i, line in enumerate(read(p).splitlines(), 1):
            if re.search(r"fmt\.Print(ln|f)?\(", line):
                hits.append("%s:%d" % (os.path.relpath(p, ROOT), i))
    return hits, "%d 处库/服务端 fmt.Print*（应用日志应走 logf）" % len(hits)


SNAKE_OK = re.compile(r"^[a-z][a-z0-9_]*\.go$")


def check_filenames(files):
    hits = []
    for p in files:
        name = os.path.basename(p)
        stem = name[:-3]
        # 允许平台后缀
        for suffix in ("_test", "_windows", "_unix", "_darwin", "_linux"):
            if stem.endswith(suffix):
                stem = stem[: -len(suffix)]
        if not re.match(r"^[a-z][a-z0-9_]*$", stem):
            hits.append(os.path.relpath(p, ROOT))
        elif re.match(r"^v[0-9]", stem):
            hits.append(os.path.relpath(p, ROOT))
    return hits, "%d 个文件名不合 snake_case" % len(hits)


def check_error_shape(files):
    """旧式 {"error":"自由文案"}：error 字段里出现空格或中文，应拆成 error + message。"""
    hits = []
    pat = re.compile(r'"error":\s*"([^"]*)"')
    for p in files:
        if is_test(p):
            continue
        for i, line in enumerate(read(p).splitlines(), 1):
            m = pat.search(line)
            if not m:
                continue
            val = m.group(1)
            if " " in val or re.search(r"[\u4e00-\u9fff]", val):
                hits.append("%s:%d  %s" % (os.path.relpath(p, ROOT), i, val[:40]))
    return hits, "%d 处 error 字段混入人类文案" % len(hits)


def check_test_version_prefix(files):
    hits = []
    for p in files:
        if not is_test(p):
            continue
        for i, line in enumerate(read(p).splitlines(), 1):
            if re.search(r"func TestV[0-9]", line):
                hits.append("%s:%d" % (os.path.relpath(p, ROOT), i))
    return hits, "%d 个测试函数带版本号前缀" % len(hits)


ROLE_WORDS = ("锦衣卫", "工部尚书", "大理寺", "中书省", "尚书省", "内阁首辅", "巡捕")


def check_role_names(files):
    hits = []
    for p in files:
        if is_test(p):
            continue
        for i, line in enumerate(read(p).splitlines(), 1):
            if line.lstrip().startswith("//") or line.lstrip().startswith("/*"):
                for w in ROLE_WORDS:
                    if w in line:
                        hits.append("%s:%d  %s" % (os.path.relpath(p, ROOT), i, w))
                        break
    return hits, "%d 处注释使用拟人化角色名" % len(hits)


def check_errorf_wrap(files):
    """统计不带 %w 的 fmt.Errorf（跨层包装建议）。"""
    hits, wrapped = 0, 0
    for p in files:
        if is_test(p):
            continue
        for line in read(p).splitlines():
            if "fmt.Errorf(" in line:
                hits += 1
                if "%w" in line or "%v" in line and "err" in line:
                    wrapped += 1
    return [], "%d 处 fmt.Errorf，其中 %d 处带 %%w/%%v" % (hits, wrapped)


DOC_KEBAB = re.compile(r"^[a-z0-9]+(-[a-z0-9]+)*\.md$")
DOC_UPPER = re.compile(r"^[A-Z0-9]+(_[A-Z0-9]+)*\.md$")
DOC_RELEASE = re.compile(r"^v[0-9]+(\.[0-9]+)+-[a-z0-9]+(-[a-z0-9]+)*\.md$")
DOC_SKIP_DIRS = ("adr", "archive", "audit", "i18n", "security-audit", "spec")


def check_doc_filenames(files):
    """docs/*.md 只许两种形态：指南用 kebab-case，规范/报告用 UPPER_SNAKE。
    版本发布记录（v3.2.0-xxx.md）属历史归档，允许 vX.Y.Z-kebab。
    禁止混用（UPPER-SNAKE、camelCase、空格）。"""
    hits = []
    docdir = os.path.join(ROOT, "docs")
    if not os.path.isdir(docdir):
        return hits, "无 docs 目录"
    for name in sorted(os.listdir(docdir)):
        full = os.path.join(docdir, name)
        if os.path.isdir(full) or not name.endswith(".md"):
            continue
        if DOC_KEBAB.match(name) or DOC_UPPER.match(name) or DOC_RELEASE.match(name):
            continue
        hits.append("docs/" + name)
    return hits, "%d 个文档文件名不合规（kebab 或 UPPER_SNAKE）" % len(hits)


CHECKS = [
    ("格式", "gofmt", check_gofmt, ERROR),
    ("响应", "手写方法校验", check_raw_method, ERROR),
    ("响应", "裸 http.Error", check_http_error, WARN),
    ("响应", "error 字段混入文案", check_error_shape, WARN),
    ("日志", "fmt.Print*", check_fmt_print, ERROR),
    ("命名", "文件名", check_filenames, ERROR),
    ("命名", "文档文件名", check_doc_filenames, ERROR),
    ("测试", "版本号前缀", check_test_version_prefix, WARN),
    ("注释", "拟人化角色名", check_role_names, INFO),
    ("错误", "fmt.Errorf 包装率", check_errorf_wrap, INFO),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="有 ERROR 级违规时返回 1")
    ap.add_argument("--verbose", action="store_true", help="打印违规明细")
    args = ap.parse_args()

    files = go_files()
    print("TarsSecureGuard 代码标准检查")
    print("=" * 56)
    print("扫描 %d 个 Go 文件" % len(files))
    print()

    errors = 0
    current_group = None
    for group, name, fn, level in CHECKS:
        hits, summary = fn(files)
        if group != current_group:
            print("\n[%s]" % group)
            current_group = group
        mark = "OK  " if not hits else ("FAIL" if level == ERROR else "warn")
        print("  %-4s %-22s %s" % (mark, name, summary))
        if level == ERROR and hits:
            errors += 1
        if args.verbose and hits:
            for h in hits[:15]:
                print("        - %s" % h)
            if len(hits) > 15:
                print("        ... 另有 %d 条" % (len(hits) - 15))

    print()
    print("=" * 56)
    if errors:
        print("结果：%d 项 ERROR 级违规" % errors)
        if args.strict:
            return 1
    else:
        print("结果：无 ERROR 级违规")
    return 0


if __name__ == "__main__":
    sys.exit(main())
