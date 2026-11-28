#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TSG / 屿 自动维护脚本 —— 版本号统一 + 作者学段自动更新
------------------------------------------------------------
只依赖 Python 3 标准库，不需要联网、不需要 git。

用法（在仓库根目录执行）：

    python3 scripts/auto-maintain.py --check            # 只体检，不改文件（CI 可用）
    python3 scripts/auto-maintain.py --bump patch       # 版本 +1 并全仓同步
    python3 scripts/auto-maintain.py --bump minor
    python3 scripts/auto-maintain.py --bump major
    python3 scripts/auto-maintain.py --version 4.4.0    # 直接指定版本
    python3 scripts/auto-maintain.py --stage            # 只更新学段/年龄声明
    python3 scripts/auto-maintain.py --dry-run          # 预演，不落盘

它会同步的东西：
  1. main.go 里的 `var version = "x.y.z"`
  2. 7 个 README 的 version 徽章（img.shields.io/badge/version-x.y.z-success）
  3. 任意 v*_test.go 里的版本锁定断言 `if version != "x.y.z"`
  4. README 里 <!-- AUTO:STAGE:BEGIN --> ... <!-- AUTO:STAGE:END --> 之间的学段声明
  5. （可选）--profile 指定个人主页 README，同上处理

作者学段规则：
  2015 年生；2027-09-01 升初中。学段文字随日期自动变化，
  不只是改年龄数字——称呼、年级、下一阶段说明、语气一起换。
"""

import argparse
import glob
import os
import re
import sys
from datetime import date

# ── 可配置常量 ───────────────────────────────────────────────
BIRTH_YEAR = 2015
MIDDLE_SCHOOL_START = date(2027, 9, 1)   # 升初中
# 中国学制：小学 6 年（一~六年级），初中 3 年（七~九年级），高中 3 年（高一~高三）
# 以 9 月 1 日为学年分界

VERSION_BADGE_RE = re.compile(r"(version-)(\d+\.\d+\.\d+)(-success)")
MAIN_VERSION_RE = re.compile(r'(var\s+version\s*=\s*")(\d+\.\d+\.\d+)(")')
TEST_VERSION_RE = re.compile(r'(if\s+version\s*!=\s*")(\d+\.\d+\.\d+)(")')
STAGE_BLOCK_RE = re.compile(
    r"(<!-- AUTO:STAGE:BEGIN -->)(.*?)(<!-- AUTO:STAGE:END -->)", re.S
)

DEFAULT_READMES = [
    "README.md", "README.en.md", "README.ru.md",
    "README.ar.md", "README.fr.md", "README.ja.md", "README.ko.md",
]


# ── 学段文案 ───────────────────────────────────────────────
def stage_text(today: date) -> str:
    """根据日期生成『作者情况』整段文字。不只是换年龄。"""
    age = today.year - BIRTH_YEAR
    # 生日月未知，用年份差并注明约
    if today < MIDDLE_SCHOOL_START:
        # 小学阶段
        grade_map = {1: "一年级", 2: "二年级", 3: "三年级",
                     4: "四年级", 5: "五年级", 6: "六年级"}
        # 2027-09 入学初一 ⇒ 2027-09 前是六年级，往前每学年减一级
        years_left = MIDDLE_SCHOOL_START.year - today.year
        if today.month >= 9:
            years_left -= 1
        grade_no = max(1, 6 - years_left)
        grade = grade_map.get(grade_no, "六年级")
        return (
            f"**作者情况**：小学生（{grade}），{BIRTH_YEAR} 年生（约 {age} 岁），"
            f"2027 年 9 月升初中。\n"
            f"写这套东西的时候还在背课文，代码是放学后写的；"
            f"如果某个功能忽然变慢了，大概率是我期中考。"
        )
    # 初中及以后
    years_in = today.year - MIDDLE_SCHOOL_START.year + (1 if today.month >= 9 else 0)
    if years_in <= 3:
        grade = {1: "七年级（初一）", 2: "八年级（初二）", 3: "九年级（初三）"}[max(1, years_in)]
        return (
            f"**作者情况**：初中生（{grade}），{BIRTH_YEAR} 年生（约 {age} 岁）。\n"
            f"小学时写的这套东西还在维护，现在多了一门课叫物理，"
            f"但网关还得照常上班。"
        )
    grade = {1: "高一", 2: "高二", 3: "高三"}.get(max(1, years_in - 3), "高三")
    return (
        f"**作者情况**：高中生（{grade}），{BIRTH_YEAR} 年生（约 {age} 岁）。\n"
        f"这套项目从小学一路维护到高中，说明零依赖单文件确实抗住了时间。"
    )


# ── 文件操作 ───────────────────────────────────────────────
def read(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def write(path, text, dry_run):
    if dry_run:
        return
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def bump_version(cur: str, part: str) -> str:
    major, minor, patch = (int(x) for x in cur.split("."))
    if part == "major":
        return f"{major + 1}.0.0"
    if part == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def current_version() -> str:
    if not os.path.exists("main.go"):
        sys.exit("✗ 找不到 main.go，请在仓库根目录运行")
    m = MAIN_VERSION_RE.search(read("main.go"))
    if not m:
        sys.exit("✗ main.go 里没找到 `var version = \"x.y.z\"`")
    return m.group(2)


def sync_version(new: str, dry_run: bool, readmes) -> list:
    changed = []

    # 1. main.go
    txt = read("main.go")
    txt2 = MAIN_VERSION_RE.sub(lambda m: m.group(1) + new + m.group(3), txt, count=1)
    if txt2 != txt:
        write("main.go", txt2, dry_run)
        changed.append("main.go")

    # 2. README 徽章
    for name in readmes:
        if not os.path.exists(name):
            continue
        txt = read(name)
        txt2 = VERSION_BADGE_RE.sub(lambda m: m.group(1) + new + m.group(3), txt)
        if txt2 != txt:
            write(name, txt2, dry_run)
            changed.append(name)

    # 3. 版本锁定测试
    for path in glob.glob("v*_test.go"):
        txt = read(path)
        txt2 = TEST_VERSION_RE.sub(lambda m: m.group(1) + new + m.group(3), txt)
        if txt2 != txt:
            write(path, txt2, dry_run)
            changed.append(path)

    return changed


def sync_stage(today: date, dry_run: bool, readmes, profile=None) -> list:
    changed = []
    block = stage_text(today)
    targets = [p for p in readmes if os.path.exists(p)]
    if profile and os.path.exists(profile):
        targets.append(profile)
    for name in targets:
        txt = read(name)
        if "<!-- AUTO:STAGE:BEGIN -->" not in txt:
            continue
        txt2 = STAGE_BLOCK_RE.sub(
            lambda m: m.group(1) + "\n" + block + "\n" + m.group(3), txt, count=1
        )
        if txt2 != txt:
            write(name, txt2, dry_run)
            changed.append(name)
    return changed


def check(today: date, readmes, profile=None) -> int:
    ok = True
    ver = current_version()
    print(f"· main.go 版本：{ver}")

    for name in readmes:
        if not os.path.exists(name):
            print(f"  ! 缺文件：{name}")
            ok = False
            continue
        badges = VERSION_BADGE_RE.findall(read(name))
        bad = [b[1] for b in badges if b[1] != ver]
        if bad:
            print(f"  ✗ {name} 徽章不一致：{sorted(set(bad))}")
            ok = False
        elif badges:
            print(f"  ✓ {name} 徽章一致")

    for path in glob.glob("v*_test.go"):
        pins = [m.group(2) for m in TEST_VERSION_RE.finditer(read(path))]
        bad = [p for p in pins if p != ver]
        if bad:
            print(f"  ✗ {path} 版本断言不一致：{sorted(set(bad))}")
            ok = False

    # 学段块检查
    expect = stage_text(today)
    for name in readmes + ([profile] if profile else []):
        if not name or not os.path.exists(name):
            continue
        m = STAGE_BLOCK_RE.search(read(name))
        if m and m.group(2).strip() != expect.strip():
            print(f"  ✗ {name} 学段声明已过期（应更新为标准块）")
            ok = False

    print("✓ 全部一致" if ok else "✗ 存在不一致，运行 --bump 或 --stage 修复")
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="TSG 自动维护：版本同步 + 学段同步")
    ap.add_argument("--bump", choices=["patch", "minor", "major"])
    ap.add_argument("--version", dest="set_version")
    ap.add_argument("--stage", action="store_true", help="只更新学段/年龄声明")
    ap.add_argument("--check", action="store_true", help="只体检，不改文件")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--profile", help="个人主页 README 路径（可选）")
    ap.add_argument("--readmes", nargs="*", help="自定义 README 列表")
    ap.add_argument("--today", help="覆盖今天日期 YYYY-MM-DD（测试用）")
    args = ap.parse_args()

    readmes = args.readmes or DEFAULT_READMES
    today = date.fromisoformat(args.today) if args.today else date.today()

    if args.check:
        sys.exit(check(today, readmes, args.profile))

    cur = current_version()
    changed = []

    if args.set_version:
        changed += sync_version(args.set_version, args.dry_run, readmes)
        print(f"版本 → {args.set_version}")
    elif args.bump:
        new = bump_version(cur, args.bump)
        changed += sync_version(new, args.dry_run, readmes)
        print(f"版本 {cur} → {new}")

    if args.stage or not (args.set_version or args.bump):
        changed += sync_stage(today, args.dry_run, readmes, args.profile)
        print(f"学段 → {today.isoformat()}")

    if changed:
        uniq = list(dict.fromkeys(changed))
        print(("（预演，未落盘）" if args.dry_run else "已更新：") + "、".join(uniq))
    else:
        print("没有需要改的地方")


if __name__ == "__main__":
    main()
