#!/usr/bin/env python3
"""check-html-events.py —— 前端"数据不许被拼进属性里的 JS 字符串"门禁（v5.5.67，v5.5.68 适配拆模块）。

问题：前端是单文件 index.html，事件全靠内联属性 `onclick="fn('${x}')"`。
这种写法有两层转义：HTML 一层、属性里的 JS 字符串又一层。`escHtml` 只做 HTML 层，
一旦值里带单引号就能闭合 JS 字符串再逃出属性——这就是"有转义函数但仍然能注入"的根因。
v5.5.67 把 79 处内联事件全部改成 data-tsg-click / data-tsg-change / data-tsg-move
加 data-tsg-arg(N) 参数，由页面里唯一一层委派分派（见 index.html「事件委派」段）。

本脚本检查四件事（任何一条不满足就失败）：
  A 零内联事件：源码里不许再出现 `on<事件>="`。这条没有歧义，也没有误报——
    那个形状只可能是内联属性（含模板字符串里拼出来的）。
  B escHtml 必须转全五个字符（& < > " '）。漏掉单引号，属性里的 JS 字符串就能闭合逃逸。
  C 动作名有实现：每个 data-tsg-<事件>="X" 的 X 必须在 TSG_ACTIONS.<事件> 里有同名实现；
    反之每个实现至少被用一次（防止改名后留下死代码和死按钮）。
  D 动态参数过 escHtml：拼进 data-tsg-arg(N) 的表达式必须包一层 escHtml()，
    数字索引与"两个字面量二选一"的三元表达式除外。
  E innerHTML 只减不增：常量天花板钉住当前计数，想加就得在同一处显式改数字（评审可见）。

v5.5.68 前端拆成 index.html + app.css + app.1…app.8 后，本门禁改为扫"整包"：
  - 规则 A（内联事件）逐个文件查，报错带文件名；
  - 规则 B/C/D/E 在整包文本上查（escHtml 在 app.1，动作表在 app.1，使用点分散在各模块）；
  - 新增规则 F：入口不许再出现内联 <style>/<script>，防止东西塞回 index.html。

用法：
  python3 scripts/check-html-events.py              # 校验（门禁用）
  python3 scripts/check-html-events.py --self-test  # 先证明门禁本身抓得住问题
  python3 scripts/check-html-events.py 某个.html    # 校验指定文件（反例验证用）
"""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FRONT = os.path.join(ROOT, "frontend")
PAGE = os.path.join(FRONT, "index.html")

# 网页前端的组成：入口 + i18n + 拆分出来的脚本。loading.html 是桌面壳专用，不在此列。
BUNDLE_RE = re.compile(r"^(index\.html|i18n\.js|app\.\d+\.[a-z0-9\-]+\.js)$")

# v5.5.67 收口时的计数；只许降。新增一个 innerHTML 就得在这里 +1，评审时看得见。
INNERHTML_CEILING = 107

INLINE_RE = re.compile(
    r"\son(?:click|change|input|submit|keyup|keydown|blur|focus|mouseenter|mouseover|mouseleave|dblclick|contextmenu)\s*=\s*\""
)
ACT_RE = re.compile(r"data-tsg-(click|change|move)=\"([A-Za-z][A-Za-z0-9_]*)\"")
# v5.8.0：动态 DOM 构建（setAttribute）同样视为动作使用点；参数通过 dataset 传入而不是拼 HTML。
ACT_SET_RE = re.compile(r"setAttribute\(\s*['\"]data-tsg-(click|change|move)['\"]\s*,\s*['\"]([A-Za-z][A-Za-z0-9_]*)['\"]\s*\)")
SECTION_RE = re.compile(r"^  (click|change|move): \{", re.M)
KEY_RE = re.compile(r"^    ([A-Za-z][A-Za-z0-9_]*): el =>", re.M)
CONCAT_ARG_RE = re.compile(r"""data-tsg-(?:arg\d*|idx)="' \+ (.+?) \+ '\"""")
TPL_ARG_RE = re.compile(r'data-tsg-(?:arg\d*)="\$\{([^}]*)\}"')
TERNV_RE = re.compile(r"^\(?\s*[^?]+\?\s*'[^']*'\s*:\s*'[^']*'\s*\)?$")
NUMERIC_RE = re.compile(r"^(?:i|j|idx|n|\d+)$")


def actions_block(src):
    """截出 TSG_ACTIONS 的定义体，防止把别处的同名 token 误当实现。"""
    start = src.find("const TSG_ACTIONS = {")
    if start < 0:
        return ""
    end = src.find("\n};", start)
    return src[start:end if end > 0 else len(src)]


def impl_keys(src):
    """{事件类型: {动作名}}，按 2 空格分节、4 空格条目解析。"""
    body = actions_block(src)
    out, kind = {}, None
    for line in body.splitlines():
        m = SECTION_RE.match(line)
        if m:
            kind = m.group(1)
            out.setdefault(kind, set())
            continue
        m = KEY_RE.match(line)
        if m and kind:
            out[kind].add(m.group(1))
    return out


def used_acts(src):
    out = {}
    for kind, name in ACT_RE.findall(src) + ACT_SET_RE.findall(src):
        out.setdefault(kind, set()).add(name)
    return out


def check_inline(src):
    bad = []
    for i, line in enumerate(src.splitlines(), 1):
        for _ in INLINE_RE.finditer(line):
            bad.append((i, line.strip()[:140]))
    return bad


def check_esc(src):
    m = re.search(r"function escHtml\(s\) \{(.*?)\n\}", src, re.S)
    if not m:
        return ["找不到 escHtml 定义"]
    body = m.group(1)
    miss = [e for e in ("&amp;", "&lt;", "&gt;", "&quot;", "&#39;") if e not in body]
    return ["escHtml 漏转义: " + " ".join(miss)] if miss else []


def check_acts(src):
    impl, used = impl_keys(src), used_acts(src)
    bad = []
    if not impl:
        return ["解析不到 TSG_ACTIONS 实现表（格式被改动？）"]
    for kind, names in used.items():
        for n in sorted(names - impl.get(kind, set())):
            bad.append(f"data-tsg-{kind}=\"{n}\" 没有对应实现（按钮点了没反应）")
    for kind, names in impl.items():
        for n in sorted(names - used.get(kind, set())):
            bad.append(f"TSG_ACTIONS.{kind}.{n} 没有任何元素使用（死代码）")
    return bad


def check_args(src):
    bad = []
    for line_no, line in enumerate(src.splitlines(), 1):
        for m in CONCAT_ARG_RE.finditer(line):
            expr = m.group(1).strip()
            if "escHtml(" in expr or NUMERIC_RE.match(expr) or TERNV_RE.match(expr):
                continue
            bad.append((line_no, f"拼接实参没过 escHtml: {expr[:60]}"))
        for m in TPL_ARG_RE.finditer(line):
            expr = m.group(1).strip()
            if "escHtml(" in expr or NUMERIC_RE.match(expr):
                continue
            bad.append((line_no, f"模板实参没过 escHtml: {expr[:60]}"))
    return bad


def check_innerhtml(src):
    n = len(re.findall(r"\.innerHTML\b", src))
    return [] if n <= INNERHTML_CEILING else [f"innerHTML 计数 {n} 超过天花板 {INNERHTML_CEILING}（只减不增）"]


def bundle():
    """按固定顺序读整包，返回 [(文件名, 内容)]。"""
    out = []
    for name in sorted(os.listdir(FRONT)):
        if BUNDLE_RE.match(name):
            out.append((name, open(os.path.join(FRONT, name), encoding="utf-8").read()))
    out.sort(key=lambda kv: (kv[0] != "index.html", kv[0]))
    return out


def check_no_inline_tags(html):
    bad = []
    if "<style>" in html:
        bad.append("入口里出现内联 <style>：样式应留在 frontend/app.css")
    if "<script>" in html:
        bad.append("入口里出现内联 <script>：脚本应放 frontend/app.N.name.js")
    return bad


def run(src):
    problems = []
    for line_no, text in check_inline(src):
        problems.append(f"内联事件未迁移 第{line_no}行：{text}")
    problems += check_esc(src)
    problems += check_acts(src)
    for line_no, msg in check_args(src):
        problems.append(f"第{line_no}行 {msg}")
    problems += check_innerhtml(src)
    return problems


def self_test():
    """门禁自己得先抓得住问题，否则"一直 PASS"没有意义。"""
    good = (
        "function escHtml(s) {\n  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;')"
        ".replace(/>/g,'&gt;')\n    .replace(/\"/g,'&quot;').replace(/'/g,'&#39;');\n}\n"
        "const TSG_ACTIONS = {\n  click: {\n    nav: el => window._nav(el.dataset.tsgArg),\n  },\n};\n"
        "html += `<b data-tsg-click=\"nav\" data-tsg-arg=\"${escHtml(id)}\">x</b>`;\n"
        "html += '<b data-tsg-click=\"nav\" data-tsg-arg=\"' + escHtml(id) + '\">x</b>';\n"
    )
    cases = {
        "内联事件": ('<button onclick="doIt()">', "内联事件"),
        "模板里的内联事件": ("' onclick=\"fn(\\'' + x + '\\')\"'", "内联事件"),
        "escHtml 漏单引号": ("function escHtml(s) {\n  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;')"
                            ".replace(/>/g,'&gt;').replace(/\"/g,'&quot;');\n}", "漏转义"),
        "动作名没有实现": (good + '<i data-tsg-click="nope"></i>', "没有对应实现"),
        "实现没人用": (good.replace("  click: {\n", "  click: {\n    ghost: el => window._ghost(),\n"),
                   "没有任何元素使用"),
        "实参没过 escHtml": (good.replace("escHtml(id) + '\"", "id + '\""), "没过 escHtml"),
    }
    fails = []
    if run(good):
        fails.append("干净样本被误判：" + "; ".join(run(good)))
    for name, (src, expect) in cases.items():
        got = " ".join(run(src))
        if expect not in got:
            fails.append(f"{name}: 期望命中「{expect}」，实际：{got or '未报错'}")
    if fails:
        print("[self-test] FAIL")
        for f in fails:
            print("  -", f)
        return 1
    print(f"[self-test] PASS（{len(cases)} 个反例逐个命中，1 个正例无误报）")
    return 0


def main():
    if "--self-test" in sys.argv:
        return self_test()
    page = next((a for a in sys.argv[1:] if not a.startswith("-")), None)
    if page:
        src = open(page, encoding="utf-8").read()
        files = [(os.path.basename(page), src)]
    else:
        files = bundle()
        if len(files) < 5:
            print("前端事件门禁：FAIL\n  - 前端文件不足（%d），拆分产物没找到" % len(files))
            return 1
        src = "\n".join("/* ==== %s ==== */\n%s" % (n, t) for n, t in files)
    problems = []
    for name, text in files:
        for line_no, line in check_inline(text):
            problems.append(f"{name} 第{line_no}行 内联事件未迁移：{line}")
        if name == "index.html":
            problems += [f"{name} {m}" for m in check_no_inline_tags(text)]
    problems += run(src)
    impl, used = impl_keys(src), used_acts(src)
    total_impl = sum(len(v) for v in impl.values())
    total_used = sum(len(v) for v in used.values())
    if problems:
        print("前端事件门禁：FAIL")
        for p in problems[:20]:
            print("  -", p)
        return 1
    print(f"前端事件门禁：{len(files)} 个文件，内联事件 0；动作实现 {total_impl} 个 / 使用点 {total_used} 个对应；"
          f"escHtml 五字符全转；无内联 style/script；innerHTML {len(re.findall(r'[.]innerHTML', src))} ≤ {INNERHTML_CEILING}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
