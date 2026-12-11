#!/usr/bin/env python3
"""gen-layer-map.py —— 根包"拆包账本"（v5.5.69）。

背景：根包 159 个文件、3.9 万行、398 个顶层 var、6 处 init()，是四项链路债里
最后一项（按 HTTP 面 / 核心逻辑 / 适配器三层拆）。拆之前先要一张账：谁定义了
什么、谁在被谁引用、启动时有哪些副作用。没有这张账，分层只能靠猜。

本脚本生成 docs/LAYERING.md，并提供门禁：

  --write   重新生成账本
  --check   校验账本与代码一致。只校验三项结构性数字（文件数 / 顶层 var / init），
            这三项不随日常改动变化，一旦变化就说明结构动了，必须在 diff 里看得见。
            行数只记录不校验——根包每天都在长行数，拿行数当红线会天天误报。

刻意不做的事：不判断"哪个文件属于哪层"。分层是有争议的判断，写在
docs/adr/0012-root-layering-plan.md 里，随每一刀验收修订；账本只提供事实。
"""

import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "docs", "LAYERING.md")

VAR_BLOCK_RE = re.compile(r"^var \(\n(.*?)\n\)$", re.M | re.S)
VAR_LINE_RE = re.compile(r"^var ([A-Za-z_]\w*)", re.M)
FUNC_RE = re.compile(r"^func (?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(", re.M)
TYPE_RE = re.compile(r"^type ([A-Za-z_]\w*)", re.M)
INIT_RE = re.compile(r"^func init\(\) \{", re.M)
SNAP_RE = re.compile(r"文件 (\d+) · 顶层 var (\d+) · init (\d+)")


def source_files():
    return [n for n in sorted(os.listdir(ROOT))
            if n.endswith(".go") and not n.endswith("_test.go")]


def package_vars(src):
    """只认列 0 的 var 声明：函数体内的 var 块有缩进，天然排除。"""
    names = []
    for m in VAR_BLOCK_RE.finditer(src):
        for line in m.group(1).split("\n"):
            mm = re.match(r"^\t([A-Za-z_]\w*)", line)
            if mm:
                names.append(mm.group(1))
    names += VAR_LINE_RE.findall(src)
    return names


def init_body(src, start):
    """从 `func init() {` 起按花括号配平取出函数体，最多 8 行有效代码。"""
    text = src[start:]
    text = text[text.index("{") + 1:]
    depth = 1
    out = []
    for ln in text.split("\n"):
        d = ln.count("{") - ln.count("}")
        if depth + d <= 0:
            head = ln.split("}")[0].rstrip()
            if head.strip():
                out.append(head)
            break
        depth += d
        if ln.strip() and len(out) < 8:
            out.append(ln.rstrip())
    return out


def scan():
    files = source_files()
    texts = {f: open(os.path.join(ROOT, f), encoding="utf-8").read() for f in files}
    stats = {}
    for f in files:
        src = texts[f]
        stats[f] = {
            "lines": src.count("\n") + 1,
            "vars": package_vars(src),
            "inits": len(INIT_RE.findall(src)),
            "funcs": FUNC_RE.findall(src),
            "types": TYPE_RE.findall(src),
        }
    # 跨文件引用用词匹配计（上界），只用于排序和判断"能不能整文件搬"，不当精确值
    cross = {}
    for f in files:
        names = set(stats[f]["funcs"] + stats[f]["types"] + stats[f]["vars"]) - {"init", "main"}
        n = 0
        for name in names:
            for g in files:
                if g != f and re.search(r"\b" + re.escape(name) + r"\b", texts[g]):
                    n += 1
                    break
        cross[f] = n
    total = {
        "files": len(files),
        "lines": sum(s["lines"] for s in stats.values()),
        "vars": sum(len(s["vars"]) for s in stats.values()),
        "inits": sum(s["inits"] for s in stats.values()),
    }
    return files, texts, stats, cross, total


def snapshot_line(total):
    return ("> 结构快照（门禁校验，改结构后跑 `python3 scripts/gen-layer-map.py --write`）："
            "文件 %d · 顶层 var %d · init %d · 行数 %d（行数只记录不校验）"
            % (total["files"], total["vars"], total["inits"], total["lines"]))


def build_doc():
    files, texts, stats, cross, total = scan()
    L = []
    A = L.append
    A("# 根包结构账本（自动生成，请勿手改）")
    A("")
    A("> 由 `scripts/gen-layer-map.py --write` 从根包的非测试 `.go` 生成；`check.sh` 3.9 步")
    A("> 校验本文件与代码一致。要改结构先改代码，再跑一次 `--write`，让改动出现在 diff 里。")
    A("> 分层方案（哪层搬什么、按什么顺序、怎么验收）不在这里，见")
    A("> `docs/adr/0012-root-layering-plan.md`。")
    A("")
    A(snapshot_line(total))
    A("")
    A("## 一、为什么不能按文件搬")
    A("")
    A("第四节逐文件画像里有一列“顶层符号被外部引用”。看它就会发现：**除几个空壳")
    A("`build_profile_*` 文件和一个测试辅助外，没有一个文件的符号只在自己文件里出现**。")
    A("也就是说，搬走任何一个文件，都得连带把被引用的未导出符号导出，或把引用方一起搬。")
    A("这就是拆包只能按“符号批次＋同组搬迁”切、不能按文件挪的证据。")
    A("")
    A("判读方法：")
    A("")
    A("- **被引用数为 0** → 理论上可整文件搬（当前只有空壳 build profile 与一个测试辅助）；")
    A("- **被引用数高、顶层 var 也多** → 既像状态持有者又像公共设施，是拆包最难的部分；")
    A("- **含 init()** → 搬迁会改变启动顺序（Go 按包依赖拓扑初始化），先看第二节。")
    A("")
    A("## 二、启动副作用：init() 各做什么")
    A("")
    init_files = [f for f in files if stats[f]["inits"]]
    if not init_files:
        A("（当前没有 init()）")
    for f in init_files:
        src = texts[f]
        m = INIT_RE.search(src)
        head = init_body(src, m.start())
        A("**`%s`**" % f)
        A("")
        A("```go")
        L.extend(head)
        A("```")
        A("")
    A("搬迁任何含 init() 的文件前，先确认它注册的东西有没有被别人在启动期依赖。")
    A("否则会撞上最难查的一类回归：能编译、能跑测试，只是启动顺序变了。")
    A("")
    A("## 三、跨文件共享的包级状态")
    A("")
    A("只列被 ≥2 个文件引用的顶层 var（只在自己文件里用的不算共享状态）。拆包时每个")
    A("都要有明确归属：放核心层、经访问器暴露，**不允许每层各持一份**。")
    A("")
    shared = []
    for f in files:
        for name in stats[f]["vars"]:
            refs = [g for g in files if g != f and re.search(r"\b" + re.escape(name) + r"\b", texts[g])]
            if len(refs) >= 2:
                shared.append((len(refs), name, f))
    shared.sort(key=lambda x: (-x[0], x[1]))
    A("| 状态 | 定义于 | 引用文件数 |")
    A("|---|---|---|")
    for n, name, f in shared[:40]:
        A("| `%s` | `%s` | %d |" % (name, f, n))
    if len(shared) > 40:
        A("")
        A("（共 %d 个跨文件共享的顶层 var，此处只列前 40 个）" % len(shared))
    A("")
    A("## 四、逐文件画像")
    A("")
    A("| 文件 | 行数 | 顶层 var | init | 顶层符号被外部引用 |")
    A("|---|---|---|---|---|")
    for f in sorted(files, key=lambda x: (-stats[x]["lines"], x)):
        A("| `%s` | %d | %d | %d | %d |"
          % (f, stats[f]["lines"], len(stats[f]["vars"]), stats[f]["inits"], cross[f]))
    A("")
    A("## 五、账本的维护规则")
    A("")
    A("- **文件数 / 顶层 var 数 / init 数** 由门禁校验：结构变了就必须重新生成，改动会")
    A("  出现在 diff 里，评审看得见“这个文件又多了 3 个全局变量”。")
    A("- **行数** 只记录不校验：根包每天都在长行数，拿它当红线只会制造误报。")
    A("- 拆包进行中，本账本的数字应当**单调下降**；某一刀跑完数字没降，说明那一刀没真拆。")
    A("")
    return "\n".join(L)


def check():
    if not os.path.exists(OUT):
        print("[FAIL] 缺少 docs/LAYERING.md，先跑 python3 scripts/gen-layer-map.py --write")
        return 1
    cur = open(OUT, encoding="utf-8").read()
    _, _, _, _, total = scan()
    m = SNAP_RE.search(cur)
    if not m:
        print("[FAIL] 账本里找不到结构快照行，先跑 --write 重新生成")
        return 1
    want = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    got = (total["files"], total["vars"], total["inits"])
    if want != got:
        print("[FAIL] 根包结构已变，账本过期：文档 文件%d/var%d/init%d，代码 文件%d/var%d/init%d"
              % (want[0], want[1], want[2], got[0], got[1], got[2]))
        print("       跑 python3 scripts/gen-layer-map.py --write 重新生成（改动要进 diff）")
        return 1
    print("[PASS] 根包账本与代码一致（文件 %d · 顶层 var %d · init %d · 行数 %d）"
          % (got[0], got[1], got[2], total["lines"]))
    return 0


def write():
    doc = build_doc()
    with open(OUT, "w", encoding="utf-8") as f:
        f.write(doc)
    _, _, _, _, total = scan()
    print("[WRITE] docs/LAYERING.md 已刷新：文件 %d · 顶层 var %d · init %d · 行数 %d"
          % (total["files"], total["vars"], total["inits"], total["lines"]))
    print("        内容指纹 %s" % hashlib.sha256(doc.encode("utf-8")).hexdigest()[:12])
    return 0


if __name__ == "__main__":
    if "--write" in sys.argv:
        sys.exit(write())
    sys.exit(check())
