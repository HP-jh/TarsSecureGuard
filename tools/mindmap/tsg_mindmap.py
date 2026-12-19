#!/usr/bin/env python3
"""TarsSecureGuard v5.7.0 思维导图独立工具（仅 Python 标准库）。

两种用法：
1) 离线处理 .mindmap.json（不联网、不进入网关运行时）：
   python3 tools/mindmap/tsg_mindmap.py validate my.mindmap.json
   python3 tools/mindmap/tsg_mindmap.py layers
   python3 tools/mindmap/tsg_mindmap.py export-md my.mindmap.json -o my.md
2) 通过运行中的网关操作导图（需要 TSG_URL / TSG_API_KEY）：
   python3 tools/mindmap/tsg_mindmap.py list
   python3 tools/mindmap/tsg_mindmap.py create "我的协作导图"
   python3 tools/mindmap/tsg_mindmap.py get <id>
   python3 tools/mindmap/tsg_mindmap.py context <id> --format markdown
   python3 tools/mindmap/tsg_mindmap.py run <id> [--model X]
   python3 tools/mindmap/tsg_mindmap.py choose <id> A
   python3 tools/mindmap/tsg_mindmap.py promote <id>
   python3 tools/mindmap/tsg_mindmap.py kb <id>
   python3 tools/mindmap/tsg_mindmap.py export <id> -o my.mindmap.json
   python3 tools/mindmap/tsg_mindmap.py import my.mindmap.json
   python3 tools/mindmap/tsg_mindmap.py schedule <id> --interval 60 [--enable]
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("TSG_URL", "http://127.0.0.1:18889").rstrip("/")
KEY = os.environ.get("TSG_API_KEY", "")
SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,48}$")
LAYERS = [
    (0, "positioning", "项目定位", "最上层：目标、边界与验收"),
    (1, "prompt", "提示词与任务", "给单个智能体的提示词"),
    (2, "agent", "智能体与客户端", "执行者与设备归属"),
    (3, "collab", "多智能体协作", "同一界面多分支并行"),
    (4, "review", "复核与审计", "自动交给下一智能体核对"),
    (5, "choice", "人工决策", "停下来由人选择路径 A/B"),
    (6, "summary", "总结", "汇总过程与结论"),
    (7, "module", "模块沉淀", "沉淀为可复用模块"),
    (8, "develop", "后续开发", "基于模块继续迭代"),
]


def offline_validate(doc):
    errs = []
    if not isinstance(doc, dict):
        return ["顶层必须是 JSON 对象"]
    did = str(doc.get("id") or "")
    if not SAFE_ID.match(did):
        errs.append("id 非法（只允许字母数字 - _，1-48 字符）")
    name = str(doc.get("name") or "").strip()
    if not name:
        errs.append("name 不能为空")
    elif len(name) > 120:
        errs.append("name 超过 120 字")
    nodes = doc.get("nodes")
    if not isinstance(nodes, list) or not nodes:
        return errs + ["nodes 必须是非空数组"]
    if len(nodes) > 128:
        errs.append("节点数超过上限 128")
    ids, roots = {}, []
    for i, n in enumerate(nodes):
        if not isinstance(n, dict):
            errs.append("第 %d 个节点不是对象" % i)
            continue
        nid = str(n.get("id") or "")
        if not SAFE_ID.match(nid):
            errs.append("节点 ID 非法: %r" % nid)
        if nid in ids:
            errs.append("节点 ID 重复: " + nid)
        ids[nid] = n
        pid = str(n.get("parentId") or "")
        if not pid:
            roots.append(nid)
        try:
            layer = int(n.get("layer", 0))
            if layer < 0 or layer > 8:
                errs.append("节点 %s 的 layer 超出 0-8" % nid)
        except Exception:
            errs.append("节点 %s 的 layer 不是数字" % nid)
        if n.get("type") == "choice":
            opts = n.get("options") or []
            if len(opts) < 2:
                errs.append("决策节点 %s 至少需要 2 个选项" % nid)
    if len(roots) != 1:
        errs.append("必须有且只有一个根节点，实际 %d 个" % len(roots))
    for nid, n in ids.items():
        pid = str(n.get("parentId") or "")
        if pid and pid not in ids:
            errs.append("节点 %s 的父节点不存在: %s" % (nid, pid))
    for nid in ids:
        seen, cur = set(), nid
        while cur in ids and cur not in seen:
            seen.add(cur)
            cur = str(ids[cur].get("parentId") or "")
        if cur and cur in seen:
            errs.append("检测到父链环路: " + nid)
            break
    edges = doc.get("edges") or []
    if not isinstance(edges, list):
        errs.append("edges 必须是数组")
    elif len(edges) > 256:
        errs.append("连线数超过上限 256")
    return errs


def cmd_offline_validate(path):
    try:
        doc = json.load(open(path, "r", encoding="utf-8"))
    except Exception as e:
        print(json.dumps({"ok": False, "errors": ["读取失败: %s" % e]}, ensure_ascii=False))
        return 1
    errs = offline_validate(doc)
    out = {"ok": not errs, "errors": errs,
           "nodeCount": len(doc.get("nodes") or []) if isinstance(doc, dict) else 0,
           "edgeCount": len(doc.get("edges") or []) if isinstance(doc, dict) else 0}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if not errs else 1


def cmd_layers():
    for idx, key, name, hint in LAYERS:
        print("%d\t%s\t%s\t%s" % (idx, key, name, hint))
    return 0


def cmd_export_md(path, output):
    try:
        doc = json.load(open(path, "r", encoding="utf-8"))
    except Exception as e:
        sys.stderr.write("读取失败：%s\n" % e)
        return 1
    errs = offline_validate(doc)
    if errs:
        sys.stderr.write("导图校验未通过：%s\n" % "；".join(errs))
        return 1
    lines = ["---", "mindmap_id: " + str(doc.get("id", "")), "type: mindmap",
             "version: " + str(doc.get("version", 0)), "---", "",
             "# " + str(doc.get("name", "思维导图")), ""]
    if doc.get("positioning"):
        lines += ["## 项目定位", "", str(doc["positioning"]), ""]
    layers = {l[0]: l for l in LAYERS}
    nodes = doc.get("nodes") or []
    children = {}
    for n in nodes:
        children.setdefault(str(n.get("parentId") or ""), []).append(n)
    lines += ["## 分层节点", ""]
    for li in range(9):
        if li in layers:
            lines += ["### 第 %d 层 · %s" % (li, layers[li][2]), ""]
            rows = [n for n in nodes if int(n.get("layer", 0)) == li]
            if not rows:
                lines += ["（空）", ""]
                continue
            for n in rows:
                lines.append("- **%s** (`%s` · %s · %s) — 目标：%s%s" % (
                    n.get("title") or n.get("id"), n.get("id"), n.get("type") or "node",
                    n.get("status") or "idle", n.get("targetKind") or "local",
                    (" " + str(n.get("target"))) if n.get("target") else ""))
                if n.get("prompt"):
                    lines.append("  - 提示词：" + str(n["prompt"]).replace("\n", " ")[:240])
                if n.get("output"):
                    lines.append("  - 输出：" + str(n["output"]).replace("\n", " ")[:240])
                if n.get("options"):
                    lines.append("  - 选项：" + " / ".join("%s=%s" % (o.get("key"), o.get("label")) for o in n["options"]))
                if n.get("selected"):
                    lines.append("  - 已选路径：" + str(n["selected"]))
            lines.append("")
    edges = doc.get("edges") or []
    if edges:
        lines += ["## 额外连线", ""]
        for e in edges:
            lines.append("- `%s` → `%s`%s" % (e.get("from"), e.get("to"), (" · " + str(e.get("label"))) if e.get("label") else ""))
        lines.append("")
    md = "\n".join(lines).rstrip() + "\n"
    if output:
        open(output, "w", encoding="utf-8").write(md)
        print("已导出 Markdown：" + output)
    else:
        sys.stdout.write(md)
    return 0


def call(method, path, body=None, raw=False):
    url = BASE + path
    data, headers = None, {"Accept": "application/json"}
    if KEY:
        headers["X-API-Key"] = KEY
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=600) as resp:
            payload = resp.read()
            if raw:
                sys.stdout.buffer.write(payload)
                sys.stdout.buffer.write(b"\n")
                return 0
            print(payload.decode("utf-8", errors="replace"))
            return 0
    except urllib.error.HTTPError as e:
        sys.stderr.write("HTTP %d: %s\n" % (e.code, e.read().decode("utf-8", errors="replace")))
        return 1
    except urllib.error.URLError as e:
        sys.stderr.write("连接失败：%s\n" % (e.reason,))
        return 2


def main():
    p = argparse.ArgumentParser(description="TarsSecureGuard 思维导图工具（离线校验/导出 + 网关 HTTP CLI，v5.7.0）")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("layers", help="打印 9 层语义定义（离线）")
    v = sub.add_parser("validate", help="校验本地文件，或传导图 ID 调网关校验")
    v.add_argument("target")
    em = sub.add_parser("export-md", help="把 .mindmap.json 离线导出为 Markdown（离线）")
    em.add_argument("file")
    em.add_argument("-o", "--output", default="")
    sub.add_parser("list", help="列出网关里的导图")
    c = sub.add_parser("create", help="新建故事模板导图")
    c.add_argument("name")
    c.add_argument("--positioning", default="")
    for name in ("get", "layout", "promote", "kb", "export"):
        sp = sub.add_parser(name, help="对指定导图执行 " + name)
        sp.add_argument("id")
        if name == "export":
            sp.add_argument("-o", "--output", default="")
    ctx = sub.add_parser("context", help="输出智能体可读上下文")
    ctx.add_argument("id")
    ctx.add_argument("--format", choices=("markdown", "json"), default="markdown")
    ctx.add_argument("--max-runes", type=int, default=12000)
    r = sub.add_parser("run", help="异步运行整张导图")
    r.add_argument("id")
    r.add_argument("--model", default="")
    r.add_argument("--dry-run", action="store_true")
    ch = sub.add_parser("choose", help="在等待人工选择时选择路径")
    ch.add_argument("id")
    ch.add_argument("key")
    imp = sub.add_parser("import", help="导入导图 JSON 文件")
    imp.add_argument("file")
    sch = sub.add_parser("schedule", help="生成画布流并可选启用定时")
    sch.add_argument("id")
    sch.add_argument("--interval", type=int, default=60)
    sch.add_argument("--goal", default="")
    sch.add_argument("--enable", action="store_true")
    a = p.parse_args()
    if a.cmd == "layers":
        return cmd_layers()
    if a.cmd == "export-md":
        return cmd_export_md(a.file, a.output)
    if a.cmd == "validate":
        if os.path.isfile(a.target):
            return cmd_offline_validate(a.target)
        return call("POST", "/api/mindmaps/" + a.target + "/validate", {})
    if a.cmd == "list":
        return call("GET", "/api/mindmaps")
    if a.cmd == "create":
        return call("POST", "/api/mindmaps", {"name": a.name, "template": "story", "positioning": a.positioning})
    if a.cmd == "get":
        return call("GET", "/api/mindmaps/" + a.id)
    if a.cmd == "layout":
        return call("POST", "/api/mindmaps/" + a.id + "/layout", {})
    if a.cmd == "context":
        return call("GET", "/api/mindmaps/%s/context?format=%s&maxRunes=%d" % (a.id, a.format, a.max_runes), raw=True)
    if a.cmd == "run":
        return call("POST", "/api/mindmaps/" + a.id + "/run", {"model": a.model, "dryRun": a.dry_run})
    if a.cmd == "choose":
        return call("POST", "/api/mindmaps/" + a.id + "/choice", {"optionKey": a.key})
    if a.cmd == "promote":
        return call("POST", "/api/mindmaps/" + a.id + "/promote", {})
    if a.cmd == "kb":
        return call("POST", "/api/mindmaps/" + a.id + "/kb", {})
    if a.cmd == "export":
        if a.output:
            req = urllib.request.Request(BASE + "/api/mindmaps/" + a.id + "/export", headers=({"X-API-Key": KEY} if KEY else {}))
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    data = resp.read()
                open(a.output, "wb").write(data)
                print("已导出 " + a.output + "（" + str(len(data)) + " 字节）")
                return 0
            except (urllib.error.HTTPError, urllib.error.URLError, OSError) as e:
                sys.stderr.write("导出失败：%s\n" % (e,))
                return 1
        return call("GET", "/api/mindmaps/" + a.id + "/export")
    if a.cmd == "import":
        doc = json.load(open(a.file, "r", encoding="utf-8"))
        return call("POST", "/api/mindmaps/import", doc)
    if a.cmd == "schedule":
        body = {"enabled": bool(a.enable), "mode": "interval", "intervalMinutes": a.interval,
                "timezone": "Asia/Shanghai", "goal": a.goal, "model": "", "persona": ""}
        return call("POST", "/api/mindmaps/" + a.id + "/schedule", body)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
