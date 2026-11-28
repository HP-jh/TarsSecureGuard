#!/usr/bin/env python3
"""render-site.py —— 把 site/ 的模板占位符填上最新 Release 的数据，输出到 _site/。

历史背景：pages.yml 一直在调用这个脚本，但仓库里从来没有它，导致 Deploy GitHub Pages
每次都失败（build 阶段第一步就找不到文件）。这个脚本补上了缺失的那一环。

不用 Jinja 之类的依赖：站点里只有五个占位符（{{VERSION}} {{RELEASE_DATE}}
{{ASSETS_TABLE}} {{CHECKSUMS}} {{RELEASE_NOTES}}），用 str.replace 就够了，也避免 Actions 里装包。

取数口径：优先读 GITHUB_REF 对应的 tag，其次退回 latest release，再退到 release 列表
最新一条（含 prerelease，因为当前发的是 rc）；全拿不到时保留占位符并给 warning，
站点照样能部署（宁可有空表，也不要把整站构建挂掉）。
"""

import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request

SITE = os.environ.get("SITE_DIR", "site")
OUT = os.environ.get("OUT_DIR", "_site")
REPO = os.environ.get("GITHUB_REPOSITORY", "HP-jh/TarsSecureGuard")


def api(path):
    url = f"https://api.github.com/repos/{REPO}{path}"
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "User-Agent": "tsg-render-site",
    })
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def fetch_text(url):
    req = urllib.request.Request(url, headers={"User-Agent": "tsg-render-site"})
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.read().decode("utf-8", "replace")


def newest_tags(limit=8):
    """按版本号倒序列出远端 tag，去掉 ^{} 解引用行。

    用 git 而不是 REST 列表接口：仓库里有几百条历史 draft release，
    列表前几页全是没有正文的草稿，翻不到真正的新版本。
    """
    try:
        out = subprocess.run(
            ["git", "ls-remote", "--tags", "--sort=-version:refname", "origin"],
            capture_output=True, text=True, timeout=30, check=True,
        ).stdout
    except Exception as e:  # noqa: BLE001
        print(f"warn: git ls-remote -> {e}", file=sys.stderr)
        return []
    tags = []
    for line in out.splitlines():
        ref = line.split("\t")[-1]
        tag = ref.replace("refs/tags/", "").replace("^{}", "")
        if tag and tag not in tags:
            tags.append(tag)
    return tags[:limit]


def release_by_tag(tag):
    try:
        rel = api(f"/releases/tags/{tag}")
        if rel and not rel.get("draft"):
            return rel
    except Exception as e:  # noqa: BLE001
        print(f"warn: /releases/tags/{tag} -> {e}", file=sys.stderr)
    return None


def pick_release():
    """具体 tag -> 版本倒序 tags 里第一个有正式 release 的 -> latest。

    只用 /releases/latest 不够：它按设计跳过 prerelease，而仓库当前发
    v5.0.0-rc.N，取 latest 会退回上一版稳定版，站点显示旧版本。
    tag 也可能只有标签没有 release（如 v5.1.0-rc.1），所以要逐个试。
    """
    ref = os.environ.get("GITHUB_REF_NAME", "")
    if ref and ref.startswith("v"):
        rel = release_by_tag(ref)
        if rel:
            return rel

    for tag in newest_tags():
        if tag == ref:
            continue
        rel = release_by_tag(tag)
        if rel:
            print(f"note: 选用 tag {tag} 的 release", file=sys.stderr)
            return rel

    try:
        rel = api("/releases/latest")
        if rel and rel.get("tag_name"):
            return rel
    except Exception as e:  # noqa: BLE001
        print(f"warn: /releases/latest -> {e}", file=sys.stderr)
    return None


def platform_label(name):
    low = name.lower()
    for key, label in (
        ("windows", "Windows"),
        ("darwin", "macOS"),
        ("linux", "Linux"),
        ("android", "Android"),
    ):
        if key in low:
            return label
    if low.endswith((".dmg",)):
        return "macOS"
    if low.endswith((".deb", ".rpm", ".appimage")):
        return "Linux"
    if low.endswith((".exe", ".msi")):
        return "Windows"
    if low.endswith(".apk"):
        return "Android"
    return "其他"


def arch_label(name):
    low = name.lower()
    if "arm64" in low or "aarch64" in low:
        return "arm64"
    if "amd64" in low or "x64" in low or "x86_64" in low:
        return "amd64"
    return "—"


def _fmt(n, unit):
    return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"


def build_assets_table(rel):
    if not rel:
        return "<p>（暂无发布产物）</p>"
    rows = []
    for a in rel.get("assets", []):
        name = a["name"]
        if name.upper().startswith("SHA256SUMS"):
            continue
        rows.append(
            "      <tr>"
            f"<td>{platform_label(name)}</td><td>{arch_label(name)}</td>"
            f"<td><a href=\"{a['browser_download_url']}\">{name}</a></td>"
            f"<td>{_fmt(a.get('size', 0), 'MB' if a.get('size', 0) >= 1024*1024 else 'B')}</td>"
            "</tr>"
        )
    if not rows:
        return "<p>（暂无发布产物）</p>"
    head = ("<table><thead><tr><th>平台</th><th>架构</th><th>文件</th><th>大小</th></tr></thead>"
            "<tbody>")
    return head + "\n" + "\n".join(rows) + "\n  </tbody></table>"


def build_checksums(rel):
    if not rel:
        return "（暂无校验文件）"
    for a in rel.get("assets", []):
        if a["name"].upper().startswith("SHA256SUMS"):
            try:
                return fetch_text(a["browser_download_url"]).strip()
            except Exception as e:  # noqa: BLE001
                print(f"warn: checksums -> {e}", file=sys.stderr)
                break
    return "（暂无校验文件）"


def build_notes(rel):
    """Release 说明放进 <pre>：转义 HTML，保留换行即可。"""
    if not rel:
        return "（暂无发布说明）"
    body = (rel.get("body") or "").strip()
    if not body:
        return "（暂无发布说明）"
    body = body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return body[:8000]


def main():
    rel = pick_release()
    version = (rel or {}).get("tag_name", "—")
    date = ((rel or {}).get("published_at") or "")[:10] or "—"
    table = build_assets_table(rel)
    checks = build_checksums(rel)
    notes = build_notes(rel)

    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    os.makedirs(OUT, exist_ok=True)
    text_ext = (".html", ".json", ".xml", ".txt", ".js", ".css")
    for root, _, files in os.walk(SITE):
        relroot = os.path.relpath(root, SITE)
        outdir = OUT if relroot == "." else os.path.join(OUT, relroot)
        os.makedirs(outdir, exist_ok=True)
        for fn in files:
            src = os.path.join(root, fn)
            dst = os.path.join(outdir, fn)
            if not fn.endswith(text_ext):
                shutil.copy2(src, dst)
                continue
            with open(src, "r", encoding="utf-8") as f:
                text = f.read()
            text = (text
                    .replace("{{VERSION}}", version.lstrip("v") if version != "—" else version)
                    .replace("{{RELEASE_DATE}}", date)
                    .replace("{{ASSETS_TABLE}}", table)
                    .replace("{{CHECKSUMS}}", checks)
                    .replace("{{RELEASE_NOTES}}", notes))
            with open(dst, "w", encoding="utf-8") as f:
                f.write(text)
            print(f"  rendered {os.path.join(relroot, fn) if relroot != '.' else fn}")

    # 残留占位符检查：宁可报出来，也不要把 {{...}} 直接发到线上
    leftovers = []
    for root, _, files in os.walk(OUT):
        for fn in files:
            if not fn.endswith((".html", ".json", ".xml", ".txt")):
                continue
            p = os.path.join(root, fn)
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for m in re.finditer(r"\{\{[A-Z_]+\}\}", f.read()):
                    leftovers.append(f"{p}: {m.group(0)}")
    if leftovers:
        print("::warning::仍有未替换占位符：" + "; ".join(leftovers[:5]))
    print(f"== 版本 {version}，发布日期 {date}，产物表已生成 ==")


if __name__ == "__main__":
    main()
