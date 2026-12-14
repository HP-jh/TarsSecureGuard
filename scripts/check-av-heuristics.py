#!/usr/bin/env python3
"""check-av-heuristics.py —— 杀软误报面门禁（v5.5.82）

为什么要有这道门禁：
    v4.7.0 的"安全软件兼容"曾在启动时用 PowerShell 调 Defender 排除命令，
    并在二进制里留下对应字符串。卡巴斯基/火绒/Defender 的启发式把这组
    「无签名 + 隐藏窗口 + 绕过执行策略 + 改安全设置」判成 HEUR:Trojan，
    于是本地 exe 一落盘就被当恶意程序。删掉代码不够，得防它被再写回来。

检查范围：
    *.go（不含 _test.go）、frontend/*.js、*.ps1、install.sh
检查方式：
    子串匹配，命中即 FAIL。docs/ 与 *.md 不扫（那里会引用这些串做说明）。

用法：
    python3 scripts/check-av-heuristics.py            # 正常检查
    python3 scripts/check-av-heuristics.py --self-test # 先验证规则本身有效
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (子串, 说明)。只收"关闭防护 / 动卷影 / 动启动配置"这类高危串。
# -ExecutionPolicy Bypass 不进通用表：安装脚本是给用户手动执行的，.ps1 里
# 出现 Bypass 属于正常工程写法。但程序自己拉起 PowerShell 时没有理由绕过
# 执行策略（tier1 只用 RemoteSigned），所以对 .go 源码单独加一条 GO_RULES。
RULES = [
    ("Add-MpPreference", "向 Defender 添加排除项（关闭防护特征）"),
    ("Set-MpPreference", "修改 Defender 偏好（关闭防护特征）"),
    ("DisableRealtimeMonitoring", "关闭实时防护"),
    ("DisableAntiSpyware", "关闭反间谍"),
    ("vssadmin", "卷影操作（勒索软件常见特征）"),
    ("bcdedit", "改启动配置（提权/关签名常见特征）"),
    ("netsh advfirewall set", "批量改防火墙状态"),
]

# 只扫 .go：程序内联调用 PowerShell 时出现这对 argv，就是在绕过执行策略。
GO_RULES = [
    ('"-ExecutionPolicy", "Bypass"', "程序内联绕过执行策略（杀软启发式特征）"),
]

SKIP_DIRS = {
    ".git", "dist", "node_modules", "target", "docs", "site",
    "__pycache__", "testdata", "vendor",
}
SKIP_SUFFIX = ("_test.go", ".md", ".json", ".log", ".exe", ".syso")
SCAN_SUFFIX = (".go", ".js", ".ps1", ".sh", ".bat")


def iter_files():
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            if name.endswith(SKIP_SUFFIX):
                continue
            if not name.endswith(SCAN_SUFFIX):
                continue
            if name == "check-av-heuristics.py":
                continue
            yield os.path.join(base, name)


def scan():
    hits = []
    for path in iter_files():
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        rel = os.path.relpath(path, ROOT)
        rules = RULES + (GO_RULES if path.endswith(".go") else [])
        for i, line in enumerate(text.splitlines(), 1):
            for pat, why in rules:
                if pat in line:
                    hits.append((rel, i, pat, why, line.strip()[:120]))
    return hits


def hits_in(text, is_go):
    rules = RULES + (GO_RULES if is_go else [])
    return [(p, w) for line in text.splitlines() for p, w in rules if p in line]


def self_test():
    """规则必须能命中样本，且不能把普通写法判成命中。"""
    sample_disable = "exec.Command(\"powershell\", \"-Command\", \"Add-MpPreference -ExclusionPath x\")"
    sample_bypass_go = "cmd := exec.Command(\"powershell\", \"-ExecutionPolicy\", \"Bypass\", \"-EncodedCommand\", x)"
    sample_remote_go = "cmd := exec.Command(\"powershell\", \"-ExecutionPolicy\", \"RemoteSigned\", \"-File\", ps1)"
    sample_install_ps1 = "powershell -ExecutionPolicy Bypass -File install.ps1"
    if not hits_in(sample_disable, True):
        print("SELF-TEST FAIL：规则表失效，命中不了改 Defender 排除的调用")
        return 1
    if not hits_in(sample_bypass_go, True):
        print("SELF-TEST FAIL：GO_RULES 失效，命中不了 Go 源码里的 Bypass")
        return 1
    if hits_in(sample_remote_go, True):
        print("SELF-TEST FAIL：把 RemoteSigned 误判成 Bypass")
        return 1
    if hits_in(sample_install_ps1, False):
        print("SELF-TEST FAIL：安装脚本里的 Bypass 被误判（.ps1 不应套 GO_RULES）")
        return 1
    print("SELF-TEST PASS：能命中改 Defender 排除与 Go 内联 Bypass，且不误判 RemoteSigned / 安装脚本")
    return 0


def main():
    if "--self-test" in sys.argv:
        code = self_test()
        if code:
            return code
    hits = scan()
    if not hits:
        print("杀软误报面：0 处高危调用（只读兼容层，无关闭防护特征串）")
        return 0
    print("杀软误报面：发现 %d 处高危调用" % len(hits))
    for rel, line, pat, why, text in hits:
        print("  %s:%d  %s  —— %s" % (rel, line, pat, why))
        print("      %s" % text)
    print("\n处理方式：兼容层只允许只读检测，把处置交给用户手动完成（见 docs/AV-COMPAT.md）")
    return 1


if __name__ == "__main__":
    sys.exit(main())
