#!/usr/bin/env pwsh
# scripts/check.ps1 —— Windows 本地跑整套门禁的入口（与 CI 共用 scripts/check.sh）。
#
# 为什么需要它：Windows 上 PATH 里的 `bash` 往往是 WSL 的 System32\bash.exe，
# 直接 `bash scripts/check.sh` 会跑进另一个文件系统；而 Git Bash 明明装了。
# 本脚本只做三件事：找到 Git Bash（不是 WSL）、把 go/python 放进 PATH、跑 check.sh。
#
# 用法：
#   pwsh scripts/check.ps1              # 全量
#   pwsh scripts/check.ps1 -Fast        # 跳过交叉编译与顺序测试
#   pwsh scripts/check.ps1 -Attacks     # 额外跑 45 条攻击回归
#   pwsh scripts/check.ps1 -Bash "C:\path\to\bash.exe"
param(
    [switch]$Fast,
    [switch]$Attacks,
    [string]$Bash = ""
)

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot

function Resolve-Bash {
    param([string]$Explicit)
    $candidates = @()
    if ($Explicit) { $candidates += $Explicit }
    if ($env:TSG_BASH) { $candidates += $env:TSG_BASH }
    $candidates += @(
        "$env:LOCALAPPDATA\hermes\git\bin\bash.exe",
        "C:\Program Files\Git\bin\bash.exe",
        "C:\Program Files\Git\usr\bin\bash.exe"
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) { return (Resolve-Path -LiteralPath $c).Path }
    }
    return $null
}

$bashExe = Resolve-Bash -Explicit $Bash
if (-not $bashExe) {
    Write-Error "找不到 Git Bash。装 Git for Windows，或用 -Bash 指定 bash.exe。不要用 System32\bash.exe（那是 WSL）。"
    exit 2
}
if ($bashExe -match '\\System32\\bash\.exe$') {
    Write-Error "解析到的是 WSL 的 bash（$bashExe），不是 Git Bash。请用 -Bash 指定 Git Bash 路径。"
    exit 2
}

function Resolve-Tool {
    param([string]$Name, [string[]]$Fallbacks)
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source) { return Split-Path -Parent $cmd.Source }
    foreach ($f in $Fallbacks) {
        if ($f -and (Test-Path -LiteralPath $f)) { return Split-Path -Parent $f }
    }
    return $null
}

$goDir = Resolve-Tool -Name "go" -Fallbacks @("D:\go1.27\go\bin\go.exe", "D:\go1.25\go\bin\go.exe", "D:\go\bin\go.exe", "C:\Program Files\Go\bin\go.exe")
if (-not $goDir) {
    Write-Error "找不到 go。请安装 Go 1.27+，或把 go.exe 所在目录加进 PATH。"
    exit 2
}
$pyDir = Resolve-Tool -Name "python3" -Fallbacks @("$env:LOCALAPPDATA\Python\bin\python3.exe")
if (-not $pyDir) {
    Write-Error "找不到 python3。门禁里的 .py 检查需要它。"
    exit 2
}

$env:PATH = "$goDir;$pyDir;$env:PATH"

# C:\Users\x -> /c/Users/x
$drive = $repo.Substring(0, 1).ToLower()
$rest = $repo.Substring(2).Replace('\', '/')
$unixRepo = "/$drive$rest"

$flags = @()
if ($Fast) { $flags += "--fast" }
if ($Attacks) { $flags += "--attacks" }
$flagText = ($flags -join ' ')

Write-Host "bash : $bashExe"
Write-Host "go   : $goDir"
Write-Host "repo : $unixRepo"
Write-Host "----- check.sh $flagText -----"

& $bashExe -lc "cd '$unixRepo' && bash scripts/check.sh $flagText"
exit $LASTEXITCODE
