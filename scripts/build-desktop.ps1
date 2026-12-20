# TarsSecureGuard 桌面客户端本地构建（Windows x64）
# 用法：
#   powershell -ExecutionPolicy Bypass -File scripts/build-desktop.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/build-desktop.ps1 -SidecarSource C:\path\tsg.exe -Bundle nsis
# 说明：
#   - 默认只产 release exe（--no-bundle），速度快，够本地验收 UI
#   - 需要安装包时传 -Bundle nsis（要求 WiX/NSIS 由 Tauri 自动下载）
#   - 本机没有 Go 时，可用 -SidecarSource 指定已交叉编译好的 windows/amd64 的 tsg.exe

param(
  [string]$SidecarSource = "",
  [string]$Bundle = "",
  [switch]$SkipSidecar
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$binDir = Join-Path $root "src-tauri\binaries"
$triple = "x86_64-pc-windows-msvc"
$sidecarName = "tsg-$triple.exe"

function Write-Step($msg) { Write-Host "==> $msg" -ForegroundColor Cyan }

if (-not $SkipSidecar) {
  New-Item -ItemType Directory -Force -Path $binDir | Out-Null
  if ($SidecarSource) {
    if (-not (Test-Path $SidecarSource)) { throw "sidecar 源文件不存在: $SidecarSource" }
    Copy-Item $SidecarSource (Join-Path $binDir $sidecarName) -Force
    Write-Step "已复制 sidecar: $sidecarName"
  } else {
    $go = Get-Command go -ErrorAction SilentlyContinue
    if (-not $go) { throw "本机无 go；请用 -SidecarSource 指定预编译的 windows/amd64 tsg.exe" }
    Write-Step "编译 Go sidecar (windows/amd64)"
    Push-Location $root
    try {
      $env:CGO_ENABLED = "0"
      $env:GOOS = "windows"
      $env:GOARCH = "amd64"
      & go build -trimpath -buildvcs=false -ldflags "-s -w" -o (Join-Path $binDir $sidecarName) .
      if ($LASTEXITCODE -ne 0) { throw "go build 失败" }
    } finally {
      Pop-Location
      Remove-Item Env:CGO_ENABLED,Env:GOOS,Env:GOARCH -ErrorAction SilentlyContinue
    }
  }
}

$sidecar = Join-Path $binDir $sidecarName
if (-not (Test-Path $sidecar)) { throw "缺少 sidecar: $sidecar" }
Write-Step ("sidecar " + [math]::Round((Get-Item $sidecar).Length / 1MB, 2) + " MB")

Write-Step "安装/调用 Tauri CLI 2.x"
Push-Location $root
try {
  # 前端资源由 tauri-codegen 在编译期嵌入：先清应用 crate 的 build 缓存，确保改了 frontend/ 也一定重新嵌入
  & cargo clean -p tsg-desktop 2>&1 | Out-Null
  $tauriArgs = @("build", "--no-bundle")
  if ($Bundle) { $tauriArgs = @("build", "--bundles", $Bundle) }
  & npm exec --yes --package "@tauri-apps/cli@^2" -- tauri @tauriArgs
  if ($LASTEXITCODE -ne 0) { throw "tauri build 失败（退出码 $LASTEXITCODE）" }
} finally {
  Pop-Location
}

$exe = Join-Path $root "src-tauri\target\release\tarssecureguard.exe"
if (-not (Test-Path $exe)) {
  $candidates = Get-ChildItem (Join-Path $root "src-tauri\target\release") -Filter "*.exe" -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -notmatch "build|setup" }
  $exe = ($candidates | Select-Object -First 1).FullName
}
if (-not $exe -or -not (Test-Path $exe)) { throw "未找到构建产物 exe" }
Write-Step ("构建完成: " + $exe + "  " + [math]::Round((Get-Item $exe).Length / 1MB, 2) + " MB")
Write-Output $exe
