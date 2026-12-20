# scripts/build.ps1 - Windows build entry (same flags as CI / Release)
#
# Why this exists: on Windows `go build .` defaults to CGO_ENABLED=1. Without gcc
# installed the build fails with "cgo: C compiler not found". It also embeds the
# local source path and git state, so two machines produce different binaries.
# This script pins CGO=0, -trimpath and -buildvcs=false.
#
# Usage:
#   pwsh scripts/build.ps1
#   pwsh scripts/build.ps1 -Out dist -Version v5.5.83
#   pwsh scripts/build.ps1 -Profile node

param(
    [string]$Out = "dist",
    [string]$Version = "",
    [ValidateSet("full", "node", "sensor")]
    [string]$Profile = "full"
)

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

if (-not $Version) {
    $Version = (git describe --tags --always --dirty 2>$null)
}
if (-not $Version) {
    $line = Select-String -Path (Join-Path (Get-Location) "runtime_globals.go") -Pattern '^var version = "(.+)"' | Select-Object -First 1
    if ($line -and $line.Matches.Count -gt 0) { $Version = $line.Matches[0].Groups[1].Value }
}

# No git (zip download, source tarball) is normal, not an error: leave the
# version alone and let runtime_globals.go supply it. Injecting "dev" here
# would override the real 5.5.x constant with a meaningless string.
$ldflags = "-s -w"
if ($Version) {
    $Version = $Version -replace '^v', ''   # the binary prints its own "v"
    $ldflags = "$ldflags -X main.version=$Version"
} else {
    $Version = "(from source)"
}

$tags = "tsg_$Profile"

New-Item -ItemType Directory -Force -Path $Out | Out-Null
$target = Join-Path $Out "tsg-$Profile-windows-amd64.exe"

$env:CGO_ENABLED = "0"
go build -trimpath -buildvcs=false -tags $tags -ldflags $ldflags -o $target .

if ($LASTEXITCODE -ne 0) {
    Write-Host "BUILD FAILED" -ForegroundColor Red
    exit $LASTEXITCODE
}

$size = [math]::Round((Get-Item $target).Length / 1MB, 1)
Write-Host "built $target  version=$Version  size=${size}MB  cgo=0 trimpath=on buildvcs=off"

# v5.8.1 发布信任链：生成 SHA256SUMS / SBOM.cdx.json / release-manifest.json
& go run ./cmd/tsg-release manifest -dir $Out -version $Version -os windows -arch amd64
if ($LASTEXITCODE -ne 0) {
    Write-Host "RELEASE MANIFEST FAILED" -ForegroundColor Red
    exit $LASTEXITCODE
}
