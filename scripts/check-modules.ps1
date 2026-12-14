# scripts/check-modules.ps1 - Windows parity for scripts/check-modules.sh
#
# Same contract, no bash required:
#   1. every internal/* and pkg/* package must build on its own;
#   2. every package must compile its tests on its own (go test -c);
#   3. pkg/* may only depend on whitelisted internal/* packages;
#   4. the nine required modules must still exist.
#
# Usage: pwsh scripts/check-modules.ps1

$ErrorActionPreference = "Stop"
Set-Location (Split-Path $PSScriptRoot -Parent)

$failed = 0
function Ok($m)  { Write-Host "  PASS  $m" -ForegroundColor Green }
function Bad($m) { Write-Host "  FAIL  $m" -ForegroundColor Red; $script:failed = 1 }

$modules = @(go list ./internal/... ./pkg/... 2>$null)
if ($modules.Count -eq 0) {
    Bad "go list ./internal/... ./pkg/... returned nothing"
    exit 1
}

$n = 0
foreach ($m in $modules) {
    $short = $m -replace '^github\.com/HP-jh/TarsSecureGuard/', ''
    $out = & go build $m 2>&1
    if ($LASTEXITCODE -ne 0) {
        Bad "build $short"
        $out | Select-Object -First 4 | ForEach-Object { "        $_" }
        continue
    }
    $tmp = Join-Path $env:TEMP ("tsg-test-" + [guid]::NewGuid().ToString('N') + ".exe")
    $out = & go test -c -o $tmp $m 2>&1
    if ($LASTEXITCODE -ne 0) {
        Bad "test-build $short"
        $out | Select-Object -First 4 | ForEach-Object { "        $_" }
        Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
        continue
    }
    Remove-Item -LiteralPath $tmp -ErrorAction SilentlyContinue
    $n++
}
if ($n -gt 0) { Ok "$n modules compile independently (build + test compile)" }

$allow = [ordered]@{
    'mcp'             = @('platform', 'sandbox')
    'obsidian'        = @('kernel')
    'voicecorrection' = @('kernel')
    'data'            = @()
    'install'         = @()
    'interop'         = @()
    'kb'              = @()
    'update'          = @()
    'mcp/community'   = @('kernel')
}
foreach ($pkg in $allow.Keys) {
    if (-not (Test-Path -LiteralPath "pkg/$pkg")) { continue }
    $deps = @(& go list -deps "./pkg/$pkg" 2>$null) |
        Where-Object { $_ -match 'TarsSecureGuard/internal/' } |
        ForEach-Object { ($_ -split '/internal/')[1] } |
        Select-Object -Unique
    foreach ($d in $deps) {
        if ($allow[$pkg] -notcontains $d) { Bad "pkg/$pkg depends on internal/$d (not whitelisted)" }
    }
}
Ok "pkg -> internal boundary"

$required = @(
    'internal/defense', 'internal/policy', 'internal/secret', 'internal/sandbox',
    'internal/state', 'internal/kernel', 'internal/guard', 'internal/injection',
    'internal/core/audit'
)
$missing = 0
foreach ($m in $required) {
    & go list "./$m" *> $null
    if ($LASTEXITCODE -ne 0) { Bad "required module missing: $m"; $missing = 1 }
}
if ($missing -eq 0) { Ok "9 required modules present" }

Write-Host "== result =="
if ($failed -ne 0) {
    Write-Host "HAS FAILURE"
    exit 1
}
Write-Host "ALL PASS"
