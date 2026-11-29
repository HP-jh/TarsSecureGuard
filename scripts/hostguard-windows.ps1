<#
hostguard-windows.ps1 —— Windows 侧宿主防护姿态与"只圈 agent"的临时出站阻断。

重要限制（必须说清）：
  Windows 防火墙规则只按"程序路径"匹配，挡不住 agent 拉起的 curl.exe/pwsh.exe 等子进程。
  真正的进程树级约束要靠 AppContainer/LPAC 令牌启动 agent（子进程继承容器令牌，
  没有 internetClient 能力即无网络）。AppContainer 启动器列在 P2，本脚本只做：
    1) Status：读三档 profile 的默认策略、规则量、公开监听面；
    2) Apply：给指定 agent 可执行文件加"出站阻止"规则（仅本体，子进程不受约束）；
    3) Undo：删除该规则。
  这不是终局方案，别把它当"进程树已隔离"的证据。

用法：
  powershell -NoProfile -File scripts/hostguard-windows.ps1 -Mode Status
  powershell -NoProfile -File scripts/hostguard-windows.ps1 -Mode Apply -AgentPath "C:\...\tsg.exe"
  powershell -NoProfile -File scripts/hostguard-windows.ps1 -Mode Undo
#>
param(
  [ValidateSet('Status','Apply','Undo')] [string]$Mode = 'Status',
  [string]$AgentPath = '',
  [string]$RuleName = 'TSG-Agent-Deny-Out'
)

$ErrorActionPreference = 'Stop'

function Show-Status {
  $profiles = Get-NetFirewallProfile -PolicyStore ActiveStore |
    Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
  $profiles | Format-Table -AutoSize | Out-String | Write-Host

  $public = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') } |
    Select-Object LocalAddress, LocalPort, OwningProcess -Unique
  if ($public) {
    Write-Host "非回环监听（$($public.Count) 个）："
    $public | Format-Table -AutoSize | Out-String | Write-Host
    Write-Host "建议：本地模型/工具服务应绑 127.0.0.1；远程访问走反代鉴权或 VPN。"
  } else {
    Write-Host "无非回环监听。"
  }

  $rule = Get-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
  if ($rule) {
    Write-Host "已存在规则 $RuleName：$($rule.Action) / $($rule.Direction) / enabled=$($rule.Enabled)"
  } else {
    Write-Host "规则 $RuleName 未安装。"
  }
}

function Apply-Deny {
  if (-not $AgentPath) { throw 'Apply 需要 -AgentPath（agent 可执行文件绝对路径）' }
  if (-not (Test-Path $AgentPath)) { throw "路径不存在: $AgentPath" }

  Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
  New-NetFirewallRule -DisplayName $RuleName -Direction Outbound `
    -Program $AgentPath -Action Block -Profile Any `
    -Description 'TSG host guard: block outbound for agent binary (children NOT covered)' | Out-Null
  Write-Host "已添加出站阻止：$AgentPath"
  Write-Host "回滚：powershell -NoProfile -File scripts/hostguard-windows.ps1 -Mode Undo"
  Write-Host "注意：子进程（curl/pwsh）不在此规则内，进程树隔离仍需 AppContainer（P2）。"
}

function Undo-Deny {
  Remove-NetFirewallRule -DisplayName $RuleName -ErrorAction SilentlyContinue
  Write-Host "已删除规则 $RuleName（若原本不存在则无变化）"
}

switch ($Mode) {
  'Status' { Show-Status }
  'Apply'  { Apply-Deny }
  'Undo'   { Undo-Deny }
}
