//go:build windows

package platform

// windows_hardening.go —— W1/W3 优化项：Windows 加固状态只读采集。
//
// 边界声明（和本包其它文件同样严格）：
//   - 全部命令是常量字面量，零外部输入，零修改性操作；
//   - 任一子项失败不拖垮整体：对应字段取 -1/unknown 并在 Note 里说人话；
//   - 5157（WFP 出站拦截事件）在 Security 通道，无管理员时显式标 -1。

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

// hardeningScript 常量脚本：Defender 状态 / ASR 规则 / VBS(Credential Guard) / RunAsPPL。
const hardeningScript = `$r=[ordered]@{};` +
	`try{$d=Get-MpComputerStatus -ErrorAction Stop;$r.DefenderEnabled=[bool]$d.AntivirusEnabled;$r.Rt=[bool]$d.RealTimeProtectionEnabled}` +
	`catch{$r.DefenderEnabled=$false;$r.Rt=$false};` +
	`try{$p=Get-MpPreference -ErrorAction Stop;$ids=@($p.AttackSurfaceReductionRules_Ids);$r.Asr=$ids.Count;$r.AsrIds=$ids}` +
	`catch{$r.Asr=-1;$r.AsrIds=@()};` +
	`try{$dg=Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop;` +
	`$r.Vbs=[int]$dg.VirtualizationBasedSecurityStatus;$r.CG=($dg.SecurityServicesRunning -contains 2)}` +
	`catch{$r.Vbs=-1;$r.CG=$false};` +
	`try{$lsa=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\LSA' -ErrorAction Stop).RunAsPPL;$r.Ppl="$lsa"}` +
	`catch{$r.Ppl='unknown'};` +
	`$r|ConvertTo-Json -Compress`

func (windowsProvider) Hardening(ctx context.Context) (HardeningReport, error) {
	rep := HardeningReport{Platform: "windows", ASRRules: -1, VBSStatus: -1, RunAsPPL: "unknown", WFPRecentBlocks: -1}

	var v struct {
		DefenderEnabled bool
		Rt              bool
		Asr             int
		AsrIds          []string
		Vbs             int
		CG              bool
		Ppl             string
	}
	out, err := psJSON(ctx, hardeningScript)
	if err != nil {
		rep.Note = "PowerShell 不可用，加固状态全部未知：" + err.Error()
		return rep, nil // 采集不了不是权限问题，整体仍是合法报告
	}
	if json.Unmarshal([]byte(singleJSON(out)), &v) == nil {
		rep.DefenderEnabled = v.DefenderEnabled
		rep.RealtimeProtection = v.Rt
		rep.ASRRules = v.Asr
		rep.ASRIDs = v.AsrIds
		rep.VBSStatus = v.Vbs
		rep.CredentialGuard = v.CG
		if v.Ppl != "" {
			rep.RunAsPPL = v.Ppl
		}
	}

	// W3：WFP 出站拦截（事件 5157）近期条数。Security 通道需要管理员，
	// 普通权限下 wevtutil 失败 → 显式 -1 + Note，不冒充 0。
	rep.WFPRecentBlocks, rep.Note = countWFPBlocks(ctx, rep.Note)
	return rep, nil
}

// countWFPBlocks 统计 Security 通道里最近的事件 5157（Windows Filtering
// Platform 阻止出站连接）。返回 (条数, 追加说明)；不可读时条数为 -1。
func countWFPBlocks(ctx context.Context, note string) (int, string) {
	out, err := run(ctx, "wevtutil", "qe", "Security",
		"/q:*[System[(EventID=5157)]]", "/c:100", "/rd:true", "/f:text")
	if err != nil || strings.TrimSpace(out) == "" {
		return -1, joinNote(note, "5157 事件需要管理员权限读取 Security 通道")
	}
	n := 0
	for _, rec := range parseWevtutilText(out, 100) {
		if rec.ID == "5157" {
			n++
		}
	}
	return n, note
}

func joinNote(a, b string) string {
	if a == "" {
		return b
	}
	return a + "；" + b
}

var _ = strconv.Itoa // 保留 strconv，供后续增量字段使用
