package main

// ===================== v5.5.82 安全软件兼容（只读版） =====================
//
// 背景：v4.7.0 这层做的是"自动把自己加进 Defender 排除列表 + 写注册表信任键"。
// 这条路在安全软件眼里是典型的"关闭防护"（T1562.001）特征：无签名二进制启动后
// 立刻用带绕过执行策略参数的 PowerShell 去调 Defender 排除命令，还隐藏窗口。
// 卡巴斯基、火绒、Defender 都会据此判 HEUR:Trojan / HEUR:HackTool——误报是这么来的。
//
// v5.5.82 起改成只读：
//   1. 只检测常见安全软件进程，不发任何命令去改系统安全设置
//   2. 不自称"已受信任"：JSON 里 defenderExcluded / trustedRegistered 固定 false，仅为兼容老前端
//   3. 读自身 PE 证书表判断有没有 Authenticode 签名块（有签名块不等于证书可信，只作为提示）
//   4. 把"用户该怎么办"写成 manualSteps，交给用户自己动手；程序不代劳

import (
	"debug/pe"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sync"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// AVCompatStatus 安全软件兼容状态（只读快照）
type AVCompatStatus struct {
	Platform         string   `json:"platform"`
	DetectedAVs      []string `json:"detectedAVs"`
	Vendors          []string `json:"vendors"`
	SelfPath         string   `json:"selfPath"`
	Signed           string   `json:"signed"`           // present | none | unknown
	AutoSystemChange bool     `json:"autoSystemChange"` // 恒 false：本程序不改系统安全设置
	ManualSteps      []string `json:"manualSteps"`

	// 兼容 v4.7.0 的字段名，语义固定为 false（不自动加排除、不写信任键）
	DefenderExcluded  bool `json:"defenderExcluded"`
	TrustedRegistered bool `json:"trustedRegistered"`
}

var (
	avCompatMu    sync.RWMutex
	avCompatCache *AVCompatStatus
)

// initAVCompat 初始化安全软件兼容模块（只读扫描，幂等）
func initAVCompat() {
	status := scanAVCompat()
	avCompatMu.Lock()
	avCompatCache = &status
	avCompatMu.Unlock()

	if len(status.DetectedAVs) > 0 {
		logMsg(fmt.Sprintf("[avcompat] 检测到安全软件: %v（只读检测，未修改任何系统设置）", status.DetectedAVs))
		auditLog("AVCOMPAT_SCAN", "system", fmt.Sprintf("detected=%v vendors=%v signed=%s",
			status.DetectedAVs, status.Vendors, status.Signed))
	}
}

// scanAVCompat 执行一次兼容性扫描
func scanAVCompat() AVCompatStatus {
	status := AVCompatStatus{
		Platform:         runtime.GOOS,
		DetectedAVs:      []string{},
		Vendors:          []string{},
		AutoSystemChange: false,
		ManualSteps:      []string{},
	}

	// 获取自身路径
	if ex, err := os.Executable(); err == nil {
		status.SelfPath = ex
	} else {
		status.SelfPath = filepath.Join(appDir(), "tsg")
	}

	status.Signed = detectSelfSignature()
	scanAVCompatPlatform(&status)
	status.ManualSteps = avManualSteps(status.Vendors, status.SelfPath, status.Signed)

	return status
}

// detectSelfSignature 判断自身 PE 有没有 Authenticode 签名块。
//
// 只读安全目录表的指针，不做证书链校验——"有签名块"只说明这个文件被签过，
// 不说明证书可信。status.Signed 的三种取值就是为了不把这件事说过头。
func detectSelfSignature() string {
	if runtime.GOOS != "windows" {
		return "unknown"
	}
	exe, err := os.Executable()
	if err != nil {
		return "unknown"
	}
	f, err := pe.Open(exe)
	if err != nil {
		return "unknown"
	}
	defer f.Close()

	// IMAGE_DIRECTORY_ENTRY_SECURITY = 4，debug/pe 没有导出这个常量
	const secDir = 4
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		if len(oh.DataDirectory) <= secDir {
			return "none"
		}
		if oh.DataDirectory[secDir].VirtualAddress == 0 || oh.DataDirectory[secDir].Size == 0 {
			return "none"
		}
		return "present"
	case *pe.OptionalHeader32:
		if len(oh.DataDirectory) <= secDir {
			return "none"
		}
		if oh.DataDirectory[secDir].VirtualAddress == 0 || oh.DataDirectory[secDir].Size == 0 {
			return "none"
		}
		return "present"
	}
	return "unknown"
}

// avManualSteps 生成给用户看的处置步骤。不含任何"程序代劳"的动作。
func avManualSteps(vendors []string, selfPath, signed string) []string {
	steps := []string{}
	has := func(v string) bool {
		for _, x := range vendors {
			if x == v {
				return true
			}
		}
		return false
	}

	if has("kaspersky") {
		steps = append(steps,
			"卡巴斯基：设置 → 安全 → 威胁与排除 → 管理排除项，把 "+selfPath+" 加进去；若已被隔离，先在「隔离区」恢复再排除")
	}
	if has("defender") {
		steps = append(steps,
			"Windows 安全中心 → 病毒和威胁防护 → 管理设置 → 排除项 → 添加文件，选 "+selfPath)
	}
	if has("360") {
		steps = append(steps, "360：木马查杀 → 信任区 → 添加文件，选 "+selfPath)
	}
	if has("huorong") {
		steps = append(steps, "火绒：设置 → 信任区 → 添加文件，选 "+selfPath)
	}
	if len(steps) == 0 {
		steps = append(steps, "把 "+selfPath+" 加入安全软件的信任区 / 白名单")
	}
	if signed == "none" {
		steps = append(steps,
			"该二进制没有 Authenticode 签名，未知发布者更容易被启发式拦截；长期解法是给发布包做代码签名，并把样本提交给厂商申诉误报")
	} else if signed == "unknown" {
		steps = append(steps, "当前平台读不到 PE 签名信息，无法判断发布者签名状态")
	}
	return steps
}

// handleAVCompatStatus HTTP handler
func handleAVCompatStatus(w http.ResponseWriter, r *http.Request) {
	avCompatMu.RLock()
	status := avCompatCache
	avCompatMu.RUnlock()
	if status == nil {
		s := scanAVCompat()
		status = &s
	}
	kernel.WriteJSON(w, status)
}

// avCompatLog 兼容层日志。Windows 侧（av_compat_windows.go）仍在使用，
// deadcode 在 linux 构建下看不见这条引用，不能按"无引用"处理。
func avCompatLog(msg string) {
	logMsg("[avcompat] " + msg)
	fileLog("tars", "[avcompat] "+msg)
}
