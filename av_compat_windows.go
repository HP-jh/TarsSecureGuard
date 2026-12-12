//go:build windows

package main

import (
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

// 常见安全软件进程名（不带 .exe）。只用于 tasklist 只读探测。
var knownAVProcesses = []string{
	// 卡巴斯基（本轮主角）：avp 是主进程，avpui 是界面，kavfs 是文件反病毒服务
	"avp", "avpui", "kavfs", "kavfsslp", "klnagent",
	// 360
	"360Safe", "360Tray", "QHSafeTray", "QHActiveDefense",
	// 火绒
	"HipsTray", "HipsMain", "HipsDaemon",
	// Windows Defender
	"MsMpEng", "MpCmdRun", "SecurityHealthService",
	// 其他国际杀软
	"avast", "avgsvc", "mcshield", "ccsvchst", "ekrn", "bdagent",
}

// avVendor 把进程名归到厂商，供 manualSteps 选对应排除路径。
func avVendor(proc string) string {
	switch proc {
	case "avp", "avpui", "kavfs", "kavfsslp", "klnagent":
		return "kaspersky"
	case "360Safe", "360Tray", "QHSafeTray", "QHActiveDefense":
		return "360"
	case "HipsTray", "HipsMain", "HipsDaemon":
		return "huorong"
	case "MsMpEng", "MpCmdRun", "SecurityHealthService":
		return "defender"
	}
	return ""
}

// scanAVCompatPlatform 只读扫描：问 tasklist 谁在跑，然后归类。
// 这里不写注册表、不改安全设置、不调 PowerShell——保持二进制里没有"关闭防护"特征串。
func scanAVCompatPlatform(status *AVCompatStatus) {
	seen := map[string]bool{}
	for _, proc := range knownAVProcesses {
		if !isProcessRunning(proc) {
			continue
		}
		status.DetectedAVs = append(status.DetectedAVs, proc)
		if v := avVendor(proc); v != "" && !seen[v] {
			seen[v] = true
			status.Vendors = append(status.Vendors, v)
		}
	}
	if len(status.DetectedAVs) > 0 {
		avCompatLog(fmt.Sprintf("只读检测到 %d 个安全软件进程（vendors=%v），未修改系统设置",
			len(status.DetectedAVs), status.Vendors))
	}
}

// isProcessRunning 用 tasklist 精确匹配进程名。输出按行比对，避免子串误命中
// （名字 avp 会命中 avpui，所以要求整行 IMAGENAME 恰好等于目标）。
func isProcessRunning(name string) bool {
	cmd := exec.Command("tasklist", "/FI", fmt.Sprintf("IMAGENAME eq %s.exe", name), "/FO", "CSV", "/NH")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return false
	}
	want := strings.ToLower(name + ".exe")
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "INFO:") {
			continue
		}
		// CSV 首列是 "avp.exe"
		first := strings.TrimPrefix(strings.SplitN(line, ",", 2)[0], `"`)
		first = strings.TrimSuffix(first, `"`)
		if strings.EqualFold(first, want) {
			return true
		}
	}
	return false
}
