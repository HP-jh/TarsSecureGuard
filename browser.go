package main

import (
	"os/exec"
	"runtime"
)

// v3.2.1：桌面客户端模式标记——true 时不自动打开浏览器（Tauri 壳以 sidecar 拉起网关并传 --no-browser）
var noBrowser = false

func scanNoBrowserFlag(args []string) bool {
	for _, a := range args {
		if a == "--no-browser" || a == "-no-browser" {
			return true
		}
	}
	return false
}
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	cmd.Start()
}

// sensitiveGatewayFiles v4.6.3（安全评审红线）：网关自身安全资产 denylist。
// tars_file_read/write、OpenAPI 本地文档等模型可控路径即使落在 allowedRoots
// 内也不得触及这些文件——否则「写 config.json → watchConfig 2s 热重载」即构成
// 提权/RCE 链路（可打开 defaultKeyAllowed、注入 customTools 端点、关 WAF），
// 读取则泄露 gateway-key.txt 中的轮换密钥。判定基于 Clean 后的绝对路径尾段。
var sensitiveGatewayFiles = []string{"config.json", "gateway-key.txt"}
