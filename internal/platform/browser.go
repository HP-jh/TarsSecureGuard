package platform

import (
	"os/exec"
	"runtime"
)

// OpenBrowser 用系统默认浏览器打开 URL。
//
// 桌面壳（Tauri）不调用这里：它自己拉起网关时带 --no-browser，由调用方决定。
// 出错不返回：打开浏览器失败不该让网关的任何路径失败。
func OpenBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}
