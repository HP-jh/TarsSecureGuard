// Package desktopui 封装“双击即用”独立应用窗口的查找与启动（v5.8.2 从根包抽离）。
// 只使用标准库；优先 Edge/Chrome/Chromium 的 --app 模式，沿用默认浏览器配置。
package desktopui

import (
	"os"
	"os/exec"
	"runtime"
)

// Browsers 返回当前平台可能可用的 Chromium 系浏览器路径（不保证存在）。
func Browsers() []string {
	switch runtime.GOOS {
	case "windows":
		var out []string
		for _, base := range []string{os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramFiles"), os.Getenv("LOCALAPPDATA")} {
			if base == "" {
				continue
			}
			out = append(out,
				base+`\Microsoft\Edge\Application\msedge.exe`,
				base+`\Google\Chrome\Application\chrome.exe`,
			)
		}
		return out
	case "darwin":
		return []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Chromium.app/Contents/MacOS/Chromium",
		}
	default:
		for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable"} {
			if p, err := exec.LookPath(name); err == nil {
				return append([]string{p}, "")
			}
		}
		return nil
	}
}

// TryOpenAppWindow 以 Chromium --app 模式启动独立窗口；成功返回 true。
func TryOpenAppWindow(targetURL string) bool {
	for _, bin := range Browsers() {
		if bin == "" {
			continue
		}
		if _, err := os.Stat(bin); err != nil {
			continue
		}
		args := []string{"--app=" + targetURL, "--window-size=1320,880", "--no-first-run", "--no-default-browser-check"}
		cmd := exec.Command(bin, args...)
		if err := cmd.Start(); err == nil {
			go func() { _ = cmd.Wait() }()
			return true
		}
	}
	return false
}
