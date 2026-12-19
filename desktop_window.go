package main

// desktop_window.go —— v5.8.0 双击即用的独立应用窗口。
// 优先用本机 Edge/Chrome 的 --app 模式打开无地址栏窗口（沿用默认浏览器配置，不创建新 profile），
// 找不到时再尝试已安装的 Tauri 客户端，最后回退系统默认浏览器。

import (
	"os"
	"os/exec"
	"runtime"
)

func appWindowBrowsers() []string {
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

// tryOpenAppWindow 以 Chromium --app 模式启动独立窗口；成功返回 true。
func tryOpenAppWindow(targetURL string) bool {
	for _, bin := range appWindowBrowsers() {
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

// openDesktopSurface 优先独立应用窗口；存在显式 --launch-client 或未找到 Chromium 时回退 Tauri/默认浏览器。
func openDesktopSurface(targetURL string) bool {
	if launchClient {
		if detectDesktopClient() && launchDesktopClient() {
			return true
		}
	}
	if tryOpenAppWindow(targetURL) {
		return true
	}
	if detectDesktopClient() && launchDesktopClient() {
		return true
	}
	return false
}
