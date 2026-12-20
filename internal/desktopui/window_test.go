package desktopui

import "testing"

func TestBrowsersDoesNotPanic(t *testing.T) {
	// 平台相关；只断言调用稳定、不依赖本机实际安装浏览器。
	_ = Browsers()
	if TryOpenAppWindow("") {
		// 空 URL 不应成功拉起真实浏览器；若 CI 环境有特殊包装器，至少确保没有崩。
		t.Log("unexpected browser launch for empty URL")
	}
}
