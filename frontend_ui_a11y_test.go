package main

// v5.5.45：前端可访问性回归。这些约束在浏览器里靠肉眼很难守住：
// 导航项一旦被改回 div，键盘和读屏就同时失去入口；toast 没 aria-live，
// 读屏用户听不到任何操作结果；弹窗没有 dialog 语义与 Esc 关闭，
// 键盘用户会被困在遮罩里。用文本断言把这些"结构"钉住。

import (
	"os"
	"strings"
	"testing"
)

func frontendIndex(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("frontend/index.html")
	if err != nil {
		t.Fatalf("读取前端入口失败：%v", err)
	}
	return string(b)
}

func TestFrontendToastIsAnnounced(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`id="toast-container" role="status"`,
		`aria-live="polite"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("toast 容器缺少 %q：读屏听不到操作结果", want)
		}
	}
}

func TestFrontendNavIsKeyboardReachable(t *testing.T) {
	html := frontendIndex(t)
	if strings.Contains(html, `<div class="nav-item${active}"`) {
		t.Error("导航项被改回了 div：键盘无法聚焦、读屏不报为可操作")
	}
	for _, want := range []string{
		`<button type="button" class="nav-item${active}"`,
		`aria-current="page"`,
		`aria-label="主导航"`,
		`button.nav-item {`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("导航可访问性缺少 %q", want)
		}
	}
}

func TestFrontendDialogHasSemanticsAndEscape(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`role="dialog"`,
		`aria-modal="true"`,
		`aria-labelledby="key-dlg-title"`,
		`id="key-dlg-title"`,
		`function closeKeyDialog()`,
		`keyDlgReturnFocus`,
		`e.key === 'Escape'`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("弹窗可访问性缺少 %q", want)
		}
	}
	if strings.Contains(html, `const dlg = document.getElementById('key-dlg');
    if (dlg) dlg.style.display = 'none';`) {
		t.Error("弹窗仍直接隐藏、未走 closeKeyDialog：焦点回不到触发按钮")
	}
}

func TestFrontendSearchTriggerIsButton(t *testing.T) {
	html := frontendIndex(t)
	if strings.Contains(html, `<div class="search-pill"`) {
		t.Error("搜索入口仍是 div：键盘无法聚焦")
	}
	if !strings.Contains(html, `<button type="button" class="search-pill"`) {
		t.Error("搜索入口应为 button")
	}
	if !strings.Contains(html, `role="main"`) {
		t.Error("主内容区缺少 role=main：读屏无法跳读")
	}
}
