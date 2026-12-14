package main

// waf_nooff_test.go —— v5.5.84 红线：防护层不允许存在"关闭分支"。
//
// 背景：wafCheck 里曾有一条 `if !wafEnabled() { return "" }`。配置载入层会把
// security.wafEnabled=false 纠正回 true，所以正常路径看不出问题；但只要有人
// 在内存态把它改成 false（旧版本热更新、测试、后续重构），WAF 就会整层短路。
// 这条测试把"关不掉"从口号变成可执行断言。

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWAFHasNoOffSwitch(t *testing.T) {
	cfgMu.Lock()
	saved := cfg.Security.WAFEnabled
	cfg.Security.WAFEnabled = false
	cfgMu.Unlock()
	defer func() {
		cfgMu.Lock()
		cfg.Security.WAFEnabled = saved
		cfgMu.Unlock()
	}()

	req := httptest.NewRequest("TRACE", "/api/status", nil)
	reason := wafCheck(req)
	if !strings.Contains(reason, "异常 HTTP 方法") {
		t.Fatalf("WAFEnabled=false 时 wafCheck 返回 %q，期望仍按异常方法拦截——防护层存在关闭分支", reason)
	}
}
