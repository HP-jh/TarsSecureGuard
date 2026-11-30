package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// TestWafURLLongTailCoverage：v5.5.9 的归一化把待扫串硬截到 8KB，
// 攻击者只要在 payload 前面垫够填充，payload 就落进被丢弃的那一截。
// 这里钉住两件事：尾部 payload 必须命中、整串 ≤16KB 时不留缝。
func TestWafURLLongTailCoverage(t *testing.T) {
	pad := strings.Repeat("a", 9000)
	cases := []struct {
		name string
		in   string
	}{
		{"尾部 SQL（超 8KB）", pad + " 1' UNION SELECT 1,2"},
		{"头尾各半（15KB 内）", "q=/etc/passwd" + pad + " x=1' UNION SELECT 1"},
		{"尾部双层编码穿越", pad + " f=%252e%252e%252fetc"},
	}
	for _, c := range cases {
		if reason := wafMatchURL(c.in); reason == "" {
			t.Fatalf("%s 未被识别：len=%d", c.name, len(c.in))
		}
	}

	// 根因钉死：旧实现把整串归一化后硬截 8KB，尾部 payload 直接消失。
	// 这条断言一旦变红，说明归一化又重新开始截断，窗口化就失效了。
	deep := pad + " 1' UNION SELECT 1,2"
	if strings.Contains(normalizeScanURL(deep), "UNION") {
		t.Fatal("normalizeScanURL 不应保留 8KB 之外的尾部内容（说明其仍截断）；若已改成不截断，本用例需重写")
	}

	// 12KB 纯良性串不得误判
	benign := strings.Repeat("x=1&", 3000)
	if len(benign) < 9000 || len(benign) > scanURLTotal {
		benign = strings.Repeat("x=1&", 2500) // 10KB
	}
	if reason := wafMatchURL(benign); reason != "" {
		t.Fatalf("正常长 URL 被误判（%s）len=%d", reason, len(benign))
	}
}

// TestWafCheckURLLengthGate：超预算必须 fail-closed 拒掉，而不是截断后放行。
func TestWafCheckURLLengthGate(t *testing.T) {
	// 20KB 查询串 + 末尾 SQL：超预算 → URL 超长
	long := "pad=" + strings.Repeat("b", 20000) + "&q=1'%20UNION%20SELECT"
	r := httptest.NewRequest("GET", "/api/chat?"+long, nil)
	if reason := wafCheckURL(r); reason != "URL 超长" {
		t.Fatalf("超长 URL 应被拒，实际=%q", reason)
	}

	// 预算内的攻击仍应命中具体规则名
	r2 := httptest.NewRequest("GET", "/api/chat?q=1'%20UNION%20SELECT", nil)
	if reason := wafCheckURL(r2); reason != "SQL 注入" {
		t.Fatalf("预算内攻击应命中 SQL 注入，实际=%q", reason)
	}

	// 预算内的正常请求放行
	r3 := httptest.NewRequest("GET", "/api/chat?q=hello%20world&page=2", nil)
	if reason := wafCheckURL(r3); reason != "" {
		t.Fatalf("正常请求被误判：%q", reason)
	}

	// 边界：紧贴 16KB 上限的攻击仍要命中，不能因差几字节就落进"超长"或漏扫
	q := "pad=" + strings.Repeat("c", scanURLTotal-60) + "&q=1%27%20UNION%20SELECT"
	if dec, err := url.QueryUnescape(q); err == nil && len("/x ")+len(dec) <= scanURLTotal {
		re := httptest.NewRequest("GET", "/x?"+q, nil)
		if reason := wafCheckURL(re); reason != "SQL 注入" {
			t.Fatalf("边界内攻击应命中 SQL 注入，实际=%q len=%d", reason, len("/x ")+len(dec))
		}
	}
}
