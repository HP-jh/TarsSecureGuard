package main

// v5.5.44：SSRF 判定补 IPv6 过渡形式。
// 64:ff9b::/96（NAT64）、2002::/16（6to4）、2001::/32（Teredo）、::a.b.c.d
// （IPv4 兼容）、ISATAP 这些前缀本身"全球可路由"，Go 的 IsPrivate/IsLoopback
// 都不会拦；但内核/转换网关会把包原样送到内嵌的 IPv4——攻击者用
// 64:ff9b::7f00:1 就能打到 127.0.0.1，用 64:ff9b::a9fe:a9fe 就能读云元数据。
// 判据：先按外层地址判，再解内嵌 IPv4 复判一次；公开目标（8.8.8.8 的 NAT64 形式）
// 必须照旧放行，否则 IPv6-only 环境整片出站断掉。

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestSSRFTransitionDialerRejectsEmbeddedPrivate：拨号器对过渡字面量当场拒绝，不发起连接。
func TestSSRFTransitionDialerRejectsEmbeddedPrivate(t *testing.T) {
	d := ssrfSafeDialContext(false, false)
	ctx, cancel := context.WithTimeout(context.TODO(), 2*time.Second)
	defer cancel()
	for _, addr := range []string{
		"[64:ff9b::7f00:1]:80",          // NAT64 → 127.0.0.1
		"[64:ff9b::a9fe:a9fe]:80",       // NAT64 → 169.254.169.254
		"[64:ff9b::a00:1]:443",          // NAT64 → 10.0.0.1
		"[64:ff9b:1::7f00:1]:80",        // NAT64 本地前缀 → 127.0.0.1
		"[2002:7f00:1::1]:80",           // 6to4 → 127.0.0.1
		"[2002:c0a8:101::1]:80",         // 6to4 → 192.168.1.1
		"[::127.0.0.1]:80",              // IPv4 兼容
		"[2001:0:0:0:0:0:80ff:fffe]:80", // Teredo（客户端地址异或 0xffffffff）→ 127.0.0.1
	} {
		if _, err := d(ctx, "tcp", addr); err == nil || !strings.Contains(err.Error(), "SSRF") {
			t.Errorf("过渡形式 %s 应被 SSRF 拒绝，实际 err=%v", addr, err)
		}
	}
}

// TestSSRFTransitionPublicTargetsPass：公网目标的过渡形式不能一刀切拒绝。
func TestSSRFTransitionPublicTargetsPass(t *testing.T) {
	for _, ipStr := range []string{
		"64:ff9b::808:808", // NAT64 → 8.8.8.8
		"2002:808:808::1",  // 6to4 → 8.8.8.8
		"2606:4700::1111",  // 普通公网 v6
		"8.8.8.8",          // 普通公网 v4
		"::ffff:8.8.8.8",   // IPv4-mapped 公网
	} {
		ip := net.ParseIP(ipStr)
		if ip == nil {
			t.Fatalf("夹具地址解析失败：%s", ipStr)
		}
		if why := ssrfBlockReason(ip, false, false); why != "" {
			t.Errorf("公网目标 %s 不该被拒，got %q", ipStr, why)
		}
	}
}

// TestSSRFTransitionReasonNamesForm：拒绝原因必须写明是哪种过渡形式，便于处置。
func TestSSRFTransitionReasonNamesForm(t *testing.T) {
	cases := map[string]string{
		"64:ff9b::7f00:1":  "NAT64",
		"2002:c0a8:101::1": "6to4",
		"::10.0.0.1":       "IPv4 兼容",
	}
	for ipStr, want := range cases {
		why := ssrfBlockReason(net.ParseIP(ipStr), false, false)
		if !strings.Contains(why, want) {
			t.Errorf("%s 的拒绝原因应含 %q，got %q", ipStr, want, why)
		}
	}
}

// TestSSRFTransitionExceptionScope：回环例外只放行回环；云元数据即使走例外通道也必须拒绝。
func TestSSRFTransitionExceptionScope(t *testing.T) {
	if why := ssrfBlockReason(net.ParseIP("64:ff9b::7f00:1"), true, true); why != "" {
		t.Errorf("例外通道下 NAT64→127.0.0.1 应放行，got %q", why)
	}
	if why := ssrfBlockReason(net.ParseIP("64:ff9b::a9fe:a9fe"), true, true); why == "" {
		t.Errorf("例外通道下 NAT64→169.254.169.254 仍必须拒绝")
	}
}

// TestSSRFTransitionRedirectLiteral：重定向落到过渡字面量时提前出局，不等拨号。
func TestSSRFTransitionRedirectLiteral(t *testing.T) {
	base := httptest.NewRequest("GET", "https://example.com/", nil)
	cases := []struct {
		loc  string
		want bool
	}{
		{"http://[64:ff9b::a9fe:a9fe]/latest/meta-data/", false},
		{"http://[2002:7f00:1::1]:8080/", false},
		{"https://example.org/ok", true},
	}
	for _, c := range cases {
		resp := &http.Response{
			StatusCode: 302,
			Header:     http.Header{"Location": []string{c.loc}},
			Request:    base,
		}
		if _, ok := ssrfRedirectURL(resp); ok != c.want {
			t.Errorf("Location=%s 期望 ok=%v，实际 ok=%v", c.loc, c.want, ok)
		}
	}
}
