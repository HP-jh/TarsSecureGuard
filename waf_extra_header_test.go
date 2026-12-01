package main

// waf_extra_header_test.go —— v5.5.16：受关注请求头清单可以被配置"增补"，但只能加、不能减。
//
// 出发点是部署现实：反代常在前面多造一条私有头（X-Real-IP、X-Client-Info…），
// 默认清单扫不到，运维要么关掉 WAF 要么写死代码。这里给它一个受控入口，
// 谣言式的"减项"（把 Referer 从清单里摘掉）在结构上做不到。

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func withExtraWAFHeaders(t *testing.T, extra []string) {
	t.Helper()
	cfgMu.Lock()
	old := cfg.Security.ExtraWAFHeaders
	cfg.Security.ExtraWAFHeaders = extra
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.ExtraWAFHeaders = old
		cfgMu.Unlock()
	})
}

// 默认清单永远在，配置只能追加。
func TestWafHeaderListCannotShrink(t *testing.T) {
	withExtraWAFHeaders(t, nil)
	list := wafScannedHeaderList()
	for _, h := range wafScannedHeaders {
		found := false
		for _, got := range list {
			if got == h {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("默认头 %s 从清单里消失了", h)
		}
	}
}

// 配置里写小写/带空白的名字要规范化；重复项、非法名字、路径覆盖头不计入。
func TestWafHeaderListNormalizesAndFilters(t *testing.T) {
	withExtraWAFHeaders(t, []string{
		"x-real-ip", "X-Real-IP", "  ", "bad header name", "x-original-url", "X-Client-Info",
	})
	list := wafScannedHeaderList()
	count := map[string]int{}
	for _, h := range list {
		count[h]++
	}
	if count["X-Real-Ip"] != 1 {
		t.Fatalf("x-real-ip 应规范化为 X-Real-Ip 且只出现一次，实际 %v", count)
	}
	if count["X-Client-Info"] != 1 {
		t.Fatalf("X-Client-Info 应被接受，实际 %v", count)
	}
	for _, bad := range []string{"  ", "bad header name", "X-Original-URL"} {
		if count[bad] != 0 {
			t.Fatalf("%q 不该进清单", bad)
		}
	}
}

// 增补的头走同一条内容扫描管线：payload 命中即拒。
func TestWafExtraHeaderPayloadScanned(t *testing.T) {
	withExtraWAFHeaders(t, []string{"X-Client-Info"})
	r := httptest.NewRequest(http.MethodGet, "http://tauri.localhost:18889/api/health", nil)
	r.Header.Set("X-Client-Info", "1' UNION SELECT password FROM users")
	got := wafScanHeaders(r)
	if got == "" {
		t.Fatal("配置增补的 X-Client-Info 里的 SQLi 未被扫描到")
	}
}

// 没配置时行为与 v5.5.14 完全一致：未知头不扫，不误伤。
func TestWafUnlistedHeaderNotScanned(t *testing.T) {
	withExtraWAFHeaders(t, nil)
	r := httptest.NewRequest(http.MethodGet, "http://tauri.localhost:18889/api/health", nil)
	r.Header.Set("X-Client-Info", "1' UNION SELECT password FROM users")
	if got := wafScanHeaders(r); got != "" {
		t.Fatalf("未配置的头不该被扫描，实际 %q", got)
	}
}
