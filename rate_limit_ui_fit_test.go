package main

// v5.6.2：控制台默认限流额度与空日志响应回归。
//
// 背景：浏览器实测 28 个页面时，默认 admin 10/分、model 6/分、单 IP 240/分会在
// 正常浏览的一分钟内打满，页面显示大量 429；同时 /api/admin/security/waf-logs
// 在尚无拦截记录时返回 {"logs":null}，面板把原始 JSON 画了出来。

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDefaultRateLimitFitsConsole(t *testing.T) {
	v3cfgMu.Lock()
	old := v3cfg
	v3cfg = V3Config{}
	v3cfgMu.Unlock()
	t.Cleanup(func() {
		v3cfgMu.Lock()
		v3cfg = old
		v3cfgMu.Unlock()
	})

	cases := []struct {
		name string
		got  int
		want int
	}{
		{"chat", classQuota("chat"), 60},
		{"admin", classQuota("admin"), 120},
		{"model", classQuota("model"), 60},
		{"other", classQuota("other"), 0},
		{"perIpTotal", perIPTotalQuota(), 600},
	}
	for _, c := range cases {
		if c.got != c.want {
			t.Errorf("%s 默认额度 = %d，want %d", c.name, c.got, c.want)
		}
	}
}

func TestEmptyWAFAndRuntimeLogsReturnJSONArray(t *testing.T) {
	wafLogMu.Lock()
	oldWAF := wafLogs
	wafLogs = nil
	wafLogMu.Unlock()
	logMu.Lock()
	oldLogs := logs
	logs = nil
	logMu.Unlock()
	t.Cleanup(func() {
		wafLogMu.Lock()
		wafLogs = oldWAF
		wafLogMu.Unlock()
		logMu.Lock()
		logs = oldLogs
		logMu.Unlock()
	})

	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
	}{
		{"waf-logs", handleWAFLogs},
		{"logs", handleLogs},
	} {
		rec := httptest.NewRecorder()
		tc.fn(rec, httptest.NewRequest(http.MethodGet, "/", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s 应返回 200，实际 %d", tc.name, rec.Code)
		}
		body := rec.Body.String()
		if strings.Contains(body, "null") || !strings.Contains(body, `"logs":[]`) {
			t.Errorf("%s 空日志应为 {\"logs\":[]}，实际 %s", tc.name, body)
		}
	}
}
