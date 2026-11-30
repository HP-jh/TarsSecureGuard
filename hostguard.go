package main

// hostguard.go v5.5.5：Host 头白名单（防 DNS 重绑定）。
//
// 背景：网关只监听 127.0.0.1，但 http.ServeMux 不看 Host 头。2026-11-30 审计
// 实测：从「干净目录 + 浏览器打开的恶意页面」出发，把 evil.example:18889 解析到
// 127.0.0.1 后，浏览器发出的请求 Host=evil.example:18889、Origin 同源，服务端
// 全部照收——首次启动窗口里直接把管理密钥改成攻击者选的值（200 ok），随后
// 带着这把钥匙读整份 /api/admin/config。这不是 CORS 能挡的：重绑定后攻击者页面
// 与目标同源，浏览器根本不发预检。
//
// 唯一可靠的收口点是服务端自己核对 Host：只接受回环名字 + 本网关端口。
// 放在 WAF 之前——重绑定请求不值得再花一次规则匹配的钱。

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// hostGuardMiddleware 拒绝 Host 不在白名单的请求（421 Misdirected Request）。
// 421 是 HTTP 语义上最贴切的码：请求被导向了一个它并非为之准备的服务。
func hostGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host) {
			auditLog("HOST_GUARD_DENY", kernel.ClientIP(r),
				fmt.Sprintf("host=%q path=%s（DNS 重绑定/虚拟主机混淆可疑）", r.Host, r.URL.Path))
			kernel.WriteJSONStatus(w, http.StatusMisdirectedRequest, map[string]string{
				"error": "421 Misdirected Request: Host 不在本机白名单",
				"hint":  fmt.Sprintf("网关只接受 127.0.0.1:%d / localhost:%d / [::1]:%d / tauri.localhost；浏览器请用 http://127.0.0.1:%d 打开", port, port, port, port),
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed：Host 必须是回环名字，且端口（若显式给出）必须等于网关端口。
// 端口比对是这层防线的关键——DNS 重绑定的浏览器一定会带上 :18889。
func hostAllowed(raw string) bool {
	host := strings.TrimSpace(raw)
	if host == "" {
		return false
	}
	// CRLF/NUL 已在 WAF 拦，这里先拒：本函数在 WAF 之前执行。
	if strings.ContainsAny(host, "\r\n\x00") {
		return false
	}
	h, p, err := net.SplitHostPort(host)
	if err != nil {
		// 无端口（HTTP/1.0、或裸 IPv6 字面量）走兜底解析
		h, p = strings.Trim(host, "[]"), ""
	}
	h = strings.ToLower(strings.Trim(h, "[]"))
	if p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	switch h {
	case "127.0.0.1", "localhost", "::1":
		return p == "" || p == strconv.Itoa(port)
	case "tauri.localhost":
		// Tauri 自定义协议窗口 origin：WebView2 走 http://tauri.localhost，
		// macOS/Linux 走 tauri://localhost（此时无端口）。它只用于加载前端，
		// 前端对网关的 API 调用仍以 127.0.0.1 为 Host。
		return p == "" || p == "80" || p == "443" || p == strconv.Itoa(port)
	}
	return false
}
