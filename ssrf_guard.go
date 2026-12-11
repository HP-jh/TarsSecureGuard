package main

// ssrf_guard.go —— SSRF 防护的**策略侧**（判定与拨号实现已搬进 internal/platform）。
//
// 分界：platform 负责"这个地址该不该连"，根包负责"拒绝了要记哪条审计"。
// 判定逻辑里没有 auditLog，也就意味着任何人想在不记审计的情况下复用这套判定，
// 必须显式传 nil——这是一个有意识的动作，而不是忘写。

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

// auditSSRFBlocked SSRF 拒绝事件的审计落点。
func auditSSRFBlocked(detail string) {
	auditLog("SSRF_BLOCKED", "system", detail)
}

// ssrfSafeDialContext 带 SSRF 校验的拨号函数（薄委托，签名不变）。
func ssrfSafeDialContext(allowLocalTargets, allowPrivateTargets bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return platform.SSRFSafeDialContext(allowLocalTargets, allowPrivateTargets, auditSSRFBlocked)
}

// ssrfGuardedClient 严格模式的 SSRF 加固客户端（薄委托，签名不变）。
func ssrfGuardedClient(timeout time.Duration) *http.Client {
	return platform.SSRFGuardedClient(timeout, auditSSRFBlocked)
}

// ssrfBlockReason 拒绝原因（薄委托，测试沿用旧名）。
func ssrfBlockReason(ip net.IP, allowLocal, allowPrivate bool) string {
	return platform.SSRFBlockReason(ip, allowLocal, allowPrivate)
}

// ssrfRedirectURL 校验 3xx 重定向目标（薄委托，签名不变）。
func ssrfRedirectURL(resp *http.Response) (string, bool) {
	return platform.SSRFRedirectURL(resp, auditSSRFBlocked)
}
