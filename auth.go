package main

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

func isFirstRun() bool {
	if _, err := os.Stat(configPath); err != nil {
		return true
	}
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	// 首次启动 = 网关管理密钥仍是空/占位，且云端 provider 尚未配置。
	// 只看 provider key 会漏掉“只配了管理密钥、没配模型”的半初始化状态，
	// 导致 onboarding 写接口在重启后再次开放。
	adminKeyMissing := cfg.Security.APIKey == "" ||
		cfg.Security.APIKey == apiKeyDefault ||
		cfg.Security.APIKey == "CHANGE-ME-GENERATE-UUID"
	noCloudKey := cfg.Cloud.OpenAI.APIKey == "" && cfg.Cloud.DeepSeek.APIKey == ""
	return adminKeyMissing && noCloudKey
}

func isPublicRoute(p string) bool {
	// /health 为健康检查端点（新增），与前端页面一样免鉴权
	// v3.2.2：OAuth 登录回调为浏览器跳转入口，登录前必然没有凭据——
	// 免鉴权但不过 WAF 之外的任何豁免（state 一次性 + PKCE 防 CSRF/劫持）
	if p == "/oauth/login" || p == "/oauth/callback" {
		return true
	}
	// v4.27.0 首次启动引导 API 免鉴权（新用户还没有密钥）
	if strings.HasPrefix(p, "/api/onboarding/") {
		return true
	}
	// v5.8.0 桌面客户端引导面：免 API Key，但处理器内部强制回环 + 一次性令牌/同源校验
	if p == "/api/desktop/bootstrap" || p == "/api/desktop/wake" || p == "/api/desktop/pair" || p == "/api/desktop/startup" {
		return true
	}
	// v5.8.0 双击即用客户端：只向本机回环同源页面提供自动填充密钥，处理器内 fail-closed
	if p == "/api/client/bootstrap" {
		return true
	}
	if p == "/i18n.js" {
		return true
	}
	// v5.5.83：前端拆出的样式与脚本与入口同权限——内容是固定的静态资源，
	// 不含租户或密钥；形状由 frontendAsset 的正则钉死，不放开任意 frontend/*。
	if p == "/app.css" || strings.HasPrefix(p, "/app.") {
		return true
	}
	// i18n 只读资源：翻译包/语言列表/更新通知，不含租户或密钥。
	if p == "/api/i18n/bundle" || p == "/api/i18n/languages" || p == "/api/i18n/stream" {
		return true
	}
	// v5.5.98 跨客户端协作客户端面：自带独立令牌鉴权（非网关 API Key），
	// 路由处理器内 fail-closed 校验令牌且受 WAF 前置保护；未启用协作面一律 404。
	if strings.HasPrefix(p, "/api/collab/client/") {
		return true
	}
	// /ws/events 不是公共路由：它推送拦截事件、IP、路由，必须鉴权。
	return p == "/" || p == "/index.html" || p == "/admin" || p == "/health"
}

func gatewayAPIKey() string {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return gatewayAPIKeyLocked(cfg.Security.APIKey)
}

// gatewayAPIKeyLocked 与 gatewayAPIKey 同语义，但要求调用方已持有 cfgMu 读锁，
// 并由调用方把当前配置里的 key 传进来（不在函数内再碰全局 cfg）。
//
// v5.5.84：userFromRequest / identityFromRequest 是在 RLock 里调用本函数的。
// 之前它们直接调 gatewayAPIKey，等于"读锁里再取读锁"——Go 的 RWMutex 在有写者
// 排队时不允许重入，写者等第一个 RUnlock、读者等写者让路，整个 cfgMu 会卡死。
// 已持锁的代码一律用这个名字，别再调 gatewayAPIKey。
func gatewayAPIKeyLocked(key string) string {
	if key == "" {
		return apiKeyDefault
	}
	return key
}

func userFromRequest(r *http.Request) (name string, role string, ok bool) {
	key := extractAPIKey(r)
	if key == "" {
		return "", "", false
	}
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	// 多用户模式
	for _, u := range cfg.Users {
		if u.Enabled && subtle.ConstantTimeCompare([]byte(key), []byte(u.APIKey)) == 1 {
			return u.Name, u.Role, true
		}
	}
	// 回退单管理员模式（已在读锁内，必须用 locked 变体）
	want := gatewayAPIKeyLocked(cfg.Security.APIKey)
	if want != "" && subtle.ConstantTimeCompare([]byte(key), []byte(want)) == 1 {
		return "admin", "admin", true
	}
	return "", "", false
}

// extractAPIKey 从请求头提取 API Key（与 validKey 逻辑一致，但返回 key 本身）
func extractAPIKey(r *http.Request) string {
	key := r.Header.Get("X-API-Key")
	if key == "" {
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			key = strings.TrimPrefix(h, "Bearer ")
		}
	}
	return key
}

// requireRole 中间件：拒绝无所需角色的请求。
//
// v5.5.83：这里不再自己遍历角色，改为调用唯一决策函数 authzDecide（矩阵 + 本路由
// 角色下限），与 gatewayMiddleware 走同一套判定。本层保留为纵深——即使将来有人绕开
// 中间件直接挂 handler，也会被这里拦下，但两层不可能给出不同结论。
func requireRole(next http.HandlerFunc, roles ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, role, ok := userFromRequest(r)
		if !ok {
			w.Header().Set("WWW-Authenticate", `Bearer realm="TarsSecureGuard"`)
			// v4.7.4 小白化：401 走 i18n + hint 字段，告诉用户怎么填密钥
			i18nErrorJSONWithHint(w, r, http.StatusUnauthorized, "err.unauthorized", "err.unauthorized.hint")
			return
		}
		dec := authzDecide(Identity{Name: name, Role: role}, r.Method, r.URL.Path, roles)
		if dec.Allowed() {
			next(w, r)
			return
		}
		auditLog("ACCESS_DENIED", name, fmt.Sprintf("路径 %s 需要角色 %v，当前 %s（%s）", r.URL.Path, roles, role, dec.Reason))
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "权限不足: " + dec.Reason})
	}
}

// guardRoles 注册一条带角色下限的路由：把下限登记给统一决策（中间件据此提前判），
// 再挂上 requireRole 作为 handler 入口纵深。路径只写一次，角色只写一次——两者不会漂。
func guardRoles(path string, next http.HandlerFunc, roles ...string) http.HandlerFunc {
	declareRoleFloor(path, roles)
	return requireRole(next, roles...)
}

// auditLog 写入审计日志：audit-YYYY-MM-DD.log + 内存日志
