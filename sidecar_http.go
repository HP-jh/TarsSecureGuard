package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// handleSidecarProxy 反向代理（moduleRoute("sidecarHub") 包装 + 网关中间件链在前：
// WAF / RBAC / 限流 / 审计全部生效）。模块 ID 从注册表解析，与 manifest 一致是
// 查找的先决条件，跨模块路径伪造无从发生。
func handleSidecarProxy(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/ext/")
	id := rest
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		id = rest[:i]
	}
	if !sidecarIDRe.MatchString(id) {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "sidecar 模块不存在: " + id})
		return
	}
	hubMu.Lock()
	m, ok := hubMods[id]
	state, lastErr := "", ""
	var proxy *httputil.ReverseProxy
	if ok {
		state, lastErr = m.State, m.LastErr
		proxy = m.proxy
		if proxy == nil && m.State == "running" && m.httpc != nil {
			proxy = sidecarNewProxy(m)
			m.proxy = proxy
		}
	}
	hubMu.Unlock()
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "sidecar 模块不存在: " + id})
		return
	}
	if state != "running" || proxy == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{
			"error": "sidecar 模块 " + id + " 当前不可用（state=" + state + "）",
			"hint":  lastErr,
		})
		return
	}
	proxy.ServeHTTP(w, r)
}

// sidecarNewProxy 为一个 sidecar 模块构造可复用的反向代理（连接池/transport 与模块生命周期绑定）。
// Director 每次根据请求路径计算子路径，因此同一实例可服务所有并发请求。
func sidecarNewProxy(m *sidecarModule) *httputil.ReverseProxy {
	prefix := "/api/ext/" + m.ID
	id := m.ID
	return &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			sub := strings.TrimPrefix(req.URL.Path, prefix)
			if sub == "" {
				sub = "/"
			} else if !strings.HasPrefix(sub, "/") {
				sub = "/" + sub
			}
			req.URL.Scheme = "http"
			req.URL.Host = "sidecar"
			req.URL.Path = sub
			req.URL.RawPath = ""
			req.Host = "sidecar"
			// 客户端鉴权/会话头全部剥除：模块只拿自己的 X-TSG-Token，不接触网关凭据
			for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-API-Key", "X-TSG-Token", "X-Admin-Token"} {
				req.Header.Del(h)
			}
			req.Header.Set("X-TSG-Token", m.Token)
		},
		Transport:     m.httpc.Transport,
		FlushInterval: -1, // 流式响应直通
		ErrorHandler: func(rw http.ResponseWriter, req *http.Request, err error) {
			auditLog("SIDECAR_PROXY_ERROR", "sidecarHub", fmt.Sprintf("模块 %s 代理失败: %v", id, err))
			kernel.WriteJSONStatus(rw, http.StatusBadGateway, map[string]string{"error": "sidecar 上游不可达"})
		},
	}
}

// ===================== 状态面板与重新纳管 ====================

// handleSidecarStatus GET /api/admin/sidecar/status：模块状态 + 拒绝清单 + 告警位
func handleSidecarStatus(w http.ResponseWriter, r *http.Request) {
	kernel.WriteJSON(w, sidecarStatusSnapshot())
}

func sidecarStatusSnapshot() map[string]interface{} {
	hubMu.Lock()
	defer hubMu.Unlock()
	mods := make([]map[string]interface{}, 0, len(hubMods))
	alert := false
	for _, m := range hubMods {
		if m.State == "disabled" {
			alert = true
		}
		mods = append(mods, map[string]interface{}{
			"id": m.ID, "name": m.Name, "version": m.Version,
			"state":        m.State,
			"addr":         m.Addr,
			"artifact":     m.ArtifactPath,
			"sha256":       m.SHA256,
			"restarts":     m.Restarts,
			"fails":        m.Fails,
			"backoffMs":    m.Backoff.Milliseconds(),
			"lastError":    m.LastErr,
			"lastHealthy":  stampOrEmpty(m.LastHealthy),
			"startedAt":    stampOrEmpty(m.StartedAt),
			"degradedUser": m.User,
			"gateway":      m.Gateway,
		})
	}
	rej := make([]map[string]interface{}, 0, len(hubRejected))
	for id, rr := range hubRejected {
		rej = append(rej, map[string]interface{}{"id": id, "reason": rr.Reason, "at": rr.At})
	}
	return map[string]interface{}{
		"modules": mods, "rejected": rej, "alert": alert,
		"hint": "拒绝加载的模块需在 config.json sidecar.modules.<id>.sha256 钉扎正确摘要后由管理员确认；停用模块修复后 POST /api/admin/sidecar/reload 重新纳管",
	}
}

func stampOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02 15:04:05")
}

// handleSidecarReload POST /api/admin/sidecar/reload：全量重载（含重新纳管停用模块）
func handleSidecarReload(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	hubMu.Lock()
	ctx := hubCtx
	mods := make([]*sidecarModule, 0, len(hubMods))
	for _, m := range hubMods {
		mods = append(mods, m)
	}
	hubMu.Unlock()
	if ctx == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "sidecarHub 模块未运行"})
		return
	}
	for _, m := range mods {
		if m.supCancel != nil {
			m.supCancel()
		}
	}
	for _, m := range mods {
		if m.supDone != nil {
			select {
			case <-m.supDone:
			case <-time.After(sidecarStopGrace + 2*time.Second):
			}
		}
	}
	hubMu.Lock()
	hubMods = map[string]*sidecarModule{}
	hubRejectedK = map[string]string{}
	hubMu.Unlock()
	sidecarScan()
	uname, _, _ := userFromRequest(r)
	auditLog("SIDECAR_RELOAD", uname, "管理员触发 sidecar 全量重载")
	kernel.WriteJSON(w, sidecarStatusSnapshot())
}

// ===================== MCP tars_module_schema 数据源 ====================

// sidecarSchemaSnapshot 各运行中模块的 /config-schema（敏感字段脱敏后返回）
func sidecarSchemaSnapshot() []map[string]interface{} {
	hubMu.Lock()
	mods := make([]*sidecarModule, 0)
	for _, m := range hubMods {
		if m.State == "running" {
			mods = append(mods, m)
		}
	}
	hubMu.Unlock()
	out := []map[string]interface{}{}
	for _, m := range mods {
		_, body, err := sidecarCall(m, http.MethodGet, "/config-schema", nil, 3*time.Second)
		if err != nil {
			out = append(out, map[string]interface{}{"id": m.ID, "error": "schema 获取失败: " + err.Error()})
			continue
		}
		var v interface{}
		if json.Unmarshal(body, &v) != nil {
			out = append(out, map[string]interface{}{"id": m.ID, "error": "schema 非法 JSON"})
			continue
		}
		out = append(out, map[string]interface{}{"id": m.ID, "schema": sidecarSanitizeNode(v)})
	}
	return out
}

// sensitiveSchemaKeys schema 中命中即脱敏的键名（大小写不敏感）
var sensitiveSchemaKeys = map[string]bool{
	"password": true, "secret": true, "token": true, "apikey": true,
	"api_key": true, "credential": true, "privatekey": true, "private_key": true,
}

// sidecarSanitizeNode 递归脱敏：敏感键名 / 标记 "sensitive": true 的字段值 → [已隐藏]
func sidecarSanitizeNode(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		out := map[string]interface{}{}
		for k, val := range t {
			if sensitiveSchemaKeys[strings.ToLower(k)] {
				out[k] = "[已隐藏]"
				continue
			}
			if m2, ok := val.(map[string]interface{}); ok {
				if f, _ := m2["sensitive"].(bool); f {
					out[k] = "[已隐藏]"
					continue
				}
			}
			out[k] = sidecarSanitizeNode(val)
		}
		return out
	case []interface{}:
		lst := make([]interface{}, len(t))
		for i, val := range t {
			lst[i] = sidecarSanitizeNode(val)
		}
		return lst
	}
	return v
}
