package main

// model_library_http.go —— 模型库与网关模型策略管理面。
//
// GET  /api/admin/model-library            分页/过滤查询统一模型库
// GET  /api/admin/model-library/status     数量、自动更新、待更新状态
// POST /api/admin/model-library/refresh    立即刷新（Hugging Face 索引 / provider 目录）
// POST /api/admin/model-library/check      只检查上游是否有新增/变更，不覆盖缓存
// GET  /api/admin/gateway-policy           读取当前策略与三档预设
// POST /api/admin/gateway-policy           修改模式/超时/重试/缓存/兜底模型并落盘

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

type modelLibraryRefreshReq struct {
	Source string `json:"source"`
	Query  string `json:"query"`
	Limit  int    `json:"limit"`
}

func decodeOptionalJSONBody(r *http.Request, dst interface{}) error {
	if r.Body == nil {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	return json.Unmarshal(b, dst)
}

func handleModelLibrary(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	models := modelLibrarySnapshot()
	page, total := filterLibraryModels(models, q.Get("q"), q.Get("source"), q.Get("provider"), q.Get("tier"), q.Get("cap"), limit, offset)
	status := modelLibraryStatusSnapshot()
	kernel.WriteJSON(w, map[string]interface{}{
		"models": page, "total": total, "limit": limit, "offset": offset,
		"status": status,
	})
}

func handleModelLibraryStatus(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, modelLibraryStatusSnapshot())
}

func handleModelLibraryRefresh(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req modelLibraryRefreshReq
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_body", "message": err.Error()})
		return
	}
	if req.Source == "" {
		req.Source = r.URL.Query().Get("source")
	}
	if req.Query == "" {
		req.Query = r.URL.Query().Get("q")
	}
	if req.Limit <= 0 {
		req.Limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	report, err := modelLibraryRefresh(ctx, req.Source, req.Query, req.Limit)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadGateway, map[string]interface{}{
			"error": "model_library_refresh_failed", "message": err.Error(),
			"status": modelLibraryStatusSnapshot(),
		})
		return
	}
	uname, _, _ := userFromRequest(r)
	auditLog("MODEL_LIBRARY_REFRESH", uname, "source="+report.Source+" fetched="+strconv.Itoa(report.Fetched))
	kernel.WriteJSON(w, map[string]interface{}{
		"success": true, "report": report, "status": modelLibraryStatusSnapshot(),
	})
}

func handleModelLibraryCheck(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req modelLibraryRefreshReq
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_body", "message": err.Error()})
		return
	}
	if req.Query == "" {
		req.Query = r.URL.Query().Get("q")
	}
	if req.Limit <= 0 {
		req.Limit, _ = strconv.Atoi(r.URL.Query().Get("limit"))
	}
	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	report, err := modelLibraryCheckUpdates(ctx, req.Query, req.Limit)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadGateway, map[string]interface{}{
			"error": "model_library_check_failed", "message": err.Error(),
			"status": modelLibraryStatusSnapshot(),
		})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"success": true, "report": report, "status": modelLibraryStatusSnapshot(),
	})
}

func gatewayPolicyResponse() map[string]interface{} {
	raw := gatewayPolicyConfigSnapshot()
	mode := strings.ToLower(strings.TrimSpace(raw.Mode))
	if !validGatewayPolicyMode(mode) {
		mode = policyModeBalanced
	}
	cm := strings.ToLower(strings.TrimSpace(raw.CacheMode))
	if cm == "" {
		cm = policyCacheAuto
	}
	eff := effectiveModelPolicy("", nil)
	return map[string]interface{}{
		"mode": mode, "timeoutMs": raw.TimeoutMs, "maxRetries": raw.MaxRetries,
		"fallbackModel": raw.FallbackModel, "cacheMode": cm,
		"presets": gatewayPolicyPresets(), "effective": eff,
	}
}

func handleGatewayPolicy(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		resp := gatewayPolicyResponse()
		if model := strings.TrimSpace(r.URL.Query().Get("model")); model != "" {
			resp["effective"] = effectiveModelPolicy(model, nil)
		}
		kernel.WriteJSON(w, resp)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "GET, POST")
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method_not_allowed", "message": "仅支持 GET / POST"})
		return
	}
	var req struct {
		Mode          *string `json:"mode"`
		TimeoutMs     *int    `json:"timeoutMs"`
		MaxRetries    *int    `json:"maxRetries"`
		FallbackModel *string `json:"fallbackModel"`
		CacheMode     *string `json:"cacheMode"`
	}
	if err := decodeOptionalJSONBody(r, &req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_body", "message": err.Error()})
		return
	}
	if req.Mode != nil && !validGatewayPolicyMode(strings.ToLower(strings.TrimSpace(*req.Mode))) {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_mode", "message": "mode 只能是 speed / balanced / stability"})
		return
	}
	if req.TimeoutMs != nil && (*req.TimeoutMs < 0 || *req.TimeoutMs > 280000) {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_timeout", "message": "timeoutMs 取值 0-280000（0 表示自动）"})
		return
	}
	if req.MaxRetries != nil && (*req.MaxRetries < 0 || *req.MaxRetries > 4) {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_retries", "message": "maxRetries 取值 0-4"})
		return
	}
	if req.CacheMode != nil && !validGatewayCacheMode(strings.ToLower(strings.TrimSpace(*req.CacheMode))) {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_cache_mode", "message": "cacheMode 只能是 auto / prefer / bypass"})
		return
	}
	if req.FallbackModel != nil {
		v := strings.TrimSpace(*req.FallbackModel)
		if len(v) > 128 || strings.ContainsAny(v, "\r\n") {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid_fallback_model", "message": "兜底模型名不合法"})
			return
		}
	}
	cfgMu.Lock()
	if req.Mode != nil {
		cfg.GatewayPolicy.Mode = strings.ToLower(strings.TrimSpace(*req.Mode))
	}
	if req.TimeoutMs != nil {
		cfg.GatewayPolicy.TimeoutMs = *req.TimeoutMs
	}
	if req.MaxRetries != nil {
		v := *req.MaxRetries
		cfg.GatewayPolicy.MaxRetries = &v
	}
	if req.FallbackModel != nil {
		cfg.GatewayPolicy.FallbackModel = strings.TrimSpace(*req.FallbackModel)
	}
	if req.CacheMode != nil {
		cfg.GatewayPolicy.CacheMode = strings.ToLower(strings.TrimSpace(*req.CacheMode))
	}
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	uname, _, _ := userFromRequest(r)
	auditLog("GATEWAY_POLICY_CHANGE", uname, "mode="+gatewayPolicyResponse()["mode"].(string))
	kernel.WriteJSON(w, map[string]interface{}{"success": true, "policy": gatewayPolicyResponse()})
}
