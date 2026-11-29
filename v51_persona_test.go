package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// v5.1：桌面 UI 用 lite 摘要读职业列表——完整 Persona 带模块矩阵单包 20KB+，
// 在 Windows 本机安全软件过滤下会被截断卡死。
func TestPersonasLitePayload(t *testing.T) {
	rr := httptest.NewRecorder()
	handleV38Personas(rr, httptest.NewRequest("GET", "/api/admin/v38/personas?lite=1", nil))
	if rr.Code != 200 {
		t.Fatalf("status code = %d", rr.Code)
	}
	if rr.Body.Len() > 3000 {
		t.Fatalf("lite 响应过大: %d bytes", rr.Body.Len())
	}
	var body struct {
		Personas []map[string]interface{} `json:"personas"`
		Current  string                   `json:"current"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if len(body.Personas) < 4 {
		t.Fatalf("内置职业数量异常: %d", len(body.Personas))
	}
	for _, p := range body.Personas {
		if p["name"] == nil || p["maxConcurrent"] == nil || p["requiredCaps"] == nil {
			t.Fatalf("lite 摘要缺字段: %#v", p)
		}
		if _, ok := p["defaultModules"]; ok {
			t.Fatal("lite 不应返回完整模块矩阵")
		}
	}
}

// v5.1：模型供应商密钥允许从内置前端写入，但白名单必须精确到 providers.<id> 的
// apiKey/baseUrl/enabled，不能借机注入任意配置。
func TestProviderConfigPathAllowlist(t *testing.T) {
	allowed := []string{
		"providers.deepseek.apiKey",
		"providers.302ai.baseUrl",
		"providers.openai.enabled",
	}
	for _, p := range allowed {
		if !isConfigPathAllowed(p) {
			t.Fatalf("应允许写入: %s", p)
		}
	}
	denied := []string{
		"security.apiKey",
		"providers.deepseek.models",
		"providers.deepseek.apiKey.extra",
		"providers.BAD/apiKey",
	}
	for _, p := range denied {
		if isConfigPathAllowed(p) {
			t.Fatalf("不应允许写入: %s", p)
		}
	}
}
