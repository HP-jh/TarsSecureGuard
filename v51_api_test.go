package main

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// v5.1：状态接口只回摘要，模型目录走 /api/models 分页——
// 5 秒轮询不再拖着整份模型目录，单响应也不至于过大。
func TestStatusPayloadIsLightweight(t *testing.T) {
	rr := httptest.NewRecorder()
	handleStatus(rr, httptest.NewRequest("GET", "/api/status", nil))
	if rr.Code != 200 {
		t.Fatalf("status code = %d", rr.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if _, ok := body["models"]; ok {
		t.Fatal("/api/status 默认不应携带完整 models 数组")
	}
	if _, ok := body["models_total"]; !ok {
		t.Fatal("缺少 models_total 摘要字段")
	}
	if _, ok := body["models_running"]; !ok {
		t.Fatal("缺少 models_running 摘要字段")
	}
}

func TestModelsPagination(t *testing.T) {
	rr := httptest.NewRecorder()
	handleModels(rr, httptest.NewRequest("GET", "/api/models?limit=5&offset=0", nil))
	if rr.Code != 200 {
		t.Fatalf("status code = %d", rr.Code)
	}
	var body struct {
		Models []ModelInfo `json:"models"`
		Total  int         `json:"total"`
		Offset int         `json:"offset"`
		Limit  int         `json:"limit"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if body.Limit != 5 {
		t.Fatalf("分页参数回显错误: limit=%d", body.Limit)
	}
	// 测试环境模型目录可能为空，offset 会被安全钳到 total 以内；这里校验不越界即可
	if body.Offset < 0 || body.Offset > body.Total {
		t.Fatalf("offset 越界: offset=%d total=%d", body.Offset, body.Total)
	}
	if len(body.Models) > 5 {
		t.Fatalf("返回条数超过 limit: %d", len(body.Models))
	}
	if body.Offset+len(body.Models) > body.Total {
		t.Fatalf("分页越界: offset=%d n=%d total=%d", body.Offset, len(body.Models), body.Total)
	}
}
