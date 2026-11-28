package main

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

// v5.0：工具白名单是 chat 入口的硬边界。这里锁住三条行为：
// 1) 内置工具带正确 schema 指纹 → 放行
// 2) 未知工具 → 丢弃并计数
// 3) 同名但 schema 被改 → 丢弃（防客户端塞自定义 function 绕过工具表）
func TestToolAllowlistBuiltinKept(t *testing.T) {
	initTools()
	raw := json.RawMessage(`[{"type":"function","function":{"name":"tars_status","parameters":` +
		mustSchemaJSON(t, tools["tars_status"].InputSchema) + `}}]`)
	got, rejected := filterRequestedTools(raw)
	if len(rejected) != 0 {
		t.Fatalf("unexpected reject: %v", rejected)
	}
	if !strings.Contains(string(got), `tars_status`) {
		t.Fatalf("builtin tool dropped: %s", got)
	}
}

func TestToolAllowlistUnknownDropped(t *testing.T) {
	initTools()
	raw := json.RawMessage(`[{"type":"function","function":{"name":"definitely_not_a_tool","parameters":{"type":"object"}}}]`)
	got, rejected := filterRequestedTools(raw)
	if len(rejected) != 1 || !strings.HasPrefix(rejected[0], "definitely_not_a_tool") {
		t.Fatalf("want unknown rejected, got %v", rejected)
	}
	if strings.Contains(string(got), "definitely_not_a_tool") {
		t.Fatalf("unknown tool leaked: %s", got)
	}
}

func TestToolAllowlistSchemaTamperDropped(t *testing.T) {
	initTools()
	// 同名、但 schema 换成永远合法的空对象：指纹不一致，必须丢。
	raw := json.RawMessage(`[{"type":"function","function":{"name":"tars_status","parameters":{"type":"object","properties":{"extra":{"type":"string"}}}}}]`)
	got, rejected := filterRequestedTools(raw)
	if len(rejected) != 1 {
		t.Fatalf("tampered schema should be rejected, got %v", rejected)
	}
	if strings.Contains(string(got), "tars_status") {
		t.Fatalf("tampered schema leaked: %s", got)
	}
}

func TestToolAllowlistHeaderCount(t *testing.T) {
	initTools()
	w := httptest.NewRecorder()
	raw := json.RawMessage(`[{"type":"function","function":{"name":"nope_1","parameters":{}}},{"type":"function","function":{"name":"nope_2","parameters":{}}}]`)
	got := filterChatTools(w, raw)
	if got != nil && len(got) > 0 && strings.Contains(string(got), "nope_") {
		t.Fatalf("rejected tools leaked: %s", got)
	}
	if w.Header().Get("X-Tool-Defs-Rejected") != "2" {
		t.Fatalf("header=%q, want 2", w.Header().Get("X-Tool-Defs-Rejected"))
	}
}

func mustSchemaJSON(t *testing.T, v map[string]interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
