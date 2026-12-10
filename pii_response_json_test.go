package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// 脱敏层不能把合法 JSON 改成非法 JSON —— 这是 v5.5.64 修的核心问题。
func TestPIIMaskJSONKeepsNumbersValid(t *testing.T) {
	body := `{"score":3.3333333333333335,"latencyMs":1234567890123456,"n":0.5}`
	got := maskPIIJSON([]byte(body))
	if !json.Valid(got) {
		t.Fatalf("脱敏后不是合法 JSON：%s", got)
	}
	var m map[string]float64
	if err := json.Unmarshal(got, &m); err != nil {
		t.Fatalf("反序列化失败：%v", err)
	}
	if m["latencyMs"] != 1234567890123456 {
		t.Errorf("数字被改了：%v", m["latencyMs"])
	}
	if m["score"] < 3.33 || m["score"] > 3.34 {
		t.Errorf("小数被改了：%v", m["score"])
	}
}

// 字符串里的卡号仍要脱敏：修数字误伤不等于把功能关掉。
func TestPIIMaskJSONMasksStringValue(t *testing.T) {
	body := `{"card":"4111111111111111","note":"ok"}`
	got := string(maskPIIJSON([]byte(body)))
	if strings.Contains(got, "4111111111111111") {
		t.Errorf("字符串内的卡号没有被脱敏：%s", got)
	}
	if !json.Valid([]byte(got)) {
		t.Errorf("脱敏后非法 JSON：%s", got)
	}
	if !strings.Contains(got, `"note":"ok"`) {
		t.Errorf("无关字段被破坏：%s", got)
	}
}

// 键名不能被脱敏，否则前端拿不到字段。
func TestPIIMaskJSONLeavesKeys(t *testing.T) {
	// 键名本身长得像手机号也要保留
	body := `{"13800138000":"v"}`
	got := string(maskPIIJSON([]byte(body)))
	if !strings.Contains(got, "13800138000") {
		t.Errorf("键名被脱敏了：%s", got)
	}
}

// 转义引号不能提前结束字符串导致误判键/值。
func TestPIIMaskJSONHandlesEscapes(t *testing.T) {
	body := `{"msg":"he said \"4111111111111111\"","ok":true}`
	got := maskPIIJSON([]byte(body))
	if !json.Valid(got) {
		t.Fatalf("转义场景脱敏后非法 JSON：%s", got)
	}
	if strings.Contains(string(got), "4111111111111111") {
		t.Errorf("转义字符串内的卡号没被脱敏：%s", got)
	}
}

// 非 JSON 流不该被这个函数碰；空输入原样返回。
func TestPIIMaskJSONEmpty(t *testing.T) {
	if out := maskPIIJSON(nil); len(out) != 0 {
		t.Errorf("空输入返回了内容：%q", out)
	}
	if out := maskPIIJSON([]byte(`{"a":"unterminated`)); string(out) != `{"a":"unterminated` {
		t.Errorf("截断 JSON 被改写了：%s", out)
	}
}
