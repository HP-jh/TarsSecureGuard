package main

// waf_json_array_test.go —— v5.5.18：字段扫描的覆盖契约。
//
// 旧实现只走 map[string]interface{}：数组整棵跳过，顶层数组连解析都不进；
// 可疑字段数超过 64 或层级过深时静默 return ""（等于放行）。
// 这里把三类形状钉成行为契约：数组必须扫、数组型字段名必须扫、超限/超深必须拒。

import (
	"fmt"
	"strings"
	"testing"
)

// 数组里的载荷必须命中。旧实现这四组全是空结果。
func TestWafJSONArrayFieldsScanned(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"对象套数组", `{"filters":[{"q":"' OR 1=1--"}]}`, "q"},
		{"顶层数组", `[{"q":"<script>alert(1)</script>"}]`, "q"},
		{"数组套数组", `{"rows":[[{"search":"../../etc/passwd"}]]}`, "search"},
		{"可疑键的数组值", `{"q":["hello","1 union select 1"]}`, "q"},
	}
	for _, c := range cases {
		got := wafScanFields([]byte(c.body), "application/json")
		if got == "" || !strings.Contains(got, c.want) {
			t.Errorf("%s: 应命中并报字段名 %q，实际 %q", c.name, c.want, got)
		}
	}
}

// form 编码的数组型字段名（q[]=）此前因名字带 [] 直接跳过，这里一并钉住。
func TestWafFormArrayFieldScanned(t *testing.T) {
	got := wafScanFields([]byte("name=x&q%5B%5D=%27+OR+1%3D1--"), "application/x-www-form-urlencoded")
	if !strings.Contains(got, "字段") || !strings.Contains(got, "q[]") {
		t.Fatalf("q[] 里的 SQLi 应被拦并报字段名，实际 %q", got)
	}
}

// 数组、嵌套、多个元素都是正常形状，不能因为"结构复杂"就误伤。
func TestWafJSONArrayBenign(t *testing.T) {
	bodies := []string{
		`{"items":[{"name":"apple","q":"iphone 15"}]}`,
		`[{"title":"news","tags":["go","waf"]}]`,
		`{"filters":[{"status":"open"},{"status":"closed"}]}`,
	}
	for _, b := range bodies {
		if got := wafScanFields([]byte(b), "application/json"); got != "" {
			t.Errorf("良性 JSON 被误判为 %q：%s", got, b)
		}
	}
}

// 可疑字段数超过上限必须拒（旧实现静默放行），恰好等于上限仍要放过。
func TestWafJSONFieldCountFailClosed(t *testing.T) {
	build := func(n int) []byte {
		var sb strings.Builder
		sb.WriteString(`{"items":[`)
		for i := 0; i < n; i++ {
			if i > 0 {
				sb.WriteString(",")
			}
			fmt.Fprintf(&sb, `{"q":"item-%d"}`, i)
		}
		sb.WriteString("]}")
		return []byte(sb.String())
	}
	if got := wafScanFields(build(wafFieldMaxCount), "application/json"); got != "" {
		t.Errorf("恰好 %d 个可疑字段不该拒，实际 %q", wafFieldMaxCount, got)
	}
	got := wafScanFields(build(wafFieldMaxCount+1), "application/json")
	if !strings.Contains(got, "字段超量") {
		t.Errorf("超过 %d 个可疑字段应拒，实际 %q", wafFieldMaxCount, got)
	}

	// form 侧同一条线
	var sb strings.Builder
	for i := 0; i <= wafFieldMaxCount; i++ {
		fmt.Fprintf(&sb, "&q%d=v&q=ok", i)
	}
	if got := wafScanFields([]byte(strings.TrimPrefix(sb.String(), "&")), "application/x-www-form-urlencoded"); !strings.Contains(got, "字段超量") {
		t.Errorf("form 可疑字段超量应拒，实际 %q", got)
	}
}

// 嵌套层级超过上限必须拒，且不能靠递归把栈打穿。
func TestWafJSONDepthFailClosed(t *testing.T) {
	body := strings.Repeat("[", wafFieldMaxDepth+8) + `{"q":"ok"}` + strings.Repeat("]", wafFieldMaxDepth+8)
	got := wafScanFields([]byte(body), "application/json")
	if !strings.Contains(got, "嵌套过深") {
		t.Errorf("超过 %d 层应拒，实际 %q", wafFieldMaxDepth, got)
	}
	// 刚好在上限内的数组套数组不受影响
	okBody := strings.Repeat("[", wafFieldMaxDepth-2) + `{"q":"ok"}` + strings.Repeat("]", wafFieldMaxDepth-2)
	if got := wafScanFields([]byte(okBody), "application/json"); got != "" {
		t.Errorf("上限内的嵌套不该拒，实际 %q", got)
	}
}
