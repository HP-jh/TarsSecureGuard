package secret

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// 独立包自测：不依赖主程序配置结构，证明它能单独编译、单独验收。
func TestMaskTreeNested(t *testing.T) {
	tree := map[string]interface{}{
		"a": map[string]interface{}{"apiKey": "sk-1234567890abcd"},
		"b": []interface{}{map[string]interface{}{"authorization": "Bearer xyz"}},
		"c": map[string]interface{}{"monkey": "keep"},
	}
	b, _ := json.Marshal(MaskTree(tree))
	if strings.Contains(string(b), "sk-1234567890abcd") || strings.Contains(string(b), "Bearer xyz") {
		t.Fatalf("嵌套密钥未脱敏: %s", b)
	}
	if !strings.Contains(string(b), "monkey") {
		t.Fatalf("普通字段被误伤: %s", b)
	}
}

func TestScrubFromSource(t *testing.T) {
	SetSource(func() []byte {
		return []byte(`{"provider":{"token":"tok-live-abcdefg"}}`)
	})
	defer SetSource(nil)
	if got := ScrubValues("oops tok-live-abcdefg leaked"); strings.Contains(got, "tok-live-abcdefg") {
		t.Fatalf("值层未清洗: %s", got)
	}
	Invalidate()
}

func TestValueCacheInvalidate(t *testing.T) {
	SetSource(func() []byte { return []byte(`{"x":{"secret":"first-secret"}}`) })
	defer SetSource(nil)
	if len(Values()) == 0 {
		t.Fatal("应从快照采集到密钥")
	}
	SetSource(func() []byte { return []byte(`{"x":{"secret":"second-secret"}}`) })
	if len(Values()) != 1 || Values()[0] != "second-secret" {
		t.Fatalf("换源后缓存应失效，得到 %v", Values())
	}
	_ = time.Now()
}
