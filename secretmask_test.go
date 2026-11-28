package main

import (
	"strings"
	"testing"
)

// R3 结构层：任意深度的密钥字段都要被打码，新 schema 不需要改代码。
func TestMaskSecretsInTreeStructural(t *testing.T) {
	tree := map[string]interface{}{
		"cloud": map[string]interface{}{
			"providers": []interface{}{
				map[string]interface{}{"name": "newvendor", "apiKey": "sk-abcdefgh-1234"},
				map[string]interface{}{"name": "oauth", "credentials": map[string]interface{}{"access_token": "ya29.secret-value-here"}},
			},
		},
		"mcp": map[string]interface{}{
			"externalServers": []interface{}{
				map[string]interface{}{"name": "srv", "env": map[string]interface{}{"GITHUB_TOKEN": "ghp_realtoken1234"}},
			},
		},
		"plain": map[string]interface{}{"name": "monkey", "desc": "keep me"},
	}
	out := maskSecretsInTree(tree).(map[string]interface{})
	b := mustJSON(out)

	if strings.Contains(b, "sk-abcdefgh-1234") {
		t.Fatal("apiKey 泄漏")
	}
	if strings.Contains(b, "ya29.secret-value-here") {
		t.Fatal("access_token 泄漏")
	}
	if strings.Contains(b, "ghp_realtoken1234") {
		t.Fatal("env 内 token 泄漏")
	}
	// 非密钥字段不能被误伤
	if !strings.Contains(b, "monkey") || !strings.Contains(b, "keep me") {
		t.Fatal("普通字段被误打码")
	}
}

// R3 值层：真实配置里的密钥无论出现在什么文本位置都要被清掉。
func TestScrubSecretValuesInText(t *testing.T) {
	secValMu.Lock()
	secVals = []string{"sk-live-key-9876543210"}
	secValsBuilt = nowTime()
	secValMu.Unlock()

	in := `{"error":"upstream rejected key sk-live-key-9876543210"}`
	out := scrubSecretValues(in)
	if strings.Contains(out, "sk-live-key-9876543210") {
		t.Fatal("上游回显里的密钥未被清洗")
	}
	if !strings.Contains(out, "***") {
		t.Fatal("应替换为 ***")
	}
}

// R3：工具结果出口守卫——键名与值双向清洗。
func TestScrubToolResult(t *testing.T) {
	secValMu.Lock()
	secVals = []string{"ghp_realtoken-abcdef"}
	secValsBuilt = nowTime()
	secValMu.Unlock()

	res, err := scrubToolResult(map[string]interface{}{
		"headers": map[string]interface{}{"authorization": "token ghp_realtoken-abcdef"},
		"body":    "result contains ghp_realtoken-abcdef inside",
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	b := mustJSON(res)
	if strings.Contains(b, "ghp_realtoken-abcdef") {
		t.Fatal("工具结果泄漏密钥")
	}

	// 错误路径同样清洗
	_, err = scrubToolResult(nil, errFake("upstream 401 for key ghp_realtoken-abcdef"))
	if err == nil || strings.Contains(err.Error(), "ghp_realtoken-abcdef") {
		t.Fatalf("错误信息未清洗: %v", err)
	}
}

// R3：短值不能被当密钥（避免 "on"/"true" 被打码成 *** 破坏配置语义）
func TestShortValuesNotMasked(t *testing.T) {
	secValMu.Lock()
	secVals = nil
	secValsBuilt = zeroTime()
	secValMu.Unlock()
	v := collectSecretValues()
	for _, s := range v {
		if len(s) < 8 {
			t.Fatalf("采集到了过短的伪密钥: %q", s)
		}
	}
}

// R3 回归：配置 diff 不得把新密钥明文写进审计（红线7 实证）
func TestConfigDiffMasksSecret(t *testing.T) {
	oldJSON := []byte(`{"cloud":{"openai":{"apiKey":"sk-old-key-1234567"}},"security":{"mode":"normal"}}`)
	newJSON := []byte(`{"cloud":{"openai":{"apiKey":"sk-new-key-7654321"}},"security":{"mode":"strict"}}`)
	diff := configDiff(oldJSON, newJSON)
	if strings.Contains(diff, "sk-new-key-7654321") || strings.Contains(diff, "sk-old-key-1234567") {
		t.Fatalf("配置 diff 泄漏密钥: %s", diff)
	}
	if !strings.Contains(diff, "cloud.openai.apiKey") || !strings.Contains(diff, "变更(***)") {
		t.Fatalf("密钥变更仍应被记录（只记事实不记值）: %s", diff)
	}
	if !strings.Contains(diff, "security.mode=strict") {
		t.Fatalf("非密钥字段应正常记录: %s", diff)
	}
}
