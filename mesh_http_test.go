package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// meshTestSetup 固定 mesh 配置，返回恢复函数。
// 这些用例补的是 v5.5.63 之前完全空缺的一层：mesh 的 HTTP 面没有任何测试，
// 默认关闭的 404 分支、卡往返注册的 200 分支都没被跑过。
func meshTestSetup(t *testing.T, enabled bool) {
	t.Helper()
	cfgMu.Lock()
	cfg.Mesh.Enabled = enabled
	cfg.Mesh.NodeID = "node-test-a"
	cfg.Mesh.AgentID = "gateway"
	cfg.Mesh.Level = 3
	cfg.Mesh.Endpoint = "127.0.0.1:9443"
	cfg.Mesh.AccessKeyHash = ""
	cfg.Mesh.AccessKeyHint = ""
	cfg.Mesh.OwnerFingerprint = ""
	cfgMu.Unlock()
	// 每个用例从干净 Hub 开始，避免上一次注册的卡串味
	meshHubOnce = sync.Once{}
	meshHub = nil
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Mesh.Enabled = false
		cfg.Mesh.Endpoint = ""
		cfgMu.Unlock()
	})
}

// meshCardRoundTrip 取一次卡，经过"响应脱敏层"后原样提交给 join。
// 直接模拟真实链路：handler → piiResponseWriter → 客户端读到字节 → 再 POST 回来。
func meshCardRoundTrip(t *testing.T) (int, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	sw := &piiResponseWriter{ResponseWriter: rec}
	handleMeshCard(sw, httptest.NewRequest(http.MethodGet, "/api/mesh/card", nil))
	sw.flush()

	body := rec.Body.Bytes()
	if strings.Contains(string(body), "****") {
		t.Fatalf("能力卡经过脱敏层后被打码：%s", body)
	}
	var card map[string]interface{}
	if err := json.Unmarshal(body, &card); err != nil {
		t.Fatalf("能力卡不是合法 JSON：%v", err)
	}
	if got, _ := card["endpoint"].(string); got != "127.0.0.1:9443" {
		t.Fatalf("endpoint 被改写为 %q", got)
	}

	joinRec := httptest.NewRecorder()
	handleMeshJoin(joinRec, httptest.NewRequest(http.MethodPost, "/api/mesh/join", bytes.NewReader(body)))
	return joinRec.Code, joinRec.Body.String()
}

// 默认关闭时四个端点必须一律 404，不暴露任何面。
func TestGatewayMeshEndpointsClosedByDefault(t *testing.T) {
	meshTestSetup(t, false)
	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
		m    string
	}{
		{"card", handleMeshCard, http.MethodGet},
		{"join", handleMeshJoin, http.MethodPost},
		{"task", handleMeshTask, http.MethodPost},
		{"members", handleMeshMembers, http.MethodGet},
	} {
		rec := httptest.NewRecorder()
		tc.fn(rec, httptest.NewRequest(tc.m, "/api/mesh/"+tc.name, strings.NewReader("{}")))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s 默认关闭应为 404，实际 %d", tc.name, rec.Code)
		}
	}
}

// 开启后：取卡 → 过脱敏 → 回 join，必须成功。这是跨机组网的第一跳。
func TestGatewayMeshCardSurvivesMaskAndJoins(t *testing.T) {
	meshTestSetup(t, true)
	code, body := meshCardRoundTrip(t)
	if code != http.StatusOK {
		t.Fatalf("拿自己的卡注册自己应成功，实际 %d：%s", code, body)
	}
	if !strings.Contains(body, `"ok":true`) {
		t.Errorf("join 响应异常：%s", body)
	}
}

// 结构字段白名单：endpoint 不打码，普通文本里的卡号照打。
func TestPIIMaskJSONSkipsStructuralKeys(t *testing.T) {
	body := []byte(`{"endpoint":"127.0.0.1:9443","note":"4111111111111111","nodeId":"13800138000"}`)
	got := string(maskPIIJSON(body))
	if !strings.Contains(got, `"endpoint":"127.0.0.1:9443"`) {
		t.Errorf("endpoint 被脱敏：%s", got)
	}
	if !strings.Contains(got, `"nodeId":"13800138000"`) {
		t.Errorf("nodeId 被脱敏：%s", got)
	}
	if strings.Contains(got, "4111111111111111") {
		t.Errorf("普通文本里的卡号没被脱敏：%s", got)
	}
	if !json.Valid([]byte(got)) {
		t.Errorf("脱敏后非法 JSON：%s", got)
	}
}

// X-TSG-Mask: off 必须让整条响应原样通过（签名载荷场景）。
func TestPIIWriterHonoursMaskOff(t *testing.T) {
	cfgMu.Lock()
	oldMask := cfg.Security.PIIMaskEnabled
	cfg.Security.PIIMaskEnabled = true
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.Security.PIIMaskEnabled = oldMask
		cfgMu.Unlock()
	})

	payload := `{"endpoint":"127.0.0.1:9443"}`

	rec := httptest.NewRecorder()
	sw := &piiResponseWriter{ResponseWriter: rec}
	sw.Header().Set("Content-Type", "application/json")
	sw.Header().Set("X-TSG-Mask", "off")
	_, _ = sw.Write([]byte(payload))
	sw.flush()
	if got := rec.Body.String(); got != payload {
		t.Errorf("声明 off 后仍被改写：%s", got)
	}
	if rec.Header().Get("X-TSG-Mask") != "" {
		t.Error("X-TSG-Mask 是内部信号，不应出现在响应头里")
	}

	// 未声明 off 时必须仍然脱敏，否则等于把功能关掉。
	// 用非结构字段做样本：endpoint 属于白名单，本来就不该打码。
	rec2 := httptest.NewRecorder()
	sw2 := &piiResponseWriter{ResponseWriter: rec2}
	sw2.Header().Set("Content-Type", "application/json")
	_, _ = sw2.Write([]byte(`{"note":"访问 127.0.0.1 失败","card":"4111111111111111"}`))
	sw2.flush()
	if strings.Contains(rec2.Body.String(), "127.0.0.1") || strings.Contains(rec2.Body.String(), "4111111111111111") {
		t.Errorf("默认路径未脱敏：%s", rec2.Body.String())
	}
}
