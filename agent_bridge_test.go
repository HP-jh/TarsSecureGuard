package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/agentbridge"
)

func resetAgentBridgeStateForTest() {
	s := agentBridgeRuntimeState
	s.mu.Lock()
	s.mgr = nil
	s.history = nil
	s.loaded = false
	s.mu.Unlock()
}

func TestAgentBridgeMarkerBuildParse(t *testing.T) {
	detail, err := buildAgentBridgeDetail("codex", "", 90, "分析仓库结构")
	if err != nil {
		t.Fatalf("构建派工详情失败: %v", err)
	}
	if !strings.HasPrefix(detail, "[agentbridge runtime=codex mode=readonly timeout=90]") {
		t.Fatalf("标记格式异常: %q", detail)
	}
	req, prompt, has, perr := parseAgentBridgeMarker(detail)
	if perr != nil || !has {
		t.Fatalf("解析标记失败: %v has=%v", perr, has)
	}
	if req.Runtime != "codex" || req.Mode != "readonly" || req.Timeout != 90 || prompt != "分析仓库结构" {
		t.Fatalf("解析结果异常: req=%+v prompt=%q", req, prompt)
	}
	if _, _, has, _ := parseAgentBridgeMarker("普通派工单"); has {
		t.Fatal("普通工单不应误判为桥接标记")
	}
}

func TestAgentBridgeMarkerRejectsDangerousInputs(t *testing.T) {
	bad := []struct {
		runtime string
		mode    string
		prompt  string
	}{
		{"", "readonly", "x"},
		{"unknown", "readonly", "x"},
		{"sweagent", "readonly", "x"},
		{"codex", "workspace", "x"},
		{"codex", "readonly", "  "},
	}
	for _, tc := range bad {
		if _, err := buildAgentBridgeDetail(tc.runtime, tc.mode, 0, tc.prompt); err == nil {
			t.Fatalf("危险/非法输入应拒绝: %+v", tc)
		}
	}
	if _, _, has, err := parseAgentBridgeMarker("[agentbridge runtime=codex mode=readonly]\n"); !has || err == nil {
		t.Fatal("缺少任务内容的标记应报错")
	}
	if _, _, has, err := parseAgentBridgeMarker("[agentbridge runtime=codex mode=workspace]\ntask"); !has || err != nil {
		t.Fatal("解析层应保留 mode 供接单端显式拒绝")
	}
}

func TestAgentBridgeHTTPListAndConfigPersist(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	resetAgentBridgeStateForTest()
	defer resetAgentBridgeStateForTest()
	initModuleDefaults()
	defer func() {
		modMu.Lock()
		modStates = map[string]bool{}
		modMu.Unlock()
	}()

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/agents/bridge", nil)
	handleAgentBridge(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET 状态码 = %d body=%s", rec.Code, rec.Body.String())
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("响应不是 JSON: %v", err)
	}
	rts, ok := body["runtimes"].([]interface{})
	if !ok || len(rts) < 4 {
		t.Fatalf("runtimes 列表异常: %#v", body["runtimes"])
	}
	sec, ok := body["security"].(map[string]interface{})
	if !ok || sec["defaultMode"] != "readonly" {
		t.Fatalf("安全口径异常: %#v", body["security"])
	}

	// 配置只允许保存路径和变量名，不落盘密钥；保存后可被下一次加载读回。
	cfg := loadAgentBridgeConfig()
	cfg.TimeoutSeconds = 77
	cfg.MaxConcurrent = 2
	cfg.AllowEnv = []string{"OPENAI_API_KEY", "bad-name"}
	fakeExe := filepath.Join(dir, "fake-codex")
	if err := os.WriteFile(fakeExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.RuntimePaths = map[string]string{"codex": fakeExe}
	if err := saveAgentBridgeConfig(cfg); err != nil {
		t.Fatalf("保存配置失败: %v", err)
	}
	data, err := os.ReadFile(agentBridgeConfigPath())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "sk-") || strings.Contains(string(data), "Bearer") {
		t.Fatalf("桥接配置不应包含密钥内容: %s", data)
	}
	resetAgentBridgeStateForTest()
	mgr := ensureAgentBridge()
	got := mgr.Config()
	if got.TimeoutSeconds != 77 || len(got.AllowEnv) != 1 || got.AllowEnv[0] != "OPENAI_API_KEY" {
		t.Fatalf("配置读回异常: %+v", got)
	}
	if got.RuntimePaths["codex"] != fakeExe {
		t.Fatalf("运行时路径未读回: %+v", got.RuntimePaths)
	}
	if !moduleAllowedForBridge() {
		t.Fatal("agentBridge 模块默认应启用")
	}
}

func moduleAllowedForBridge() bool {
	initModuleDefaults()
	return moduleEnabledByID("agentBridge")
}

func TestAgentBridgeMeshMarkerCarriesMeshCaps(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("TSG_APP_DIR", dir)
	resetAgentBridgeStateForTest()
	defer resetAgentBridgeStateForTest()
	initModuleDefaults()
	defer func() {
		modMu.Lock()
		modStates = map[string]bool{}
		modMu.Unlock()
	}()
	fakeExe := filepath.Join(dir, "fake-codex")
	if err := os.WriteFile(fakeExe, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := saveAgentBridgeConfig(agentbridgeConfigWithPath("codex", fakeExe)); err != nil {
		t.Fatal(err)
	}
	resetAgentBridgeStateForTest()
	found := false
	for _, c := range ecosystemCapabilities() {
		if c == "agentbridge:codex" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("生态能力应包含 agentbridge:codex: %v", ecosystemCapabilities())
	}
}

func agentbridgeConfigWithPath(id, path string) agentbridge.Config {
	return agentbridge.Config{RuntimePaths: map[string]string{id: path}, TimeoutSeconds: 30}
}
