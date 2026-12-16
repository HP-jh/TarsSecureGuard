package main

// v5.5.96 新能力测试：模型库、网关策略、协议统一执行与真实 SSE 流式。

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func newV594Request(method, target string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, target, body)
	r.RemoteAddr = "127.0.0.1:43210"
	return r
}

func resetModelLibraryTest(t *testing.T) {
	t.Helper()
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	oldFile := modelLibraryCacheFile
	oldURL := hfModelsAPIURL
	oldClient := modelLibraryHTTPClient
	cfgMu.Lock()
	oldCfg := cfg.ModelLibrary
	cfg.ModelLibrary = ModelLibraryCfg{MaxModels: 20}
	cfgMu.Unlock()
	modelLibraryMu.Lock()
	oldCache := modelLibraryCache
	oldLoaded := modelLibraryLoaded
	oldErr := modelLibraryLastError
	oldReport := modelLibraryLastReport
	modelLibraryCache = modelLibraryCacheData{Version: 1}
	modelLibraryLoaded = false
	modelLibraryLastError = ""
	modelLibraryLastReport = nil
	modelLibraryMu.Unlock()
	modelLibraryCacheFile = filepath.Join(t.TempDir(), "model-library-test.json")
	t.Cleanup(func() {
		modelLibraryMu.Lock()
		modelLibraryCache = oldCache
		modelLibraryLoaded = oldLoaded
		modelLibraryLastError = oldErr
		modelLibraryLastReport = oldReport
		modelLibraryMu.Unlock()
		modelLibraryCacheFile = oldFile
		hfModelsAPIURL = oldURL
		modelLibraryHTTPClient = oldClient
		cfgMu.Lock()
		cfg.ModelLibrary = oldCfg
		cfgMu.Unlock()
	})
}

func TestLibrarySnapshotAndFilter(t *testing.T) {
	resetModelLibraryTest(t)
	models := modelLibrarySnapshot()
	if len(models) < 40 {
		t.Fatalf("内置模型库条目过少: %d", len(models))
	}
	found := false
	for _, m := range models {
		if m.ID == "openai/gpt-4o" {
			found = true
			if m.ContextLen == 0 || len(m.Caps) == 0 {
				t.Errorf("gpt-4o 应带上下文和 caps 元数据: %+v", m)
			}
		}
	}
	if !found {
		t.Fatal("模型库缺少 openai/gpt-4o")
	}
	page, total := filterLibraryModels(models, "qwen", "", "", "", "", 10, 0)
	if total == 0 || len(page) == 0 {
		t.Fatalf("qwen 过滤应命中模型，total=%d", total)
	}
	for _, m := range page {
		hay := strings.ToLower(m.ID + " " + m.Family + " " + m.Provider + " " + m.Model)
		if !strings.Contains(hay, "qwen") {
			t.Errorf("过滤结果不包含 qwen: %s", m.ID)
		}
	}
	vision, vtotal := filterLibraryModels(models, "", "", "", "", capVision, 50, 0)
	if vtotal == 0 {
		t.Fatal("cap=vision 应至少命中一条模型")
	}
	for _, m := range vision {
		if !containsStr(m.Caps, capVision) {
			t.Errorf("cap 过滤混入非 vision 模型: %s", m.ID)
		}
	}
}

func TestLibraryHFCheckRefreshAndAutoDue(t *testing.T) {
	resetModelLibraryTest(t)
	var payload atomic.Value
	payload.Store([]map[string]interface{}{
		{
			"id": "org/model-a", "author": "org", "pipeline_tag": "text-generation",
			"tags": []string{"license:mit", "reasoning"}, "downloads": 100, "likes": 5,
			"lastModified": "2026-12-01T00:00:00Z", "sha": "sha1",
			"config":      map[string]interface{}{"max_position_embeddings": 131072},
			"safetensors": map[string]interface{}{"total": 7000000000},
		},
		{
			"id": "org/model-b", "author": "org", "pipeline_tag": "text-generation",
			"tags": []string{"license:apache-2.0"}, "downloads": 50, "likes": 2,
			"lastModified": "2026-12-01T00:00:00Z", "sha": "sha-b1",
			"config": map[string]interface{}{"max_position_embeddings": 32768},
		},
	})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(payload.Load())
	}))
	defer srv.Close()
	hfModelsAPIURL = srv.URL
	modelLibraryHTTPClient = srv.Client()

	ctx := t.Context()
	rep, err := modelLibraryCheckUpdates(ctx, "", 10)
	if err != nil {
		t.Fatalf("check 失败: %v", err)
	}
	if rep.Fetched != 2 || rep.Added != 2 || rep.Updated != 0 {
		t.Fatalf("首次 check 报告不对: %+v", rep)
	}
	st := modelLibraryStatusSnapshot()
	if st.PendingNew != 2 || !st.UpdateAvailable || st.HuggingFace != 0 {
		t.Fatalf("check 后 pending 状态不对: %+v", st)
	}
	if modelLibraryAutoDue(time.Now()) {
		t.Fatal("刚检查过不应立即到期")
	}

	rep, err = modelLibraryRefresh(ctx, "huggingface", "", 10)
	if err != nil {
		t.Fatalf("refresh 失败: %v", err)
	}
	if !rep.Applied || rep.Added != 2 {
		t.Fatalf("首次 refresh 报告不对: %+v", rep)
	}
	st = modelLibraryStatusSnapshot()
	if st.HuggingFace != 2 || st.PendingUpdates != 0 || st.UpdateAvailable {
		t.Fatalf("refresh 后状态不对: %+v", st)
	}
	if _, err := os.Stat(modelLibraryCacheFile); err != nil {
		t.Fatalf("缓存文件未落盘: %v", err)
	}
	all := modelLibrarySnapshot()
	var found *LibraryModel
	for i := range all {
		if all[i].ID == "hf/org/model-a" {
			found = &all[i]
			break
		}
	}
	if found == nil {
		t.Fatal("刷新后模型库缺少 hf/org/model-a")
	}
	if found.ContextLen != 131072 || !found.OpenWeights || strings.ToLower(found.License) != "mit" {
		t.Errorf("HF 元数据解析不对: %+v", found)
	}
	if !containsStr(found.Caps, capReasoning) || !containsStr(found.Caps, capLongContext) {
		t.Errorf("HF 能力推断不对: %+v", found.Caps)
	}

	// 上游变更：model-a 新 sha，model-b 删除，model-c 新增。
	payload.Store([]map[string]interface{}{
		{
			"id": "org/model-a", "author": "org", "pipeline_tag": "text-generation",
			"tags": []string{"license:mit"}, "downloads": 120, "likes": 6,
			"lastModified": "2026-12-02T00:00:00Z", "sha": "sha2",
			"config": map[string]interface{}{"max_position_embeddings": 131072},
		},
		{
			"id": "org/model-c", "author": "org", "pipeline_tag": "text-generation",
			"tags": []string{"license:mit"}, "downloads": 10, "likes": 1,
			"lastModified": "2026-12-02T00:00:00Z", "sha": "sha-c",
		},
	})
	rep, err = modelLibraryCheckUpdates(ctx, "", 10)
	if err != nil {
		t.Fatalf("变更 check 失败: %v", err)
	}
	if rep.Added != 1 || rep.Updated != 1 {
		t.Fatalf("变更 check 报告不对: %+v", rep)
	}
	st = modelLibraryStatusSnapshot()
	if st.PendingNew != 1 || st.PendingUpdated != 1 || !st.UpdateAvailable {
		t.Fatalf("变更后 pending 状态不对: %+v", st)
	}
	// check 不覆盖缓存
	if cache := modelLibraryCacheSnapshot(); len(cache.Models) != 2 {
		t.Fatalf("check 不应覆盖缓存，现有 %d 条", len(cache.Models))
	}
	rep, err = modelLibraryRefresh(ctx, "huggingface", "", 10)
	if err != nil {
		t.Fatalf("二次 refresh 失败: %v", err)
	}
	if rep.Added != 1 || rep.Updated != 1 || rep.Removed != 1 {
		t.Fatalf("二次 refresh 报告不对: %+v", rep)
	}
	if got := len(modelLibraryCacheSnapshot().Models); got != 2 {
		t.Fatalf("二次 refresh 后应为 2 条，实际 %d", got)
	}

	auto := false
	cfgMu.Lock()
	cfg.ModelLibrary.AutoUpdate = &auto
	cfgMu.Unlock()
	if modelLibraryAutoDue(time.Now().Add(1000 * time.Hour)) {
		t.Fatal("关闭自动更新后不应到期")
	}
	cfgMu.Lock()
	cfg.ModelLibrary.AutoUpdate = nil
	cfg.ModelLibrary.UpdateHours = 1
	modelLibraryMu.Lock()
	modelLibraryCache.CheckedAt = time.Now().Add(-2 * time.Hour)
	modelLibraryCache.UpdatedAt = modelLibraryCache.CheckedAt
	modelLibraryMu.Unlock()
	cfgMu.Unlock()
	if !modelLibraryAutoDue(time.Now()) {
		t.Fatal("超过更新周期应判定到期")
	}
}

func TestLibraryHTTPEndpoints(t *testing.T) {
	resetModelLibraryTest(t)
	t.Setenv("TSG_APP_DIR", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"id":"org/http-model","lastModified":"2026-12-01T00:00:00Z","sha":"s1"}]`))
	}))
	defer srv.Close()
	hfModelsAPIURL = srv.URL
	modelLibraryHTTPClient = srv.Client()

	r := newV594Request(http.MethodGet, "/api/admin/model-library?q=qwen&limit=5", nil)
	w := httptest.NewRecorder()
	handleModelLibrary(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("model-library 列表状态码: %d %s", w.Code, w.Body.String())
	}
	var listResp map[string]interface{}
	if err := json.Unmarshal(w.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("解析列表响应失败: %v", err)
	}
	if _, ok := listResp["models"]; !ok || listResp["status"] == nil {
		t.Fatalf("列表响应缺字段: %v", listResp)
	}

	r2 := newV594Request(http.MethodGet, "/api/admin/model-library/status", nil)
	w2 := httptest.NewRecorder()
	handleModelLibraryStatus(w2, r2)
	if w2.Code != http.StatusOK || !strings.Contains(w2.Body.String(), `"total"`) {
		t.Fatalf("状态端点异常: %d %s", w2.Code, w2.Body.String())
	}

	r3 := newV594Request(http.MethodPost, "/api/admin/model-library/check", strings.NewReader(`{}`))
	w3 := httptest.NewRecorder()
	handleModelLibraryCheck(w3, r3)
	if w3.Code != http.StatusOK || !strings.Contains(w3.Body.String(), `"success":true`) {
		t.Fatalf("check 端点异常: %d %s", w3.Code, w3.Body.String())
	}
	r4 := newV594Request(http.MethodPost, "/api/admin/model-library/refresh", strings.NewReader(`{"source":"huggingface"}`))
	w4 := httptest.NewRecorder()
	handleModelLibraryRefresh(w4, r4)
	if w4.Code != http.StatusOK || !strings.Contains(w4.Body.String(), `"success":true`) {
		t.Fatalf("refresh 端点异常: %d %s", w4.Code, w4.Body.String())
	}
}

func restoreGatewayPolicyTest(t *testing.T) {
	t.Helper()
	cfgMu.Lock()
	old := cfg.GatewayPolicy
	if old.MaxRetries != nil {
		v := *old.MaxRetries
		old.MaxRetries = &v
	}
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.GatewayPolicy = old
		cfgMu.Unlock()
	})
}

func setGatewayPolicyTest(t *testing.T, c GatewayPolicyCfg) {
	t.Helper()
	cfgMu.Lock()
	cfg.GatewayPolicy = c
	cfgMu.Unlock()
}

func TestGatewayPolicyEffectiveProfiles(t *testing.T) {
	restoreGatewayPolicyTest(t)
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	if presets := gatewayPolicyPresets(); len(presets) != 3 {
		t.Fatalf("应有 3 档预设，实际 %d", len(presets))
	}
	// speed + 快速小模型 + 本地：45000 * 0.8 * 1.3 = 46800
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "speed"})
	eff := effectiveModelPolicy("local/qwen2.5-3b", nil)
	if eff.Mode != "speed" || eff.TimeoutMs != 46800 || eff.MaxRetries != 0 || eff.CacheMode != "prefer" {
		t.Fatalf("speed/local 策略不对: %+v", eff)
	}
	if eff.LatencyClass != "fast" || !eff.LibraryHit {
		t.Fatalf("应识别本地快速模型: %+v", eff)
	}
	if eff.StreamTimeoutMs != 120000 {
		t.Fatalf("流式超时下限应为 120000ms，实际 %d", eff.StreamTimeoutMs)
	}
	// reasoning 模型：45000 * 1.6 = 72000
	eff = effectiveModelPolicy("openai/o3", nil)
	if eff.LatencyClass != "deep" || eff.TimeoutMs != 72000 {
		t.Fatalf("reasoning 模型策略不对: %+v", eff)
	}
	// stability + 本地：重试 2 +1 本地加成，超时 180000*0.8*1.3=187200
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "stability"})
	eff = effectiveModelPolicy("local/qwen2.5-3b", nil)
	if eff.MaxRetries != 3 || eff.TimeoutMs != 187200 {
		t.Fatalf("stability/local 策略不对: %+v", eff)
	}
	// 手动覆盖：超时下限/上限、缓存 bypass、兜底模型
	z := 0
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "balanced", TimeoutMs: 1, MaxRetries: &z, CacheMode: "bypass", FallbackModel: "openai/gpt-4o-mini"})
	eff = effectiveModelPolicy("openai/gpt-4o", []Message{{Role: "user", Content: "hi"}})
	if eff.TimeoutMs < 5000 || eff.CacheMode != "bypass" || eff.MaxRetries != 0 || eff.FallbackModel != "openai/gpt-4o-mini" {
		t.Fatalf("手动覆盖策略不对: %+v", eff)
	}
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "balanced", TimeoutMs: 999999})
	eff = effectiveModelPolicy("openai/gpt-4o", nil)
	if eff.TimeoutMs > 280000 {
		t.Fatalf("超时上限应钳制到 280000，实际 %d", eff.TimeoutMs)
	}
}

func TestGatewayPolicyHTTPValidationAndSave(t *testing.T) {
	restoreGatewayPolicyTest(t)
	t.Setenv("TSG_APP_DIR", t.TempDir())
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "balanced"})
	r := newV594Request(http.MethodPost, "/api/admin/gateway-policy", strings.NewReader(`{"mode":"invalid"}`))
	w := httptest.NewRecorder()
	handleGatewayPolicy(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("非法 mode 应 400，实际 %d %s", w.Code, w.Body.String())
	}
	r = newV594Request(http.MethodPost, "/api/admin/gateway-policy", strings.NewReader(`{"mode":"speed","timeoutMs":9999999}`))
	w = httptest.NewRecorder()
	handleGatewayPolicy(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("越界 timeoutMs 应 400，实际 %d", w.Code)
	}
	r = newV594Request(http.MethodPost, "/api/admin/gateway-policy", strings.NewReader(`{"mode":"stability","timeoutMs":120000,"maxRetries":2,"fallbackModel":"qwen2.5-3b","cacheMode":"bypass"}`))
	w = httptest.NewRecorder()
	handleGatewayPolicy(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"success":true`) {
		t.Fatalf("保存策略失败: %d %s", w.Code, w.Body.String())
	}
	got := gatewayPolicyConfigSnapshot()
	if got.Mode != "stability" || got.TimeoutMs != 120000 || got.MaxRetries == nil || *got.MaxRetries != 2 ||
		got.FallbackModel != "qwen2.5-3b" || got.CacheMode != "bypass" {
		t.Fatalf("策略未按请求保存: %+v", got)
	}
	r = newV594Request(http.MethodGet, "/api/admin/gateway-policy?model=openai/o3", nil)
	w = httptest.NewRecorder()
	handleGatewayPolicy(w, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"fallbackModel":"qwen2.5-3b"`) {
		t.Fatalf("策略读取异常: %d %s", w.Code, w.Body.String())
	}
}

func overrideCloudProviders(t *testing.T, overrides map[string]ProviderOverride) {
	t.Helper()
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	cfgMu.Lock()
	saved := cfg.V32Config.Providers
	cfg.V32Config.Providers = overrides
	cfgMu.Unlock()
	v32CacheInvalidate("v594_test_providers_setup")
	resetCircuit(t)
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.V32Config.Providers = saved
		cfgMu.Unlock()
		v32CacheInvalidate("v594_test_providers_teardown")
		resetCircuit(t)
	})
}

func TestOpenAIStreamPolicyFallbackAndSSE(t *testing.T) {
	restoreGatewayPolicyTest(t)
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	restoreTripwire := setTripwireEnabled(true)
	defer restoreTripwire()

	var primaryHits, fallbackHits int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&primaryHits, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"primary down"}`))
	}))
	defer primary.Close()
	fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&fallbackHits, 1)
		body, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(body), `"stream":true`) {
			t.Errorf("上游未收到 stream:true: %s", string(body))
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fl, _ := w.(http.Flusher)
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"来自兜底\"}}]}\n\n"))
		if fl != nil {
			fl.Flush()
		}
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n"))
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer fallback.Close()

	overrideCloudProviders(t, map[string]ProviderOverride{
		"openai":   {APIKey: "tsg-test-key-stream-primary", BaseURL: primary.URL},
		"deepseek": {APIKey: "tsg-test-key-stream-fallback", BaseURL: fallback.URL},
	})
	retries := 1
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "stability", MaxRetries: &retries, FallbackModel: "deepseek/deepseek-chat"})
	t.Setenv("TSG_APP_DIR", t.TempDir())

	body := `{"model":"openai/gpt-4o","messages":[{"role":"user","content":"hello stream"}],"stream":true}`
	r := newV594Request(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleV1(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("流式回退后应 200，实际 %d：%s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		t.Fatalf("Content-Type 应为 SSE，实际 %q", ct)
	}
	out := w.Body.String()
	if !strings.Contains(out, "来自兜底") || !strings.Contains(out, "chat.completion.chunk") || !strings.Contains(out, "[DONE]") {
		t.Fatalf("SSE 输出不完整: %s", out)
	}
	if primaryHits != 1 || fallbackHits != 1 {
		t.Fatalf("候选命中次数不对: primary=%d fallback=%d", primaryHits, fallbackHits)
	}
	if w.Flushed {
		// ResponseRecorder 在调用 Flush 后置位，确保真实增量刷新被触发。
	} else {
		t.Fatal("SSE 写入后应调用 Flush")
	}
}

func TestOpenAIStreamOutboundTripwireBlocks(t *testing.T) {
	restoreGatewayPolicyTest(t)
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	restoreTripwire := setTripwireEnabled(true)
	defer restoreTripwire()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"key=AKIAIOSFODNN7EXAMPLE\"}}]}\n\n"))
	}))
	defer srv.Close()
	overrideCloudProviders(t, map[string]ProviderOverride{
		"openai": {APIKey: "tsg-test-key-stream-block", BaseURL: srv.URL},
	})
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "speed"})
	t.Setenv("TSG_APP_DIR", t.TempDir())
	body := `{"model":"openai/gpt-4o","messages":[{"role":"user","content":"hello"}],"stream":true}`
	r := newV594Request(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleV1(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatalf("首个流式分片命中出站检测应 403，实际 %d：%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatal("被拦截的敏感内容不能写入响应")
	}
	if !strings.Contains(w.Body.String(), "tripwire outbound") {
		t.Fatalf("应返回 tripwire 说明: %s", w.Body.String())
	}
}

func TestAnthropicProtocolCacheFallbackAndStream(t *testing.T) {
	restoreGatewayPolicyTest(t)
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	restoreTripwire := setTripwireEnabled(true)
	defer restoreTripwire()
	var hits int32
	var lastModel string
	var lastStream bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		var req map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&req)
		lastModel, _ = req["model"].(string)
		lastStream, _ = req["stream"].(bool)
		if lastStream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":3}}}\n\n"))
			_, _ = w.Write([]byte("event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"流式回答\"}}\n\n"))
			_, _ = w.Write([]byte("event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))
			return
		}
		if lastModel == "claude-sonnet-4-5" {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"boom"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"非流式回答"}],"usage":{"input_tokens":4,"output_tokens":5},"stop_reason":"end_turn"}`))
	}))
	defer srv.Close()
	overrideCloudProviders(t, map[string]ProviderOverride{
		"anthropic": {APIKey: "tsg-test-key-anth", BaseURL: srv.URL},
	})
	t.Setenv("TSG_APP_DIR", t.TempDir())

	// 非流式：主模型 500，策略兜底到 claude-haiku-4-5 成功。
	retries := 1
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "balanced", MaxRetries: &retries, FallbackModel: "claude-haiku-4-5"})
	body := `{"model":"claude-sonnet-4-5","messages":[{"role":"user","content":"protocol fallback"}],"max_tokens":64}`
	r := newV594Request(http.MethodPost, "/v1/messages", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleV1AnthropicMessages(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("Anthropic 兜底应成功，实际 %d：%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "非流式回答") || lastModel != "claude-haiku-4-5" {
		t.Fatalf("兜底响应/模型不对: body=%s model=%s", w.Body.String(), lastModel)
	}
	hitsAfterFallback := atomic.LoadInt32(&hits)
	if hitsAfterFallback != 2 {
		t.Fatalf("兜底应恰好两次上游请求（主+备），实际 %d", hitsAfterFallback)
	}

	// 同一请求再发一次：应命中缓存，不再打上游（主模型 claude-sonnet 失败响应不会被缓存，
	// 这里用兜底成功的同一模型 key 验证缓存：把请求模型设为 claude-haiku-4-5）。
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "balanced"})
	bodyHaiku := `{"model":"claude-haiku-4-5","messages":[{"role":"user","content":"protocol cache key"}],"max_tokens":64}`
	for i := 0; i < 2; i++ {
		rr := newV594Request(http.MethodPost, "/v1/messages", strings.NewReader(bodyHaiku))
		ww := httptest.NewRecorder()
		handleV1AnthropicMessages(ww, rr)
		if ww.Code != http.StatusOK || !strings.Contains(ww.Body.String(), "非流式回答") {
			t.Fatalf("缓存请求 %d 失败: %d %s", i, ww.Code, ww.Body.String())
		}
	}
	if got := atomic.LoadInt32(&hits); got != hitsAfterFallback+1 {
		t.Fatalf("第二次相同 Anthropic 请求应命中缓存，上游命中数=%d", got)
	}

	// 流式：原生 Anthropic SSE 透传。
	streamBody := `{"model":"claude-haiku-4-5","messages":[{"role":"user","content":"protocol stream"}],"max_tokens":64,"stream":true}`
	rs := newV594Request(http.MethodPost, "/v1/messages", strings.NewReader(streamBody))
	ws := httptest.NewRecorder()
	handleV1AnthropicMessages(ws, rs)
	if ws.Code != http.StatusOK || !strings.Contains(ws.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("Anthropic 流式响应头不对: %d %q %s", ws.Code, ws.Header().Get("Content-Type"), ws.Body.String())
	}
	if !strings.Contains(ws.Body.String(), "流式回答") || !strings.Contains(ws.Body.String(), "content_block_delta") {
		t.Fatalf("Anthropic SSE 内容不对: %s", ws.Body.String())
	}
	if !lastStream {
		t.Fatal("上游未收到 stream:true")
	}
}

func TestAnthropicCircuitBreakerOpens(t *testing.T) {
	restoreGatewayPolicyTest(t)
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"down"}`))
	}))
	defer srv.Close()
	overrideCloudProviders(t, map[string]ProviderOverride{
		"anthropic": {APIKey: "tsg-test-key-anth-cb", BaseURL: srv.URL},
	})
	cfgMu.Lock()
	oldCirc := cfg.V32Config.Circuit
	cfg.V32Config.Circuit.FailureThreshold = 2
	cfgMu.Unlock()
	t.Cleanup(func() {
		cfgMu.Lock()
		cfg.V32Config.Circuit = oldCirc
		cfgMu.Unlock()
	})
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "balanced"})
	t.Setenv("TSG_APP_DIR", t.TempDir())
	for i := 0; i < 2; i++ {
		body := `{"model":"claude-haiku-4-5","messages":[{"role":"user","content":"cb-` + string(rune('a'+i)) + `"}]}`
		r := newV594Request(http.MethodPost, "/v1/messages", strings.NewReader(body))
		w := httptest.NewRecorder()
		handleV1AnthropicMessages(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("失败请求 %d 应 503，实际 %d", i, w.Code)
		}
	}
	before := atomic.LoadInt32(&hits)
	r := newV594Request(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"claude-haiku-4-5","messages":[{"role":"user","content":"cb-c"}]}`))
	w := httptest.NewRecorder()
	handleV1AnthropicMessages(w, r)
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "熔断") {
		t.Fatalf("熔断打开后应 503 且说明熔断，实际 %d %s", w.Code, w.Body.String())
	}
	if atomic.LoadInt32(&hits) != before {
		t.Fatal("熔断打开后不应再打上游")
	}
}

func TestGeminiProtocolCacheAndStream(t *testing.T) {
	restoreGatewayPolicyTest(t)
	if err := loadProviderRegistry(); err != nil {
		t.Fatalf("loadProviderRegistry: %v", err)
	}
	restoreTripwire := setTripwireEnabled(true)
	defer restoreTripwire()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		if strings.Contains(r.URL.Path, ":streamGenerateContent") {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Gemini 流式\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":2,\"candidatesTokenCount\":3}}\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"Gemini 非流式"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":2}}`))
	}))
	defer srv.Close()
	overrideCloudProviders(t, map[string]ProviderOverride{
		"google-gemini": {APIKey: "tsg-test-key-gem", BaseURL: srv.URL},
	})
	setGatewayPolicyTest(t, GatewayPolicyCfg{Mode: "balanced"})
	t.Setenv("TSG_APP_DIR", t.TempDir())

	body := `{"contents":[{"role":"user","parts":[{"text":"gemini cache probe"}]}]}`
	for i := 0; i < 2; i++ {
		r := newV594Request(http.MethodPost, "/v1beta/models/gemini-2.5-flash:generateContent", strings.NewReader(body))
		w := httptest.NewRecorder()
		handleV1BetaGeminiGenerate(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Gemini 非流式") {
			t.Fatalf("Gemini 非流式请求 %d 失败: %d %s", i, w.Code, w.Body.String())
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("第二次相同 Gemini 请求应命中缓存，上游命中数=%d", got)
	}
	rs := newV594Request(http.MethodPost, "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse", strings.NewReader(`{"contents":[{"role":"user","parts":[{"text":"gemini stream probe"}]}]}`))
	ws := httptest.NewRecorder()
	handleV1BetaGeminiGenerate(ws, rs)
	if ws.Code != http.StatusOK || !strings.Contains(ws.Header().Get("Content-Type"), "text/event-stream") {
		t.Fatalf("Gemini 流式响应头不对: %d %q %s", ws.Code, ws.Header().Get("Content-Type"), ws.Body.String())
	}
	if !strings.Contains(ws.Body.String(), "Gemini 流式") {
		t.Fatalf("Gemini SSE 内容不对: %s", ws.Body.String())
	}
}
