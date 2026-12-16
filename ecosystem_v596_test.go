package main

// v5.5.96 生态契约 / 插件契约 / sidecar 代理与超时修复测试。

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/pkg/mcp"
)

func TestEcosystemRegistryMatchesDocsAndRealTools(t *testing.T) {
	if len(mcp.Registry) < 17 {
		t.Fatalf("生态注册表应覆盖 Tars MCP 仓库，当前仅 %d 项", len(mcp.Registry))
	}
	legacyPlaceholders := map[string]bool{
		"bifrost_chat": true, "bifrost_models": true, "portkey_guard": true, "oneapi_channels": true,
		"higress_route": true, "higress_plugin": true, "langchain_chain": true, "langchain_agent": true,
		"n8n_trigger": true, "n8n_workflow": true, "autogpt_task": true, "autogpt_browse": true,
		"ragflow_search": true, "ragflow_ingest": true, "mem0_recall": true, "mem0_store": true,
		"openwebui_models": true, "owasp_report": true, "wazuh_alert": true, "wazuh_scan": true,
		"bridge_ui": true, "bridge_event": true,
	}
	for _, in := range mcp.Registry {
		if in.Kind == "" || len(in.Capabilities) == 0 || len(in.MeshRoles) == 0 || len(in.Tools) == 0 {
			t.Fatalf("集成 %s 缺少 kind/capabilities/meshRoles/tools 声明", in.Name)
		}
		for _, tool := range in.Tools {
			if legacyPlaceholders[tool] {
				t.Fatalf("集成 %s 仍声明不存在的旧工具 %s", in.Name, tool)
			}
		}
	}
	if oc, _ := mcp.Find("OpenClawSandbox"); oc == nil || strings.Join(oc.StdioArgs, " ") != "mcp --transport stdio" {
		t.Fatalf("OpenClawSandbox 应声明 mcp 子命令参数: %+v", oc)
	}
	if vc, _ := mcp.Find("VoiceCorrection"); vc == nil || len(vc.StdioArgs) == 0 || vc.StdioArgs[0] != "-transport=stdio" {
		t.Fatalf("VoiceCorrection 应声明 -transport=stdio: %+v", vc)
	}
	b, err := os.ReadFile(filepath.Join("docs", "mcp-registry.json"))
	if err != nil {
		t.Fatalf("缺少 docs/mcp-registry.json: %v", err)
	}
	if string(b) != string(mcp.RegistryJSON()) {
		t.Fatal("docs/mcp-registry.json 与 pkg/mcp.Registry 不一致，需重新生成")
	}
}

func TestPluginGatewaySpecValidation(t *testing.T) {
	if err := validateSidecarGatewaySpec(nil); err != nil {
		t.Fatalf("无 gateway 段的旧插件应兼容: %v", err)
	}
	legacy := gatewaySpecOrLegacy(nil)
	if legacy.Kind != "custom" || legacy.APIVersion != pluginProtocolVersion {
		t.Fatalf("旧插件默认契约不对: %+v", legacy)
	}
	good := &sidecarGatewaySpec{Kind: "browser", Capabilities: []string{"screenshot", "click"}, MeshRoles: []string{"browser-automation"}, Tools: []string{"open_page"}, MinTSGVersion: "5.5.96"}
	if err := validateSidecarGatewaySpec(good); err != nil {
		t.Fatalf("合法网关声明不应被拒: %v", err)
	}
	if good.APIVersion != pluginProtocolVersion {
		t.Fatalf("缺省 apiVersion 应补全: %q", good.APIVersion)
	}
	cases := []*sidecarGatewaySpec{
		{APIVersion: "bad/v9", Kind: "browser"},
		{Kind: "unknown-kind"},
		{Kind: "browser", Capabilities: []string{"Bad Upper"}},
		{Kind: "browser", Capabilities: []string{"ok", "ok"}},
		{Kind: "browser", MeshRoles: []string{"-bad"}},
		{Kind: "browser", MinTSGVersion: "v5"},
		{Kind: "browser", Tools: make([]string, pluginGatewayMaxEntries+1)},
	}
	for i, c := range cases {
		if err := validateSidecarGatewaySpec(c); err == nil {
			t.Fatalf("非法声明 #%d 应被拒绝: %+v", i, c)
		}
	}
	tooMany := &sidecarGatewaySpec{Kind: "tools"}
	for i := 0; i <= pluginGatewayMaxEntries; i++ {
		tooMany.Tools = append(tooMany.Tools, "t"+string(rune('a'+i%26)))
	}
	if err := validateSidecarGatewaySpec(tooMany); err == nil {
		t.Fatal("超过上限的 tools 应被拒绝")
	}
}

func TestPluginContractAndExternalModuleGateway(t *testing.T) {
	dir := setupModulePluginTestEnv(t)
	list := externalModuleList()
	if len(list) != 1 {
		t.Fatalf("应发现 1 个插件，实际 %d", len(list))
	}
	gw, ok := list[0]["gateway"].(sidecarGatewaySpec)
	if !ok || gw.Kind != "custom" {
		t.Fatalf("旧 manifest 应返回 custom 网关声明: %#v", list[0]["gateway"])
	}
	// 写入带 gateway 声明的 manifest，确认列表透传 capabilities/meshRoles
	manPath := filepath.Join(dir, "modules.d", "demo.json")
	raw, _ := os.ReadFile(manPath)
	var man map[string]interface{}
	_ = json.Unmarshal(raw, &man)
	man["gateway"] = map[string]interface{}{
		"kind": "browser", "capabilities": []string{"screenshot"}, "meshRoles": []string{"browser-automation"},
		"tools": []string{"screenshot"}, "minTsgVersion": "5.5.96",
	}
	nb, _ := json.Marshal(man)
	if err := os.WriteFile(manPath, nb, 0o644); err != nil {
		t.Fatal(err)
	}
	list = externalModuleList()
	gw = list[0]["gateway"].(sidecarGatewaySpec)
	if gw.Kind != "browser" || len(gw.MeshRoles) != 1 || gw.MeshRoles[0] != "browser-automation" {
		t.Fatalf("gateway 声明未透传: %+v", gw)
	}
	if roles, ok := list[0]["meshRoles"].([]string); !ok || len(roles) != 1 {
		t.Fatalf("meshRoles 顶层字段缺失: %#v", list[0]["meshRoles"])
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/admin/modules/contract", nil)
	handlePluginContract(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST 应被拒绝，实际 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/admin/modules/contract", nil)
	handlePluginContract(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET contract 失败: %d %s", rec.Code, rec.Body.String())
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["contractVersion"] != pluginContractVersion || doc["pluginProtocol"] != pluginProtocolVersion {
		t.Fatalf("契约版本字段不对: %+v", doc)
	}
	for _, key := range []string{"manifest", "lifecycle", "proxy", "settings", "mesh", "mcp"} {
		if _, ok := doc[key]; !ok {
			t.Fatalf("契约缺少段落 %s", key)
		}
	}
}

func TestEcosystemCapabilitiesIncludeRunningPlugin(t *testing.T) {
	setupModulePluginTestEnv(t)
	hubMu.Lock()
	hubMods["demo"] = &sidecarModule{
		ID: "demo", State: "running", Token: "t",
		Gateway: &sidecarGatewaySpec{Kind: "browser", MeshRoles: []string{"browser-automation"}, Capabilities: []string{"screenshot"}},
	}
	hubMu.Unlock()
	caps := ecosystemCapabilities()
	joined := strings.Join(caps, ",")
	for _, want := range []string{"guarded-chat", "audit", "browser-automation", "plugin:screenshot"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("能力卡缺少 %s：%s", want, joined)
		}
	}
	if !sortStringsEqual(caps) {
		t.Fatalf("能力列表应排序去重: %v", caps)
	}
	oldMP := mcpMarketplace
	mcpMarketplace = mcp.NewMarketplace(t.TempDir(), t.TempDir())
	defer func() { mcpMarketplace = oldMP }()
	rec := httptest.NewRecorder()
	handleMCPEcosystem(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mcp/ecosystem", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ecosystem 接口失败: %d", rec.Code)
	}
	var body map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["apiVersion"] != ecosystemAPIVersion {
		t.Fatalf("ecosystem apiVersion 不对: %v", body["apiVersion"])
	}
	sum, _ := body["summary"].(map[string]interface{})
	if sum == nil || int(sum["total"].(float64)) != len(mcp.Registry) {
		t.Fatalf("ecosystem summary 总数不对: %#v", sum)
	}
}

func sortStringsEqual(list []string) bool {
	for i := 1; i < len(list); i++ {
		if list[i-1] >= list[i] {
			return false
		}
	}
	return true
}

func TestSidecarCallPerRequestTimeoutAndSizeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-TSG-Token") != "tok-1" {
			t.Errorf("sidecarCall 未带 token: %q", r.Header.Get("X-TSG-Token"))
		}
		switch r.URL.Path {
		case "/slow":
			time.Sleep(120 * time.Millisecond)
			_, _ = w.Write([]byte("slow-ok"))
		case "/big":
			_, _ = w.Write(make([]byte, (1<<20)+16))
		default:
			_, _ = w.Write([]byte("fast-ok"))
		}
	}))
	defer srv.Close()
	m := &sidecarModule{ID: "demo", Token: "tok-1", Addr: "127.0.0.1:0"}
	m.httpc = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}}
	hubMu.Lock()
	oldMods := hubMods
	hubMods = map[string]*sidecarModule{"demo": m}
	hubMu.Unlock()
	defer func() {
		hubMu.Lock()
		hubMods = oldMods
		hubMu.Unlock()
	}()

	var wg sync.WaitGroup
	errs := make(chan error, 6)
	for i := 0; i < 3; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			code, body, err := sidecarCall(m, http.MethodGet, "/slow", nil, 600*time.Millisecond)
			if err != nil || code != 200 || string(body) != "slow-ok" {
				errs <- errOrString(err, "slow 调用失败 code=%d body=%q", code, body)
			}
		}()
		go func() {
			defer wg.Done()
			code, body, err := sidecarCall(m, http.MethodGet, "/fast", nil, 50*time.Millisecond)
			if err != nil || code != 200 || string(body) != "fast-ok" {
				errs <- errOrString(err, "fast 调用被串扰 code=%d body=%q", code, body)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if m.httpc.Timeout != 0 {
		t.Fatalf("sidecarCall 不应修改共享 Client.Timeout（实际 %v）", m.httpc.Timeout)
	}
	if code, body, err := sidecarCall(m, http.MethodGet, "/big", nil, 500*time.Millisecond); err == nil || code != 200 || len(body) != 0 {
		t.Fatalf("超过 1MB 响应应报错且不返回截断内容: code=%d len=%d err=%v", code, len(body), err)
	}
}

func errOrString(err error, format string, args ...interface{}) error {
	if err != nil {
		return err
	}
	return errors.New(fmt.Sprintf(format, args...))
}

func TestSidecarProxyReuseAndHeaderStrip(t *testing.T) {
	var mu sync.Mutex
	var seen []map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, map[string]string{
			"path": r.URL.Path, "token": r.Header.Get("X-TSG-Token"),
			"auth": r.Header.Get("Authorization"), "cookie": r.Header.Get("Cookie"), "apiKey": r.Header.Get("X-API-Key"),
		})
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	m := &sidecarModule{ID: "demo", State: "running", Token: "sidecar-tok", Addr: "127.0.0.1:0"}
	m.httpc = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}}
	hubMu.Lock()
	oldMods := hubMods
	hubMods = map[string]*sidecarModule{"demo": m}
	hubMu.Unlock()
	defer func() {
		hubMu.Lock()
		hubMods = oldMods
		hubMu.Unlock()
	}()
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/ext/demo/echo?x=1", nil)
		req.Header.Set("Authorization", "Bearer secret")
		req.Header.Set("Cookie", "sid=secret")
		req.Header.Set("X-API-Key", "secret")
		req.Header.Set("X-TSG-Token", "spoof")
		rec := httptest.NewRecorder()
		handleSidecarProxy(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
			t.Fatalf("代理请求 #%d 失败: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	hubMu.Lock()
	proxy := m.proxy
	hubMu.Unlock()
	if proxy == nil {
		t.Fatal("代理实例应被缓存复用")
	}
	// 再请求一次，proxy 指针仍应相同
	rec := httptest.NewRecorder()
	handleSidecarProxy(rec, httptest.NewRequest(http.MethodGet, "/api/ext/demo/echo", nil))
	hubMu.Lock()
	same := m.proxy == proxy
	hubMu.Unlock()
	if !same {
		t.Fatal("并发/重复请求不应重建 ReverseProxy")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 3 {
		t.Fatalf("上游应收到 3 次请求，实际 %d", len(seen))
	}
	for i, got := range seen {
		if got["path"] != "/echo" || got["token"] != "sidecar-tok" || got["auth"] != "" || got["cookie"] != "" || got["apiKey"] != "" {
			t.Fatalf("请求 #%d 头/路径处理不对: %+v", i, got)
		}
	}
}
