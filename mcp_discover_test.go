package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mcphub"
)

func pythonOnPath() string {
	for _, name := range []string{"python3", "python"} {
		if _, err := exec.LookPath(name); err == nil {
			return name
		}
	}
	return ""
}

const fakeMCPServerPy = `import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        m = json.loads(line)
    except Exception:
        continue
    if 'id' not in m:
        continue
    meth = m.get('method', '')
    if meth == 'initialize':
        res = {'protocolVersion': '2024-11-05', 'capabilities': {'tools': {}}, 'serverInfo': {'name': 'demo', 'version': '1.0'}}
    elif meth == 'tools/list':
        res = {'tools': [{'name': 'echo', 'description': 'Echo back', 'inputSchema': {'type': 'object'}}, {'name': 'ping_tool', 'description': 'Ping', 'inputSchema': {'type': 'object'}}]}
    else:
        res = {}
    print(json.dumps({'jsonrpc': '2.0', 'id': m['id'], 'result': res}), flush=True)
`

func writeMCPFixtureRepo(t *testing.T, py string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.py"), []byte(fakeMCPServerPy), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := map[string]interface{}{
		"mcpServers": map[string]interface{}{
			"demo": map[string]interface{}{"command": py, "args": []string{"server.py"}},
			"bad":  map[string]interface{}{"command": "bash", "args": []string{"-c", "echo nope"}},
		},
	}
	raw, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("MIT License\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestResolveLaunchRewritesAndBlocksEscape(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "server.py")
	if err := os.WriteFile(script, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	py := pythonOnPath()
	if py == "" {
		t.Skip("python not installed")
	}
	cmd, args, err := resolveLaunch(dir, mcphub.Candidate{Transport: "stdio", Command: py, Args: []string{"server.py"}})
	if err != nil {
		t.Fatalf("resolveLaunch: %v", err)
	}
	if cmd == "" || len(args) != 1 || args[0] != script {
		t.Fatalf("rewritten launch wrong: cmd=%q args=%v", cmd, args)
	}
	if _, _, err := resolveLaunch(dir, mcphub.Candidate{Transport: "stdio", Command: py, Args: []string{"../../etc/passwd"}}); err == nil {
		t.Fatal("escape arg must be rejected")
	}
	if _, _, err := resolveLaunch(dir, mcphub.Candidate{Transport: "stdio", Command: "bash", Args: []string{"-c", "id"}, Blocked: "拒绝 shell"}); err == nil {
		t.Fatal("blocked candidate must be rejected")
	}
	if _, _, err := resolveLaunch(dir, mcphub.Candidate{Transport: "http", URL: "https://example.com"}); err == nil {
		t.Fatal("http transport cannot be auto-verified")
	}
}

func TestProbeMCPLaunchHandshake(t *testing.T) {
	py := pythonOnPath()
	if py == "" {
		t.Skip("python not installed")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "server.py")
	if err := os.WriteFile(script, []byte(fakeMCPServerPy), 0o755); err != nil {
		t.Fatal(err)
	}
	pyPath, err := exec.LookPath(py)
	if err != nil {
		t.Fatal(err)
	}
	res := probeMCPLaunch(t.Context(), pyPath, []string{script}, dir, 5*time.Second)
	if !res.OK {
		t.Fatalf("probe failed: %+v", res)
	}
	if res.ToolCount != 2 || res.ProtocolVersion != "2024-11-05" || !res.PingOK {
		t.Fatalf("probe result wrong: %+v", res)
	}
	if res.ServerInfo == nil || res.ServerInfo["name"] != "demo" {
		t.Fatalf("serverInfo wrong: %+v", res.ServerInfo)
	}
	// 不存在的命令必须失败而不是假成功
	bad := probeMCPLaunch(t.Context(), filepath.Join(dir, "missing"), nil, dir, 2*time.Second)
	if bad.OK || bad.Error == "" {
		t.Fatalf("missing command should fail: %+v", bad)
	}
}

func TestDiscoverScanInstallTestRemove(t *testing.T) {
	py := pythonOnPath()
	if py == "" {
		t.Skip("python not installed")
	}
	app := t.TempDir()
	t.Setenv("TSG_APP_DIR", app)
	oldPath := configPath
	configPath = filepath.Join(app, "config.json")
	defer func() { configPath = oldPath }()
	resetConfigForTest(t)
	modMu.Lock()
	savedMods := modStates
	modStates = map[string]bool{"mcpExternal": true, "mcpDiscovery": true}
	modMu.Unlock()
	t.Cleanup(func() {
		modMu.Lock()
		modStates = savedMods
		modMu.Unlock()
	})
	cfgMu.Lock()
	cfg.Security.APIKey = "mcp-discover-test-key-0123456789abcdef"
	cfg.Users = nil
	cfg.MCP.ExternalServers = []ExtServer{}
	cfgMu.Unlock()

	// 空列表必须是空数组而不是 null（前端按数组遍历）。
	emptyReq := httptest.NewRequest(http.MethodGet, "/api/admin/mcp/discover/list", nil)
	emptyW := httptest.NewRecorder()
	handleMCPDiscoverList(emptyW, emptyReq)
	if emptyW.Code != http.StatusOK || !strings.Contains(emptyW.Body.String(), `"packages":[]`) || !strings.Contains(emptyW.Body.String(), `"servers":[]`) {
		t.Fatalf("empty list must serialize arrays: code=%d body=%s", emptyW.Code, emptyW.Body.String())
	}

	repo := writeMCPFixtureRepo(t, py)
	scanReq := httptest.NewRequest(http.MethodPost, "/api/admin/mcp/discover/scan", bytes.NewBufferString(`{"repoPath":`+mustJSONString(t, repo)+`}`))
	scanReq.Header.Set("Content-Type", "application/json")
	sw := httptest.NewRecorder()
	handleMCPDiscoverScan(sw, scanReq)
	if sw.Code != http.StatusOK {
		t.Fatalf("scan code=%d body=%s", sw.Code, sw.Body.String())
	}
	var scanOut struct {
		OK         bool               `json:"ok"`
		ScanID     string             `json:"scanId"`
		Candidates []mcphub.Candidate `json:"candidates"`
		SelfCheck  mcphub.SelfCheck   `json:"selfCheck"`
	}
	if err := json.Unmarshal(sw.Body.Bytes(), &scanOut); err != nil {
		t.Fatal(err)
	}
	if !scanOut.OK || scanOut.ScanID == "" || !scanOut.SelfCheck.OK {
		t.Fatalf("scan response wrong: %+v", scanOut)
	}
	var demoID string
	for _, c := range scanOut.Candidates {
		if c.Name == "demo" && c.Executable {
			demoID = c.ID
		}
		if c.Name == "bad" && c.Blocked == "" {
			t.Fatalf("shell candidate should be blocked: %+v", c)
		}
	}
	if demoID == "" {
		t.Fatalf("demo candidate missing: %+v", scanOut.Candidates)
	}

	installBody, _ := json.Marshal(map[string]string{"scanId": scanOut.ScanID, "candidateId": demoID})
	ireq := httptest.NewRequest(http.MethodPost, "/api/admin/mcp/discover/install", bytes.NewReader(installBody))
	ireq.Header.Set("Content-Type", "application/json")
	iw := httptest.NewRecorder()
	handleMCPDiscoverInstall(iw, ireq)
	if iw.Code != http.StatusOK {
		t.Fatalf("install code=%d body=%s", iw.Code, iw.Body.String())
	}
	var instOut struct {
		OK       bool                `json:"ok"`
		Verified bool                `json:"verified"`
		Package  mcpInstalledPackage `json:"package"`
		Error    string              `json:"error"`
	}
	if err := json.Unmarshal(iw.Body.Bytes(), &instOut); err != nil {
		t.Fatal(err)
	}
	if !instOut.OK || !instOut.Verified || instOut.Package.Status != "verified" {
		t.Fatalf("install should verify: %s", iw.Body.String())
	}
	if instOut.Package.Test == nil || instOut.Package.Test.ToolCount != 2 {
		t.Fatalf("install test result wrong: %+v", instOut.Package.Test)
	}
	pkgDir := filepath.Join(app, "mcp-discovered", "packages", instOut.Package.ID)
	if _, err := os.Stat(filepath.Join(pkgDir, "server.py")); err != nil {
		t.Fatalf("installed file missing: %v", err)
	}
	cfgMu.RLock()
	servers := append([]ExtServer(nil), cfg.MCP.ExternalServers...)
	cfgMu.RUnlock()
	if len(servers) != 1 || servers[0].WorkDir != pkgDir || !servers[0].Enabled {
		t.Fatalf("server registration wrong: %+v", servers)
	}
	// 重新经网关测试
	testBody, _ := json.Marshal(map[string]string{"id": instOut.Package.ID})
	treq := httptest.NewRequest(http.MethodPost, "/api/admin/mcp/discover/test", bytes.NewReader(testBody))
	treq.Header.Set("Content-Type", "application/json")
	tw := httptest.NewRecorder()
	handleMCPDiscoverTest(tw, treq)
	if tw.Code != http.StatusOK || !strings.Contains(tw.Body.String(), `"ok":true`) {
		t.Fatalf("retest failed: code=%d body=%s", tw.Code, tw.Body.String())
	}
	// 列表包含落地记录
	lreq := httptest.NewRequest(http.MethodGet, "/api/admin/mcp/discover/list", nil)
	lw := httptest.NewRecorder()
	handleMCPDiscoverList(lw, lreq)
	if lw.Code != http.StatusOK || !strings.Contains(lw.Body.String(), instOut.Package.ID) {
		t.Fatalf("list wrong: %s", lw.Body.String())
	}
	// 删除：目录与注册表都清理
	rreq := httptest.NewRequest(http.MethodPost, "/api/admin/mcp/discover/remove", bytes.NewReader(testBody))
	rreq.Header.Set("Content-Type", "application/json")
	rw := httptest.NewRecorder()
	handleMCPDiscoverRemove(rw, rreq)
	if rw.Code != http.StatusOK {
		t.Fatalf("remove code=%d body=%s", rw.Code, rw.Body.String())
	}
	if _, err := os.Stat(pkgDir); err == nil {
		t.Fatal("package dir should be removed")
	}
	cfgMu.RLock()
	left := len(cfg.MCP.ExternalServers)
	cfgMu.RUnlock()
	if left != 0 {
		t.Fatalf("server registration not removed: %d", left)
	}
}

func mustJSONString(t *testing.T, v interface{}) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
