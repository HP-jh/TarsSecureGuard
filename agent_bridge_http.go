package main

// agent_bridge_http.go —— v5.6.2 开源智能体内嵌与桥接面。
//
// 与 Extender 只“生成配置片段”不同，这里把开源智能体真正接进网关：
//   - 目录与探测：Codex(Apache-2.0)、OpenCode(MIT)、MetaGPT(MIT)、
//     CrewAI(MIT/内嵌脚本) 等，许可证如实标注；
//   - 沙箱执行：临时目录、资源约束、最小环境变量、进程树回收、并发槽；
//   - 多智能体协作：/swarm 让 1-4 个运行时按规划→执行→复核接力；
//   - 多设备与移动端：mesh 工单自动执行（agent_bridge_mesh.go）与协作面客户端入口。
//
// 配置只保存运行时路径、超时、并发和“允许读取的环境变量名”，不保存任何密钥。

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/agentbridge"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

type agentBridgeRuntime struct {
	mu      sync.Mutex
	mgr     *agentbridge.Manager
	history []agentbridge.RunResult
	loaded  bool
}

var agentBridgeRuntimeState = &agentBridgeRuntime{}

const (
	agentBridgeMaxBody       = 64 << 10
	agentBridgeHistoryLimit  = 20
	agentBridgeHistoryOutput = 4000
)

func agentBridgeConfigPath() string {
	return filepath.Join(appDir(), "state", "agent-bridge.json")
}

func agentBridgeHistoryPath() string {
	return filepath.Join(appDir(), "state", "agent-bridge-runs.json")
}

// ensureAgentBridge 懒加载配置与历史；首次调用在读锁外完成，避免阻塞请求线程太久。
func ensureAgentBridge() *agentbridge.Manager {
	s := agentBridgeRuntimeState
	s.mu.Lock()
	if s.loaded && s.mgr != nil {
		mgr := s.mgr
		s.mu.Unlock()
		return mgr
	}
	cfg := loadAgentBridgeConfig()
	hist := loadAgentBridgeHistory()
	mgr := agentbridge.NewManager(cfg)
	s.mgr = mgr
	s.history = hist
	s.loaded = true
	s.mu.Unlock()
	return mgr
}

func loadAgentBridgeConfig() agentbridge.Config {
	var cfg agentbridge.Config
	data, err := os.ReadFile(agentBridgeConfigPath())
	if err != nil || len(data) == 0 || len(data) > agentBridgeMaxBody {
		return agentbridge.Config{}
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		auditLog("AGENT_BRIDGE_CFG", "system", "配置文件解析失败，使用默认配置: "+err.Error())
		return agentbridge.Config{}
	}
	return cfg
}

func saveAgentBridgeConfig(cfg agentbridge.Config) error {
	dir := filepath.Dir(agentBridgeConfigPath())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := agentBridgeConfigPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, agentBridgeConfigPath())
}

func loadAgentBridgeHistory() []agentbridge.RunResult {
	var list []agentbridge.RunResult
	data, err := os.ReadFile(agentBridgeHistoryPath())
	if err != nil || len(data) == 0 || len(data) > 2<<20 {
		return nil
	}
	if err := json.Unmarshal(data, &list); err != nil {
		return nil
	}
	if len(list) > agentBridgeHistoryLimit {
		list = list[:agentBridgeHistoryLimit]
	}
	return list
}

func appendAgentBridgeHistory(res *agentbridge.RunResult) {
	if res == nil {
		return
	}
	cp := *res
	cp.Output, _ = truncateRunesForBridge(cp.Output, agentBridgeHistoryOutput)
	cp.Events = nil
	s := agentBridgeRuntimeState
	s.mu.Lock()
	s.history = append([]agentbridge.RunResult{cp}, s.history...)
	if len(s.history) > agentBridgeHistoryLimit {
		s.history = s.history[:agentBridgeHistoryLimit]
	}
	data, err := json.MarshalIndent(s.history, "", "  ")
	if err == nil {
		_ = os.MkdirAll(filepath.Dir(agentBridgeHistoryPath()), 0o700)
		_ = os.WriteFile(agentBridgeHistoryPath(), data, 0o600)
	}
	s.mu.Unlock()
}

func truncateRunesForBridge(s string, max int) (string, bool) {
	if utf8.RuneCountInString(s) <= max {
		return s, false
	}
	r := []rune(s)
	return string(r[:max]) + "\n…[已截断]", true
}

func bridgeErrStatus(err error) (int, string) {
	switch {
	case errors.Is(err, agentbridge.ErrUnknownRuntime), errors.Is(err, agentbridge.ErrPromptInvalid):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, agentbridge.ErrWorkspaceDenied), errors.Is(err, agentbridge.ErrUnsupportedWrite), errors.Is(err, agentbridge.ErrNotRunnable):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, agentbridge.ErrBusy):
		return http.StatusTooManyRequests, err.Error()
	case errors.Is(err, agentbridge.ErrRuntimeNotInstalled):
		return http.StatusConflict, err.Error()
	default:
		return http.StatusBadRequest, err.Error()
	}
}

func bridgeIsAdmin(role string) bool {
	return role == "admin" || role == "global_admin"
}

func bridgeDecodeBody(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, agentBridgeMaxBody)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "请求体不是合法 JSON: " + err.Error()})
		return false
	}
	return true
}

// handleAgentBridge GET 返回目录、本机探测、能力卡摘要与最近运行历史。
func handleAgentBridge(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	_, role, _ := userFromRequest(r)
	admin := bridgeIsAdmin(role)
	mgr := ensureAgentBridge()
	list := mgr.Snapshot()
	if !admin {
		for i := range list {
			list[i].Path = ""
		}
	}
	cfg := mgr.Config()
	runnable, installed := 0, 0
	for _, st := range list {
		if st.Runnable {
			runnable++
		}
		if st.Installed {
			installed++
		}
	}
	s := agentBridgeRuntimeState
	s.mu.Lock()
	history := append([]agentbridge.RunResult(nil), s.history...)
	s.mu.Unlock()
	kernel.WriteJSON(w, map[string]interface{}{
		"version":   version,
		"module":    "agentBridge",
		"runtimes":  list,
		"total":     len(list),
		"runnable":  runnable,
		"installed": installed,
		"meshCaps":  mgr.AvailableMeshCaps(),
		"config":    cfg,
		"history":   history,
		"security": map[string]interface{}{
			"defaultMode":    "readonly",
			"workspaceCopy":  true,
			"minimalEnv":     true,
			"maxConcurrent":  cfg.MaxConcurrent,
			"timeoutSeconds": cfg.TimeoutSeconds,
			"note":           "写模式与宿主工作区仅管理员可用，且始终在临时工作区副本中执行",
		},
	})
}

// handleAgentBridgeRun POST 执行单个开源智能体运行时。
func handleAgentBridgeRun(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req agentbridge.RunRequest
	if !bridgeDecodeBody(w, r, &req) {
		return
	}
	req.Role = role
	mgr := ensureAgentBridge()
	priv := bridgeIsAdmin(role)
	res, err := mgr.Run(r.Context(), req, priv)
	if err != nil {
		status, msg := bridgeErrStatus(err)
		auditLog("AGENT_BRIDGE_DENY", name, fmt.Sprintf("runtime=%s role=%s err=%v", req.Runtime, role, err))
		kernel.WriteJSONStatus(w, status, map[string]string{"error": msg, "runtime": req.Runtime})
		return
	}
	appendAgentBridgeHistory(res)
	auditLog("AGENT_BRIDGE_RUN", name, fmt.Sprintf(
		"runtime=%s mode=%s status=%s dur=%dms files=%d degraded=%t role=%s",
		res.Runtime, req.Mode, res.Status, res.DurationMs, len(res.FilesChanged), res.Degraded != "", role))
	kernel.WriteJSON(w, map[string]interface{}{
		"ok":     res.Status == "completed",
		"result": res,
	})
}

// handleAgentBridgeSwarm POST 多智能体接力协作。
func handleAgentBridgeSwarm(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	var req agentbridge.TeamRequest
	if !bridgeDecodeBody(w, r, &req) {
		return
	}
	if len(req.Members) > 4 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "一次最多 4 个协作成员"})
		return
	}
	mgr := ensureAgentBridge()
	res, err := mgr.RunTeam(r.Context(), req, bridgeIsAdmin(role))
	if err != nil {
		status, msg := bridgeErrStatus(err)
		kernel.WriteJSONStatus(w, status, map[string]string{"error": msg})
		return
	}
	auditLog("AGENT_BRIDGE_SWARM", name, fmt.Sprintf(
		"status=%s steps=%d dur=%dms role=%s", res.Status, len(res.Steps), res.DurationMs, role))
	kernel.WriteJSON(w, map[string]interface{}{"ok": res.Status == "completed", "result": res})
}

func validBridgeEnvName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 && !(c >= 'A' && c <= 'Z') {
			return false
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// handleAgentBridgeConfig GET/POST 桥接配置（仅管理员；不落盘任何密钥）。
func handleAgentBridgeConfig(w http.ResponseWriter, r *http.Request) {
	method := strings.ToUpper(r.Method)
	if method != http.MethodGet && method != http.MethodPost {
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	name, role, ok := userFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if !bridgeIsAdmin(role) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "只有管理员可以修改/查看桥接配置"})
		return
	}
	mgr := ensureAgentBridge()
	if r.Method == http.MethodGet {
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "config": mgr.Config(), "path": agentBridgeConfigPath()})
		return
	}
	var req agentbridge.Config
	if !bridgeDecodeBody(w, r, &req) {
		return
	}
	for id, p := range req.RuntimePaths {
		if _, exists := agentbridge.SpecByID(id); !exists {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "runtimePaths 含未知运行时: " + id})
			return
		}
		if !filepath.IsAbs(p) {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "runtimePaths 必须是绝对路径: " + id})
			return
		}
		st, err := os.Stat(p)
		if err != nil || st.IsDir() {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "runtimePaths 指向的文件不存在或不是可执行文件: " + id})
			return
		}
	}
	for _, env := range req.AllowEnv {
		if !validBridgeEnvName(env) {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "allowEnv 含非法变量名: " + env})
			return
		}
	}
	mgr.Configure(req)
	cfg := mgr.Config()
	if err := saveAgentBridgeConfig(cfg); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "配置保存失败: " + err.Error()})
		return
	}
	auditLog("AGENT_BRIDGE_CONFIG", name, fmt.Sprintf("paths=%d allowEnv=%d timeout=%d maxConcurrent=%d",
		len(cfg.RuntimePaths), len(cfg.AllowEnv), cfg.TimeoutSeconds, cfg.MaxConcurrent))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "config": cfg})
}

// handleCollabClientAgentRun 供安卓/鸿蒙等协作客户端用客户端令牌触发网关桥接执行（只读、无宿主工作区）。
func handleCollabClientAgentRun(w http.ResponseWriter, r *http.Request, agent string) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !moduleEnabledByID("agentBridge") {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "module agentBridge disabled"})
		return
	}
	var req struct {
		Runtime        string `json:"runtime"`
		Prompt         string `json:"prompt"`
		Mode           string `json:"mode,omitempty"`
		TimeoutSeconds int    `json:"timeoutSeconds,omitempty"`
	}
	if !bridgeDecodeBody(w, r, &req) {
		return
	}
	if req.Mode != "" && strings.ToLower(strings.TrimSpace(req.Mode)) != "readonly" {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "协作客户端只能触发只读模式"})
		return
	}
	mgr := ensureAgentBridge()
	runtimeID := strings.TrimSpace(req.Runtime)
	if runtimeID == "" {
		for _, st := range mgr.Snapshot() {
			if st.Runnable && st.Installed {
				runtimeID = st.ID
				break
			}
		}
		if runtimeID == "" {
			kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "网关本机尚未安装可运行的开源智能体（如 codex/opencode）"})
			return
		}
	}
	res, err := mgr.Run(r.Context(), agentbridge.RunRequest{
		Runtime: runtimeID, Prompt: req.Prompt, Mode: "readonly", Timeout: req.TimeoutSeconds,
	}, false)
	if err != nil {
		status, msg := bridgeErrStatus(err)
		auditLog("COLLAB_AGENT_DENY", agent, "runtime="+req.Runtime+" err="+msg)
		kernel.WriteJSONStatus(w, status, map[string]string{"error": msg})
		return
	}
	appendAgentBridgeHistory(res)
	auditLog("COLLAB_AGENT_RUN", agent, fmt.Sprintf("runtime=%s status=%s dur=%dms", res.Runtime, res.Status, res.DurationMs))
	kernel.WriteJSON(w, map[string]interface{}{"ok": res.Status == "completed", "result": res})
}
