package main

// mesh_http.go —— v5.0 组网最小实现的 HTTP 面。
//
//	GET  /api/mesh/card     本节点能力卡（自签名）
//	POST /api/mesh/join     登记对端能力卡
//	POST /api/mesh/task     准入一个任务信封（验签/防重放/等级校验）
//	GET  /api/mesh/members  已登记成员
//
// 默认关闭：config.mesh.enabled=false 时全部返回 404，不暴露任何面。
// 全部 admin.read 分类，由统一策略入口与审计链覆盖。

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

var (
	meshHubOnce sync.Once
	meshHub     *mesh.Hub
	meshKeyMu   sync.Mutex
	meshKey     ed25519.PrivateKey
)

func meshEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Mesh.Enabled
}

func meshIdentity() (nodeID, agentID string, level int, endpoint string) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	nodeID = cfg.Mesh.NodeID
	agentID = cfg.Mesh.AgentID
	level = cfg.Mesh.Level
	endpoint = cfg.Mesh.Endpoint
	if nodeID == "" {
		h, _ := os.Hostname()
		nodeID = "node-" + h
	}
	if agentID == "" {
		agentID = "gateway"
	}
	if level < 0 || level > mesh.MaxLevel {
		level = mesh.LevelRead
	}
	return
}

func getMeshHub() *mesh.Hub {
	meshHubOnce.Do(func() {
		meshHub = mesh.NewHub()
		// 只登记本节点，不主动连 peers（发现由 F2 的 ping/ack 负责）。
		if c, err := ownMeshCard(); err == nil {
			_ = meshHub.Register(c)
		}
	})
	return meshHub
}

// loadMeshKey 从 state/mesh-key.bin 读取 Ed25519 私钥；不存在则生成并落盘。
// 私钥不进配置、不进日志、不进发布物。
func loadMeshKey() (ed25519.PrivateKey, error) {
	meshKeyMu.Lock()
	defer meshKeyMu.Unlock()
	if len(meshKey) == ed25519.PrivateKeySize {
		return meshKey, nil
	}
	path := filepath.Join(appDir(), "state", "mesh-key.bin")
	if b, err := os.ReadFile(path); err == nil && len(b) == ed25519.PrivateKeySize {
		meshKey = ed25519.PrivateKey(b)
		return meshKey, nil
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, priv, 0o600); err != nil {
		return nil, err
	}
	meshKey = priv
	return priv, nil
}

func ownMeshCard() (*mesh.Card, error) {
	priv, err := loadMeshKey()
	if err != nil {
		return nil, err
	}
	nodeID, agentID, level, endpoint := meshIdentity()
	now := time.Now()
	// Caps 用固定能力标签，peers 不是能力，不混进卡片。
	caps := []string{"guarded-chat", "tool-exec", "audit"}
	c := &mesh.Card{
		NodeID: nodeID, AgentID: agentID, Level: level, Endpoint: endpoint,
		Caps: caps, IssuedAt: now, ExpiresAt: now.Add(24 * time.Hour),
	}
	if err := c.Sign(priv); err != nil {
		return nil, err
	}
	return c, nil
}

func requireMesh(w http.ResponseWriter) bool {
	if !meshEnabled() {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "mesh 未启用（config.mesh.enabled=false）"})
		return false
	}
	return true
}

func handleMeshCard(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	if !requireMesh(w) {
		return
	}
	c, err := ownMeshCard()
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	// v5.5.69：这张卡要原样交给对端验签，任何一个字段被打码都会让签名失效
	// （endpoint 被 IPv4 规则吃掉就是上一版的真故障）。整条响应跳过脱敏。
	w.Header().Set("X-TSG-Mask", "off")
	kernel.WriteJSON(w, c)
}

func handleMeshJoin(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	var c mesh.Card
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&c); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid card: " + err.Error()})
		return
	}
	if err := getMeshHub().Register(&c); err != nil {
		auditLog("MESH_JOIN_REJECT", userFromRequestSafe(r), err.Error())
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	auditLog("MESH_JOIN", userFromRequestSafe(r), fmt.Sprintf("node=%s agent=%s level=%d", c.NodeID, c.AgentID, c.Level))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "node": c.NodeID, "agent": c.AgentID})
}

func handleMeshTask(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	var req struct {
		Envelope      mesh.Envelope `json:"envelope"`
		PayloadBase64 string        `json:"payloadBase64"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid body: " + err.Error()})
		return
	}
	var payload []byte
	if req.PayloadBase64 != "" {
		b, err := base64.StdEncoding.DecodeString(req.PayloadBase64)
		if err != nil {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "payloadBase64 非法"})
			return
		}
		payload = b
	}
	if _, err := getMeshHub().Accept(&req.Envelope, payload); err != nil {
		auditLog("MESH_TASK_REJECT", userFromRequestSafe(r), err.Error())
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": err.Error()})
		return
	}
	// v5.0 只做准入，不执行 payload（执行器在 F2 接入 sandbox + agent loop）。
	auditLog("MESH_TASK_ACCEPT", userFromRequestSafe(r),
		fmt.Sprintf("id=%s from=%s/%s level=%d", req.Envelope.ID, req.Envelope.FromNode, req.Envelope.FromAgent, req.Envelope.Level))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "id": req.Envelope.ID, "accepted": true})
}

func handleMeshMembers(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	if !requireMesh(w) {
		return
	}
	members := getMeshHub().Members()
	// 成员列表里带的是各节点的能力卡副本，同样要能原样转给下一跳验签。
	w.Header().Set("X-TSG-Mask", "off")
	kernel.WriteJSON(w, map[string]interface{}{"members": members, "count": len(members)})
}
