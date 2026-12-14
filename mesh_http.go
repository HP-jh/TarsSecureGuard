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
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
	"github.com/HP-jh/TarsSecureGuard/pkg/pqsign"
)

var (
	meshHubOnce sync.Once
	meshHub     *mesh.Hub
	meshKeyMu   sync.Mutex
	meshKey     ed25519.PrivateKey
	meshPQMu    sync.Mutex
	meshPQSeed  []byte
)

// loadMeshPQSeed 读取（或首次生成）mesh 的 ML-DSA-65 附加钥种子。
// 文件用容器 v2 存，alg 必须是 mldsa65；存在但损坏时拒绝重建——
// 与 Ed25519 身份钥同一口径，静默换 PQ 钥会让已绑定的证明全部失效。
func loadMeshPQSeed() ([]byte, error) {
	meshPQMu.Lock()
	defer meshPQMu.Unlock()
	if len(meshPQSeed) == 32 {
		return meshPQSeed, nil
	}
	path := filepath.Join(appDir(), "state", "mesh-key-pq.bin")
	b, rerr := os.ReadFile(path)
	if rerr == nil {
		c, derr := keyfile.Decode(b)
		if derr != nil {
			return nil, fmt.Errorf("mesh 后量子私钥容器损坏：%w", derr)
		}
		if c.Alg != keyfile.AlgMLDSA65 {
			return nil, errors.New(fmt.Sprintf("mesh 后量子私钥容器算法为 %s，应为 %s", c.Alg, keyfile.AlgMLDSA65))
		}
		if len(c.Payload) != 32 {
			return nil, errors.New(fmt.Sprintf("mesh 后量子私钥种子长度 %d，应为 32", len(c.Payload)))
		}
		meshPQSeed = c.Payload
		return meshPQSeed, nil
	}
	if !os.IsNotExist(rerr) {
		return nil, fmt.Errorf("mesh 后量子私钥文件不可读，拒绝重建：%w", rerr)
	}
	seed, _, err := pqsign.GenerateKey(pqsign.AlgMLDSA65)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, keyfile.Encode(keyfile.AlgMLDSA65, seed, time.Now()), 0o600); err != nil {
		return nil, err
	}
	meshPQSeed = seed
	return seed, nil
}

func meshEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Mesh.Enabled
}

// meshRequirePQ 读取"是否强制后量子证明"的配置。
func meshRequirePQ() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Mesh.RequirePQ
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
		meshHub.RequirePQ = meshRequirePQ()
		// 只登记本节点，不主动连 peers（发现由 F2 的 ping/ack 负责）。
		if c, err := ownMeshCard(); err == nil {
			_ = meshHub.Register(c)
		}
	})
	return meshHub
}

// decodeMeshKey 解出 Ed25519 私钥：先试 v2 容器（alg 必须是 ed25519，载荷可以是
// 64 字节完整私钥或 32 字节种子），magic 不匹配才回退旧的 64 字节裸钥。
// 容器 magic 命中但校验失败时不回退——损坏文件不能被当成另一把钥匙。
func decodeMeshKey(raw []byte) (ed25519.PrivateKey, error) {
	if c, err := keyfile.Decode(raw); err == nil {
		if c.Alg != keyfile.AlgEd25519 {
			return nil, errors.New(fmt.Sprintf("mesh 私钥容器算法为 %s，应为 ed25519", c.Alg))
		}
		switch len(c.Payload) {
		case ed25519.PrivateKeySize:
			return ed25519.PrivateKey(c.Payload), nil
		case ed25519.SeedSize:
			return ed25519.NewKeyFromSeed(c.Payload), nil
		default:
			return nil, errors.New(fmt.Sprintf("mesh 私钥容器载荷 %d 字节，应为 %d（完整私钥）或 %d（种子）",
				len(c.Payload), ed25519.PrivateKeySize, ed25519.SeedSize))
		}
	} else if !errors.Is(err, keyfile.ErrNotContainer) {
		return nil, fmt.Errorf("mesh 私钥容器损坏：%w", err)
	}
	if len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(raw), nil
	}
	return nil, errors.New(fmt.Sprintf("mesh 私钥格式无法识别（%d 字节，需 v2 容器或 %d 字节裸钥）", len(raw), ed25519.PrivateKeySize))
}

// loadMeshKey 从 state/mesh-key.bin 读取 Ed25519 私钥；不存在则生成并落盘。
// 私钥不进配置、不进日志、不进发布物。
//
// v5.5.85：文件存在但读不了/解析不了时拒绝重建（与审计钥同一口径）。
// 旧实现会在读失败时直接生成新钥覆盖——那等于静默换身份，所有已登记的
// 能力卡与票据锚一次性失效，且现场看不到原因。轮换必须是显式运维动作。
func loadMeshKey() (ed25519.PrivateKey, error) {
	meshKeyMu.Lock()
	defer meshKeyMu.Unlock()
	if len(meshKey) == ed25519.PrivateKeySize {
		return meshKey, nil
	}
	path := filepath.Join(appDir(), "state", "mesh-key.bin")
	b, rerr := os.ReadFile(path)
	if rerr == nil {
		k, derr := decodeMeshKey(b)
		if derr != nil {
			return nil, fmt.Errorf("mesh 私钥文件已存在但无法解析（%d 字节），拒绝覆盖：%w", len(b), derr)
		}
		meshKey = k
		return k, nil
	}
	if !os.IsNotExist(rerr) {
		return nil, fmt.Errorf("mesh 私钥文件不可读，拒绝重建：%w", rerr)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, keyfile.Encode(keyfile.AlgEd25519, priv, time.Now()), 0o600); err != nil {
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
	seed, err := loadMeshPQSeed()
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
	if err := c.SignDual(priv, pqsign.AlgMLDSA65, seed); err != nil {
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
	// v5.5.83：这张卡要原样交给对端验签，任何一个字段被打码都会让签名失效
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
