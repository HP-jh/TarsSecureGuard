package main

// mesh_discover_http.go —— v5.5.89 多设备自动发现的 HTTP 面。
//
//	GET  /api/mesh/discover        附近设备 + 本机身份（禁用时也返回，用于引导页）
//	POST /api/mesh/discover/scan   立即广播一次
//	POST /api/mesh/trust           验签后按公钥指纹信任并登记
//
// 发现不等于信任：GET 只读；trust 必须显式 POST，且能力卡签名通过才落盘。

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

const meshMaxTrusted = 128

type meshPeerView struct {
	Card         mesh.Card `json:"card"`
	Fingerprint  string    `json:"fingerprint"`
	Addr         string    `json:"addr"`
	LastSeen     int64     `json:"lastSeen"`
	Trusted      bool      `json:"trusted"`
	Connected    bool      `json:"connected"`
	Nickname     string    `json:"nickname,omitempty"`
	Role         string    `json:"role,omitempty"`
	ProfileValid bool      `json:"profileValid"`
}

func handleMeshDiscover(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	nodeID, agentID, level, endpoint := meshIdentity()
	enabled := meshEnabled()
	resp := map[string]interface{}{
		"enabled":       enabled,
		"autoDiscover":  meshAutoDiscover(),
		"running":       false,
		"addr":          "",
		"moduleEnabled": moduleEnabledByID("mesh"),
		"local": map[string]interface{}{
			"nodeId":   nodeID,
			"agentId":  agentID,
			"level":    level,
			"endpoint": endpoint,
		},
		"peers": []meshPeerView{},
		"count": 0,
	}
	if !enabled {
		kernel.WriteJSON(w, resp)
		return
	}
	running, addr := meshDiscoverySnapshot()
	resp["running"] = running
	resp["addr"] = addr
	if msg := meshDiscoveryError(); msg != "" {
		resp["error"] = msg
	}

	if card, err := ownMeshCard(); err == nil {
		resp["local"].(map[string]interface{})["fingerprint"] = card.Fingerprint()
	}
	hub := getMeshHub()
	peers := meshDiscoveryPeers()
	views := make([]meshPeerView, 0, len(peers))
	for _, p := range peers {
		connected := hub.Card(p.Card.NodeID, p.Card.AgentID) != nil
		views = append(views, meshPeerView{
			Card:         p.Card,
			Fingerprint:  p.Fingerprint,
			Addr:         p.Addr,
			LastSeen:     p.LastSeen.UnixMilli(),
			Trusted:      p.Trusted,
			Connected:    connected,
			Nickname:     p.Nickname,
			Role:         p.Role,
			ProfileValid: p.ProfileValid,
		})
	}
	resp["peers"] = views
	resp["count"] = len(views)
	// 卡片要能原样交给 /api/mesh/trust 验签，任何字段被脱敏都会破坏签名。
	w.Header().Set("X-TSG-Mask", "off")
	kernel.WriteJSON(w, resp)
}

func handleMeshDiscoverScan(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	if !meshDiscoveryScan() {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{
			"error": "自动发现正在启动，请稍等 1-2 秒再试",
		})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true})
}

func handleMeshTrust(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if !requireMesh(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Card      mesh.Card `json:"card"`
		AccessKey string    `json:"accessKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid card: " + err.Error()})
		return
	}
	// v5.5.89：团队访问密钥先于卡片验签。密钥错误只返回笼统提示，
	// 不泄露“卡本身是否有效”，避免把信任端点当验签 oracle。
	if !meshAccessKeyValid(req.AccessKey) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "访问密钥不正确，请向老板或管理员确认"})
		return
	}
	if err := req.Card.VerifyWithPolicy(meshRequirePQ()); err != nil {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "设备身份校验失败：" + err.Error()})
		return
	}
	if req.Card.Expired(time.Now()) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "设备身份卡已过期，请让对方重新打开代理"})
		return
	}
	fp := req.Card.Fingerprint()
	if self, err := ownMeshCard(); err == nil && self.Fingerprint() == fp {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "不能把本机加为对端"})
		return
	}

	cfgMu.Lock()
	found := false
	for _, existing := range cfg.Mesh.TrustedFingerprints {
		if existing == fp {
			found = true
			break
		}
	}
	if !found && len(cfg.Mesh.TrustedFingerprints) >= meshMaxTrusted {
		cfgMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "已信任设备数量达到上限"})
		return
	}
	if !found {
		cfg.Mesh.TrustedFingerprints = append(cfg.Mesh.TrustedFingerprints, fp)
	}
	// 第一次信任一位自称老板的设备时，把它的公钥指纹钉成团队老板指纹；
	// 之后只接受这台设备的通知。员工自己改角色不会改变这条钉扎。
	if cfg.Mesh.OwnerFingerprint == "" && meshDiscoveryPeerRole(fp) == mesh.RoleOwner {
		cfg.Mesh.OwnerFingerprint = fp
	}
	cfgMu.Unlock()
	if !found {
		saveConfig()
	}
	if err := getMeshHub().Register(&req.Card); err != nil {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "设备登记失败：" + err.Error()})
		return
	}
	meshDiscMu.Lock()
	d := meshDisc
	meshDiscMu.Unlock()
	if d != nil {
		d.SetTrusted(meshTrustedFingerprints())
	}
	auditLog("MESH_TRUST", userFromRequestSafe(r), "node="+req.Card.NodeID+" fp="+fp)
	kernel.WriteJSON(w, map[string]interface{}{
		"ok":          true,
		"node":        req.Card.NodeID,
		"fingerprint": fp,
	})
}
