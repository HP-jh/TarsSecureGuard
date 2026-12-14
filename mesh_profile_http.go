package main

// mesh_profile_http.go —— v5.5.89 团队身份：昵称、组织角色、访问密钥。
//
//	GET  /api/mesh/profile       当前昵称 / 角色 / 指纹 / 是否已设访问密钥
//	POST /api/mesh/profile       保存昵称与角色（老板/管理员/员工）
//	POST /api/mesh/access-key    生成或轮换团队访问密钥（明文只返回一次）
//
// 访问密钥不是管理密钥：它只用于“信任并连接”时证明你是同一个团队的人。
// 已信任设备不会被轮换自动踢掉，轮换只影响下一次新设备加入。

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"github.com/HP-jh/TarsSecureGuard/internal/mesh"
)

func meshRoleLabel(role string) string {
	switch mesh.NormalizeRole(role) {
	case mesh.RoleOwner:
		return "老板"
	case mesh.RoleAdmin:
		return "管理员"
	default:
		return "员工"
	}
}

func meshAccessKeyHash(key string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(key)))
	return hex.EncodeToString(sum[:])
}

func meshAccessKeyConfigured() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return cfg.Mesh.AccessKeyHash != ""
}

func meshAccessKeyValid(key string) bool {
	cfgMu.RLock()
	want := cfg.Mesh.AccessKeyHash
	cfgMu.RUnlock()
	if want == "" {
		return true
	}
	got := meshAccessKeyHash(key)
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// currentMeshProfile 生成一张与能力卡同一身份、同一把私钥签名的 Profile。
func currentMeshProfile() (*mesh.Profile, *mesh.Card, error) {
	card, err := ownMeshCard()
	if err != nil {
		return nil, nil, err
	}
	priv, err := loadMeshKey()
	if err != nil {
		return nil, nil, err
	}
	cfgMu.RLock()
	nickname := cfg.Mesh.Nickname
	role := cfg.Mesh.Role
	cfgMu.RUnlock()
	if nickname == "" {
		nickname = card.NodeID
	}
	if len([]rune(nickname)) > 32 {
		nickname = string([]rune(nickname)[:32])
	}
	p := &mesh.Profile{
		NodeID: card.NodeID, AgentID: card.AgentID,
		Nickname: nickname, Role: mesh.NormalizeRole(role),
		UpdatedAt: time.Now().Unix(),
	}
	if err := p.Sign(priv); err != nil {
		return nil, nil, err
	}
	return p, card, nil
}

func publishMeshProfile() {
	p, _, err := currentMeshProfile()
	if err != nil {
		return
	}
	meshDiscMu.Lock()
	d := meshDisc
	meshDiscMu.Unlock()
	if d != nil {
		d.SetProfile(p)
	}
}

func handleMeshProfile(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		card, err := ownMeshCard()
		if err != nil {
			kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		cfgMu.RLock()
		nickname, role := cfg.Mesh.Nickname, cfg.Mesh.Role
		hint, ownerFP := cfg.Mesh.AccessKeyHint, cfg.Mesh.OwnerFingerprint
		cfgMu.RUnlock()
		if nickname == "" {
			nickname = card.NodeID
		}
		role = mesh.NormalizeRole(role)
		if ownerFP == "" && role == mesh.RoleOwner {
			ownerFP = card.Fingerprint()
		}
		kernel.WriteJSON(w, map[string]interface{}{
			"nodeId": card.NodeID, "agentId": card.AgentID,
			"nickname": nickname, "role": role, "roleLabel": meshRoleLabel(role),
			"fingerprint": card.Fingerprint(), "ownerFingerprint": ownerFP,
			"accessKeySet": hint != "", "accessKeyHint": hint,
			"canNotify": role == mesh.RoleOwner || role == mesh.RoleAdmin,
			"enabled":   meshEnabled(),
		})
	case http.MethodPost:
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		var req struct {
			Nickname string `json:"nickname"`
			Role     string `json:"role"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
			return
		}
		nickname := strings.TrimSpace(req.Nickname)
		if nickname == "" || len([]rune(nickname)) > 32 || strings.ContainsAny(nickname, "\r\n") {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "昵称需为 1-32 个字符，不能换行"})
			return
		}
		role := mesh.NormalizeRole(req.Role)
		card, err := ownMeshCard()
		if err != nil {
			kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		cfgMu.Lock()
		cfg.Mesh.Nickname = nickname
		cfg.Mesh.Role = role
		if role == mesh.RoleOwner {
			cfg.Mesh.OwnerFingerprint = card.Fingerprint()
		}
		cfgMu.Unlock()
		saveConfig()
		publishMeshProfile()
		auditLog("MESH_PROFILE", userFromRequestSafe(r), "nickname="+nickname+" role="+role)
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "nickname": nickname, "role": role, "roleLabel": meshRoleLabel(role)})
	default:
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "只支持 GET/POST"})
	}
}

func handleMeshAccessKey(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	role := mesh.RoleMember
	cfgMu.RLock()
	role = mesh.NormalizeRole(cfg.Mesh.Role)
	hint := cfg.Mesh.AccessKeyHint
	cfgMu.RUnlock()
	if role != mesh.RoleOwner && role != mesh.RoleAdmin {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "只有老板或管理员能生成团队访问密钥"})
		return
	}
	var req struct {
		Rotate bool `json:"rotate"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req)
	if hint != "" && !req.Rotate {
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "alreadySet": true, "hint": hint})
		return
	}
	raw := make([]byte, 24)
	if _, err := rand.Read(raw); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "生成访问密钥失败"})
		return
	}
	key := base64.RawURLEncoding.EncodeToString(raw)
	h := meshAccessKeyHash(key)
	tail := key
	if len(tail) > 6 {
		tail = tail[len(tail)-6:]
	}
	cfgMu.Lock()
	cfg.Mesh.AccessKeyHash = h
	cfg.Mesh.AccessKeyHint = tail
	cfgMu.Unlock()
	saveConfig()
	auditLog("MESH_ACCESS_KEY", userFromRequestSafe(r), "rotated="+map[bool]string{true: "true", false: "false"}[hint != ""])
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "accessKey": key, "hint": tail,
		"message": "访问密钥只显示这一次，请现在复制给要加入的同事。",
	})
}
