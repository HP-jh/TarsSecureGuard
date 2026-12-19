package main

// v5.8.0 双击即用客户端：首次启动自动生成强随机管理密钥、补齐本机管理员身份，
// 并只向本机同源页面提供 /api/client/bootstrap 自动填充。公开默认密钥不再保留。

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

var clientRuntimeMu sync.Mutex

func randomGatewayKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("tsg-%d-%d-fallback", time.Now().UnixNano(), os.Getpid())
	}
	return hex.EncodeToString(b)
}

func gatewayKeyFilePath() string {
	return filepath.Join(appDir(), "gateway-key.txt")
}

func writeGatewayKeyFile(key string) {
	note := "TarsSecureGuard 本机管理密钥（首次启动自动生成，仅保存在本机数据目录）\n" +
		"桌面客户端和本机浏览器会自动填充，无需手动复制。\n" +
		"请勿把本文件发送给他人；需要更换时在界面里重置或删除本文件后重启。\n"
	_ = os.WriteFile(gatewayKeyFilePath(), []byte(note+"KEY="+key+"\n"), 0o600)
	_ = os.Chmod(gatewayKeyFilePath(), 0o600)
}

func defaultOwnerDisplayName() string {
	for _, k := range []string{"TSG_OWNER_NAME", "USERNAME", "USER"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	if h, err := os.Hostname(); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h) + " 的管理员"
	}
	return "本机管理员"
}

// desktopUserByKey 在 cfg.Users 中按 API Key 常量时间查找（函数内部自行持读锁，返回拷贝）。
func desktopUserByKey(key string) (*User, int) {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	n := len(cfg.Users)
	for i := range cfg.Users {
		if cfg.Users[i].Enabled && constantTimeEq(key, cfg.Users[i].APIKey) {
			cp := cfg.Users[i]
			return &cp, n
		}
	}
	return nil, n
}

func isLoopbackIP(ip string) bool {
	// 只接受纯回环 IP；域名/DNS 重绑定一律拒绝。
	host := strings.TrimSpace(ip)
	if host == "::1" || host == "127.0.0.1" {
		return true
	}
	return strings.HasPrefix(host, "127.")
}

func bootstrapRequestSourceOK(r *http.Request) bool {
	if !isLoopbackIP(kernel.ClientIP(r)) {
		return false
	}
	if o := strings.TrimSpace(r.Header.Get("Origin")); o != "" && !isTrustedOrigin(o) {
		return false
	}
	if sfs := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	return true
}

// handleClientBootstrap GET /api/client/bootstrap
// 仅回环来源、同源页面可读；返回本机管理密钥供客户端自动填充。绝不记录明文密钥。
func handleClientBootstrap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Vary", "Origin")
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	if !bootstrapRequestSourceOK(r) {
		auditLog("CLIENT_BOOTSTRAP_DENY", "system", "仅允许本机回环同源访问 /api/client/bootstrap")
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "客户端密钥只向本机同源页面提供"})
		return
	}
	cfgMu.RLock()
	key := strings.TrimSpace(cfg.Security.APIKey)
	ident := cfg.Identity
	usersOn := len(cfg.Users) > 0
	cfgMu.RUnlock()
	if key == "" || key == apiKeyDefault {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "管理密钥尚未初始化"})
		return
	}
	identity := localIdentityView("admin", "global_admin", usersOn)
	if !usersOn && ident.DisplayName != "" {
		identity["displayName"] = ident.DisplayName
	}
	u, userCount := desktopUserByKey(key)
	if u != nil {
		identity["id"] = u.ID
		if u.DisplayName != "" {
			identity["displayName"] = u.DisplayName
		}
		identity["avatar"] = u.Avatar
		identity["name"] = u.Name
		identity["role"] = u.Role
		identity["roleLabel"] = roleLabelOf(u.Role)
		identity["multiUser"] = userCount > 1
	}

	kernel.WriteJSON(w, map[string]interface{}{
		"ok":         true,
		"api_key":    key,
		"api_base":   fmt.Sprintf("http://127.0.0.1:%d", port),
		"identity":   identity,
		"first_run":  isFirstRun(),
		"auto_key":   ident.AutoKey,
		"version":    version,
		"mode":       "local-client",
		"configured": true,
	})
}

func localIdentityView(name, role string, multiUser bool) map[string]interface{} {
	roleLabel := "管理员"
	switch role {
	case "global_admin", "admin", "owner":
		roleLabel = "管理员"
	case "auditor", "global_auditor":
		roleLabel = "审计员"
	case "member", "employee":
		roleLabel = "成员"
	}
	nodeID := ""
	nick := ""
	cfgMu.RLock()
	nick = cfg.Mesh.Nickname
	nodeID = cfg.Mesh.NodeID
	display := cfg.Identity.DisplayName
	created := cfg.Identity.CreatedAt
	cfgMu.RUnlock()
	if display == "" {
		display = "本机管理员"
	}
	if multiUser {
		display = name
	}
	return map[string]interface{}{
		"name":         name,
		"displayName":  display,
		"role":         role,
		"roleLabel":    roleLabel,
		"scope":        "本机 · 单用户模式",
		"multiUser":    multiUser,
		"meshNickname": nick,
		"meshNodeId":   nodeID,
		"createdAt":    created,
		"editable":     !multiUser,
	}
}

func sanitizeDisplayName(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	out := make([]rune, 0, 40)
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if unicode.IsControl(r) {
			continue
		}
		out = append(out, r)
		if len(out) >= 40 {
			break
		}
	}
	return strings.TrimSpace(string(out))
}

// roleLabelOf 角色中文标签。
func roleLabelOf(role string) string {
	switch role {
	case "global_admin", "admin", "owner":
		return "管理员"
	case "auditor", "global_auditor":
		return "审计员"
	case "team_lead":
		return "团队负责人"
	case "agent":
		return "智能体"
	case "verifier":
		return "验证者"
	case "guest":
		return "访客"
	case "readonly":
		return "只读成员"
	default:
		return "成员"
	}
}

func cfgUsersCount() []User {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	return append([]User(nil), cfg.Users...)
}

// desktopClientMode 识别调用方客户端模式（供 /api/identity/me 统一返回）。
func desktopClientMode(r *http.Request) string {
	if c := strings.TrimSpace(r.Header.Get("X-TSG-Client")); c != "" {
		var b strings.Builder
		for _, ch := range c {
			if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' {
				b.WriteRune(ch)
			}
			if b.Len() >= 24 {
				break
			}
		}
		if b.Len() > 0 {
			return b.String()
		}
	}
	if isDesktopClientMode() {
		return "tauri-desktop"
	}
	return "web"
}

// handleIdentityMe GET /api/identity/me —— 当前登录身份 / 角色 / 团队 / 模块 / 客户端模式。
func handleIdentityMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	key := extractAPIKey(r)
	u, userCount := desktopUserByKey(key)
	multi := userCount > 1
	view := localIdentityView(id.Name, id.Role, id.IsUsers)
	if u != nil {
		view["id"] = u.ID
		view["name"] = u.Name
		view["role"] = u.Role
		view["roleLabel"] = roleLabelOf(u.Role)
		if u.DisplayName != "" {
			view["displayName"] = u.DisplayName
		} else {
			view["displayName"] = u.Name
		}
		view["avatar"] = u.Avatar
		view["createdAt"] = u.CreatedAt
		view["source"] = "users"
		view["editable"] = true
	} else if id.IsUsers {
		view["displayName"] = id.Name
		view["editable"] = false
	} else {
		view["editable"] = true
	}
	view["multiUser"] = multi
	view["clientMode"] = desktopClientMode(r)
	view["scope"] = "本机 · 单用户模式"
	if multi || id.IsUsers {
		view["scope"] = "多用户 · " + id.Role
	}
	if id.IsUsers {
		view["tenant"] = id.Tenant
		view["groups"] = append([]string(nil), id.Groups...)
		view["global"] = id.Global
	} else {
		view["tenant"] = "*"
		view["global"] = true
		view["groups"] = []string{"owners"}
	}
	mods := []string{}
	for _, m := range moduleRegistry {
		if moduleEnabledByID(m.ID) {
			mods = append(mods, m.ID)
		}
	}
	view["modules"] = mods
	view["version"] = version
	cfgMu.RLock()
	mesh := map[string]interface{}{"enabled": cfg.Mesh.Enabled, "nodeId": cfg.Mesh.NodeID, "nickname": cfg.Mesh.Nickname, "role": cfg.Mesh.Role}
	cfgMu.RUnlock()
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "identity": view, "clientMode": view["clientMode"], "modules": mods,
		"teams": mesh, "capabilities": []string{"external-api", "mcp-stdio", "mindmap", "tarsmind", "persona", "mesh", "mcp-discover", "desktop-bootstrap"},
		"gateway": map[string]interface{}{"name": "TarsSecureGuard", "version": version, "port": port},
	})
}

// handleIdentityProfile POST /api/identity/profile —— 修改自己的显示名/头像（单管理员与多用户均可）。
func handleIdentityProfile(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if id.Role != "global_admin" && id.Role != "admin" && id.Role != "owner" && id.Role != "user" && id.Role != "team_lead" {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "当前角色不能修改身份资料"})
		return
	}
	if !onboardingWriteOriginOK(r) || !onboardingJSONBody(r) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "跨源写入被拒绝"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8192)
	var body struct {
		DisplayName *string `json:"displayName"`
		Avatar      *string `json:"avatar"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	key := extractAPIKey(r)
	cfgMu.Lock()
	idx := -1
	for i := range cfg.Users {
		if constantTimeEq(cfg.Users[i].APIKey, key) {
			idx = i
			break
		}
	}
	if body.DisplayName == nil && body.Avatar == nil {
		cfgMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "缺少 displayName 或 avatar"})
		return
	}
	if idx >= 0 {
		if body.DisplayName != nil {
			name := sanitizeDisplayName(*body.DisplayName)
			if len([]rune(name)) < 1 || len([]rune(name)) > 40 {
				cfgMu.Unlock()
				kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "显示名需为 1-40 个字符"})
				return
			}
			cfg.Users[idx].DisplayName = name
		}
		if body.Avatar != nil {
			av := strings.TrimSpace(*body.Avatar)
			if len(av) > 512 {
				cfgMu.Unlock()
				kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "头像内容过长"})
				return
			}
			cfg.Users[idx].Avatar = av
		}
		publishCfgLocked()
		cfgMu.Unlock()
		saveConfig()
		auditLog("IDENTITY_PROFILE_UPDATE", id.Name, "更新显示名/头像（多用户）")
	} else {
		if body.DisplayName == nil {
			cfgMu.Unlock()
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "缺少 displayName"})
			return
		}
		name := sanitizeDisplayName(*body.DisplayName)
		if len([]rune(name)) < 1 || len([]rune(name)) > 40 {
			cfgMu.Unlock()
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "显示名需为 1-40 个字符"})
			return
		}
		cfg.Identity.DisplayName = name
		publishCfgLocked()
		cfgMu.Unlock()
		saveConfig()
		auditLog("IDENTITY_PROFILE_UPDATE", id.Name, "更新本机管理员显示名")
	}
	w.Header().Set("Cache-Control", "no-store")
	view := localIdentityView("admin", "global_admin", false)
	view["displayName"] = func() string {
		if body.DisplayName != nil {
			return sanitizeDisplayName(*body.DisplayName)
		}
		cfgMu.RLock()
		defer cfgMu.RUnlock()
		return cfg.Identity.DisplayName
	}()
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "identity": view})
}
