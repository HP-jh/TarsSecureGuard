package main

// desktop_http.go —— v5.8.0 桌面客户端/身份/密钥 HTTP 面。
//
// 路由（均在 routes.go 注册）：
//   POST /api/desktop/bootstrap      同源自动登录（一次性令牌或本机同源头 + X-TSG-Desktop:1）
//   POST /api/desktop/wake           唤醒已有实例，返回一次性登录 URL（仅回环 + 同源/本机）
//   GET  /api/desktop/startup        轻量启动页（回环专用，meta refresh 带令牌进 UI）
//   POST /api/desktop/pair           用配对码换取新设备密钥（公开，码一次性 + 5 分钟）
//   POST /api/admin/desktop/pairing  生成一次性配对码（admin/global_admin）
//   GET  /api/identity/me            当前身份/角色/团队/模块/客户端模式
//   POST /api/identity/profile       修改自己的显示名/头像
//   GET/POST/DELETE /api/admin/users 多用户管理（密钥只显示掩码，新密钥仅创建/轮换时返回一次）
//   GET/POST /api/admin/security/key 查看掩码 / 轮换管理密钥（新密钥仅轮换响应返回一次，不进日志）

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

var desktopAllowedRoles = map[string]bool{
	"global_admin": true, "global_auditor": true, "admin": true, "auditor": true,
	"team_lead": true, "user": true, "readonly": true, "agent": true, "verifier": true, "guest": true,
}

// desktopUserView 用户脱敏视图（绝不带明文 API Key）。
func desktopUserView(u User) map[string]interface{} {
	return map[string]interface{}{
		"id": u.ID, "name": u.Name, "displayName": u.DisplayName, "avatar": u.Avatar,
		"role": u.Role, "tenant": u.Tenant, "groups": append([]string(nil), u.Groups...),
		"enabled": u.Enabled, "createdAt": u.CreatedAt, "keyMasked": desktopMaskKey(u.APIKey),
	}
}

func desktopSanitizeName(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	var b strings.Builder
	for _, ch := range s {
		if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.' {
			b.WriteRune(ch)
		}
	}
	if b.Len() > 40 {
		return b.String()[:40]
	}
	return b.String()
}

func desktopRandHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if id.Role != "admin" && id.Role != "global_admin" {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
		return
	}
	switch r.Method {
	case http.MethodGet:
		cfgMu.RLock()
		out := make([]map[string]interface{}, 0, len(cfg.Users))
		for _, u := range cfg.Users {
			out = append(out, desktopUserView(u))
		}
		cfgMu.RUnlock()
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "users": out, "total": len(out)})
	case http.MethodPost:
		desktopHandleUserUpsert(w, r, id)
	case http.MethodDelete:
		desktopHandleUserDelete(w, r, id)
	default:
		kernel.WriteJSONStatus(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func desktopHandleUserUpsert(w http.ResponseWriter, r *http.Request, actor Identity) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	var req struct {
		ID          string    `json:"id"`
		Name        string    `json:"name"`
		DisplayName *string   `json:"displayName"`
		Avatar      *string   `json:"avatar"`
		Role        *string   `json:"role"`
		Tenant      *string   `json:"tenant"`
		Groups      *[]string `json:"groups"`
		Enabled     *bool     `json:"enabled"`
		RotateKey   bool      `json:"rotateKey"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	issuedKey := ""
	cfgMu.Lock()
	idx := -1
	for i := range cfg.Users {
		if (req.ID != "" && cfg.Users[i].ID == req.ID) || (req.ID == "" && req.Name != "" && cfg.Users[i].Name == req.Name) {
			idx = i
			break
		}
	}
	if idx < 0 {
		name := desktopSanitizeName(req.Name)
		if name == "" {
			name = "user-" + desktopRandHex(3)
		}
		role := "user"
		if req.Role != nil && *req.Role != "" {
			role = *req.Role
		}
		if !desktopAllowedRoles[role] {
			cfgMu.Unlock()
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid role"})
			return
		}
		for _, u := range cfg.Users {
			if u.Name == name {
				cfgMu.Unlock()
				kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "user name exists"})
				return
			}
		}
		tenant := "default"
		if req.Tenant != nil && *req.Tenant != "" {
			tenant = *req.Tenant
		}
		if role == "global_admin" || role == "global_auditor" {
			tenant = "*"
		}
		u := User{
			ID: "u-" + desktopRandHex(4), Name: name, APIKey: desktopGenerateAPIKey(), Role: role,
			Tenant: tenant, Enabled: true, CreatedAt: now, DisplayName: name,
		}
		if req.DisplayName != nil {
			u.DisplayName = strings.TrimSpace(*req.DisplayName)
		}
		if req.Avatar != nil {
			u.Avatar = strings.TrimSpace(*req.Avatar)
		}
		if req.Groups != nil {
			u.Groups = append([]string(nil), (*req.Groups)...)
		}
		if req.Enabled != nil {
			u.Enabled = *req.Enabled
		}
		cfg.Users = append(cfg.Users, u)
		issuedKey = u.APIKey
		idx = len(cfg.Users) - 1
	} else {
		u := &cfg.Users[idx]
		if req.Role != nil && *req.Role != "" {
			if !desktopAllowedRoles[*req.Role] {
				cfgMu.Unlock()
				kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid role"})
				return
			}
			u.Role = *req.Role
			if u.Role == "global_admin" || u.Role == "global_auditor" {
				u.Tenant = "*"
			}
		}
		if req.DisplayName != nil {
			u.DisplayName = strings.TrimSpace(*req.DisplayName)
		}
		if req.Avatar != nil {
			u.Avatar = strings.TrimSpace(*req.Avatar)
		}
		if req.Tenant != nil && *req.Tenant != "" && u.Role != "global_admin" && u.Role != "global_auditor" {
			u.Tenant = *req.Tenant
		}
		if req.Groups != nil {
			u.Groups = append([]string(nil), (*req.Groups)...)
		}
		if req.Enabled != nil {
			u.Enabled = *req.Enabled
		}
		if req.RotateKey {
			u.APIKey = desktopGenerateAPIKey()
			issuedKey = u.APIKey
		}
	}
	view := desktopUserView(cfg.Users[idx])
	isNew := issuedKey != "" && !req.RotateKey
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	action := "USER_UPDATED"
	if isNew {
		action = "USER_CREATED"
	}
	auditLog(action, actor.Name, fmt.Sprintf("user=%s role=%s", view["name"], view["role"]))
	out := map[string]interface{}{"ok": true, "user": view}
	if issuedKey != "" {
		// 只在创建/轮换的当次响应返回一次明文密钥，供管理员交给对应用户；不写日志。
		out["apiKey"] = issuedKey
		out["apiKeyNotice"] = "仅本次响应显示一次，请立即保存"
	}
	kernel.WriteJSON(w, out)
}

func desktopHandleUserDelete(w http.ResponseWriter, r *http.Request, actor Identity) {
	key := r.URL.Query().Get("id")
	if key == "" {
		key = r.URL.Query().Get("name")
	}
	if key == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "missing id"})
		return
	}
	cfgMu.Lock()
	idx := -1
	enabledGlobalAdmin := 0
	for i := range cfg.Users {
		if cfg.Users[i].ID == key || cfg.Users[i].Name == key {
			idx = i
		}
		if cfg.Users[i].Enabled && cfg.Users[i].Role == "global_admin" {
			enabledGlobalAdmin++
		}
	}
	if idx < 0 {
		cfgMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	if cfg.Users[idx].Role == "global_admin" && cfg.Users[idx].Enabled && enabledGlobalAdmin <= 1 {
		cfgMu.Unlock()
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "last global_admin cannot be deleted"})
		return
	}
	name := cfg.Users[idx].Name
	cfg.Users = append(cfg.Users[:idx], cfg.Users[idx+1:]...)
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	auditLog("USER_DELETED", actor.Name, "user="+name)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "deleted": name})
}

// handleSecurityKey：GET 查看掩码与元信息；POST 轮换密钥（新密钥仅在本次响应返回一次）。
func handleSecurityKey(w http.ResponseWriter, r *http.Request) {
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if id.Role != "admin" && id.Role != "global_admin" {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
		return
	}
	if r.Method == http.MethodGet {
		cfgMu.RLock()
		k := cfg.Security.APIKey
		gen := cfg.Security.APIKeyGenerated
		created := cfg.Security.APIKeyCreatedAt
		cfgMu.RUnlock()
		kernel.WriteJSON(w, map[string]interface{}{
			"ok": true, "masked": desktopMaskKey(k), "length": len(k),
			"generated": gen, "createdAt": created, "defaultKeyInUse": k == apiKeyDefault,
			"keyFile": desktopKeyFileName,
		})
		return
	}
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	cfgMu.Lock()
	old := cfg.Security.APIKey
	newKey := desktopGenerateAPIKey()
	cfg.Security.APIKey = newKey
	cfg.Security.APIKeyGenerated = true
	cfg.Security.APIKeyCreatedAt = now
	rebound := 0
	for i := range cfg.Users {
		if constantTimeEq(cfg.Users[i].APIKey, old) {
			cfg.Users[i].APIKey = newKey
			rebound++
		}
	}
	if len(cfg.Users) == 0 {
		cfg.Users = []User{{
			ID: "u-local-admin", DisplayName: "本地管理员", Name: "admin", APIKey: newKey,
			Role: "global_admin", Tenant: "*", Groups: []string{"local"}, Enabled: true, CreatedAt: now,
		}}
		rebound++
	}
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	writeGatewayKeyFile(newKey)
	auditLog("SECURITY_KEY_ROTATED", id.Name, fmt.Sprintf("管理密钥已轮换（rebound=%d）", rebound))
	w.Header().Set("Cache-Control", "no-store")
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "apiKey": newKey, "masked": desktopMaskKey(newKey), "rotatedAt": now,
		"reboundUsers": rebound, "notice": "新密钥仅本次响应显示一次，客户端已自动切换",
	})
}

// ===================== 桌面自动登录 / 唤醒 / 启动页 =====================

func handleDesktopBootstrap(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !desktopIsLoopback(r) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "loopback only"})
		return
	}
	var req struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req)
	tokenOK := desktopConsumeToken(req.Token)
	sameOrigin := r.Header.Get(desktopBootstrapHeader) == "1" && desktopSameOriginOrDirect(r)
	if !tokenOK && !sameOrigin {
		auditLog("DESKTOP_BOOTSTRAP_DENY", kernel.ClientIP(r), "缺少一次性令牌且非同源桌面引导")
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "bootstrap denied"})
		return
	}
	cfgMu.RLock()
	key := gatewayAPIKeyLocked(cfg.Security.APIKey)
	cfgMu.RUnlock()
	if desktopIsWeakKey(key) {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "gateway key not ready"})
		return
	}
	id, ok := identityFromRequest(&http.Request{Header: http.Header{"X-Api-Key": []string{key}}})
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "identity unavailable"})
		return
	}
	auditLog("DESKTOP_AUTOLOGIN", id.Name, fmt.Sprintf("source=%s token=%v", desktopClientMode(r), tokenOK))
	ident := localIdentityView(id.Name, id.Role, id.IsUsers)
	if u, _ := desktopUserByKey(key); u != nil {
		ident["id"] = u.ID
		ident["name"] = u.Name
		if u.DisplayName != "" {
			ident["displayName"] = u.DisplayName
		}
		ident["avatar"] = u.Avatar
		ident["role"] = u.Role
		ident["roleLabel"] = roleLabelOf(u.Role)
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "apiKey": key, "autoLogin": true, "welcomeNeeded": desktopWelcomeNeeded(),
		"identity": ident, "clientMode": desktopClientMode(r), "version": version,
	})
}

func handleDesktopWake(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if !desktopIsLoopback(r) || !desktopSameOriginOrDirect(r) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "loopback same-origin only"})
		return
	}
	tok := desktopIssueToken()
	if tok == "" {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "token generation failed"})
		return
	}
	auditLog("DESKTOP_WAKE", "desktop", "唤醒已有实例并签发一次性登录令牌")
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "url": desktopClientURL(tok), "version": version})
}

func handleDesktopStartup(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	if !desktopIsLoopback(r) {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "loopback only"})
		return
	}
	data, err := fs.ReadFile(frontendFS, "frontend/loading.html")
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "loading page missing"})
		return
	}
	url := "/"
	if tok := desktopIssueToken(); tok != "" {
		url = "/?dt=" + tok
	}
	html := strings.Replace(string(data), "</head>",
		`<meta http-equiv="refresh" content="1;url=`+url+`"></head>`, 1)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write([]byte(html))
}

// ===================== 移动端/其他设备配对 =====================

func handleDesktopPairingCreate(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	if id.Role != "admin" && id.Role != "global_admin" {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "admin role required"})
		return
	}
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	raw := make([]byte, 8)
	if _, err := rand.Read(raw); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "rand failed"})
		return
	}
	code := ""
	for i, b := range raw {
		if i == 4 {
			code += "-"
		}
		code += string(alphabet[int(b)%len(alphabet)])
	}
	exp := time.Now().Add(5 * time.Minute)
	desktopPairMu.Lock()
	desktopPairs[code] = desktopPairEntry{Expires: exp, Created: id.Name}
	desktopPairMu.Unlock()
	payload, _ := json.Marshal(map[string]interface{}{
		"v": 1, "type": "tsg-pair", "url": fmt.Sprintf("http://127.0.0.1:%d", port), "code": code,
	})
	auditLog("DESKTOP_PAIRING_CREATED", id.Name, "创建设备配对码（5 分钟有效，一次性）")
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "code": code, "expiresAt": exp.UTC().Format(time.RFC3339),
		"payload": string(payload), "ttlSeconds": 300,
	})
}

func handleDesktopPair(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	var req struct {
		Code       string `json:"code"`
		DeviceName string `json:"deviceName"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	code := strings.ToUpper(strings.TrimSpace(req.Code))
	desktopPairMu.Lock()
	entry, found := desktopPairs[code]
	if found && (entry.Used || time.Now().After(entry.Expires)) {
		delete(desktopPairs, code)
		found = false
	}
	if found {
		entry.Used = true
		desktopPairs[code] = entry
	}
	desktopPairMu.Unlock()
	if !found {
		auditLog("DESKTOP_PAIR_DENY", kernel.ClientIP(r), "配对码无效/已使用/过期")
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "invalid or expired pairing code"})
		return
	}
	name := "device-" + desktopRandHex(3)
	display := strings.TrimSpace(req.DeviceName)
	if utf8.RuneCountInString(display) > 40 {
		display = string([]rune(display)[:40])
	}
	if display == "" {
		display = "已配对设备 " + strings.ToUpper(desktopRandHex(2))
	}
	key := desktopGenerateAPIKey()
	u := User{
		ID: "u-" + desktopRandHex(4), Name: name, DisplayName: display, APIKey: key,
		Role: "user", Tenant: "default", Groups: []string{"paired"}, Enabled: true,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
	}
	cfgMu.Lock()
	cfg.Users = append(cfg.Users, u)
	publishCfgLocked()
	cfgMu.Unlock()
	saveConfig()
	auditLog("DESKTOP_PAIRED", "pair", "新设备配对成功 device="+name)
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "apiKey": key, "user": desktopUserView(u),
		"gateway": map[string]interface{}{"name": "TarsSecureGuard", "version": version, "port": port},
	})
}
