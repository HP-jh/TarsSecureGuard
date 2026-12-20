package main

// desktop_client.go —— v5.8.0「双击即用」桌面客户端核心逻辑。
//
// 解决旧版三个痛点：首次启动用公开默认密钥 tars-gateway-key、要求用户手动复制粘贴、
// 重复双击端口冲突且没有自动登录。本文件负责：
//  1. 首次运行自动生成高强度随机管理密钥 + 默认本地管理员身份（不覆盖已有密钥/用户）
//  2. 密钥落盘到应用目录 gateway-key.txt（0600，已被模型工具 denylist 保护）
//  3. 一次性登录令牌（同源引导接口 /api/desktop/bootstrap 使用，TTL 5 分钟）
//  4. 单实例锁文件 + 唤醒已有实例（POST /api/desktop/wake 拿一次性登录 URL）
//  5. 启动就绪后自动打开默认浏览器（?dt=<token> 自动登录，不再手填密钥）
//
// 开发/服务模式兼容：--no-browser 或 --server 关闭桌面行为，不影响现有部署。

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/desktopui"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

const (
	desktopKeyFileName     = "gateway-key.txt"
	desktopTokenTTL        = 5 * time.Minute
	desktopBootstrapHeader = "X-TSG-Desktop"
	desktopWelcomeFile     = "desktop-welcome.json"
)

var (
	desktopForce   bool
	desktopDisable bool

	desktopTokenMu   sync.Mutex
	desktopTokens    = map[string]time.Time{}
	desktopLockPath  string
	desktopLockOwned bool

	desktopLockHeartbeatStop chan struct{}
	desktopLockHeartbeatTick = 5 * time.Second

	desktopPairMu sync.Mutex
	desktopPairs  = map[string]desktopPairEntry{}
)

type desktopPairEntry struct {
	Expires time.Time
	Used    bool
	Created string
}

// scanDesktopFlags 解析 --desktop（强制桌面体验）/ --no-desktop / --server（服务模式）。
func scanDesktopFlags(args []string) (force, disable bool) {
	for _, a := range args {
		switch a {
		case "--desktop", "-desktop":
			force = true
		case "--no-desktop", "-no-desktop", "--server", "-server", "--service", "-service":
			disable = true
		}
	}
	return force, disable
}

// desktopModeRequested 判断本次启动是否走「双击即用」桌面体验。
// 默认（无参数）走桌面体验；--no-browser / --no-desktop / --server / Tauri sidecar 不走。
func desktopModeRequested() bool {
	if desktopDisable || noBrowser || isDesktopClientMode() {
		return false
	}
	if os.Getenv("TSG_DESKTOP") == "0" {
		return false
	}
	if desktopForce {
		return true
	}
	return true
}

// desktopIsWeakKey 空值、公开默认值、占位符都视为「缺失密钥」需要自动补齐。
func desktopIsWeakKey(k string) bool {
	return k == "" || k == apiKeyDefault || k == "CHANGE-ME-GENERATE-UUID"
}

// desktopGenerateAPIKey 生成 256 位随机管理密钥（tsg_ + base64url，47 字符）。
func desktopGenerateAPIKey() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 在受支持平台不可用属于极端异常：退化为时间+pid 混合并加长，
		// 绝不回落到公开默认值。
		return fmt.Sprintf("tsg_%x_%x_fallback", time.Now().UnixNano(), os.Getpid())
	}
	return "tsg_" + base64.RawURLEncoding.EncodeToString(b)
}

// desktopMaskKey 只显示掩码与末尾 4 位，任何接口响应都不回明文。
func desktopMaskKey(k string) string {
	if k == "" {
		return ""
	}
	if len(k) <= 4 {
		return "••••"
	}
	return "tsg_••••••••" + k[len(k)-4:]
}

// ensureLocalIdentity 首次启动自动补全管理密钥与默认本地管理员身份。
// 规则：
//   - security.defaultKeyAllowed=true 时保留默认密钥（显式测试开关）；
//   - 否则密钥为空/默认/占位 → 生成随机密钥 tsg_<43 字符>，关闭默认密钥通道；
//   - cfg.Users 为空 → 写入默认本地管理员（u-local-admin / admin / global_admin）；
//   - 已有用户不覆盖、已有自定义密钥不覆盖；
//   - cfg.Identity 记录本机显示名/创建时间/AutoKey，并同步 gateway-key.txt（0600，KEY= 行）。
//
// 必须在 cfgMu 外调用 saveConfig（saveConfig 内部自己取锁）。
func ensureLocalIdentity() (generated bool, changed bool) {
	now := time.Now().UTC().Format(time.RFC3339)
	cfgMu.Lock()
	// 公开默认密钥不再保留：旧版 fresh install 自动写入的 defaultKeyAllowed=true 也一并升级；
	// 仅显式环境变量 TSG_ALLOW_DEFAULT_KEY=1 才保留默认密钥（离线兼容/测试逃生门）。
	allowDefault := os.Getenv("TSG_ALLOW_DEFAULT_KEY") == "1"
	key := strings.TrimSpace(cfg.Security.APIKey)
	if desktopIsWeakKey(key) && !allowDefault {
		key = randomGatewayKey()
		cfg.Security.APIKey = key
		cfg.Security.APIKeyGenerated = true
		cfg.Security.APIKeyCreatedAt = now
		off := false
		cfg.Security.DefaultKeyAllowed = &off
		cfg.Identity.AutoKey = true
		generated = true
		changed = true
	}
	if cfg.Identity.DisplayName == "" {
		cfg.Identity.DisplayName = defaultOwnerDisplayName()
		changed = true
	}
	if cfg.Identity.CreatedAt == "" {
		cfg.Identity.CreatedAt = now
		changed = true
	}
	if len(cfg.Users) == 0 && !desktopIsWeakKey(key) {
		cfg.Users = []User{{
			ID:          "u-local-admin",
			DisplayName: cfg.Identity.DisplayName,
			Name:        "admin",
			APIKey:      key,
			Role:        "global_admin",
			Tenant:      "*",
			Groups:      []string{"local"},
			Enabled:     true,
			CreatedAt:   now,
		}}
		changed = true
	}
	if changed {
		publishCfgLocked()
	}
	cfgMu.Unlock()
	if changed {
		saveConfig()
	}
	if !desktopIsWeakKey(key) {
		writeGatewayKeyFile(key)
	}
	if generated {
		invalidateSecretCache()
		logMsg("[CLIENT] 首次启动：已自动生成本机强随机管理密钥（gateway-key.txt），默认密钥通道已关闭")
		auditLog("CLIENT_KEY_AUTO_GENERATED", "system(bootstrap)", "kind=local-admin auto_key=true; 旧默认密钥通道已关闭")
	}
	return generated, changed
}

// desktopIssueToken 签发一次性自动登录令牌（只在内存，不落盘不写日志）。
func desktopIssueToken() string {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	tok := hex.EncodeToString(b)
	desktopTokenMu.Lock()
	now := time.Now()
	for k, exp := range desktopTokens {
		if now.After(exp) {
			delete(desktopTokens, k)
		}
	}
	desktopTokens[tok] = now.Add(desktopTokenTTL)
	desktopTokenMu.Unlock()
	return tok
}

// desktopConsumeToken 校验并消费一次性令牌（成功即删除，重放无效）。
func desktopConsumeToken(tok string) bool {
	if tok == "" {
		return false
	}
	desktopTokenMu.Lock()
	defer desktopTokenMu.Unlock()
	exp, ok := desktopTokens[tok]
	if !ok {
		return false
	}
	delete(desktopTokens, tok)
	return time.Now().Before(exp)
}

// desktopIsLoopback 请求是否来自本机回环地址。
func desktopIsLoopback(r *http.Request) bool {
	host := r.RemoteAddr
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// desktopSameOriginOrDirect 只接受同源页面或本机原生客户端（无 Origin）。
// 恶意网页跨源 POST 会带自己的 Origin，被 isTrustedOrigin 拒绝。
func desktopSameOriginOrDirect(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		sfs := r.Header.Get("Sec-Fetch-Site")
		return sfs == "" || sfs == "same-origin" || sfs == "none"
	}
	return isTrustedOrigin(o)
}

// desktopClientURL 形如 http://127.0.0.1:18889/?dt=<token>
func desktopClientURL(tok string) string {
	if tok == "" {
		return fmt.Sprintf("http://127.0.0.1:%d/", port)
	}
	return fmt.Sprintf("http://127.0.0.1:%d/?dt=%s", port, tok)
}

type desktopInstanceInfo struct {
	PID       int    `json:"pid"`
	Port      int    `json:"port"`
	StartedAt string `json:"startedAt"`
}

// desktopTryWake 调已有实例的 /api/desktop/wake 换一次性登录 URL。
func desktopTryWake(p int) string {
	client := &http.Client{Timeout: 1500 * time.Millisecond}
	req, err := http.NewRequest(http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/api/desktop/wake", p), strings.NewReader("{}"))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	// 显式声明自身 UA：Go 默认的 go-http-client 会命中本机 WAF 扫描器规则，
	// 导致二次启动唤醒被 403 拦截，进而误判旧实例已退出。
	req.Header.Set("User-Agent", "TarsSecureGuard-Desktop/"+version)
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	var out struct {
		URL string `json:"url"`
	}
	if json.NewDecoder(resp.Body).Decode(&out) != nil || out.URL == "" {
		return ""
	}
	return out.URL
}

// desktopClaimInstance 单实例守卫：
//   - 抢到锁 → 返回 (false, "")，本实例继续启动；
//   - 已有存活实例 → 唤醒并返回 (true, 登录URL)，调用方应打开浏览器后退出；
//   - 陈旧锁（>15s 且没人应答）→ 清理后重试；持锁期间每 5s 刷新 mtime，
//     避免冷启动较慢时被第二个进程误判为陈旧锁。
func desktopClaimInstance() (alreadyRunning bool, wakeURL string) {
	if !desktopModeRequested() {
		return false, ""
	}
	lockPath := filepath.Join(appDir(), ".tsg-desktop.lock")
	_ = os.MkdirAll(filepath.Dir(lockPath), 0o755)
	info := desktopInstanceInfo{PID: os.Getpid(), Port: port, StartedAt: time.Now().UTC().Format(time.RFC3339)}
	data, _ := json.Marshal(info)
	for attempt := 0; attempt < 5; attempt++ {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			_, _ = f.Write(data)
			_ = f.Close()
			desktopLockPath = lockPath
			desktopLockOwned = true
			desktopStartLockHeartbeat(lockPath)
			return false, ""
		}
		// 已有锁：先尝试唤醒
		if u := desktopTryWake(port); u != "" {
			return true, u
		}
		if raw, rerr := os.ReadFile(lockPath); rerr == nil {
			var old desktopInstanceInfo
			if json.Unmarshal(raw, &old) == nil && old.Port > 0 && old.Port != port {
				if u := desktopTryWake(old.Port); u != "" {
					return true, u
				}
			}
			if fi, serr := os.Stat(lockPath); serr == nil && time.Since(fi.ModTime()) > 15*time.Second {
				_ = os.Remove(lockPath)
				continue
			}
		}
		time.Sleep(600 * time.Millisecond)
	}
	return true, ""
}

// desktopStartLockHeartbeat 定期刷新锁文件 mtime，表明持锁进程仍存活（含启动阶段）。
func desktopStartLockHeartbeat(lockPath string) {
	if desktopLockHeartbeatStop != nil {
		close(desktopLockHeartbeatStop)
	}
	stop := make(chan struct{})
	desktopLockHeartbeatStop = stop
	interval := desktopLockHeartbeatTick
	if interval <= 0 {
		interval = 5 * time.Second
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				now := time.Now()
				_ = os.Chtimes(lockPath, now, now)
			}
		}
	}()
}

// desktopReleaseInstance 进程退出时释放自己持有的锁。
func desktopReleaseInstance() {
	if desktopLockHeartbeatStop != nil {
		close(desktopLockHeartbeatStop)
		desktopLockHeartbeatStop = nil
	}
	if desktopLockOwned && desktopLockPath != "" {
		_ = os.Remove(desktopLockPath)
		desktopLockOwned = false
	}
}

// desktopWaitAndOpen 等监听端口就绪后打开独立客户端窗口（带一次性令牌自动登录）。
func desktopWaitAndOpen() {
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 300*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if noBrowser {
		return
	}
	tok := desktopIssueToken()
	target := desktopClientURL(tok)
	if openDesktopSurface(target) {
		logMsg("[desktop] 已打开客户端窗口（自动登录令牌已下发，不写日志）")
	} else {
		platform.OpenBrowser(target)
		logMsg("[desktop] 未找到 Chromium 应用窗口，已回退默认浏览器")
	}
}

// desktopWelcomePath 轻量欢迎引导的持久化标记（与密钥无关）。
func desktopWelcomePath() string {
	return filepath.Join(appDir(), "state", desktopWelcomeFile)
}

// desktopWelcomeDone 是否完成过首次轻量欢迎引导。
func desktopWelcomeDone() bool {
	data, err := os.ReadFile(desktopWelcomePath())
	if err != nil {
		return false
	}
	var st struct {
		Completed bool `json:"completed"`
	}
	return json.Unmarshal(data, &st) == nil && st.Completed
}

// desktopMarkWelcomeDone 记录欢迎引导已完成（跳过也算完成）。
func desktopMarkWelcomeDone() {
	p := desktopWelcomePath()
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	data, _ := json.Marshal(map[string]interface{}{"completed": true, "completedAt": time.Now().UTC().Format(time.RFC3339)})
	_ = os.WriteFile(p, data, 0o600)
}

// desktopWelcomeNeeded 是否需要在首屏展示轻量欢迎（不阻断基础功能）。
// 仅桌面双击模式（非 --no-browser / --server / Tauri sidecar）开放，避免服务模式
// 重新打开免鉴权 onboarding 写接口。
func desktopWelcomeNeeded() bool {
	if noBrowser || desktopDisable || isDesktopClientMode() || os.Getenv("TSG_DESKTOP") == "0" {
		return false
	}
	return !desktopWelcomeDone()
}

// openDesktopSurface v5.8.0：优先独立应用窗口（internal/desktopui）；存在显式
// --launch-client 或未找到 Chromium 时回退 Tauri/默认浏览器。
func openDesktopSurface(targetURL string) bool {
	if launchClient {
		if detectDesktopClient() && launchDesktopClient() {
			return true
		}
	}
	if desktopui.TryOpenAppWindow(targetURL) {
		return true
	}
	if detectDesktopClient() && launchDesktopClient() {
		return true
	}
	return false
}
