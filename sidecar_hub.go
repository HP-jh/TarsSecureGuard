package main

// ===================== v3.0.1 sidecarHub：外置模块宿主 ====================
//
// v3.0.0 架构定稿「Sidecar 模块协议（模块化 2.0）」的宿主实装（此前仅有协议规划
// 与 K8s 部署示例，宿主本体缺失）。设计要点（安全评审裁定 3 全项落实）：
//   - manifest 发现：modules.d/{id}.json 声明入口与传输；artifact 必须位于
//     modules.d/{id}/ 目录内、且被 command argv 显式引用（防任意路径执行）
//   - SHA-256 钉扎：artifact 摘要写入主 config sidecar.modules.<id>.sha256 由
//     管理员确认；未钉扎 / 不匹配 → 拒绝加载 + 审计 SIDECAR_LOAD_REJECTED
//   - 传输：Unix domain socket（Linux/macOS）、127.0.0.1 回环 + token（Windows，
//     named pipe 监听需第三方 winio，违反零依赖铁律，回环+token 为架构允许形态）
//   - 鉴权：每次网关启动为各模块生成 32 字节随机 token，经环境变量
//     TSG_SIDECAR_TOKEN 交付；模块对生命周期与代理请求校验 X-TSG-Token
//   - 低权限：manifest 可声明 user（Unix：root 网关降权 setuid；非 root 保持当前
//     权限并审计）；Windows：Job Object（kill-on-close + UI 限制）。绝不提权
//   - 生命周期：POST /init（下发 config）/ POST /start / POST /stop、
//     GET /health、GET /config-schema
//   - 监管：30 秒健康检查；崩溃退避重启 1s/2s/4s…上限 60s；连续 5 次失败停用 +
//     审计 + 状态面板告警（POST /api/admin/sidecar/reload 重新纳管）
//   - 反向代理：/api/ext/{id}/* → 模块；ID 从注册表解析，路径伪造无从发生；
//     客户端鉴权头剥除、注入模块 token；全部流量过网关 WAF/RBAC/审计（中间件链）
//   - 最小环境：子进程仅继承 PATH/HOME/TMPDIR 等最小集，网关自身的 API Key
//     环境变量绝不透传给模块

// 拆分索引（N4，纯移动，行为不变）：
//   sidecar_lifecycle.go —— supervisor 拉起/监管/退避/停机/清理
//   sidecar_transport.go —— 传输端点、HTTP 客户端、生命周期调用、最小环境
//   sidecar_http.go      —— 反向代理、状态面板、重载、schema 脱敏

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	sidecarHealthEvery = 30 * time.Second // 健康检查周期
	sidecarBringUpWait = 10 * time.Second // 拉起后等待 /health 就绪上限
	sidecarStopGrace   = 3 * time.Second  // POST /stop 后等待进程退出上限
	sidecarMaxFails    = 5                // 连续失败阈值 → 停用
	sidecarMaxBackoff  = 60 * time.Second // 退避重启上限
)

var sidecarIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// sidecarManifest modules.d/{id}.json
type sidecarManifest struct {
	ID             string                `json:"id"`
	Name           string                `json:"name"`
	Version        string                `json:"version"`
	Enabled        *bool                 `json:"enabled"` // 默认 true
	Description    string                `json:"description,omitempty"`
	Category       string                `json:"category,omitempty"`
	Artifact       string                `json:"artifact"` // 相对 modules.d/<id>/ 的入口文件
	Command        []string              `json:"command"`  // argv 数组（禁 shell；至少一项引用 artifact）
	User           string                `json:"user"`     // 可选（Unix 降权目标用户）
	Settings       []moduleSettingSchema `json:"settings,omitempty"`
	SettingsSchema []moduleSettingSchema `json:"settingsSchema,omitempty"`
	Gateway        *sidecarGatewaySpec   `json:"gateway,omitempty"`
}

// sidecarModule 运行态（字段经 hubMu 保护；ExitCh/cmd 由所属 supervisor goroutine 独占）
type sidecarModule struct {
	ID           string
	Name         string
	Version      string
	User         string
	ArtifactPath string
	Command      []string
	SHA256       string // artifact 实测摘要
	Token        string
	Config       json.RawMessage
	ChangeKey    string // manifest 原文 + 钉扎项 指纹（变更检测；不变则不动）
	Addr         string // "unix:<sock>" | "tcp:127.0.0.1:<port>"
	SockPath     string
	State        string // starting|running|disabled
	LastErr      string
	Fails        int
	Backoff      time.Duration
	Restarts     int
	LastHealthy  time.Time
	StartedAt    time.Time

	// supervisor 生命周期
	supCtx    context.Context
	supCancel context.CancelFunc
	supDone   chan struct{}

	// 进程（supervisor 独占）
	cmd     *exec.Cmd
	exitCh  chan error
	killFn  func()
	httpc   *http.Client
	proxy   *httputil.ReverseProxy
	Gateway *sidecarGatewaySpec
	stopped bool
}

// 拒绝加载的模块（未钉扎/摘要不符/manifest 非法），供状态面板展示
type sidecarRejected struct {
	Reason string `json:"reason"`
	At     string `json:"at"`
}

var (
	hubMu        sync.Mutex
	hubMods      = map[string]*sidecarModule{}
	hubRejected  = map[string]sidecarRejected{}
	hubRejectedK = map[string]string{} // 拒绝审计去重：id -> changeKey
	hubCtx       context.Context
)

func sidecarHubDir() string { return filepath.Join(filepath.Dir(configPath), "modules.d") }

// ===================== worker（模块注册表 sidecarHub，HasWorker） ====================

func sidecarHubWorker(ctx context.Context) {
	hubMu.Lock()
	hubCtx = ctx
	hubMu.Unlock()
	sidecarScan()
	<-ctx.Done()
	// 网关关闭 / 模块被关：逐个优雅停机（supervisor 在 ctx.Done 时自行 POST /stop + 清理）
	hubMu.Lock()
	mods := make([]*sidecarModule, 0, len(hubMods))
	for _, m := range hubMods {
		mods = append(mods, m)
	}
	hubMu.Unlock()
	for _, m := range mods {
		if m.supCancel != nil {
			m.supCancel()
		}
	}
	for _, m := range mods {
		if m.supDone != nil {
			select {
			case <-m.supDone:
			case <-time.After(sidecarStopGrace + 2*time.Second):
			}
		}
	}
}

// sidecarHotRescan 配置热重载后调用：manifest / 钉扎 / 下发配置任一变化才动对应模块，
// 未变化者（含 disabled）原样保留。hubCtx 未就绪（模块未开）时静默跳过。
func sidecarHotRescan() {
	hubMu.Lock()
	ctx := hubCtx
	hubMu.Unlock()
	if ctx == nil {
		return
	}
	sidecarScan()
}

// ===================== manifest 发现与校验 ====================

// sidecarScan 扫描 modules.d/*.json：
//   - 新 manifest / 钉扎变化 → 停旧载新；无变化 → 跳过（保持 disabled 等状态）
//   - manifest 消失 → 停止并移除
//   - 校验不过 → 记录拒绝原因 + 审计（同一 changeKey 只审计一次，防轮询刷屏）
func sidecarScan() {
	dir := sidecarHubDir()
	pins := v3Config().Sidecar.Modules
	cfgMu.RLock()
	cfgMods := map[string]bool{}
	for k, v := range cfg.Modules {
		cfgMods[k] = v
	}
	cfgMu.RUnlock()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return // 无 modules.d 目录 = 无模块，正常
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || len(raw) == 0 {
			continue
		}
		var man sidecarManifest
		if json.Unmarshal(raw, &man) != nil || !sidecarIDRe.MatchString(man.ID) || len(man.Command) == 0 {
			sidecarReject("hello" /* placeholder */, string(sha256Raw(raw)), "manifest 非法（id/JSON/command）", dir, e.Name())
			continue
		}
		id := man.ID
		seen[id] = true
		pin := pins[id]
		enabled := pluginModuleEnabled(cfgMods, id, man)
		// 变更指纹 = manifest 原文 + 钉扎摘要 + 下发配置 + 管理员启停开关
		changeKey := fmt.Sprintf("%x", sha256Raw(append(append([]byte{}, raw...), []byte(pin.SHA256+string(pin.Config)+fmt.Sprintf("|enabled=%v", enabled))...)))
		hubMu.Lock()
		if old, ok := hubMods[id]; ok && old.ChangeKey == changeKey {
			hubMu.Unlock()
			continue // 无变化：不动（含 disabled 状态保留）
		}
		_, wasLoaded := hubMods[id]
		hubMu.Unlock()
		if wasLoaded {
			logMsg("[SIDECAR] manifest/钉扎/开关变更，重载模块 " + id)
			sidecarUnload(id)
		}
		// 管理员停用（config modules.plugin:<id>=false）或 manifest.enabled=false：
		// 不拉起进程，但保留条目并在状态面板可见。
		if !enabled {
			reason := "manifest enabled=false（管理员停用）"
			if _, override := cfgMods[pluginModuleConfigKey(id)]; override {
				reason = "管理员停用（config modules." + pluginModuleConfigKey(id) + "=false）"
			}
			hubMu.Lock()
			hubRejected[id] = sidecarRejected{Reason: reason, At: nowStamp()}
			hubMu.Unlock()
			continue
		}
		if err := validateSidecarGatewaySpec(man.Gateway); err != nil {
			sidecarReject(id, changeKey, "gateway 声明非法: "+err.Error(), dir, e.Name())
			continue
		}
		// artifact 路径校验：必须在 modules.d/<id>/ 内
		if man.Artifact == "" {
			sidecarReject(id, changeKey, "缺少 artifact 字段", dir, e.Name())
			continue
		}
		artDir := filepath.Join(dir, id)
		artPath := filepath.Clean(filepath.Join(artDir, filepath.Clean(man.Artifact)))
		if rel, err := filepath.Rel(artDir, artPath); err != nil || strings.HasPrefix(rel, "..") {
			sidecarReject(id, changeKey, "artifact 逃逸 modules.d/"+id+"/ 目录", dir, e.Name())
			continue
		}
		artRaw, err := os.ReadFile(artPath)
		if err != nil {
			sidecarReject(id, changeKey, "artifact 不可读: "+err.Error(), dir, e.Name())
			continue
		}
		artSHA := fmt.Sprintf("%x", sha256Raw(artRaw))
		// 钉扎校验（安全评审裁定 3）
		if pin.SHA256 == "" {
			sidecarReject(id, changeKey, fmt.Sprintf(
				"artifact 未钉扎：请在 config.json sidecar.modules.%s.sha256 填入 %s 后由管理员确认", id, artSHA), dir, e.Name())
			continue
		}
		if !strings.EqualFold(strings.TrimSpace(pin.SHA256), artSHA) {
			sidecarReject(id, changeKey, fmt.Sprintf(
				"artifact 摘要不符（期望 %s 实测 %s），拒绝加载", pin.SHA256, artSHA), dir, e.Name())
			continue
		}
		// command argv 校验：至少一项引用 artifact（绝对路径或 modules.d/<id>/<artifact> 相对形态）
		refOK := false
		relRef := filepath.ToSlash(filepath.Join("modules.d", id, man.Artifact))
		for _, a := range man.Command {
			if a == "" || strings.ContainsAny(a, "\x00") {
				refOK = false
				break
			}
			if filepath.Clean(a) == artPath || filepath.ToSlash(filepath.Clean(a)) == relRef {
				refOK = true
			}
		}
		if !refOK {
			sidecarReject(id, changeKey, "command 未引用 artifact（argv 须包含 artifact 路径）", dir, e.Name())
			continue
		}
		// 通过：登记并启动 supervisor
		m := &sidecarModule{
			ID: id, Name: man.Name, Version: man.Version, User: man.User,
			ArtifactPath: artPath, Command: append([]string(nil), man.Command...),
			SHA256: artSHA, Token: sidecarNewToken(), Config: pin.Config,
			ChangeKey: changeKey, State: "starting", Gateway: man.Gateway,
		}
		if m.Name == "" {
			m.Name = id
		}
		m.supCtx, m.supCancel = context.WithCancel(hubCtxActive())
		m.supDone = make(chan struct{})
		hubMu.Lock()
		hubMods[id] = m
		delete(hubRejected, id)
		hubMu.Unlock()
		auditLog("SIDECAR_MANIFEST_LOADED", "sidecarHub", fmt.Sprintf(
			"模块 %s (%s) manifest 校验通过 artifact_sha256=%s", id, m.Version, artSHA))
		go sidecarSupervise(m)
	}
	// manifest 消失：停用对应模块
	hubMu.Lock()
	var gone []string
	for id := range hubMods {
		if !seen[id] {
			gone = append(gone, id)
		}
	}
	hubMu.Unlock()
	for _, id := range gone {
		sidecarUnload(id)
	}
}

func sha256Raw(b []byte) []byte {
	s := sha256.Sum256(b)
	return s[:]
}

func hubCtxActive() context.Context {
	hubMu.Lock()
	defer hubMu.Unlock()
	if hubCtx == nil {
		return context.Background()
	}
	return hubCtx
}

// sidecarReject 拒绝加载：记录状态面板可见的原因 + 去重审计
func sidecarReject(id, changeKey, reason, dir, file string) {
	if id == "" || id == "hello" {
		id = strings.TrimSuffix(file, ".json")
	}
	hubMu.Lock()
	prev, had := hubRejectedK[id]
	hubRejected[id] = sidecarRejected{Reason: reason, At: nowStamp()}
	hubMu.Unlock()
	if !had || prev != changeKey {
		hubRejectedK[id] = changeKey
		auditLog("SIDECAR_LOAD_REJECTED", "sidecarHub", fmt.Sprintf("模块 %s 拒绝加载：%s", id, reason))
	}
}

// sidecarUnload 停止 supervisor 并移除模块
func sidecarUnload(id string) {
	hubMu.Lock()
	m, ok := hubMods[id]
	if ok {
		delete(hubMods, id)
	}
	hubMu.Unlock()
	if !ok || m.supCancel == nil {
		return
	}
	m.supCancel()
	select {
	case <-m.supDone:
	case <-time.After(sidecarStopGrace + 2*time.Second):
	}
}

func sidecarNewToken() string {
	// 每次拉起重新随机：token 只通过环境变量下发给本模块进程，绝不落盘、不进主 config
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败的确定性回落：时间熵 + 进程指纹（仅用于本轮会话内传输校验）
		seed := fmt.Appendf(nil, "%d-%d", time.Now().UnixNano(), os.Getpid())
		return hex.EncodeToString(sha256Raw(seed))
	}
	return hex.EncodeToString(b)
}
