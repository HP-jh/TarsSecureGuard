package main

// 三层配额引擎与落盘（原 tenant.go 第 3 块，纯移动）。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ===================== 配额引擎（[MT_QUOTA_HARD]） =====================

type quotaKey struct {
	Day    string
	Tenant string
	Scope  string // "tenant" | "user:<name>" | "group:<id>"
}

var (
	quotaMu   sync.Mutex
	quotaUsed = map[quotaKey]int64{}
)

func quotaStatePath() string {
	return filepath.Join(appDir(), "data", "quota-usage.json")
}

// estimateTokens token 估算口径（文档化：字符数/4，与主流分词近似）
func estimateTokens(text string) int64 {
	return int64(len([]rune(text)) / 4)
}

// quotaCheck 检查 (tenant, user, groups) 三层配额；返回 (ok, reason)
func quotaCheck(tenant, user string, groups []string) (bool, string) {
	tc := tenantsConfig()
	t := tenantByID(tc, tenant)
	if t == nil || t.Quota.TokensPerDay == 0 {
		return true, "" // 未配置租户或 0=不限（存量单机行为不变）
	}
	day := time.Now().Format("2006-01-02")
	quotaMu.Lock()
	defer quotaMu.Unlock()
	if t.Quota.TokensPerDay > 0 && quotaUsed[quotaKey{day, tenant, "tenant"}] >= int64(t.Quota.TokensPerDay) {
		return false, fmt.Sprintf("租户 %s 日配额已用尽（%d tokens/日）", tenant, t.Quota.TokensPerDay)
	}
	if t.Quota.TokensPerUserPerDay > 0 && user != "" &&
		quotaUsed[quotaKey{day, tenant, "user:" + user}] >= int64(t.Quota.TokensPerUserPerDay) {
		return false, fmt.Sprintf("用户 %s 日配额已用尽（%d tokens/日）", user, t.Quota.TokensPerUserPerDay)
	}
	if t.Quota.TokensPerGroupPerDay > 0 {
		for _, g := range groups {
			if quotaUsed[quotaKey{day, tenant, "group:" + g}] >= int64(t.Quota.TokensPerGroupPerDay) {
				return false, fmt.Sprintf("组 %s 日配额已用尽（%d tokens/日）", g, t.Quota.TokensPerGroupPerDay)
			}
		}
	}
	return true, ""
}

// quotaRecord 记录 token 消耗。内存计数同步生效，落盘由 quotaFlushLoop 合并
// （v5.5.84：此前每个聊天请求都在请求路径上同步整文件重写，且写坏文件会让
// 次日配额归零——既是 IO 放大，也是 fail-open）。
func quotaRecord(tenant, user string, groups []string, tokens int64) {
	if tokens <= 0 {
		return
	}
	tc := tenantsConfig()
	t := tenantByID(tc, tenant)
	if t == nil || t.Quota.TokensPerDay == 0 {
		return
	}
	day := time.Now().Format("2006-01-02")
	quotaMu.Lock()
	quotaUsed[quotaKey{day, tenant, "tenant"}] += tokens
	if user != "" {
		quotaUsed[quotaKey{day, tenant, "user:" + user}] += tokens
	}
	for _, g := range groups {
		quotaUsed[quotaKey{day, tenant, "group:" + g}] += tokens
	}
	// 日切清理：仅保留当日
	for k := range quotaUsed {
		if k.Day != day {
			delete(quotaUsed, k)
		}
	}
	quotaMu.Unlock()
	quotaDirty.Store(true)
	quotaFlushOnce.Do(func() { go quotaFlushLoop() })
}

// 配额落盘：内存是权威值，磁盘是"重启后恢复"的近似值。
// 合并写最多丢掉 1 秒的估算用量（estimateTokens 本身就是近似口径）。
var (
	quotaDirty     atomic.Bool
	quotaFlushOnce sync.Once
	quotaPersistMu sync.Mutex
)

func quotaFlushLoop() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for range t.C {
		if quotaDirty.Swap(false) {
			quotaPersist()
		}
	}
}

// quotaPersist 原子落盘：同目录临时文件 + rename，避免写一半留下坏 JSON。
// 失败只记日志——配额是限流辅助，不允许因为磁盘问题把聊天请求拖死。
func quotaPersist() {
	// 后台 loop 与退出收尾可能并发触发；统一串行化，避免两边同时写同一个 .tmp。
	quotaPersistMu.Lock()
	defer quotaPersistMu.Unlock()
	quotaMu.Lock()
	day := time.Now().Format("2006-01-02")
	out := map[string]int64{}
	for k, v := range quotaUsed {
		if k.Day == day {
			out[k.Tenant+"|"+k.Scope] = v
		}
	}
	quotaMu.Unlock()
	b, err := json.Marshal(map[string]interface{}{"day": day, "usage": out})
	if err != nil {
		logMsg("[QUOTA] 配额快照序列化失败: " + err.Error())
		return
	}
	path := quotaStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		logMsg("[QUOTA] 配额目录创建失败: " + err.Error())
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		logMsg("[QUOTA] 配额临时文件写入失败: " + err.Error())
		return
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		logMsg("[QUOTA] 配额文件替换失败: " + err.Error())
	}
}

// quotaLoad 启动时恢复当日配额计数
func quotaLoad() {
	b, err := os.ReadFile(quotaStatePath())
	if err != nil {
		if !os.IsNotExist(err) {
			logMsg("[QUOTA] 配额状态读取失败（本次从 0 计）: " + err.Error())
		}
		return
	}
	var m struct {
		Day   string           `json:"day"`
		Usage map[string]int64 `json:"usage"`
	}
	if err := json.Unmarshal(b, &m); err != nil {
		// 解析失败意味着上次落盘坏了（v5.5.84 起写入已改原子替换）。
		// 这里保持"从 0 计"，但必须留痕，不能静默把配额洗白。
		logMsg("[QUOTA] 配额状态解析失败（本次从 0 计）: " + err.Error())
		return
	}
	if m.Day != time.Now().Format("2006-01-02") {
		return // 隔日作废
	}
	quotaMu.Lock()
	defer quotaMu.Unlock()
	for k, v := range m.Usage {
		parts := strings.SplitN(k, "|", 2)
		if len(parts) != 2 {
			continue
		}
		quotaUsed[quotaKey{Day: m.Day, Tenant: parts[0], Scope: parts[1]}] = v
	}
}
