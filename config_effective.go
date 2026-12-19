package main

// config_effective.go —— 数值配置"0 = 用默认"的唯一口径。
//
// 存在的理由：v5.5.61 那条攻击用例假红，根因不是限流坏了，而是
// `rateLimit.perIpTotal` 写成 0 时，读的人（脚本、面板、我自己）会把它
// 理解成"零配额"。语义本身没错——代码一直是"0 回落默认 240"——
// 错在没有一处地方把它说出来，也没有一个接口能问到"现在实际是多少"。
//
// 这里做两件事：
//  1. 用一张表把"哪些字段 0 表示默认、默认是多少"变成可读事实；
//  2. 提供 /api/admin/limits/effective，让脚本与面板问网关，而不是猜配置文件。
//
// 新增数值配置时的规矩：凡是"0 表示用默认"的字段，必须登记进
// zeroDefaultCatalog()，否则 TestZeroDefaultCatalogDocumented 不会报错，
// 但下一个读配置的人会重犯同样的错——所以登记是硬要求，写在这里提醒。

import (
	"net/http"
	"sort"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// zeroDefaultEntry 一条"0 = 默认"的登记项。
type zeroDefaultEntry struct {
	Section string // 配置段（json 路径前缀），如 rateLimit
	Field   string // 字段名（json 名）
	Meaning string // 0 的语义
	Default string // 生效默认值（人类可读）
}

// zeroDefaultCatalog 是全仓"0 表示默认"的数值字段清单。
// 顺序无用，测试按 Section+Field 判重。
func zeroDefaultCatalog() []zeroDefaultEntry {
	return []zeroDefaultEntry{
		{"rateLimit", "chatPerMin", "0 表示用默认", "60 次/分"},
		{"rateLimit", "adminPerMin", "0 表示用默认", "120 次/分"},
		{"rateLimit", "modelPerMin", "0 表示用默认", "60 次/分"},
		{"rateLimit", "perIpTotal", "0 表示用默认（不是零配额）", "600 次/分"},
		{"rateLimit", "windowSec", "0 表示用默认", "10 秒滑窗"},
		{"rateLimit", "maxReq", "0 表示用默认", "120 次/窗"},
		{"semanticGuard", "grayIpPerMin", "0 表示用默认", "5 次/分"},
		{"semanticGuard", "cacheTtlMin", "0 表示用默认", "60 分钟"},
		{"tier1", "cacheTtlSeconds", "0 表示用默认（并按 60-3600 夹取）", "300 秒"},
		{"resource", "memLimitMB", "0 表示自动推导", "min(物理内存 10%, 384MB)；eco 档 128MB"},
	}
}

// effectiveLimits 是"此刻真的在用多少"的只读快照。
// 只放会直接影响拦截行为的量，不放展示性配置。
type effectiveLimits struct {
	ChatPerMin  int `json:"chatPerMin"`
	AdminPerMin int `json:"adminPerMin"`
	ModelPerMin int `json:"modelPerMin"`
	PerIPTotal  int `json:"perIpTotal"`
	WindowSec   int `json:"windowSec"`
	MaxReq      int `json:"maxReq"`
}

// currentEffectiveLimits 现读配置并套用默认值。所有回落逻辑都走既有的
// 单点函数（classQuota/perIPTotalQuota 等），不在这里重新实现一遍默认值——
// 那是"两份默认值"的老问题。
func currentEffectiveLimits() effectiveLimits {
	c := v3Config()
	win := c.RateLimit.WindowSec
	if win <= 0 {
		win = 10
	}
	maxReq := c.RateLimit.MaxReq
	if maxReq <= 0 {
		maxReq = 120
	}
	return effectiveLimits{
		ChatPerMin:  classQuota("chat"),
		AdminPerMin: classQuota("admin"),
		ModelPerMin: classQuota("model"),
		PerIPTotal:  perIPTotalQuota(),
		WindowSec:   win,
		MaxReq:      maxReq,
	}
}

// effectiveLimitsDocLines 生成文档表格行，供 docs/configuration.md 与测试共用。
func effectiveLimitsDocLines() []string {
	cat := zeroDefaultCatalog()
	sort.Slice(cat, func(i, j int) bool {
		if cat[i].Section != cat[j].Section {
			return cat[i].Section < cat[j].Section
		}
		return cat[i].Field < cat[j].Field
	})
	out := make([]string, 0, len(cat))
	for _, e := range cat {
		out = append(out, e.Section+"."+e.Field+" | "+e.Meaning+" | "+e.Default)
	}
	return out
}

// handleEffectiveLimits GET /api/admin/limits/effective
//
// 存在的直接原因：攻击回归集要"发够次数才能打穿限流"，以前靠 sed 读
// config.json，读不到就当 0，于是打不穿还怪防护。让网关自己回答
// "现在单 IP 每分钟到底给多少"，测试就不需要猜。
func handleEffectiveLimits(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"limits":           currentEffectiveLimits(),
		"zeroMeansDefault": zeroDefaultCatalog(),
		"note":             "数值字段 0 一律表示用默认，不是零配额；本接口返回的是已套用默认后的生效值",
	})
}
