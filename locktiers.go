package main

// locktiers.go —— 状态锁分档（#29）。
//
// 背景：根包里锁是按"谁先想到谁加"长出来的，cfgMu 一度是万能大锁：
// 配置读写、V3 快照、语义缓存、模块状态、worker、server 实例全挤在几条互不相干的
// 锁里，谁锁谁靠纪律。F 批次要加组网状态（节点表、能力卡、采样窗口），照旧做法
// 只会再加一把锁，然后锁序变成八条规矩。
//
// 分档规则（改代码先看这张表）：
//
//	TierConfig   配置态：磁盘上那份配置的权威副本。持有者负责"改配置"，不允许做 IO/网络。
//	TierSnapshot 派生态：从配置算出来的只读快照（v3cfg、语义判定配置）。
//	             只能由"已持 TierConfig"的线程重建，避免快照比权威新。
//	TierRuntime  运行态：模块启停、worker、server 实例、白名单基线、能力令牌。
//	             与配置互不依赖，短持有，绝不在其中做网络调用。
//	TierNetwork  网络态：防火墙驱动、sidecar 通道、组网邻居表。
//	             可能阻塞（内核/远端），必须在最外层且绝不在其内取上面任何一档。
//
// 加锁顺序只有一句话：TierConfig → TierSnapshot（重建时）→ TierRuntime → TierNetwork。
// 反向取锁即死锁风险，代码评审按这张表看，不按个人记忆看。
//
// 本文件提供两件东西：
//  1. 权威登记表 lockRegistry：每把锁属于哪一档、谁在用、为什么。状态端点可导出，
//     新增锁必须登记（未登记锁 = 读代码的人下一次踩雷）。
//  2. 组合助手 withConfigSnapshot / withConfigWrite：需要同时改"权威配置 + 派生快照"
//     的场景统一走这里，按档位顺序取放，不再各自手写两把锁的先后。

import (
	"sync"
)

type lockTier int

const (
	tierConfig lockTier = iota
	tierSnapshot
	tierRuntime
	tierNetwork
)

func (t lockTier) String() string {
	switch t {
	case tierConfig:
		return "config"
	case tierSnapshot:
		return "snapshot"
	case tierRuntime:
		return "runtime"
	default:
		return "network"
	}
}

type lockEntry struct {
	Name  string
	Tier  lockTier
	Holds string // 保护的数据
	Rule  string // 使用纪律
}

// lockRegistry 是锁的权威登记表。新增共享状态必须在此登记档位。
var lockRegistry = []lockEntry{
	{"cfgMu", tierConfig, "cfg（磁盘配置权威副本）", "不在锁内做 IO/网络；改完必须同步派生快照"},
	{"v3cfgMu", tierSnapshot, "v3cfg（V3 配置只读快照）", "只由持 cfgMu 的线程重建；读者只读不写"},
	{"sgMu", tierSnapshot, "sgStats/sgCache/sgGrayIP（语义守卫运行统计与缓存）", "只做内存计数，锁内禁止调用引擎"},
	{"modMu", tierRuntime, "modStates（模块启停状态）", "短持有；启停动作在锁外执行"},
	{"workersMu", tierRuntime, "moduleWorkers（模块后台协程句柄）", "只操作句柄表，不 join 协程"},
	{"srvMu", tierRuntime, "srvInst（当前 HTTP server 实例）", "读指针为主；关闭流程在锁外做"},
	{"wlMu", tierRuntime, "wlBaseline（白名单基线）", "落盘在锁外，锁内只切内存快照"},
	{"capMu", tierRuntime, "能力令牌签发/校验状态", "锁内只做校验，不做审计 IO"},
	// secValMu 已随 E2 迁入 internal/secret（键名/脱敏值缓存），不再在根包登记。
}

// lockTable 导出登记表（状态端点/诊断用）。
func lockTable() []map[string]string {
	out := make([]map[string]string, 0, len(lockRegistry))
	for _, e := range lockRegistry {
		out = append(out, map[string]string{
			"lock":  e.Name,
			"tier":  e.Tier.String(),
			"holds": e.Holds,
			"rule":  e.Rule,
		})
	}
	return out
}

// ── 组合助手 ──────────────────────────────────────────────────────────────

// withConfigSnapshot 在"配置态 + 派生态"两把锁内执行 fn，顺序固定 config→snapshot。
// 用于需要同步"权威配置"和"V3 快照"的写入路径（白名单回退、快照重建）。
func withConfigSnapshot(fn func()) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	v3cfgMu.Lock()
	defer v3cfgMu.Unlock()
	fn()
}

// withConfigWrite 只持配置态锁执行 fn（纯改配置、不碰快照）。
func withConfigWrite(fn func()) {
	cfgMu.Lock()
	defer cfgMu.Unlock()
	fn()
}

// snapshotReader 持派生态读锁取值。
func snapshotReader[T any](mu *sync.RWMutex, get func() T) T {
	mu.RLock()
	defer mu.RUnlock()
	return get()
}
