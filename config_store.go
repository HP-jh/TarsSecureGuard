package main

import "github.com/HP-jh/TarsSecureGuard/internal/state"

// ===================== 配置快照（ADR-0013 A 案） =====================
//
// 现状：cfg 是值变量，79 处原地写入、59 个文件无锁读取。热重载（`cfg = c`）
// 与并发读之间没有同步，Go 里整块 struct 赋值并不是原子的，读方可能读到
// "新 APIKey + 旧 Mode"这种混搭。
//
// 本文件的口径：
//   - cfgStore 是唯一对外发布的快照来源，热路径用 cfgSnapshot() 取一次、全程只读；
//   - publishCfg() 是唯一发布入口，负责在锁内复制 cfg 后发布，之后随便怎么改 cfg
//     都不会污染已发布的快照；
//   - 已经发布的快照不改写（不可变），这样读方可以无锁持有。
//
// 迁移顺序：先立"发布"（本版，零读取点改动）→ 再把运行期写入点改成
// "改完即发布" → 最后把读取点从 cfg 切到 cfgSnapshot()。三步分开跑门禁，
// 任何一步出问题都只回退这一步。

var cfgStore state.Store

// publishCfg 在锁内取 cfg 当前值并发布快照。
// 只做复制，不改 cfg，所以可以在读取路径之外的任何位置调用（含 defer）。
func publishCfg() {
	cfgMu.Lock()
	publishCfgLocked()
	cfgMu.Unlock()
}

// publishCfgLocked 供**已持 cfgMu 写锁**的调用方使用：不自锁，直接复制发布。
// 锁内改配置的路径必须在 Unlock 之前调用它，否则会出现"改了但不生效"。
func publishCfgLocked() {
	c := cfg
	cfgStore.Save(&c)
}

// cfgSnapshot 返回当前配置快照，调用方只读。
// 热路径应每请求取一次并存局部变量，不要在一次请求里反复调用。
func cfgSnapshot() *Config {
	return cfgStore.Load()
}
