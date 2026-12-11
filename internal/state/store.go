package state

import "sync/atomic"

// Store 是配置快照的原子载体。
//
// 设计口径（ADR-0013 A 案）：
//   - 快照一经 Save 发布即为**不可变**。Save 存的是副本，之后再改源结构体
//     不会影响已发布的快照。
//   - Load 返回的指针由调用方共享只读，不要写它。这样热路径（WAF、审计、路由）
//     可以每请求取一次快照，全程无锁，也不会读到"改了一半"的配置。
//   - 这不是为了性能而做的优化，而是修正现状：根包里 `cfg` 是全项目共用的值变量，
//     79 处原地写入、59 个文件无锁读取，热重载那一刻并发读会看到撕裂状态。
type Store struct {
	p atomic.Pointer[Config]
}

// Save 复制并发布一份新快照。传 nil 视为无操作（保持上一份）。
func (s *Store) Save(c *Config) {
	if c == nil {
		return
	}
	cp := *c
	s.p.Store(&cp)
}

// Load 返回当前快照。从未发布过时返回零值配置（非 nil），
// 保证调用方不需要在每个读取点写 nil 判断。
func (s *Store) Load() *Config {
	if p := s.p.Load(); p != nil {
		return p
	}
	return &Config{}
}

// Published 报告是否已经发布过快照（排查"读到的全是零值"时用）。
func (s *Store) Published() bool { return s.p.Load() != nil }
