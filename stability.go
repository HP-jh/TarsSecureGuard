package main

// ===================== v3.9.0 交互层稳定性与快捷性 =====================
//
// 目标：在现有 v3.x 模块间通信路径上增强稳定性，不重构整个架构。
//
// 措施：
//   1. 错误边界 — 各模块 panic 捕获，防止单点崩溃拖垮全局
//   2. 超时与重试 — 外调/内调统一超时 + 指数退避重试
//   3. 降级策略 — 依赖故障时回退到本地/默认/缓存
//   4. 链路追踪 — 请求级 trace_id 透传，各模块打点
//   5. 批量请求合并 — 短时间窗口内同类请求合并为批量调用
//   6. 缓存复用 — 热点路径结果缓存（TTL + LRU）
//   7. 热点路径常量化 — 高频配置项预计算为常量
//   8. 慢操作采样 — 超过阈值的操作自动记录详细日志

import (
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// ===================== 1. 错误边界 =====================

// SafeCall 带 panic 恢复的通用包装
type SafeCallResult struct {
	Result   interface{}
	Err      error
	Panic    interface{}
	Duration time.Duration
}

func SafeCall(name string, fn func() interface{}) SafeCallResult {
	start := time.Now()
	var result interface{}
	var err error
	var panicVal interface{}

	func() {
		defer func() {
			if r := recover(); r != nil {
				panicVal = r
				err = fmt.Errorf("panic in %s: %v", name, r)
				auditLog("PANIC_RECOVER", "-", fmt.Sprintf("%s: %v", name, r))
			}
		}()
		result = fn()
	}()

	return SafeCallResult{
		Result:   result,
		Err:      err,
		Panic:    panicVal,
		Duration: time.Since(start),
	}
}

// ModuleBoundary HTTP Handler 级别的错误边界
func ModuleBoundary(name string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				auditLog("BOUNDARY_PANIC", kernel.ClientIP(r), fmt.Sprintf("%s: %v", name, rec))
				kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{
					"error": "internal error",
					"hint":  "module boundary recovered",
				})
			}
		}()
		next(w, r)
	}
}

// ===================== 2. 超时与重试 =====================

// ===================== 3. 降级策略 =====================

// FallbackChain 降级链：主逻辑 -> 备选1 -> 备选2 -> 默认值
type FallbackChain struct {
	Name     string
	Primary  func() (interface{}, error)
	Fallback []func() (interface{}, error)
	Default  interface{}
}

func (f *FallbackChain) Execute() (interface{}, error) {
	if f.Primary != nil {
		res, err := f.Primary()
		if err == nil {
			return res, nil
		}
		auditLog("FALLBACK", "-", fmt.Sprintf("%s primary failed: %v", f.Name, err))
	}
	for i, fn := range f.Fallback {
		res, err := fn()
		if err == nil {
			auditLog("FALLBACK", "-", fmt.Sprintf("%s fallback-%d ok", f.Name, i))
			return res, nil
		}
		auditLog("FALLBACK", "-", fmt.Sprintf("%s fallback-%d failed: %v", f.Name, i, err))
	}
	if f.Default != nil {
		auditLog("FALLBACK", "-", fmt.Sprintf("%s using default", f.Name))
		return f.Default, nil
	}
	return nil, fmt.Errorf("%s: all fallbacks exhausted", f.Name)
}

// ===================== 6. 缓存复用 =====================

// SimpleCache 带 TTL 的简单缓存（LRU 简化版：最大条目数限制 + 定时清理）
type SimpleCache struct {
	mu       sync.RWMutex
	items    map[string]*cacheItem
	maxItems int
	ttl      time.Duration
}

type cacheItem struct {
	value       interface{}
	expiresAt   time.Time
	accessCount int64
}

func NewSimpleCache(maxItems int, ttl time.Duration) *SimpleCache {
	sc := &SimpleCache{
		items:    make(map[string]*cacheItem),
		maxItems: maxItems,
		ttl:      ttl,
	}
	go sc.cleanupLoop()
	return sc
}

func (c *SimpleCache) Get(key string) (interface{}, bool) {
	c.mu.RLock()
	item, ok := c.items[key]
	c.mu.RUnlock()
	if !ok || time.Now().After(item.expiresAt) {
		return nil, false
	}
	atomic.AddInt64(&item.accessCount, 1)
	return item.value, true
}

func (c *SimpleCache) Set(key string, value interface{}) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if len(c.items) >= c.maxItems {
		// 简化淘汰：随机删一个
		for k := range c.items {
			delete(c.items, k)
			break
		}
	}
	c.items[key] = &cacheItem{
		value:     value,
		expiresAt: time.Now().Add(c.ttl),
	}
}

func (c *SimpleCache) cleanupLoop() {
	ticker := time.NewTicker(c.ttl)
	defer ticker.Stop()
	for range ticker.C {
		c.mu.Lock()
		now := time.Now()
		for k, v := range c.items {
			if now.After(v.expiresAt) {
				delete(c.items, k)
			}
		}
		c.mu.Unlock()
	}
}

// 全局热点缓存实例
var hotPathCache *SimpleCache

// ===================== 7. 热点路径常量化 =====================

// HotConstants 预计算的热点常量（启动时从 config 计算一次，运行期只读）
type HotConstants struct {
	APIKeyHash   string
	WAFEnabled   bool
	AuditEnabled bool
}

var hotConst HotConstants
var hotConstOnce sync.Once

func RefreshHotConstants() {
	cfgMu.RLock()
	defer cfgMu.RUnlock()

	hotConst = HotConstants{
		APIKeyHash:   hashContent(cfg.Security.APIKey),
		WAFEnabled:   cfg.Security.WAFEnabled,
		AuditEnabled: cfg.Security.AuditLogEnabled,
	}
}

// ===================== 8. 慢操作采样 =====================

// SlowOpSampler 慢操作采样器
type SlowOpSampler struct {
	threshold time.Duration
}

func NewSlowOpSampler(threshold time.Duration) *SlowOpSampler {
	return &SlowOpSampler{threshold: threshold}
}

func (s *SlowOpSampler) Observe(name string, start time.Time, detail string) {
	d := time.Since(start)
	if d > s.threshold {
		auditLog("SLOW_OP", "-", fmt.Sprintf("%s took %s | %s", name, d, detail))
	}
}

var slowSampler *SlowOpSampler

func initStability() {
	hotPathCache = NewSimpleCache(1000, 5*time.Minute)
	slowSampler = NewSlowOpSampler(500 * time.Millisecond)
	hotConstOnce.Do(RefreshHotConstants)
}
