package main

import (
	"container/list"
	"crypto/sha256"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

var (
	adaptMu    sync.Mutex
	adaptCache = map[string]*list.Element{}
	adaptLRU   list.List
	adaptHits  int64
	adaptMiss  int64
)

type adaptEntry struct {
	key  string
	body []byte
}

const adaptCacheMax = 128

// adaptKey 适配缓存键：协议 + 模型 + 消息内容哈希
func adaptKey(protocol, model string, msgs []Message) string {
	h := sha256.New()
	h.Write([]byte(protocol))
	h.Write([]byte{0})
	h.Write([]byte(model))
	h.Write([]byte{0})
	for _, m := range msgs {
		h.Write([]byte(m.Role))
		h.Write([]byte{0})
		h.Write([]byte(m.Content))
		h.Write([]byte{0})
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

// adaptCacheGet / adaptCachePut LRU 读写
func adaptCacheGet(key string) ([]byte, bool) {
	adaptMu.Lock()
	defer adaptMu.Unlock()
	if el, ok := adaptCache[key]; ok {
		adaptLRU.MoveToFront(el)
		adaptHits++
		return el.Value.(*adaptEntry).body, true
	}
	adaptMiss++
	return nil, false
}

func adaptCachePut(key string, body []byte) {
	adaptMu.Lock()
	defer adaptMu.Unlock()
	if el, ok := adaptCache[key]; ok {
		el.Value.(*adaptEntry).body = body
		adaptLRU.MoveToFront(el)
		return
	}
	adaptCache[key] = adaptLRU.PushFront(&adaptEntry{key: key, body: body})
	if len(adaptCache) > adaptCacheMax {
		if tail := adaptLRU.Back(); tail != nil {
			k := tail.Value.(*adaptEntry).key
			adaptLRU.Remove(tail)
			delete(adaptCache, k)
		}
	}
}

type respEntry struct {
	value    string
	expireAt time.Time
	el       *list.Element
}

// respShard v3.2.3 性能升级 v2：响应缓存按 key 哈希切 16 片，每片独立 mutex + LRU，
// 高并发下争用面从全局 1 把锁降到 1/16；命中/未命中计数随片存放，cacheStats 聚合。
// 语义变化（有意为之并在此声明）：容量上限按片均分（(max+15)/16），LRU 淘汰在片内进行——
// 极端 key 分布不均时总条数可能略低于全局上限，仍满足「不超过 max」的硬约束。
const respShardCount = 16

type respShard struct {
	mu     sync.Mutex
	cache  map[string]*respEntry
	lru    list.List
	hits   int64
	misses int64
}

var respShards [respShardCount]respShard

func init() {
	for i := range respShards {
		respShards[i].cache = map[string]*respEntry{}
	}
}

// respShardFor key → 分片（FNV-1a 低成本稳定散列；仅取前 8 字节 + 长度，
// 生产 key 为 64 位 hex sha256，前 8 字节已充分均匀，避免长 key 逐字节全扫开销）
func respShardFor(key string) *respShard {
	var h uint32 = 2166136261
	n := len(key)
	if n > 8 {
		n = 8
	}
	for i := 0; i < n; i++ {
		h ^= uint32(key[i])
		h *= 16777619
	}
	h ^= uint32(len(key))
	h *= 16777619
	return &respShards[h%respShardCount]
}

// v32RespCacheEnabled 响应缓存开关（默认开；config v32.responseCache.enabled=false 关）
func v32RespCacheEnabled() bool {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if e := cfg.V32Config.ResponseCache.Enabled; e != nil {
		return *e
	}
	return true
}

func v32RespCacheTTL() time.Duration {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if t := cfg.V32Config.ResponseCache.TTLSec; t > 0 {
		return time.Duration(t) * time.Second
	}
	return 300 * time.Second
}

func v32RespCacheMax() int {
	cfgMu.RLock()
	defer cfgMu.RUnlock()
	if m := cfg.V32Config.ResponseCache.MaxEntries; m > 0 {
		return m
	}
	// v3.2.0：默认 1024 条。注册表已覆盖 24 云端 provider + 8 本地运行时，
	// 256 条在多 provider 并行时工作集轻松超限、LRU 抖动直接吃掉命中率；
	// 单条仅存字符串回复（非原始响应体），1024 条内存占用仍为 MB 级。
	return 1024
}

// respShardMax 单分片容量上限：总量约束 ≤ v32RespCacheMax()
func respShardMax() int {
	return (v32RespCacheMax() + respShardCount - 1) / respShardCount
}

// respCacheKey 响应缓存键：tenant + provider + model + messages 内容哈希。
// tenant 入键 → 跨租户永不命中（即使提示词完全相同）。
func respCacheKey(tenant, provider, model string, msgs []Message) string {
	h := sha256.New()
	h.Write([]byte(tenant))
	h.Write([]byte{0})
	h.Write([]byte(provider))
	h.Write([]byte{0})
	h.Write([]byte(model))
	h.Write([]byte{0})
	for _, m := range msgs {
		h.Write([]byte(m.Role))
		h.Write([]byte{0})
		h.Write([]byte(m.Content))
		h.Write([]byte{0})
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func respCacheGet(key string) (string, bool) {
	sh := respShardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if e, ok := sh.cache[key]; ok {
		if time.Now().Before(e.expireAt) {
			sh.lru.MoveToFront(e.el)
			sh.hits++
			return e.value, true
		}
		// 过期淘汰
		sh.lru.Remove(e.el)
		delete(sh.cache, key)
	}
	sh.misses++
	return "", false
}

func respCachePut(key, value string) {
	sh := respShardFor(key)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	ttl := v32RespCacheTTL()
	if e, ok := sh.cache[key]; ok {
		e.value = value
		e.expireAt = time.Now().Add(ttl)
		sh.lru.MoveToFront(e.el)
		return
	}
	el := sh.lru.PushFront(key)
	sh.cache[key] = &respEntry{value: value, expireAt: time.Now().Add(ttl), el: el}
	if len(sh.cache) > respShardMax() {
		if tail := sh.lru.Back(); tail != nil {
			k := tail.Value.(string)
			if e, ok := sh.cache[k]; ok {
				sh.lru.Remove(e.el)
			}
			delete(sh.cache, k)
		}
	}
}

// v32CacheInvalidate 全量失效（配置热重载时调用；语义与 tier1 缓存失效对齐）
func v32CacheInvalidate(reason string) {
	adaptMu.Lock()
	adaptCache = map[string]*list.Element{}
	adaptLRU.Init()
	adaptMu.Unlock()
	for i := range respShards {
		sh := &respShards[i]
		sh.mu.Lock()
		sh.cache = map[string]*respEntry{}
		sh.lru.Init()
		sh.mu.Unlock()
	}
	logMsg("[V32] 缓存全量失效: " + reason)
}

// cacheStats 缓存指标快照（分片聚合）
func cacheStats() map[string]interface{} {
	adaptMu.Lock()
	adaptTotal := adaptHits + adaptMiss
	adaptRate := 0.0
	if adaptTotal > 0 {
		adaptRate = float64(adaptHits) / float64(adaptTotal) * 100
	}
	adaptEntries := len(adaptCache)
	adaptMu.Unlock()
	var respHits, respMisses, respEntries int64
	for i := range respShards {
		sh := &respShards[i]
		sh.mu.Lock()
		respHits += sh.hits
		respMisses += sh.misses
		respEntries += int64(len(sh.cache))
		sh.mu.Unlock()
	}
	respTotal := respHits + respMisses
	respRate := 0.0
	if respTotal > 0 {
		respRate = float64(respHits) / float64(respTotal) * 100
	}
	return map[string]interface{}{
		"enabled":       v32RespCacheEnabled(),
		"adaptCache":    map[string]interface{}{"entries": adaptEntries, "hits": adaptHits, "misses": adaptMiss, "hitRatePct": round2(adaptRate)},
		"responseCache": map[string]interface{}{"entries": respEntries, "hits": respHits, "misses": respMisses, "hitRatePct": round2(respRate), "ttlSec": int(v32RespCacheTTL().Seconds()), "maxEntries": v32RespCacheMax(), "shards": respShardCount},
	}
}

// handleV32Cache GET /api/admin/v32/cache —— 缓存指标（admin.read）
func handleV32Cache(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	kernel.WriteJSON(w, cacheStats())
}
