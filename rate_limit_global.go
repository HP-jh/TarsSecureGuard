package main

import "time"

type rlEntry struct {
	count    int
	winStart time.Time
}

// rateLimitWindowDynamic / rateLimitMaxDynamic 从配置读取全局滑窗参数（热重载生效）
func rateLimitWindowDynamic() time.Duration {
	cfgMu.RLock()
	sec := cfg.V3Config.RateLimit.WindowSec
	cfgMu.RUnlock()
	if sec <= 0 {
		return 10 * time.Second
	}
	return time.Duration(sec) * time.Second
}
func rateLimitMaxDynamic() int {
	cfgMu.RLock()
	m := cfg.V3Config.RateLimit.MaxReq
	cfgMu.RUnlock()
	if m <= 0 {
		return 120
	}
	return m
}
func allowRequest(ip string) bool {
	now := time.Now()
	win := rateLimitWindowDynamic()
	maxReq := rateLimitMaxDynamic()
	rlMu.Lock()
	defer rlMu.Unlock()
	e, ok := rlHits[ip]
	if !ok || now.Sub(e.winStart) >= win {
		rlHits[ip] = &rlEntry{count: 1, winStart: now}
		return true
	}
	e.count++
	if e.count > maxReq {
		return false
	}
	// 定期清理过期条目，防止 map 无限增长
	if len(rlHits) > 1024 {
		for k, v := range rlHits {
			if now.Sub(v.winStart) >= win {
				delete(rlHits, k)
			}
		}
	}
	return true
}
