package shell

import (
	"sync"
	"time"
)

// hostCache 把较慢的主机采集（PowerShell 冷启动 200–400ms、journalctl 扫描
// 数百毫秒）与调用解耦：同一类采集在 ttl 内复用快照。
// 这落实了优化报告 C2——慢采集绝不进请求热路径，也绝不重复执行。
type hostCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	sys   hostEntry
	ports hostEntry
	procs map[int]hostEntry
	svcs  hostEntry
	fw    hostEntry
}

type hostEntry struct {
	val interface{}
	err error
	at  time.Time
}

func newHostCache() hostCache {
	return hostCache{ttl: 60 * time.Second, procs: map[int]hostEntry{}}
}

func (h *hostCache) get(kind string, limit int, fn func() (interface{}, error)) (interface{}, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	var e *hostEntry
	switch kind {
	case "procs":
		e0, ok := h.procs[limit]
		if !ok {
			e0 = hostEntry{}
			h.procs[limit] = e0
		}
		e = &e0
	default:
		switch kind {
		case "sys":
			e = &h.sys
		case "ports":
			e = &h.ports
		case "svcs":
			e = &h.svcs
		case "fw":
			e = &h.fw
		}
	}
	if e != nil && time.Since(e.at) < h.ttl {
		return e.val, e.err
	}
	v, err := fn()
	// 失败结果缓存更短，便于权限修复后快速恢复（10 秒）
	e.val, e.err, e.at = v, err, time.Now()
	if err != nil {
		e.at = time.Now().Add(-h.ttl + 10*time.Second)
	}
	return e.val, e.err
}

func (sh *Shell) cachedSys() (interface{}, error) {
	return sh.cache.get("sys", 0, func() (interface{}, error) { return sh.host.SysInfo(nil) })
}
func (sh *Shell) cachedPorts() (interface{}, error) {
	return sh.cache.get("ports", 0, func() (interface{}, error) { return sh.host.Ports(nil) })
}
func (sh *Shell) cachedProcs(limit int) (interface{}, error) {
	return sh.cache.get("procs", limit, func() (interface{}, error) { return sh.host.Processes(nil, limit) })
}
func (sh *Shell) cachedServices() (interface{}, error) {
	return sh.cache.get("svcs", 0, func() (interface{}, error) { return sh.host.Services(nil) })
}
func (sh *Shell) cachedFirewall() (interface{}, error) {
	return sh.cache.get("fw", 0, func() (interface{}, error) { return sh.host.Firewall(nil) })
}
