// collector.go —— C2 优化项：主机采集与请求路径解耦。
//
// 背景：shell 命令（sys.info / net.ports 等）走的是 60s TTL 缓存（shell/cache.go），
// 那只解耦了 shell 这条路。本组件提供的是包级采集器：后台固定间隔轮询，
// 结果进内存快照，任何上层（网关状态页、Tauri 客户端、诊断 CLI）都可以
// 直接读快照，不再在请求热路径上现场跑 tasklist/netstat。
//
// 用法：
//
//	col := platform.NewCollector(30 * time.Second)
//	col.Start()
//	defer col.Stop()
//	snap := col.Snapshot() // 永远立即返回，不阻塞
package platform

import (
	"context"
	"sync"
	"time"
)

// Snapshot 是一次完整采集的内存快照。Errors 记录每个能力采集失败的原因
// （C1 哨兵错误的字符串化），调用方据此区分"没采到"和"确实是空"。
type Snapshot struct {
	Info        SystemInfo        `json:"info"`
	Services    []ServiceState    `json:"services,omitempty"`
	Procs       []ProcInfo        `json:"procs,omitempty"`
	Ports       []PortInfo        `json:"ports,omitempty"`
	Firewall    FirewallState     `json:"firewall"`
	Events      []EventRecord     `json:"events,omitempty"`
	Hardening   *HardeningReport  `json:"hardening,omitempty"`
	Errors      map[string]string `json:"errors,omitempty"`
	CollectedAt time.Time         `json:"collectedAt"`
	DurationMs  int64             `json:"durationMs"`
}

// Collector 是固定间隔的后台采集器。零依赖：一个 goroutine + 一个互斥锁。
type Collector struct {
	interval  time.Duration
	maxProcs  int
	maxEvents int

	mu      sync.RWMutex
	snap    Snapshot
	cancel  context.CancelFunc
	running bool
}

// NewCollector 创建采集器；interval<=0 取默认 30s。
func NewCollector(interval time.Duration) *Collector {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	return &Collector{interval: interval, maxProcs: 200, maxEvents: 50}
}

// Start 启动后台轮询。重复调用是安全的（幂等）。
func (c *Collector) Start() {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	c.running = true
	c.mu.Unlock()
	go c.loop(ctx)
}

// Stop 停止后台轮询。
func (c *Collector) Stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cancel != nil {
		c.cancel()
	}
	c.running = false
}

// Snapshot 返回最近一次采集结果的副本。从未成功采集时 CollectedAt 为零值，
// 调用方据此判断快照新鲜度。
func (c *Collector) Snapshot() Snapshot {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s := c.snap
	if s.Errors != nil {
		e := make(map[string]string, len(s.Errors))
		for k, v := range s.Errors {
			e[k] = v
		}
		s.Errors = e
	}
	return s
}

func (c *Collector) loop(ctx context.Context) {
	c.RefreshOnce(ctx)
	t := time.NewTicker(c.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			c.RefreshOnce(ctx)
		}
	}
}

// RefreshOnce 立即执行一轮采集（也暴露给想要"手动刷新"的调用方）。
func (c *Collector) RefreshOnce(ctx context.Context) {
	start := time.Now()
	p := Current()
	snap := Snapshot{CollectedAt: time.Now(), Errors: map[string]string{}}

	if info, err := p.SystemInfo(ctx); err != nil {
		snap.Errors["systemInfo"] = err.Error()
	} else {
		snap.Info = info
	}
	if svcs, err := p.Services(ctx); err != nil {
		snap.Errors["services"] = err.Error()
	} else {
		snap.Services = svcs
	}
	if procs, err := p.Processes(ctx, c.maxProcs); err != nil {
		snap.Errors["processes"] = err.Error()
	} else {
		snap.Procs = procs
	}
	if ports, err := p.ListeningPorts(ctx); err != nil {
		snap.Errors["ports"] = err.Error()
	} else {
		snap.Ports = ports
	}
	if fw, err := p.Firewall(ctx); err != nil {
		snap.Errors["firewall"] = err.Error()
	} else {
		snap.Firewall = fw
	}
	if ev, err := p.SecurityEvents(ctx, c.maxEvents); err != nil {
		snap.Errors["securityEvents"] = err.Error()
	} else {
		snap.Events = ev
	}
	if h, ok := p.(HardeningProber); ok {
		if hr, err := h.Hardening(ctx); err != nil {
			snap.Errors["hardening"] = err.Error()
		} else {
			snap.Hardening = &hr
		}
	}
	// Errors 为空时置 nil，序列化省一个空对象
	if len(snap.Errors) == 0 {
		snap.Errors = nil
	}
	snap.DurationMs = time.Since(start).Milliseconds()

	c.mu.Lock()
	c.snap = snap
	c.mu.Unlock()
}
