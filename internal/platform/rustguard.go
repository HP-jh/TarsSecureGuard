package platform

// rustguard.go —— R1/R2 Rust 守卫面 sidecar 的 Go 客户端（先做"影子对拍"，不进阻断路径）。
//
// 传输是 Unix domain socket + 行 JSON，见 guard/tsg-guardd。这里只暴露两个动作：
// waf 判定与 PII 脱敏。调用方必须自己兜底（超时/连不上 → 回退 Go 实现），
// 绝不允许 sidecar 变成单点故障——这是"渐进替换"的前提。
//
// v5.5.77：从根包搬进来。本包只负责"连 sidecar、发一条、读一条"：
//   - **是否启用**由根包读配置决定（这里不认识 cfg）；
//   - **对拍差异记什么审计**也由根包决定（这里不写审计）。
// 适配器拿不到网关的策略，是这次搬迁刻意保住的性质。

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// netConn 是 net.Conn 的别名，便于测试替换。
type netConn = net.Conn

// rustGuard 是一条与 sidecar 的长连接。并发安全。
type rustGuard struct {
	mu   sync.Mutex
	c    netConn
	w    *bufio.Writer
	r    *bufio.Reader
	sock string
}

// rustGuardCall 是协议请求（字段与 Rust 端一致）。
type rustGuardCall struct {
	Op     string `json:"op"`
	Text   string `json:"text,omitempty"`
	Strict bool   `json:"strict,omitempty"`
}

type rustGuardResp struct {
	OK     bool   `json:"ok"`
	Hit    string `json:"hit,omitempty"`
	Masked string `json:"masked,omitempty"`
	Pong   bool   `json:"pong,omitempty"`
	Error  string `json:"error,omitempty"`
}

var (
	rustGuardMu sync.Mutex
	rustGuardC  *rustGuard
)

// RustGuardScan 调 sidecar 做一次 WAF 判定。失败返回 err，调用方回退 Go。
func RustGuardScan(text string, strict bool) (string, error) {
	return rustGuardDo(rustGuardCall{Op: "waf", Text: text, Strict: strict})
}

// RustGuardPII 调 sidecar 做一次 PII 脱敏。
func RustGuardPII(text string) (string, error) {
	r, err := rustGuardDo(rustGuardCall{Op: "pii", Text: text})
	if err != nil {
		return "", err
	}
	var out rustGuardResp
	if err := json.Unmarshal([]byte(r), &out); err != nil {
		return "", err
	}
	if !out.OK {
		return "", fmt.Errorf("guardd: %w", errors.New(out.Error))
	}
	return out.Masked, nil
}

func rustGuardDo(call rustGuardCall) (string, error) {
	rustGuardMu.Lock()
	g := rustGuardC
	rustGuardMu.Unlock()
	if g == nil {
		var err error
		g, err = dialRustGuard()
		if err != nil {
			return "", err
		}
		rustGuardMu.Lock()
		rustGuardC = g
		rustGuardMu.Unlock()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// 每次请求重新计超时：连接建立时设置的 deadline 会过期，
	// 长请求（100KB 文本）第一次超时后整条连接就废了。
	_ = g.c.SetDeadline(time.Now().Add(RustGuardTimeout))
	b, _ := json.Marshal(call)
	if _, err := g.w.Write(append(b, '\n')); err != nil {
		resetRustGuard(g)
		return "", err
	}
	if err := g.w.Flush(); err != nil {
		resetRustGuard(g)
		return "", err
	}
	line, err := g.r.ReadString('\n')
	if err != nil {
		resetRustGuard(g)
		return "", err
	}
	var resp rustGuardResp
	if err := json.Unmarshal([]byte(line), &resp); err != nil {
		return "", err
	}
	if !resp.OK {
		return "", fmt.Errorf("guardd: %w", errors.New(resp.Error))
	}
	return resp.Hit, nil
}

func resetRustGuard(g *rustGuard) {
	_ = g.c.Close()
	rustGuardMu.Lock()
	if rustGuardC == g {
		rustGuardC = nil
	}
	rustGuardMu.Unlock()
}

// RustGuardMinBytes 只有超过这个长度才值得送 sidecar：短文本 UDS 往返比本地扫描还贵。
const RustGuardMinBytes = 4096

// RustGuardTimeout 单次判定上限：超过就走 Go（sidecar 不能拖慢请求）。
const RustGuardTimeout = 150 * time.Millisecond
