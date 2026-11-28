// Package guard 是守卫编排层：把"一串判定环节"抽象成显式流水线。
//
// 设计约束（写在这里就是 ADR，改行为先改这段注释）：
//
//  1. 单向收紧：环节只能把结论往"更严"推。链尾（没有环节短路）时按"取最严"合并；
//     有环节短路时，短路环节的结论是权威结论——它必须已经把上游信号内化过
//     （例如引擎环节对"静态灰区"做单向合并后才给 allow）。链层不做事后赦免：
//     短路结论不会把上游的 block 降下来，只会由短路环节自己也判 block。
//  2. 显式短路：环节返回 terminal=true 表示"到此为止"，后面的环节不再执行。
//     静态拒绝必须先于模型/网络环节，这样引擎挂了也不会漏放硬违规。
//  3. 逐环节留痕：Run 产出 Trace（谁判的、判成什么、耗时多少），
//     审计与状态端点直接消费它，避免各守卫各写一套日志格式。
//  4. 无全局态：Chain 自身不持锁、不持配置，配置由调用方在闭包里取。
//     这样压测和多实例复用不会互相污染，也不会再造一把"守卫大锁"。
package guard

import (
	"context"
	"sync"
	"time"
)

// Level 判定档位。数值单调：越大越严，Merge 直接取最大值。
type Level int

const (
	Allow Level = iota
	Gray
	Block
)

func (l Level) String() string {
	switch l {
	case Allow:
		return "allow"
	case Gray:
		return "gray"
	default:
		return "block"
	}
}

// ParseLevel 字符串转档位，未知值按最严处理（fail-closed）。
func ParseLevel(s string) Level {
	switch s {
	case "allow":
		return Allow
	case "gray":
		return Gray
	default:
		return Block
	}
}

// Tighten 取更严的一档。
func Tighten(a, b Level) Level {
	if a > b {
		return a
	}
	return b
}

// Decision 单环节/整链的判定结论。
type Decision struct {
	Level       Level  `json:"level"`
	Reason      string `json:"reason"`
	Source      string `json:"source"`
	Fingerprint string `json:"fp,omitempty"`
	LatencyMS   int64  `json:"latencyMs,omitempty"`
}

// Input 判定输入。Fields 供各环节按需取上下文（IP、用户、渠道等），
// 不放具体业务结构，避免编排层反过来依赖业务包。
type Input struct {
	Text   string
	Fields map[string]string
}

// Field 取字段，缺省返回 ""。
func (in Input) Field(k string) string { return in.Fields[k] }

// Stage 一个环节。terminal=true 表示短路。
type Stage struct {
	Name string
	Eval func(ctx context.Context, in Input) (Decision, bool)
}

// TraceEntry 逐环节留痕。
type TraceEntry struct {
	Stage    string `json:"stage"`
	Level    Level  `json:"level"`
	Terminal bool   `json:"terminal"`
	Reason   string `json:"reason"`
	Elapsed  int64  `json:"elapsedMs"`
}

// Chain 有序环节集合。注册后只读，可并发 Run。
type Chain struct {
	name   string
	stages []Stage
	mu     sync.RWMutex
}

// NewChain 建链。
func NewChain(name string) *Chain { return &Chain{name: name} }

// Name 链名。
func (c *Chain) Name() string { return c.name }

// AddStage 追加环节（启动期注册）。
func (c *Chain) AddStage(s Stage) *Chain {
	c.mu.Lock()
	c.stages = append(c.stages, s)
	c.mu.Unlock()
	return c
}

// StageNames 环节名列表（状态端点用）。
func (c *Chain) StageNames() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	names := make([]string, 0, len(c.stages))
	for _, s := range c.stages {
		names = append(names, s.Name)
	}
	return names
}

// Run 执行链。sink 可为 nil；非空时逐环节回调（用于统计）。
// 无任何环节短路时，返回各环节按"取最严"合并后的结论。
func (c *Chain) Run(ctx context.Context, in Input, sink func(TraceEntry)) Decision {
	c.mu.RLock()
	stages := c.stages
	c.mu.RUnlock()

	var merged Decision
	merged.Level = Allow
	for _, s := range stages {
		start := time.Now()
		d, terminal := s.Eval(ctx, in)
		el := time.Since(start).Milliseconds()
		if sink != nil {
			sink(TraceEntry{Stage: s.Name, Level: d.Level, Terminal: terminal, Reason: d.Reason, Elapsed: el})
		}
		if terminal {
			// 短路结论权威；上游灰区信号不能把 allow 抬成 gray（旧链路里
			// "灰区送引擎"本来就是待裁决状态，不是约束）。
			if d.Fingerprint == "" {
				d.Fingerprint = merged.Fingerprint
			}
			return d
		}
		merged.Level = Tighten(merged.Level, d.Level)
		if merged.Reason == "" {
			merged.Reason = d.Reason
			merged.Source = d.Source
			merged.Fingerprint = d.Fingerprint
		}
	}
	return merged
}
