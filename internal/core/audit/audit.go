package audit

import "time"

// Event 是一次审计事件在"进入落地通道之前"的统一形状。
//
// 设计口径：
//   - Event 只装**原值**，清洗是策略、属于调用方（根包），通道不各自清洗，
//     否则同一条事件在不同通道里的 detail 会不一致；
//   - 各通道从同一次构造里取所需字段，避免像以前那样对同一条 detail
//     重复调用 scrubSecretValues 三遍。
type Event struct {
	// 原值：取证通道（JSONL 哈希链、syslog）用原文，篡改检测必须按落盘原文算。
	Action string
	Actor  string
	Detail string
	// 预清洗文本：给人看/给前端看的通道（文本日志、SSE）用这份，
	// 由调用方算一次，避免同一段 detail 被 scrub 三遍、也避免各通道口径不一。
	SafeAction string
	SafeActor  string
	SafeDetail string
	IP         string
	Time       time.Time
}

// Safe 返回"可直接给人看"的副本（调用方已清洗过的文本由调用方放进 Detail）。
// 这里只做时间兜底，不做任何内容加工——审计不得悄悄改内容。
func (e Event) Safe() Event {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	return e
}

// Sink 是一条审计落地通道（文本文件、内存日志、JSONL 哈希链、syslog、SSE）。
//
// 约定：Emit 必须是"尽力而为"的——单条失败不能影响其它通道，
// 也不能向上抛 panic 把请求打挂。失败要通过 OnError 记下来，不许静默吞掉。
type Sink interface {
	Name() string
	Emit(Event)
}

// SinkFunc 把普通函数适配成 Sink。
type SinkFunc struct {
	N string
	F func(Event)
}

func (s SinkFunc) Name() string { return s.N }

func (s SinkFunc) Emit(e Event) { s.F(e) }

// Fanout 按注册顺序同步分发。
//
// 顺序是有意义的：文本日志先落、内存日志再落、JSONL 链最后落，
// 这样"文件里有、链里没有"的窗口最小，排查时更容易判断断在哪一步。
type Fanout struct {
	sinks   []Sink
	onError func(sink string, recovered any)
}

// NewFanout 构造分发器。onError 可为 nil（此时只隔离 panic 不记录）。
func NewFanout(sinks []Sink, onError func(sink string, recovered any)) *Fanout {
	return &Fanout{sinks: sinks, onError: onError}
}

// Emit 依次投递。nil sink 跳过；单 sink panic 被隔离并回调 onError。
func (f *Fanout) Emit(e Event) {
	if f == nil {
		return
	}
	for _, s := range f.sinks {
		if s == nil {
			continue
		}
		emitOne(s, e, f.onError)
	}
}

func emitOne(s Sink, e Event, onError func(string, any)) {
	defer func() {
		if r := recover(); r != nil && onError != nil {
			onError(s.Name(), r)
		}
	}()
	s.Emit(e)
}

// Names 返回已注册通道名（自检/状态端点用）。
func (f *Fanout) Names() []string {
	if f == nil {
		return nil
	}
	out := make([]string, 0, len(f.sinks))
	for _, s := range f.sinks {
		if s != nil {
			out = append(out, s.Name())
		}
	}
	return out
}
