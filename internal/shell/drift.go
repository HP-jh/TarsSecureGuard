package shell

// drift.go —— v5.5 L3-4：行为漂移检测（ASI10 的落点）。
//
// 要回答的问题：一个被劫持的 agent，和一个正常扩容/正常干活的 agent，
// 在审计里长得几乎一样。区别只有一个——行为分布变了。
//
// 两个可测的信号，都只看本地计数，不做任何推理：
//  1. 首次使用：某个调用方第一次调某条「写/特权级」命令（正常流程通常有渐进过程）；
//  2. 高频突发：同一调用方在 5 分钟内把「特权级」命令调到 3 次及以上。
//
// 只告警不阻断：这两个信号都可能合法（运维批量操作、首次纳管），
// 阻断会误伤。处理方式是进审计 + 面板告警，让人判断。
//
// 边界：只盯 TrustPrivileged（管理面/系统级），不盯只读与普通写。
// 只读命令高频是常态（巡检），拿来做漂移检测只会噪音。

import (
	"sync"
	"time"
)

const (
	driftWindow      = 5 * time.Minute
	driftBurstLimit  = 3 // 窗口内特权命令次数阈值
	driftMaxCallers  = 4096
	driftMaxCmdsEach = 64
)

// DriftEvent 一次漂移告警。Kind：first-use | burst。
type DriftEvent struct {
	Kind    string
	Caller  string
	Role    string
	IP      string
	Command string
	Trust   Trust
	Count   int
}

type driftState struct {
	seen map[string]struct{}
	hits []time.Time
	last time.Time // 上次 burst 告警时间，防止刷屏
}

var (
	driftMu    sync.Mutex
	driftByKey = map[string]*driftState{} // key = caller + "\x00" + ip
	driftHook  func(DriftEvent)
)

// SetDriftHook 注册漂移告警回调（网关侧接审计）。nil 即关闭。
func (sh *Shell) SetDriftHook(fn func(DriftEvent)) {
	driftMu.Lock()
	driftHook = fn
	driftMu.Unlock()
}

// NoteDrift 记录一次已放行的命令执行，必要时触发告警。
// 只处理特权级；其余直接返回。
func NoteDrift(c Caller, cmd string, trust Trust) {
	if trust < TrustPrivileged {
		return
	}
	key := c.Name + "\x00" + c.IP
	now := time.Now()

	driftMu.Lock()
	st, ok := driftByKey[key]
	if !ok {
		if len(driftByKey) >= driftMaxCallers {
			driftMu.Unlock()
			return // 表满：静默丢弃统计，不影响执行
		}
		st = &driftState{seen: map[string]struct{}{}}
		driftByKey[key] = st
	}
	var events []DriftEvent
	if _, used := st.seen[cmd]; !used {
		if len(st.seen) < driftMaxCmdsEach {
			st.seen[cmd] = struct{}{}
		}
		events = append(events, DriftEvent{
			Kind: "first-use", Caller: c.Name, Role: c.Role, IP: c.IP,
			Command: cmd, Trust: trust, Count: 1,
		})
	}
	// 窗口内计数（顺带清理过期）
	cut := now.Add(-driftWindow)
	kept := st.hits[:0]
	for _, t := range st.hits {
		if t.After(cut) {
			kept = append(kept, t)
		}
	}
	kept = append(kept, now)
	st.hits = kept
	if len(st.hits) >= driftBurstLimit && now.Sub(st.last) > driftWindow {
		st.last = now
		events = append(events, DriftEvent{
			Kind: "burst", Caller: c.Name, Role: c.Role, IP: c.IP,
			Command: cmd, Trust: trust, Count: len(st.hits),
		})
	}
	hook := driftHook
	driftMu.Unlock()

	if hook != nil {
		for _, ev := range events {
			hook(ev)
		}
	}
}

// driftResetForTest 清空状态（测试用）。
func driftResetForTest() {
	driftMu.Lock()
	driftByKey = map[string]*driftState{}
	driftHook = nil
	driftMu.Unlock()
}
