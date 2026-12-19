// Package shell 提供智能体可调用的受限命令界面。
//
// 设计依据（OWASP LLM06 Excessive Agency / AI Agent Security Cheat Sheet）：
//  1. 不做开放式 shell——没有 os/exec，没有子进程，没有路径执行。
//     "命令"是注册表里的具名动词，参数是 Go 字符串直接传给内部 API。
//  2. 写入面只有长期知识库（KB），且智能体固定写入 L1 内部级，写不了
//     L2 敏感 / L3 机密；删除保留给管理员。
//  3. 每次调用必须审计；按调用方限流；输出经白名单字段裁剪。
//  4. 主机类命令全部只读，走 internal/platform，无权限时显式报错
//     而不是返回空结果（把"看不到"和"很干净"区分开）。
package shell

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrDenied 表示命令不存在或调用方角色不足。
var ErrDenied = errors.New("shell: 命令不存在或角色不足")

// ErrRateLimited 表示调用方超出速率预算。
var ErrRateLimited = errors.New("shell: 调用频率超限")

// ErrBadArgs 表示参数缺失、超长或非法。
var ErrBadArgs = errors.New("shell: 参数非法")

// ErrInjection 表示意图声明或参数里出现指令劫持语。
var ErrInjection = errors.New("shell: 检测到指令注入特征")

// ErrPolicy 表示命中静态政策（如凭据入库、特权越权）。
var ErrPolicy = errors.New("shell: 命中安全政策")

// ErrTimeout 表示单步执行超过墙钟上限。
//
// v5.5.26 之前 callTimeout 只是个声明：文档与 CHANGELOG 写着"单步 10 秒上限"，
// 代码里没有任何截止点，命令想跑多久就跑多久。现在由 ExecuteWithin 真正执行，
// 并用这个哨兵把"跑太久"与"被闸门拒绝"分开。
var ErrTimeout = errors.New("shell: 单步执行超过墙钟上限")

// 角色常量：与 doctor.go validRoles 对齐。
// agent 是产出侧机器角色；verifier 是验证侧机器角色（显式只读，R6）。
const (
	RoleAgent       = "agent"
	RoleVerifier    = "verifier"
	RoleAdmin       = "admin"
	RoleGlobalAdmin = "global_admin"
)

// limits 参数与输出边界，全部是常量，不接受运行时配置——
// 边界如果可以被调用方改，就不叫边界。
const (
	maxArgs        = 8
	maxArgLen      = 256
	maxContentLen  = 4000
	maxTitleLen    = 120
	maxTagCount    = 5
	maxQueryLen    = 200
	maxProcLimit   = 200
	perMinuteCalls = 30
	callTimeout    = 10 * time.Second
)

// Caller 描述一次调用的主体。来自网关侧的身份解析，智能体不能自报身份。
type Caller struct {
	Name string // 配置里的用户名
	Role string // 该用户的角色
	IP   string
}

// isPrivileged 管理员族角色。
func isPrivileged(role string) bool {
	return role == RoleAdmin || role == RoleGlobalAdmin
}

// command 是一个具名动词。Run 收到的 args 已经过六层闸门校验。
//
// 每条命令必须显式声明信任级（R1：信任级白名单），不再有默认值——
// 漏声明的命令就是零值 TrustNone，谁都执行不了，属 fail-closed。
type command struct {
	Desc      string
	AdminOnly bool
	Trust     Trust                     // 命令声明的信任级
	MinArgs   int                       // 语义门控：最少参数个数
	Semantic  func(args []string) error // 语义门控：命令级参数形状
	Run       func(sh *Shell, c Caller, args []string) (interface{}, error)
}

// Shell 是受限命令的执行器。主机与知识库能力由网关注入，
// 本包不 import 任何 internal 包（依赖边界见包注释）。
type Shell struct {
	mu       sync.Mutex
	rate     map[string][]time.Time // 每调用方的滑动窗口
	commands map[string]command
	cache    hostCache // 主机采集的短缓存（见 cache.go）
	host     hostCap
	kb       kbCap
	mind     mindCap
	version  string

	// v5.5.28 执行计数：把"到点不再等"留下的后台 goroutine 变成可观测事实。
	// 全部用 atomic，读侧不需要锁，也不会和执行路径争 mu。
	execs    atomic.Int64 // 已进入执行的命令数（闸门放行且命令存在）
	timeouts atomic.Int64 // 其中到点未返回的
	detached atomic.Int64 // 到点后仍在后台运行的（跑完自减）
	inflight atomic.Int64 // 当前执行中的 goroutine（含已超时未返回）
}

// Stats 是执行器的运行计数快照，供状态接口展示。
type Stats struct {
	Exec     int64 `json:"exec"`
	Timeout  int64 `json:"timeout"`
	Detached int64 `json:"detached"`
	InFlight int64 `json:"inflight"`
}

// Stats 返回当前计数快照（不重置）。
func (sh *Shell) Stats() Stats {
	return Stats{
		Exec:     sh.execs.Load(),
		Timeout:  sh.timeouts.Load(),
		Detached: sh.detached.Load(),
		InFlight: sh.inflight.Load(),
	}
}

// New 构造执行器。host/kb 为 nil 时对应命令显式报错，不静默返回空。
func New(host hostCap, kb kbCap, version string) *Shell {
	sh := &Shell{rate: map[string][]time.Time{}, commands: map[string]command{},
		host: host, kb: kb, version: version, cache: newHostCache()}
	sh.register()
	sh.registerMindmapCommands()
	return sh
}

// Commands 返回命令名与描述（help 输出用）。
func (sh *Shell) Commands() map[string]string {
	out := map[string]string{}
	for n, c := range sh.commands {
		out[n] = c.Desc
	}
	return out
}

// Run 执行一条命令。整个过程不创建任何进程。
//
// 顺序即六层闸门（schema → trust → rate → inject → semantic → policy），
// 全部通过才执行。intent 是必填的意图声明（R5）：没有声明就不能执行，
// 声明同时进入审计，让"为什么调这条命令"可追溯。
func (sh *Shell) Run(c Caller, cmd string, args []string, intent string) (interface{}, error) {
	d := sh.preflight(c, cmd, args, intent)
	if !d.Allowed {
		return nil, d.err()
	}
	entry := sh.commands[cmd]
	out, err := entry.Run(sh, c, args)
	if err != nil {
		return nil, err
	}
	NoteDrift(c, cmd, d.Command) // v5.5：只在放行且执行成功后记录行为分布
	return out, nil
}

// Preflight 暴露闸门判定给网关层：网关先拿它做审计，再调用 Run。
// 单独暴露的意义是可度量——R1 要求非推理层开销 < 1ms，测试只测这一层。
func (sh *Shell) Preflight(c Caller, cmd string, args []string, intent string) Decision {
	return sh.preflight(c, cmd, args, intent)
}

// Execute 执行一条已通过 Preflight 的命令。
// 网关用 Preflight 取判定写审计、再用 Execute 执行，避免限流被消费两次。
// 未放行的判定一律拒绝（防止调用方绕过闸门直接执行）。
func (sh *Shell) Execute(c Caller, cmd string, args []string, d Decision) (interface{}, error) {
	return sh.ExecuteWithin(c, cmd, args, d, 0)
}

// ExecuteWithin 执行一条已放行的命令，墙钟上限取 budget 与 callTimeout 的较小值
// （budget<=0 表示"用默认单步上限"）。
//
// 命令是进程内 Go 函数，接口上没有 context，所以到点只能**不再等**它：
// goroutine 会继续跑到自己返回为止，本函数不假装它已被取消，错误信息里明说
// "可能仍在后台运行"。取舍是让请求、连接与执行槽及时释放——挂住的命令本来
// 也不会因为我们多等几秒就变好，而无限等待会把整条链路一起拖死（CWE-400/770）。
func (sh *Shell) ExecuteWithin(c Caller, cmd string, args []string, d Decision, budget time.Duration) (interface{}, error) {
	if !d.Allowed {
		return nil, d.err()
	}
	entry, ok := sh.commands[cmd]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrDenied, cmd)
	}
	if budget <= 0 || budget > callTimeout {
		budget = callTimeout
	}
	type result struct {
		out interface{}
		err error
	}
	// 单次调用的状态机：0=执行中，1=已超时，2=已返回。
	// 计时器与 goroutine 谁先到用 CAS 决出，保证 detached 计数不多算也不少算。
	var state atomic.Int32
	done := make(chan result, 1)
	sh.execs.Add(1)
	sh.inflight.Add(1)
	go func() {
		o, e := entry.Run(sh, c, args)
		if !state.CompareAndSwap(0, 2) {
			// 已经记过超时：这条命令现在才结束，把"后台仍在跑"的计数还回去
			sh.detached.Add(-1)
		}
		sh.inflight.Add(-1)
		done <- result{out: o, err: e}
	}()
	timer := time.NewTimer(budget)
	defer timer.Stop()
	select {
	case r := <-done:
		return r.out, r.err
	case <-timer.C:
		if state.CompareAndSwap(0, 1) {
			sh.timeouts.Add(1)
			sh.detached.Add(1)
		}
		return nil, fmt.Errorf("%w：命令 %s 超过 %s（进程内命令无 context，无法强制中止，可能仍在后台运行）", ErrTimeout, cmd, budget)
	}
}

// AuthorizeFor 给令牌签发层使用：返回角色信任级、命令信任级，以及该角色
// 是否有资格申请这条命令的能力。与 Preflight 的 trust 层同一套映射，
// 不另立标准。
func (sh *Shell) AuthorizeFor(role, cmd string) (Trust, Trust, bool) {
	rt := roleTrust(role)
	e, ok := sh.commands[cmd]
	if !ok {
		return rt, TrustNone, false
	}
	ct := e.Trust
	if e.AdminOnly {
		ct = TrustPrivileged
	}
	if rt == TrustNone {
		return rt, ct, false
	}
	return rt, ct, rt >= ct
}

// CapabilitiesFor 输出某角色的能力表（R6 验收：验证者能力表显式只读）。
// 返回每条命令的 名称/描述/声明信任级/该角色信任级/是否允许。
// 这张表就是"验证者能做什么"的唯一口径，代码与文档共用同一份事实。
func (sh *Shell) CapabilitiesFor(role string) []map[string]interface{} {
	rt := roleTrust(role)
	names := make([]string, 0, len(sh.commands))
	for n := range sh.commands {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([]map[string]interface{}, 0, len(names))
	for _, n := range names {
		e := sh.commands[n]
		ct := e.Trust
		if e.AdminOnly {
			ct = TrustPrivileged
		}
		out = append(out, map[string]interface{}{
			"command": e.Desc, "name": n, "required": ct.String(),
			"your_trust": rt.String(), "allowed": rt != TrustNone && rt >= ct,
			"admin_only": e.AdminOnly,
		})
	}
	return out
}

// TrustOf 返回命令声明的信任级；命令不存在时 ok=false。
// 供令牌签发层判断"这个角色能不能申请这条命令的能力"。
func (sh *Shell) TrustOf(cmd string) (Trust, bool) {
	e, ok := sh.commands[cmd]
	if !ok {
		return TrustNone, false
	}
	if e.AdminOnly {
		return TrustPrivileged, true
	}
	return e.Trust, true
}

// err 把闸门判定转成带哨兵错误的 error，保持 errors.Is 语义。
func (d Decision) err() error {
	base := ErrDenied
	switch d.Layer {
	case LayerSchema:
		base = ErrBadArgs
		if strings.Contains(d.Reason, "命令不存在") {
			base = ErrDenied
		}
	case LayerRate:
		base = ErrRateLimited
	case LayerInject:
		base = ErrInjection
	case LayerSemantic:
		base = ErrBadArgs
	case LayerPolicy:
		base = ErrPolicy
	}
	return fmt.Errorf("%w: %s", base, d.Reason)
}

// allow 滑动窗口限流：每调用方每分钟 perMinuteCalls 次。
// 窗口在锁内清理，避免无界增长。
func (sh *Shell) allow(c Caller) bool {
	now := time.Now()
	key := c.Name + "@" + c.IP
	sh.mu.Lock()
	defer sh.mu.Unlock()
	win := sh.rate[key]
	fresh := win[:0]
	for _, t := range win {
		if now.Sub(t) < time.Minute {
			fresh = append(fresh, t)
		}
	}
	if len(fresh) >= perMinuteCalls {
		sh.rate[key] = fresh
		return false
	}
	sh.rate[key] = append(fresh, now)
	return true
}

// sanitizeText 清洗将要落库的文本：抹控制字符，截断到上限。
func sanitizeText(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 32 && r != 0x7F {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if len(out) > max {
		out = out[:max]
	}
	return strings.TrimSpace(out)
}

// truncateForLog 把参数摘要压缩到审计可读的长度，防日志注入已在 sanitizeAuditField 二次清洗。
func truncateForLog(args []string) string {
	if len(args) == 0 {
		return "-"
	}
	joined := strings.Join(args, " ")
	if len(joined) > 120 {
		joined = joined[:120] + "…"
	}
	return joined
}

// CommandTrust 返回命令自身的信任级（不执行、不限流）。网关用它判断
// "这次动作是不是写类"，用于意图漂移等旁路判定。
func (sh *Shell) CommandTrust(cmd string) Trust {
	entry, ok := sh.commands[cmd]
	if !ok {
		return TrustNone
	}
	if entry.AdminOnly {
		return TrustPrivileged
	}
	return entry.Trust
}
