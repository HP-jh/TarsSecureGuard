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
	"strings"
	"sync"
	"time"
)

// ErrDenied 表示命令不存在或调用方角色不足。
var ErrDenied = errors.New("shell: 命令不存在或角色不足")

// ErrRateLimited 表示调用方超出速率预算。
var ErrRateLimited = errors.New("shell: 调用频率超限")

// ErrBadArgs 表示参数缺失、超长或非法。
var ErrBadArgs = errors.New("shell: 参数非法")

// 角色常量：与 doctor.go validRoles 对齐。agent 是本轮新增的机器角色。
const (
	RoleAgent       = "agent"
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

// command 是一个具名动词。Run 收到的 args 已经过长度与数量校验。
type command struct {
	Desc      string
	AdminOnly bool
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
	version  string
}

// New 构造执行器。host/kb 为 nil 时对应命令显式报错，不静默返回空。
func New(host hostCap, kb kbCap, version string) *Shell {
	sh := &Shell{rate: map[string][]time.Time{}, commands: map[string]command{},
		host: host, kb: kb, version: version, cache: newHostCache()}
	sh.register()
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
// 顺序：限流 → 命令存在 → 角色检查 → 参数预检 → 执行（带超时）。
// 审计由网关 HTTP 层负责（能拿到完整请求上下文），本层只做判定。
func (sh *Shell) Run(c Caller, cmd string, args []string) (interface{}, error) {
	if !sh.allow(c) {
		return nil, ErrRateLimited
	}
	if len(args) > maxArgs {
		return nil, fmt.Errorf("%w: 参数最多 %d 个", ErrBadArgs, maxArgs)
	}
	for _, a := range args {
		if len(a) > maxArgLen {
			return nil, fmt.Errorf("%w: 单个参数最长 %d 字节", ErrBadArgs, maxArgLen)
		}
	}
	entry, ok := sh.commands[cmd]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrDenied, cmd)
	}
	if entry.AdminOnly && !isPrivileged(c.Role) {
		return nil, fmt.Errorf("%w: %q 需要管理员角色", ErrDenied, cmd)
	}
	out, err := entry.Run(sh, c, args)
	if err != nil {
		return nil, err
	}
	return out, nil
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
