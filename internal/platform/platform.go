// Package platform 提供跨操作系统的主机信息采集抽象。
//
// 四个目标平台（linux / darwin / windows / android）各自用该平台原生接口实现，
// 通过 build tag 在编译期择一。上层（网关、Tauri 客户端、诊断工具）只依赖本包的
// 接口，不直接调用任何平台命令。
//
// 设计约束：
//  1. 零第三方依赖，只允许标准库；
//  2. 所有外部命令必须经 exec.go 的受限执行器，禁止拼接 shell 字符串；
//  3. 纯解析函数与命令执行分离，便于单测覆盖真实输出样本。
package platform

import (
	"context"
	"errors"
	"time"
)

// SystemInfo 描述主机的基本面。
type SystemInfo struct {
	OS         string `json:"os"`     // 运行时 GOOS
	Kernel     string `json:"kernel"` // 内核/系统版本号
	Hostname   string `json:"hostname"`
	Arch       string `json:"arch"`
	UpTimeSec  int64  `json:"upTimeSec"`  // 开机时长（-1 表示无法获取）
	InitSystem string `json:"initSystem"` // systemd / launchd / scm / init.rc / unknown
	Elevated   bool   `json:"elevated"`   // 当前进程是否具备管理员/root 权限
}

// ServiceState 是一个系统服务的状态快照。
type ServiceState struct {
	Name    string `json:"name"`
	Status  string `json:"status"`  // running / stopped / failed / unknown
	Enabled bool   `json:"enabled"` // 是否开机自启
	Detail  string `json:"detail,omitempty"`
}

// ProcInfo 是进程列表条目。
type ProcInfo struct {
	PID     int    `json:"pid"`
	PPID    int    `json:"ppid"`
	User    string `json:"user"`
	Name    string `json:"name"`
	Exe     string `json:"exe,omitempty"`
	Cmdline string `json:"cmdline,omitempty"`
	Signed  string `json:"signed,omitempty"` // windows 专有：签名者；其它平台留空
}

// PortInfo 是监听端口条目。
type PortInfo struct {
	Proto   string `json:"proto"` // tcp / udp
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	PID     int    `json:"pid"` // 0 表示未知
	Process string `json:"process,omitempty"`
}

// FirewallState 是主机防火墙的整体状态。
type FirewallState struct {
	Backend        string `json:"backend"` // nftables / iptables / pf / wfp / netsh / unknown
	Enabled        bool   `json:"enabled"`
	DefaultIngress string `json:"defaultIngress"` // allow / deny / unknown
	DefaultEgress  string `json:"defaultEgress"`
	RuleCount      int    `json:"ruleCount"`
	Note           string `json:"note,omitempty"` // 平台特有说明（如需要 root）
}

// EventRecord 是一条安全事件记录（已归一化，不绑定平台日志格式）。
type EventRecord struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"` // journald / asl / wineventlog / logcat
	Level   string    `json:"level"`  // info / warn / error / audit
	ID      string    `json:"id"`     // 平台事件 ID，如 4625
	Message string    `json:"message"`
}

// Provider 是平台能力集合。每个目标平台实现完整的一套。
type Provider interface {
	// Name 返回平台标识，与 GOOS 一致（android 单独标识）。
	Name() string
	// SystemInfo 采集主机基本面。
	SystemInfo(ctx context.Context) (SystemInfo, error)
	// Services 枚举关键系统服务状态。
	Services(ctx context.Context) ([]ServiceState, error)
	// Processes 枚举进程，limit<=0 表示不限制。
	Processes(ctx context.Context, limit int) ([]ProcInfo, error)
	// ListeningPorts 枚举本机监听端口。
	ListeningPorts(ctx context.Context) ([]PortInfo, error)
	// Firewall 读取防火墙状态。
	Firewall(ctx context.Context) (FirewallState, error)
	// SecurityEvents 读取最近的安全相关事件，max<=0 取默认 50。
	SecurityEvents(ctx context.Context, max int) ([]EventRecord, error)
}

// Capabilities 声明某平台实际支持哪些能力（未实现的返回 false，而不是报错）。
type Capabilities struct {
	Services       bool `json:"services"`
	Processes      bool `json:"processes"`
	Ports          bool `json:"ports"`
	Firewall       bool `json:"firewall"`
	SecurityEvents bool `json:"securityEvents"`
}

// Capable 可选接口：实现了它的 Provider 能自我声明能力边界。
type Capable interface {
	Capabilities() Capabilities
}

// Current 返回当前编译目标平台的 Provider。
func Current() Provider { return currentProvider() }

// ErrNoPowerShell 表示目标系统没有可用的 PowerShell 宿主。
var ErrNoPowerShell = errors.New("platform: 未找到 PowerShell")

// HardeningReport 是平台安全加固状态的只读快照（W1 优化项产物）。
// 全部字段来自被动读取，本包不做任何修改性操作。
type HardeningReport struct {
	Platform           string   `json:"platform"`
	DefenderEnabled    bool     `json:"defenderEnabled"`
	RealtimeProtection bool     `json:"realtimeProtection"`
	ASRRules           int      `json:"asrRules"`             // ASR 规则条数；-1 表示无法判定
	ASRIDs             []string `json:"asrRuleIds,omitempty"` // ASR 规则 GUID（可读性差，仅审计用）
	VBSStatus          int      `json:"vbsStatus"`            // 0 未启用 / 1 启用未运行 / 2 运行中；-1 无法判定
	CredentialGuard    bool     `json:"credentialGuard"`      // SecurityServicesRunning 包含 LsaIso
	RunAsPPL           string   `json:"runAsPPL"`             // "1"/"0"/"unknown"
	WFPRecentBlocks    int      `json:"wfpRecentBlocks"`      // Security 通道事件 5157（出站被拦）近期条数；-1 不可读
	Note               string   `json:"note,omitempty"`
}

// HardeningProber 是可选接口：实现了它的 Provider 能上报加固状态。
// 用类型断言访问（见 HardeningSnapshot），不要塞进 Provider 主接口——
// 拿"平台差异化能力"污染主接口会让四平台实现互相背兼容债。
type HardeningProber interface {
	Hardening(ctx context.Context) (HardeningReport, error)
}

// HardeningSnapshot 返回当前平台的加固状态。仅 Windows 实现了完整采集；
// 其它平台返回 ErrHardeningUnsupported（显式报错，不是空报告）。
func HardeningSnapshot(ctx context.Context) (HardeningReport, error) {
	if p, ok := Current().(HardeningProber); ok {
		return p.Hardening(ctx)
	}
	return HardeningReport{}, ErrHardeningUnsupported
}

// EBPFReadiness 是 Linux eBPF 就绪探针结果（L1 优化项产物）。
// 只做探针不做完整 eBPF 集成：零依赖约束下不引入 cilium/ebpf，
// 该结构回答的问题是"这台内核上未来能不能挂 eBPF 传感器"。
type EBPFReadiness struct {
	Kernel         string `json:"kernel"`         // osrelease 原文
	KernelOK       bool   `json:"kernelOk"`       // >= 4.13（tracepoint/bpf 系统调用稳定线）
	BTF            bool   `json:"btf"`            // /sys/kernel/btf/vmlinux 存在（CO-RE 前提）
	Tracefs        bool   `json:"tracefs"`        // /sys/kernel/tracing 可用
	UnprivDisabled string `json:"unprivDisabled"` // unprivileged_bpf_disabled 原文值
	Ready          bool   `json:"ready"`          // KernelOK && BTF && Tracefs
	Note           string `json:"note,omitempty"`
}
