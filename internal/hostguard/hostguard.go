// Package hostguard 采集并证明"宿主防火墙姿态"。
//
// 背景：Windows 的 WFP 分层仲裁决定了"枚举过滤器"无法证明"某进程所有出站都被阻断"
// （微软自己的 Q&A 也只承诺时点策略结论）；Linux 的 nftables/iptables 规则经常不持久，
// 而且很多发行版根本没有宿主防火墙。于是"我配了防火墙"和"防火墙在生效"之间有一道缝，
// 和审计链里"拦截了但证明不了拦截"是同一类问题。
//
// 本包只做三件事：
//  1. posture：把当前姿态采成结构化 JSON（默认策略、规则量、监听面、发现项）；
//  2. sign/verify：用 Ed25519 给出分离签名，离线可验，配合现有 tsg-audit-verify 的信任模型；
//  3. canary：主动连一个"应当被拒"的目标，拿真实结果而不是规则文本当证据。
//
// 不做的事：不安装驱动、不替换系统防火墙、不引第三方依赖。
package hostguard

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

// SchemaVersion 变更时必须同步 verifier，避免旧报告被当成新口径。
const SchemaVersion = "tsg-host-posture/v1"

// FirewallState 是一台机器的防火墙"声明层"。
// Known=false 表示采集不到（权限不足 / 没有该框架），此时不能把空值当成"已关闭"。
type FirewallState struct {
	Framework       string `json:"framework"` // nftables / iptables / ufw / firewalld / wfp / unknown
	Enabled         bool   `json:"enabled"`
	Known           bool   `json:"known"`
	DefaultInbound  string `json:"default_inbound"`  // allow / deny / reject / unknown
	DefaultOutbound string `json:"default_outbound"` // allow / deny / reject / unknown
	RuleCount       int    `json:"rule_count"`
	RuleSource      string `json:"rule_source,omitempty"` // 规则数来源：registry / rsop / unknown
	Persistent      bool   `json:"persistent"`            // 重启后规则是否还在（Linux 常见失守点）
	Detail          string `json:"detail,omitempty"`
}

// Listener 是"监听面"：绑定在非回环地址上的端口最值得盯。
type Listener struct {
	Proto   string `json:"proto"`
	Addr    string `json:"addr"`
	Port    int    `json:"port"`
	Public  bool   `json:"public"` // 绑定 0.0.0.0 / :: / 非回环
	Process string `json:"process,omitempty"`
}

// AgentScope 记录"被约束的进程树"是谁。
type AgentScope struct {
	Binary string `json:"binary,omitempty"`
	UID    int    `json:"uid,omitempty"`
	User   string `json:"user,omitempty"`
	Notes  string `json:"notes,omitempty"`
}

// Finding 是结论项，Level 用 high/medium/low/info，和审计事件保持同一套语言。
type Finding struct {
	ID     string `json:"id"`
	Level  string `json:"level"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Advice string `json:"advice,omitempty"`
}

// Report 是签名对象。字段顺序无关，签名对 CanonialJSON 计算。
type Report struct {
	Schema      string        `json:"schema"`
	GeneratedAt string        `json:"generated_at"`
	Hostname    string        `json:"hostname"`
	Platform    string        `json:"platform"`
	Kernel      string        `json:"kernel,omitempty"`
	Firewall    FirewallState `json:"firewall"`
	Listeners   []Listener    `json:"listeners"`
	Agent       AgentScope    `json:"agent"`
	EnvScan     *EnvScan      `json:"env_scan,omitempty"` // 可选：agent 环境变量密钥形状（只有变量名）
	Findings    []Finding     `json:"findings"`
}

// Collect 采集当前姿态。平台实现分散在 collect_*.go。
func Collect(agent AgentScope) (Report, error) {
	r := Report{
		Schema:      SchemaVersion,
		GeneratedAt: time.Now().Format(time.RFC3339),
		Platform:    runtime.GOOS,
		Listeners:   []Listener{},
		Agent:       agent,
	}
	host, _ := os.Hostname()
	r.Hostname = host
	collectPlatform(&r)
	sort.Slice(r.Listeners, func(i, j int) bool {
		if r.Listeners[i].Port != r.Listeners[j].Port {
			return r.Listeners[i].Port < r.Listeners[j].Port
		}
		return r.Listeners[i].Addr < r.Listeners[j].Addr
	})
	r.Findings = evaluate(r)
	return r, nil
}

// evaluate 把采集结果翻译成"该不该管"的结论，而不是丢一堆字段给读者。
func evaluate(r Report) []Finding {
	var fs []Finding
	add := func(id, level, title, detail, advice string) {
		fs = append(fs, Finding{ID: id, Level: level, Title: title, Detail: detail, Advice: advice})
	}
	if !r.Firewall.Known {
		add("FW_UNKNOWN", "high", "防火墙姿态不可采集",
			"权限不足或系统没有可识别的防火墙框架，无法确认出站是否受限。",
			"以管理员/root 重跑，或安装并启用 nftables/Windows 防火墙。")
	} else {
		if !r.Firewall.Enabled {
			add("FW_DISABLED", "high", "宿主防火墙未启用", "防火墙处于关闭状态。", "立即启用；关闭防火墙等于把主机暴露给同网段。")
		}
		if r.Firewall.DefaultOutbound != "deny" && r.Firewall.DefaultOutbound != "reject" {
			add("EGRESS_DEFAULT_ALLOW", "high", "出站默认放行",
				"默认出站策略是 "+r.Firewall.DefaultOutbound+"，被劫持的进程可自由外连/C2/外传。",
				"对 agent 进程树做默认拒绝（按 UID/AppContainer），而不是整机一刀切。")
		}
		if r.Platform == "linux" && !r.Firewall.Persistent {
			add("FW_NOT_PERSISTENT", "medium", "规则重启后可能丢失", "未检测到持久化单元（如 nftables.service），重启即失守。", "用 systemd 单元固化规则，并在启动后自检。")
		}
	}
	public := 0
	for _, l := range r.Listeners {
		if l.Public {
			public++
		}
	}
	if public > 0 {
		add("PUBLIC_LISTEN", "medium", fmt.Sprintf("%d 个端口绑定在非回环地址", public),
			"监听面越大，未授权访问与横向移动的机会越多。",
			"逐个确认：本地模型/工具服务应绑 127.0.0.1，远程访问走反代鉴权或 VPN。")
	}
	if r.Platform == "linux" && r.Agent.UID == 0 {
		add("AGENT_ROOT", "high", "agent 以 root 运行", "root 进程不受 UID 规则约束，且逃逸后影响整机。", "为 agent 建独立低权用户，规则按该 UID 匹配。")
	}
	if len(fs) == 0 {
		add("BASELINE_OK", "info", "未发现高风险项", "默认策略、监听面、持久化都符合基线。", "")
	}
	return fs
}

// CanonicalJSON 固定字段顺序，保证签名可复算。
func CanonicalJSON(r Report) ([]byte, error) {
	// Report 是纯 struct，encoding/json 的字段顺序稳定（按声明顺序），
	// 这里再走一次 Marshal 只为剔除运行时注入的多余字段。
	return json.Marshal(r)
}

// SignReport 生成分离签名（base64），与 tsg-sign 的 Ed25519 口径一致。
func SignReport(r Report, priv ed25519.PrivateKey) (sigB64 string, digest string, err error) {
	b, err := CanonicalJSON(r)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256(b)
	sig := ed25519.Sign(priv, b)
	return base64.StdEncoding.EncodeToString(sig), hex.EncodeToString(sum[:]), nil
}

// VerifyReport 离线验签；只验签名与 schema，不重放采集。
func VerifyReport(b []byte, sigB64 string, pub ed25519.PublicKey) error {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return fmt.Errorf("签名不是合法 base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return errors.New(fmt.Sprintf("签名长度 %d，期望 %d", len(sig), ed25519.SignatureSize))
	}
	var r Report
	if err := json.Unmarshal(b, &r); err != nil {
		return fmt.Errorf("报告不是合法 JSON: %w", err)
	}
	if r.Schema != SchemaVersion {
		return errors.New(fmt.Sprintf("schema %q 与验签器 %q 不一致", r.Schema, SchemaVersion))
	}
	if !ed25519.Verify(pub, b, sig) {
		return errors.New("签名不匹配（报告被改动或密钥不对）")
	}
	return nil
}

// LoadPrivateKey 复用 tsg-sign 的三种格式：PEM / base64 / raw。
func LoadPrivateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if blk, _ := pem.Decode([]byte(trimmed)); blk != nil {
		// 先按标准 PKCS#8 解；仓库里 tsg-sign 生成的是"PEM 外壳 + 裸 64 字节"，
		// 这种非标准写法也要认，否则两把工具互相读不了对方的密钥。
		if keyAny, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if priv, ok := keyAny.(ed25519.PrivateKey); ok {
				return priv, nil
			}
			return nil, errors.New(fmt.Sprintf("不是 Ed25519 私钥（实际 %T）", keyAny))
		}
		if len(blk.Bytes) == ed25519.PrivateKeySize {
			return ed25519.PrivateKey(blk.Bytes), nil
		}
		return nil, errors.New(fmt.Sprintf("PEM 私钥长度不对: %d", len(blk.Bytes)))
	}
	if b, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(b) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(b), nil
	}
	if len(raw) == ed25519.PrivateKeySize {
		return ed25519.PrivateKey(raw), nil
	}
	return nil, errors.New(fmt.Sprintf("无法识别私钥格式（需 PEM/base64/raw %d 字节）", ed25519.PrivateKeySize))
}

// LoadPublicKey 支持 base64 或 raw 32 字节。
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(b) == ed25519.PublicKeySize {
		return ed25519.PublicKey(b), nil
	}
	if len(raw) == ed25519.PublicKeySize {
		return ed25519.PublicKey(raw), nil
	}
	return nil, errors.New("无法识别公钥格式")
}

// WriteSigned 写 report.json 与 report.json.sig，权限 0600（报告里可能有主机信息）。
func WriteSigned(path string, r Report, priv ed25519.PrivateKey) (string, error) {
	b, err := CanonicalJSON(r)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return "", err
	}
	if priv == nil {
		return "", nil
	}
	sig, _, err := SignReport(r, priv)
	if err != nil {
		return "", err
	}
	sigPath := path + ".sig"
	if err := os.WriteFile(sigPath, []byte(sig+"\n"), 0o600); err != nil {
		return "", err
	}
	return sigPath, nil
}

// NewKey 只在初始化演示/测试时用，生产从文件加载。
func NewKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}
