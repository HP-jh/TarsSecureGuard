package hostguard

import "fmt"

// Plan 生成"只约束 agent 进程树"的出站默认拒绝方案。
//
// 设计口径（用户拍板）：不整机默认拒绝，只圈 TSG/agent 及其子进程；
// 因此 Linux 用独立 UID 匹配（子进程继承 UID），Windows 用 AppContainer 令牌（子进程继承容器）。
// 这里只产出可审阅的脚本，不自动执行：改网络策略属于系统级操作，需人工确认并留回滚。
type Plan struct {
	Platform   string   `json:"platform"`
	UID        int      `json:"uid,omitempty"`
	AllowPorts []int    `json:"allow_ports,omitempty"`
	AllowDNS   bool     `json:"allow_dns"`
	Commands   []string `json:"commands"`
	Notes      []string `json:"notes"`
	Rollback   []string `json:"rollback"`
}

func BuildPlan(platform string, uid int, allowPorts []int, allowDNS bool) Plan {
	switch platform {
	case "linux":
		return linuxPlan(uid, allowPorts, allowDNS)
	case "windows":
		return windowsPlan()
	default:
		return Plan{Platform: platform, Notes: []string{"当前平台暂无执行器；只支持 posture/canary"}}
	}
}

func linuxPlan(uid int, allowPorts []int, allowDNS bool) Plan {
	p := Plan{Platform: "linux", UID: uid, AllowPorts: allowPorts, AllowDNS: allowDNS}
	table := "tsg_guard"
	p.Commands = []string{
		"nft add table inet " + table,
		"nft 'add chain inet " + table + " out { type filter hook output priority 0; policy accept; }'",
	}
	// 先放行必须可用的：回环、已建立的连接、目标白名单端口。
	p.Commands = append(p.Commands,
		"nft add rule inet "+table+" out oif lo accept",
		"nft add rule inet "+table+" out ct state established,related accept",
	)
	if allowDNS {
		p.Commands = append(p.Commands,
			"nft add rule inet "+table+" out udp dport 53 accept",
			"nft add rule inet "+table+" out tcp dport 53 accept",
		)
	}
	for _, port := range allowPorts {
		p.Commands = append(p.Commands,
			fmt.Sprintf("nft add rule inet %s out tcp dport %d accept", table, port),
			fmt.Sprintf("nft add rule inet %s out udp dport %d accept", table, port),
		)
	}
	// 核心：该 UID 的其余出站全部拒绝。agent 是独立用户，子进程继承 UID，规则自动覆盖整棵树。
	p.Commands = append(p.Commands,
		fmt.Sprintf("nft add rule inet %s out meta skuid %d drop", table, uid),
	)
	p.Notes = []string{
		"必须以 root 执行；uid 必须是 agent 专用低权用户，不能用登录用户或 root。",
		"规则按 UID 匹配，agent 起的 curl/nc/子进程都会命中，环境变量代理绕过无效。",
		"先跑一次 posture 与 canary（用 agent 身份），确认预期行为再加 drop。",
	}
	p.Rollback = []string{
		"nft delete table inet " + table,
	}
	return p
}

func windowsPlan() Plan {
	p := Plan{Platform: "windows"}
	p.Notes = []string{
		"Windows 防火墙按程序路径匹配，挡不住 agent 起的 curl.exe/pwsh.exe 等子进程；",
		"要做到进程树级约束，必须用 AppContainer/LPAC 令牌启动 agent：子进程继承容器令牌，",
		"容器没有 internetClient 能力即无网络，再按需授予的出站走代理。",
		"本批次先交付：姿态采集 + canary 证据；AppContainer 启动器列为 P2（需要 Win32 API，不引第三方包）。",
	}
	p.Commands = []string{
		`# 临时兜底（只挡 TSG 本体，不挡子进程，不能当终局）`,
		`New-NetFirewallRule -DisplayName "TSG-Agent-Deny-Out" -Direction Outbound -Program "<TSG路径>" -Action Block -Profile Any`,
	}
	p.Rollback = []string{
		`Remove-NetFirewallRule -DisplayName "TSG-Agent-Deny-Out"`,
	}
	return p
}
