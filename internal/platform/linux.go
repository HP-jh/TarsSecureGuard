//go:build linux && !android

package platform

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type linuxProvider struct{}

func currentProvider() Provider { return linuxProvider{} }

func (linuxProvider) Name() string { return "linux" }

func (linuxProvider) Capabilities() Capabilities {
	return Capabilities{Services: true, Processes: true, Ports: true, Firewall: true, SecurityEvents: true}
}

func (linuxProvider) SystemInfo(ctx context.Context) (SystemInfo, error) {
	info := SystemInfo{OS: "linux", InitSystem: "unknown", UpTimeSec: -1}
	info.Arch = archName()
	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				info.UpTimeSec = int64(v)
			}
		}
	}
	info.Elevated = os.Geteuid() == 0
	// init 系统判定：systemd 会在 /run/systemd/system 留下目录
	if st, err := os.Stat("/run/systemd/system"); err == nil && st.IsDir() {
		info.InitSystem = "systemd"
	} else if b, err := os.ReadFile("/proc/1/comm"); err == nil {
		name := strings.TrimSpace(string(b))
		switch name {
		case "systemd":
			info.InitSystem = "systemd"
		case "init", "openrc-init", "runit":
			info.InitSystem = name
		default:
			info.InitSystem = name
		}
	}
	return info, nil
}

func (linuxProvider) Services(ctx context.Context) ([]ServiceState, error) {
	if !hasCmd("systemctl") {
		// C1 优化项：显式报"数据源不可用"而不是空结果——上层按 InitSystem
		// 自行决定要不要把这个错误当噪音吞掉
		return nil, fmt.Errorf("%w: systemctl 不存在（非 systemd 或已裁剪）", ErrUnavailable)
	}
	out, err := run(ctx, "systemctl", "list-units", "--type=service", "--all",
		"--no-pager", "--no-legend", "--plain")
	if err != nil {
		return nil, err
	}
	return parseSystemctl(out), nil
}

// parseSystemctl 解析 systemctl list-units --plain 的输出。
// 每行形如：  ssh.service  loaded active running OpenBSD Secure Shell server
func parseSystemctl(out string) []ServiceState {
	var res []ServiceState
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 4 || !strings.HasSuffix(f[0], ".service") {
			continue
		}
		st := ServiceState{Name: strings.TrimSuffix(f[0], ".service")}
		switch f[3] {
		case "running":
			st.Status = "running"
		case "failed":
			st.Status = "failed"
		default:
			st.Status = "stopped"
		}
		// ACTIVE SUB 之外的第五列起是描述
		if len(f) > 4 {
			st.Detail = strings.Join(f[4:], " ")
		}
		// enabled 状态需要额外查询，批量查代价高，这里留待上层按需补
		res = append(res, st)
		if len(res) >= 200 {
			break
		}
	}
	return res
}

func (linuxProvider) Processes(ctx context.Context, limit int) ([]ProcInfo, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	if limit <= 0 {
		limit = 200
	}
	var res []ProcInfo
	for _, e := range entries {
		if len(res) >= limit {
			break
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		pi, ok := readProc(pid)
		if !ok {
			continue
		}
		res = append(res, pi)
	}
	return res, nil
}

// readProc 从 /proc/<pid> 读取进程信息。权限不足时返回 false 而非错误。
func readProc(pid int) (ProcInfo, bool) {
	base := "/proc/" + strconv.Itoa(pid)
	b, err := os.ReadFile(base + "/status")
	if err != nil {
		return ProcInfo{}, false
	}
	pi := ProcInfo{PID: pid}
	for _, ln := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(ln, "Name:"):
			pi.Name = strings.TrimSpace(strings.TrimPrefix(ln, "Name:"))
		case strings.HasPrefix(ln, "PPid:"):
			pi.PPID, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ln, "PPid:")))
		case strings.HasPrefix(ln, "Uid:"):
			f := strings.Fields(strings.TrimPrefix(ln, "Uid:"))
			if len(f) > 0 {
				pi.User = f[0] // 数字 uid，上层可再映射
			}
			pi.User = strings.TrimSpace(pi.User)
		}
	}
	if cb, err := os.ReadFile(base + "/cmdline"); err == nil {
		pi.Cmdline = strings.TrimSpace(strings.ReplaceAll(string(cb), "\x00", " "))
	}
	if exe, err := os.Readlink(base + "/exe"); err == nil {
		pi.Exe = exe
	}
	return pi, true
}

func (linuxProvider) ListeningPorts(ctx context.Context) ([]PortInfo, error) {
	if hasCmd("ss") {
		out, err := run(ctx, "ss", "-tulnp")
		if err == nil {
			return parseSSOrNetstat(out), nil
		}
	}
	if hasCmd("netstat") {
		out, err := run(ctx, "netstat", "-tulnp")
		if err != nil {
			return nil, err
		}
		return parseSSOrNetstat(out), nil
	}
	// C1 优化项：ss 和 netstat 都不存在时显式报错
	return nil, fmt.Errorf("%w: ss 与 netstat 均不可用，无法枚举监听端口", ErrUnavailable)
}

func (linuxProvider) Firewall(ctx context.Context) (FirewallState, error) {
	fs := FirewallState{Backend: "unknown", DefaultIngress: "unknown", DefaultEgress: "unknown"}
	if hasCmd("nft") {
		out, err := run(ctx, "nft", "list", "ruleset")
		if err == nil && strings.TrimSpace(out) != "" {
			fs.Backend = "nftables"
			fs.Enabled = true
			fs.RuleCount = strings.Count(out, "\n")
			// 默认策略出现在链定义里：type filter hook input priority ... policy drop
			fs.DefaultIngress = policyOf(out, "hook input")
			fs.DefaultEgress = policyOf(out, "hook output")
			return fs, nil
		}
	}
	if hasCmd("iptables") {
		out, err := run(ctx, "iptables", "-S")
		if err == nil && strings.TrimSpace(out) != "" {
			fs.Backend = "iptables"
			fs.Enabled = true
			fs.RuleCount = strings.Count(out, "\n")
			fs.DefaultIngress = iptPolicy(out, "INPUT")
			fs.DefaultEgress = iptPolicy(out, "OUTPUT")
			return fs, nil
		}
		if err != nil {
			fs.Note = "需要 root 权限读取 iptables"
		}
	}
	return fs, nil
}

func (linuxProvider) SecurityEvents(ctx context.Context, max int) ([]EventRecord, error) {
	if max <= 0 {
		max = 50
	}
	if hasCmd("journalctl") {
		out, err := run(ctx, "journalctl", "-n", strconv.Itoa(max), "-o", "short-iso",
			"--no-pager", "-q", "-t", "sshd", "-t", "sudo", "-t", "kernel", "-t", "systemd-logind")
		if err == nil {
			return parseJournal(out), nil
		}
	}
	// C1 优化项：无 journalctl（如 Alpine/runit 最小系统）显式报错
	return nil, fmt.Errorf("%w: journalctl 不存在，无法读取安全事件", ErrUnavailable)
}

// parseJournal 解析 journalctl short-iso 输出：2026-11-28T10:00:00+0800 host tag[pid]: msg
func parseJournal(out string) []EventRecord {
	var res []EventRecord
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		parts := strings.SplitN(ln, " ", 4)
		if len(parts) < 4 {
			continue
		}
		rec := EventRecord{Source: "journald", Level: "info", Message: parts[3]}
		rec.Time = parseISOish(parts[0])
		tag := parts[2]
		if i := strings.Index(tag, "["); i > 0 {
			tag = tag[:i]
		}
		rec.ID = tag
		if strings.Contains(strings.ToLower(rec.Message), "fail") ||
			strings.Contains(rec.Message, "denied") {
			rec.Level = "warn"
		}
		res = append(res, rec)
		if len(res) >= 200 {
			break
		}
	}
	return res
}
