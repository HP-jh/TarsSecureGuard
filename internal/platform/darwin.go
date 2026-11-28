//go:build darwin

package platform

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
)

type darwinProvider struct{}

func currentProvider() Provider { return darwinProvider{} }

func (darwinProvider) Name() string { return "darwin" }

func (darwinProvider) Capabilities() Capabilities {
	return Capabilities{Services: true, Processes: true, Ports: true, Firewall: true, SecurityEvents: true}
}

func (darwinProvider) SystemInfo(ctx context.Context) (SystemInfo, error) {
	info := SystemInfo{OS: "darwin", Arch: archName(), InitSystem: "launchd", UpTimeSec: -1}
	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	if v, err := run(ctx, "sw_vers", "-productVersion"); err == nil {
		info.Kernel = strings.TrimSpace(v)
	} else if v, err := run(ctx, "sysctl", "-n", "kern.osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(v)
	}
	// kern.boottime={ sec = 1700000000, usec = 0 } ... 由 boottime 反推 uptime
	if v, err := run(ctx, "sysctl", "-n", "kern.boottime"); err == nil {
		if i := strings.Index(v, "sec = "); i >= 0 {
			f := strings.Fields(v[i+6:])
			if len(f) > 0 {
				sec := strings.TrimSuffix(f[0], ",")
				if bt, err := strconv.ParseInt(sec, 10, 64); err == nil {
					info.UpTimeSec = nowSec() - bt
				}
			}
		}
	}
	info.Elevated = os.Geteuid() == 0
	return info, nil
}

func (darwinProvider) Services(ctx context.Context) ([]ServiceState, error) {
	out, err := run(ctx, "launchctl", "list")
	if err != nil {
		return nil, err
	}
	return parseLaunchctl(out), nil
}

// parseLaunchctl 解析 launchctl list：PID<TAB>ExitStatus<TAB>Label
func parseLaunchctl(out string) []ServiceState {
	var res []ServiceState
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Split(ln, "\t")
		if len(f) < 3 {
			continue
		}
		st := ServiceState{Name: strings.TrimSpace(f[2])}
		pid := strings.TrimSpace(f[0])
		switch {
		case pid == "-" && strings.TrimSpace(f[1]) != "0":
			st.Status = "failed"
			st.Detail = "exit=" + strings.TrimSpace(f[1])
		case pid == "-":
			st.Status = "stopped"
		default:
			st.Status = "running"
			st.Detail = "pid=" + pid
		}
		res = append(res, st)
		if len(res) >= 200 {
			break
		}
	}
	return res
}

func (darwinProvider) Processes(ctx context.Context, limit int) ([]ProcInfo, error) {
	if limit <= 0 {
		limit = 200
	}
	out, err := run(ctx, "ps", "-axo", "pid=,ppid=,user=,comm=")
	if err != nil {
		return nil, err
	}
	return parsePS(out, limit), nil
}

// parsePS 解析 ps -axo pid,ppid,user,comm 的空白对齐输出。
func parsePS(out string, limit int) []ProcInfo {
	var res []ProcInfo
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 4 {
			continue
		}
		pid, err1 := strconv.Atoi(f[0])
		ppid, err2 := strconv.Atoi(f[1])
		if err1 != nil || err2 != nil {
			continue
		}
		res = append(res, ProcInfo{PID: pid, PPID: ppid, User: f[2], Name: f[3], Exe: f[3]})
		if len(res) >= limit {
			break
		}
	}
	return res
}

func (darwinProvider) ListeningPorts(ctx context.Context) ([]PortInfo, error) {
	out, err := run(ctx, "netstat", "-an", "-p", "tcp")
	if err != nil {
		return nil, err
	}
	var res []PortInfo
	for _, ln := range strings.Split(out, "\n") {
		if !strings.Contains(ln, "LISTEN") {
			continue
		}
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		addr, portStr, ok := splitAddrPort(f[3])
		if !ok {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port == 0 {
			continue
		}
		res = append(res, PortInfo{Proto: "tcp", Addr: addr, Port: port})
		if len(res) >= 300 {
			break
		}
	}
	return res, nil
}

func (darwinProvider) Firewall(ctx context.Context) (FirewallState, error) {
	fs := FirewallState{Backend: "pf", DefaultIngress: "unknown", DefaultEgress: "unknown"}
	// 应用防火墙（socketfilterfw）状态：1=on 0=off
	if v, err := run(ctx, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"); err == nil {
		if strings.Contains(v, "enabled") {
			fs.Enabled = true
			fs.Backend = "socketfilterfw"
		}
	}
	// pf 是否启用
	if v, err := run(ctx, "pfctl", "-s", "info"); err == nil {
		if strings.Contains(v, "Status: Enabled") {
			fs.Enabled = true
			fs.Backend = "pf"
		}
	} else {
		fs.Note = "读取 pf 需要 root"
	}
	// D2 优化项：alf globalstate（应用层防火墙主开关）用 defaults 读配置文件，
	// 不需要 root：0=关闭 1=特定服务 2=全部服务。比 socketfilterfw 输出更可靠，
	// 且在 socketfilterfw 探测失败时兜底。
	if v, err := run(ctx, "defaults", "read", "/Library/Preferences/com.apple.alf", "globalstate"); err == nil {
		switch strings.TrimSpace(v) {
		case "0":
			fs.Enabled = false
			if fs.Backend == "pf" {
				fs.Backend = "pf+alf"
			} else {
				fs.Backend = "alf"
			}
		case "1", "2":
			fs.Enabled = true
			if fs.Backend == "pf" || fs.Backend == "socketfilterfw" {
				fs.Backend = fs.Backend + "+alf"
			} else {
				fs.Backend = "alf"
			}
		}
		fs.Note = "alf globalstate=" + strings.TrimSpace(v) + "（defaults 免 root 读取）"
	}
	return fs, nil
}

func (darwinProvider) SecurityEvents(ctx context.Context, max int) ([]EventRecord, error) {
	if max <= 0 {
		max = 50
	}
	// log show 是 ASL 的现代入口；--last 5m 限定窗口，避免扫全量日志
	out, err := run(ctx, "log", "show", "--last", "5m", "--style", "syslog",
		"--predicate", `process == "sshd" OR process == "sudo" OR process == "authd"`)
	if err != nil {
		// D1 优化项：统一日志采集失败大概率是 TCC 未授权（终端没有"完全磁盘访问"），
		// 显式区分，不冒充空结果
		return nil, fmt.Errorf("%w: log show 失败（通常需要在 系统设置→隐私与安全性 中给终端完全磁盘访问权限）：%v", ErrNoPermission, err)
	}
	var res []EventRecord
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "Timestamp") {
			continue
		}
		rec := EventRecord{Source: "asl", Level: "info", Message: ln}
		if len(ln) > 15 {
			rec.Time = parseISOish(strings.Replace(ln[:15], " ", "T", 1))
		}
		if strings.Contains(strings.ToLower(ln), "fail") || strings.Contains(ln, "denied") {
			rec.Level = "warn"
		}
		res = append(res, rec)
		if len(res) >= max {
			break
		}
	}
	return res, nil
}

var _ = user.Current // 保留 os/user 供后续 uid→用户名映射使用
