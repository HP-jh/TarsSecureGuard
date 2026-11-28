//go:build android

package platform

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// androidProvider 面向 Android 原生二进制（非 Java 层）。
//
// Android 的 init 系统没有 systemctl/launchctl，服务状态通过属性系统暴露：
// 每个 init 服务都有 init.svc.<name> 属性，值为 running/stopped/restarting。
// 这是 Android 平台与其它三平台最大的结构性差异，本实现按属性通道采集。
type androidProvider struct{}

func currentProvider() Provider { return androidProvider{} }

func (androidProvider) Name() string { return "android" }

func (androidProvider) Capabilities() Capabilities {
	return Capabilities{Services: true, Processes: true, Ports: true, Firewall: true, SecurityEvents: true}
}

func (androidProvider) SystemInfo(ctx context.Context) (SystemInfo, error) {
	info := SystemInfo{OS: "android", Arch: archName(), InitSystem: "init.rc", UpTimeSec: -1}
	out, err := run(ctx, "getprop")
	if err == nil {
		props := parseGetprop(out)
		info.Kernel = strings.TrimSpace(props["ro.build.version.release"] + " / " + props["ro.build.version.sdk"])
		info.Hostname = props["net.hostname"]
		if info.Hostname == "" {
			info.Hostname = props["ro.product.model"]
		}
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		if f := strings.Fields(string(b)); len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil {
				info.UpTimeSec = int64(v)
			}
		}
	}
	info.Elevated = os.Geteuid() == 0
	return info, nil
}

func (androidProvider) Services(ctx context.Context) ([]ServiceState, error) {
	out, err := run(ctx, "getprop")
	if err != nil {
		return nil, err
	}
	props := parseGetprop(out)
	var res []ServiceState
	for k, v := range props {
		if !strings.HasPrefix(k, "init.svc.") {
			continue
		}
		st := ServiceState{Name: strings.TrimPrefix(k, "init.svc.")}
		switch v {
		case "running":
			st.Status = "running"
			st.Enabled = true
		case "restarting":
			st.Status = "failed"
			st.Enabled = true
		default:
			st.Status = "stopped"
		}
		res = append(res, st)
		if len(res) >= 200 {
			break
		}
	}
	return res, nil
}

func (androidProvider) Processes(ctx context.Context, limit int) ([]ProcInfo, error) {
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
		b, err := os.ReadFile("/proc/" + e.Name() + "/status")
		if err != nil {
			continue
		}
		pi := ProcInfo{PID: pid}
		for _, ln := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(ln, "Name:") {
				pi.Name = strings.TrimSpace(strings.TrimPrefix(ln, "Name:"))
			} else if strings.HasPrefix(ln, "PPid:") {
				pi.PPID, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ln, "PPid:")))
			}
		}
		res = append(res, pi)
	}
	return res, nil
}

func (androidProvider) ListeningPorts(ctx context.Context) ([]PortInfo, error) {
	// 优先读内核接口表（无需 ss 工具，Android 常无 ss）
	for _, proto := range []struct{ file, name string }{
		{"/proc/net/tcp", "tcp"}, {"/proc/net/tcp6", "tcp6"},
		{"/proc/net/udp", "udp"}, {"/proc/net/udp6", "udp6"},
	} {
		b, err := os.ReadFile(proto.file)
		if err != nil {
			continue
		}
		if res := parseProcNet(string(b), proto.name); len(res) > 0 {
			return res, nil
		}
	}
	// 回退到 ss
	if hasCmd("ss") {
		out, err := run(ctx, "ss", "-tuln")
		if err == nil {
			return parseSSOrNetstat(out), nil
		}
	}
	// C1 优化项：Android 上 ss/netstat 常被裁剪，显式报错而不是空结果
	return nil, fmt.Errorf("%w: ss 与 netstat 均不可用（Android 通常裁剪了 net-tools）", ErrUnavailable)
}

func (androidProvider) Firewall(ctx context.Context) (FirewallState, error) {
	fs := FirewallState{Backend: "iptables", DefaultIngress: "unknown", DefaultEgress: "unknown"}
	if os.Geteuid() != 0 {
		fs.Note = "Android 读取 iptables 需要 root；普通应用无此权限"
		return fs, nil
	}
	out, err := run(ctx, "iptables", "-S")
	if err != nil {
		fs.Note = "iptables 不可用（可能已被裁剪或使用 eBPF 后端）"
		return fs, nil
	}
	fs.Enabled = strings.TrimSpace(out) != ""
	fs.RuleCount = strings.Count(out, "\n")
	fs.DefaultIngress = iptPolicy(out, "INPUT")
	fs.DefaultEgress = iptPolicy(out, "OUTPUT")
	return fs, nil
}

func (androidProvider) SecurityEvents(ctx context.Context, max int) ([]EventRecord, error) {
	if max <= 0 {
		max = 50
	}
	out, err := run(ctx, "logcat", "-d", "-t", strconv.Itoa(max), "-v", "time")
	if err != nil {
		return nil, err
	}
	var res []EventRecord
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "---------") {
			continue
		}
		rec := EventRecord{Source: "logcat", Level: "info", Message: ln}
		lower := strings.ToLower(ln)
		if strings.Contains(lower, " e ") || strings.Contains(lower, "fail") {
			rec.Level = "warn"
		}
		res = append(res, rec)
		if len(res) >= max {
			break
		}
	}
	return res, nil
}
