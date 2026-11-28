//go:build windows

package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type windowsProvider struct{}

func currentProvider() Provider { return windowsProvider{} }

func (windowsProvider) Name() string { return "windows" }

func (windowsProvider) Capabilities() Capabilities {
	return Capabilities{Services: true, Processes: true, Ports: true, Firewall: true, SecurityEvents: true}
}

// psExe 选择可用的 PowerShell 宿主：优先 Windows PowerShell 5.1（系统自带），
// 其次 PowerShell 7。两者命令语法在本包使用的子集上一致。
func psExe() string {
	if hasCmd("powershell.exe") {
		return "powershell.exe"
	}
	if hasCmd("powershell") {
		return "powershell"
	}
	if hasCmd("pwsh") {
		return "pwsh"
	}
	return ""
}

// psJSON 执行一段固定的 PowerShell 脚本并返回其 JSON 输出。
//
// 脚本内容必须是不含任何外部输入的常量字面量——参数一律由调用方以固定字符串给出，
// 不接受用户数据拼接，从源头上消灭注入面。
func psJSON(ctx context.Context, script string) (string, error) {
	exe := psExe()
	if exe == "" {
		return "", ErrNoPowerShell
	}
	// 统一 UTF-8 输出，避免中文主机名被 UTF-16 打乱
	wrapped := "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;" + script
	out, err := run(ctx, exe, "-NoProfile", "-NonInteractive", "-NoLogo", "-Command", wrapped)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (windowsProvider) SystemInfo(ctx context.Context) (SystemInfo, error) {
	info := SystemInfo{OS: "windows", Arch: archName(), InitSystem: "scm", UpTimeSec: -1}
	if h, err := os.Hostname(); err == nil {
		info.Hostname = h
	}
	out, err := psJSON(ctx, `$o=Get-CimInstance Win32_OperatingSystem;`+
		`@{Caption=$o.Caption;Version=$o.Version;Build=$o.BuildNumber;LastBoot=$o.LastBootUpTime.ToString('o')}|ConvertTo-Json -Compress`)
	if err == nil {
		var v struct {
			Caption  string
			Version  string
			Build    string
			LastBoot string
		}
		if json.Unmarshal([]byte(singleJSON(out)), &v) == nil {
			info.Kernel = strings.TrimSpace(v.Version + " (" + v.Build + ")")
			if t := parseISOish(strings.Replace(v.LastBoot, "Z", "", 1)); !t.IsZero() {
				info.UpTimeSec = nowSec() - t.Unix()
			}
		}
	}
	// 管理员判定：IsInRole(Administrator)
	if v, err := psJSON(ctx, `([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)`); err == nil {
		info.Elevated = strings.EqualFold(strings.TrimSpace(v), "True")
	}
	return info, nil
}

func (windowsProvider) Processes(ctx context.Context, limit int) ([]ProcInfo, error) {
	if limit <= 0 {
		limit = 200
	}
	// tasklist 原生、快；PPID 与签名留给后续 PowerShell 增量补全
	out, err := run(ctx, "tasklist", "/fo", "csv", "/v", "/n", strconv.Itoa(limit))
	if err != nil {
		return nil, err
	}
	return parseTasklistCSV(out, limit), nil
}

func (windowsProvider) ListeningPorts(ctx context.Context) ([]PortInfo, error) {
	out, err := run(ctx, "netstat", "-ano")
	if err != nil {
		return nil, err
	}
	var res []PortInfo
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(ln))
		if len(f) < 5 {
			continue
		}
		proto := strings.ToLower(f[0])
		if proto != "tcp" && proto != "udp" {
			continue
		}
		if f[3] != "LISTENING" {
			continue
		}
		addr, portStr, ok := splitAddrPort(f[1])
		if !ok {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port == 0 {
			continue
		}
		pid, _ := strconv.Atoi(f[4])
		res = append(res, PortInfo{Proto: proto, Addr: addr, Port: port, PID: pid})
		if len(res) >= 300 {
			break
		}
	}
	return res, nil
}

func (windowsProvider) Firewall(ctx context.Context) (FirewallState, error) {
	fs := FirewallState{Backend: "netsh", DefaultIngress: "unknown", DefaultEgress: "unknown"}
	out, err := run(ctx, "netsh", "advfirewall", "show", "allprofiles")
	if err != nil {
		fs.Note = "读取防火墙配置需要管理员权限"
		return fs, nil
	}
	upper := strings.ToUpper(out)
	fs.Enabled = strings.Contains(upper, "STATE                                 ON") ||
		strings.Contains(upper, "STATE                                 \tON")
	// 任一 profile 为 ON 即视为启用
	for _, ln := range strings.Split(out, "\n") {
		u := strings.ToUpper(strings.TrimSpace(ln))
		if strings.HasPrefix(u, "STATE") && strings.HasSuffix(u, "ON") {
			fs.Enabled = true
		}
		if strings.HasPrefix(u, "FIREWALL POLICY") {
			if strings.Contains(u, "BLOCKINBOUND") {
				fs.DefaultIngress = "deny"
			} else if strings.Contains(u, "ALLOWINBOUND") {
				fs.DefaultIngress = "allow"
			}
			if strings.Contains(u, "ALLOWOUTBOUND") {
				fs.DefaultEgress = "allow"
			} else if strings.Contains(u, "BLOCKOUTBOUND") {
				fs.DefaultEgress = "deny"
			}
		}
		if strings.HasPrefix(u, "RULE") {
			fs.RuleCount++
		}
	}
	return fs, nil
}

func (windowsProvider) SecurityEvents(ctx context.Context, max int) ([]EventRecord, error) {
	if max <= 0 {
		max = 50
	}
	// W2 优化项：Security 通道需要管理员；无权限时按序降级——
	//   Security → Windows Defender/Operational → System（普通用户可读）
	// 每一级都真实尝试过，全部失败才显式报 ErrNoPermission，
	// 绝不静默返回空（空会被上层误读成"没有任何安全事件"）。
	out, err := run(ctx, "wevtutil", "qe", "Security", "/c:"+strconv.Itoa(max),
		"/rd:true", "/f:text")
	if err == nil && strings.TrimSpace(out) != "" {
		return parseWevtutilText(out, max), nil
	}
	// 降级 1：Defender Operational 通道（恶意软件检测/实时防护事件，普通用户可读）
	out, err = run(ctx, "wevtutil", "qe", "Microsoft-Windows-Windows Defender/Operational",
		"/c:"+strconv.Itoa(max), "/rd:true", "/f:text")
	if err == nil && strings.TrimSpace(out) != "" {
		return parseWevtutilText(out, max), nil
	}
	// 降级 2：System 通道（服务崩溃/驱动加载等，普通用户可读）
	out, err = run(ctx, "wevtutil", "qe", "System", "/c:"+strconv.Itoa(max),
		"/rd:true", "/f:text")
	if err == nil && strings.TrimSpace(out) != "" {
		return parseWevtutilText(out, max), nil
	}
	return nil, fmt.Errorf("%w: Security/Defender/System 通道均不可读（通常需要管理员权限）", ErrNoPermission)
}

func (windowsProvider) Services(ctx context.Context) ([]ServiceState, error) {
	out, err := psJSON(ctx, `Get-Service|Select-Object Name,Status,StartType|ConvertTo-Json -Compress -Depth 3`)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		Name      string
		Status    int
		StartType int
	}
	if json.Unmarshal([]byte(out), &raw) != nil {
		var one struct {
			Name      string
			Status    int
			StartType int
		}
		if json.Unmarshal([]byte(out), &one) != nil {
			// C1：PowerShell 输出结构异常必须显式报错，不能冒充"没有服务"
			return nil, fmt.Errorf("%w: Get-Service 输出无法解析", ErrUnavailable)
		}
		raw = append(raw, one)
	}
	res := make([]ServiceState, 0, len(raw))
	for _, r := range raw {
		st := ServiceState{Name: r.Name}
		switch r.Status {
		case 4:
			st.Status = "running"
		case 1:
			st.Status = "stopped"
		default:
			st.Status = "unknown"
		}
		// StartType 2=Automatic 3=Manual 4=Disabled
		st.Enabled = r.StartType == 2
		res = append(res, st)
		if len(res) >= 250 {
			break
		}
	}
	return res, nil
}
