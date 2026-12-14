//go:build windows

package hostguard

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Windows 侧不直接读 WFP 过滤器：微软明确说明枚举过滤器无法证明
// "某进程所有出站都被阻断"，所以只取策略层 + 监听面，把"生效"交给 canary。
func collectPlatform(r *Report) {
	r.Kernel = psOut(`(Get-CimInstance Win32_OperatingSystem).Version`)
	r.Firewall = windowsFirewall()
	r.Listeners = windowsListeners()
}

func windowsFirewall() FirewallState {
	fs := FirewallState{Framework: "wfp", DefaultInbound: "unknown", DefaultOutbound: "unknown"}
	// 枚举值在不同系统上可能被序列化成数字（如 4=Block、2=Allow），
	// 统一先转成字符串再解析，避免版本差异把"阻断"读成"未知"。
	//
	// 规则数不再走 Get-NetFirewallRule：ActiveStore 是 RSOP，规则一多就要枚举十几秒，
	// 原来单独一次 12s 超时的调用经常被 kill，结果被写成 rule_count=0（假数据）。
	// 改为读注册表本机策略存储的 value 数，毫秒级；GPO/AppIso 规则不计入，JSON 里用 rule_source 标明。
	out := psOut(`$key='HKLM:\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules'
$rc=-1
try { $names=(Get-Item -LiteralPath $key -ErrorAction Stop).GetValueNames(); $rc=@($names | Where-Object { $_ -notlike 'PS*' }).Count } catch { $rc=-1 }
$p = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name,
  @{n='Enabled';e={"$($_.Enabled)"}},
  @{n='In';e={"$($_.DefaultInboundAction)"}},
  @{n='Out';e={"$($_.DefaultOutboundAction)"}})
[pscustomobject]@{Profiles=$p; RuleCount=$rc; RuleSource='registry'} | ConvertTo-Json -Compress -Depth 5`)
	payload, err := parseWindowsFirewallPayload(out)
	if err != nil {
		fs.Detail = "无法读取防火墙配置: [" + truncate(out, 160) + "]"
		return fs
	}
	fs.Known = true
	fs.Enabled = true
	in, outb := "deny", "deny" // 只有全部 profile 都 deny 才叫 deny
	for _, p := range payload.Profiles {
		if normalizeWinEnabled(p.Enabled) == "false" {
			fs.Enabled = false
		}
		if normalizeWinAction(p.In) == "allow" {
			in = "allow"
		}
		if normalizeWinAction(p.Out) == "allow" {
			outb = "allow"
		}
	}
	fs.DefaultInbound, fs.DefaultOutbound = in, outb
	if payload.RuleCount >= 0 {
		fs.RuleCount = payload.RuleCount
		fs.RuleSource = payload.RuleSource
	}
	fs.Persistent = true // 策略由系统服务持久保存
	return fs
}

func windowsListeners() []Listener {
	out := psOut(`$c = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  Where-Object { $_.LocalAddress -notin @('127.0.0.1','::1') } |
  Select-Object LocalAddress,LocalPort)
$c | ConvertTo-Json -Compress`)
	if out == "" {
		return []Listener{}
	}
	var raw []struct {
		LocalAddress string
		LocalPort    int
	}
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return []Listener{}
	}
	var ls []Listener
	for _, c := range raw {
		ls = append(ls, Listener{Proto: "tcp", Addr: c.LocalAddress, Port: c.LocalPort, Public: c.LocalAddress != "127.0.0.1" && c.LocalAddress != "::1"})
	}
	return ls
}

func psOut(script string) string {
	exe := `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	if _, err := os.Stat(exe); err != nil {
		exe = "powershell.exe"
	}
	// -Command 在跨进程、含换行/嵌套引号时容易被二次解析吞掉输出；
	// -EncodedCommand 走 UTF-16LE base64，参数只过一个通道，最稳。
	// v5.5.84: 去掉 -ExecutionPolicy Bypass。执行策略只约束脚本文件，
	// 不约束 -EncodedCommand，这里本来就不需要绕过；留着只会给杀软
	// 启发式多一个"绕过执行策略"的特征串。
	cmd := exec.Command(exe, "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePS(script))
	// 必须分开接：PowerShell 在重定向时会把它自己的错误/进度流以 CLIXML 写到 stderr，
	// 混进 stdout 会让 "#< CLIXML" 前缀毁掉 JSON 解析。
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		return ""
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			msg := strings.TrimSpace(strings.ReplaceAll(stderr.String(), "\x00", ""))
			if msg == "" {
				msg = err.Error()
			}
			return "ERR:" + msg
		}
		return strings.TrimSpace(strings.ReplaceAll(stdout.String(), "\x00", ""))
	case <-time.After(12 * time.Second):
		_ = cmd.Process.Kill()
		<-done
		return ""
	}
}

func encodePS(script string) string {
	// PowerShell 要求 UTF-16LE 的 base64
	buf := make([]byte, 0, len(script)*2)
	for _, r := range script {
		if r > 0xFFFF {
			r = 0xFFFD // 补充平面用替代符，脚本里不需要
		}
		buf = append(buf, byte(r), byte(r>>8))
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
