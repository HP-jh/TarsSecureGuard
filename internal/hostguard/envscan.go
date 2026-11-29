// Package hostguard：agent 进程环境变量里的密钥检查。
//
// 为什么单独做：防火墙管的是"能不能出去"，管不了"密钥就摆在子进程环境里"。
// AI agent 的惯例是把 API key 塞进 env 传给 MCP server / 工具子进程，
// 一次 `ps e`、一份崩溃 dump、一个打了环境变量的日志，就等于把密钥送出去了。
// 这里只输出"哪个进程里有哪类变量名"，从不读取、打印或落盘变量值。
package hostguard

import (
	"fmt"
	"sort"
	"strings"
)

// secretEnvMarkers 是变量名里出现即视为密钥的片段（全大写比较）。
// 刻意不收裸 "KEY"：KEYBOARD_LAYOUT、MONKEY 这类名字会被误伤。
var secretEnvMarkers = []string{
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"PASSWD",
	"CREDENTIAL",
	"API_KEY",
	"APIKEY",
	"ACCESS_KEY",
	"PRIVATE_KEY",
	"SIGNING_KEY",
	"SESSION_KEY",
	"ENCRYPTION_KEY",
}

// secretEnvAllow 是名字像密钥但其实是公开值的白名单。
var secretEnvAllow = []string{
	"_PUBLIC_KEY",
	"PUBLIC_KEY",
	"KEYSTORE_PATH",
}

// EnvMatch 是单个进程的命中结果：只有变量名，没有值。
type EnvMatch struct {
	PID    int      `json:"pid"`
	Binary string   `json:"binary,omitempty"`
	Vars   []string `json:"vars"`
}

// EnvScan 是一次扫描的汇总。
type EnvScan struct {
	UID         int        `json:"uid"`
	Binary      string     `json:"binary,omitempty"`
	PIDsScanned int        `json:"pids_scanned"`
	Matches     []EnvMatch `json:"matches"`
	Notes       string     `json:"notes,omitempty"`
}

// MatchSecretEnv 从 "K=V" 形式的 environ 里挑出密钥类变量名。
// 值为空的不算泄漏（很多发行版会预留空变量），值本身永不返回。
func MatchSecretEnv(env []string) []string {
	var names []string
	for _, kv := range env {
		if kv == "" {
			continue
		}
		name, val, ok := strings.Cut(kv, "=")
		if !ok || strings.TrimSpace(val) == "" {
			continue
		}
		if isSecretEnvName(name) {
			names = append(names, name)
		}
	}
	return names
}

func isSecretEnvName(name string) bool {
	up := strings.ToUpper(name)
	for _, allow := range secretEnvAllow {
		if strings.HasSuffix(up, allow) {
			return false
		}
	}
	for _, marker := range secretEnvMarkers {
		if strings.Contains(up, marker) {
			return true
		}
	}
	// 收尾的 *_KEY（如 STRIPE_KEY、TSG_KEY），但排除 KEYBOARD 这类非结尾情况。
	return strings.HasSuffix(up, "_KEY")
}

// AttachEnvScan 把一次扫描结果并进 posture 报告，并翻成一条结论。
// 之所以要并进报告而不是只留一个独立命令：单独跑的扫描没人看、也没签名，
// 而 posture 报告是要交给审计/验收的那份证据，密钥形状就该出现在同一份证据里。
// 仍然只有变量名，值不进报告、不进日志。
func AttachEnvScan(r *Report, es EnvScan) {
	if es.PIDsScanned == 0 && len(es.Matches) == 0 {
		// 一个进程都没扫到，不能当成"干净"：不写入报告，避免制造虚假基线。
		return
	}
	r.EnvScan = &es
	if len(es.Matches) == 0 {
		return
	}
	uniq := map[string]struct{}{}
	pids := make([]string, 0, len(es.Matches))
	for _, m := range es.Matches {
		pids = append(pids, fmt.Sprintf("%d", m.PID))
		for _, v := range m.Vars {
			uniq[v] = struct{}{}
		}
	}
	names := make([]string, 0, len(uniq))
	for v := range uniq {
		names = append(names, v)
	}
	sort.Strings(names)
	shown := names
	more := ""
	if len(shown) > 8 {
		shown = shown[:8]
		more = fmt.Sprintf(" 等 %d 个", len(names))
	}
	detail := fmt.Sprintf("%d 个进程带着密钥形状的环境变量：%s%s；涉及 PID %s；共扫 %d 个进程。",
		len(es.Matches), strings.Join(shown, ", "), more, strings.Join(pids, ", "), es.PIDsScanned)
	if es.Notes != "" {
		detail += "（" + es.Notes + "）"
	}
	// 有命中就不能同时留着"未发现高风险项"，否则报告自相矛盾。
	kept := r.Findings[:0]
	for _, f := range r.Findings {
		if f.ID == "BASELINE_OK" {
			continue
		}
		kept = append(kept, f)
	}
	r.Findings = kept
	r.Findings = append(r.Findings, Finding{
		ID:     "ENV_SECRET_EXPOSED",
		Level:  "high",
		Title:  fmt.Sprintf("%d 个进程的环境变量里存在密钥形状变量", len(es.Matches)),
		Detail: detail,
		Advice: "密钥别走环境变量：改成 mounted 文件或运行期从密钥库注入，且只给真正需要它的进程；子进程默认继承父进程全部环境，等于自动扩散。",
	})
}
