// Package hostguard：agent 进程环境变量里的密钥检查。
//
// 为什么单独做：防火墙管的是"能不能出去"，管不了"密钥就摆在子进程环境里"。
// AI agent 的惯例是把 API key 塞进 env 传给 MCP server / 工具子进程，
// 一次 `ps e`、一份崩溃 dump、一个打了环境变量的日志，就等于把密钥送出去了。
// 这里只输出"哪个进程里有哪类变量名"，从不读取、打印或落盘变量值。
package hostguard

import "strings"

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
