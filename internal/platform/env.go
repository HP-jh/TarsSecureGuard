package platform

import "os"

// subprocessEnvKeep 是子进程唯一允许继承的环境变量白名单。
//
// 只保留定位系统工具、临时目录、用户配置目录所需的最小集合；任何包含
// 凭据语义的变量（AWS_SECRET_ACCESS_KEY、OPENAI_API_KEY、GITHUB_TOKEN 等）
// 一律不继承。新增变量必须同时回答两个问题：
//  1. 子进程没有它是否无法启动？
//  2. 它是否可能携带密钥、令牌或用户隐私？
//
// 需要给子进程注入配置时，用 MinimalEnv("KEY=value") 显式追加，不要退回
// os.Environ()。
var subprocessEnvKeep = []string{
	"PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP",
	"SystemRoot", "SYSTEMROOT", "windir", "WINDIR", "SystemDrive", "SYSTEMDRIVE",
	"ComSpec", "COMSPEC", "PATHEXT", "USERPROFILE", "APPDATA", "LOCALAPPDATA",
	"LANG", "LC_ALL", "TZ",
}

// MinimalEnv 返回子进程的最小环境变量集合，并追加调用方显式提供的
// "KEY=value" 项（extra 直接拼接，不做转义）。
//
// 这是全仓子进程环境策略的唯一入口：internal/platform 的执行器、
// pkg/mcp 的 MCP 子进程、sidecarHub 的外置模块都走这里。不要在别处再写
// os.Environ() —— 那会把网关进程里的 provider key 透传给第三方程序。
func MinimalEnv(extra ...string) []string {
	out := make([]string, 0, len(subprocessEnvKeep)+len(extra))
	for _, k := range subprocessEnvKeep {
		if v, ok := os.LookupEnv(k); ok && v != "" {
			out = append(out, k+"="+v)
		}
	}
	out = append(out, extra...)
	return out
}

// minimalEnv 保留旧调用点，语义与 MinimalEnv() 完全一致。
func minimalEnv() []string { return MinimalEnv() }
