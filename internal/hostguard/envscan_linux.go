//go:build linux && !android

package hostguard

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ScanAgentEnv 扫描指定 UID（可选再限定到某个可执行文件）的进程环境变量。
//
// 只读变量名：读 /proc/<pid>/environ 是为了过滤"值为空"的预留变量，
// 命中结果里只有名字，值既不打印也不落盘。
// 读不到 environ（别的 UID 且非 root）时跳过该进程，并在 Notes 里说明"有进程读不到"，
// 不把"读不到"当成"干净"。
func ScanAgentEnv(uid int, binary string) (EnvScan, error) {
	res := EnvScan{UID: uid, Binary: binary, Matches: []EnvMatch{}}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return res, fmt.Errorf("读 /proc 失败: %w", err)
	}
	denied := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !e.IsDir() {
			continue
		}
		if uid >= 0 && procRealUID(pid) != uid {
			continue
		}
		exe, _ := os.Readlink(filepath.Join("/proc", e.Name(), "exe"))
		if binary != "" && !sameBinary(exe, binary) {
			continue
		}
		env, err := os.ReadFile(filepath.Join("/proc", e.Name(), "environ"))
		if err != nil {
			denied++
			continue
		}
		res.PIDsScanned++
		if names := MatchSecretEnv(strings.Split(string(env), "\x00")); len(names) > 0 {
			res.Matches = append(res.Matches, EnvMatch{PID: pid, Binary: exe, Vars: names})
		}
	}
	if denied > 0 {
		res.Notes = fmt.Sprintf("%d 个进程的 environ 读不到（权限不足），结论只覆盖可读进程", denied)
	}
	return res, nil
}

// procRealUID 取 /proc/<pid>/status 的 Uid 行第一个字段（real uid）。
func procRealUID(pid int) int {
	b, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "status"))
	if err != nil {
		return -1
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "Uid:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return -1
		}
		n, err := strconv.Atoi(fields[1])
		if err != nil {
			return -1
		}
		return n
	}
	return -1
}

// sameBinary 允许 /proc/<pid>/exe 带 " (deleted)" 后缀，也允许只给文件名。
func sameBinary(exe, want string) bool {
	exe = strings.TrimSuffix(exe, " (deleted)")
	if exe == "" {
		return false
	}
	if filepath.Clean(exe) == filepath.Clean(want) {
		return true
	}
	return filepath.Base(exe) == filepath.Base(want)
}
