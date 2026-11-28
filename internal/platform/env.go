package platform

import "os"

// minimalEnv 只保留定位系统工具所需的最小环境，避免把用户的凭据类变量
// （如 AWS_SECRET_ACCESS_KEY）泄漏给被调用的子进程。
func minimalEnv() []string {
	keep := []string{"PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP",
		"SystemRoot", "windir", "ComSpec", "PATHEXT"}
	out := make([]string, 0, len(keep))
	for _, k := range keep {
		if v, ok := os.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}
