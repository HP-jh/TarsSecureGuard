package main

import (
	"runtime"
	"testing"
)

// Windows 用 ACL 管理访问控制，没有 POSIX 权限位：
//   - os.Chmod(0600) 只改只读属性，不改变谁能访问；
//   - Stat().Mode().Perm() 恒返回 0666/0777，读不出"世界可读/组可读"。
//
// 因此依赖权限位的安全断言在 Windows 上无法成立，跳过而不是让它假失败。
// 真正的 Windows 权限校验要走 ACL（见 docs/OPTIMIZATION_BACKLOG.md P1）。
func skipIfNoPOSIXPerm(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows 无 POSIX 权限位：Chmod 不改 ACL，Mode().Perm() 恒 0666/0777")
	}
}
