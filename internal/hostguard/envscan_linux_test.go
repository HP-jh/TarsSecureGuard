//go:build linux && !android

package hostguard

import (
	"os"
	"testing"
)

func TestScanAgentEnvSelf(t *testing.T) {
	// 扫自己这一 UID：必须能读到进程，且结果里绝不能出现变量值。
	res, err := ScanAgentEnv(os.Getuid(), "")
	if err != nil {
		t.Fatalf("扫描自身 UID 失败: %v", err)
	}
	if res.PIDsScanned == 0 {
		t.Fatal("一个进程都没读到，扫描路径有问题")
	}
	for _, m := range res.Matches {
		if m.PID <= 0 || len(m.Vars) == 0 {
			t.Fatalf("命中项结构不完整: %+v", m)
		}
		for _, v := range m.Vars {
			if v == "" || v == "=" {
				t.Fatalf("变量名不合法: %q", v)
			}
		}
	}
}

func TestProcRealUIDSelf(t *testing.T) {
	if got := procRealUID(os.Getpid()); got != os.Getuid() {
		t.Fatalf("自身 real uid 读错: got=%d want=%d", got, os.Getuid())
	}
}
