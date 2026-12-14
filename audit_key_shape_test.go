//go:build !windows

// 本文件的四个用例都靠 POSIX 权限位构造"不可读/权限过宽"：
// Windows 没有权限位（Chmod 只改只读属性、Mode().Perm() 恒 0666/0777），
// 断言无法成立，整文件在 Windows 上不编译。ACL 适配见 OPTIMIZATION_BACKLOG P1。

package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
)

// v5.5.39：密钥文件只在"确实不存在"时生成。
// 旧行为：文件存在但读不到 32 字节（空文件、半截、被换成目录）→ 直接生成新钥覆盖写，
// 等于一次静默轮换：旧密钥没了，此前所有 HMAC 条目永久不可验，证据链被初始化逻辑销毁。
// 这组用例锁住"存在即不覆盖"，以及写路径在密钥不可用时降级而不是换钥。

func writeKeyFile(t *testing.T, b []byte) {
	t.Helper()
	if err := os.MkdirAll(dirOf(auditKeyPathVar), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditKeyPathVar, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func dirOf(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return "."
}

// TestAuditKeyRefusesToOverwriteShortKey：半截密钥文件不得被静默替换。
func TestAuditKeyRefusesToOverwriteShortKey(t *testing.T) {
	auditSandbox(t)
	writeKeyFile(t, []byte("short"))
	k, err := auditKey()
	if err == nil || len(k) != 0 {
		t.Fatalf("应报错且不返回密钥，实际 err=%v len=%d", err, len(k))
	}
	if !errors.Is(err, errAuditKeyShape) {
		t.Fatalf("错误未指向密钥形状异常: %v", err)
	}
	b, rerr := os.ReadFile(auditKeyPathVar)
	if rerr != nil || string(b) != "short" {
		t.Fatalf("密钥文件被改写: %q %v", string(b), rerr)
	}
}

// TestAuditKeyRefusesToOverwriteEmptyKey：0 字节密钥文件同样不覆盖。
func TestAuditKeyRefusesToOverwriteEmptyKey(t *testing.T) {
	auditSandbox(t)
	writeKeyFile(t, nil)
	if _, err := auditKey(); err == nil {
		t.Fatal("空密钥文件却当首次启动处理")
	}
	st, err := os.Stat(auditKeyPathVar)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 0 {
		t.Fatalf("密钥文件被写入 %d 字节", st.Size())
	}
}

// TestAuditKeyGeneratesOnlyWhenAbsent：确实不存在时才生成，落盘为 v2 容器（载荷 32 字节）。
func TestAuditKeyGeneratesOnlyWhenAbsent(t *testing.T) {
	auditSandbox(t)
	k, err := auditKey()
	if err != nil || len(k) != 32 {
		t.Fatalf("首次启动应生成密钥: err=%v len=%d", err, len(k))
	}
	st, err := os.Stat(auditKeyPathVar)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(auditKeyPathVar)
	if err != nil {
		t.Fatal(err)
	}
	c, derr := keyfile.Decode(raw)
	if derr != nil {
		t.Fatalf("落盘密钥不是 v2 容器（%d 字节）: %v", st.Size(), derr)
	}
	if c.Alg != keyfile.AlgHMACSHA256 || len(c.Payload) != 32 {
		t.Fatalf("容器 alg=%s payload=%d", c.Alg, len(c.Payload))
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("密钥权限 %v，应为 0600", st.Mode().Perm())
	}
}

// TestAuditWriteDegradesWhenKeyUnusable：密钥不可用时写路径降级旧链，且不动密钥文件。
func TestAuditWriteDegradesWhenKeyUnusable(t *testing.T) {
	d := auditSandbox(t)
	writeKeyFile(t, []byte("broken-key"))
	auditV2Write("TEST_EVENT", "*", "", "tester", "127.0.0.1", "detail", "")
	raw, err := os.ReadFile(auditDayFile(d))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), auditAlgHMAC) {
		t.Fatalf("密钥不可用却写了 HMAC 条目: %s", string(raw))
	}
	b, err := os.ReadFile(auditKeyPathVar)
	if err != nil || string(b) != "broken-key" {
		t.Fatalf("写入路径改动了密钥文件: %q %v", string(b), err)
	}
}
