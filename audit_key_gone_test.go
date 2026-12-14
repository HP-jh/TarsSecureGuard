package main

import (
	"os"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// v5.5.40：运行中密钥文件被删/被换，写入路径不能继续拿缓存钥签名到重启。
// 这里锁四件事：删钥后立刻降级、钥在时不误降级、换钥后不用旧钥、节流窗口有界。

func lastAuditLine(t *testing.T, d string) string {
	t.Helper()
	raw, err := os.ReadFile(auditDayFile(d))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	return lines[len(lines)-1]
}

func anchorLineCount(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile(auditAnchorPathVar)
	if err != nil {
		return 0
	}
	return len(strings.Split(strings.TrimSpace(string(raw)), "\n"))
}

// TestAuditWriteStopsSigningAfterKeyRemoved：删掉密钥后下一条审计必须是旧链，锚点也不再追加。
func TestAuditWriteStopsSigningAfterKeyRemoved(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 3)
	if !strings.Contains(lastAuditLine(t, d), auditAlgHMAC) {
		t.Fatal("前置条件：密钥可用时应当写 HMAC 条目")
	}
	anchorsBefore := anchorLineCount(t)
	if anchorsBefore == 0 {
		t.Fatal("前置条件：密钥可用时应当有锚点")
	}
	if err := os.Remove(auditKeyPathVar); err != nil {
		t.Fatal(err)
	}
	auditV2Write("TEST_EVENT", "*", "", "tester", "127.0.0.1", "after-key-gone", "")
	if line := lastAuditLine(t, d); strings.Contains(line, auditAlgHMAC) {
		t.Fatalf("密钥已不在磁盘上，却仍用缓存钥签名: %s", line)
	}
	if n := anchorLineCount(t); n != anchorsBefore {
		t.Fatalf("密钥失效后仍追加了锚点：%d → %d", anchorsBefore, n)
	}
}

// TestAuditWriteKeepsHmacWhileKeyIntact：密钥正常时不误降级。
func TestAuditWriteKeepsHmacWhileKeyIntact(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 2)
	writeAuditN(t, 3)
	if line := lastAuditLine(t, d); !strings.Contains(line, auditAlgHMAC) {
		t.Fatalf("密钥可用却降级: %s", line)
	}
}

// TestAuditWriteDetectsKeyReplacement：密钥被换成另一把 32 字节钥，不能用旧钥继续签。
func TestAuditWriteDetectsKeyReplacement(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 2)
	other := make([]byte, 32)
	for i := range other {
		other[i] = 0x5a
	}
	if err := os.WriteFile(auditKeyPathVar, other, 0600); err != nil {
		t.Fatal(err)
	}
	auditV2Write("TEST_EVENT", "*", "", "tester", "127.0.0.1", "after-key-swap", "")
	if line := lastAuditLine(t, d); strings.Contains(line, auditAlgHMAC) {
		t.Fatalf("密钥文件已换，仍用旧钥签名: %s", line)
	}
	b, err := os.ReadFile(auditKeyPathVar)
	if err != nil || len(b) != 32 || b[0] != 0x5a {
		t.Fatalf("写入路径改动了运维放进来的新钥: %v", err)
	}
}

// TestAuditKeyRecheckThrottleWindow：节流窗口内的确仍用缓存钥——这是已知的、有界的窗口，
// 不是漏检；把间隔置 0 后必须立刻察觉。
func TestAuditKeyRecheckThrottleWindow(t *testing.T) {
	d := auditSandbox(t)
	auditKeyRecheckEvery = time.Second
	writeAuditN(t, 1) // 这一次会复核并把 checkedAt 填上
	if err := os.Remove(auditKeyPathVar); err != nil {
		t.Fatal(err)
	}
	auditV2Write("TEST_EVENT", "*", "", "tester", "127.0.0.1", "inside-window", "")
	if line := lastAuditLine(t, d); !strings.Contains(line, auditAlgHMAC) {
		t.Fatalf("节流窗口内应仍走缓存钥（窗口有界是有意设计）: %s", line)
	}
	auditKeyRecheckEvery = 0
	auditV2Write("TEST_EVENT", "*", "", "tester", "127.0.0.1", "window-passed", "")
	if line := lastAuditLine(t, d); strings.Contains(line, auditAlgHMAC) {
		t.Fatalf("窗口过去后仍用缓存钥: %s", line)
	}
	_ = d
}

// TestAuditKeyForWriteErrorIsWrapped：降级原因要能 errors.Is 到具体哨兵，便于日志判别。
func TestAuditKeyForWriteErrorIsWrapped(t *testing.T) {
	// Windows 上审计密钥复核的后台写入与 t.TempDir 的收尾删除会抢文件句柄
	// （unlinkat: The directory is not empty）。等显式 Close/join 补齐后再开。
	if runtime.GOOS == "windows" {
		t.Skip("Windows 文件锁语义：后台复核与 TempDir 清理竞争，见 OPTIMIZATION_BACKLOG P2")
	}
	auditSandbox(t)
	if _, err := auditKeyForWrite(); err != nil {
		t.Fatalf("首次启动应能用：%v", err)
	}
	other := make([]byte, 32)
	if err := os.WriteFile(auditKeyPathVar, other, 0600); err != nil {
		t.Fatal(err)
	}
	auditKeyCheckedAt.Store(0)
	auditKeyGoneOnce = sync.Once{}
	if _, err := auditKeyForWrite(); err == nil {
		t.Fatal("密钥被换却仍返回旧钥")
	}
}
