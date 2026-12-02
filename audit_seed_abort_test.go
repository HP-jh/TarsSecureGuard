// audit_seed_abort_test.go —— v5.5.31：续链种子（写路径）读取中止必须 fail-closed。
//
// 背景：v5.5.30 修的是"验签/导出"两条读路径。写路径 auditV2SeedFor 同根：
// 它扫末行找链头，却不看 Scanner.Err()。当日文件里有一条超过单行上限的行时，
// 扫描会在那里中止，last 退回更早的一条完整行，于是新条目被接到"读得到的那条"
// 后面——链悄悄跨过读不到的内容，写者认为续链成功，验签者看到断链。
// 这里钉住：种子读取中止时，链头必须换成中断标记，绝不接在最后一条可读行上。

package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

// reseedAuditState 模拟进程重启 / 跨天：丢掉内存里的链头，强制下次写入重新读文件种种子。
func reseedAuditState(t *testing.T) {
	t.Helper()
	auditV2Mu.Lock()
	defer auditV2Mu.Unlock()
	if auditV2File != nil {
		if err := auditV2File.Close(); err != nil {
			t.Fatalf("关闭审计文件: %v", err)
		}
		auditV2File = nil
	}
	auditV2Day = ""
	auditV2Seq = 0
	auditV2PrevHash = auditV2Genesis
}

// auditEntryAt 取文件第 idx 条（0 起）可解析条目。超长行用按行切分读，避免再撞单行上限。
func auditEntryAt(t *testing.T, path string, idx int) AuditV2Entry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读审计文件: %v", err)
	}
	lines := strings.Split(string(raw), "\n")
	n := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var e AuditV2Entry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue // 超长/损坏行不计入
		}
		if n == idx {
			return e
		}
		n++
	}
	t.Fatalf("文件里没有第 %d 条条目（共 %d 条）", idx, n)
	return AuditV2Entry{}
}

// lastWrittenEntry 取文件最后一行（追加顺序保证它就是最新一条）。
func lastWrittenEntry(t *testing.T, path string) AuditV2Entry {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读审计文件: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	var e AuditV2Entry
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &e); err != nil {
		t.Fatalf("末行不是合法条目: %v", err)
	}
	return e
}

// TestAuditSeedAbortsOnOversizeTail：末行超限时种子必须报中止，且链头不得等于最后一条可读条目的 hash。
func TestAuditSeedAbortsOnOversizeTail(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 2)
	second := auditEntryAt(t, auditDayFile(d), 1)
	appendOversizeLine(t, auditDayFile(d))
	reseedAuditState(t)

	seq, prev, reason := auditV2SeedFor(time.Now().Format("2006-01-02"))
	if reason == "" {
		t.Fatal("扫描被超长行中止却没报中止，写路径会把链接在读不到的内容之前")
	}
	if seq != second.Seq {
		t.Fatalf("seq 应接着最后一条完整行（%d），got %d", second.Seq, seq)
	}
	if prev == second.Hash {
		t.Fatal("链头被悄悄接到最后一条可读行上：这正是要禁止的静默续链")
	}
	if len(prev) != 64 {
		t.Fatalf("中断标记应是 64 位十六进制，got %q", prev)
	}
	if !strings.Contains(reason, "续链种子读取中止") || !strings.Contains(reason, "链断裂") {
		t.Fatalf("中止说明要讲清后果，got %q", reason)
	}
}

// TestAuditSeedCleanFileIsIntact：干净文件不误报，链头就是末条 hash。
func TestAuditSeedCleanFileIsIntact(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 3)
	last := auditEntryAt(t, auditDayFile(d), 2)
	reseedAuditState(t)

	seq, prev, reason := auditV2SeedFor(time.Now().Format("2006-01-02"))
	if reason != "" {
		t.Fatalf("干净文件不该报中止，got %q", reason)
	}
	if seq != last.Seq || prev != last.Hash {
		t.Fatalf("种子应等于末条（seq=%d hash=%s），got seq=%d hash=%s", last.Seq, last.Hash, seq, prev)
	}
}

// TestAuditWriteAfterAbortDoesNotHideGap：中止后照常写新条目，但它的 prev_hash 必须是中断标记，
// 让下一次验签在断点处显形，而不是把中间读不到的内容"抹平"。
func TestAuditWriteAfterAbortDoesNotHideGap(t *testing.T) {
	d := auditSandbox(t)
	writeAuditN(t, 2)
	second := auditEntryAt(t, auditDayFile(d), 1)
	appendOversizeLine(t, auditDayFile(d))
	reseedAuditState(t)

	auditV2Write("AFTER_ABORT", "*", "", "tester", "127.0.0.1", "detail", "")

	last := lastWrittenEntry(t, auditDayFile(d))
	if last.Action != "AFTER_ABORT" {
		t.Fatalf("重启后写入失败，末条 action=%q", last.Action)
	}
	if last.PrevHash == second.Hash {
		t.Fatal("新条目接在了最后一条可读行上，链会跨过读不到的内容")
	}
	if last.Seq != second.Seq+1 {
		t.Fatalf("seq 应顺延为 %d，got %d", second.Seq+1, last.Seq)
	}
}
