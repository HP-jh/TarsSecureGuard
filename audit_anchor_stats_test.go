// audit_anchor_stats_test.go —— v5.5.29：锚点文件规模观测（字节/条数/天数/半行）。
// 重点是"只报数、不扫第二遍"：统计必须复用增量索引，不能被观测本身拖成 O(N) 全量读。

package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestAuditAnchorStatsCountsLinesAndDays(t *testing.T) {
	auditSandbox(t)
	resetAuditAnchorIndex()

	body := anchorLineDay("2026-12-01", 1, "m1") + "\n" +
		anchorLineDay("2026-12-02", 7, "m7") + "\n" +
		anchorLineDay("2026-12-02", 8, "m8") + "\n"
	tail := `{"day":"2026-12-02","seq":9`
	writeAnchor(t, auditAnchorPathVar, body+tail)

	st := auditAnchorStats()
	if !st.Exists {
		t.Fatal("锚点文件存在，Exists 应为 true")
	}
	if st.Bytes != int64(len(body+tail)) {
		t.Fatalf("Bytes: got %d want %d", st.Bytes, len(body+tail))
	}
	if st.Lines != 3 {
		t.Fatalf("Lines: got %d want 3（空行/坏行不该计）", st.Lines)
	}
	if st.Days != 2 {
		t.Fatalf("Days: got %d want 2", st.Days)
	}
	if st.TailBytes != int64(len(tail)) {
		t.Fatalf("TailBytes: got %d want %d（末尾半行要如实报）", st.TailBytes, len(tail))
	}
}

func TestAuditAnchorStatsMissingFile(t *testing.T) {
	auditSandbox(t)
	resetAuditAnchorIndex()

	st := auditAnchorStats()
	if st.Exists || st.Bytes != 0 || st.Lines != 0 || st.Days != 0 || st.TailBytes != 0 {
		t.Fatalf("文件不存在时应为零值，got %+v", st)
	}
}

// 统计与快照共用同一份增量索引：先快照再统计，索引读取字节数不应再涨。
func TestAuditAnchorStatsReusesIndex(t *testing.T) {
	auditSandbox(t)
	resetAuditAnchorIndex()
	writeAnchor(t, auditAnchorPathVar, anchorLineDay("2026-12-02", 1, "m1")+"\n")

	if _, _, ok := auditAnchorSnapshot(); !ok {
		t.Fatal("snapshot failed")
	}
	before := auditAnchorIndexBytes.Load()
	st := auditAnchorStats()
	if after := auditAnchorIndexBytes.Load(); after != before {
		t.Fatalf("统计不应重扫：index bytes %d -> %d", before, after)
	}
	if st.Lines != 1 {
		t.Fatalf("Lines: got %d want 1", st.Lines)
	}
}

func TestAuditChainCheckReportsAnchorSize(t *testing.T) {
	auditSandbox(t)
	resetAuditAnchorIndex()

	body := anchorLineDay("2026-12-02", 1, "m1") + "\n" + anchorLineDay("2026-12-02", 2, "m2") + "\n"
	writeAnchor(t, auditAnchorPathVar, body)

	out, err := agentCheckAdapter{}.Run("audit.chain")
	if err != nil {
		t.Fatalf("audit.chain 不应报错: %v", err)
	}
	for _, want := range []string{
		"anchor_exists=true",
		fmt.Sprintf("anchor_bytes=%d", len(body)),
		"anchor_lines=2",
		"anchor_days=1",
		"anchor_tail=0",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("检查器输出缺少 %q：%s", want, out)
		}
	}
}
