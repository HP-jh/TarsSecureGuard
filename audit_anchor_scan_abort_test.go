// audit_anchor_scan_abort_test.go —— v5.5.32：锚点尾读兜底扫描读取中止必须 fail-closed。
//
// 背景：尾读窗口涨到 1MB 还找不到有效锚点时退回全量扫（v5.5.20 的实现）。全量扫
// 同样会撞超长行（>1MB）或读错误，旧实现不看 sc.Err()，把"最后一条读到的"当末条
// 返回。锚点明明记到 seq=100，读不到就报成 seq=80——日志被截到 90 条时正好落进
// "锚点落后属正常窗口"，尾部截断反倒检不出来。这里钉住：中止就报中止。

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAnchorScanLastAbortsOnOversizeLine(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "anchor.jsonl")
	body := anchorLine(1, "a1") + "\n" + strings.Repeat("x", 1536<<10) + "\n" + anchorLine(2, "a2") + "\n"
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	l, ok, aborted := auditAnchorScanLast(f)
	if aborted == "" {
		t.Fatalf("扫描被超长行中止却没报中止；此时返回 seq=%d 会被当成末条", l.Seq)
	}
	if ok {
		t.Fatal("中止时不能声称拿到了末条锚点")
	}
	if !strings.Contains(aborted, "token too long") {
		t.Fatalf("中止原因要能定位，got %q", aborted)
	}
}

func TestAnchorScanLastCleanFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "anchor.jsonl")
	body := anchorLine(1, "a1") + "\n" + anchorLine(2, "a2") + "\n"
	if err := os.WriteFile(p, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	l, ok, aborted := auditAnchorScanLast(f)
	if aborted != "" || !ok || l.Seq != 2 {
		t.Fatalf("干净文件应取末条：ok=%v seq=%d aborted=%q", ok, l.Seq, aborted)
	}
}

// TestAnchorLastLockedFallbackAborts：文件足够大、尾部 2MB 内没有有效锚点，才会真正走兜底；
// 兜底撞超长行时必须把中止原因传出来，而不是返回"读到的那条"。
func TestAnchorLastLockedFallbackAborts(t *testing.T) {
	d := auditSandbox(t)
	p := auditAnchorPathVar
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString(anchorLine(1, "a1"))
	b.WriteString("\n")
	b.WriteString(strings.Repeat("x", 1536<<10))
	b.WriteString("\n")
	for b.Len() < (2<<20)+64<<10 {
		b.WriteString("garbage\n")
	}
	if err := os.WriteFile(p, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	_ = d

	auditAnchorMu.Lock()
	l, ok, aborted := auditAnchorLastLocked()
	auditAnchorMu.Unlock()
	if aborted == "" || ok {
		t.Fatalf("兜底扫描中止必须报出来：ok=%v seq=%d aborted=%q", ok, l.Seq, aborted)
	}
}

// TestAnchorCheckpointMarksAbortedChain：读不到锚点末条时，新锚点的 prev 必须是中断标记，
// 不能留空（空 prev 会被当成新链起点，等于悄悄把锚点链重置了）。
func TestAnchorCheckpointMarksAbortedChain(t *testing.T) {
	auditSandbox(t)
	p := auditAnchorPathVar
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.WriteString(anchorLine(1, "a1"))
	b.WriteString("\n")
	b.WriteString(strings.Repeat("x", 1536<<10))
	b.WriteString("\n")
	for b.Len() < (2<<20)+64<<10 {
		b.WriteString("garbage\n")
	}
	if err := os.WriteFile(p, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}

	auditV3Checkpoint(time.Now().Format("2006-01-02"), 2, "root2")

	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	last := lines[len(lines)-1]
	if !strings.Contains(last, `"prev":"aborted:`) {
		t.Fatalf("中止后续链必须用中断标记，got %q", last[:min(len(last), 200)])
	}
}
