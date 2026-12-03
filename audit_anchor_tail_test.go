package main

// audit_anchor_tail_test.go v5.5.21：锚点末行读取改尾读的回归测试。
//
// 背景：锚点每写一条审计就追一行，旧 auditAnchorLastLocked 每次写入都全量扫
// 整个文件，总成本 O(n²)。这里既验正确性（末行、被截断的残行、超长行），
// 也用 auditAnchorTailBytes 断言"读的字节数远小于文件大小"。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func anchorLine(seq int, mac string) string {
	return fmt.Sprintf(`{"day":"2026-12-02","seq":%d,"root":"r%d","at":"2026-12-02T10:00:00Z","prev":"p","mac":"%s"}`, seq, seq, mac)
}

func TestAnchorTailParseLastLine(t *testing.T) {
	buf := []byte(anchorLine(1, "a1") + "\n" + anchorLine(2, "a2") + "\n" + anchorLine(3, "a3") + "\n")
	l, ok := auditAnchorLineFromTail(buf, false)
	if !ok || l.Seq != 3 || l.Mac != "a3" {
		t.Fatalf("want last line seq=3 mac=a3, got ok=%v seq=%d mac=%q", ok, l.Seq, l.Mac)
	}

	// 文件末尾半行（进程写一半崩了）：必须丢弃，取上一条完整行。
	half := []byte(anchorLine(4, "a4")[:40])
	l, ok = auditAnchorLineFromTail(append(buf, half...), false)
	if !ok || l.Seq != 3 {
		t.Fatalf("want seq=3 with trailing partial line, got ok=%v seq=%d", ok, l.Seq)
	}

	// 窗口首段被切断（truncated=true）：首段不是完整行，不能当成锚点。
	l, ok = auditAnchorLineFromTail([]byte(`"seq":9,"mac":"fake"}`+"\n"+anchorLine(5, "a5")+"\n"), true)
	if !ok || l.Seq != 5 {
		t.Fatalf("want seq=5 after truncated head, got ok=%v seq=%d", ok, l.Seq)
	}

	// 只有半行、没有任何完整锚点：返回 false，不能编一条出来。
	if _, ok := auditAnchorLineFromTail(half, true); ok {
		t.Fatal("partial line alone must not parse as anchor")
	}
	// mac 为空的畸形行不算锚点（与旧实现一致）。
	if _, ok := auditAnchorLineFromTail([]byte(`{"day":"2026-12-02","seq":7,"mac":""}`+"\n"), false); ok {
		t.Fatal("empty mac must not count as anchor")
	}
}

func TestAnchorTailLastReadsTailOnly(t *testing.T) {
	auditSandbox(t)
	p := auditAnchorPathVar
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	const n = 50000
	var b strings.Builder
	for i := 1; i <= n; i++ {
		b.WriteString(anchorLine(i, fmt.Sprintf("m%06d", i)))
		b.WriteString("\n")
	}
	if err := os.WriteFile(p, []byte(b.String()), 0600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() < 4<<20 {
		t.Fatalf("fixture too small to prove tail read: %d bytes", st.Size())
	}

	auditAnchorMu.Lock()
	auditAnchorTailBytes.Store(0)
	l, ok, _ := auditAnchorLastLocked()
	read := auditAnchorTailBytes.Load()
	auditAnchorMu.Unlock()

	if !ok || l.Seq != n {
		t.Fatalf("want seq=%d, got ok=%v seq=%d", n, ok, l.Seq)
	}
	if read > 64<<10 {
		t.Fatalf("tail read touched %d bytes of a %d-byte file; expected <=64KB", read, st.Size())
	}
}

func TestAnchorTailLongLineGrowsWindow(t *testing.T) {
	auditSandbox(t)
	p := auditAnchorPathVar
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	// 上一行故意做到 >8KB（首次窗口装不下一整行），末行正常。
	long := fmt.Sprintf(`{"day":"2026-12-02","seq":1,"root":"%s","at":"x","prev":"p","mac":"big"}`,
		strings.Repeat("r", 12<<10))
	content := long + "\n" + anchorLine(2, "a2") + "\n"
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	auditAnchorMu.Lock()
	l, ok, _ := auditAnchorLastLocked()
	auditAnchorMu.Unlock()
	if !ok || l.Seq != 2 {
		t.Fatalf("want seq=2 behind oversized line, got ok=%v seq=%d", ok, l.Seq)
	}
}

func TestAnchorTailEmptyAndShort(t *testing.T) {
	auditSandbox(t)
	p := auditAnchorPathVar
	if _, ok, _ := auditAnchorLastLocked(); ok {
		t.Fatal("missing anchor file must report not-found")
	}
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := auditAnchorLastLocked(); ok {
		t.Fatal("empty anchor file must report not-found")
	}
	if err := os.WriteFile(p, []byte(anchorLine(1, "a1")), 0600); err != nil {
		t.Fatal(err)
	}
	// 没有尾换行的单行文件也要能读出来（旧 scanner 同样可读）。
	l, ok, _ := auditAnchorLastLocked()
	if !ok || l.Seq != 1 {
		t.Fatalf("single line without trailing newline: ok=%v seq=%d", ok, l.Seq)
	}
}
