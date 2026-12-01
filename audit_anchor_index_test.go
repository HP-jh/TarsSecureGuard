package main

// audit_anchor_index_test.go v5.5.22：锚点增量索引（auditanchorindex.go）的回归测试。
//
// 重点不是"能不能解析"，而是：一次 verify 里的三处读取只扫一遍、文件增长时只读
// 新增字节、半行不被误消费、文件被换掉时缓存必须失效。

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func anchorLineDay(day string, seq int, mac string) string {
	return fmt.Sprintf(`{"day":"%s","seq":%d,"root":"r%d","at":"2026-12-02T10:00:00Z","prev":"p","mac":"%s"}`, day, seq, seq, mac)
}

func writeAnchor(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestAnchorIndexMultiDay(t *testing.T) {
	auditSandbox(t)
	var b strings.Builder
	// 两天交错写入：d1 的 seq 1..3，d2 的 seq 10..12，最后一行属于 d1。
	for _, s := range []struct {
		day string
		seq int
	}{
		{"2026-11-30", 1}, {"2026-12-01", 10}, {"2026-11-30", 2},
		{"2026-12-01", 11}, {"2026-11-30", 3}, {"2026-12-01", 12},
		{"2026-11-30", 4},
	} {
		b.WriteString(anchorLineDay(s.day, s.seq, fmt.Sprintf("m%d", s.seq)))
		b.WriteString("\n")
	}
	writeAnchor(t, auditAnchorPathVar, b.String())

	days, last, ok := auditAnchorSnapshot()
	if !ok {
		t.Fatal("snapshot should succeed")
	}
	if days["2026-11-30"] != 4 || days["2026-12-01"] != 12 {
		t.Fatalf("per-day max seq wrong: %v", days)
	}
	if last["2026-11-30"].Seq != 4 || last["2026-12-01"].Seq != 12 {
		t.Fatalf("per-day last anchor wrong: %+v", last)
	}
	// 对外入口必须与快照一致。
	if l, found := auditV3AnchorLast("2026-11-30"); !found || l.Seq != 4 {
		t.Fatalf("auditV3AnchorLast: found=%v seq=%d", found, l.Seq)
	}
	if got := auditAnchorDaysOf(auditAnchorPath()); got["2026-12-01"] != 12 {
		t.Fatalf("auditAnchorDaysOf: %v", got)
	}
	missing := auditV3MissingDays([]string{"2026-11-30"})
	if len(missing) != 1 || missing[0].Date != "2026-12-01" || missing[0].AnchorSeq != 12 {
		t.Fatalf("missingDays wrong: %+v", missing)
	}
}

func TestAnchorIndexIncremental(t *testing.T) {
	auditSandbox(t)
	p := auditAnchorPathVar
	var b strings.Builder
	for i := 1; i <= 200; i++ {
		b.WriteString(anchorLineDay("2026-12-02", i, fmt.Sprintf("m%03d", i)))
		b.WriteString("\n")
	}
	writeAnchor(t, p, b.String())
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}

	auditAnchorIndexBytes.Store(0)
	_, last, ok := auditAnchorSnapshot()
	first := auditAnchorIndexBytes.Load()
	if !ok || last["2026-12-02"].Seq != 200 {
		t.Fatalf("first snapshot: ok=%v last=%d", ok, last["2026-12-02"].Seq)
	}
	if first < st.Size()>>1 {
		t.Fatalf("first snapshot should read the whole file: read=%d size=%d", first, st.Size())
	}

	// 文件未变：不应再读任何字节。
	auditAnchorIndexBytes.Store(0)
	if _, _, ok := auditAnchorSnapshot(); !ok {
		t.Fatal("second snapshot failed")
	}
	if n := auditAnchorIndexBytes.Load(); n != 0 {
		t.Fatalf("unchanged file rescanned %d bytes", n)
	}

	// 追加 2 条：只应读新增的字节，且新锚点立即可见。
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	for i := 201; i <= 202; i++ {
		fmt.Fprintln(f, anchorLineDay("2026-12-02", i, fmt.Sprintf("m%03d", i)))
	}
	f.Close()

	auditAnchorIndexBytes.Store(0)
	days, last, ok := auditAnchorSnapshot()
	if !ok || last["2026-12-02"].Seq != 202 || days["2026-12-02"] != 202 {
		t.Fatalf("after append: ok=%v days=%v last=%d", ok, days, last["2026-12-02"].Seq)
	}
	if n := auditAnchorIndexBytes.Load(); n > 8<<10 {
		t.Fatalf("append of 2 lines read %d bytes; expected only the new tail", n)
	}

	// 三个读取入口共享同一份索引：整轮 verify 只扫一次。
	auditAnchorIndexBytes.Store(0)
	auditV3AnchorLast("2026-12-02")
	auditV3MissingDays([]string{"2026-12-02"})
	auditV3AnchorLast("2026-12-02")
	if n := auditAnchorIndexBytes.Load(); n > 8<<10 {
		t.Fatalf("three verify reads cost %d bytes; expected one incremental read", n)
	}
}

func TestAnchorIndexPartialLine(t *testing.T) {
	auditSandbox(t)
	p := auditAnchorPathVar
	last := anchorLineDay("2026-12-02", 4, "m4")
	content := anchorLineDay("2026-12-02", 3, "m3") + "\n" + last[:len(last)/2]
	writeAnchor(t, p, content)

	days, gotLast, ok := auditAnchorSnapshot()
	if !ok || gotLast["2026-12-02"].Seq != 3 || days["2026-12-02"] != 3 {
		t.Fatalf("partial line must not be consumed: ok=%v days=%v last=%d", ok, days, gotLast["2026-12-02"].Seq)
	}

	// 把半行补完（模拟进程被杀后重启继续写），下一条完整行必须被正确解析。
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f, last[len(last)/2:])
	f.Close()

	days, gotLast, ok = auditAnchorSnapshot()
	if !ok || gotLast["2026-12-02"].Seq != 4 || days["2026-12-02"] != 4 {
		t.Fatalf("completed line should be parsed: ok=%v days=%v last=%d", ok, days, gotLast["2026-12-02"].Seq)
	}
}

func TestAnchorIndexFileReplaced(t *testing.T) {
	auditSandbox(t)
	p := auditAnchorPathVar
	var b strings.Builder
	for i := 1; i <= 50; i++ {
		b.WriteString(anchorLineDay("2026-12-02", i, "m"))
		b.WriteString("\n")
	}
	writeAnchor(t, p, b.String())
	if _, last, ok := auditAnchorSnapshot(); !ok || last["2026-12-02"].Seq != 50 {
		t.Fatalf("baseline snapshot wrong: ok=%v seq=%d", ok, last["2026-12-02"].Seq)
	}

	// 换成更短的另一份文件（模拟回滚/替换）：size 变小，缓存必须整份重扫。
	writeAnchor(t, p, anchorLineDay("2026-11-29", 7, "old")+"\n")
	days, last, ok := auditAnchorSnapshot()
	if !ok || last["2026-11-29"].Seq != 7 {
		t.Fatalf("replaced file not rescanned: ok=%v last=%+v", ok, last)
	}
	if _, stale := last["2026-12-02"]; stale {
		t.Fatal("stale day survived a smaller-file replacement")
	}
	if _, stale := days["2026-12-02"]; stale {
		t.Fatal("stale day count survived a smaller-file replacement")
	}
}
