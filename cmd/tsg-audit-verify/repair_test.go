package main

// 断链处置的代价测算与"标记损坏"回归（v5.5.72 实验分支）。
//
// 要钉的三件事：
//  1. 断在第 N 条时，重算必须改写 "N 及其之后" 的全部条目——不是只改那一条，
//     因为 hash 里含着 prevHash，改一处会顺着链往下传染；
//  2. 标记损坏只写旁路文件，audit-*.jsonl 一个字节都不许变；
//  3. 锚点数量要按天如实统计，重算会作废它们。

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// tamperPrevHash 把第 idx 条（0 基）的 prevHash 改成非法值，模拟"只断链"这一类损坏。
func tamperPrevHash(t *testing.T, path string, idx int) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读文件失败：%v", err)
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if idx >= len(lines) {
		t.Fatalf("下标越界：%d/%d", idx, len(lines))
	}
	var e entry
	if err := json.Unmarshal([]byte(lines[idx]), &e); err != nil {
		t.Fatalf("解析第 %d 行失败：%v", idx+1, err)
	}
	e.PrevHash = strings.Repeat("de", 32)
	lines[idx] = fullLine(e)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatalf("写入失败：%v", err)
	}
}

func TestRepairPlanRewritesFromBreakToEnd(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-"+testDay+".jsonl")
	writeChain(t, path, nil, []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"})
	tamperPrevHash(t, path, 2) // 第 3 条断链

	res := verifyFile(path, testDay, "", nil)
	if res.OK {
		t.Fatal("篡改后不应判 intact")
	}
	imp := planRepair(res)
	if imp.FirstBrokenSeq != 3 {
		t.Fatalf("断点应识别为 seq 3，实际 %d", imp.FirstBrokenSeq)
	}
	if imp.EntriesRewritten != 8 {
		t.Fatalf("10 条里断在第 3 条，应需改写 8 条，实际 %d", imp.EntriesRewritten)
	}
	if len(imp.Breaks) == 0 || imp.Verdict == "" {
		t.Fatal("应给出断点明细与结论")
	}
}

func TestRepairPlanCountsAnchors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-"+testDay+".jsonl")
	writeChain(t, path, nil, []string{"a", "b", "c"})
	anchor := filepath.Join(dir, "audit-anchor.jsonl")
	// 两条当日锚点 + 一条别的日期
	body := `{"day":"` + testDay + `","seq":2,"root":"x"}` + "\n" +
		`{"day":"` + testDay + `","seq":3,"root":"y"}` + "\n" +
		`{"day":"2026-11-30","seq":1,"root":"z"}` + "\n"
	if err := os.WriteFile(anchor, []byte(body), 0o600); err != nil {
		t.Fatalf("写锚点失败：%v", err)
	}
	if got := countDayAnchors(anchor, testDay); got != 2 {
		t.Fatalf("当日锚点应计 2 条，实际 %d", got)
	}
	if got := countDayAnchors(anchor, "2026-11-30"); got != 1 {
		t.Fatalf("另一天应计 1 条，实际 %d", got)
	}
	if got := countDayAnchors("", testDay); got != 0 {
		t.Fatalf("没给锚点文件应计 0，实际 %d", got)
	}
}

func TestBreakMarkDoesNotTouchHistory(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-"+testDay+".jsonl")
	writeChain(t, path, nil, []string{"a", "b", "c", "d"})
	tamperPrevHash(t, path, 1)

	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读原文件失败：%v", err)
	}
	res := verifyFile(path, testDay, "", nil)
	imp := planRepair(res)
	markPath, err := markBreak(dir, testDay, imp, res.Findings)
	if err != nil {
		t.Fatalf("标记失败：%v", err)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("复读原文件失败：%v", err)
	}
	if string(before) != string(after) {
		t.Fatal("标记损坏不得修改审计历史文件")
	}
	mb, err := os.ReadFile(markPath)
	if err != nil {
		t.Fatalf("旁路文件没写出来：%v", err)
	}
	if !strings.Contains(string(mb), "标记损坏") || !strings.Contains(string(mb), "entriesRewritten") {
		t.Fatalf("旁路记录缺关键字段：%s", string(mb))
	}
	if !strings.Contains(markPath, filepath.Join("breaks", "audit-break-"+testDay+".json")) {
		t.Fatalf("旁路文件路径不合约定：%s", markPath)
	}
}

func TestRepairPlanIntactChainNeedsNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit-"+testDay+".jsonl")
	writeChain(t, path, nil, []string{"a", "b", "c"})
	res := verifyFile(path, testDay, "", nil)
	if !res.OK {
		t.Fatal("规范链应通过")
	}
	imp := planRepair(res)
	if imp.EntriesRewritten != 0 || len(imp.Breaks) != 0 {
		t.Fatalf("完整链不应有重算代价，实际 %+v", imp)
	}
	if !strings.Contains(imp.Verdict, "无需处置") {
		t.Fatalf("结论不对：%s", imp.Verdict)
	}
}
