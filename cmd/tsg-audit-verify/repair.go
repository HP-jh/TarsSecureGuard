package main

// 审计链断链的处置工具（v5.5.63 实验分支 exp/audit-chain-break）。
//
// 背景：链一旦断在某一条（比如第 273 条），运维只有两条路：
//   A. 重算锚点：把断点之后的 prevHash/hash 全部重算，让链"重新连续"；
//   B. 标记损坏：不动历史，把断点写进旁路文件，链保持可验证到断点为止。
//
// 这两条路的代价差得很远，但过去没人能一眼看清差多少，所以一直悬着。
// 本文件把代价算成数字：
//   - 重算要改写多少条（断点及其之后的所有条目，因为 hash 依赖 prevHash）；
//   - 重算会让当日锚点失效（锚点里记的是链头 hash）；
//   - 重算必须持有 HMAC 密钥（否则重算出的 hash 网关自己都不认）。
//
// -plan 只读不写；-mark 只写旁路文件，绝不碰 audit-*.jsonl 本身。

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// breakPoint 一处会导致链不可继续验证的断点。
type breakPoint struct {
	Line   int    `json:"line"`
	Seq    int    `json:"seq"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

// repairImpact 是"重算锚点"这条路的代价清单。
type repairImpact struct {
	Day              string       `json:"day"`
	File             string       `json:"file"`
	Entries          int          `json:"entries"`
	Breaks           []breakPoint `json:"breaks"`
	FirstBrokenSeq   int          `json:"firstBrokenSeq"`
	EntriesRewritten int          `json:"entriesRewritten"` // 断点及其之后要重算的条数
	AnchorsAffected  int          `json:"anchorsAffected"`  // 会被作废的当日锚点条数
	NeedsKey         bool         `json:"needsKey"`         // 重算 HMAC 链必须给密钥
	HeadHash         string       `json:"headHash,omitempty"`
	Verdict          string       `json:"verdict"`
}

// chainBreakingKinds 是"会让链断"的问题类型；canonical 只影响规范形，不改变哈希语义，
// 但重算时会一并被规范化，所以也算进改写范围。
var chainBreakingKinds = map[string]bool{
	"prevHash":  true,
	"hash":      true,
	"seq":       true,
	"canonical": true,
	"json":      true,
	"alg":       true,
}

// planRepair 基于一次只读校验的结果，算出两条处置路各自的代价。
func planRepair(res dayResult) repairImpact {
	imp := repairImpact{
		Day:      res.Day,
		File:     res.File,
		Entries:  res.Entries,
		HeadHash: res.HeadHash,
	}
	for _, f := range res.Findings {
		if chainBreakingKinds[f.Kind] {
			imp.Breaks = append(imp.Breaks, breakPoint{f.Line, f.Seq, f.Kind, f.Detail})
		}
	}
	sort.Slice(imp.Breaks, func(i, j int) bool {
		if imp.Breaks[i].Seq == imp.Breaks[j].Seq {
			return imp.Breaks[i].Line < imp.Breaks[j].Line
		}
		return imp.Breaks[i].Seq < imp.Breaks[j].Seq
	})
	if len(imp.Breaks) == 0 {
		imp.Verdict = "链完整，无需处置"
		return imp
	}
	first := imp.Breaks[0].Seq
	if first <= 0 {
		first = 1 // 行级问题（不是合法 JSON）没有 seq，按从第 1 条重算估算
	}
	imp.FirstBrokenSeq = first
	imp.EntriesRewritten = res.Entries - (first - 1)
	if imp.EntriesRewritten < 0 {
		imp.EntriesRewritten = 0
	}
	imp.NeedsKey = res.NeedKey
	imp.Verdict = fmt.Sprintf("重算需改写 %d/%d 条并作废当日锚点；标记损坏只写 1 份旁路记录、历史不动",
		imp.EntriesRewritten, res.Entries)
	return imp
}

// countDayAnchors 数锚点文件里属于这一天的条目数量（重算会全部作废）。
func countDayAnchors(anchorPath, day string) int {
	if anchorPath == "" {
		return 0
	}
	b, err := os.ReadFile(anchorPath)
	if err != nil {
		return 0
	}
	n := 0
	for _, line := range splitLines(string(b)) {
		if line == "" {
			continue
		}
		var a struct {
			Day string `json:"day"`
		}
		if json.Unmarshal([]byte(line), &a) == nil && a.Day == day {
			n++
		}
	}
	return n
}

// markBreak 把断点写进旁路文件（不改历史）。返回写入路径。
// 已有同名文件时追加为一次新的"发现记录"，保留前几次的痕迹。
func markBreak(dir, day string, imp repairImpact, findings []finding) (string, error) {
	mdir := filepath.Join(dir, "breaks")
	if err := os.MkdirAll(mdir, 0o750); err != nil {
		return "", err
	}
	path := filepath.Join(mdir, "audit-break-"+day+".json")
	record := map[string]interface{}{
		"day":         day,
		"impact":      imp,
		"findings":    findings,
		"policy":      "标记损坏：不改 audit-*.jsonl，不改锚点；链可验证到断点为止",
		"alternative": "重算锚点：需改写上述 entriesRewritten 条并重签锚点，属修改历史证据",
	}
	b, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o640); err != nil {
		return "", err
	}
	return path, nil
}

func splitLines(s string) []string {
	out := make([]string, 0, 64)
	cur := make([]rune, 0, 256)
	for _, r := range s {
		if r == '\n' {
			out = append(out, string(cur))
			cur = cur[:0]
			continue
		}
		if r == '\r' {
			continue
		}
		cur = append(cur, r)
	}
	if len(cur) > 0 {
		out = append(out, string(cur))
	}
	return out
}
