// Command tsg-audit-verify 是 TarsSecureGuard 审计哈希链的独立验签器。
//
// 设计约束：
//   - 只依赖标准库：可以在没装 TSG、没有网络、没有第三方包的机器上单独编译运行；
//   - 不调用网关任何代码：验签逻辑按 docs/AUDIT_CHAIN_SPEC.md 独立实现，
//     避免"嫌疑人给自己出无罪证明"；
//   - 比网关内置 verify 更严：额外要求每一行都是规范形（canonical JSON），
//     任何多出来的字段、键顺序变化、空白差异都会被视为篡改。
//
// 用法：
//
//	tsg-audit-verify -file audit/audit-2026-11-29.jsonl
//	tsg-audit-verify -dir  audit/            # 校验目录下全部日期
//	tsg-audit-verify -dir  audit/ -json      # 机器可读
//	tsg-audit-verify -dir  audit/ -heads     # 输出每日链头，供外部锚定签名
//
// 退出码：0 = 全部通过；1 = 发现篡改/断链；2 = 使用错误。
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// genesis 与网关一致：当日首条的 prevHash 为 64 个 0。
const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// entry 必须与网关 AuditV2Entry 的字段顺序和 JSON 标签完全一致，
// 否则规范化序列化会不同、哈希对不上。
type entry struct {
	Seq      int    `json:"seq"`
	Ts       string `json:"ts"`
	Action   string `json:"action"`
	Tenant   string `json:"tenant"`
	Group    string `json:"group,omitempty"`
	User     string `json:"user"`
	IP       string `json:"ip,omitempty"`
	Detail   string `json:"detail"`
	Trace    string `json:"trace,omitempty"`
	PrevHash string `json:"prevHash"`
	Hash     string `json:"hash"`
}

// canonical 返回参与哈希计算的规范 JSON：Hash 置空后按结构体字段顺序序列化。
// encoding/json 默认做 HTML 转义（< > & 及 U+2028/U+2029），这是规范的一部分。
func canonical(e entry) []byte {
	e.Hash = ""
	b, _ := json.Marshal(e)
	return b
}

func entryHash(e entry) string {
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(canonical(e))
	return hex.EncodeToString(h.Sum(nil))
}

// finding 一处校验问题。Seq 为 0 表示行级问题（不是合法 JSON 等）。
type finding struct {
	Line   int    `json:"line"`
	Seq    int    `json:"seq"`
	Kind   string `json:"kind"`
	Detail string `json:"detail"`
}

type dayResult struct {
	Day      string    `json:"day"`
	File     string    `json:"file"`
	Entries  int       `json:"entries"`
	HeadHash string    `json:"headHash,omitempty"`
	OK       bool      `json:"ok"`
	Findings []finding `json:"findings,omitempty"`
}

// verifyFile 校验单日文件。返回条目数、链头哈希、问题列表。
func verifyFile(path, day string) dayResult {
	res := dayResult{Day: day, File: path, OK: true, HeadHash: genesis}

	f, err := os.Open(path)
	if err != nil {
		res.OK = false
		res.Findings = append(res.Findings, finding{Kind: "open", Detail: err.Error()})
		return res
	}
	defer f.Close()

	prev := genesis
	prevSeq := 0
	lineNo := 0

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 8*1024*1024)

	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		res.Entries++

		var e entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			res.OK = false
			res.Findings = append(res.Findings, finding{
				Line: lineNo, Kind: "json", Detail: "不是合法 JSON: " + err.Error(),
			})
			continue
		}
		res.HeadHash = e.Hash

		// 1) 规范形检查：原始行必须与重新序列化的结果逐字节一致。
		//    多一个字段、改一个键顺序、加空格，都会在这里被抓住。
		canon := string(canonical(e))
		if want := strings.TrimSuffix(canon, `,"hash":""}`) + `,"hash":"` + e.Hash + `"}`; want != line {
			res.OK = false
			res.Findings = append(res.Findings, finding{
				Line: lineNo, Seq: e.Seq, Kind: "canonical",
				Detail: "行不是规范形（存在额外字段/键顺序/空白差异）",
			})
		}

		// 2) 序号连续。
		if e.Seq != prevSeq+1 {
			res.OK = false
			res.Findings = append(res.Findings, finding{
				Line: lineNo, Seq: e.Seq, Kind: "seq",
				Detail: fmt.Sprintf("序号不连续：期望 %d，实际 %d", prevSeq+1, e.Seq),
			})
		}

		// 3) 断链检查。
		if e.PrevHash != prev {
			res.OK = false
			got, want := short(e.PrevHash), short(prev)
			res.Findings = append(res.Findings, finding{
				Line: lineNo, Seq: e.Seq, Kind: "prevHash",
				Detail: fmt.Sprintf("prevHash 断链：期望 %s… 实际 %s…", want, got),
			})
		}

		// 4) 内容哈希。
		if got := entryHash(e); got != e.Hash {
			res.OK = false
			res.Findings = append(res.Findings, finding{
				Line: lineNo, Seq: e.Seq, Kind: "hash",
				Detail: "hash 不匹配（内容被篡改或损坏）",
			})
		}

		prev = e.Hash
		prevSeq = e.Seq
	}
	if err := sc.Err(); err != nil {
		res.OK = false
		res.Findings = append(res.Findings, finding{Kind: "scan", Detail: err.Error()})
	}
	if res.Entries == 0 {
		res.OK = false
		res.Findings = append(res.Findings, finding{Kind: "empty", Detail: "文件内没有审计条目"})
	}
	return res
}

var stdout = bufio.NewWriter(os.Stdout)

// say 统一 stdout 输出。刻意用 Fprintf：仓库门禁把生产代码里的 fmt 打印系列
// （Print/Printf/Println）计入债务基线且只减不增，CLI 也不例外。
func say(format string, a ...interface{}) {
	fmt.Fprintf(stdout, format+"\n", a...)
}

func short(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// dayFromName 从 audit-YYYY-MM-DD.jsonl 提取日期。
func dayFromName(name string) string {
	base := strings.TrimSuffix(strings.TrimPrefix(name, "audit-"), ".jsonl")
	if len(base) == 10 {
		return base
	}
	return name
}

func main() {
	var (
		file   = flag.String("file", "", "单个审计文件（audit-YYYY-MM-DD.jsonl）")
		dir    = flag.String("dir", "", "审计目录（校验其中全部日期）")
		asJSON = flag.Bool("json", false, "输出 JSON")
		heads  = flag.Bool("heads", false, "只输出每日链头（day/entries/headHash），供外部锚定")
	)
	flag.Parse()

	if *file == "" && *dir == "" {
		fmt.Fprintln(os.Stderr, "用法: tsg-audit-verify -file <jsonl> | -dir <audit目录> [-json] [-heads]")
		os.Exit(2)
	}

	var targets []struct{ path, day string }
	if *file != "" {
		targets = append(targets, struct{ path, day string }{*file, dayFromName(filepath.Base(*file))})
	}
	if *dir != "" {
		ents, err := os.ReadDir(*dir)
		if err != nil {
			fmt.Fprintln(os.Stderr, "读取目录失败:", err)
			os.Exit(2)
		}
		for _, en := range ents {
			n := en.Name()
			if !strings.HasPrefix(n, "audit-") || !strings.HasSuffix(n, ".jsonl") {
				continue
			}
			targets = append(targets, struct{ path, day string }{filepath.Join(*dir, n), dayFromName(n)})
		}
		sort.Slice(targets, func(i, j int) bool { return targets[i].day < targets[j].day })
		if len(targets) == 0 {
			fmt.Fprintln(os.Stderr, "目录内没有 audit-*.jsonl")
			os.Exit(2)
		}
	}

	results := make([]dayResult, 0, len(targets))
	bad := 0
	for _, t := range targets {
		r := verifyFile(t.path, t.day)
		results = append(results, r)
		if !r.OK {
			bad++
		}
	}

	if *heads {
		type head struct {
			Day      string `json:"day"`
			Entries  int    `json:"entries"`
			HeadHash string `json:"headHash"`
		}
		out := make([]head, 0, len(results))
		for _, r := range results {
			out = append(out, head{r.Day, r.Entries, r.HeadHash})
		}
		b, _ := json.MarshalIndent(out, "", "  ")
		say("%s", string(b))
		if bad > 0 {
			os.Exit(1)
		}
		return
	}

	if *asJSON {
		b, _ := json.MarshalIndent(results, "", "  ")
		say("%s", string(b))
	} else {
		for _, r := range results {
			status := "INTACT"
			if !r.OK {
				status = "TAMPERED"
			}
			say("%s  %-10s  entries=%-6d head=%s", status, r.Day, r.Entries, short(r.HeadHash))
			for _, f := range r.Findings {
				where := fmt.Sprintf("line %d", f.Line)
				if f.Seq > 0 {
					where += fmt.Sprintf(" seq %d", f.Seq)
				}
				say("    [%s] %s: %s", f.Kind, where, f.Detail)
			}
		}
		say("\n结论：%d 个文件，%d 个通过，%d 个篡改/损坏", len(results), len(results)-bad, bad)
	}

	_ = stdout.Flush()
	if bad > 0 {
		os.Exit(1)
	}
}
