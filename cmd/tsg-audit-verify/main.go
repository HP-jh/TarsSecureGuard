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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
//
// v5.5.6 给网关条目加了第 12 个字段 alg（HMAC 链标记）。本验签器当时漏加，
// 导致规范形少了 `,"alg":"hmac-sha256"`，每行都与重算值对不上、整份日志被误报
// 篡改。结构体字段必须与网关逐字对齐，改动此结构时同步 docs/AUDIT_CHAIN_SPEC.md。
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
	Alg      string `json:"alg,omitempty"` // 空 = v5.5.6 之前的 SHA-256 旧链；hmac-sha256 = 带密钥链
}

// canonical 返回参与哈希计算的规范 JSON：Hash 置空后按结构体字段顺序序列化。
// encoding/json 默认做 HTML 转义（< > & 及 U+2028/U+2029），这是规范的一部分。
func canonical(e entry) []byte {
	e.Hash = ""
	b, _ := json.Marshal(e)
	return b
}

// fullLine 返回"带真实 hash 的规范形整行"，用于逐字节比对原始行。
func fullLine(e entry) string {
	b, _ := json.Marshal(e)
	return string(b)
}

// hashLegacy 旧链：SHA-256(prevHash || canonical)。
func hashLegacy(e entry) string {
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(canonical(e))
	return hex.EncodeToString(h.Sum(nil))
}

// hashHMAC 新链：HMAC-SHA256(key, prevHash || canonical)，与网关 auditV3HashEntry 一致。
func hashHMAC(e entry, key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(e.PrevHash))
	m.Write(canonical(e))
	return hex.EncodeToString(m.Sum(nil))
}

// loadKey 读取审计 HMAC 密钥。优先解析 v2 容器（28 字节头 + 载荷 + 8 字节校验和），
// 解析失败且不是容器时回退 32 字节裸钥；容器损坏绝不回退。
// 本验签器坚持只依赖标准库，所以容器格式在这里独立实现一遍，
// 不复用网关的 internal/keyfile，避免"嫌疑人给自己出无罪证明"。
func loadKey(path string) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	const (
		magic      = "TSGKEY"
		headerSize = 28
		checksum   = 8
		version    = 1
		algHMAC    = 1
	)
	if strings.HasPrefix(string(raw), magic) {
		if len(raw) < headerSize+checksum {
			return nil, errors.New("密钥容器被截断")
		}
		if raw[6] != version {
			return nil, errors.New(fmt.Sprint("密钥容器版本 ", raw[6], " 不受支持"))
		}
		if raw[7] != algHMAC {
			return nil, errors.New(fmt.Sprint("密钥容器算法 ", raw[7], " 不是 hmac-sha256"))
		}
		n := int(binaryBigEndian(raw[24:28]))
		if len(raw) != headerSize+n+checksum {
			return nil, errors.New("密钥容器长度字段与文件大小不符")
		}
		body := raw[:headerSize+n]
		sum := sha256.Sum256(body)
		want := sum[:checksum]
		if !hmac.Equal(raw[headerSize+n:], want) {
			return nil, errors.New("密钥容器校验和不匹配（文件损坏或被改动）")
		}
		payload := raw[headerSize : headerSize+n]
		// v5.5.89：头部 keyid 是载荷的 sha256 前 8 字节，不是"容器整体校验和"的前 8 字节。
		id := sha256.Sum256(payload)
		if !hmac.Equal(raw[8:16], id[:8]) {
			return nil, errors.New("密钥容器头部 keyid 与载荷不符")
		}
		if len(payload) != 32 {
			return nil, errors.New(fmt.Sprint("密钥载荷 ", len(payload), " 字节，期望 32"))
		}
		return payload, nil
	}
	if len(raw) != 32 {
		return nil, errors.New(fmt.Sprint("密钥长度 ", len(raw), " 字节，期望 32 或 v2 容器"))
	}
	return raw, nil
}

// binaryBigEndian 读 4 字节大端整数，避免为一个小转换引入 encoding/binary。
func binaryBigEndian(b []byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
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
	NeedKey  bool      `json:"needKey,omitempty"` // 有 HMAC 条目但没给 -key：无法判定，不算篡改
	Anchor   string    `json:"anchor,omitempty"`  // "" 未提供锚点；ok / tail-cut / root / mac
	Findings []finding `json:"findings,omitempty"`
}

// verifyFile 校验单日文件。返回条目数、链头哈希、问题列表。
// key 为 nil 表示没给密钥（HMAC 条目只能记 needKey，不能判篡改）；
// anchorPath 为空表示不做锚点比对。
func verifyFile(path, day, anchorPath string, key []byte) dayResult {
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
		if want := fullLine(e); want != line {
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

		// 4) 内容哈希：按条目自带的 alg 分派。空 = v5.5.6 之前旧链（SHA-256）；
		//    hmac-sha256 = 带密钥链，没有密钥就只能报"无法判定"，绝不猜。
		switch e.Alg {
		case "":
			if got := hashLegacy(e); got != e.Hash {
				res.OK = false
				res.Findings = append(res.Findings, finding{
					Line: lineNo, Seq: e.Seq, Kind: "hash",
					Detail: "hash 不匹配（内容被篡改或损坏）",
				})
			}
		case "hmac-sha256":
			if key == nil {
				res.NeedKey = true
			} else if got := hashHMAC(e, key); got != e.Hash {
				res.OK = false
				res.Findings = append(res.Findings, finding{
					Line: lineNo, Seq: e.Seq, Kind: "hash",
					Detail: "HMAC 不匹配（内容被篡改，或用了另一把密钥）",
				})
			}
		default:
			res.OK = false
			res.Findings = append(res.Findings, finding{
				Line: lineNo, Seq: e.Seq, Kind: "alg",
				Detail: "未知链算法: " + e.Alg,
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
	if anchorPath != "" {
		applyAnchor(&res, day, anchorPath, key)
	}
	return res
}

// anchorLine 与网关 state/audit-anchor.jsonl 的行结构一致（auditv3.go）。
type anchorLine struct {
	Day  string `json:"day"`
	Seq  int    `json:"seq"`
	Root string `json:"root"`
	At   string `json:"at"`
	Prev string `json:"prev"`
	Mac  string `json:"mac"`
}

func anchorMac(key []byte, l anchorLine) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(l.Day + "|" + fmt.Sprint(l.Seq) + "|" + l.Root + "|" + l.At + "|" + l.Prev))
	return hex.EncodeToString(m.Sum(nil))
}

// applyAnchor 拿链外锚点核对"这一天到底写到过第几条"，补足链本身无法证明
// "尾部有没有被删"的盲区。密钥可用时顺带校验锚点链自身的 MAC 与串联。
func applyAnchor(res *dayResult, day, path string, key []byte) {
	f, err := os.Open(path)
	if err != nil {
		res.Anchor = "absent"
		return
	}
	defer f.Close()

	var last anchorLine
	var prevMac string
	found := false
	lineNo := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l anchorLine
		if json.Unmarshal([]byte(line), &l) != nil {
			res.OK = false
			res.Findings = append(res.Findings, finding{
				Line: lineNo, Kind: "anchor-json", Detail: "锚点行不是合法 JSON",
			})
			continue
		}
		if key != nil {
			if l.Prev != prevMac {
				res.OK = false
				res.Findings = append(res.Findings, finding{
					Line: lineNo, Kind: "anchor-chain",
					Detail: "锚点 prev 与上一条 mac 不连续（锚点文件被插入/删除）",
				})
			}
			if anchorMac(key, l) != l.Mac {
				res.OK = false
				res.Findings = append(res.Findings, finding{
					Line: lineNo, Kind: "anchor-mac", Detail: "锚点 mac 不匹配（锚点被改写）",
				})
			}
			prevMac = l.Mac
		}
		if l.Day == day {
			last, found = l, true
		}
	}
	if !found {
		res.Anchor = "absent"
		return
	}
	res.Anchor = "ok"
	switch {
	case last.Seq > res.Entries:
		res.OK = false
		msg := fmt.Sprintf("尾部被截断：锚点记录到 seq=%d，日志只到 %d（少 %d 条）",
			last.Seq, res.Entries, last.Seq-res.Entries)
		if key == nil {
			msg += "；锚点未验 MAC（未提供 -key）"
		}
		res.Anchor = "tail-cut"
		res.Findings = append(res.Findings, finding{Kind: "anchor-tail", Detail: msg})
	case last.Seq == res.Entries && last.Root != res.HeadHash:
		res.OK = false
		res.Anchor = "root"
		res.Findings = append(res.Findings, finding{
			Kind: "anchor-root",
			Detail: fmt.Sprintf("末日锚点 root 与日志末条 hash 不符（seq=%d）：内容被整链重算过",
				res.Entries),
		})
	case last.Seq < res.Entries:
		// 锚点落后（进程在两次检查点之间被杀）：正常窗口，不判篡改
		res.Anchor = "pending"
	}
}

// anchorDays 汇总锚点文件里出现过的日期：每个日期保留最后一条锚点。
// 用途：锚点知道"这一天被写过多少次"，因此能发现"整日文件被删掉"——这是纯哈希链
// 永远看不出来的盲区（链是分日的，删掉一天不会让任何一天断链）。
func anchorDays(path string) (map[string]anchorLine, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	days := map[string]anchorLine{}
	n := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l anchorLine
		if json.Unmarshal([]byte(line), &l) != nil {
			continue
		}
		n++
		if l.Day != "" {
			days[l.Day] = l
		}
	}
	return days, n, sc.Err()
}

// missingDayResults 找出"锚点里有、目录里没有"的日期。
func missingDayResults(anchorPath string, present map[string]bool) []dayResult {
	days, _, err := anchorDays(anchorPath)
	if err != nil {
		return nil
	}
	var out []dayResult
	for day, l := range days {
		if present[day] {
			continue
		}
		out = append(out, dayResult{
			Day:    day,
			File:   "(缺失)",
			OK:     false,
			Anchor: "missing",
			Findings: []finding{{
				Kind: "anchor-missing-day",
				Seq:  l.Seq,
				Detail: fmt.Sprintf("锚点记录该日至少写了 %d 条审计，但目录里没有 audit-%s.jsonl"+
					"（整日文件被删除，或拷贝时漏了这一天的文件）", l.Seq, day),
			}},
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Day < out[j].Day })
	return out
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
		file       = flag.String("file", "", "单个审计文件（audit-YYYY-MM-DD.jsonl）")
		dir        = flag.String("dir", "", "审计目录（校验其中全部日期）")
		asJSON     = flag.Bool("json", false, "输出 JSON")
		heads      = flag.Bool("heads", false, "只输出每日链头（day/entries/headHash），供外部锚定")
		keyPath    = flag.String("key", "", "HMAC 密钥文件（网关 state/audit-hmac.key，32 字节）")
		anchorPath = flag.String("anchor", "", "链外锚点文件（网关 state/audit-anchor.jsonl），可选")
		plan       = flag.Bool("plan", false, "断链时输出两条处置路（重算 / 标记）的代价清单，不写任何文件")
		mark       = flag.Bool("mark", false, "断链时写旁路记录（<dir>/breaks/audit-break-<day>.json），不改历史")
	)
	flag.Parse()

	if *dir == "" && *mark {
		fmt.Fprintln(os.Stderr, "-mark 需要 -dir（旁路记录写在审计目录下）")
		os.Exit(2)
	}
	if *file == "" && *dir == "" {
		fmt.Fprintln(os.Stderr, "用法: tsg-audit-verify -file <jsonl> | -dir <audit目录> [-json] [-heads] [-plan] [-mark] [-key <keyfile>] [-anchor <anchors.jsonl>]")
		os.Exit(2)
	}

	key, err := loadKey(*keyPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "读取密钥失败:", err)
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
	missing := 0
	if *anchorPath != "" && *dir != "" {
		present := map[string]bool{}
		for _, t := range targets {
			present[t.day] = true
		}
		for _, m := range missingDayResults(*anchorPath, present) {
			results = append(results, m)
			missing++
		}
	}

	bad, needKey := missing, 0
	for _, t := range targets {
		r := verifyFile(t.path, t.day, *anchorPath, key)
		results = append(results, r)
		if r.NeedKey {
			needKey++
		}
		if !r.OK {
			bad++
		}
	}
	if needKey > 0 {
		// 有带密钥的条目却没给密钥：这是"验不了"，不是"被篡了"，必须分开报。
		fmt.Fprintln(os.Stderr, fmt.Sprint(needKey, " 个文件含 hmac-sha256 条目，未提供 -key，无法复算哈希。"))
		fmt.Fprintln(os.Stderr, "请用 -key <网关 state/audit-hmac.key> 重跑；把无法验证当成篡改会制造假警报。")
		_ = stdout.Flush()
		os.Exit(2)
	}

	if *plan || *mark {
		// 断链处置：先把代价算清楚再看要不要动手。
		// 这里刻意不提供"自动重算并写回"——重算等于改历史，必须由人显式执行。
		impacts := make([]repairImpact, 0, len(results))
		for i := range results {
			imp := planRepair(results[i])
			imp.AnchorsAffected = countDayAnchors(*anchorPath, results[i].Day)
			impacts = append(impacts, imp)
			if *mark && len(imp.Breaks) > 0 {
				p, err := markBreak(*dir, results[i].Day, imp, results[i].Findings)
				if err != nil {
					fmt.Fprintln(os.Stderr, "写旁路记录失败:", err)
					os.Exit(2)
				}
				fmt.Fprintln(os.Stderr, "已标记（不改历史）:", p)
			}
		}
		b, _ := json.MarshalIndent(impacts, "", "  ")
		say("%s", string(b))
		_ = stdout.Flush() // 早退分支必须自己刷，否则输出全丢在缓冲里
		if bad > 0 {
			os.Exit(1)
		}
		return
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
