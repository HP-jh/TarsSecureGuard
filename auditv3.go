package main

// auditv3.go v5.5.6：给审计链上「钥匙」和「锚」。
//
// 2026-11-30 审计实测两条攻击都能骗过 auditV2Verify：
//   1) 删掉日志尾部 3 条        → {"intact":true}
//   2) 抹掉一条记录并整链重算 → {"intact":true}
// 原因：旧链是纯 SHA-256，谁都能算；而且没有链外记录知道"本来该有多少条"。
//
// 本文件补两件事：
//   - HMAC-SHA256 链：密钥放在 state/audit-hmac.key（0600），不在 audit/ 目录里。
//     拿到只读审计日志的人再也无法离线伪造/重算，必须同时拿到密钥。
//   - 链外锚点：每写一条审计就往 state/audit-anchor.jsonl 追一个只含
//     day/seq/root 的检查点（自身也 HMAC 串联）。验证时比对"日志末条 seq"与
//     "锚点末日 seq"——尾部截断立刻暴露；整链重算则与锚点 root 不符。
//
// 残余风险要说清：密钥和锚点都在同一台机器、同一用户下，拿到同权限的攻击者
// 仍可把三份文件一起改。真正的"不可抵赖"必须把根哈希送出本机（远端 syslog /
// 另一台节点），这一步留到后续版本，不在本轮假装做到。
//
// 零依赖：crypto/hmac、crypto/sha256、crypto/rand。

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const auditAlgHMAC = "hmac-sha256"

// 测试可覆盖（默认落在 appDir()/state 下）
var (
	auditKeyPathVar    string
	auditAnchorPathVar string
)

var (
	auditKeyOnce  sync.Once
	auditKeyVal   []byte
	auditKeyErr   error
	auditAnchorMu sync.Mutex
)

func auditKeyPath() string {
	if auditKeyPathVar != "" {
		return auditKeyPathVar
	}
	return filepath.Join(appDir(), "state", "audit-hmac.key")
}

func auditAnchorPath() string {
	if auditAnchorPathVar != "" {
		return auditAnchorPathVar
	}
	return filepath.Join(appDir(), "state", "audit-anchor.jsonl")
}

// auditKey 惰性加载/生成 32 字节密钥（0600）。失败返回错误，调用方降级为旧链。
func auditKey() ([]byte, error) {
	auditKeyOnce.Do(func() {
		p := auditKeyPath()
		if b, err := os.ReadFile(p); err == nil && len(b) == 32 {
			auditKeyVal = b
			return
		}
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			auditKeyErr = err
			return
		}
		k := make([]byte, 32)
		if _, err := rand.Read(k); err != nil {
			auditKeyErr = err
			return
		}
		if err := os.WriteFile(p, k, 0600); err != nil {
			auditKeyErr = err
			return
		}
		auditKeyVal = k
	})
	return auditKeyVal, auditKeyErr
}

// auditV3Body 规范化序列化（Hash 清空、Alg 参与）。
func auditV3Body(e AuditV2Entry) []byte {
	e.Hash = ""
	b, _ := json.Marshal(e)
	return b
}

// auditV3HashEntry 计算 HMAC 链值：HMAC(key, prevHash || 规范化JSON)。
func auditV3HashEntry(e AuditV2Entry, key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(e.PrevHash))
	m.Write(auditV3Body(e))
	return hex.EncodeToString(m.Sum(nil))
}

// auditV3HashLegacy 旧算法（无密钥 SHA-256），仅用于验证 5.5.6 之前的存量条目。
func auditV3HashLegacy(e AuditV2Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// ===================== 链外锚点 =====================

type auditAnchorLine struct {
	Day  string `json:"day"`
	Seq  int    `json:"seq"`
	Root string `json:"root"` // 该 seq 的条目 hash
	At   string `json:"at"`
	Prev string `json:"prev"` // 上一条锚点的 mac（空 = 首条）
	Mac  string `json:"mac"`  // HMAC(key, day|seq|root|at|prev)
}

func auditAnchorMac(key []byte, l auditAnchorLine) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(l.Day + "|" + fmt.Sprint(l.Seq) + "|" + l.Root + "|" + l.At + "|" + l.Prev))
	return hex.EncodeToString(m.Sum(nil))
}

// auditV3Checkpoint 追加一条锚点。失败只记日志不阻断审计写入（可用性优先），
// 但验证端会因"锚点缺失"给出降级提示。
func auditV3Checkpoint(day string, seq int, root string) {
	key, err := auditKey()
	if err != nil {
		return
	}
	auditAnchorMu.Lock()
	defer auditAnchorMu.Unlock()

	prev := ""
	if last, ok := auditAnchorLastLocked(); ok {
		prev = last.Mac
	}
	l := auditAnchorLine{Day: day, Seq: seq, Root: root, At: time.Now().Format(time.RFC3339Nano), Prev: prev}
	l.Mac = auditAnchorMac(key, l)
	b, _ := json.Marshal(l)

	p := auditAnchorPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(b, '\n'))
}

const (
	// auditAnchorTailWindow 首次尾读窗口。一条锚点行约 200-300 字节，8KB 能覆盖
	// 几十行；文件比它短时一次整读，等价于旧行为。
	auditAnchorTailWindow = 8 << 10
	// auditAnchorTailMax 尾读窗口上限。窗口涨到 1MB 还解析不出有效行（异常超长行 /
	// 乱码），退回全量扫，只求正确。
	auditAnchorTailMax = 1 << 20
)

// auditAnchorTailBytes 累计尾读实际读到的字节数。只给测试断言"没有全量扫文件"用，
// 生产路径只是一次原子加。
var auditAnchorTailBytes atomic.Int64

// auditAnchorLineFromTail 在尾读窗口里找最后一条可解析锚点（要求 mac 非空，与旧实现一致）。
// truncated 表示窗口首段是被切断的半行，必须丢弃。
func auditAnchorLineFromTail(buf []byte, truncated bool) (auditAnchorLine, bool) {
	lines := strings.Split(string(buf), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if truncated && i == 0 {
			break
		}
		line := strings.TrimSpace(lines[i])
		if line == "" {
			continue
		}
		var l auditAnchorLine
		if json.Unmarshal([]byte(line), &l) == nil && l.Mac != "" {
			return l, true
		}
	}
	return auditAnchorLine{}, false
}

// auditAnchorLastLocked 读末条锚点（调用方持 auditAnchorMu）。
//
// v5.5.21：旧实现每次审计写入都用 bufio.Scanner 把整个锚点文件从头扫到尾。
// 锚点每写一条审计就追一行，于是总成本是 O(n²)——审计到百万条时，每次写都要
// 扫几十到几百 MB。现在改成读文件尾部窗口，命中就返回，退化为 O(1) 读取。
func auditAnchorLastLocked() (auditAnchorLine, bool) {
	f, err := os.Open(auditAnchorPath())
	if err != nil {
		return auditAnchorLine{}, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 {
		return auditAnchorLine{}, false
	}
	size := st.Size()
	win := int64(auditAnchorTailWindow)
	for {
		start := size - win
		if start < 0 {
			start = 0
		}
		buf := make([]byte, size-start)
		n, rerr := f.ReadAt(buf, start)
		if rerr != nil && rerr != io.EOF {
			return auditAnchorLine{}, false
		}
		buf = buf[:n]
		auditAnchorTailBytes.Add(int64(n))
		if l, ok := auditAnchorLineFromTail(buf, start > 0); ok {
			return l, true
		}
		if start == 0 {
			return auditAnchorLine{}, false
		}
		if win >= auditAnchorTailMax {
			return auditAnchorScanLast(f)
		}
		win *= 4
	}
}

// auditAnchorScanLast 是尾读的兜底：全量扫描取末条（v5.5.20 及之前的实现）。
func auditAnchorScanLast(f *os.File) (auditAnchorLine, bool) {
	var last auditAnchorLine
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return last, false
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l auditAnchorLine
		if json.Unmarshal([]byte(line), &l) == nil {
			last = l
		}
	}
	return last, last.Mac != ""
}

// auditV3AnchorLast 返回指定日期的最后一条锚点。
func auditV3AnchorLast(day string) (auditAnchorLine, bool) {
	auditAnchorMu.Lock()
	defer auditAnchorMu.Unlock()
	var last auditAnchorLine
	f, err := os.Open(auditAnchorPath())
	if err != nil {
		return last, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	found := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l auditAnchorLine
		if json.Unmarshal([]byte(line), &l) == nil && l.Day == day {
			last, found = l, true
		}
	}
	return last, found
}

// auditAnchorDaysOf 扫锚点文件，按日期保留该日最大的 seq。
// 返回 nil 表示锚点文件不存在（5.5.6 之前的库）；空 map 表示文件在但没有有效行。
func auditAnchorDaysOf(path string) map[string]int {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	days := map[string]int{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var l auditAnchorLine
		if json.Unmarshal([]byte(line), &l) != nil || l.Day == "" {
			continue
		}
		if l.Seq > days[l.Day] {
			days[l.Day] = l.Seq
		}
	}
	return days
}

// auditMissingDay 锚点说有、审计目录里没有的一天（v5.5.15）。
type auditMissingDay struct {
	Date      string `json:"date"`
	AnchorSeq int    `json:"anchorSeq"`
}

// auditV3MissingDays 返回"锚点记录过、但 audit-<day>.jsonl 不在目录里"的日期（升序）。
// 这是 v5.5.14 在 CLI（-dir 模式）里补上的整日删除检出，这里让 HTTP 接口同源。
func auditV3MissingDays(present []string) []auditMissingDay {
	auditAnchorMu.Lock()
	days := auditAnchorDaysOf(auditAnchorPath())
	auditAnchorMu.Unlock()
	if len(days) == 0 {
		return nil
	}
	have := make(map[string]bool, len(present))
	for _, d := range present {
		have[d] = true
	}
	out := make([]auditMissingDay, 0, len(days))
	for d, seq := range days {
		if !have[d] {
			out = append(out, auditMissingDay{Date: d, AnchorSeq: seq})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	if len(out) == 0 {
		return nil
	}
	return out
}

// auditV3CheckAnchor 把"日志实际末条"与"锚点末日"对齐。
// 返回空串表示一致；否则返回人类可读的断点说明。
func auditV3CheckAnchor(day string, lastSeq int, lastHash string) (string, bool) {
	anchor, ok := auditV3AnchorLast(day)
	if !ok {
		// 老文件（5.5.6 之前）没有锚点：不判篡改，但要告诉调用方"未锚定"
		return "", false
	}
	if anchor.Seq > lastSeq {
		return fmt.Sprintf("尾部被截断：锚点记录到 seq=%d，日志只到 seq=%d（少 %d 条）",
			anchor.Seq, lastSeq, anchor.Seq-lastSeq), true
	}
	if anchor.Seq == lastSeq && anchor.Root != lastHash {
		return fmt.Sprintf("末日锚点 root 不符（seq=%d）：日志内容被重算过", lastSeq), true
	}
	if anchor.Seq < lastSeq {
		// 锚点落后（进程在两次检查点之间被杀）：不算篡改，属正常窗口
		return "", true
	}
	return "", true
}
