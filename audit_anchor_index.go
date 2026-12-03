package main

// auditanchorindex.go v5.5.22：锚点文件的一次性/增量索引。
//
// 背景：GET /api/admin/audit/verify 一次请求会把 state/audit-anchor.jsonl 从头
// 扫三遍——auditV2Verify 里 auditV3CheckAnchor → auditV3AnchorLast 一遍，
// handleAuditVerify 里再 auditV3AnchorLast 一遍，auditV3MissingDays →
// auditAnchorDaysOf 再一遍。锚点每写一条审计就追一行，文件随审计量线性增长，
// 于是"验一次签"的成本随审计量线性涨，而且第一遍是在 auditAnchorMu 里做的，
// 扫描期间审计写入被挡住。
//
// v5.5.21 修的是写入路径的末行读（尾读）；这里修读取路径：把三处需求合并成
// 一份索引（每日本日最大 seq + 每日最后一条锚点），并且只在文件增长时读新增
// 的字节——锚点文件只追加，所以索引可以增量维护。
//
// 边界处理：只消费以 '\n' 结尾的完整行；文件末尾的半行不解析、不计入已消费
// 偏移，下次从那里继续（进程写一半被杀也不会让下一行被拼错）。单行超过
// indexMaxPendingBytes（异常/垃圾行）直接丢弃，不占内存。

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// indexReadChunk 单次增量读取上限。
	indexReadChunk = 1 << 20
	// indexMaxPendingBytes 半行缓冲上限：超过就判为垃圾行丢弃。
	indexMaxPendingBytes = 2 << 20
)

// auditAnchorIndexBytes 累计索引读取的字节数，只给测试断言"没有重复全量扫"用。
var auditAnchorIndexBytes atomic.Int64

// auditAnchorProbeBytes 累计"末行复核"读的字节数。与 auditAnchorIndexBytes 分开计：
// 前者是解析扫描，后者只读固定窗口（v5.5.36），混在一起会让增量断言看不出全量扫。
var auditAnchorProbeBytes atomic.Int64

// auditAnchorIndex 是锚点文件的解析结果。valid 是已解析到的字节偏移，必落在
// 换行之后（半行不算）。
//
// v5.5.33：索引顺带记录锚点文件"自身完不完整"——每条锚点的 prev 是否等于上一条的
// mac（断裂意味着中间被插入/删除/换行），以及有多少行根本解析不了。旧索引对这些
// 只是默默跳过，于是 HTTP 验签对"锚点文件被改过"完全无感：末日锚点被换成更早的
// 一条时，seq 落后会被当成"正常窗口"，尾部截断照样报 intact。
type auditAnchorIndex struct {
	days  map[string]int
	last  map[string]auditAnchorLine
	valid int64
	lines int64 // 已解析的有效锚点行数（空行/坏行不计），用于规模观测

	prevMac    string // 上一条有效锚点的 mac（跨日全局串联）
	chained    bool   // 是否见过带 prev 的锚点（区分 5.5 早期未串联的旧文件）
	breaks     int64  // 未声明的 prev 不连续次数
	declared   int64  // 写侧明说的中断（prev="aborted:…"），不算篡改
	legacy     int64  // 旧格式：全文件都没串联过时的空 prev
	bad        int64  // 非空但解析不了/缺 day 的行
	firstBreak int64  // 首个断裂落在第几个有效锚点行（1 起）
	skipping   bool   // 正在丢弃一条超长垃圾行

	// v5.5.35：锚点自身的 HMAC 也要验。只校 prev 串联是挡不住"重写整条链"的——
	// 攻击者删掉一行后，可以把后续每条的 prev 改成前一条的 mac（都是明文），
	// 串联就重新连续了。真正钉死内容的是 mac。
	key         []byte // 当前校验用的 32 字节密钥（读不到时为 nil，表示"没法验"）
	keyFp       string // 密钥指纹，密钥换了必须整份重扫，旧校验结果作废
	macChecked  bool   // 本次索引是否真的按密钥验过 mac
	badMac      int64  // mac 与当前密钥不符的行数
	firstBadMac int64  // 首处 mac 不符落在第几个有效锚点行（1 起）

	// v5.5.36：最后一条有效锚点的原始行（已 trim）。缓存靠 (path,size,密钥指纹) 判"没变"，
	// 但"同尺寸原地改写"不会改 size——把最后一条的 at/root 改掉、字节数保持不变，
	// 索引就一直拿着旧的解析结果和旧的 MAC 结论，进程不重启永远报 intact。
	// 存下末行原文，每次读只需 8KB 尾部窗口就能复核"末行还是不是这一行"。
	lastRaw string
}

func newAuditAnchorIndex() auditAnchorIndex {
	return auditAnchorIndex{days: map[string]int{}, last: map[string]auditAnchorLine{}}
}

// ingest 把一条锚点行并入索引：每日保留最大 seq，同时保留该日最后出现的那条，
// 并顺带核对锚点链的 prev 串联是否连续。
func (ix *auditAnchorIndex) ingest(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	var l auditAnchorLine
	if json.Unmarshal([]byte(line), &l) != nil || l.Day == "" {
		ix.bad++
		return
	}
	ix.lines++
	switch {
	case l.Prev == ix.prevMac:
		// 正常串联；文件首行 prev=="" 且 prevMac=="" 的"创世"情形也走这里
	case strings.HasPrefix(l.Prev, "aborted:"):
		// v5.5.32 写侧声明式中断：写的时候就读不到末条，断在这里是已知事实，不是篡改
		ix.declared++
	case l.Prev == "":
		// 5.5 早期的锚点没有串联字段。整份文件都没串联过时按旧格式容忍；
		// 一旦出现过串联，再冒出一条空 prev，就是"往新链里插了一条旧格式行"。
		if ix.chained {
			ix.breaks++
			if ix.firstBreak == 0 {
				ix.firstBreak = ix.lines
			}
		} else {
			ix.legacy++
		}
	default:
		ix.breaks++
		if ix.firstBreak == 0 {
			ix.firstBreak = ix.lines
		}
	}
	if l.Prev != "" {
		ix.chained = true
	}
	if ix.key != nil && l.Mac != auditAnchorMac(ix.key, l) {
		ix.badMac++
		if ix.firstBadMac == 0 {
			ix.firstBadMac = ix.lines
		}
	}
	ix.prevMac = l.Mac
	ix.lastRaw = line
	if l.Seq > ix.days[l.Day] {
		ix.days[l.Day] = l.Seq
	}
	ix.last[l.Day] = l
}

// extend 读 [off,size)，只消费完整行，返回新的已消费偏移（末尾半行留给下次）。
func (ix *auditAnchorIndex) extend(f *os.File, off, size int64) (int64, error) {
	consumed := off
	var pending []byte
	for consumed < size {
		n := size - consumed
		if n > indexReadChunk {
			n = indexReadChunk
		}
		buf := make([]byte, n)
		rn, err := f.ReadAt(buf, consumed)
		if err != nil && err != io.EOF {
			return off, err
		}
		buf = buf[:rn]
		auditAnchorIndexBytes.Add(int64(rn))
		consumed += int64(rn)
		if rn == 0 {
			break
		}
		data := append(pending, buf...)
		for {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				break
			}
			if ix.skipping {
				// 前半截是丢掉的那条超长行，行尾一到就恢复
				ix.skipping = false
			} else {
				ix.ingest(string(data[:i]))
			}
			data = data[i+1:]
		}
		pending = data
		if len(pending) > indexMaxPendingBytes {
			// 单行超过半行缓冲上限：判为垃圾行丢掉，但要计入 bad（v5.5.33），
			// 否则"锚点文件里塞一条超长行"在 verify 里完全不可见。
			if !ix.skipping {
				ix.bad++
				ix.skipping = true
			}
			pending = nil
		}
	}
	return consumed - int64(len(pending)), nil
}

// auditAnchorSnap 是索引缓存。锚点文件只追加，所以 (path,size) 可比对；
// size 变小说明文件被换掉/截断，必须整份重扫。
type auditAnchorSnap struct {
	path string
	size int64
	mod  time.Time
	idx  auditAnchorIndex
}

var (
	auditAnchorSnapMu    sync.Mutex
	auditAnchorSnapCache *auditAnchorSnap
)

// resetAuditAnchorIndex 丢弃缓存（测试与路径切换用）。
func resetAuditAnchorIndex() {
	auditAnchorSnapMu.Lock()
	auditAnchorSnapCache = nil
	auditAnchorSnapMu.Unlock()
}

// auditAnchorStat 是锚点文件的规模快照，只读、不改文件。
// 存在的意义：锚点每写一条审计就追一行，"无界增长"一直只是注释里的风险描述，
// 报出字节/条数/天数后，压缩或轮转才有决策依据。
//
// v5.5.33：除规模外还报"锚点文件自身完不完整"——chain_breaks 是未声明的 prev
// 断裂（中间被插入/删除），bad_lines 是解析不了的行。两者非零时锚点证据不可信，
// 尾部截断/整日删除都可能被掩盖。
type auditAnchorStat struct {
	Exists    bool  `json:"exists"`
	Bytes     int64 `json:"bytes"`
	Lines     int64 `json:"lines"`
	Days      int   `json:"days"`
	TailBytes int64 `json:"tail_bytes"`

	ChainBreaks    int64 `json:"chain_breaks"`
	BreaksDeclared int64 `json:"breaks_declared"`
	BadLines       int64 `json:"bad_lines"`
	FirstBreakLine int64 `json:"first_break_line,omitempty"`

	// ReadError 非空表示"锚点文件在、但读不了"（打不开/stat 失败/读到一半失败）。
	// v5.5.34：此前这种情况与"文件不存在"共用 ok=false，验签只能看到 Exists=false，
	// 于是把"证据不可用"当成"没有锚点"，照样回 intact=true。
	ReadError string `json:"read_error,omitempty"`
	readErr   error  // 与 ReadError 同源，留给调用方用 %w 包装

	MacChecked      bool  `json:"mac_checked"`
	BadMac          int64 `json:"bad_mac"`
	FirstBadMacLine int64 `json:"first_bad_mac_line,omitempty"`

	// v5.5.37：deep_checked 表示这份结论来自"整份重扫"而不是增量缓存。
	// 默认路径只复核末行（v5.5.36），中段某条被同尺寸改写、末行没动、mtime 又被
	// 设回去时，增量索引看不出来——那时候唯一的确定性答案就是主动深度复核。
	// deep_bytes 是这一轮实际重读的字节数，让"深度复核有多贵"可观测。
	DeepChecked bool  `json:"deep_checked,omitempty"`
	DeepBytes   int64 `json:"deep_bytes,omitempty"`
}

// anchorEvidenceTrusted 锚点文件自身是否可信：读得到、没有未声明断裂、也没有坏行。
// 写侧声明的中断（breaks_declared）是已知事实，不算不可信。
func (s auditAnchorStat) anchorEvidenceTrusted() bool {
	return s.ReadError == "" && s.ChainBreaks == 0 && s.BadLines == 0 && s.BadMac == 0
}

// untrustedProblem 把"锚点文件不可信"讲成人能直接采取行动的一句话。
func (s auditAnchorStat) untrustedProblem() string {
	parts := make([]string, 0, 3)
	if s.ReadError != "" {
		parts = append(parts, fmt.Sprintf("无法读取（%s）", s.ReadError))
	}
	if s.ChainBreaks > 0 {
		parts = append(parts, fmt.Sprintf("未声明的 prev 断裂 %d 处（首处第 %d 个锚点行）", s.ChainBreaks, s.FirstBreakLine))
	}
	if s.BadLines > 0 {
		parts = append(parts, fmt.Sprintf("无法解析的坏行 %d 条", s.BadLines))
	}
	if s.BadMac > 0 {
		parts = append(parts, fmt.Sprintf("%d 条锚点 MAC 与当前密钥不符（首处第 %d 个锚点行）", s.BadMac, s.FirstBadMacLine))
	}
	return "锚点文件自身不完整：" + strings.Join(parts, "、") +
		"；锚点证据不可信，尾部截断与整日删除可能被掩盖，请用 tsg-audit-verify -anchor 复核"
}

// auditAnchorLoadLocked 打开锚点文件并把索引按需推进到文件末尾。调用方必须持有
// auditAnchorSnapMu。返回值三态（v5.5.34）：
// auditAnchorTailUnchanged 复核"索引已解析段（截止 end 偏移）的末行是否还是 want"。
//
// 只读末尾 auditAnchorTailWindow 字节：一条锚点行两三百字节，末行的 root/at/prev/mac
// 都落在这个窗口里。末行比窗口还长（异常超长行）时退化为比窗口大小的尾部，
// 仍能覆盖行尾的 at/mac 字段。读不出来一律当作"变了"，宁可整份重扫也不放过。
func auditAnchorTailUnchanged(f *os.File, end int64, want string) bool {
	if want == "" || end <= 0 {
		return false
	}
	n := int64(auditAnchorTailWindow)
	if n > end {
		n = end
	}
	buf := make([]byte, n)
	rn, err := f.ReadAt(buf, end-n)
	if err != nil && err != io.EOF {
		return false
	}
	buf = buf[:rn]
	auditAnchorProbeBytes.Add(int64(rn))
	tail := strings.TrimRight(string(buf), "\n")
	if i := strings.LastIndexByte(tail, '\n'); i >= 0 {
		tail = tail[i+1:]
	}
	if tail == "" {
		return false
	}
	if len(tail) >= len(want) {
		return strings.HasSuffix(tail, want)
	}
	return strings.HasSuffix(want, tail)
}

// - snap!=nil：读到东西了；
// - snap==nil, err==nil：文件不存在或为空——5.5.6 之前的旧库没有锚点，属于已知状态；
// - snap==nil, err!=nil：文件在但读不了——证据不可用，调用方必须按"不可信"处理。
//
// v5.5.37：force 为真时跳过一切缓存判定，把这把文件从头重算一遍（deep 复核）。
// 增量路径再快也只能证明"末行没变、size 没变、mtime 没变"，证不了中段；中段
// 同尺寸改写要么等重启，要么靠这一次主动重扫。
func auditAnchorLoadLocked(force bool) (*auditAnchorSnap, int64, error) {
	p := auditAnchorPath()
	f, err := os.Open(p)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, 0, nil
		}
		return nil, 0, fmt.Errorf("打开锚点文件失败：%w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, fmt.Errorf("读取锚点文件状态失败：%w", err)
	}
	if st.Size() <= 0 {
		return nil, 0, nil
	}
	size := st.Size()

	// 密钥只读、不生成：验签路径上不能因为"密钥文件不在"顺手造一把新密钥
	// （那会把旧锚点全判成 MAC 不符，也会让攻击者删掉密钥就重置信任）。
	key, haveKey := auditKeyReadOnly()
	fp := ""
	if haveKey {
		sum := sha256.Sum256(key)
		fp = hex.EncodeToString(sum[:8])
	}

	c := auditAnchorSnapCache
	rescan := force || c == nil || c.path != p || c.idx.valid > size || c.idx.keyFp != fp
	if !rescan && c.idx.valid > 0 {
		// 复核"索引已经吃进去的那一段，末行还是不是当初那一行"。
		//
		// 为什么追加时也要复核：同尺寸原地改写（把末条锚点的 at/root 改掉、字节数不变）
		// 不会改 size，但如果改完恰好有一次正常追加，增量只解析新字节，被改的那一行
		// 永远不会被重算——MAC 这条防线就又瞎了。所以每次读都拿"末尾 8KB、截止到已解析
		// 偏移"复核一次末行原文，对不上就整份重扫；成本固定 8KB，与文件大小无关。
		//
		// mtime 只在"没有新增字节"时当信号用：追加本来就会改 mtime，拿它判断会退化成
		// 每次都全量扫。mid-file 同尺寸改写（末行没动、mtime 又被 utimensat 设回去、
		// 之后也没追加）增量路径仍然看不见——v5.5.37 用 deep 复核补这个口子。
		sameSize := c.idx.valid == size
		if (sameSize && !st.ModTime().Equal(c.mod)) || !auditAnchorTailUnchanged(f, c.idx.valid, c.idx.lastRaw) {
			rescan = true
		}
	}
	if rescan {
		c = &auditAnchorSnap{path: p, idx: newAuditAnchorIndex()}
	}
	c.idx.key, c.idx.keyFp, c.idx.macChecked = key, fp, haveKey
	if c.idx.valid < size {
		off, err := c.idx.extend(f, c.idx.valid, size)
		if err != nil {
			// 读失败后缓存不可信（可能读了一半），直接丢掉重来
			auditAnchorSnapCache = nil
			return nil, 0, fmt.Errorf("读取锚点文件失败：%w", err)
		}
		c.idx.valid = off
	}
	c.size, c.mod = size, st.ModTime()
	auditAnchorSnapCache = c
	return c, size, nil
}

// auditAnchorStatFrom 把索引快照翻译成对外结构。caller 持有 snapMu 或已拿到私有副本。
func auditAnchorStatFrom(c *auditAnchorSnap, size int64) auditAnchorStat {
	tail := size - c.idx.valid
	if tail < 0 {
		tail = 0
	}
	return auditAnchorStat{
		Exists: true, Bytes: size, Lines: c.idx.lines, Days: len(c.idx.days), TailBytes: tail,
		ChainBreaks: c.idx.breaks, BreaksDeclared: c.idx.declared, BadLines: c.idx.bad,
		FirstBreakLine: c.idx.firstBreak,
		MacChecked:     c.idx.macChecked, BadMac: c.idx.badMac, FirstBadMacLine: c.idx.firstBadMac,
	}
}

// auditAnchorStats 返回锚点文件当前规模。TailBytes 是末尾未成行的半行字节数。
// 与 snapshot 共用一份增量索引，不额外扫盘。读不了时 Exists=true + ReadError 说明原因，
// 不能与"没有锚点文件"混为一谈。
func auditAnchorStats() auditAnchorStat {
	auditAnchorSnapMu.Lock()
	defer auditAnchorSnapMu.Unlock()
	c, size, err := auditAnchorLoadLocked(false)
	if err != nil {
		return auditAnchorStat{Exists: true, ReadError: err.Error(), readErr: err}
	}
	if c == nil {
		return auditAnchorStat{}
	}
	return auditAnchorStatFrom(c, size)
}

// auditAnchorStatsDeep v5.5.37：丢掉增量缓存、整份重扫后再出结论。
//
// 为什么需要它：增量路径的"没变"只有三个证据——size 没变、mtime 没变、末行原文
// 没变。三者都能被"改中间某条 + utimensat 把 mtime 设回"绕过，末行一字未动。
// 常驻进程要拿到确定答案，只能真把每条锚点的 mac 重算一遍。这是显式、可计价的操作
// （deep_bytes 报出来），不放进默认请求路径，免得每次验签都退化成 O(文件大小)。
func auditAnchorStatsDeep() auditAnchorStat {
	before := auditAnchorIndexBytes.Load()
	auditAnchorSnapMu.Lock()
	defer auditAnchorSnapMu.Unlock()
	c, size, err := auditAnchorLoadLocked(true)
	if err != nil {
		return auditAnchorStat{Exists: true, ReadError: err.Error(), readErr: err, DeepChecked: true}
	}
	if c == nil {
		return auditAnchorStat{}
	}
	st := auditAnchorStatFrom(c, size)
	st.DeepChecked = true
	if n := auditAnchorIndexBytes.Load() - before; n > 0 {
		st.DeepBytes = n
	}
	return st
}

// auditAnchorSnapshot 返回锚点索引的副本。ok=false 表示文件不存在或读失败。
// 返回副本而不是内部 map：调用方在锁外读，内部 map 可能被下一次增量修改。
func auditAnchorSnapshot() (map[string]int, map[string]auditAnchorLine, bool) {
	auditAnchorSnapMu.Lock()
	defer auditAnchorSnapMu.Unlock()
	c, _, err := auditAnchorLoadLocked(false)
	if err != nil || c == nil {
		return nil, nil, false
	}
	days := make(map[string]int, len(c.idx.days))
	for k, v := range c.idx.days {
		days[k] = v
	}
	last := make(map[string]auditAnchorLine, len(c.idx.last))
	for k, v := range c.idx.last {
		last[k] = v
	}
	return days, last, true
}

// auditAnchorDaysOfRaw v5.5.20 及之前的实现：全量顺序扫，按日取最大 seq。
// 保留给"任意路径"的调用（测试夹具）与快照失败时的兜底。
func auditAnchorDaysOfRaw(path string) map[string]int {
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
