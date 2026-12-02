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
	"encoding/json"
	"io"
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

// auditAnchorIndex 是锚点文件的解析结果。valid 是已解析到的字节偏移，必落在
// 换行之后（半行不算）。
type auditAnchorIndex struct {
	days  map[string]int
	last  map[string]auditAnchorLine
	valid int64
	lines int64 // 已解析的有效锚点行数（空行/坏行不计），用于规模观测
}

func newAuditAnchorIndex() auditAnchorIndex {
	return auditAnchorIndex{days: map[string]int{}, last: map[string]auditAnchorLine{}}
}

// ingest 把一条锚点行并入索引：每日保留最大 seq，同时保留该日最后出现的那条。
func (ix *auditAnchorIndex) ingest(line string) {
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	var l auditAnchorLine
	if json.Unmarshal([]byte(line), &l) != nil || l.Day == "" {
		return
	}
	ix.lines++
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
			ix.ingest(string(data[:i]))
			data = data[i+1:]
		}
		pending = data
		if len(pending) > indexMaxPendingBytes {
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
type auditAnchorStat struct {
	Exists    bool  `json:"exists"`
	Bytes     int64 `json:"bytes"`
	Lines     int64 `json:"lines"`
	Days      int   `json:"days"`
	TailBytes int64 `json:"tail_bytes"`
}

// auditAnchorLoadLocked 打开锚点文件并把索引按需推进到文件末尾。调用方必须持有
// auditAnchorSnapMu。ok=false 表示文件不存在、为空或读失败。
func auditAnchorLoadLocked() (*auditAnchorSnap, int64, bool) {
	p := auditAnchorPath()
	f, err := os.Open(p)
	if err != nil {
		return nil, 0, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 {
		return nil, 0, false
	}
	size := st.Size()

	c := auditAnchorSnapCache
	if c == nil || c.path != p || c.idx.valid > size {
		c = &auditAnchorSnap{path: p, idx: newAuditAnchorIndex()}
	}
	if c.idx.valid < size {
		off, err := c.idx.extend(f, c.idx.valid, size)
		if err != nil {
			auditAnchorSnapCache = nil
			return nil, 0, false
		}
		c.idx.valid = off
	}
	c.size, c.mod = size, st.ModTime()
	auditAnchorSnapCache = c
	return c, size, true
}

// auditAnchorStats 返回锚点文件当前规模。TailBytes 是末尾未成行的半行字节数。
// 与 snapshot 共用一份增量索引，不额外扫盘。
func auditAnchorStats() auditAnchorStat {
	auditAnchorSnapMu.Lock()
	defer auditAnchorSnapMu.Unlock()
	c, size, ok := auditAnchorLoadLocked()
	if !ok {
		return auditAnchorStat{}
	}
	tail := size - c.idx.valid
	if tail < 0 {
		tail = 0
	}
	return auditAnchorStat{Exists: true, Bytes: size, Lines: c.idx.lines, Days: len(c.idx.days), TailBytes: tail}
}

// auditAnchorSnapshot 返回锚点索引的副本。ok=false 表示文件不存在或读失败。
// 返回副本而不是内部 map：调用方在锁外读，内部 map 可能被下一次增量修改。
func auditAnchorSnapshot() (map[string]int, map[string]auditAnchorLine, bool) {
	auditAnchorSnapMu.Lock()
	defer auditAnchorSnapMu.Unlock()
	c, _, ok := auditAnchorLoadLocked()
	if !ok {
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
