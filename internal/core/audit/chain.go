package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Options 把"策略"从链的机构里分出去：
//
//   - 落盘怎么算 hash（要不要 HMAC、密钥哪来、密钥不可用怎么降级）是策略 → HashForWrite；
//   - 链外锚点、验签锚点比对属于审计体系的上层，仍留在调用方 → OnAppended / CheckAnchor；
//   - 目录位置、保留天数来自配置 → Dir / RetentionDays。
//
// 必填项只有 Dir、Logf、Sanitize、HashForWrite；缺了直接报错，不静默降级。
type Options struct {
	Dir           func() string // audit/ 目录；返回空表示链不可用（调用方降级到文本日志）
	RetentionDays func() int    // >0 时按天清理过期文件
	Logf          func(string)  // 运行日志（错误、清理、续链异常）
	Sanitize      func(string) string
	HashForWrite  func(Entry) Entry // 填 Alg/Hash；策略由调用方决定
	HashWant      func(Entry, []byte) string
	KeyReadOnly   func() []byte
	OnAppended    func(day string, seq int, hash string)
	CheckAnchor   func(day string, lastSeq int, lastHash string) string
	Now           func() time.Time
}

// Chain 是一条按天分片的追加式哈希链。
//
// 线程模型：内部一把 mutex 串行化所有写入；读（Verify/ListDates）不加写锁，
// 与历史行为一致（验签允许并发读，读到半写行会被 JSON 解析挡下并上报）。
type Chain struct {
	opts Options

	mu        sync.Mutex
	day       string
	seq       int
	prevHash  string
	file      *os.File
	lastSweep time.Time
}

// New 构造链。缺少必填项时返回错误——宁可启动就失败，也不要写出一条没人能验的链。
func New(opts Options) (*Chain, error) {
	var missing []string
	if opts.Dir == nil {
		missing = append(missing, "Dir")
	}
	if opts.Logf == nil {
		missing = append(missing, "Logf")
	}
	if opts.Sanitize == nil {
		missing = append(missing, "Sanitize")
	}
	if opts.HashForWrite == nil {
		missing = append(missing, "HashForWrite")
	}
	if len(missing) > 0 {
		return nil, errors.New("audit.Chain 缺少必填项: " + strings.Join(missing, ", "))
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.RetentionDays == nil {
		opts.RetentionDays = func() int { return 0 }
	}
	if opts.KeyReadOnly == nil {
		opts.KeyReadOnly = func() []byte { return nil }
	}
	if opts.HashWant == nil {
		opts.HashWant = func(e Entry, _ []byte) string { return "" }
	}
	return &Chain{opts: opts}, nil
}

// dirPath 惰性取目录（调用方负责创建；返回空即禁用落盘）。
func (c *Chain) dirPath() string { return c.opts.Dir() }

// FilePath 指定日期的审计文件路径。
func (c *Chain) FilePath(day string) string {
	d := c.dirPath()
	if d == "" {
		return ""
	}
	return filepath.Join(d, "audit-"+day+".jsonl")
}

// Append 写入一条审计（含按天切换 / 续链 / 保留期清理 / 锚点回调）。
func (c *Chain) Append(e Entry) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.dirPath() == "" {
		return // 目录不可用：调用方已写文本日志，这里静默降级
	}
	day := c.opts.Now().Format(DayLayout)
	if c.file == nil || c.day != day {
		if c.file != nil {
			c.file.Close()
		}
		seq, prev, seedBroken := c.SeedFor(day)
		c.seq, c.prevHash = seq, prev
		if seedBroken != "" {
			c.opts.Logf(seedBroken)
		}
		f, err := os.OpenFile(c.FilePath(day), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
		if err != nil {
			c.opts.Logf(fmt.Sprintf("[AUDIT-V2] 打开审计文件失败，v2 落盘暂停: %v", err))
			c.file = nil
			return
		}
		c.file, c.day = f, day
		c.sweepLocked()
	}

	// 审计是跨租户/跨角色的持久层：在这里统一清洗，调用方不需要记得。
	e.Action = c.opts.Sanitize(e.Action)
	e.Tenant = c.opts.Sanitize(e.Tenant)
	e.Group = c.opts.Sanitize(e.Group)
	e.User = c.opts.Sanitize(e.User)
	e.IP = c.opts.Sanitize(e.IP)
	e.Detail = c.opts.Sanitize(e.Detail)
	if e.Tenant == "" {
		e.Tenant = "*"
	}
	if e.User == "" {
		e.User = "system"
	}
	e.Seq = c.seq + 1
	e.Ts = c.opts.Now().Format(time.RFC3339Nano)
	e.PrevHash = c.prevHash
	// 不接受调用方预设的 Hash/Alg：链上的签名只能由策略产生，否则一个上游 bug
	// 就能写出一条"看似带 hash、其实没签"的条目，验签时无法与伪造区分。
	e.Alg, e.Hash = "", ""
	e = c.opts.HashForWrite(e)

	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	if _, err := c.file.Write(append(line, '\n')); err != nil {
		c.opts.Logf(fmt.Sprintf("[AUDIT-V2] 审计写入失败: %v", err))
		return
	}
	c.seq, c.prevHash = e.Seq, e.Hash
	if e.Alg == AlgHMAC && c.opts.OnAppended != nil {
		// 链外锚点：让"尾部删几条 + 整链重算"都留下比对依据
		c.opts.OnAppended(day, e.Seq, e.Hash)
	}
}

// SeedFor 从文件末行恢复链头（seq + prev_hash）。写入路径在切天/重启后自动调用；
// 导出它是为了让诊断与外部工具能回答"为什么这条链从这里续上/断在这里"。
//
// 第三个返回值非空表示种子读取不完整（超长行 / I/O 错误）。这时绝不能把新条目接到
// "最后一条成功读到的行"上：链会悄悄跨过中间读不到的内容，写者认为续链成功、
// 验签者认为断链，同一份证据两个结论。改为把中断标记当链头，新条目照写
// （审计不能因为文件有坏行就停止记录），但下一条验签必然在断点处报错。
func (c *Chain) SeedFor(day string) (int, string, string) {
	f, err := os.Open(c.FilePath(day))
	if err != nil {
		return 0, Genesis, ""
	}
	defer f.Close()
	var last string
	lines := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), MaxLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			last = line
			lines++
		}
	}
	if rerr := sc.Err(); rerr != nil {
		h := sha256.Sum256([]byte("seed-aborted:" + last + "|" + rerr.Error()))
		seq := 0
		var pe Entry
		if last != "" && json.Unmarshal([]byte(last), &pe) == nil {
			seq = pe.Seq // seq 接着最后一条完整行，prev_hash 换成中断标记
		}
		reason := fmt.Sprintf("[AUDIT-V2] 续链种子读取中止（%v）：只读到前 %d 条完整行，链头改为中断标记，下一次验签会在断点报链断裂", rerr, lines)
		return seq, hex.EncodeToString(h[:]), reason
	}
	if last == "" {
		return 0, Genesis, ""
	}
	var e Entry
	if err := json.Unmarshal([]byte(last), &e); err != nil || e.Hash == "" {
		// 末行损坏：不中断写链，从 0 重算会掩盖篡改——改为拒绝续链（fail-close：
		// 新条目继续写，但链头指向损坏行的原始文本 hash，验证器会同时报告）
		h := sha256.Sum256([]byte("corrupted-tail:" + last))
		return 0, hex.EncodeToString(h[:]), ""
	}
	return e.Seq, e.Hash, ""
}

// sweepLocked 保留期清理（调用方持有 c.mu）。每天最多执行一次。
func (c *Chain) sweepLocked() {
	if !c.lastSweep.IsZero() && time.Since(c.lastSweep) < 24*time.Hour {
		return
	}
	c.lastSweep = c.opts.Now()
	retention := c.opts.RetentionDays()
	if retention <= 0 {
		return
	}
	cutoff := c.opts.Now().AddDate(0, 0, -retention).Format(DayLayout)
	entries, err := os.ReadDir(c.dirPath())
	if err != nil {
		return
	}
	for _, en := range entries {
		name := en.Name()
		if !strings.HasPrefix(name, "audit-") || !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		day := strings.TrimSuffix(strings.TrimPrefix(name, "audit-"), ".jsonl")
		if len(day) == 10 && day < cutoff {
			if err := os.Remove(filepath.Join(c.dirPath(), name)); err == nil {
				c.opts.Logf(fmt.Sprintf("[AUDIT-V2] 保留期清理：%s（retention=%dd）", name, retention))
			}
		}
	}
}

// shortHash 取 hash 前 8 位用于错误信息。损坏文件里的字段可能为空或更短，
// 直接切片会 panic——验签器最不该在"文件坏"时自己先崩。
func shortHash(h string) string {
	if len(h) > 8 {
		return h[:8]
	}
	return h
}

// Verify 重算指定日期全链，返回（总数，首个断点序号，错误说明）。
func (c *Chain) Verify(day string) (int, int, string) {
	f, err := os.Open(c.FilePath(day))
	if err != nil {
		return 0, 0, "审计文件不存在: " + day
	}
	defer f.Close()

	prev := Genesis
	seq := 0
	// 验签是读路径，密钥只读不造：密钥一丢就静默换钥，会把"密钥不可用"误报成"内容被篡改"。
	var verifyKey []byte
	keyTried := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), MaxLineBytes)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return seq, e.Seq, fmt.Sprintf("第 %d 行不是合法 JSON", lineNo)
		}
		if e.PrevHash != prev {
			return seq, e.Seq, fmt.Sprintf("第 %d 条 prevHash 断链（期望 %s… 实际 %s…）", e.Seq, shortHash(prev), shortHash(e.PrevHash))
		}
		switch e.Alg {
		case "":
			// 旧链：不需要密钥，保持零 IO
		case AlgHMAC:
			if !keyTried {
				verifyKey = c.opts.KeyReadOnly()
				keyTried = true
			}
			if len(verifyKey) != 32 {
				return seq, e.Seq, "HMAC 密钥不可用：state/audit-hmac.key 不存在或不是 32 字节，本条无法验证（属密钥缺失，不是内容被篡改）；恢复密钥后请重验"
			}
			if e.Seq != seq+1 {
				return seq, e.Seq, fmt.Sprintf("seq 不连续：期望 %d 实际 %d（中间被删除）", seq+1, e.Seq)
			}
		default:
			return seq, e.Seq, "未知链算法: " + e.Alg
		}
		if want := c.opts.HashWant(e, verifyKey); want != e.Hash {
			return seq, e.Seq, fmt.Sprintf("第 %d 条 hash 不匹配（内容被篡改或损坏）", e.Seq)
		}
		prev = e.Hash
		seq = e.Seq
	}
	if err := sc.Err(); err != nil {
		return seq, seq + 1, fmt.Sprintf("读取中止：第 %d 行之后无法继续（%v）；已验 seq=%d，其余内容未被校验", lineNo+1, err, seq)
	}
	if seq == 0 {
		return 0, 0, "当日无审计条目"
	}
	// 链外锚点：尾部截断 / 整链重算在这里露馅
	if c.opts.CheckAnchor != nil {
		if msg := c.opts.CheckAnchor(day, seq, prev); msg != "" {
			return seq, seq, msg
		}
	}
	return seq, 0, ""
}

// Reset 丢弃内存中的链头与文件句柄，下一次 Append 会重新读文件种种子。
//
// 合法用途：审计文件被外部轮转/替换、切换审计目录；测试里也用它模拟进程重启。
// 因为它会让"内存链头"与"文件真实末条"重新对齐，属于显式动作，不做自动检测。
func (c *Chain) Reset() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	var err error
	if c.file != nil {
		err = c.file.Close()
		c.file = nil
	}
	c.day, c.seq, c.prevHash = "", 0, Genesis
	return err
}

// ListDates 列出已有审计文件日期（升序）。
func (c *Chain) ListDates() []string {
	d := c.dirPath()
	if d == "" {
		return nil
	}
	entries, err := os.ReadDir(d)
	if err != nil {
		return nil
	}
	var days []string
	for _, en := range entries {
		name := en.Name()
		if strings.HasPrefix(name, "audit-") && strings.HasSuffix(name, ".jsonl") {
			days = append(days, strings.TrimSuffix(strings.TrimPrefix(name, "audit-"), ".jsonl"))
		}
	}
	sort.Strings(days)
	return days
}

// Close 关闭当前文件句柄（测试与优雅退出用）。
func (c *Chain) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.file == nil {
		return nil
	}
	err := c.file.Close()
	c.file = nil
	return err
}

// ErrChainUnavailable 表示链目录不可用（调用方应降级到文本日志而不是报错）。
var ErrChainUnavailable = errors.New("audit chain 不可用：目录未就绪")
