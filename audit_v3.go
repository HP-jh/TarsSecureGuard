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
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/keyfile"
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

// errAuditKeyShape：密钥文件存在，但既不是 v2 容器，也不是 32 字节裸钥。
// 单独成值，便于日志与测试判别。
var errAuditKeyShape = errors.New("audit key file exists but is neither a v2 container nor a 32-byte raw key")

// errAuditKeyGone：运行中密钥文件被删除或被换成另一把钥匙。
var errAuditKeyGone = errors.New("audit key file disappeared or changed at runtime")

// auditKeyRecheckEvery 写入路径复核密钥文件的节流间隔（测试可置 0 关闭节流）。
var auditKeyRecheckEvery = time.Second

var (
	auditKeyCheckedAt atomic.Int64 // 上次复核密钥文件的 unixnano
	auditKeyGoneOnce  sync.Once
)

// 审计写入签名状态（v5.5.41）。
// v5.5.40 让写入路径在密钥失效时降级，但"现在到底还在不在签名"只写进一条
// warn-once 日志：验签接口照样回 intact=true（历史链确实没坏），运维看不出
// "今天新写的条目已经不可验"。状态要能被外部读出来，而不是只能 grep 日志。
const (
	auditSigningHmac     = "hmac"
	auditSigningDegraded = "degraded"
)

var (
	auditSigningDegradedFlag atomic.Bool
	auditSigningWhy          atomic.Value // string：降级原因（人类可读，不含密钥）
	auditKeyFpVal            atomic.Value // string：进程内已加载密钥的指纹
)

// auditDecodeKey 把密钥文件字节解成 HMAC 材质（32 字节）：
// 先试 v2 容器；magic 不匹配才回退裸 32 字节。容器一旦 magic 命中但校验失败，
// 必须报错——把损坏容器当裸钥读，等于把一份坏文件当成另一把新钥匙。
func auditDecodeKey(raw []byte) ([]byte, error) {
	if c, err := keyfile.Decode(raw); err == nil {
		if c.Alg != keyfile.AlgHMACSHA256 {
			return nil, fmt.Errorf("%w（容器算法为 %s）", errAuditKeyShape, c.Alg)
		}
		if len(c.Payload) != 32 {
			return nil, fmt.Errorf("%w（容器载荷 %d 字节）", errAuditKeyShape, len(c.Payload))
		}
		return c.Payload, nil
	} else if !errors.Is(err, keyfile.ErrNotContainer) {
		return nil, fmt.Errorf("审计密钥容器损坏，拒绝使用：%w", err)
	}
	if len(raw) == 32 {
		return raw, nil
	}
	return nil, fmt.Errorf("%w（实际 %d 字节）", errAuditKeyShape, len(raw))
}

// auditKeyFingerprint 只取 sha256 前 4 字节，够区分"同一把/换过"，不泄露密钥。
func auditKeyFingerprint(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:4])
}

// auditSigningState 只读探测当前写入签名状态，供验签接口与运维使用。
// 不写文件、不生成密钥、不依赖"最近发生过一次写"——密钥在两次写之间被删，
// 探测本身就要看得出来。
func auditSigningState() (string, string) {
	b, err := os.ReadFile(auditKeyPath())
	if err != nil {
		if os.IsNotExist(err) {
			return auditSigningDegraded, "state/audit-hmac.key 不存在：HMAC 写入与锚点已停止，恢复同一把密钥后自动回切"
		}
		return auditSigningDegraded, "密钥文件不可读（权限或被换成目录）：HMAC 写入与锚点已停止"
	}
	k, derr := auditDecodeKey(b)
	if derr != nil {
		return auditSigningDegraded, "密钥文件无法解析（长度异常或容器损坏，需 v2 容器或 32 字节裸钥）：HMAC 写入与锚点已停止，需人工处理该文件"
	}
	if fp, _ := auditKeyFpVal.Load().(string); fp != "" && fp != auditKeyFingerprint(k) {
		return auditSigningDegraded, "密钥文件与进程内缓存钥不一致（运行中被替换）：不会用新钥签名，需人工确认后重启"
	}
	return auditSigningHmac, ""
}

// auditKeyForWrite 写入路径取密钥：先吃缓存，但按节流间隔复核"文件还在、内容没换"
// （v5.5.40）。auditKeyOnce 的缓存会让"运行中密钥文件被删"继续用旧钥签名到重启为止，
// 那些条目在重启后无法验证，而且现场看不到任何异常。每条审计 stat 一次太贵，节流到
// 默认 1 秒——最坏情况下最多 1 秒内仍用缓存钥，之后立刻降级。
func auditKeyForWrite() ([]byte, error) {
	k, err := auditKey()
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixNano()
	if now-auditKeyCheckedAt.Load() < int64(auditKeyRecheckEvery) {
		return k, nil
	}
	auditKeyCheckedAt.Store(now)
	b, rerr := os.ReadFile(auditKeyPath())
	if rerr == nil {
		kb, derr := auditDecodeKey(b)
		if derr == nil && hmac.Equal(kb, k) {
			// v5.5.41：同一把密钥回到磁盘上就自动回切，并把"已恢复"记一次日志。
			// 只有内容完全相同才算恢复；换成另一把是密钥轮换，不在运行中自动接受。
			if auditSigningDegradedFlag.Swap(false) {
				auditSigningWhy.Store("")
				logMsg("[AUDIT-V3] 审计密钥已恢复：审计写入与锚点回到 HMAC 链")
			}
			return k, nil
		}
		auditSigningDegradedFlag.Store(true)
		if derr != nil {
			auditSigningWhy.Store("密钥文件格式损坏或无法解析，本条不用旧钥签名")
		} else {
			auditSigningWhy.Store("密钥文件内容与缓存钥不同（运行中被替换），本条不用旧钥签名")
		}
	} else {
		auditSigningDegradedFlag.Store(true)
		if os.IsNotExist(rerr) {
			auditSigningWhy.Store("密钥文件已被删除，本条及后续条目降级旧链")
		} else {
			auditSigningWhy.Store("密钥文件不可读，本条及后续条目降级旧链")
		}
	}
	auditKeyGoneOnce.Do(func() {
		logMsg("[AUDIT-V3] 审计密钥文件在运行中失效（被删或被换）：审计写入降级旧链，直到密钥恢复")
	})
	if rerr != nil {
		return nil, fmt.Errorf("运行中密钥文件不可用，本条降级旧链：%w", rerr)
	}
	return nil, fmt.Errorf("运行中密钥文件内容已变化（%d 字节），本条不用旧钥签名：%w", len(b), errAuditKeyGone)
}

// auditKey 惰性加载/生成 32 字节密钥（0600）。失败返回错误，调用方降级为旧链。
//
// v5.5.39：只有密钥文件**确实不存在**时才生成。文件存在但读不了、或长度不是 32 字节，
// 一律报错不覆盖——那种情况说明"这台机器曾经有过密钥"，覆盖写等于静默轮换：
// 旧密钥丢了，此前所有 HMAC 条目永久不可验，证据链被自己的初始化逻辑销毁。
// 轮换密钥必须是显式的运维动作（先归档旧钥），不能是"读失败就重新生成"的副作用。
func auditKey() ([]byte, error) {
	auditKeyOnce.Do(func() {
		p := auditKeyPath()
		b, rerr := os.ReadFile(p)
		if rerr == nil {
			kb, derr := auditDecodeKey(b)
			if derr != nil {
				auditKeyErr = fmt.Errorf("审计密钥文件已存在但无法解析（%d 字节），拒绝覆盖：%w", len(b), derr)
				return
			}
			auditKeyVal = kb
			auditKeyFpVal.Store(auditKeyFingerprint(kb))
			return
		}
		if !os.IsNotExist(rerr) {
			// 权限不足、是目录、IO 错误：都不是"首次启动"，不能靠生成新钥掩盖
			auditKeyErr = fmt.Errorf("审计密钥文件不可读，拒绝重建：%w", rerr)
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
		if err := os.WriteFile(p, keyfile.Encode(keyfile.AlgHMACSHA256, k, time.Now()), 0600); err != nil {
			auditKeyErr = err
			return
		}
		auditKeyVal = k
		auditKeyFpVal.Store(auditKeyFingerprint(k))
	})
	return auditKeyVal, auditKeyErr
}

// auditKeyReadOnly 只读密钥文件，绝不生成（v5.5.35）。
// 验签读路径用它：密钥缺失说明"没法验"，而不是"顺手造一把新密钥"。
func auditKeyReadOnly() ([]byte, bool) {
	b, err := os.ReadFile(auditKeyPath())
	if err != nil {
		return nil, false
	}
	k, derr := auditDecodeKey(b)
	if derr != nil {
		return nil, false
	}
	return k, true
}

// auditKeyInsecurePerm 检查密钥文件是否被"属主以外的人"可读（v5.5.42）。
// HMAC 链的全部保证是"没有密钥就算不出 hash"，这条保证的前提是密钥只有属主能读。
// 权限一旦宽到组内/所有人可读（0644、0640、0666…），密钥必须按已泄露处理：
// 链本身也许算得通，但"任何人可伪造"已成立，不能再对外宣称 intact。
// Windows 没有 POSIX 权限位（Mode().Perm() 是合成值），跳过，避免误报。
func auditKeyInsecurePerm() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	fi, err := os.Stat(auditKeyPath())
	if err != nil {
		return "" // 缺失/不可读由验签与 signing 各自报告，这里只管"能不能被别人读"
	}
	perm := fi.Mode().Perm()
	if perm&0077 == 0 {
		return ""
	}
	return fmt.Sprintf("审计密钥文件权限为 %04o（应为 0600）：同机其他用户可读到密钥，须按已泄露处理，HMAC 链不可信", uint32(perm))
}

// auditAnchorInsecurePerm 检查锚点文件权限是否宽于 0600（v5.5.43）。
// 锚点是链外证据：它只写 day/seq/root，但尾部截断、整日删除这些"链自身完好"
// 的篡改只有靠它才能抓到。权限一旦对属主以外开放，别人就能改写、追加或整份
// 替换锚点，而 HMAC 链照样算得通——这种锚点不能再当 intact 的依据。
// "属主以外可写"（0022）比"只可读"（0044）更严重，措辞分开便于处置。
// Windows 没有 POSIX 权限位，跳过，避免误报。
func auditAnchorInsecurePerm() string {
	if runtime.GOOS == "windows" {
		return ""
	}
	fi, err := os.Stat(auditAnchorPath())
	if err != nil {
		return "" // 缺失由 anchored/missingDays 报告，这里只管"别人能不能动"
	}
	perm := fi.Mode().Perm()
	if perm&0077 == 0 {
		return ""
	}
	if perm&0022 != 0 {
		return fmt.Sprintf("审计锚点文件权限为 %04o（应为 0600）：属主以外可写入或替换锚点，尾部截断与整日删除的证据可被伪造", uint32(perm))
	}
	return fmt.Sprintf("审计锚点文件权限为 %04o（应为 0600）：属主以外可读锚点（含每日根哈希），证据链元信息已泄露", uint32(perm))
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
	key, err := auditKeyForWrite() // v5.5.40：锚点同样不能拿失效的缓存钥签名
	if err != nil {
		return
	}
	auditAnchorMu.Lock()
	defer auditAnchorMu.Unlock()

	prev := ""
	if last, ok, aborted := auditAnchorLastLocked(); ok {
		prev = last.Mac
	} else if aborted != "" {
		// 读不到锚点末条：不能留空 prev（空 prev 会被当成新链起点，等于悄悄重置锚点链），
		// 也不拿旧锚点续链。写一个中断标记，让锚点链在验证时显形断开。
		h := sha256.Sum256([]byte("anchor-tail-aborted:" + aborted))
		prev = "aborted:" + hex.EncodeToString(h[:])
		logMsg(fmt.Sprintf("[AUDIT-V3] 锚点末条读取中止（%s）：本条锚点以中断标记续链，验签会在锚点链断开处报错", aborted))
	}
	l := auditAnchorLine{Day: day, Seq: seq, Root: root, At: time.Now().Format(time.RFC3339Nano), Prev: prev}
	l.Mac = auditAnchorMac(key, l)
	b, _ := json.Marshal(l)

	p := auditAnchorPath()
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		logMsg(fmt.Sprintf("[AUDIT-V3] 锚点目录创建失败（%v）：本条锚点未落盘，验签会按锚点缺失处理", err))
		return
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		logMsg(fmt.Sprintf("[AUDIT-V3] 锚点文件打开失败（%v）：本条锚点未落盘，验签会按锚点缺失处理", err))
		return
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		logMsg(fmt.Sprintf("[AUDIT-V3] 锚点写入失败（%v）：本条锚点未落盘，验签会按锚点缺失处理", err))
		return
	}
	if err := f.Close(); err != nil {
		logMsg(fmt.Sprintf("[AUDIT-V3] 锚点文件关闭失败（%v）：末条可能未完整落盘，验签会按锚点损坏/缺失处理", err))
	}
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
//
// v5.5.32：第三个返回值是"兜底扫描被中止"的原因（超长行 / 读错误）。非空时 ok
// 必为 false——不允许把"读到的那条"当成文件末条，尾部截断检出正是靠末条锚点。
func auditAnchorLastLocked() (auditAnchorLine, bool, string) {
	f, err := os.Open(auditAnchorPath())
	if err != nil {
		return auditAnchorLine{}, false, ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() <= 0 {
		return auditAnchorLine{}, false, ""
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
			return auditAnchorLine{}, false, ""
		}
		buf = buf[:n]
		auditAnchorTailBytes.Add(int64(n))
		if l, ok := auditAnchorLineFromTail(buf, start > 0); ok {
			return l, true, ""
		}
		if start == 0 {
			return auditAnchorLine{}, false, ""
		}
		if win >= auditAnchorTailMax {
			return auditAnchorScanLast(f)
		}
		win *= 4
	}
}

// auditAnchorScanLast 是尾读的兜底：全量扫描取末条（v5.5.20 及之前的实现）。
//
// v5.5.32：全量扫同样会撞到超长行（>1MB）或读错误，旧实现不看 sc.Err()，循环中止后
// 把"最后一条读到的"当末条返回。后果是尾部截断检出被削弱：锚点明明记到 seq=100，
// 读不到就报成 seq=80，日志被截到 90 条时反而落在"锚点落后属正常窗口"里。
// 现在中止即返回原因，调用方据此写中断标记，而不是拿旧锚点续链。
func auditAnchorScanLast(f *os.File) (auditAnchorLine, bool, string) {
	var last auditAnchorLine
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return last, false, ""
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
	if rerr := sc.Err(); rerr != nil {
		return auditAnchorLine{}, false, rerr.Error()
	}
	return last, last.Mac != "", ""
}

// auditV3AnchorLast 返回指定日期的最后一条锚点。
// v5.5.22：走增量索引（auditanchorindex.go），不再每次全量扫锚点文件。
func auditV3AnchorLast(day string) (auditAnchorLine, bool) {
	auditAnchorMu.Lock()
	defer auditAnchorMu.Unlock()
	_, last, ok := auditAnchorSnapshot()
	if !ok {
		return auditAnchorLine{}, false
	}
	l, found := last[day]
	return l, found
}

// auditAnchorDaysOf 扫锚点文件，按日期保留该日最大的 seq。
// 返回 nil 表示锚点文件不存在（5.5.6 之前的库）；空 map 表示文件在但没有有效行。
// v5.5.22：现行路径走增量索引，其余路径（测试夹具/任意文件）走全量扫。
func auditAnchorDaysOf(path string) map[string]int {
	if path == auditAnchorPath() {
		days, _, ok := auditAnchorSnapshot()
		if !ok {
			return nil
		}
		return days
	}
	return auditAnchorDaysOfRaw(path)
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
