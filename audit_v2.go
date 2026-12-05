package main

// v3.2.2 审计升级（audit v2）：结构化 JSONL + 哈希链防篡改。
//
// 设计目标：
//   - 既有 auditLog / auditLogT 全量无损升级：老文本行（logs/audit-*.log + 内存 500 条）
//     照旧供现有 UI / 检索使用，v2 结构化条目为增量落盘，二者并存零迁移。
//   - 每条 v2 条目携带 prev_hash + 本条 SHA-256 hash 形成「链」：任何对历史行
//     的增/删/改都会使其后所有条目的 hash 校验失败——篡改可检出、可定位。
//   - 按天分文件（audit/audit-YYYY-MM-DD.jsonl），重启续链：当天首次写入前读回
//     末行 seed（seq + prev_hash），链跨重启连续。
//   - 保留期治理：audit.retentionDays > 0 时按天清理过期文件（0=永久保留）。
//   - 验证与导出：
//       GET /api/admin/audit/verify?date=YYYY-MM-DD  —— 重算全链，报告首个断点
//       GET /api/admin/audit/export?date=YYYY-MM-DD  —— JSONL 下载（租户行级过滤）
//   - [MT_AUDIT_ISOLATION] 延续：导出按 tenant 行级过滤；非全局角色只见本租户；
//     verify 需 global 审计视野（链完整性是全局事实，逐租户验证无意义）。
//
// 零依赖：全部标准库（crypto/sha256、encoding/json）。

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ===================== 配置 =====================

// AuditCfg 审计 v2 配置段（config.json 顶层键 audit）
type AuditCfg struct {
	// RetentionDays 审计文件保留天数；0 = 永久保留（默认）
	RetentionDays int `json:"retentionDays"`
}

// ===================== 条目与链状态 =====================

// AuditV2Entry 审计 v2 结构化条目（JSONL 一行一条）
type AuditV2Entry struct {
	Seq      int    `json:"seq"`             // 当日文件内单调递增（从 1 起）
	Ts       string `json:"ts"`              // RFC3339Nano
	Action   string `json:"action"`          // 事件名（如 ACCESS_DENIED / GATEKEEPER_DENY）
	Tenant   string `json:"tenant"`          // 租户 ID；全局事件为 "*"
	Group    string `json:"group,omitempty"` // 用户组（可空）
	User     string `json:"user"`            // 操作者；系统事件为 "system"
	IP       string `json:"ip,omitempty"`    // 来源 IP（可空）
	Detail   string `json:"detail"`          // 详情（沿用既有 detail 文本）
	Trace    string `json:"trace,omitempty"` // 观测 trace id（可空）
	PrevHash string `json:"prevHash"`        // 前一条 hash；当日首条为 64 个 "0"
	Hash     string `json:"hash"`            // 本条 hash = SHA256(prevHash + 规范化JSON)
	Alg      string `json:"alg,omitempty"`   // v5.5.6：hmac-sha256；空 = 5.5.6 之前的旧链
}

var (
	auditKeyWarnOnce sync.Once
	auditV2Mu        sync.Mutex
	auditV2Dir       string // audit/ 目录；空 = 不可用（降级：只写旧文本日志）
	auditV2Day       string // 当前打开文件对应的日期（YYYY-MM-DD）
	auditV2Seq       int    // 当日已写入的最大 seq
	auditV2PrevHash  string // 当日末条 hash（链头）
	auditV2File      *os.File
	auditV2LastSweep time.Time
)

const auditV2Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// auditV2MaxLineBytes 单条审计行的读取上限，与独立验签器 cmd/tsg-audit-verify 的
// 8MB 对齐。两边阈值不一致时会出现最糟的组合：网关说"已验完"，第三方工具却还能
// 读到更多——对同一份证据给出两个结论。
const auditV2MaxLineBytes = 8 * 1024 * 1024

// auditV2DirPath 审计目录（惰性创建；失败则 v2 落盘禁用，服务不中断）
func auditV2DirPath() string {
	if auditV2Dir != "" {
		return auditV2Dir
	}
	d := filepath.Join(appDir(), "audit")
	if err := os.MkdirAll(d, 0755); err != nil {
		logMsg(fmt.Sprintf("[AUDIT-V2] 无法创建审计目录，v2 落盘禁用: %v", err))
		return ""
	}
	auditV2Dir = d
	return d
}

// auditV2FilePath 指定日期的审计文件路径
func auditV2FilePath(day string) string {
	return filepath.Join(auditV2DirPath(), "audit-"+day+".jsonl")
}

// auditV2SeedFor 当日首次写入前从文件末行恢复链头（seq + prev_hash）。
//
// 第三个返回值非空表示种子读取不完整（超长行 / I/O 错误，sc.Err() 已命中）。
// 这时绝不能把新条目接到"最后一条成功读到的行"上：链会悄悄跨过中间读不到的内容，
// 写者认为续链成功、验签者认为断链，同一份证据两个结论。改为把中断标记当链头，
// 新条目照写（审计不能因为文件有坏行就停止记录），但下一条验签必然在断点处报错。
func auditV2SeedFor(day string) (int, string, string) {
	f, err := os.Open(auditV2FilePath(day))
	if err != nil {
		return 0, auditV2Genesis, ""
	}
	defer f.Close()
	var last string
	lines := 0
	sc := bufio.NewScanner(f)
	// 与验签器/独立验签器同阈值：读的时候只认 8MB，才不会出现"写说读到了、验说没读到"
	sc.Buffer(make([]byte, 64*1024), auditV2MaxLineBytes)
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
		var pe AuditV2Entry
		if last != "" && json.Unmarshal([]byte(last), &pe) == nil {
			seq = pe.Seq // seq 接着最后一条完整行，prev_hash 换成中断标记
		}
		reason := fmt.Sprintf("[AUDIT-V2] 续链种子读取中止（%v）：只读到前 %d 条完整行，链头改为中断标记，下一次验签会在断点报链断裂", rerr, lines)
		return seq, hex.EncodeToString(h[:]), reason
	}
	if last == "" {
		return 0, auditV2Genesis, ""
	}
	var e AuditV2Entry
	if err := json.Unmarshal([]byte(last), &e); err != nil || e.Hash == "" {
		// 末行损坏：不中断写链，从 0 重算会掩盖篡改——改为拒绝续链（fail-close：
		// 新条目继续写，但链头指向损坏行的原始文本 hash，验证器会同时报告）
		h := sha256.Sum256([]byte("corrupted-tail:" + last))
		return 0, hex.EncodeToString(h[:]), ""
	}
	return e.Seq, e.Hash, ""
}

// auditV2Write 写入一条 v2 审计（内部含按天切换 / 续链 / 保留期清理）
func auditV2Write(action, tenant, group, user, ip, detail, trace string) {
	auditV2Mu.Lock()
	defer auditV2Mu.Unlock()
	dir := auditV2DirPath()
	if dir == "" {
		return // 目录不可用：降级为仅旧文本日志（已在调用方写入）
	}
	day := time.Now().Format("2006-01-02")
	if auditV2File == nil || auditV2Day != day {
		if auditV2File != nil {
			auditV2File.Close()
		}
		seq, prev, seedBroken := auditV2SeedFor(day)
		auditV2Seq, auditV2PrevHash = seq, prev
		if seedBroken != "" {
			logMsg(seedBroken)
		}
		f, err := os.OpenFile(auditV2FilePath(day), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0640)
		if err != nil {
			logMsg(fmt.Sprintf("[AUDIT-V2] 打开审计文件失败，v2 落盘暂停: %v", err))
			auditV2File = nil
			return
		}
		auditV2File, auditV2Day = f, day
		auditV2SweepLocked()
	}
	// 审计是跨租户/跨角色的持久层：在这里统一清洗，调用方不需要记得。
	action = kernel.SanitizeField(action)
	tenant = kernel.SanitizeField(tenant)
	group = kernel.SanitizeField(group)
	user = kernel.SanitizeField(user)
	ip = kernel.SanitizeField(ip)
	detail = scrubSecretValues(kernel.SanitizeField(detail))
	if tenant == "" {
		tenant = "*"
	}
	if user == "" {
		user = "system"
	}
	e := AuditV2Entry{
		Seq:      auditV2Seq + 1,
		Ts:       time.Now().Format(time.RFC3339Nano),
		Action:   action,
		Tenant:   tenant,
		Group:    group,
		User:     user,
		IP:       ip,
		Detail:   detail,
		Trace:    trace,
		PrevHash: auditV2PrevHash,
	}
	// v5.5.6：有密钥就走 HMAC 链，密钥不可用则降级为旧链（并只提示一次）
	// v5.5.40：用 auditKeyForWrite——它会在运行中复核密钥文件是否还在，别拿缓存钥签到重启
	if key, kerr := auditKeyForWrite(); kerr == nil {
		e.Alg = auditAlgHMAC
		e.Hash = auditV3HashEntry(e, key)
	} else {
		auditKeyWarnOnce.Do(func() {
			logMsg(fmt.Sprintf("[AUDIT-V3] HMAC 密钥不可用，审计链降级为旧算法: %v", kerr))
		})
		e.Hash = auditV3HashLegacy(e)
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	if _, err := auditV2File.Write(append(line, '\n')); err != nil {
		logMsg(fmt.Sprintf("[AUDIT-V2] 审计写入失败: %v", err))
		return
	}
	auditV2Seq = e.Seq
	auditV2PrevHash = e.Hash
	if e.Alg == auditAlgHMAC {
		// 链外锚点：让"尾部删几条 + 整链重算"都留下比对依据
		auditV3Checkpoint(day, e.Seq, e.Hash)
	}
}

// auditV2EntryHash 规范化序列化后与 prevHash 一起取 SHA-256
func auditV2EntryHash(e AuditV2Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// auditV2SweepLocked 保留期清理（调用方持有 auditV2Mu）。每天最多执行一次。
func auditV2SweepLocked() {
	if !auditV2LastSweep.IsZero() && time.Since(auditV2LastSweep) < 24*time.Hour {
		return
	}
	auditV2LastSweep = time.Now()
	cfgMu.RLock()
	retention := cfg.Audit.RetentionDays
	cfgMu.RUnlock()
	if retention <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -retention).Format("2006-01-02")
	entries, err := os.ReadDir(auditV2DirPath())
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
			if err := os.Remove(filepath.Join(auditV2DirPath(), name)); err == nil {
				logMsg(fmt.Sprintf("[AUDIT-V2] 保留期清理：%s（retention=%dd）", name, retention))
			}
		}
	}
}

// ===================== 验证与导出 =====================

// auditV2Verify 重算指定日期全链，返回（总数， 首个断点序号, 错误说明）
func auditV2Verify(day string) (int, int, string) {
	f, err := os.Open(auditV2FilePath(day))
	if err != nil {
		return 0, 0, "审计文件不存在: " + day
	}
	defer f.Close()
	prev := auditV2Genesis
	seq := 0
	// v5.5.38：验签是读路径，密钥只读不造。auditKey() 在密钥缺失时会"顺手生成一把新的"，
	// 用在这里等于：密钥一丢（删了/写坏），一次验签就静默换钥，随后所有历史 HMAC 条目
	// 全部"hash 不匹配"——把"密钥不可用"误报成"内容被篡改"。改成只读 + 明确诊断。
	var verifyKey []byte
	keyTried := false
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), auditV2MaxLineBytes)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditV2Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			return seq, e.Seq, fmt.Sprintf("第 %d 行不是合法 JSON", lineNo)
		}
		if e.PrevHash != prev {
			return seq, e.Seq, fmt.Sprintf("第 %d 条 prevHash 断链（期望 %s… 实际 %s…）", e.Seq, prev[:8], e.PrevHash[:8])
		}
		// v5.5.6：新条目走 HMAC（需要密钥），旧条目保持 SHA-256 兼容验证
		var want string
		switch e.Alg {
		case "":
			want = auditV3HashLegacy(e)
		case auditAlgHMAC:
			if !keyTried {
				// 只在本日确实有 HMAC 条目时才碰密钥文件：纯旧链验签保持零 IO。
				verifyKey, _ = auditKeyReadOnly()
				keyTried = true
			}
			if len(verifyKey) != 32 {
				// 密钥缺失 ≠ 内容被改：这两件事的报告必须能分开，否则恢复密钥后
				// 运维会以为审计文件被动过。
				return seq, e.Seq, "HMAC 密钥不可用：state/audit-hmac.key 不存在或不是 32 字节，本条无法验证（属密钥缺失，不是内容被篡改）；恢复密钥后请重验"
			}
			want = auditV3HashEntry(e, verifyKey)
			if e.Seq != seq+1 {
				return seq, e.Seq, fmt.Sprintf("seq 不连续：期望 %d 实际 %d（中间被删除）", seq+1, e.Seq)
			}
		default:
			return seq, e.Seq, "未知链算法: " + e.Alg
		}
		if want != e.Hash {
			return seq, e.Seq, fmt.Sprintf("第 %d 条 hash 不匹配（内容被篡改或损坏）", e.Seq)
		}
		prev = e.Hash
		seq = e.Seq
	}
	if err := sc.Err(); err != nil {
		// 读停在第 lineNo 行之后：可能是单行超出上限，也可能是磁盘读失败。
		// 无论哪种，后面的条目都没被校验过——必须按断点上报，不能把"验了一半"
		// 说成"全链通过"（独立验签器一直是这么做的，这里补齐对齐）。
		return seq, seq + 1, fmt.Sprintf("读取中止：第 %d 行之后无法继续（%v）；已验 seq=%d，其余内容未被校验", lineNo+1, err, seq)
	}
	if seq == 0 {
		return 0, 0, "当日无审计条目"
	}
	// 链外锚点：尾部截断 / 整链重算在这里露馅
	if msg, _ := auditV3CheckAnchor(day, seq, prev); msg != "" {
		return seq, seq, msg
	}
	return seq, 0, ""
}

// auditV2ListDates 列出已有审计文件日期（升序，供导出/验证参数提示）
func auditV2ListDates() []string {
	entries, err := os.ReadDir(auditV2DirPath())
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

// auditDeepWanted 解析 deep 参数。只认明确的正值：拼错/留空都按"不深度复核"处理，
// 悄悄降级成深度扫（或悄悄当成深扫）都会让"这次到底是怎么验的"变得不可预期。
func auditDeepWanted(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	}
	return false
}

// handleAuditVerify GET /api/admin/audit/verify?date=YYYY-MM-DD[&deep=1]
// 链完整性是全局事实：仅 global_admin / global_auditor（含单管理员回退）可验。
func handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok || (!id.Global && id.Role != "global_admin" && id.Role != "global_auditor") {
		kernel.WriteJSONStatus(w, http.StatusForbidden, map[string]string{"error": "审计链验证需要全局审计视野（global_admin / global_auditor）"})
		return
	}
	day := r.URL.Query().Get("date")
	if day == "" {
		day = time.Now().Format("2006-01-02")
	}
	// v5.5.37：deep=1 强制整份重扫锚点索引。默认增量路径只能证明"size/mtime/末行
	// 没变"，中段某条被同尺寸改写时它看不出来；需要确定答案时由调用方显式要一次。
	// 必须先于 auditV2Verify：链检查内部的锚点比对读的就是这份索引，先刷再验，
	// 否则 deep 只影响报告、不影响判定。
	deep := auditDeepWanted(r.URL.Query().Get("deep"))
	var anchorStat auditAnchorStat
	if deep {
		anchorStat = auditAnchorStatsDeep()
	} else {
		anchorStat = auditAnchorStats() // v5.5.29：锚点文件规模，增长趋势可视化
	}
	total, broken, msg := auditV2Verify(day)
	_, anchored := auditV3AnchorLast(day) // v5.5.6：是否已锚定
	// v5.5.33：锚点文件自身也要验——未声明的 prev 断裂 / 坏行说明锚点证据被改过
	anchorTrusted := anchorStat.anchorEvidenceTrusted()
	present := auditV2ListDates()
	if present == nil {
		present = []string{} // 空集也要出 []，别让客户端收到 null
	}
	missing := auditV3MissingDays(present) // v5.5.15：锚点说有、目录里没有的整日
	if missing == nil {
		missing = []auditMissingDay{}
	}
	dayMissing := false
	var dayAnchorSeq int
	for _, m := range missing {
		if m.Date == day {
			dayMissing, dayAnchorSeq = true, m.AnchorSeq
		}
	}
	// v5.5.42：密钥被属主以外的人可读，等于"谁都能伪造 HMAC"，链算得通也不算 intact。
	permIssue := auditKeyInsecurePerm()
	// v5.5.43：锚点被属主以外的人可写/可读，等于"截断与整日删除的证据可被改"，
	// 链算得通也不算 intact——锚点存在的意义就是补上链自身看不见的那部分。
	anchorPermIssue := auditAnchorInsecurePerm()
	intact := broken == 0 && total > 0 && !dayMissing && anchorTrusted && permIssue == "" && anchorPermIssue == ""
	// v5.5.41：写入签名状态单独暴露。intact 只回答"历史链有没有断"，回答不了
	// "今天新写的条目还能不能被验"——密钥在运行中失效后，新条目降级旧链，
	// 链本身完好（intact=true），但那些条目已不含 MAC。
	signing, signingWhy := auditSigningState()
	resp := map[string]interface{}{
		"date": day, "total": total, "intact": intact,
		"anchored":       anchored,
		"anchorChainOk":  anchorTrusted,
		"availableDates": present,
		"missingDays":    missing,
		"anchor":         anchorStat,
		"deepCheck":      deep,
		"signing":        signing,
	}
	if signingWhy != "" {
		resp["signingReason"] = signingWhy
	}
	if permIssue != "" {
		resp["keyPermIssue"] = permIssue
	}
	if anchorPermIssue != "" {
		resp["anchorPermIssue"] = anchorPermIssue
	}
	if !anchored && anchorStat.ReadError == "" {
		resp["note"] = "该日无锚点（5.5.6 之前的旧文件）：只有 HMAC 链可验，尾部截断不可检出"
	}
	switch {
	case broken != 0:
		resp["brokenAtSeq"] = broken
		resp["problem"] = msg
	case dayMissing:
		// 整日被删：链本身"每天从 genesis 重起"，删掉一天不会有任何断点——只能靠锚点抓
		resp["problem"] = fmt.Sprintf("该日审计文件缺失：锚点记录该日至少写了 %d 条，目录里没有 audit-%s.jsonl", dayAnchorSeq, day)
		resp["missing"] = true
	case !anchorTrusted:
		// 锚点文件被插入/删除过行：末日锚点可能被换成更早的一条，seq 落后会被当成
		// "正常窗口"，尾部截断与整日删除都失去证据——不能再说 intact。
		resp["problem"] = anchorStat.untrustedProblem()
	case permIssue != "":
		resp["problem"] = permIssue
	case anchorPermIssue != "":
		resp["problem"] = anchorPermIssue
	}
	auditLogT("AUDIT_V2_VERIFY", id.Tenant, "", id.Name, fmt.Sprintf("date=%s total=%d intact=%v anchor_breaks=%d bad_lines=%d bad_mac=%d mac_checked=%v anchor_read_err=%v deep=%v deep_bytes=%d missing=%d signing=%s key_perm_bad=%v anchor_perm_bad=%v %s",
		day, total, intact, anchorStat.ChainBreaks, anchorStat.BadLines, anchorStat.BadMac, anchorStat.MacChecked, anchorStat.ReadError != "", deep, anchorStat.DeepBytes, len(missing), signing, permIssue != "", anchorPermIssue != "", msg))
	kernel.WriteJSON(w, resp)
}

// handleAuditExport GET /api/admin/audit/export?date=YYYY-MM-DD
// [MT_AUDIT_ISOLATION]：非全局角色按 tenant 行级过滤；跨租户访问产生审计事件。
func handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	id, ok := identityFromRequest(r)
	if !ok {
		kernel.WriteJSONStatus(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
		return
	}
	day := r.URL.Query().Get("date")
	if day == "" {
		day = time.Now().Format("2006-01-02")
	}
	f, err := os.Open(auditV2FilePath(day))
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": "当日无审计文件"})
		return
	}
	defer f.Close()
	var b strings.Builder
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), auditV2MaxLineBytes)
	exported, skipped, lineNo := 0, 0, 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e AuditV2Entry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		if !id.Global && e.Tenant != id.Tenant && e.Tenant != "*" {
			skipped++
			if skipped == 1 {
				auditLogT("AUDIT_CROSS_TENANT_ACCESS", id.Tenant, "", id.Name, "审计导出已按租户过滤（其余行不展示）")
			}
			continue
		}
		b.WriteString(line)
		b.WriteByte('\n')
		exported++
	}
	if err := sc.Err(); err != nil {
		// 导出是取证动作：宁可 500 也不能给一份"看着完整、其实少了一截"的文件，
		// 否则拿去做审计/仲裁时，缺失会被当成"当天就这么多"。
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{
			"error": fmt.Sprintf("审计导出中止：第 %d 行之后无法继续（%v）；已读到 %d 条，未返回不完整文件", lineNo+1, err, exported),
		})
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=audit-%s-filtered.jsonl", day))
	w.Write([]byte(b.String()))
}
