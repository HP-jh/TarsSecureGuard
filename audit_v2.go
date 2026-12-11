package main

// v3.2.2 审计升级（audit v2）：结构化 JSONL + 哈希链防篡改。
//
// v5.5.81：链的文件治理（按天分片、续链种子、保留期清理、全链重算）搬进
// internal/core/audit，本文件只留"策略与 HTTP 面"：
//   - 落盘怎么算 hash（HMAC 还是旧 SHA-256、密钥从哪来、密钥不可用怎么降级）→ auditHashForWrite；
//   - 链外锚点写入/比对 → auditV3Checkpoint / auditV3CheckAnchor；
//   - 目录位置、保留天数来自配置 → Options.Dir / RetentionDays。
//
// 为什么这么切：链的字节格式是被外部标尺（cmd/tsg-audit-verify）校验的契约，
// 搬动时必须一个比特都不变；而"要不要 HMAC"是会变的策略。把策略留在根包，
// 内部包只做"append 一行、验一遍、按时清理"，改策略不必碰链的机构。
//
// 既有行为逐条保留：目录不可用降级文本日志、seed 读到坏行时不跨过中间内容续链、
// 验签密钥只读不造、读停必须按断点上报、锚点比对在链通过之后。

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/core/audit"
	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// AuditV2Entry 保留原名：v3 哈希、锚点、导出等代码都按这个名字引用它。
type AuditV2Entry = audit.Entry

// 链的常量保留根包旧名（测试与 v3/锚点代码引用）。
const (
	auditV2Genesis      = audit.Genesis
	auditV2MaxLineBytes = audit.MaxLineBytes
)

var (
	auditKeyWarnOnce sync.Once
	auditV2Dir       string // audit/ 目录缓存；空 = 未解析
)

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

// auditHashForWrite 决定"这条用什么算法、hash 是多少"。这是策略，不是链的机构。
func auditHashForWrite(e audit.Entry) audit.Entry {
	// v5.5.6：有密钥就走 HMAC 链，密钥不可用则降级为旧链（并只提示一次）
	// v5.5.40：用 auditKeyForWrite——它会在运行中复核密钥文件是否还在，别拿缓存钥签到重启
	if key, kerr := auditKeyForWrite(); kerr == nil {
		e.Alg = audit.AlgHMAC
		e.Hash = auditV3HashEntry(e, key)
		return e
	} else {
		auditKeyWarnOnce.Do(func() {
			logMsg(fmt.Sprintf("[AUDIT-V3] HMAC 密钥不可用，审计链降级为旧算法: %v", kerr))
		})
	}
	e.Hash = auditV3HashLegacy(e)
	return e
}

// auditHashWant 验签侧：按条目声明的算法重算，旧条目（alg 空）保持零 IO。
func auditHashWant(e audit.Entry, key []byte) string {
	if e.Alg == "" {
		return auditV3HashLegacy(e)
	}
	return auditV3HashEntry(e, key)
}

// auditChain 全局链实例。构造失败直接 panic：一条没人能验的审计链比不写更危险。
var auditChain = mustAuditChain()

func mustAuditChain() *audit.Chain {
	c, err := audit.New(audit.Options{
		Dir: auditV2DirPath,
		RetentionDays: func() int {
			cfgMu.RLock()
			defer cfgMu.RUnlock()
			return cfg.Audit.RetentionDays
		},
		Logf: logMsg,
		Sanitize: func(s string) string {
			return scrubSecretValues(kernel.SanitizeField(s))
		},
		HashForWrite: auditHashForWrite,
		HashWant:     auditHashWant,
		KeyReadOnly: func() []byte {
			k, _ := auditKeyReadOnly()
			return k
		},
		OnAppended: auditV3Checkpoint,
		CheckAnchor: func(day string, lastSeq int, lastHash string) string {
			msg, _ := auditV3CheckAnchor(day, lastSeq, lastHash)
			return msg
		},
	})
	if err != nil {
		panic("审计链初始化失败: " + err.Error())
	}
	return c
}

// auditV2Write 写入一条 v2 审计（按天切换/续链/清理都在链内）。
func auditV2Write(action, tenant, group, user, ip, detail, trace string) {
	auditChain.Append(audit.Entry{
		Action: action,
		Tenant: tenant,
		Group:  group,
		User:   user,
		IP:     ip,
		Detail: detail,
		Trace:  trace,
	})
}

// auditV2SeedFor 续链种子（诊断/测试用；写入路径由链内部自动调用）。
func auditV2SeedFor(day string) (int, string, string) { return auditChain.SeedFor(day) }

// auditV2FilePath 指定日期的审计文件路径
func auditV2FilePath(day string) string { return auditChain.FilePath(day) }

// auditV2Verify 重算指定日期全链，返回（总数， 首个断点序号, 错误说明）
func auditV2Verify(day string) (int, int, string) { return auditChain.Verify(day) }

// auditV2ListDates 列出已有审计文件日期（升序，供导出/验证参数提示）
func auditV2ListDates() []string { return auditChain.ListDates() }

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
	sc.Buffer(make([]byte, 64*1024), audit.MaxLineBytes)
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
