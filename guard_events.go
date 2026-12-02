package main

// guardevents.go —— v5.2 防护决策账本（内存环形缓冲 + 管理面只读接口）。
//
// 背景：守门人（gatekeeper）与 DLP 各自把拒绝写进审计链，但审计链是"事后取证"
// 的长日志，不适合做运行时态势面板。安全中心需要一个"刚刚发生了什么"的短账本：
// 谁、调了什么工具、哪一层拦的、为什么。本文件只做这件事，不持久化、不复制
// 审计链职责——重启即清空，长期证据仍以 audit 链为准。
//
// 安全不变量：
//  1. 只记录已经发生的判定，不参与决策，避免形成第二个策略源；
//  2. 写入路径固定容量，满即覆盖最旧，内存占用有上界；
//  3. 管理面只读，且返回字段不含工具参数原文（参数可能含密钥/PII）。

import (
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

const guardEventCap = 256

// GuardEvent 一条防护判定（已脱敏：只留工具名/用户/原因，不留参数）。
type GuardEvent struct {
	Time    string `json:"time"`
	Kind    string `json:"kind"`    // gatekeeper | dlp | mcp-pin | output
	Verdict string `json:"verdict"` // deny | confirm | allow | quarantine
	Tool    string `json:"tool"`
	User    string `json:"user"`
	Reason  string `json:"reason"`
	FP      string `json:"fp,omitempty"`
}

var (
	guardEventMu    sync.RWMutex
	guardEventRing  [guardEventCap]GuardEvent
	guardEventNext  int
	guardEventCount int
)

// recordGuardEvent 写入一条判定。参数必须是已脱敏的短文本。
func recordGuardEvent(kind, verdict, tool, user, reason, fp string) {
	if reason == "" {
		reason = "-"
	}
	e := GuardEvent{
		Time:    time.Now().Format(time.RFC3339),
		Kind:    kind,
		Verdict: verdict,
		Tool:    truncateForEvent(tool, 80),
		User:    truncateForEvent(user, 40),
		Reason:  truncateForEvent(reason, 240),
		FP:      truncateForEvent(fp, 16),
	}
	guardEventMu.Lock()
	guardEventRing[guardEventNext] = e
	guardEventNext = (guardEventNext + 1) % guardEventCap
	if guardEventCount < guardEventCap {
		guardEventCount++
	}
	guardEventMu.Unlock()
}

func truncateForEvent(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "…"
}

// snapshotGuardEvents 返回最近的判定（从新到旧），可按 kind/verdict 过滤。
func snapshotGuardEvents(limit int, kind, verdict string) []GuardEvent {
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	guardEventMu.RLock()
	defer guardEventMu.RUnlock()
	out := make([]GuardEvent, 0, limit)
	// 从 next-1 往回走，最多 count 条
	for i := 1; i <= guardEventCount && len(out) < limit; i++ {
		idx := (guardEventNext - i + guardEventCap) % guardEventCap
		e := guardEventRing[idx]
		if kind != "" && e.Kind != kind {
			continue
		}
		if verdict != "" && e.Verdict != verdict {
			continue
		}
		out = append(out, e)
	}
	return out
}

// guardEventStats 返回本次运行的判定计数（按 verdict 与 kind 分桶）。
func guardEventStats() map[string]interface{} {
	guardEventMu.RLock()
	defer guardEventMu.RUnlock()
	byVerdict := map[string]int{"deny": 0, "confirm": 0, "quarantine": 0}
	byKind := map[string]int{"gatekeeper": 0, "dlp": 0, "mcp-pin": 0, "output": 0}
	for i := 0; i < guardEventCount; i++ {
		e := guardEventRing[i]
		if _, ok := byVerdict[e.Verdict]; ok {
			byVerdict[e.Verdict]++
		}
		if _, ok := byKind[e.Kind]; ok {
			byKind[e.Kind]++
		}
	}
	return map[string]interface{}{
		"total": guardEventCount, "cap": guardEventCap,
		"byVerdict": byVerdict, "byKind": byKind,
	}
}

// guardEventKinds 供 UI 过滤条使用；固定返回，避免前端硬编码漂移。
func guardEventKinds() []string {
	return []string{"dlp", "gatekeeper", "mcp-pin", "output"}
}

// handleGuardEvents GET /api/admin/security/decisions?limit=30&kind=dlp&verdict=deny
// 返回短账本 + 计数。默认不带参数拿到最近 30 条；lite=1 只回事件，不回统计。
func handleGuardEvents(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	q := r.URL.Query()
	limit := 30
	if v := q.Get("limit"); v != "" {
		limit = atoiClamp(v, 1, 100)
	}
	kind := q.Get("kind")
	verdict := q.Get("verdict")
	events := snapshotGuardEvents(limit, kind, verdict)
	body := map[string]interface{}{"ok": true, "events": events, "total": len(events)}
	if q.Get("lite") != "1" {
		body["stats"] = guardEventStats()
		body["kinds"] = guardEventKinds()
		body["dlpEnabled"] = dlpEnabled()
	}
	kernel.WriteJSON(w, body)
}

// atoiClamp 小型整数解析（坏值回退默认，避免把查询参数当错误抛给 UI）。
func atoiClamp(s string, lo, hi int) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return lo
		}
		n = n*10 + int(c-'0')
		if n > hi {
			return hi
		}
	}
	if n < lo {
		return lo
	}
	return n
}

// guardEventSortForTest 测试辅助：按时间排序（生产快照本身已是新到旧）。
func guardEventSortForTest(in []GuardEvent) []GuardEvent {
	out := append([]GuardEvent(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i].Time < out[j].Time })
	return out
}

// resetGuardEventsForTest 测试辅助：清空环形缓冲，避免用例之间串味。
func resetGuardEventsForTest() {
	guardEventMu.Lock()
	guardEventRing = [guardEventCap]GuardEvent{}
	guardEventNext, guardEventCount = 0, 0
	guardEventMu.Unlock()
}
