package main

// 双知识库合并（v5.5.83）。
//
// 合并前的状态很难解释：/api/kb 下面同时挂着两套互不相干的实现——
//   v1（knowledge_base.go）：加密落盘、分级、23 条内置种子，但只能 list/get；
//   v2（pkg/kb）：倒排索引 + 分块检索，但纯内存、进程一重启就空，而且写入
//     和 v1 完全无关，于是"同一个知识库"在两个接口下给出两套事实。
//
// 合并后的分工是明确的：
//   存储与分级 → 只有 v1（KnowledgeEntry，落盘、加密、审计）
//   切词与检索 → 只有 pkg/kb 的倒排索引（kb.DefaultKB）
// 两者用映射 ID "kb:<entryID>" 对齐：索引只是 v1 的一个投影，随时可以从 v1 重建。
//
// 这条原则决定了所有写操作的方向：**先写 v1，再更新索引**。反过来（先写索引）
// 一旦落盘失败，就会出现"搜得到、存不下"的条目——知识库最怕这种假数据。

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
	pkgkb "github.com/HP-jh/TarsSecureGuard/pkg/kb"
)

// kbDocPrefix 索引里文档 ID 的前缀，用它能一眼认出"这条索引背后是哪条条目"。
const kbDocPrefix = "kb:"

func kbDocID(entryID string) string { return kbDocPrefix + entryID }

// kbEntryIDFromDoc 从索引文档 ID 还原条目 ID；不是本前缀的一律返回空。
func kbEntryIDFromDoc(docID string) string {
	if !strings.HasPrefix(docID, kbDocPrefix) {
		return ""
	}
	return strings.TrimPrefix(docID, kbDocPrefix)
}

// kbIndexEntry 把一条条目灌进检索索引（幂等：同 ID 覆盖）。
func kbIndexEntry(e *KnowledgeEntry) {
	if e == nil || strings.TrimSpace(e.Content) == "" {
		return
	}
	_ = pkgkb.DefaultKB.Ingest(&pkgkb.Document{
		ID:      kbDocID(e.ID),
		Title:   e.Name,
		Content: e.Content,
		Source:  "knowledge:" + e.Category,
		Tags:    append([]string(nil), e.Tags...),
		Meta: map[string]string{
			"level":    e.Level.String(),
			"checksum": e.Checksum,
		},
	})
}

// kbReindexAll 从 v1 全量重建索引（启动时、以及"索引和存储不一致"的兜底）。
// 返回 (条目数, 被清掉的旧索引文档数)。
func kbReindexAll() (int, int) {
	if kb == nil {
		return 0, 0
	}
	dropped := 0
	for _, d := range pkgkb.DefaultKB.ListDocs() {
		if kbEntryIDFromDoc(d.ID) != "" {
			pkgkb.DefaultKB.DeleteDoc(d.ID)
			dropped++
		}
	}
	entries := kb.List("", LevelPublic)
	for _, e := range entries {
		kbIndexEntry(e)
	}
	return len(entries), dropped
}

// ===================== 统一后的 HTTP 面 =====================

// kbIngestRequest 是 /api/kb/ingest 的入参。
// 兼容 v2 老格式（title/content/source/tags），新增 level 与 category。
type kbIngestRequest struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Content  string   `json:"content"`
	Category string   `json:"category"`
	Level    *int     `json:"level"`
	Tags     []string `json:"tags"`
	Source   string   `json:"source"` // v2 兼容字段：作为 tag 记下来，不再单独存
	Format   string   `json:"format"` // v5.5.95：markdown | text（留空自动识别）
}

// looksLikeMarkdown 轻量判断正文是否含 Markdown 结构（标题/强调/代码/链接/清单）。
func looksLikeMarkdown(content string) bool {
	for _, line := range strings.Split(content, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "# ") || strings.HasPrefix(t, "## ") ||
			strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* ") ||
			strings.HasPrefix(t, "> ") || strings.HasPrefix(t, "```") ||
			strings.Contains(t, "**") || strings.Contains(t, "[[") ||
			strings.Contains(t, "](") {
			return true
		}
	}
	return false
}

func handleKBUnifiedIngest(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req kbIngestRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	req.Title = strings.TrimSpace(req.Title)
	req.Content = strings.TrimSpace(req.Content)
	if req.Title == "" || req.Content == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{
			"error": "title 与 content 都不能为空",
			"hint":  "合并后只有一个知识库：写入即落盘并建索引，不再有'只进内存'的旁路",
		})
		return
	}
	if kb == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
		return
	}
	cat := strings.TrimSpace(req.Category)
	if cat == "" {
		cat = CatExtender // 未分类的外部知识统一落到扩展器分类，避免造第六个空分类
	}
	level := LevelInternal
	if req.Level != nil {
		l := KnowledgeLevel(*req.Level)
		if l < LevelPublic || l > LevelConfidential {
			kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "level 只能是 0-3"})
			return
		}
		level = l
	}
	tags := make([]string, 0, len(req.Tags)+1)
	for _, t := range req.Tags {
		if t = strings.TrimSpace(t); t != "" {
			tags = append(tags, t)
		}
	}
	if src := strings.TrimSpace(req.Source); src != "" {
		tags = append(tags, "source:"+src)
	}
	e := &KnowledgeEntry{
		ID:       strings.TrimSpace(req.ID),
		Category: cat,
		Name:     req.Title,
		Level:    level,
		Content:  req.Content,
		Tags:     tags,
		Format:   "text",
		Meta:     map[string]interface{}{"ingestedVia": "api/kb/ingest"},
	}
	if e.ID != "" {
		if existing, err := kb.Get(e.ID); err == nil {
			if existing.Builtin {
				kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{"error": "内置常识只读，不可覆盖"})
				return
			}
			e.CreatedAt = existing.CreatedAt
			e.Meta["createdAtPreserved"] = true
		}
	}
	fmtWanted := strings.ToLower(strings.TrimSpace(req.Format))
	if fmtWanted == "markdown" || (fmtWanted == "" && looksLikeMarkdown(req.Content)) {
		applyMarkdownFields(e, req.Content)
	}
	if err := kb.Put(e); err != nil {
		kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "写入知识库失败: " + err.Error()})
		return
	}
	kbIndexEntry(e)
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "id": e.ID, "entryId": e.ID, "level": e.Level.String(), "format": e.Format, "store": "knowledge"})
}

func handleKBUnifiedQuery(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Query string `json:"query"`
		TopK  int    `json:"topK"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if strings.TrimSpace(req.Query) == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "query 不能为空"})
		return
	}
	res := pkgkb.DefaultKB.Query(req.Query, req.TopK)
	// 结果里带上条目 ID 与标题：调用方拿到的一律是"能回到 v1 的引用"，
	// 而不是一段来源不明的文本块。
	type hit struct {
		EntryID  string  `json:"entryId"`
		Title    string  `json:"title"`
		Text     string  `json:"text"`
		Score    float64 `json:"score"`
		Position int     `json:"position"`
	}
	hits := make([]hit, 0, len(res.Chunks))
	for _, c := range res.Chunks {
		eid := kbEntryIDFromDoc(c.DocID)
		title := ""
		if eid != "" && kb != nil {
			if e, err := kb.Get(eid); err == nil {
				title = e.Name
			}
		}
		hits = append(hits, hit{EntryID: eid, Title: title, Text: c.Text, Score: c.Score, Position: c.Position})
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"query":     res.Query,
		"hits":      hits,
		"total":     len(hits),
		"latencyMs": res.Latency,
		"store":     "knowledge",
	})
}

// kbPreview 取正文前 n 个字符做列表预览（按 rune 切，避免把中文截半个字）。
func kbPreview(text string, n int) string {
	rs := []rune(strings.TrimSpace(text))
	if len(rs) <= n {
		return string(rs)
	}
	return string(rs[:n]) + "…"
}

func handleKBUnifiedDocs(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	if kb == nil {
		kernel.WriteJSON(w, map[string]interface{}{"docs": []interface{}{}, "total": 0})
		return
	}
	cat := r.URL.Query().Get("category")
	entries := kb.List(cat, LevelPublic)
	sort.Slice(entries, func(i, j int) bool { return entries[i].UpdatedAt.After(entries[j].UpdatedAt) })
	docs := make([]map[string]interface{}, 0, len(entries))
	for _, e := range entries {
		docs = append(docs, map[string]interface{}{
			"id":        e.ID,
			"title":     e.Name,
			"category":  e.Category,
			"level":     int(e.Level),
			"levelName": e.Level.String(),
			"tags":      e.Tags,
			"builtin":   e.Builtin,
			"preview":   kbPreview(e.Content, 140),
			"format":    e.Format,
			"links":     e.Links,
			"checksum":  e.Checksum,
			"version":   e.Version,
			"updatedAt": e.UpdatedAt,
		})
	}
	kernel.WriteJSON(w, map[string]interface{}{"docs": docs, "total": len(docs)})
}

func handleKBUnifiedDelete(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	id := strings.TrimSpace(req.ID)
	if id == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "id 不能为空"})
		return
	}
	if kb == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
		return
	}
	if e, err := kb.Get(id); err == nil && e.Builtin {
		kernel.WriteJSONStatus(w, http.StatusConflict, map[string]string{
			"error": "内置常识不可删除（随版本提供，只读）", "id": id,
		})
		return
	}
	// 先删索引再删存储：反过来的话，存储删成功、索引删失败会留下"搜得到但取不到"的幽灵。
	pkgkb.DefaultKB.DeleteDoc(kbDocID(id))
	if err := kb.Delete(id); err != nil {
		kernel.WriteJSONStatus(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "id": id})
}

func handleKBUnifiedStats(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	idx := pkgkb.DefaultKB.Stats()
	entries := 0
	byCat := map[string]int{}
	if kb != nil {
		list := kb.List("", LevelPublic)
		entries = len(list)
		for _, e := range list {
			byCat[e.Category]++
		}
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"store":      "knowledge",
		"entries":    entries,
		"byCategory": byCat,
		"index":      idx,
		"note":       fmt.Sprintf("一套存储（%d 条）+ 一个索引（%v 块），索引可由存储重建", entries, idx["chunks"]),
	})
}

// handleKBUnifiedReindex 用存储重建索引（v5.5.83）。
// 存在意义：索引是投影不是事实，任何"索引和存储不一致"的怀疑都应该能一键自愈，
// 而不是靠改代码或手删数据目录。
func handleKBUnifiedReindex(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if kb == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
		return
	}
	entries, dropped := kbReindexAll()
	kernel.WriteJSON(w, map[string]interface{}{
		"ok":      true,
		"entries": entries,
		"dropped": dropped,
		"index":   pkgkb.DefaultKB.Stats(),
	})
}
