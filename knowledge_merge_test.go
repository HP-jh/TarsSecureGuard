package main

// 双知识库合并的回归测试（v5.5.80）。
//
// 合并的核心承诺只有一句：**一套存储、一个索引，索引可由存储重建**。
// 下面的用例逐条钉：
//  1. 启动后索引必须覆盖全部内置条目（23 条），不能是空索引；
//  2. 写入一次后，存储与索引同时可见（老 v2 是"只有索引"）；
//  3. 删除后两边同时消失（不留"搜得到、取不到"的幽灵）；
//  4. 索引被清空后能从存储重建回来（证明索引只是投影）。

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	pkgkb "github.com/HP-jh/TarsSecureGuard/pkg/kb"
)

func kbTestServer(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	saved := kb
	if err := initKnowledgeBase(dir); err != nil {
		t.Fatalf("初始化知识库失败：%v", err)
	}
	t.Cleanup(func() { kb = saved })
}

func TestKBMergeIndexCoversBuiltinSeeds(t *testing.T) {
	kbTestServer(t)
	entries := kb.List("", LevelPublic)
	if len(entries) < 23 {
		t.Fatalf("内置种子应至少 23 条，实际 %d", len(entries))
	}
	docs := pkgkb.DefaultKB.ListDocs()
	if len(docs) != len(entries) {
		t.Fatalf("索引文档数 %d 应等于条目数 %d（索引是投影）", len(docs), len(entries))
	}
	for _, d := range docs {
		if kbEntryIDFromDoc(d.ID) == "" {
			t.Fatalf("索引里出现了非知识库来源的文档：%s", d.ID)
		}
	}
}

func TestKBMergeIngestWritesBoth(t *testing.T) {
	kbTestServer(t)
	body := `{"title":"合并测试条目","content":"这是一条用于验证双库合并的条目，关键词 鲸落协议","category":"policy","level":1}`
	req := httptest.NewRequest(http.MethodPost, "/api/kb/ingest", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleKBUnifiedIngest(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("写入失败：%d %s", w.Code, w.Body.String())
	}
	var resp struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.ID == "" {
		t.Fatalf("返回缺少 id：%s", w.Body.String())
	}
	// 存储侧
	if _, err := kb.Get(resp.ID); err != nil {
		t.Fatalf("写入后存储侧取不到：%v", err)
	}
	// 索引侧
	res := pkgkb.DefaultKB.Query("鲸落协议", 5)
	if len(res.Chunks) == 0 {
		t.Fatal("写入后索引侧搜不到（说明只写了存储）")
	}
	if kbEntryIDFromDoc(res.Chunks[0].DocID) != resp.ID {
		t.Fatalf("命中结果的 docID 应能还原条目：%s", res.Chunks[0].DocID)
	}
}

func TestKBMergeDeleteRemovesBoth(t *testing.T) {
	kbTestServer(t)
	body := `{"title":"待删条目","content":"删除测试专用条目 河豚协议","category":"policy"}`
	req := httptest.NewRequest(http.MethodPost, "/api/kb/ingest", strings.NewReader(body))
	w := httptest.NewRecorder()
	handleKBUnifiedIngest(w, req)
	var resp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &resp)

	delReq := httptest.NewRequest(http.MethodPost, "/api/kb/delete", strings.NewReader(`{"id":"`+resp.ID+`"}`))
	delW := httptest.NewRecorder()
	handleKBUnifiedDelete(delW, delReq)
	if delW.Code != http.StatusOK {
		t.Fatalf("删除失败：%d %s", delW.Code, delW.Body.String())
	}
	if _, err := kb.Get(resp.ID); err == nil {
		t.Fatal("存储侧仍能取到（未删）")
	}
	if res := pkgkb.DefaultKB.Query("河豚协议", 5); len(res.Chunks) != 0 {
		t.Fatalf("索引侧仍能搜到（幽灵条目）：%d 条", len(res.Chunks))
	}
}

func TestKBMergeReindexRestoresFromStore(t *testing.T) {
	kbTestServer(t)
	total := len(kb.List("", LevelPublic))
	// 模拟"索引丢了"：清空索引，再重建
	pkgkb.DefaultKB.Reset()
	if docs := pkgkb.DefaultKB.ListDocs(); len(docs) != 0 {
		t.Fatalf("前提不成立：索引未清空（%d）", len(docs))
	}
	n, _ := kbReindexAll()
	if n != total {
		t.Fatalf("重建条数 %d 应等于存储条数 %d", n, total)
	}
	if docs := pkgkb.DefaultKB.ListDocs(); len(docs) != total {
		t.Fatalf("重建后索引文档数 %d 应等于 %d", len(docs), total)
	}
}

func TestKBMergeStatsAgrees(t *testing.T) {
	kbTestServer(t)
	req := httptest.NewRequest(http.MethodGet, "/api/kb/stats", nil)
	w := httptest.NewRecorder()
	handleKBUnifiedStats(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("统计接口失败：%d", w.Code)
	}
	var out struct {
		Entries int            `json:"entries"`
		Index   map[string]any `json:"index"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("解析失败：%v", err)
	}
	if out.Entries != len(kb.List("", LevelPublic)) {
		t.Fatalf("entries 与实际条目数不一致：%d", out.Entries)
	}
	if out.Index == nil || out.Index["documents"] == nil {
		t.Fatalf("统计缺少索引侧信息：%s", w.Body.String())
	}
}
