package kb

import (
	"strings"
	"testing"
)

// tokenize 必须是"中文能搜到"的：这是 v5.5.81 换二元组的唯一理由。
func TestTokenizeCJKBigram(t *testing.T) {
	got := tokenize("回滚脚本保留到验证通过")
	want := map[string]bool{"回滚": true, "滚脚": true, "本保": true, "证通": true, "通过": true}
	seen := map[string]bool{}
	for _, w := range got {
		seen[w] = true
	}
	for w := range want {
		if !seen[w] {
			t.Errorf("缺少二元组 %q，实际 %v", w, got)
		}
	}
	// 整句不能被当成一个 token（那正是合并前的毛病）
	for _, w := range got {
		if strings.Contains(w, "回滚脚本") {
			t.Errorf("整句仍被当作单一 token：%q", w)
		}
	}
}

// 中英混排要拆开：L1内部 → l1 + 内部
func TestTokenizeMixedScript(t *testing.T) {
	seen := map[string]bool{}
	for _, w := range tokenize("L1内部策略 ReDoS 防护") {
		seen[w] = true
	}
	for _, want := range []string{"l1", "内部", "redos", "防护"} {
		if !seen[want] {
			t.Errorf("缺少 %q，实际 %v", want, seen)
		}
	}
}

// 端到端：写进去的中文句子，必须能被其中两个字查出来。
func TestIndexCJKSearchable(t *testing.T) {
	k := New()
	if err := k.Ingest(&Document{ID: "doc1", Title: "发布纪律", Content: "每次发版必须先跑 gate.sh，再升版本号。回滚脚本保留到验证通过。"}); err != nil {
		t.Fatal(err)
	}
	res := k.Query("回滚", 3)
	if len(res.Chunks) == 0 {
		t.Fatal("中文短查询「回滚」没有命中")
	}
	if res.Chunks[0].DocID != "doc1" {
		t.Errorf("命中来源错了：%s", res.Chunks[0].DocID)
	}
}
