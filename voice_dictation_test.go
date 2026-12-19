package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func httpTestRecorder(t *testing.T, method, path string, body []byte, handler http.HandlerFunc) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestDictationVoiceCorrectsDomainTermsAndPunctuation(t *testing.T) {
	res := voicePlanDictation(voiceDictationRequest{
		Text:    "你好 逗号 请在 智能题 的 知识裤 里写 话布 节点 句号",
		Current: "",
		Target:  "kb",
	})
	if res.Action != "append" || !res.OK {
		t.Fatalf("action 异常：%+v", res)
	}
	for _, want := range []string{"你好，", "智能体", "知识库", "画布", "节点。"} {
		if !strings.Contains(res.NextText, want) {
			t.Fatalf("纠错结果缺少 %q：%q", want, res.NextText)
		}
	}
	if strings.Contains(res.NextText, "智能题") || strings.Contains(res.NextText, "知识裤") {
		t.Fatalf("领域词未被纠正：%q", res.NextText)
	}
	if len(res.Changes) == 0 {
		t.Fatal("应记录纠错 changes")
	}
}

func TestDictationVoiceAppendAndReplace(t *testing.T) {
	res := voicePlanDictation(voiceDictationRequest{Text: "第二段内容", Current: "第一段。", Target: "kb"})
	if res.Action != "append" || res.NextText != "第一段。\n第二段内容" {
		t.Fatalf("知识库追加应换行：action=%s next=%q", res.Action, res.NextText)
	}
	chat := voicePlanDictation(voiceDictationRequest{Text: "hello", Current: "gateway", Target: "chat"})
	if chat.NextText != "gateway hello" {
		t.Fatalf("英文之间应补空格：%q", chat.NextText)
	}
	rep := voicePlanDictation(voiceDictationRequest{Text: "完全是新内容", Current: "旧内容", Target: "kb", Mode: "replace"})
	if rep.Action != "replace" || rep.NextText != "完全是新内容" {
		t.Fatalf("replace 模式失败：%+v", rep)
	}
}

func TestDictationVoiceEditingCommands(t *testing.T) {
	repl := voicePlanDictation(voiceDictationRequest{Text: "把很快改成很稳定 句号", Current: "网关很快，值得使用。", Target: "kb"})
	if repl.Action != "replace_all" || repl.NextText != "网关很稳定，值得使用。" {
		t.Fatalf("把 A 改成 B 失败：%+v", repl)
	}
	del := voicePlanDictation(voiceDictationRequest{Text: "删除最后一句", Current: "第一句。第二句。"})
	if del.Action != "replace" || del.NextText != "第一句。" {
		t.Fatalf("删除最后一句失败：action=%s next=%q", del.Action, del.NextText)
	}
	clr := voicePlanDictation(voiceDictationRequest{Text: "清空", Current: "草稿"})
	if clr.Action != "clear" || clr.NextText != "" {
		t.Fatalf("清空失败：%+v", clr)
	}
	undo := voicePlanDictation(voiceDictationRequest{Text: "撤销", Current: "草稿"})
	if undo.Action != "undo" {
		t.Fatalf("撤销应返回 undo：%+v", undo)
	}
	save := voicePlanDictation(voiceDictationRequest{Text: "保存", Current: "草稿"})
	if save.Action != "save" || save.NextText != "草稿" {
		t.Fatalf("保存指令异常：%+v", save)
	}
	nl := voicePlanDictation(voiceDictationRequest{Text: "换行", Current: "第一行"})
	if nl.Action != "append" || !strings.HasSuffix(nl.NextText, "\n") {
		t.Fatalf("换行指令异常：%+v", nl)
	}
}

func TestDictationVoiceHandlers(t *testing.T) {
	h := httpTestRecorder(t, "GET", "/api/voice/dictation/status", nil, handleVoiceDictationStatus)
	if h.Code != 200 || !strings.Contains(h.Body.String(), "/api/voice/dictation/apply") {
		t.Fatalf("status handler 异常：code=%d body=%s", h.Code, h.Body.String())
	}
	body := `{"text":"保存","current":"草稿","target":"kb"}`
	rec := httpTestRecorder(t, "POST", "/api/voice/dictation/apply", []byte(body), handleVoiceDictationApply)
	if rec.Code != 200 {
		t.Fatalf("apply handler code=%d body=%s", rec.Code, rec.Body.String())
	}
	var out voiceDictationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Action != "save" || out.NextText != "草稿" {
		t.Fatalf("apply 响应异常：err=%v out=%+v", err, out)
	}
	empty := httpTestRecorder(t, "POST", "/api/voice/dictation/apply", []byte(`{"text":"","current":"x"}`), handleVoiceDictationApply)
	if empty.Code != 200 || !strings.Contains(empty.Body.String(), `"noop"`) {
		t.Fatalf("空文本应 noop：code=%d body=%s", empty.Code, empty.Body.String())
	}
}
