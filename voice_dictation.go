// voice_dictation.go — v5.5.99「边说边改」语音听写适配层
//
// 浏览器 Web Speech API 负责把麦克风语音变成 interim/final 文本（音频不经过网关，
// 避免上传与额外内存占用）；网关负责领域词纠错、口述标点与语音编辑指令规划：
//   - 追加：把 final 文本纠正后接到当前草稿（或按 mode=replace 覆盖）；
//   - 指令：清空 / 撤销 / 保存 / 删除最后一句 / 把 A 改成 B / 换行；
//
// 前端拿到 nextText 后立即回写输入框并触发 input 事件，实现"边说边改"。
package main

import (
	"encoding/json"
	"net/http"
	"regexp"
	"strings"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

type voiceDictationRequest struct {
	Text    string `json:"text"`
	Current string `json:"current"`
	Target  string `json:"target"`
	Mode    string `json:"mode"` // append（默认）| replace
}

type voiceDictationResult struct {
	OK         bool              `json:"ok"`
	Original   string            `json:"original"`
	Corrected  string            `json:"corrected"`
	NextText   string            `json:"nextText"`
	Action     string            `json:"action"` // append | replace | clear | undo | save | replace_all
	Commands   []string          `json:"commands"`
	Hint       string            `json:"hint"`
	Changes    []voiceDictChange `json:"changes"`
	Target     string            `json:"target"`
	Confidence float64           `json:"confidence"`
}

type voiceDictChange struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Reason string `json:"reason"`
}

var voiceDomainPhrases = []struct{ from, to string }{
	{"tars secure guard", "TarsSecureGuard"},
	{"tars secureguard", "TarsSecureGuard"},
	{"tars安全守卫", "TarsSecureGuard"},
	{"塔尔斯安全守卫", "TarsSecureGuard"},
	{"塔斯安全守卫", "TarsSecureGuard"},
	{"智能题", "智能体"},
	{"知识裤", "知识库"},
	{"知识酷", "知识库"},
	{"防火强", "防火墙"},
	{"关键典", "关键点"},
	{"关键电", "关键点"},
	{"话布", "画布"},
	{"模型酷", "模型库"},
	{"建权", "鉴权"},
	{"沙香", "沙箱"},
	{"mark down", "Markdown"},
	{"notion", "Notion"},
	{"obsidian", "Obsidian"},
	{"mcp", "MCP"},
	{"api", "API"},
	{"waf", "WAF"},
	{"mcp server", "MCP Server"},
}

var voicePhraseReplacer = func() *strings.Replacer {
	pairs := make([]string, 0, len(voiceDomainPhrases)*2)
	for _, p := range voiceDomainPhrases {
		pairs = append(pairs, p.from, p.to)
	}
	return strings.NewReplacer(pairs...)
}()

var voiceSpokenPunct = map[string]string{
	"逗号": "，", "句号": "。", "感叹号": "！", "问号": "？", "冒号": "：", "分号": "；",
	"顿号": "、", "左括号": "（", "右括号": "）", "双引号": "“”", "破折号": "——",
	"换行": "\n", "另起一行": "\n", "新起一段": "\n\n",
}

var voiceReplaceCmdRe = regexp.MustCompile(`^(?:请)?(?:把|将)(.+?)(?:改成|改为|换成)(.+?)[。.!！]?$`)

func voiceApplySpokenPunct(text string) (string, []voiceDictChange) {
	parts := strings.Fields(text)
	if len(parts) == 0 {
		return text, nil
	}
	changed := false
	var changes []voiceDictChange
	out := make([]string, 0, len(parts))
	for _, tok := range parts {
		trimmed := strings.Trim(tok, "，。！？：；、,.!?:;")
		if rep, ok := voiceSpokenPunct[trimmed]; ok {
			out = append(out, rep)
			changes = append(changes, voiceDictChange{From: tok, To: rep, Reason: "口述标点"})
			changed = true
			continue
		}
		out = append(out, tok)
	}
	if !changed {
		return text, nil
	}
	res := ""
	for _, s := range out {
		if s == "\n" || s == "\n\n" || res == "" {
			res += s
			continue
		}
		last := []rune(res)[len([]rune(res))-1]
		if strings.ContainsRune("，。！？：；、（）“”—-", last) || strings.HasSuffix(s, "，") || strings.HasSuffix(s, "。") {
			res += s
		} else {
			res += " " + s
		}
	}
	res = strings.ReplaceAll(res, " ，", "，")
	res = strings.ReplaceAll(res, " 。", "。")
	res = strings.ReplaceAll(res, " ！", "！")
	res = strings.ReplaceAll(res, " ？", "？")
	res = strings.TrimSpace(res)
	return strings.ReplaceAll(res, " \n ", "\n"), changes
}

func voiceCorrectText(text string) (string, []voiceDictChange) {
	orig := text
	changes := []voiceDictChange{}
	s := voicePhraseReplacer.Replace(text)
	if s != text {
		changes = append(changes, voiceDictChange{From: orig, To: s, Reason: "领域词表"})
	}
	// 英文技术缩写大小写归一（仅在整词出现时替换，避免破坏已有驼峰词）。
	for _, acr := range []string{"MCP", "API", "WAF", "GPU", "CPU", "JSON", "HTTP"} {
		re := regexp.MustCompile(`\b` + strings.ToLower(acr) + `\b`)
		ns := re.ReplaceAllString(s, acr)
		if ns != s {
			changes = append(changes, voiceDictChange{From: s, To: ns, Reason: "缩写大小写"})
			s = ns
		}
	}
	var punctChanges []voiceDictChange
	s, punctChanges = voiceApplySpokenPunct(s)
	changes = append(changes, punctChanges...)
	// 去掉中文标点前被 ASR 多塞的空格。
	s = strings.ReplaceAll(s, " ，", "，")
	s = strings.ReplaceAll(s, " 。", "。")
	return strings.TrimSpace(s), changes
}

func voiceTrimPunct(s string) string {
	return strings.Trim(strings.TrimSpace(s), "。.!！?？,，;；:： ")
}

func voiceRemoveLastSentence(current string) string {
	c := strings.TrimRight(current, " \t\r\n")
	if c == "" {
		return ""
	}
	runes := []rune(c)
	end := len(runes) - 1
	// 末尾的句末标点属于要被删除的最后一句，先跳过它再找上一句的结束位置。
	if end >= 0 && strings.ContainsRune("。！？!?.", runes[end]) {
		end--
	}
	for j := end; j >= 0; j-- {
		if strings.ContainsRune("。！？!?.\n", runes[j]) {
			return strings.TrimRight(string(runes[:j+1]), " \t\r\n")
		}
	}
	return ""
}

func voiceAppendText(current, text, target string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return current
	}
	if current == "" {
		return text
	}
	trimmed := strings.TrimRight(current, " \t\r\n")
	if trimmed == "" {
		return text
	}
	if strings.HasPrefix(text, "\n") {
		return trimmed + text
	}
	last := []rune(trimmed)[len([]rune(trimmed))-1]
	first := []rune(text)[0]
	// 英文/数字相邻时补空格，中文直接拼接；Markdown 列表项让新句子落在同一行。
	asciiLeft := (last >= 'a' && last <= 'z') || (last >= 'A' && last <= 'Z') || (last >= '0' && last <= '9')
	asciiRight := (first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9')
	if asciiLeft && asciiRight {
		return trimmed + " " + text
	}
	if target == "kb" || target == "markdown" {
		return trimmed + "\n" + text
	}
	if last == '\n' || strings.ContainsRune("。！？：；，、.,!?:;", last) {
		return trimmed + text
	}
	return trimmed + text
}

func voicePlanDictation(req voiceDictationRequest) voiceDictationResult {
	res := voiceDictationResult{OK: true, Target: req.Target, Confidence: 0.9, Commands: []string{}, Changes: []voiceDictChange{}}
	original := req.Text
	rawCmd := strings.TrimSpace(original)
	if rawCmd == "换行" || rawCmd == "另起一行" {
		res.Original, res.Corrected = original, original
		res.Action, res.NextText = "append", strings.TrimRight(req.Current, " \t")+"\n"
		res.Commands = append(res.Commands, "newline")
		res.Hint = "已插入换行"
		return res
	}
	corrected, changes := voiceCorrectText(original)
	res.Original, res.Corrected, res.Changes = original, corrected, changes
	cur := req.Current
	clean := strings.TrimSpace(corrected)
	cmdKey := voiceTrimPunct(clean)
	lower := strings.ToLower(cmdKey)

	switch {
	case lower == "清空" || lower == "全部清空" || lower == "清空内容" || lower == "清空全文":
		res.Action, res.NextText = "clear", ""
		res.Commands = append(res.Commands, "clear")
		res.Hint = "已清空当前草稿（可在听写面板用「撤销」恢复）"
		return res
	case lower == "撤销" || lower == "撤回" || lower == "撤销上一步":
		res.Action, res.NextText = "undo", cur
		res.Commands = append(res.Commands, "undo")
		res.Hint = "已请求撤销上一步"
		return res
	case lower == "保存" || lower == "保存条目" || lower == "提交":
		res.Action, res.NextText = "save", cur
		res.Commands = append(res.Commands, "save")
		res.Hint = "已请求保存当前条目"
		return res
	case strings.Contains(lower, "删除最后一句") || strings.Contains(lower, "删掉最后一句") || strings.Contains(lower, "删除上一句"):
		res.Action, res.NextText = "replace", voiceRemoveLastSentence(cur)
		res.Commands = append(res.Commands, "delete_last_sentence")
		res.Hint = "已删除最后一句"
		return res
	case lower == "换行" || lower == "另起一行":
		res.Action, res.NextText = "append", strings.TrimRight(cur, " \t")+"\n"
		res.Commands = append(res.Commands, "newline")
		res.Hint = "已插入换行"
		return res
	}
	if m := voiceReplaceCmdRe.FindStringSubmatch(clean); len(m) == 3 {
		from := strings.TrimSpace(m[1])
		to := strings.TrimSpace(m[2])
		if from != "" && strings.Contains(cur, from) {
			res.Action, res.NextText = "replace_all", strings.ReplaceAll(cur, from, to)
			res.Commands = append(res.Commands, "replace_text")
			res.Hint = "已把「" + from + "」替换为「" + to + "」"
			return res
		}
		res.Action, res.NextText = "replace", cur
		res.Hint = "当前草稿里没有找到「" + from + "」"
		return res
	}
	if req.Mode == "replace" {
		res.Action, res.NextText = "replace", clean
		res.Hint = "已替换当前草稿"
		return res
	}
	res.Action = "append"
	res.NextText = voiceAppendText(cur, clean, req.Target)
	res.Hint = "已追加到当前草稿"
	if req.Target == "kb" {
		res.Hint = "已写入知识库正文；可继续说「换行」「删除最后一句」「把 A 改成 B」「保存」"
	}
	return res
}

func handleVoiceDictationStatus(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	cmds := []string{"换行", "删除最后一句", "清空", "撤销", "保存", "把 A 改成 B"}
	kernel.WriteJSON(w, map[string]interface{}{
		"enabled":      true,
		"mode":         "browser-speech+gateway-plan",
		"browserASR":   "Web Speech API（Edge/Chrome 浏览器内置，音频不上传网关）",
		"glossarySize": len(voiceDomainPhrases),
		"commands":     cmds,
		"planEndpoint": "/api/voice/dictation/apply",
		"note":         "网关负责领域词纠错、口述标点与语音编辑指令；浏览器不支持语音识别时可在面板中手动输入转写文本。",
	})
}

func handleVoiceDictationApply(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req voiceDictationRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if len([]rune(req.Text)) > 8000 || len([]rune(req.Current)) > 60000 {
		kernel.WriteJSONStatus(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "文本过长（单段 ≤8000 字，草稿 ≤60000 字）"})
		return
	}
	if strings.TrimSpace(req.Text) == "" {
		kernel.WriteJSON(w, map[string]interface{}{"ok": true, "original": "", "corrected": "", "nextText": req.Current, "action": "noop", "commands": []string{}, "changes": []voiceDictChange{}, "target": req.Target, "confidence": 1})
		return
	}
	req.Target = strings.ToLower(strings.TrimSpace(req.Target))
	if req.Target == "" {
		req.Target = "input"
	}
	kernel.WriteJSON(w, voicePlanDictation(req))
}
