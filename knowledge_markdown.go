package main

// 知识库 Markdown / Obsidian / Notion 导出（v5.5.98）。
//
// 存储仍只有一套：KnowledgeEntry（加密落盘 + 倒排索引投影）。Markdown 不再是
// 旁路文件，而是条目的正文格式（format=markdown），frontmatter / [[wikilink]] /
// #tag 解析后随条目一起保存。导出在内存中按目标格式生成 zip（零第三方依赖）：
//   - obsidian：标准 vault 结构（目录/笔记/frontmatter/wikilinks/.obsidian/app.json），
//     可直接用 Obsidian 打开，兼容社区插件的通用 Markdown/YAML 约定；
//   - notion：Notion「Markdown & CSV」导入可直接接受的 .md 集合（去 frontmatter，
//     元数据转引用块，wikilink 转 Markdown 链接）。

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

// markdownDoc 解析结果。
type markdownDoc struct {
	FrontMatter map[string]interface{}
	Body        string
	Links       []string
	Tags        []string
}

func parseMarkdownFrontMatter(content string) (map[string]interface{}, string) {
	content = strings.TrimPrefix(content, "\ufeff")
	if !strings.HasPrefix(content, "---\n") && !strings.HasPrefix(content, "---\r\n") {
		return map[string]interface{}{}, content
	}
	norm := strings.ReplaceAll(content, "\r\n", "\n")
	rest := norm[4:]
	end := strings.Index(rest, "\n---")
	if end < 0 {
		return map[string]interface{}{}, content
	}
	block := rest[:end]
	body := rest[end+4:]
	body = strings.TrimPrefix(body, "\n")
	meta := map[string]interface{}{}
	var lastKey string
	for _, line := range strings.Split(block, "\n") {
		if strings.TrimSpace(line) == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "- ") && lastKey != "" {
			if lst, ok := meta[lastKey].([]string); ok {
				meta[lastKey] = append(lst, unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))))
			} else {
				meta[lastKey] = []string{unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))}
			}
			continue
		}
		parts := strings.SplitN(trimmed, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		lastKey = key
		if val == "" {
			meta[key] = []string{}
			continue
		}
		if strings.HasPrefix(val, "[") && strings.HasSuffix(val, "]") {
			inner := strings.TrimSpace(val[1 : len(val)-1])
			var lst []string
			if inner != "" {
				for _, x := range strings.Split(inner, ",") {
					if x = unquoteYAML(strings.TrimSpace(x)); x != "" {
						lst = append(lst, x)
					}
				}
			}
			meta[key] = lst
			continue
		}
		meta[key] = unquoteYAML(val)
	}
	return meta, body
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

func extractMarkdownWikiLinks(content string) []string {
	seen := map[string]bool{}
	var out []string
	for i := 0; i < len(content); {
		start := strings.Index(content[i:], "[[")
		if start < 0 {
			break
		}
		start += i
		end := strings.Index(content[start+2:], "]]")
		if end < 0 {
			break
		}
		raw := content[start+2 : start+2+end]
		if cut := strings.IndexAny(raw, "|#"); cut >= 0 {
			raw = raw[:cut]
		}
		raw = strings.TrimSpace(raw)
		if raw != "" && !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
		i = start + 2 + end + 2
	}
	return out
}

func extractMarkdownTags(content string) []string {
	seen := map[string]bool{}
	var out []string
	rs := []rune(content)
	for i := 0; i < len(rs); i++ {
		if rs[i] != '#' {
			continue
		}
		if i > 0 {
			prev := rs[i-1]
			if prev != ' ' && prev != '\t' && prev != '\n' && prev != '\r' && prev != '(' && prev != '，' && prev != '。' && prev != '：' && prev != ':' {
				continue
			}
			// Markdown 标题行（# 后跟空格）不是标签
		}
		if i+1 < len(rs) && (rs[i+1] == ' ' || rs[i+1] == '\t' || rs[i+1] == '#') {
			continue
		}
		j := i + 1
		for j < len(rs) {
			r := rs[j]
			if r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == '#' || r == '`' || r == '\'' || r == '"' || r == ',' || r == '.' || r == '!' || r == '?' || r == ';' || r == ':' || r == '，' || r == '。' || r == '：' || r == '；' || r == '（' || r == '）' || r == ')' {
				break
			}
			j++
		}
		if j-i > 1 && j-i <= 48 {
			tag := string(rs[i+1 : j])
			hasWord := false
			for _, r := range tag {
				if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' || r == '/' {
					hasWord = true
				}
			}
			if hasWord && !seen[tag] {
				seen[tag] = true
				out = append(out, tag)
			}
			i = j - 1
		}
	}
	return out
}

func parseMarkdownDocument(content string) markdownDoc {
	meta, body := parseMarkdownFrontMatter(content)
	links := extractMarkdownWikiLinks(body)
	tags := extractMarkdownTags(body)
	for _, k := range []string{"tags", "tag"} {
		if raw, ok := meta[k]; ok {
			switch t := raw.(type) {
			case string:
				for _, x := range strings.Split(t, ",") {
					if x = strings.TrimSpace(x); x != "" {
						tags = appendUniqueStr(tags, strings.TrimPrefix(x, "#"))
					}
				}
			case []string:
				for _, x := range t {
					if x = strings.TrimSpace(strings.TrimPrefix(x, "#")); x != "" {
						tags = appendUniqueStr(tags, x)
					}
				}
			case []interface{}:
				for _, v := range t {
					if x := strings.TrimSpace(strings.TrimPrefix(fmt.Sprint(v), "#")); x != "" {
						tags = appendUniqueStr(tags, x)
					}
				}
			}
		}
	}
	return markdownDoc{FrontMatter: meta, Body: body, Links: links, Tags: tags}
}

func appendUniqueStr(list []string, s string) []string {
	for _, x := range list {
		if x == s {
			return list
		}
	}
	return append(list, s)
}

func stringSliceFromAny(v interface{}) []string {
	switch t := v.(type) {
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		return []string{strings.TrimSpace(t)}
	case []string:
		return append([]string(nil), t...)
	case []interface{}:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s := strings.TrimSpace(fmt.Sprint(x)); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func markdownTitle(base, frontTitle string) string {
	if strings.TrimSpace(frontTitle) != "" {
		return strings.TrimSpace(frontTitle)
	}
	base = path.Base(strings.ReplaceAll(base, "\\", "/"))
	base = strings.TrimSuffix(base, ".md")
	base = strings.TrimSpace(base)
	if base == "" || base == "." {
		return "未命名笔记"
	}
	return base
}

func safeMarkdownFileName(name string, fallback string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = fallback
	}
	var b strings.Builder
	for _, r := range name {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|', '\x00', '\n', '\r', '\t':
			b.WriteRune('-')
		default:
			if unicode.IsControl(r) {
				b.WriteRune('-')
			} else {
				b.WriteRune(r)
			}
		}
	}
	out := strings.Trim(b.String(), ". -")
	if out == "" {
		out = "note-" + fallback
	}
	rs := []rune(out)
	if len(rs) > 80 {
		out = string(rs[:80])
	}
	return out
}

func safeCategoryDir(cat string) string {
	cat = strings.TrimSpace(cat)
	if cat == "" || strings.Contains(cat, "..") {
		return "general"
	}
	var b strings.Builder
	for _, r := range cat {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "general"
	}
	return b.String()
}

func yamlQuote(s string) string {
	s = strings.ReplaceAll(s, "\\", "\\\\")
	s = strings.ReplaceAll(s, "\"", "\\\"")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return "\"" + s + "\""
}

func markdownEntryMeta(entry *KnowledgeEntry) markdownDoc {
	parsed := parseMarkdownDocument(entry.Content)
	meta := parsed.FrontMatter
	if len(entry.FrontMatter) > 0 {
		meta = entry.FrontMatter
	}
	body := parsed.Body
	tags := append([]string(nil), entry.Tags...)
	for _, t := range parsed.Tags {
		tags = appendUniqueStr(tags, t)
	}
	links := append([]string(nil), entry.Links...)
	for _, l := range parsed.Links {
		links = appendUniqueStr(links, l)
	}
	return markdownDoc{FrontMatter: meta, Body: body, Links: links, Tags: tags}
}

// buildObsidianMarkdown 生成可直接作为 Obsidian Vault 打开的笔记内容。
func buildObsidianMarkdown(entry *KnowledgeEntry) string {
	doc := markdownEntryMeta(entry)
	var b strings.Builder
	b.WriteString("---\n")
	b.WriteString("title: " + yamlQuote(entry.Name) + "\n")
	b.WriteString("tsg_id: " + yamlQuote(entry.ID) + "\n")
	b.WriteString("category: " + yamlQuote(entry.Category) + "\n")
	b.WriteString(fmt.Sprintf("level: %d\n", int(entry.Level)))
	if len(doc.Tags) > 0 {
		b.WriteString("tags:\n")
		for _, t := range doc.Tags {
			b.WriteString("  - " + yamlQuote(t) + "\n")
		}
	}
	if aliases := stringSliceFromAny(doc.FrontMatter["aliases"]); len(aliases) > 0 {
		b.WriteString("aliases:\n")
		for _, a := range aliases {
			b.WriteString("  - " + yamlQuote(a) + "\n")
		}
	}
	if !entry.CreatedAt.IsZero() {
		b.WriteString("created: " + yamlQuote(entry.CreatedAt.Format(time.RFC3339)) + "\n")
	}
	if !entry.UpdatedAt.IsZero() {
		b.WriteString("updated: " + yamlQuote(entry.UpdatedAt.Format(time.RFC3339)) + "\n")
	}
	b.WriteString("---\n\n")
	b.WriteString(strings.TrimSpace(doc.Body))
	b.WriteString("\n")
	return b.String()
}

func rewriteWikiLinksForNotion(body string) string {
	var b strings.Builder
	for {
		start := strings.Index(body, "[[")
		if start < 0 {
			b.WriteString(body)
			break
		}
		b.WriteString(body[:start])
		end := strings.Index(body[start+2:], "]]")
		if end < 0 {
			b.WriteString(body[start:])
			break
		}
		raw := body[start+2 : start+2+end]
		target, alias := raw, raw
		if i := strings.Index(raw, "|"); i >= 0 {
			target, alias = raw[:i], raw[i+1:]
		}
		if i := strings.Index(target, "#"); i >= 0 {
			target = target[:i]
		}
		target = strings.TrimSpace(target)
		alias = strings.TrimSpace(alias)
		if alias == "" {
			alias = target
		}
		b.WriteString("[" + alias + "](" + target + ".md)")
		body = body[start+2+end+2:]
	}
	return b.String()
}

// buildNotionMarkdown 生成 Notion「Markdown & CSV」导入兼容的 Markdown。
func buildNotionMarkdown(entry *KnowledgeEntry) string {
	doc := markdownEntryMeta(entry)
	var b strings.Builder
	b.WriteString("# " + entry.Name + "\n\n")
	b.WriteString(fmt.Sprintf("> TSG 知识条目 · 分类：%s · 等级：L%d", entry.Category, int(entry.Level)))
	if len(doc.Tags) > 0 {
		b.WriteString(" · 标签：" + strings.Join(doc.Tags, ", "))
	}
	b.WriteString("\n\n")
	b.WriteString(rewriteWikiLinksForNotion(strings.TrimSpace(doc.Body)))
	b.WriteString("\n")
	return b.String()
}

func exportPathSafeName(title, id string, used map[string]bool, ext string) string {
	base := safeMarkdownFileName(title, id)
	candidate := base + ext
	if !used[strings.ToLower(candidate)] {
		used[strings.ToLower(candidate)] = true
		return candidate
	}
	candidate = base + "-" + safeMarkdownFileName(id, "entry") + ext
	n := 2
	for used[strings.ToLower(candidate)] {
		candidate = fmt.Sprintf("%s-%s-%d%s", base, safeMarkdownFileName(id, "entry"), n, ext)
		n++
	}
	used[strings.ToLower(candidate)] = true
	return candidate
}

func buildKBMarkdownZip(target string, entries []*KnowledgeEntry) ([]byte, []string, error) {
	if target != "obsidian" && target != "notion" {
		return nil, nil, errors.New("target 只支持 obsidian 或 notion")
	}
	usedByDir := map[string]map[string]bool{}
	var files []string
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	writeFile := func(name string, data []byte, mod time.Time) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate}
		if mod.IsZero() {
			mod = time.Now()
		}
		h.Modified = mod
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if target == "obsidian" {
		// 标准 vault 的最小 .obsidian 配置：让 Obsidian 直接识别为 vault，
		// 同时保留 wikilink 与 YAML 属性，社区插件可按标准约定读取。
		appCfg := []byte("{\n  \"attachmentFolderPath\": \"attachments\",\n  \"newLinkFormat\": \"shortest\",\n  \"useMarkdownLinks\": false,\n  \"showInlineTitle\": true,\n  \"promptDelete\": true\n}\n")
		if err := writeFile(".obsidian/app.json", appCfg, time.Now()); err != nil {
			return nil, nil, err
		}
		files = append(files, ".obsidian/app.json")
	}
	for _, e := range entries {
		if e == nil {
			continue
		}
		var name string
		if target == "obsidian" {
			dir := safeCategoryDir(e.Category)
			if usedByDir[dir] == nil {
				usedByDir[dir] = map[string]bool{}
			}
			name = dir + "/" + exportPathSafeName(e.Name, e.ID, usedByDir[dir], ".md")
			if err := writeFile(name, []byte(buildObsidianMarkdown(e)), e.UpdatedAt); err != nil {
				return nil, nil, err
			}
		} else {
			if usedByDir[""] == nil {
				usedByDir[""] = map[string]bool{}
			}
			titleForFile := "[" + safeCategoryDir(e.Category) + "] " + e.Name
			name = exportPathSafeName(titleForFile, e.ID, usedByDir[""], ".md")
			if err := writeFile(name, []byte(buildNotionMarkdown(e)), e.UpdatedAt); err != nil {
				return nil, nil, err
			}
		}
		files = append(files, name)
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	sort.Strings(files)
	return buf.Bytes(), files, nil
}

// handleKBMarkdownImport POST /api/kb/markdown/import
// 兼容两种 body：
//
//	{"files":[{"name":"a.md","content":"---..."}], "category":"notes", "level":1}
//	{"title":"标题","content":"# Markdown...", "category":"notes", "tags":["a"]}
func handleKBMarkdownImport(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req struct {
		Files []struct {
			Name    string `json:"name"`
			Path    string `json:"path"`
			Content string `json:"content"`
		} `json:"files"`
		Title    string   `json:"title"`
		Name     string   `json:"name"`
		Content  string   `json:"content"`
		Category string   `json:"category"`
		Level    *int     `json:"level"`
		Tags     []string `json:"tags"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if kb == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
		return
	}
	if len(req.Files) == 0 && strings.TrimSpace(req.Content) != "" {
		req.Files = append(req.Files, struct {
			Name    string `json:"name"`
			Path    string `json:"path"`
			Content string `json:"content"`
		}{Name: req.Title, Path: req.Name, Content: req.Content})
	}
	if len(req.Files) == 0 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "files 或 content 不能为空"})
		return
	}
	if len(req.Files) > 200 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "一次最多导入 200 个 Markdown 文件"})
		return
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
	type imported struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Category string   `json:"category"`
		Links    []string `json:"links"`
		Tags     []string `json:"tags"`
	}
	var results []imported
	for _, f := range req.Files {
		content := strings.TrimSpace(f.Content)
		if content == "" {
			continue
		}
		doc := parseMarkdownDocument(content)
		frontTitle := ""
		if t, ok := doc.FrontMatter["title"].(string); ok {
			frontTitle = t
		}
		srcName := f.Path
		if srcName == "" {
			srcName = f.Name
		}
		if srcName == "" {
			srcName = req.Name
		}
		title := markdownTitle(srcName, frontTitle)
		cat := strings.TrimSpace(req.Category)
		if cat == "" {
			if c, ok := doc.FrontMatter["category"].(string); ok {
				cat = strings.TrimSpace(c)
			}
		}
		if cat == "" {
			cat = "notes"
		}
		tags := make([]string, 0, len(req.Tags)+len(doc.Tags))
		for _, t := range req.Tags {
			if t = strings.TrimSpace(t); t != "" {
				tags = appendUniqueStr(tags, t)
			}
		}
		for _, t := range doc.Tags {
			tags = appendUniqueStr(tags, t)
		}
		entryLevel := level
		if raw, ok := doc.FrontMatter["level"]; ok {
			var n int
			if _, err := fmt.Sscanf(fmt.Sprint(raw), "%d", &n); err == nil && n >= 0 && n <= 3 {
				entryLevel = KnowledgeLevel(n)
			}
		}
		id := ""
		if srcName != "" {
			id = "md_" + hashContent(strings.ToLower(strings.TrimSpace(srcName)))[:16]
		}
		e := &KnowledgeEntry{
			ID: id, Category: cat, Name: title, Level: entryLevel,
			Content: content, Tags: tags, Format: "markdown",
			FrontMatter: doc.FrontMatter, Links: doc.Links,
			Meta: map[string]interface{}{"ingestedVia": "api/kb/markdown/import", "sourcePath": srcName},
		}
		if existing, err := kb.Get(e.ID); id != "" && err == nil {
			if existing.Builtin {
				continue
			}
			e.CreatedAt = existing.CreatedAt
			e.Builtin = false
		}
		if err := kb.Put(e); err != nil {
			kernel.WriteJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "写入知识库失败: " + err.Error()})
			return
		}
		kbIndexEntry(e)
		results = append(results, imported{ID: e.ID, Name: e.Name, Category: e.Category, Links: e.Links, Tags: e.Tags})
	}
	if len(results) == 0 {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "没有可导入的 Markdown 内容"})
		return
	}
	uname, _, _ := userFromRequest(r)
	auditLog("KB_MARKDOWN_IMPORT", uname, fmt.Sprintf("导入 Markdown %d 条", len(results)))
	kernel.WriteJSON(w, map[string]interface{}{"ok": true, "count": len(results), "entries": results, "store": "knowledge"})
}

// handleKBMarkdownExport POST /api/kb/markdown/export
// 返回 base64 zip（Obsidian vault / Notion Markdown 导入包），前端可直接下载。
func handleKBMarkdownExport(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	if kb == nil {
		kernel.WriteJSONStatus(w, http.StatusServiceUnavailable, map[string]string{"error": "知识库未初始化"})
		return
	}
	var req struct {
		Target   string `json:"target"`
		Category string `json:"category"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target == "" {
		target = "obsidian"
	}
	if target != "obsidian" && target != "notion" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "target 只支持 obsidian 或 notion"})
		return
	}
	entries := kb.List(strings.TrimSpace(req.Category), LevelPublic)
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Category != entries[j].Category {
			return entries[i].Category < entries[j].Category
		}
		if entries[i].Name != entries[j].Name {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].ID < entries[j].ID
	})
	zipData, files, err := buildKBMarkdownZip(target, entries)
	if err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	uname, _, _ := userFromRequest(r)
	auditLog("KB_MARKDOWN_EXPORT", uname, fmt.Sprintf("导出 %s zip：%d 条", target, len(entries)))
	instructions := "解压后用 Obsidian 打开该文件夹作为 Vault；笔记保留 YAML frontmatter、[[双向链接]] 与 #标签，兼容社区插件。"
	if target == "notion" {
		instructions = "在 Notion 的 Settings → Import → Markdown & CSV 选择该 zip；每条知识会生成一个页面（标题带分类前缀，元数据在引用块中）。"
	}
	kernel.WriteJSON(w, map[string]interface{}{
		"ok": true, "target": target, "count": len(entries),
		"filename": fmt.Sprintf("tsg-kb-%s-%s.zip", target, time.Now().Format("20060102-150405")),
		"mime":     "application/zip", "size": len(zipData),
		"base64":       base64.StdEncoding.EncodeToString(zipData),
		"files":        files,
		"instructions": instructions,
	})
}

// helper 供 ingest 复用：把 Markdown 元数据填进条目（不覆盖已有 tags）。
func applyMarkdownFields(e *KnowledgeEntry, content string) {
	doc := parseMarkdownDocument(content)
	e.Format = "markdown"
	e.FrontMatter = doc.FrontMatter
	e.Links = doc.Links
	for _, t := range doc.Tags {
		e.Tags = appendUniqueStr(e.Tags, t)
	}
}
