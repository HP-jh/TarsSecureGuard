// Package mcphub 目标仓库 MCP 自动发现、自检与受控落地。
// 纯标准库、不做任何进程执行；克隆/启动探测由根包在管理员授权下完成。
package mcphub

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	MaxScanFiles = 4000
	MaxScanBytes = 64 << 20
	MaxManifest  = 512 << 10
)

// Candidate 是从仓库声明里解析出的一个 MCP 服务条目。
type Candidate struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Source      string   `json:"source"`
	Transport   string   `json:"transport"` // stdio | http | sse | unknown
	Command     string   `json:"command,omitempty"`
	Args        []string `json:"args,omitempty"`
	URL         string   `json:"url,omitempty"`
	EnvKeys     []string `json:"envKeys,omitempty"`
	Executable  bool     `json:"executable"`
	Description string   `json:"description,omitempty"`
	Risks       []string `json:"risks,omitempty"`
	Blocked     string   `json:"blocked,omitempty"`
	Notes       []string `json:"notes,omitempty"`
}

// SelfCheck 仓库级自检摘要。
type SelfCheck struct {
	OK        bool     `json:"ok"`
	Files     int      `json:"files"`
	Bytes     int64    `json:"bytes"`
	Truncated bool     `json:"truncated"`
	Manifests []string `json:"manifests"`
	License   string   `json:"license,omitempty"`
	Issues    []string `json:"issues,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

// ScanResult 扫描结果。
type ScanResult struct {
	Root       string      `json:"root,omitempty"`
	Source     string      `json:"source"`
	Candidates []Candidate `json:"candidates"`
	SelfCheck  SelfCheck   `json:"selfCheck"`
}

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"dist": true, "build": true, "target": true, "__pycache__": true, ".next": true,
	".idea": true, ".vscode-test": true, "coverage": true,
}

var manifestNames = map[string]bool{
	".mcp.json": true, "mcp.json": true, "claude_desktop_config.json": true,
	"server.json": true, "smithery.yaml": true, "smithery.yml": true,
}

func scanTree(root string) (files []string, total int64, truncated bool, err error) {
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil
		}
		rel, rerr := filepath.Rel(root, path)
		if rerr != nil {
			return nil
		}
		depth := 0
		if rel != "." {
			depth = strings.Count(filepath.ToSlash(rel), "/") + 1
		}
		if d.IsDir() {
			name := strings.ToLower(d.Name())
			if path != root && (skipDirs[name] || name == ".hg" || name == ".svn") {
				return filepath.SkipDir
			}
			if depth > 5 && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		if depth > 6 {
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || !info.Mode().IsRegular() {
			return nil
		}
		if len(files) >= MaxScanFiles || total+info.Size() > MaxScanBytes {
			truncated = true
			return fs.SkipAll
		}
		total += info.Size()
		files = append(files, rel)
		return nil
	})
	return
}

func readLimited(path string) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, MaxManifest)
	n, _ := f.Read(buf)
	if n <= 0 {
		return nil
	}
	return buf[:n]
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9')
		if ok {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "mcp"
	}
	if len(out) > 40 {
		out = strings.Trim(out[:40], "-")
	}
	return out
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func envKeysOf(m map[string]interface{}) []string {
	raw, ok := m["env"].(map[string]interface{})
	if !ok {
		return nil
	}
	keys := make([]string, 0, len(raw))
	for k := range raw {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

var shellCommands = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "cmd": true, "cmd.exe": true,
	"powershell": true, "powershell.exe": true, "pwsh": true, "pwsh.exe": true, "wsl": true,
}

func riskReview(c *Candidate) {
	base := strings.ToLower(filepath.Base(strings.ReplaceAll(c.Command, "\\", "/")))
	if base == "npx" || base == "npx.cmd" || base == "uvx" || base == "pipx" || base == "docker" || base == "podman" || base == "bunx" {
		c.Risks = append(c.Risks, "启动器会从网络拉取并执行外部包："+base)
		c.Notes = append(c.Notes, "建议先核对包名/版本，自动测试可能触发网络下载")
	}
	for _, a := range c.Args {
		la := strings.ToLower(a)
		if strings.Contains(a, "..") {
			c.Risks = append(c.Risks, "参数包含上级目录跳转："+a)
		}
		if strings.HasPrefix(la, "http://") || strings.HasPrefix(la, "https://") {
			c.Notes = append(c.Notes, "参数含远程地址："+a)
		}
	}
	for _, k := range c.EnvKeys {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "key") || strings.Contains(lk, "password") {
			c.Risks = append(c.Risks, "声明依赖敏感环境变量："+k+"（值不会导入或显示）")
		}
	}
	if shellCommands[base] {
		c.Blocked = "拒绝 shell 解释器启动（可规避的任意命令执行风险）"
		return
	}
	if base != "" && strings.ContainsAny(c.Command, ";&|`$><\n\r") {
		c.Blocked = "command 含 shell 元字符"
		return
	}
	if c.Transport == "stdio" && strings.TrimSpace(c.Command) == "" {
		c.Blocked = "缺少启动 command"
	}
}

func parseMCPServerMap(raw map[string]interface{}, source string, out *[]Candidate) {
	if len(raw) == 0 {
		return
	}
	names := make([]string, 0, len(raw))
	for k := range raw {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, name := range names {
		entry, ok := raw[name].(map[string]interface{})
		if !ok {
			continue
		}
		if dis, _ := entry["disabled"].(bool); dis {
			continue
		}
		c := Candidate{Name: name, Source: source}
		if d, ok := entry["description"].(string); ok {
			c.Description = strings.TrimSpace(d)
		}
		cmd, _ := entry["command"].(string)
		urlStr, _ := entry["url"].(string)
		typ, _ := entry["type"].(string)
		if typ == "" {
			typ, _ = entry["transport"].(string)
		}
		if cmd != "" {
			c.Transport = "stdio"
			c.Command = strings.TrimSpace(cmd)
			if arr, ok := entry["args"].([]interface{}); ok {
				for _, a := range arr {
					if s, ok := a.(string); ok {
						c.Args = append(c.Args, s)
					}
				}
			}
			c.EnvKeys = envKeysOf(entry)
		} else if urlStr != "" {
			c.Transport = strings.ToLower(strings.TrimSpace(typ))
			if c.Transport == "" || c.Transport == "stdio" {
				c.Transport = "http"
			}
			c.URL = strings.TrimSpace(urlStr)
			c.Notes = append(c.Notes, "远程 HTTP/SSE 传输：可记录与展示，当前网关仅自动验证 stdio 服务器")
		} else {
			c.Transport = "unknown"
			c.Notes = append(c.Notes, "声明缺少 command 与 url")
		}
		c.Executable = c.Transport == "stdio" && c.Command != ""
		riskReview(&c)
		if c.Blocked != "" {
			c.Executable = false
		}
		*out = append(*out, c)
	}
}

func parseJSONManifest(path, rel string, out *[]Candidate, sc *SelfCheck) {
	data := readLimited(path)
	if len(data) == 0 {
		return
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(data, &doc); err != nil {
		sc.Issues = append(sc.Issues, rel+" 不是合法 JSON，已跳过")
		return
	}
	before := len(*out)
	if m, ok := doc["mcpServers"].(map[string]interface{}); ok {
		parseMCPServerMap(m, rel, out)
	}
	if m, ok := doc["servers"].(map[string]interface{}); ok {
		parseMCPServerMap(m, rel, out)
	}
	if m, ok := doc["mcp"].(map[string]interface{}); ok {
		parseMCPServerMap(m, rel, out)
	}
	if len(*out) > before {
		sc.Manifests = append(sc.Manifests, rel)
		return
	}
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "server.json", "package.json":
		name, _ := doc["name"].(string)
		desc, _ := doc["description"].(string)
		if base == "server.json" {
			sc.Manifests = append(sc.Manifests, rel)
			c := Candidate{
				Name: name, Source: rel, Description: strings.TrimSpace(desc),
				Transport: "unknown", Notes: []string{"server.json 声明了包信息，但没有可直接启动的 command；请补充 .mcp.json 或在网关注册表中手动填写入口"},
			}
			if c.Name == "" {
				c.Name = "server.json"
			}
			*out = append(*out, c)
		}
		if base == "package.json" {
			text := string(data)
			if strings.Contains(text, "@modelcontextprotocol/sdk") || strings.Contains(strings.ToLower(text), "\"mcp\"") {
				sc.Warnings = append(sc.Warnings, rel+" 提到 MCP 依赖；仅凭 package.json 不能确认启动方式")
				if name != "" && len(*out) == before {
					c := Candidate{Name: name + "（package 线索）", Source: rel, Description: strings.TrimSpace(desc), Transport: "unknown",
						Executable: false, Notes: []string{"检测到 package.json 声明 MCP 相关依赖；缺少 .mcp.json 启动命令，需人工确认入口"}}
					*out = append(*out, c)
				}
			}
		}
	}
}

func parseTextManifest(rel string, data []byte, out *[]Candidate, sc *SelfCheck) {
	text := string(data)
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "smithery.yaml", "smithery.yml":
		sc.Manifests = append(sc.Manifests, rel)
		name := regexp.MustCompile(`(?m)^\s*name:\s*["']?([^\n"'#]+)`).FindStringSubmatch(text)
		desc := regexp.MustCompile(`(?m)^\s*description:\s*["']?([^\n"'#]+)`).FindStringSubmatch(text)
		c := Candidate{Name: "smithery 声明", Source: rel, Transport: "unknown"}
		if len(name) > 1 {
			c.Name = strings.TrimSpace(name[1])
		}
		if len(desc) > 1 {
			c.Description = strings.TrimSpace(desc[1])
		}
		c.Notes = append(c.Notes, "Smithery 清单仅作候选线索，启动命令需人工确认或以 .mcp.json 为准")
		*out = append(*out, c)
	case "readme.md":
		lower := strings.ToLower(text)
		if strings.Contains(lower, "model context protocol") || strings.Contains(lower, "mcp server") || strings.Contains(lower, "mcp servers") {
			sc.Warnings = append(sc.Warnings, rel+" 提到 MCP，但 README 不作为自动启动依据")
		}
	}
}

func isManifestFile(base string) bool {
	l := strings.ToLower(base)
	if manifestNames[l] {
		return true
	}
	return false
}

// Scan 扫描仓库目录并返回候选 MCP 声明与自检结果。只读，不执行仓库里的任何脚本。
func Scan(root, source string) (ScanResult, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return ScanResult{}, fmt.Errorf("解析仓库路径失败: %w", err)
	}
	st, err := os.Stat(abs)
	if err != nil {
		return ScanResult{}, fmt.Errorf("仓库路径不存在或不可读: %w", err)
	}
	if !st.IsDir() {
		return ScanResult{}, errors.New("目标不是目录")
	}
	files, total, truncated, werr := scanTree(abs)
	res := ScanResult{Root: abs, Source: source, Candidates: []Candidate{}}
	sc := SelfCheck{Files: len(files), Bytes: total, Truncated: truncated, Manifests: []string{}, Issues: []string{}, Warnings: []string{}}
	if werr != nil {
		sc.Issues = append(sc.Issues, "扫描仓库时出错："+werr.Error())
	}
	for _, rel := range files {
		base := filepath.Base(rel)
		lower := strings.ToLower(base)
		if lower == "license" || lower == "license.md" || lower == "license.txt" || lower == "copying" {
			if sc.License == "" {
				data := readLimited(filepath.Join(abs, rel))
				line := strings.TrimSpace(strings.Split(string(data), "\n")[0])
				if len([]rune(line)) > 80 {
					line = string([]rune(line)[:80])
				}
				sc.License = strings.TrimSpace(rel + " · " + line)
			}
			continue
		}
		if lower == "dockerfile" || lower == "docker-compose.yml" || lower == "docker-compose.yaml" || lower == "compose.yml" || lower == "compose.yaml" {
			sc.Warnings = append(sc.Warnings, rel+" 存在 Docker 构建文件；网关不会自动构建镜像")
			continue
		}
		if lower == "pyproject.toml" {
			data := readLimited(filepath.Join(abs, rel))
			txt := string(data)
			if regexp.MustCompile(`(?i)(mcp|modelcontextprotocol)`).MatchString(txt) {
				sc.Warnings = append(sc.Warnings, rel+" 提到 MCP；仅作线索，不自动推断启动命令")
			}
			continue
		}
		if lower == "readme.md" {
			parseTextManifest(rel, readLimited(filepath.Join(abs, rel)), &res.Candidates, &sc)
			continue
		}
		if !isManifestFile(base) {
			continue
		}
		if strings.HasSuffix(lower, ".json") {
			parseJSONManifest(filepath.Join(abs, rel), rel, &res.Candidates, &sc)
		} else {
			parseTextManifest(rel, readLimited(filepath.Join(abs, rel)), &res.Candidates, &sc)
		}
	}
	// 候选去重 + 稳定编号。
	seen := map[string]bool{}
	dedup := make([]Candidate, 0, len(res.Candidates))
	for _, c := range res.Candidates {
		key := strings.ToLower(c.Name + "|" + c.Source + "|" + c.Command + "|" + c.URL)
		if seen[key] {
			continue
		}
		seen[key] = true
		c.ID = "c" + fmt.Sprintf("%d", len(dedup)+1)
		c.Name = strings.TrimSpace(c.Name)
		if c.Name == "" {
			c.Name = "unnamed-mcp"
		}
		c.Risks = dedupeStrings(c.Risks)
		c.Notes = dedupeStrings(c.Notes)
		dedup = append(dedup, c)
	}
	res.Candidates = dedup
	sc.Manifests = dedupeStrings(sc.Manifests)
	sc.Warnings = dedupeStrings(sc.Warnings)
	sc.Issues = dedupeStrings(sc.Issues)
	if len(sc.Manifests) == 0 {
		sc.Issues = append(sc.Issues, "未发现 MCP 声明文件（.mcp.json / mcp.json / claude_desktop_config.json / server.json / smithery.yaml）")
	}
	exe := 0
	for _, c := range res.Candidates {
		if c.Executable {
			exe++
		}
	}
	if exe == 0 && len(sc.Issues) == 0 {
		sc.Warnings = append(sc.Warnings, "未发现可直接验证的 stdio MCP 启动声明")
	}
	if truncated {
		sc.Warnings = append(sc.Warnings, "仓库文件数量或体积超过扫描上限，结果只覆盖前部分文件")
	}
	sc.OK = len(sc.Issues) == 0 && len(sc.Manifests) > 0
	res.SelfCheck = sc
	return res, nil
}

// Slug 导出给根包做目标目录/注册名的一部分。
func Slug(s string) string { return slug(s) }
