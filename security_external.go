// security_external.go — 安全中心外部引擎适配层（v5.5.99）
//
// 现状纠偏：/api/admin/security/scan 只跑本地配置/状态自检，不是杀毒或文件扫描。
// 本文件把外部能力做成"按需调用"的适配器，不引入任何第三方 Go 依赖：
//   - MIT / Apache / BSD 开源 CLI：Gitleaks、Nuclei、Trivy、OSV-Scanner、YARA、ClamAV；
//   - Windows 自带 Defender（MpCmdRun.exe）；
//   - 360 文件安全云查 v2（官方签名 API，需要用户自备企业 Key）。
//
// 第三方二进制不随单文件 EXE 分发，只检测本机是否已安装；未安装时如实返回不可用。
package main

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/kernel"
)

const (
	secExtMaxOutput   = 64 << 10
	secExtMaxFindings = 100
	secExt360MaxFiles = 20
	secExt360Batch    = 10
)

type secExternalScanner struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	License     string `json:"license"`
	Kind        string `json:"kind"` // cli / system / cloud
	Available   bool   `json:"available"`
	Path        string `json:"path,omitempty"`
	Version     string `json:"version,omitempty"`
	Bundled     bool   `json:"bundled"`
	InstallHint string `json:"installHint"`
	Note        string `json:"note"`
}

type secExternalRequest struct {
	Scanner string `json:"scanner"`
	Path    string `json:"path"`
	Target  string `json:"target"`
	Rules   string `json:"rules"`
}

type secExternalFinding struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
}

type secExternalScanResult struct {
	OK         bool                 `json:"ok"`
	Scanner    string               `json:"scanner"`
	Engine     string               `json:"engine"`
	License    string               `json:"license"`
	Summary    string               `json:"summary"`
	Scanned    int                  `json:"scanned,omitempty"`
	Truncated  bool                 `json:"truncated,omitempty"`
	DurationMs int64                `json:"durationMs"`
	Findings   []secExternalFinding `json:"findings"`
	Threats    []ThreatItem         `json:"threats,omitempty"`
	Output     string               `json:"output,omitempty"`
	Error      string               `json:"error,omitempty"`
}

var secExtLookPath = exec.LookPath

var secExtRunCommand = func(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	lw := &secExtLimitedWriter{buf: &buf, limit: secExtMaxOutput}
	cmd.Stdout = lw
	cmd.Stderr = lw
	err := cmd.Run()
	code := 0
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
			err = nil
		}
	}
	return buf.Bytes(), code, err
}

var secExtHTTPClient = &http.Client{Timeout: 30 * time.Second}

var secExtNow = time.Now

type secExtLimitedWriter struct {
	buf      *bytes.Buffer
	limit    int
	overflow bool
}

func (w *secExtLimitedWriter) Write(p []byte) (int, error) {
	if w.buf.Len() < w.limit {
		room := w.limit - w.buf.Len()
		if len(p) > room {
			_, _ = w.buf.Write(p[:room])
			w.overflow = true
		} else {
			_, _ = w.buf.Write(p)
		}
	} else {
		w.overflow = true
	}
	return len(p), nil
}

func secExt360Configured() bool {
	return strings.TrimSpace(os.Getenv("TARS_360_APPID")) != "" && strings.TrimSpace(os.Getenv("TARS_360_SECRET")) != ""
}

func secExt360Base() string {
	if v := strings.TrimSpace(os.Getenv("TARS_360_API_BASE")); v != "" {
		return strings.TrimRight(v, "/") + "/files/std/v2/cloud_safe_info"
	}
	return "https://api.f.360.cn/files/std/v2/cloud_safe_info"
}

// secExternalCatalog 列出可接入的外部引擎及许可证。Bundled 只对网关内置的 360 云查
// 适配器为 true（代码内置，凭据用户自备）；第三方引擎一律只做外挂 CLI 适配，不打包二进制。
func secExternalCatalog() []secExternalScanner {
	defs := []struct {
		id, name, license, kind, bin, hint, note string
	}{
		{"gitleaks", "Gitleaks", "MIT", "cli", "gitleaks", "go install github.com/gitleaks/gitleaks/v8@latest", "扫描目录中的密钥/令牌泄漏（local filesystem）"},
		{"nuclei", "Nuclei", "MIT", "cli", "nuclei", "go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest", "模板化 Web/API 漏洞探测；默认只允许回环目标"},
		{"osv-scanner", "OSV-Scanner", "Apache-2.0", "cli", "osv-scanner", "go install github.com/google/osv-scanner/cmd/osv-scanner@latest", "依赖清单漏洞查询（离线/在线）"},
		{"trivy", "Trivy", "Apache-2.0", "cli", "trivy", "参见 trivy.dev 官方安装说明", "文件系统漏洞 / 配置 / 密钥扫描"},
		{"yara", "YARA", "BSD-3-Clause", "cli", "yara", "从 VirusTotal/yara 官方发行版安装", "规则驱动的文件特征扫描，运行需传 rules 路径"},
		{"clamav", "ClamAV", "GPL-2.0", "cli", "clamscan", "Linux: apt install clamav；Windows: ClamAV 官方 MSI", "开源杀毒引擎（仅外部调用，不链接分发）"},
	}
	out := make([]secExternalScanner, 0, len(defs)+2)
	for _, d := range defs {
		s := secExternalScanner{ID: d.id, Name: d.name, License: d.license, Kind: d.kind, InstallHint: d.hint, Note: d.note}
		if p, err := secExtLookPath(d.bin); err == nil {
			s.Available = true
			s.Path = p
		}
		out = append(out, s)
	}
	def := secExternalScanner{ID: "defender", Name: "Microsoft Defender", License: "Windows 自带组件", Kind: "system",
		InstallHint: "Windows 10/11 默认自带；需系统已启用 Defender", Note: "调用 MpCmdRun.exe 快速/自定义扫描，不修改防护设置"}
	if runtime.GOOS == "windows" {
		if p := secExtFindDefender(); p != "" {
			def.Available, def.Path = true, p
		}
	}
	out = append(out, def)
	out = append(out, secExternalScanner{ID: "360", Name: "360 文件安全云查 v2", License: "专有云 API（网关内置适配）", Kind: "cloud",
		Available: secExt360Configured(), Bundled: true,
		InstallHint: "设置环境变量 TARS_360_APPID / TARS_360_SECRET（360 开放平台申请）",
		Note:        "按 MD5+SHA1 查询云端等级（10 白 … 70 木马）；无凭据时不会发请求"})
	return out
}

func secExtFindDefender() string {
	if p, err := secExtLookPath("MpCmdRun.exe"); err == nil {
		return p
	}
	base := strings.TrimSpace(os.Getenv("ProgramData"))
	if base == "" {
		base = `C:\ProgramData`
	}
	root := filepath.Join(base, "Microsoft", "Windows Defender", "Platform")
	entries, err := os.ReadDir(root)
	if err == nil {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			if e.IsDir() {
				names = append(names, e.Name())
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(names)))
		for _, n := range names {
			p := filepath.Join(root, n, "MpCmdRun.exe")
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	for _, p := range []string{`C:\Program Files\Windows Defender\MpCmdRun.exe`, `C:\Program Files (x86)\Windows Defender\MpCmdRun.exe`} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func secExtRoots() []string {
	var raw []string
	if v := strings.TrimSpace(os.Getenv("TSG_SCAN_ROOTS")); v != "" {
		raw = strings.FieldsFunc(v, func(r rune) bool { return r == os.PathListSeparator || r == ';' || r == ',' })
	}
	if len(raw) == 0 {
		raw = []string{appDir()}
	}
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if abs, err := filepath.Abs(r); err == nil {
			if real, err := filepath.EvalSymlinks(abs); err == nil {
				abs = real
			}
			out = append(out, abs)
		}
	}
	return out
}

func secExtWithin(p string, root string) bool {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func secExtSecurePath(reqPath string) (string, error) {
	reqPath = strings.TrimSpace(reqPath)
	var cand string
	if reqPath == "" {
		cand = appDir()
	} else if filepath.IsAbs(reqPath) {
		cand = reqPath
	} else {
		cand = filepath.Join(appDir(), reqPath)
	}
	abs, err := filepath.Abs(cand)
	if err != nil {
		return "", fmt.Errorf("解析扫描路径失败：%w", err)
	}
	if real, err := filepath.EvalSymlinks(abs); err == nil {
		abs = real
	}
	roots := secExtRoots()
	for _, r := range roots {
		if secExtWithin(abs, r) {
			if _, err := os.Stat(abs); err != nil {
				return "", fmt.Errorf("扫描路径不存在或不可读：%w", err)
			}
			return abs, nil
		}
	}
	return "", errors.New("扫描路径超出允许范围：仅允许网关目录或 TSG_SCAN_ROOTS 指定的目录")
}

func secExtTargetAllowed(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("Nuclei 需要 target URL（默认仅允许回环地址）")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", errors.New("target 必须是合法的 http/https URL")
	}
	if u.User != nil {
		return "", errors.New("target 不允许携带用户名或密码")
	}
	host := strings.ToLower(u.Hostname())
	allowed := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if v := strings.TrimSpace(os.Getenv("TSG_SCAN_URLS")); v != "" {
		for _, h := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
			if strings.EqualFold(strings.TrimSpace(h), host) {
				allowed = true
			}
		}
	}
	if !allowed {
		return "", errors.New("target 主机不在允许范围：默认仅回环地址，可用 TSG_SCAN_URLS 显式加白")
	}
	return u.String(), nil
}

// ---------- HTTP 处理器 ----------

func handleSecurityExternalStatus(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodGet) {
		return
	}
	roots := secExtRoots()
	kernel.WriteJSON(w, map[string]interface{}{
		"scanners":    secExternalCatalog(),
		"scanRoots":   roots,
		"defaultPath": appDir(),
		"cloud360": map[string]interface{}{
			"configured": secExt360Configured(),
			"endpoint":   secExt360Base(),
			"env":        []string{"TARS_360_APPID", "TARS_360_SECRET", "TARS_360_API_BASE（可选）"},
		},
		"note": "外部引擎按需调用本机 CLI，不随单文件 EXE 分发；360 云查仅在配置企业 Key 后查询，无 Key 不发起网络请求。",
	})
}

func handleSecurityExternalScan(w http.ResponseWriter, r *http.Request) {
	if !kernel.RequireMethod(w, r, http.MethodPost) {
		return
	}
	var req secExternalRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	req.Scanner = strings.ToLower(strings.TrimSpace(req.Scanner))
	if req.Scanner == "" {
		kernel.WriteJSONStatus(w, http.StatusBadRequest, map[string]string{"error": "scanner 不能为空"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
	defer cancel()
	res, status := runExternalSecurityScan(ctx, req)
	if status != http.StatusOK {
		kernel.WriteJSONStatus(w, status, map[string]interface{}{"ok": false, "error": res.Error, "scanner": req.Scanner})
		return
	}
	auditLog("SEC_EXTERNAL_SCAN", "admin", "scanner="+req.Scanner+" findings="+itoaUint(uint64(len(res.Findings))))
	kernel.WriteJSON(w, res)
}

func runExternalSecurityScan(ctx context.Context, req secExternalRequest) (secExternalScanResult, int) {
	start := time.Now()
	res := secExternalScanResult{Scanner: req.Scanner, Findings: []secExternalFinding{}, DurationMs: 0}
	catalog := map[string]secExternalScanner{}
	for _, s := range secExternalCatalog() {
		catalog[s.ID] = s
	}
	meta, ok := catalog[req.Scanner]
	if !ok {
		res.Error = "未知的外部扫描器：" + req.Scanner
		return res, http.StatusBadRequest
	}
	res.Engine, res.License = meta.Name, meta.License
	if !meta.Available && req.Scanner != "360" {
		res.Error = meta.Name + " 未安装或不可用。" + meta.InstallHint
		return res, http.StatusServiceUnavailable
	}
	if req.Scanner == "360" && !meta.Available {
		res.Error = "360 云查尚未配置：请设置 TARS_360_APPID 与 TARS_360_SECRET 环境变量后重启网关"
		return res, http.StatusPreconditionFailed
	}
	if req.Scanner == "nuclei" {
		target, err := secExtTargetAllowed(req.Target)
		if err != nil {
			res.Error = err.Error()
			return res, http.StatusBadRequest
		}
		runNuclei(ctx, &res, meta.Path, target)
	} else if req.Scanner == "360" {
		path, err := secExtSecurePath(req.Path)
		if err != nil {
			res.Error = err.Error()
			return res, http.StatusBadRequest
		}
		if err := run360CloudScan(ctx, &res, path); err != nil {
			res.Error = err.Error()
			return res, http.StatusBadGateway
		}
	} else {
		path, err := secExtSecurePath(req.Path)
		if err != nil {
			res.Error = err.Error()
			return res, http.StatusBadRequest
		}
		switch req.Scanner {
		case "gitleaks":
			runGitleaks(ctx, &res, meta.Path, path)
		case "trivy":
			runTrivy(ctx, &res, meta.Path, path)
		case "osv-scanner":
			runOSVScanner(ctx, &res, meta.Path, path)
		case "yara":
			rules, rerr := secExtSecurePath(req.Rules)
			if rerr != nil {
				res.Error = "YARA 需要合法的 rules 文件：" + rerr.Error()
				return res, http.StatusBadRequest
			}
			runYARA(ctx, &res, meta.Path, rules, path)
		case "clamav":
			runClamAV(ctx, &res, meta.Path, path)
		case "defender":
			runDefender(ctx, &res, meta.Path, path)
		default:
			res.Error = "暂不支持运行该扫描器：" + req.Scanner
			return res, http.StatusBadRequest
		}
	}
	res.DurationMs = time.Since(start).Milliseconds()
	res.OK = res.Error == ""
	if len(res.Findings) > secExtMaxFindings {
		res.Findings = res.Findings[:secExtMaxFindings]
		res.Truncated = true
	}
	res.Threats = secExtRecordFindings(req.Scanner, res.Findings)
	if res.Summary == "" {
		if res.OK {
			res.Summary = fmt.Sprintf("%s 完成：%d 个发现", meta.Name, len(res.Findings))
		} else {
			res.Summary = "执行失败：" + res.Error
		}
	}
	return res, http.StatusOK
}

func secExtSanitizeOutput(b []byte) string {
	s := strings.TrimSpace(string(b))
	rs := []rune(s)
	if len(rs) > 2400 {
		s = string(rs[:2400]) + "…（输出已截断）"
	}
	return s
}

func secExtRecordFindings(scanner string, findings []secExternalFinding) []ThreatItem {
	now := time.Now()
	added := make([]ThreatItem, 0, len(findings))
	sec360Mu.Lock()
	defer sec360Mu.Unlock()
	for _, f := range findings {
		key := "ext:" + scanner + ":" + f.ID
		id := hashThreat(key)
		t := ThreatItem{ID: id, Level: f.Severity, Category: "外部引擎·" + scanner, Title: f.Title, Description: f.Detail, FoundAt: now}
		if _, exists := threatDB[id]; !exists {
			cp := t
			threatDB[id] = &cp
		}
		added = append(added, t)
	}
	return added
}

func secExtAddFinding(res *secExternalScanResult, f secExternalFinding) {
	if f.Severity == "" {
		f.Severity = "medium"
	}
	f.Detail = strings.TrimSpace(f.Detail)
	if len([]rune(f.Detail)) > 600 {
		f.Detail = string([]rune(f.Detail)[:600]) + "…"
	}
	res.Findings = append(res.Findings, f)
}

func secExtRun(ctx context.Context, bin string, args ...string) (string, int, error) {
	out, code, err := secExtRunCommand(ctx, bin, args...)
	return string(out), code, err
}

// ---------- Gitleaks（MIT） ----------

type gitleaksFinding struct {
	RuleID      string `json:"RuleID"`
	Description string `json:"Description"`
	File        string `json:"File"`
	StartLine   int    `json:"StartLine"`
	Secret      string `json:"Secret"`
	Match       string `json:"Match"`
}

func runGitleaks(ctx context.Context, res *secExternalScanResult, bin, path string) {
	tmp, err := os.CreateTemp("", "tsg-gitleaks-*.json")
	if err != nil {
		res.Error = "创建临时报告失败：" + err.Error()
		return
	}
	report := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(report)
	out, code, err := secExtRun(ctx, bin, "detect", "--no-git", "--source", path, "--report-format", "json", "--report-path", report, "--exit-code", "0", "--no-banner")
	if err != nil {
		res.Error = "Gitleaks 启动失败：" + err.Error()
		return
	}
	raw, rerr := os.ReadFile(report)
	if rerr != nil || len(bytes.TrimSpace(raw)) == 0 {
		if code != 0 {
			res.Error = fmt.Sprintf("Gitleaks 退出码 %d：%s", code, secExtSanitizeOutput([]byte(out)))
			return
		}
		res.Summary = "Gitleaks 完成：未发现密钥泄漏"
		return
	}
	items, perr := parseGitleaksReport(raw)
	if perr != nil {
		res.Error = "解析 Gitleaks 报告失败：" + perr.Error()
		return
	}
	for _, g := range items {
		detail := strings.TrimSpace(g.Description)
		if detail == "" {
			detail = "疑似密钥/令牌泄漏"
		}
		// 不把 Secret / Match 写进威胁库，避免二次泄漏。
		secExtAddFinding(res, secExternalFinding{
			ID:       "gitleaks:" + g.RuleID + ":" + g.File + ":" + itoaUint(uint64(g.StartLine)),
			Severity: "high", Title: "密钥泄漏 · " + g.RuleID, Detail: detail + "（路径 " + g.File + "，行 " + itoaUint(uint64(g.StartLine)) + "）",
			File: g.File, Line: g.StartLine,
		})
	}
	res.Scanned = 1
	res.Summary = fmt.Sprintf("Gitleaks 完成：%d 个密钥/令牌发现", len(res.Findings))
}

func parseGitleaksReport(raw []byte) ([]gitleaksFinding, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 {
		return nil, nil
	}
	if trim[0] == '[' {
		var items []gitleaksFinding
		if err := json.Unmarshal(trim, &items); err != nil {
			return nil, fmt.Errorf("解码数组报告失败：%w", err)
		}
		return items, nil
	}
	var one gitleaksFinding
	if err := json.Unmarshal(trim, &one); err != nil {
		return nil, fmt.Errorf("解码单条报告失败：%w", err)
	}
	return []gitleaksFinding{one}, nil
}

// ---------- Nuclei（MIT） ----------

type nucleiLine struct {
	TemplateID string `json:"template-id"`
	Matcher    string `json:"matcher-name"`
	MatchedAt  string `json:"matched-at"`
	Host       string `json:"host"`
	Info       struct {
		Name        string `json:"name"`
		Severity    string `json:"severity"`
		Description string `json:"description"`
	} `json:"info"`
}

func nucleiSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical", "high":
		return "high"
	case "medium":
		return "medium"
	default:
		return "low"
	}
}

func parseNucleiJSONL(raw []byte) []nucleiLine {
	out := []nucleiLine{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] != '{' {
			continue
		}
		var n nucleiLine
		if json.Unmarshal([]byte(line), &n) == nil && n.TemplateID != "" {
			out = append(out, n)
		}
	}
	return out
}

func runNuclei(ctx context.Context, res *secExternalScanResult, bin, target string) {
	out, code, err := secExtRun(ctx, bin, "-u", target, "-jsonl", "-silent", "-timeout", "8", "-retries", "1", "-stats=false")
	if err != nil {
		res.Error = "Nuclei 启动失败：" + err.Error()
		return
	}
	lines := parseNucleiJSONL([]byte(out))
	for _, n := range lines {
		title := n.Info.Name
		if title == "" {
			title = n.TemplateID
		}
		matched := n.MatchedAt
		if matched == "" {
			matched = n.Host
		}
		detail := n.Info.Description
		if n.Matcher != "" {
			detail += "（matcher=" + n.Matcher + "）"
		}
		secExtAddFinding(res, secExternalFinding{
			ID: "nuclei:" + n.TemplateID + ":" + matched, Severity: nucleiSeverity(n.Info.Severity),
			Title: "Nuclei · " + title + " [" + strings.ToLower(n.Info.Severity) + "]", Detail: detail + " · " + matched,
		})
	}
	res.Scanned = 1
	if len(lines) == 0 && code != 0 {
		res.Error = fmt.Sprintf("Nuclei 退出码 %d：%s", code, secExtSanitizeOutput([]byte(out)))
		return
	}
	res.Summary = fmt.Sprintf("Nuclei 完成：%d 个模板命中 · 目标 %s", len(lines), target)
}

// ---------- Trivy（Apache-2.0） ----------

func runTrivy(ctx context.Context, res *secExternalScanResult, bin, path string) {
	out, code, err := secExtRun(ctx, bin, "fs", "--quiet", "--format", "json", "--scanners", "vuln,secret,misconfig", "--timeout", "60s", path)
	if err != nil {
		res.Error = "Trivy 启动失败：" + err.Error()
		return
	}
	var report struct {
		Results []struct {
			Target          string `json:"Target"`
			Vulnerabilities []struct {
				VulnerabilityID string `json:"VulnerabilityID"`
				Title           string `json:"Title"`
				Severity        string `json:"Severity"`
				PkgName         string `json:"PkgName"`
			} `json:"Vulnerabilities"`
			Secrets []struct {
				RuleID    string `json:"RuleID"`
				Title     string `json:"Title"`
				Severity  string `json:"Severity"`
				StartLine int    `json:"StartLine"`
			} `json:"Secrets"`
			Misconfigurations []struct {
				ID       string `json:"ID"`
				Title    string `json:"Title"`
				Severity string `json:"Severity"`
			} `json:"Misconfigurations"`
		} `json:"Results"`
	}
	if jerr := json.Unmarshal([]byte(out), &report); jerr != nil {
		if code != 0 {
			res.Error = fmt.Sprintf("Trivy 退出码 %d：%s", code, secExtSanitizeOutput([]byte(out)))
			return
		}
		res.Error = "解析 Trivy JSON 失败：" + jerr.Error()
		return
	}
	for _, rr := range report.Results {
		for _, v := range rr.Vulnerabilities {
			t := v.Title
			if t == "" {
				t = v.VulnerabilityID
			}
			secExtAddFinding(res, secExternalFinding{ID: "trivy:vuln:" + v.VulnerabilityID + ":" + rr.Target, Severity: nucleiSeverity(v.Severity), Title: "Trivy 漏洞 · " + t, Detail: v.PkgName + " · " + rr.Target, File: rr.Target})
		}
		for _, s := range rr.Secrets {
			secExtAddFinding(res, secExternalFinding{ID: "trivy:secret:" + s.RuleID + ":" + rr.Target, Severity: "high", Title: "Trivy 密钥 · " + s.Title, Detail: s.RuleID + " · 文件 " + rr.Target, File: rr.Target, Line: s.StartLine})
		}
		for _, m := range rr.Misconfigurations {
			secExtAddFinding(res, secExternalFinding{ID: "trivy:misconf:" + m.ID + ":" + rr.Target, Severity: nucleiSeverity(m.Severity), Title: "Trivy 配置 · " + m.Title, Detail: m.ID + " · " + rr.Target, File: rr.Target})
		}
	}
	res.Scanned = len(report.Results)
	res.Summary = fmt.Sprintf("Trivy 完成：%d 个发现", len(res.Findings))
}

// ---------- OSV-Scanner（Apache-2.0） ----------

func runOSVScanner(ctx context.Context, res *secExternalScanResult, bin, path string) {
	out, code, err := secExtRun(ctx, bin, "--format", "json", "-r", path)
	if err != nil {
		res.Error = "OSV-Scanner 启动失败：" + err.Error()
		return
	}
	var report struct {
		Results []struct {
			Source struct {
				Path string `json:"path"`
			} `json:"source"`
			Packages []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
				Vulnerabilities []struct {
					ID       string `json:"id"`
					Summary  string `json:"summary"`
					Severity string `json:"severity"`
				} `json:"vulnerabilities"`
			} `json:"packages"`
		} `json:"results"`
	}
	if jerr := json.Unmarshal([]byte(out), &report); jerr != nil {
		if code != 0 {
			res.Error = fmt.Sprintf("OSV-Scanner 退出码 %d：%s", code, secExtSanitizeOutput([]byte(out)))
			return
		}
		res.Error = "解析 OSV-Scanner JSON 失败：" + jerr.Error()
		return
	}
	for _, rr := range report.Results {
		for _, p := range rr.Packages {
			for _, v := range p.Vulnerabilities {
				sev := "medium"
				if strings.Contains(strings.ToLower(v.Severity), "high") || strings.Contains(strings.ToLower(v.Severity), "critical") {
					sev = "high"
				}
				secExtAddFinding(res, secExternalFinding{ID: "osv:" + v.ID + ":" + p.Package.Name, Severity: sev, Title: "OSV · " + v.ID, Detail: v.Summary + " · 包 " + p.Package.Name, File: rr.Source.Path})
			}
		}
	}
	res.Scanned = len(report.Results)
	res.Summary = fmt.Sprintf("OSV-Scanner 完成：%d 个发现", len(res.Findings))
}

// ---------- YARA（BSD-3-Clause） ----------

func runYARA(ctx context.Context, res *secExternalScanResult, bin, rules, path string) {
	out, code, err := secExtRun(ctx, bin, "-r", rules, path)
	if err != nil {
		res.Error = "YARA 启动失败：" + err.Error()
		return
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) < 2 {
			continue
		}
		ruleName := parts[0]
		file := strings.Join(parts[1:], " ")
		secExtAddFinding(res, secExternalFinding{ID: "yara:" + ruleName + ":" + file, Severity: "high", Title: "YARA 命中 · " + ruleName, Detail: "规则 " + ruleName + " 命中 " + file, File: file})
	}
	if code > 1 {
		res.Error = fmt.Sprintf("YARA 退出码 %d：%s", code, secExtSanitizeOutput([]byte(out)))
		return
	}
	res.Scanned = 1
	res.Summary = fmt.Sprintf("YARA 完成：%d 条规则命中", len(res.Findings))
}

// ---------- ClamAV（GPL-2.0，仅外部进程调用） ----------

func runClamAV(ctx context.Context, res *secExternalScanResult, bin, path string) {
	out, code, err := secExtRun(ctx, bin, "-r", "--no-summary", path)
	if err != nil {
		res.Error = "ClamAV 启动失败：" + err.Error()
		return
	}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		idx := strings.Index(line, " FOUND")
		if idx < 0 {
			continue
		}
		file := strings.TrimSuffix(line[:idx], ":")
		sig := "malware"
		if p := strings.LastIndex(line[idx:], ": "); p >= 0 {
			sig = strings.TrimSpace(line[idx+p+2:])
			sig = strings.TrimSuffix(sig, " FOUND")
		}
		secExtAddFinding(res, secExternalFinding{ID: "clamav:" + sig + ":" + file, Severity: "high", Title: "ClamAV 检出 · " + sig, Detail: "文件 " + file + " 命中特征 " + sig, File: file})
	}
	if code > 1 {
		res.Error = fmt.Sprintf("ClamAV 退出码 %d：%s", code, secExtSanitizeOutput([]byte(out)))
		return
	}
	res.Scanned = 1
	res.Summary = fmt.Sprintf("ClamAV 完成：%d 个检出", len(res.Findings))
}

// ---------- Microsoft Defender（Windows 自带） ----------

func runDefender(ctx context.Context, res *secExternalScanResult, bin, path string) {
	args := []string{"-Scan", "-ScanType", "1"}
	if st, err := os.Stat(path); err == nil && !st.IsDir() {
		args = []string{"-Scan", "-ScanType", "3", "-File", path, "-DisableRemediation"}
	}
	out, code, err := secExtRun(ctx, bin, args...)
	if err != nil {
		res.Error = "Defender 启动失败：" + err.Error()
		return
	}
	if code == 2 {
		secExtAddFinding(res, secExternalFinding{ID: "defender:" + hashThreat(secExtNow().String()), Severity: "high", Title: "Microsoft Defender 发现威胁", Detail: "MpCmdRun 报告威胁（exit=2）：" + secExtSanitizeOutput([]byte(out)), File: path})
	} else if code != 0 {
		res.Error = fmt.Sprintf("Defender 退出码 %d：%s", code, secExtSanitizeOutput([]byte(out)))
		return
	}
	res.Scanned = 1
	res.Summary = fmt.Sprintf("Defender 完成：%d 个威胁", len(res.Findings))
}

// ---------- 360 文件安全云查 v2（签名 API） ----------

type sec360Item struct {
	MD5  string `json:"md5"`
	SHA1 string `json:"sha1,omitempty"`
}

type sec360Response struct {
	Code string `json:"code"`
	Msg  string `json:"msg"`
	Data struct {
		Results []struct {
			MD5  string `json:"md5"`
			Info struct {
				Level      int    `json:"level"`
				Malware    string `json:"malware"`
				ThreatType string `json:"threat_type"`
				TypeDesc   string `json:"type_desc"`
			} `json:"info"`
		} `json:"results"`
	} `json:"data"`
}

func sec360SignBody(body []byte, appid, nonce, timestamp, secret string) string {
	sum := md5.Sum(body)
	s := hex.EncodeToString(sum[:]) + appid + nonce + timestamp + secret
	final := md5.Sum([]byte(s))
	h := hex.EncodeToString(final[:])
	return h[16:]
}

func sec360LevelToSeverity(level int) string {
	switch {
	case level >= 70:
		return "high"
	case level >= 60:
		return "medium"
	case level >= 50:
		return "low"
	default:
		return ""
	}
}

func secExtCollectFiles(root string, max int) (files []string, truncated bool) {
	st, err := os.Stat(root)
	if err != nil {
		return nil, false
	}
	if !st.IsDir() {
		return []string{root}, false
	}
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "logs" || name == "audit" {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		if len(files) >= max {
			truncated = true
			return io.EOF
		}
		if info, e := d.Info(); e == nil && info.Size() > 64<<20 {
			return nil
		}
		files = append(files, p)
		return nil
	})
	sort.Strings(files)
	return files, truncated
}

func sec360HashFile(p string) (md5hex, sha1hex string, size int64, err error) {
	f, err := os.Open(p)
	if err != nil {
		return "", "", 0, err
	}
	defer f.Close()
	m := md5.New()
	s := sha1.New()
	n, err := io.Copy(io.MultiWriter(m, s), io.LimitReader(f, 64<<20+1))
	if err != nil {
		return "", "", 0, err
	}
	if n > 64<<20 {
		return "", "", 0, errors.New("文件超过 64MB 上限")
	}
	return hex.EncodeToString(m.Sum(nil)), hex.EncodeToString(s.Sum(nil)), n, nil
}

func run360CloudScan(ctx context.Context, res *secExternalScanResult, path string) error {
	appid := strings.TrimSpace(os.Getenv("TARS_360_APPID"))
	secret := strings.TrimSpace(os.Getenv("TARS_360_SECRET"))
	if appid == "" || secret == "" {
		return errors.New("360 云查未配置：缺少 TARS_360_APPID / TARS_360_SECRET")
	}
	files, truncated := secExtCollectFiles(path, secExt360MaxFiles)
	res.Truncated = truncated
	type fileMeta struct {
		path, md5, sha1 string
	}
	metas := make([]fileMeta, 0, len(files))
	for _, f := range files {
		m, s, _, err := sec360HashFile(f)
		if err != nil {
			continue
		}
		metas = append(metas, fileMeta{path: f, md5: m, sha1: s})
	}
	res.Scanned = len(metas)
	for start := 0; start < len(metas); start += secExt360Batch {
		end := start + secExt360Batch
		if end > len(metas) {
			end = len(metas)
		}
		batch := metas[start:end]
		items := make([]sec360Item, 0, len(batch))
		for _, m := range batch {
			items = append(items, sec360Item{MD5: m.md5, SHA1: m.sha1})
		}
		body, _ := json.Marshal(map[string]interface{}{"data": items})
		nonce := fmt.Sprintf("%08d", secExtNow().UnixNano()%100000000)
		ts := itoaUint(uint64(secExtNow().Unix()))
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, secExt360Base(), bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("构造 360 请求失败：%w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-360-Key", appid)
		req.Header.Set("X-360-Nonce", nonce)
		req.Header.Set("X-360-Timestamp", ts)
		req.Header.Set("X-360-Signature", sec360SignBody(body, appid, nonce, ts, secret))
		resp, err := secExtHTTPClient.Do(req)
		if err != nil {
			return fmt.Errorf("360 云查请求失败：%w", err)
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if rerr != nil {
			return fmt.Errorf("读取 360 响应失败：%w", rerr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return errors.New(fmt.Sprintf("360 云查 HTTP %d：%s", resp.StatusCode, secExtSanitizeOutput(data)))
		}
		var parsed sec360Response
		if jerr := json.Unmarshal(data, &parsed); jerr != nil {
			return fmt.Errorf("解析 360 响应失败：%w", jerr)
		}
		if parsed.Code != "0" && parsed.Code != "" {
			return errors.New(fmt.Sprintf("360 云查错误 code=%s msg=%s", parsed.Code, parsed.Msg))
		}
		byMD5 := map[string]string{}
		for _, m := range batch {
			byMD5[strings.ToLower(m.md5)] = m.path
		}
		for _, r := range parsed.Data.Results {
			sev := sec360LevelToSeverity(r.Info.Level)
			if sev == "" {
				continue
			}
			path := byMD5[strings.ToLower(r.MD5)]
			name := r.Info.Malware
			if name == "" {
				name = "360 云查 level=" + itoaUint(uint64(r.Info.Level))
			}
			desc := name
			if r.Info.TypeDesc != "" {
				desc += " · " + r.Info.TypeDesc
			}
			secExtAddFinding(res, secExternalFinding{
				ID: "360:" + r.MD5, Severity: sev, Title: "360 云查 · " + name,
				Detail: fmt.Sprintf("level=%d · %s · 文件 %s", r.Info.Level, desc, path), File: path,
			})
		}
	}
	res.Summary = fmt.Sprintf("360 云查完成：查询 %d 个文件，%d 个可疑/恶意", res.Scanned, len(res.Findings))
	return nil
}
