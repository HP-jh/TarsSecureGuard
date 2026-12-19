package main

// v5.8.0 目标仓库 MCP：远程克隆、启动命令解析与受控 stdio 探测。
// 探测只做 initialize / notifications/initialized / tools/list，不调用任何业务工具。

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/mcphub"
	"github.com/HP-jh/TarsSecureGuard/internal/platform"
)

// ProbeTool 探测到的工具摘要（不保存 inputSchema 全文，避免元数据膨胀）。
type ProbeTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// ProbeResult 一次受控 MCP 握手探测结果。
type ProbeResult struct {
	OK              bool                   `json:"ok"`
	Tools           []ProbeTool            `json:"tools"`
	ToolCount       int                    `json:"toolCount"`
	ProtocolVersion string                 `json:"protocolVersion,omitempty"`
	ServerInfo      map[string]interface{} `json:"serverInfo,omitempty"`
	PingOK          bool                   `json:"pingOk"`
	DurationMs      int64                  `json:"durationMs"`
	TestedAt        string                 `json:"testedAt"`
	Error           string                 `json:"error,omitempty"`
}

func sanitizeRepoSource(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return strings.TrimSpace(raw)
}

func validateGitURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return errors.New("仓库地址为空")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return errors.New("只支持 http(s)/ssh/git 仓库地址或本机目录路径")
	}
	switch strings.ToLower(u.Scheme) {
	case "https", "http", "ssh", "git":
	default:
		return errors.New("不支持的仓库协议: " + u.Scheme)
	}
	if u.Host == "" {
		return errors.New("仓库地址缺少主机名")
	}
	if strings.ContainsAny(raw, "\n\r\x00") {
		return errors.New("仓库地址含非法字符")
	}
	return nil
}

// cloneRepo 浅克隆到临时目录；返回目录与 git HEAD（如果可读）。超时 90 秒、无终端交互。
func cloneRepo(ctx context.Context, repoURL, scanCacheDir string) (string, string, error) {
	if err := validateGitURL(repoURL); err != nil {
		return "", "", err
	}
	gitPath, err := exec.LookPath("git")
	if err != nil {
		return "", "", errors.New("本机未找到 git，无法克隆远程仓库；可改用本机目录路径")
	}
	if err := os.MkdirAll(scanCacheDir, 0o700); err != nil {
		return "", "", fmt.Errorf("创建扫描缓存目录失败: %w", err)
	}
	dir, err := os.MkdirTemp(scanCacheDir, "repo-*")
	if err != nil {
		return "", "", fmt.Errorf("创建临时克隆目录失败: %w", err)
	}
	target := filepath.Join(dir, "src")
	cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	args := []string{"clone", "--depth", "1", "--no-tags", "--single-branch", "--", strings.TrimSpace(repoURL), target}
	cmd := exec.CommandContext(cctx, gitPath, args...)
	cmd.Env = platform.MinimalEnv("GIT_TERMINAL_PROMPT=0", "GIT_LFS_SKIP_SMUDGE=1", "TARS_MCP_MODE=clone")
	platform.ApplyHiddenWindow(cmd)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		_ = os.RemoveAll(dir)
		detail := strings.TrimSpace(out.String())
		if len(detail) > 300 {
			detail = detail[:300]
		}
		return "", "", fmt.Errorf("git clone 失败: %w: %s", err, detail)
	}
	head := ""
	if hctx, hcancel := context.WithTimeout(ctx, 5*time.Second); hcancel != nil {
		hcmd := exec.CommandContext(hctx, gitPath, "-C", target, "rev-parse", "HEAD")
		hcmd.Env = platform.MinimalEnv()
		platform.ApplyHiddenWindow(hcmd)
		if b, herr := hcmd.Output(); herr == nil {
			head = strings.TrimSpace(string(b))
		}
		hcancel()
	}
	return target, head, nil
}

func resolveCommandPath(cmdStr string) (string, error) {
	cmdStr = strings.TrimSpace(cmdStr)
	if cmdStr == "" {
		return "", errors.New("command 为空")
	}
	if strings.ContainsAny(cmdStr, "\x00\n\r") {
		return "", errors.New("command 含非法字符")
	}
	if strings.Contains(cmdStr, "/") || strings.Contains(cmdStr, "\\") {
		p, err := filepath.Abs(cmdStr)
		if err != nil {
			return "", fmt.Errorf("解析 command 路径失败: %w", err)
		}
		st, err := os.Stat(p)
		if err != nil {
			return "", errors.New("command 文件不存在: " + p)
		}
		if st.IsDir() {
			return "", errors.New("command 不能是目录: " + p)
		}
		return p, nil
	}
	p, err := exec.LookPath(cmdStr)
	if err != nil {
		return "", errors.New("找不到可执行程序（请确认已安装并在 PATH 中）: " + cmdStr)
	}
	return filepath.Abs(p)
}

func pathInside(base, p string) bool {
	rel, err := filepath.Rel(base, p)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// resolveLaunch 把候选里的相对脚本/参数改写到落地目录，生成绝对可执行的 ExtServer。
func resolveLaunch(installDir string, c mcphub.Candidate) (command string, args []string, err error) {
	if c.Transport != "stdio" {
		return "", nil, errors.New("当前只支持自动验证 stdio MCP（该声明为 " + c.Transport + "）")
	}
	if c.Blocked != "" {
		return "", nil, errors.New("安全审查拒绝：" + c.Blocked)
	}
	rawCmd := strings.TrimSpace(c.Command)
	var resolved string
	if strings.Contains(rawCmd, "/") || strings.Contains(rawCmd, "\\") {
		p := rawCmd
		if !filepath.IsAbs(p) {
			p = filepath.Join(installDir, p)
		}
		p = filepath.Clean(p)
		if !pathInside(installDir, p) {
			return "", nil, errors.New("拒绝执行仓库目录之外的 command: " + rawCmd)
		}
		resolved, err = resolveCommandPath(p)
	} else {
		resolved, err = resolveCommandPath(rawCmd)
	}
	if err != nil {
		return "", nil, err
	}
	outArgs := make([]string, 0, len(c.Args))
	for _, a := range c.Args {
		if a == "" || strings.HasPrefix(a, "-") || strings.ContainsAny(a, "\x00\n\r") {
			if strings.ContainsAny(a, "\x00\n\r") {
				return "", nil, errors.New("参数含非法控制字符")
			}
			outArgs = append(outArgs, a)
			continue
		}
		if strings.HasPrefix(a, "http://") || strings.HasPrefix(a, "https://") {
			outArgs = append(outArgs, a)
			continue
		}
		cand := a
		if !filepath.IsAbs(cand) {
			cand = filepath.Join(installDir, cand)
		}
		cand = filepath.Clean(cand)
		if pathInside(installDir, cand) {
			if st, serr := os.Stat(cand); serr == nil && !st.IsDir() {
				outArgs = append(outArgs, cand)
				continue
			}
		}
		if strings.HasPrefix(a, ".") || strings.ContainsAny(a, "/\\") {
			return "", nil, errors.New("拒绝指向仓库目录之外的参数路径: " + a)
		}
		outArgs = append(outArgs, a)
	}
	// 若直接执行的是 .py/.js 等无 shebang 脚本，交给对应解释器，跨平台更稳。
	lower := strings.ToLower(filepath.Ext(resolved))
	if lower == ".py" {
		if py, lerr := exec.LookPath("python3"); lerr == nil {
			outArgs = append([]string{resolved}, outArgs...)
			resolved = py
		} else if py, lerr := exec.LookPath("python"); lerr == nil {
			outArgs = append([]string{resolved}, outArgs...)
			resolved = py
		}
	} else if lower == ".js" || lower == ".mjs" || lower == ".cjs" {
		if node, lerr := exec.LookPath("node"); lerr == nil {
			outArgs = append([]string{resolved}, outArgs...)
			resolved = node
		}
	}
	return resolved, outArgs, nil
}

// probeMCPLaunch 启动一个 stdio MCP 服务器并做 initialize + tools/list 探测。
// 不执行 tools/call，不修改网关配置；超时或输出非法 JSON 都按失败返回。
func probeMCPLaunch(parent context.Context, command string, args []string, workDir string, timeout time.Duration) ProbeResult {
	start := time.Now()
	res := ProbeResult{Tools: []ProbeTool{}, TestedAt: start.Format(time.RFC3339)}
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, command, args...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = platform.MinimalEnv("TARS_MCP_MODE=stdio")
	platform.ApplyHiddenWindow(cmd)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		res.Error = "创建 stdin 管道失败: " + err.Error()
		return res
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		res.Error = "创建 stdout 管道失败: " + err.Error()
		return res
	}
	var errBuf limitedBuffer
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		res.Error = "启动命令失败: " + err.Error()
		return res
	}
	defer func() {
		// 探测结束即回收子进程，避免 stdio 服务器等待 EOF 而拖住请求。
		_ = cmd.Process.Kill()
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	enc := json.NewEncoder(stdin)
	dec := json.NewDecoder(io.LimitReader(stdout, 4<<20))
	send := func(v interface{}) error { return enc.Encode(v) }
	readID := func(want int) (map[string]interface{}, error) {
		for i := 0; i < 16; i++ {
			var msg map[string]interface{}
			if err := dec.Decode(&msg); err != nil {
				return nil, err
			}
			id, hasID := msg["id"]
			if !hasID || id == nil {
				continue // notification
			}
			if f, ok := id.(float64); ok && int(f) != want {
				continue
			}
			if es, ok := msg["error"]; ok && es != nil {
				return msg, errors.New("JSON-RPC error: " + fmt.Sprint(es))
			}
			return msg, nil
		}
		return nil, errors.New("未收到 id=" + fmt.Sprint(want) + " 的响应")
	}
	initParams := map[string]interface{}{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]interface{}{},
		"clientInfo":      map[string]interface{}{"name": "tars-gateway-mcp-probe", "version": version},
	}
	if err := send(map[string]interface{}{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": initParams}); err != nil {
		res.Error = "发送 initialize 失败: " + err.Error()
		return res
	}
	initMsg, err := readID(1)
	if err != nil {
		res.Error = "initialize 失败: " + err.Error() + stderrSuffix(errBuf.String())
		return res
	}
	if result, ok := initMsg["result"].(map[string]interface{}); ok {
		if pv, ok := result["protocolVersion"].(string); ok {
			res.ProtocolVersion = pv
		}
		if si, ok := result["serverInfo"].(map[string]interface{}); ok {
			res.ServerInfo = map[string]interface{}{}
			for _, k := range []string{"name", "version", "title"} {
				if v, ok := si[k]; ok {
					res.ServerInfo[k] = v
				}
			}
		}
	}
	_ = send(map[string]interface{}{"jsonrpc": "2.0", "method": "notifications/initialized"})
	if err := send(map[string]interface{}{"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": map[string]interface{}{}}); err != nil {
		res.Error = "发送 tools/list 失败: " + err.Error()
		return res
	}
	listMsg, err := readID(2)
	if err != nil {
		res.Error = "tools/list 失败: " + err.Error() + stderrSuffix(errBuf.String())
		return res
	}
	if result, ok := listMsg["result"].(map[string]interface{}); ok {
		if arr, ok := result["tools"].([]interface{}); ok {
			for _, t := range arr {
				tm, ok := t.(map[string]interface{})
				if !ok {
					continue
				}
				name, _ := tm["name"].(string)
				if strings.TrimSpace(name) == "" {
					continue
				}
				desc, _ := tm["description"].(string)
				if len([]rune(desc)) > 160 {
					desc = string([]rune(desc)[:160]) + "…"
				}
				res.Tools = append(res.Tools, ProbeTool{Name: name, Description: desc})
			}
		}
	}
	res.ToolCount = len(res.Tools)
	// ping 可选：不支持也不算失败（协议里 ping 是可选工具）。
	_ = send(map[string]interface{}{"jsonrpc": "2.0", "id": 3, "method": "ping"})
	if _, perr := readID(3); perr == nil {
		res.PingOK = true
	}
	res.OK = true
	res.DurationMs = time.Since(start).Milliseconds()
	return res
}

type limitedBuffer struct {
	buf bytes.Buffer
	n   int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	const max = 2048
	if b.n < max {
		take := len(p)
		if b.n+take > max {
			take = max - b.n
		}
		b.buf.Write(p[:take])
		b.n += take
	}
	return len(p), nil
}

func (b *limitedBuffer) String() string { return b.buf.String() }

func stderrSuffix(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) > 300 {
		s = s[len(s)-300:]
	}
	if runtime.GOOS == "windows" {
		s = strings.ReplaceAll(s, "\r", " ")
	}
	return " | stderr: " + s
}
