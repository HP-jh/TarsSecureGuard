package agentbridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"github.com/HP-jh/TarsSecureGuard/internal/sandbox"
)

// 桥接层错误（HTTP 处理器据此映射状态码）。
var (
	ErrUnknownRuntime      = errors.New("agentbridge: 未知运行时")
	ErrNotRunnable         = errors.New("agentbridge: 该运行时只支持配置级/目录接入，不能直接拉起")
	ErrBusy                = errors.New("agentbridge: 并发槽已满")
	ErrWorkspaceDenied     = errors.New("agentbridge: 只有管理员可以使用宿主工作区或写模式")
	ErrUnsupportedWrite    = errors.New("agentbridge: 该运行时不支持写模式")
	ErrPromptInvalid       = errors.New("agentbridge: prompt 为空或过长")
	ErrRuntimeNotInstalled = errors.New("agentbridge: 未在本机检测到该运行时")
	ErrModeInvalid         = errors.New("agentbridge: mode 只能是 readonly 或 workspace")
	ErrWorkspaceTooLarge   = errors.New("agentbridge: 工作区超过沙箱上限")
)

const (
	defaultTimeoutSeconds = 120
	maxTimeoutSeconds     = 600
	minTimeoutSeconds     = 5
	defaultMaxConcurrent  = 2
	maxConcurrentLimit    = 8
	maxPromptRunes        = 16000
	maxOutputBytes        = 2 << 20
	maxStderrBytes        = 256 << 10
	maxResultRunes        = 24000
	workspaceMaxFiles     = 800
	workspaceMaxBytes     = 32 << 20
)

// Config 是桥接层的可持久化配置（不含密钥；allowEnv 只放行变量名）。
type Config struct {
	RuntimePaths   map[string]string `json:"runtimePaths,omitempty"`
	TimeoutSeconds int               `json:"timeoutSeconds,omitempty"`
	MaxConcurrent  int               `json:"maxConcurrent,omitempty"`
	AllowEnv       []string          `json:"allowEnv,omitempty"`
}

// RuntimeStatus 目录 + 本机探测结果。
type RuntimeStatus struct {
	RuntimeSpec
	Installed bool   `json:"installed"`
	Path      string `json:"path,omitempty"`
	Note      string `json:"note,omitempty"`
}

// Event 是解析后的无头事件摘要（codex/opencode JSONL）。
type Event struct {
	Type string `json:"type"`
	Text string `json:"text,omitempty"`
}

// RunRequest 一次桥接执行请求。
type RunRequest struct {
	Runtime string `json:"runtime"`
	Prompt  string `json:"prompt"`
	Mode    string `json:"mode,omitempty"`    // readonly（默认）| workspace
	Workdir string `json:"workdir,omitempty"` // 仅管理员；会被复制进临时沙箱
	Timeout int    `json:"timeoutSeconds,omitempty"`
	Role    string `json:"-"`
}

// RunResult 执行结果（不含路径敏感的临时目录，只有相对变更列表）。
type RunResult struct {
	ID            string   `json:"id"`
	Runtime       string   `json:"runtime"`
	Status        string   `json:"status"` // completed | failed | timeout
	Output        string   `json:"output"`
	Events        []Event  `json:"events,omitempty"`
	ExitCode      int      `json:"exitCode"`
	TimedOut      bool     `json:"timedOut,omitempty"`
	Error         string   `json:"error,omitempty"`
	DurationMs    int64    `json:"durationMs"`
	Sandbox       []string `json:"sandbox,omitempty"`
	Degraded      string   `json:"degraded,omitempty"`
	FilesChanged  []string `json:"filesChanged,omitempty"`
	Truncated     bool     `json:"truncated,omitempty"`
	WorkspaceCopy bool     `json:"workspaceCopy,omitempty"`
}

// TeamMember 多智能体接力中的一员。
type TeamMember struct {
	Runtime string `json:"runtime"`
	Role    string `json:"role,omitempty"`
}

// TeamRequest 让 1-4 个运行时按“规划 → 执行 → 复核”顺序协作。
type TeamRequest struct {
	Prompt  string       `json:"prompt"`
	Members []TeamMember `json:"members"`
	Mode    string       `json:"mode,omitempty"`
	Workdir string       `json:"workdir,omitempty"`
	Timeout int          `json:"timeoutSeconds,omitempty"`
}

// TeamStep 单个成员接力步骤。
type TeamStep struct {
	Runtime  string `json:"runtime"`
	Role     string `json:"role"`
	Status   string `json:"status"`
	Output   string `json:"output,omitempty"`
	Error    string `json:"error,omitempty"`
	Duration int64  `json:"durationMs"`
}

// TeamResult 多智能体协作结果。
type TeamResult struct {
	ID         string     `json:"id"`
	Status     string     `json:"status"`
	Output     string     `json:"output"`
	Steps      []TeamStep `json:"steps"`
	DurationMs int64      `json:"durationMs"`
	Sandboxed  bool       `json:"sandboxed"`
}

// Manager 管理配置、探测缓存、并发槽与执行。
type Manager struct {
	mu      sync.Mutex
	cfg     Config
	active  int
	cache   []RuntimeStatus
	cacheAt time.Time
	lookup  func(string) (string, error)
	probe   func(ctx context.Context, name string, args ...string) bool
}

// NewManager 创建带默认配置的管理器。
func NewManager(cfg Config) *Manager {
	return &Manager{cfg: normalizeConfig(cfg)}
}

func normalizeConfig(cfg Config) Config {
	if cfg.TimeoutSeconds <= 0 {
		cfg.TimeoutSeconds = defaultTimeoutSeconds
	}
	if cfg.TimeoutSeconds < minTimeoutSeconds {
		cfg.TimeoutSeconds = minTimeoutSeconds
	}
	if cfg.TimeoutSeconds > maxTimeoutSeconds {
		cfg.TimeoutSeconds = maxTimeoutSeconds
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = defaultMaxConcurrent
	}
	if cfg.MaxConcurrent > maxConcurrentLimit {
		cfg.MaxConcurrent = maxConcurrentLimit
	}
	paths := map[string]string{}
	for k, v := range cfg.RuntimePaths {
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if k != "" && v != "" {
			paths[k] = v
		}
	}
	cfg.RuntimePaths = paths
	seen := map[string]bool{}
	var env []string
	for _, name := range cfg.AllowEnv {
		name = strings.TrimSpace(name)
		if !validEnvName(name) || seen[name] {
			continue
		}
		seen[name] = true
		env = append(env, name)
	}
	cfg.AllowEnv = env
	return cfg
}

func validEnvName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if i == 0 && !(c >= 'A' && c <= 'Z') {
			return false
		}
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// Configure 更新配置并使探测缓存失效。
func (m *Manager) Configure(cfg Config) {
	m.mu.Lock()
	m.cfg = normalizeConfig(cfg)
	m.cache = nil
	m.cacheAt = time.Time{}
	m.mu.Unlock()
}

// Config 返回配置副本。
func (m *Manager) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	cfg := m.cfg
	cfg.RuntimePaths = map[string]string{}
	for k, v := range m.cfg.RuntimePaths {
		cfg.RuntimePaths[k] = v
	}
	cfg.AllowEnv = append([]string(nil), m.cfg.AllowEnv...)
	return cfg
}

// SetProbe 仅供测试注入。
func (m *Manager) SetProbe(lookup func(string) (string, error), probe func(ctx context.Context, name string, args ...string) bool) {
	m.mu.Lock()
	m.lookup = lookup
	m.probe = probe
	m.cache = nil
	m.cacheAt = time.Time{}
	m.mu.Unlock()
}

// DefaultProbe 执行只读探测命令（python -c import），带超时且不继承密钥环境。
func DefaultProbe(ctx context.Context, name string, args ...string) bool {
	runCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, name, args...)
	cmd.Env = platform.MinimalEnv()
	cmd.Stdin = nil
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	platform.ApplyHiddenWindow(cmd)
	return cmd.Run() == nil
}

func (m *Manager) resolvePath(spec RuntimeSpec, cfg Config) (string, string) {
	if p := cfg.RuntimePaths[spec.ID]; p != "" {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, ""
		}
	}
	m.mu.Lock()
	lookup := m.lookup
	m.mu.Unlock()
	if lookup == nil {
		lookup = exec.LookPath
	}
	var firstPath string
	for _, name := range binaryCandidates(spec.ID) {
		p, err := lookup(name)
		if err != nil || p == "" {
			continue
		}
		if firstPath == "" {
			firstPath = p
		}
		if spec.ID == "crewai" {
			if !m.probeWithTimeout(p, "-c", "import crewai") {
				return "", "检测到 " + filepath.Base(p) + "，但未安装 crewai Python 包"
			}
		}
		return p, ""
	}
	if spec.ID == "crewai" {
		return "", "未检测到 python3/python 或 crewai 包"
	}
	if spec.ID == "agentframework" {
		for _, name := range []string{"python3", "python"} {
			p, err := lookup(name)
			if err != nil || p == "" {
				continue
			}
			if m.probeWithTimeout(p, "-c", "import agent_framework") {
				return p, ""
			}
			firstPath = p
		}
		if firstPath != "" {
			return "", "检测到 Python，但未安装 agent_framework 包"
		}
		return "", "未检测到 python3/python 或 agent_framework 包"
	}
	if !spec.Runnable {
		if firstPath == "" {
			for _, name := range binaryCandidates(spec.ID) {
				if p, err := lookup(name); err == nil && p != "" {
					firstPath = p
					break
				}
			}
		}
		if firstPath != "" {
			return firstPath, ""
		}
		return "", "未检测到可执行文件（" + spec.Integration + " 形态，可用 Extender/插件契约接入）"
	}
	return "", "PATH 中未找到 " + strings.Join(binaryCandidates(spec.ID), " / ")
}

func (m *Manager) probeFn() func(ctx context.Context, name string, args ...string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.probe != nil {
		return m.probe
	}
	return DefaultProbe
}

// probeWithTimeout 给探测命令独立限时；探测不跟随单个 HTTP 请求取消，但不会无限阻塞。
func (m *Manager) probeWithTimeout(name string, args ...string) bool {
	ctx, cancel := context.WithTimeout(context.TODO(), 5*time.Second)
	defer cancel()
	return m.probeFn()(ctx, name, args...)
}

// Snapshot 返回目录 + 本机探测状态（15 秒缓存）。
func (m *Manager) Snapshot() []RuntimeStatus {
	m.mu.Lock()
	if m.cache != nil && time.Since(m.cacheAt) < 15*time.Second {
		out := append([]RuntimeStatus(nil), m.cache...)
		m.mu.Unlock()
		return out
	}
	cfg := m.cfg
	m.mu.Unlock()
	out := make([]RuntimeStatus, 0, len(Catalog))
	for _, spec := range Catalog {
		p, note := m.resolvePath(spec, cfg)
		st := RuntimeStatus{RuntimeSpec: spec, Installed: p != "", Path: p, Note: note}
		if st.Installed && st.Note == "" {
			if spec.Runnable {
				st.Note = "网关已就绪：沙箱拉起 + 进程树回收 + 审计"
			} else if spec.ID == "agentframework" {
				st.Note = "检测到 Python 与 agent_framework 包，可经 Sidecar 插件接入"
			} else {
				st.Note = "检测到本机入口，当前按配置级接入"
			}
		}
		out = append(out, st)
	}
	m.mu.Lock()
	m.cache = append([]RuntimeStatus(nil), out...)
	m.cacheAt = time.Now()
	m.mu.Unlock()
	return out
}

// StatusByID 返回单个运行时探测状态。
func (m *Manager) StatusByID(id string) (RuntimeStatus, bool) {
	for _, st := range m.Snapshot() {
		if st.ID == id {
			return st, true
		}
	}
	return RuntimeStatus{}, false
}

// AvailableMeshCaps 返回可用于 mesh 能力卡的桥接能力标签。
func (m *Manager) AvailableMeshCaps() []string {
	set := map[string]bool{}
	for _, st := range m.Snapshot() {
		if st.Runnable && st.Installed {
			set["agentbridge:"+st.ID] = true
			if st.MeshCap == "multi-agent" {
				set["multi-agent"] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func newRunID() string {
	return fmt.Sprintf("abr-%d", time.Now().UnixNano())
}

func truncateRunes(s string, max int) (string, bool) {
	if utf8.RuneCountInString(s) <= max {
		return s, false
	}
	r := []rune(s)
	return string(r[:max]) + "\n…[已截断]", true
}

// Run 在临时沙箱里执行一个外部/内嵌智能体运行时。
func (m *Manager) Run(ctx context.Context, req RunRequest, allowPrivileged bool) (*RunResult, error) {
	spec, ok := SpecByID(strings.TrimSpace(req.Runtime))
	if !ok {
		return nil, ErrUnknownRuntime
	}
	if !spec.Runnable {
		return nil, ErrNotRunnable
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "readonly"
	}
	if mode != "readonly" && mode != "workspace" {
		return nil, ErrModeInvalid
	}
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" || utf8.RuneCountInString(prompt) > maxPromptRunes {
		return nil, ErrPromptInvalid
	}
	if (mode == "workspace" || strings.TrimSpace(req.Workdir) != "") && !allowPrivileged {
		return nil, ErrWorkspaceDenied
	}
	if mode == "workspace" && !spec.WriteMode {
		return nil, ErrUnsupportedWrite
	}

	cfg := m.Config()
	exe, note := m.resolvePath(spec, cfg)
	if exe == "" {
		if note != "" {
			return nil, fmt.Errorf("%w：%s", ErrRuntimeNotInstalled, note)
		}
		return nil, ErrRuntimeNotInstalled
	}

	m.mu.Lock()
	if m.active >= cfg.MaxConcurrent {
		m.mu.Unlock()
		return nil, ErrBusy
	}
	m.active++
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.active--
		m.mu.Unlock()
	}()

	started := time.Now()
	res := &RunResult{ID: newRunID(), Runtime: spec.ID, Status: "failed", ExitCode: -1}
	root, err := os.MkdirTemp("", "tsg-agentbridge-"+spec.ID+"-")
	if err != nil {
		res.Error = "无法创建临时沙箱目录: " + err.Error()
		res.DurationMs = time.Since(started).Milliseconds()
		return res, nil
	}
	defer os.RemoveAll(root)

	workDir := root
	var before map[string]string
	if strings.TrimSpace(req.Workdir) != "" {
		workDir = filepath.Join(root, "work")
		before, err = copyWorkspace(strings.TrimSpace(req.Workdir), workDir)
		if err != nil {
			res.Error = "工作区复制到沙箱失败: " + err.Error()
			res.DurationMs = time.Since(started).Milliseconds()
			return res, nil
		}
		res.WorkspaceCopy = true
	}

	plan, err := m.buildPlan(spec, exe, prompt, mode, workDir, root, cfg)
	if err != nil {
		res.Error = err.Error()
		res.DurationMs = time.Since(started).Milliseconds()
		return res, nil
	}

	timeoutSec := cfg.TimeoutSeconds
	if req.Timeout > 0 {
		timeoutSec = req.Timeout
		if timeoutSec < minTimeoutSeconds {
			timeoutSec = minTimeoutSeconds
		}
		if timeoutSec > maxTimeoutSeconds {
			timeoutSec = maxTimeoutSeconds
		}
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.Command(plan.exe, plan.args...)
	cmd.Dir = workDir
	cmd.Env = plan.env
	if plan.stdin != "" {
		cmd.Stdin = strings.NewReader(plan.stdin)
	}
	outBuf := &limitedBuf{max: maxOutputBytes}
	errBuf := &limitedBuf{max: maxStderrBytes}
	cmd.Stdout = outBuf
	cmd.Stderr = errBuf
	prepareCmd(cmd)
	startErr := cmd.Start()
	if startErr != nil {
		res.Error = "启动失败: " + startErr.Error()
		res.DurationMs = time.Since(started).Milliseconds()
		return res, nil
	}
	killTree := attachKillTree(cmd)
	if sbRes, handle := sandbox.Constrain(cmd.Process.Pid, sandbox.Spec{
		CPUPercent: 80, MemoryMB: 768, ProcessLimit: 96, AllowNetwork: true,
	}); handle != nil {
		defer handle.Close()
		res.Sandbox = append([]string(nil), sbRes.Applied...)
		res.Degraded = sbRes.Degraded
	}

	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
	case <-runCtx.Done():
		killTree()
		waitErr = <-done
		if ctx.Err() != nil {
			// 调用方主动取消/父 context 到期：不是运行时自身超时，不冒报 30s 预算。
			res.Error = "执行被取消"
		} else if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			timedOut = true
		}
		if ctx.Err() == nil && !timedOut {
			res.Error = "执行被取消"
		}
	}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	stdout := outBuf.String()
	stderr := strings.TrimSpace(errBuf.String())
	text, events := parseOutput(spec.ID, stdout)
	text, trunc := truncateRunes(strings.TrimSpace(text), maxResultRunes)
	res.Output = text
	res.Events = events
	res.Truncated = outBuf.overflow || trunc
	res.DurationMs = time.Since(started).Milliseconds()
	res.TimedOut = timedOut

	if timedOut {
		res.Status = "timeout"
		res.Error = fmt.Sprintf("执行超时（%ds），进程树已清理", timeoutSec)
	} else if waitErr != nil {
		res.Status = "failed"
		if res.Error == "" {
			res.Error = "运行时退出码 " + fmt.Sprint(res.ExitCode)
		}
		if res.Output == "" && stderr != "" {
			msg, _ := truncateRunes(stderr, 1200)
			res.Error += "：" + msg
		}
	} else {
		res.Status = "completed"
	}

	if before != nil {
		if after, err := snapshotWorkspace(workDir); err == nil {
			res.FilesChanged = diffSnapshots(before, after)
		}
	}
	return res, nil
}

type runPlan struct {
	exe   string
	args  []string
	stdin string
	env   []string
}

func safePromptArg(prompt string) string {
	if strings.HasPrefix(prompt, "-") {
		return " " + prompt
	}
	return prompt
}

func (m *Manager) buildPlan(spec RuntimeSpec, exe, prompt, mode, workDir, root string, cfg Config) (runPlan, error) {
	extraEnv := []string{"TSG_AGENT_BRIDGE=1", "NO_COLOR=1", "TERM=dumb", "PYTHONIOENCODING=utf-8"}
	for _, name := range cfg.AllowEnv {
		if v, ok := os.LookupEnv(name); ok && v != "" {
			extraEnv = append(extraEnv, name+"="+v)
		}
	}
	env := platform.MinimalEnv(extraEnv...)
	switch spec.ID {
	case "codex":
		sb := "read-only"
		if mode == "workspace" {
			sb = "workspace-write"
		}
		return runPlan{
			exe: exe,
			args: []string{
				"exec", "--json", "--ephemeral", "--skip-git-repo-check",
				"--sandbox", sb, "--cd", workDir, "-",
			},
			stdin: prompt,
			env:   env,
		}, nil
	case "opencode":
		return runPlan{
			exe:  exe,
			args: []string{"run", "--format", "json", safePromptArg(prompt)},
			env:  env,
		}, nil
	case "metagpt":
		args := []string{"--no-code-review", "--n-round", "2"}
		if mode == "readonly" {
			args = append(args, "--no-implement")
		}
		args = append(args, safePromptArg(prompt))
		return runPlan{exe: exe, args: args, env: env}, nil
	case "crewai":
		scriptPath := filepath.Join(root, "crewai_runner.py")
		promptPath := filepath.Join(root, "prompt.txt")
		if err := os.WriteFile(scriptPath, []byte(crewAIRunnerScript), 0o600); err != nil {
			return runPlan{}, err
		}
		if err := os.WriteFile(promptPath, []byte(prompt), 0o600); err != nil {
			return runPlan{}, err
		}
		return runPlan{exe: exe, args: []string{scriptPath, promptPath}, env: env}, nil
	default:
		return runPlan{}, ErrNotRunnable
	}
}

// RunTeam 让多个运行时顺序接力：前一步输出作为后一步上下文，全部在独立沙箱执行。
func (m *Manager) RunTeam(ctx context.Context, req TeamRequest, allowPrivileged bool) (*TeamResult, error) {
	prompt := strings.TrimSpace(req.Prompt)
	if prompt == "" || utf8.RuneCountInString(prompt) > maxPromptRunes {
		return nil, ErrPromptInvalid
	}
	members := req.Members
	if len(members) == 0 {
		for _, st := range m.Snapshot() {
			if st.Runnable && st.Installed {
				members = append(members, TeamMember{Runtime: st.ID, Role: "执行"})
				if len(members) >= 2 {
					break
				}
			}
		}
	}
	if len(members) == 0 {
		return nil, ErrRuntimeNotInstalled
	}
	if len(members) > 4 {
		members = members[:4]
	}
	started := time.Now()
	out := &TeamResult{ID: newRunID(), Status: "completed", Sandboxed: true}
	contextText := ""
	defaultRoles := []string{"规划", "执行", "复核", "总结"}
	for i, member := range members {
		role := strings.TrimSpace(member.Role)
		if role == "" {
			role = defaultRoles[i]
		}
		stepPrompt := "你是多智能体协作链路的「" + role + "」角色。\n原始任务：\n" + prompt
		if contextText != "" {
			stepPrompt += "\n\n上一步（" + members[i-1].Runtime + "）输出：\n" + contextText
		}
		if i < len(members)-1 {
			stepPrompt += "\n\n请给出可供下一步使用的结果，结论先行、不要空话。"
		} else {
			stepPrompt += "\n\n请整合全部上下文，输出最终交付。"
		}
		res, err := m.Run(ctx, RunRequest{
			Runtime: member.Runtime, Prompt: stepPrompt, Mode: req.Mode,
			Workdir: req.Workdir, Timeout: req.Timeout,
		}, allowPrivileged)
		step := TeamStep{Runtime: member.Runtime, Role: role}
		if err != nil {
			step.Status = "failed"
			step.Error = err.Error()
			out.Status = "failed"
			out.Steps = append(out.Steps, step)
			out.Output = describeTeamFailure(out.Steps)
			out.DurationMs = time.Since(started).Milliseconds()
			return out, nil
		}
		step.Status = res.Status
		step.Output = res.Output
		step.Error = res.Error
		step.Duration = res.DurationMs
		out.Steps = append(out.Steps, step)
		if res.Status != "completed" {
			out.Status = "failed"
			out.Output = describeTeamFailure(out.Steps)
			out.DurationMs = time.Since(started).Milliseconds()
			return out, nil
		}
		contextText = res.Output
	}
	out.Output = contextText
	out.DurationMs = time.Since(started).Milliseconds()
	return out, nil
}

func describeTeamFailure(steps []TeamStep) string {
	for i := len(steps) - 1; i >= 0; i-- {
		if steps[i].Status != "completed" {
			msg := steps[i].Error
			if msg == "" {
				msg = "状态 " + steps[i].Status
			}
			return "协作链路在「" + steps[i].Runtime + "/" + steps[i].Role + "」中断：" + msg
		}
	}
	return "协作链路失败"
}
