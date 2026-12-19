// manager.go: subprocess lifecycle for MCP integrations.
package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/HP-jh/TarsSecureGuard/internal/platform"
	"github.com/HP-jh/TarsSecureGuard/internal/sandbox"
	"github.com/HP-jh/TarsSecureGuard/pkg/data"
	"github.com/HP-jh/TarsSecureGuard/pkg/install"
)

// mcpConfig persisted per integration.
type mcpConfig struct {
	Version string `json:"version"`
	Enabled bool   `json:"enabled"`
	APIKey  string `json:"apiKey,omitempty"`
	PID     int    `json:"pid"`
}

// Manager tracks running MCP subprocesses.
type Manager struct {
	mu    sync.RWMutex
	procs map[string]*mcpProc
	data  *data.Manager // from pkg/data
}

// NewManager creates a manager.
func NewManager(dataRoot string) *Manager {
	return &Manager{
		procs: make(map[string]*mcpProc),
		data:  data.New(dataRoot),
	}
}

// mcpProc wraps an os.Process with health/restart state.
type mcpProc struct {
	name       string
	cmd        *exec.Cmd
	enabled    bool
	restartCnt int
	lastStart  time.Time
	mu         sync.Mutex
	limits     sandbox.Handle // v5.0：Job Object / cgroup 约束句柄
	logFile    *os.File       // 子进程 stdout/stderr 落点；Stop 时关闭，避免重启泄漏 fd
}

// Running reports whether the process is alive.
func (p *mcpProc) Running() bool {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return false
	}
	return p.cmd.Process.Signal(syscall.Signal(0)) == nil
}

// PID returns the process ID.
func (p *mcpProc) PID() int {
	if p == nil || p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// Start spawns the subprocess for an integration.
func (m *Manager) Start(in *Integration, cfg mcpConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.procs[in.Name]; ok && p.Running() {
		return nil
	}
	bin := filepath.Join(install.New("").VersionDir(in.Name+"-"+cfg.Version), in.BinaryName)
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("binary not found: %s", bin)
	}
	logPath := filepath.Join(m.data.LogPath("mcp"), in.Name+".log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0755)
	logFile, _ := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	var childLog io.Writer = io.Discard
	if logFile != nil {
		childLog = logFile
	}

	ctx, cancel := context.WithCancel(context.Background())
	// v5.5.98：不再硬编码 --stdio。多数 Tars 仓库只认 TARS_MCP_MODE=stdio 环境变量，
	// 传未知 flag 会被 flag.Parse 直接拒绝退出；需要子命令/参数的服务在 Registry.StdioArgs 声明。
	cmd := exec.CommandContext(ctx, bin, in.StdioArgs...)
	// 只继承最小环境 + 协议标记。禁止 os.Environ()：网关进程里的
	// provider key / 管理密钥会被第三方 MCP 程序直接读走。
	cmd.Env = platform.MinimalEnv("TARS_MCP_MODE=stdio")
	// stdio 子进程必须有确定的 stdin/stdout：日志文件打不开时写 Discard，
	// 绝不能继承网关的终端，否则第三方输出会污染网关 stdout。
	cmd.Stdin = nil
	cmd.Stdout = childLog
	cmd.Stderr = childLog
	if err := cmd.Start(); err != nil {
		cancel()
		if logFile != nil {
			_ = logFile.Close()
		}
		return fmt.Errorf("start failed: %w", err)
	}
	p := &mcpProc{name: in.Name, cmd: cmd, enabled: true, lastStart: time.Now(), logFile: logFile}
	// v5.0：把 MCP 子进程放进资源边界（Windows Job Object / Linux cgroup v2）。
	// 失败不阻止启动，但把降级原因写进日志，避免"以为隔离了其实没有"。
	if res, h := sandbox.Constrain(cmd.Process.Pid, sandbox.Spec{
		CPUPercent: 50, MemoryMB: 512, ProcessLimit: 64, AllowNetwork: true,
	}); h != nil {
		p.limits = h
		if res.Degraded != "" {
			log.Printf("[mcp] %s 资源约束降级: %s", in.Name, res.Degraded)
		}
	}
	m.procs[in.Name] = p
	// Update config PID
	cfg.PID = cmd.Process.Pid
	_ = m.writeConfig(in.Name, cfg)
	// Watchdog
	go m.watchdog(ctx, cancel, p, in, cfg)
	return nil
}

// Stop terminates a subprocess gracefully then forcefully.
func (m *Manager) Stop(name string) error {
	m.mu.Lock()
	p, ok := m.procs[name]
	delete(m.procs, name)
	m.mu.Unlock()
	if !ok || p == nil || p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	if p.limits != nil {
		defer p.limits.Close()
	}
	if p.logFile != nil {
		defer p.logFile.Close()
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() {
		_ = p.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-done
		return nil
	}
}

// Get returns a process handle (read-only).
func (m *Manager) Get(name string) *mcpProc {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.procs[name]
}

// ScanOnBoot reads ~/.tars/data/config/mcp/*.json and starts enabled ones.
func (m *Manager) ScanOnBoot() error {
	dir := filepath.Join(m.data.Sub("config"), "mcp")
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		cfg := m.readConfig(name)
		if !cfg.Enabled {
			continue
		}
		in, _ := Find(name)
		if in == nil {
			continue
		}
		if err := m.Start(in, cfg); err != nil {
			// Log but don't fail boot
			fmt.Fprintf(os.Stderr, "[MCP] failed to start %s: %v\n", name, err)
		}
	}
	return nil
}

// HealthCheckAll pings each running process.
func (m *Manager) HealthCheckAll() map[string]bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]bool)
	for name, p := range m.procs {
		out[name] = p.Running()
	}
	return out
}

func (m *Manager) watchdog(ctx context.Context, cancel context.CancelFunc, p *mcpProc, in *Integration, cfg mcpConfig) {
	defer cancel()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !p.Running() {
				p.mu.Lock()
				// Rate limit restarts: max 3/hour
				if p.restartCnt >= 3 && time.Since(p.lastStart) < time.Hour {
					p.mu.Unlock()
					continue
				}
				p.restartCnt++
				p.lastStart = time.Now()
				p.mu.Unlock()
				_ = m.Stop(in.Name)
				_ = m.Start(in, cfg)
			}
			// 进程存活就是当前唯一可靠的健康信号。不要 ping 127.0.0.1:0：
			// 端口 0 不是真实监听端口，只会每 30 秒制造一次必败请求。

		}
	}
}

func (m *Manager) readConfig(name string) mcpConfig {
	path := filepath.Join(m.data.Sub("config"), "mcp", name+".json")
	var cfg mcpConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(b, &cfg)
	return cfg
}

func (m *Manager) writeConfig(name string, cfg mcpConfig) error {
	dir := filepath.Join(m.data.Sub("config"), "mcp")
	_ = os.MkdirAll(dir, 0755)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	path := filepath.Join(dir, name+".json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	// 配置里可能有 apiKey；文件已存在时 WriteFile 不会改权限，显式收紧。
	return os.Chmod(path, 0o600)
}
