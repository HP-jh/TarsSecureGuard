package sandbox

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestConstrainChild(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows Job Object 需要真实子进程句柄，集成环境不在本机跑")
	}
	if _, err := os.Stat("/sys/fs/cgroup/cgroup.controllers"); err != nil {
		t.Skip("无 cgroup v2，跳过")
	}
	cmd := exec.Command("sleep", "5")
	if err := cmd.Start(); err != nil {
		t.Skipf("无法启动 sleep: %v", err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	res, h := Constrain(cmd.Process.Pid, Spec{MemoryMB: 64, CPUPercent: 30, ProcessLimit: 16})
	defer h.Close()
	if res.PID != cmd.Process.Pid {
		t.Fatalf("pid mismatch: %d", res.PID)
	}
	if len(res.Applied) == 0 {
		// 容器内 cgroup 多为只读，允许降级，但必须给出原因
		if res.Degraded == "" {
			t.Fatal("既未生效也未说明原因")
		}
		t.Skipf("cgroup 只读，降级原因: %s", res.Degraded)
	}
	if h.Degraded() != "" && !strings.Contains(h.Degraded(), "部分") {
		t.Logf("部分降级: %s", h.Degraded())
	}
}

func TestConstrainInvalidPID(t *testing.T) {
	res, h := Constrain(0, Spec{MemoryMB: 64})
	if res.Degraded == "" {
		t.Fatal("无效 pid 必须给出降级原因")
	}
	if err := h.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestSpecString(t *testing.T) {
	s := Spec{CPUPercent: 50, MemoryMB: 128, ProcessLimit: 8}
	if got := s.String(); !strings.Contains(got, "cpu=50%") || !strings.Contains(got, "mem=128MB") {
		t.Fatalf("unexpected: %s", got)
	}
	_ = time.Second
}
