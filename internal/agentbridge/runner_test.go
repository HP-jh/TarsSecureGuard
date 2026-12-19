package agentbridge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCatalogLicensesHonest(t *testing.T) {
	want := map[string]string{
		"codex": "Apache-2.0", "opencode": "MIT", "metagpt": "MIT", "crewai": "MIT",
		"sweagent": "MIT", "openclaw": "MIT", "agentframework": "MIT", "aider": "Apache-2.0",
	}
	for id, lic := range want {
		spec, ok := SpecByID(id)
		if !ok {
			t.Fatalf("目录缺少 %s", id)
		}
		if spec.License != lic {
			t.Errorf("%s 许可证应为 %s，实际 %s", id, lic, spec.License)
		}
	}
	if len(CatalogCopy()) != len(Catalog) {
		t.Fatal("目录副本长度不一致")
	}
}

func TestParseCodexJsonl(t *testing.T) {
	raw := strings.Join([]string{
		`{"type":"thread.started","thread_id":"t1"}`,
		`{"type":"turn.started"}`,
		`{"type":"item.completed","item":{"type":"reasoning","text":"内部思考"}}`,
		`{"type":"item.completed","item":{"type":"agent_message","text":"第一段结论"}}`,
		`{"type":"item.completed","item":{"type":"agent_message","text":"第二段补充"}}`,
		`{"type":"turn.completed","usage":{"input_tokens":10}}`,
	}, "\n")
	text, events := ParseHeadlessOutput("codex", raw)
	if !strings.Contains(text, "第一段结论") || !strings.Contains(text, "第二段补充") {
		t.Fatalf("codex 文本提取失败: %q", text)
	}
	if strings.Contains(text, "内部思考") {
		t.Fatalf("不应把 reasoning 当最终答复: %q", text)
	}
	if len(events) == 0 {
		t.Fatal("应保留事件摘要")
	}
}

func TestParseOpenCodeAndPlainFallback(t *testing.T) {
	raw := `{"type":"step_start"}` + "\n" +
		`{"type":"text","part":{"type":"text","text":"OpenCode 回答"}}` + "\n"
	text, _ := ParseHeadlessOutput("opencode", raw)
	if text != "OpenCode 回答" {
		t.Fatalf("opencode 解析异常: %q", text)
	}
	plain, _ := ParseHeadlessOutput("codex", "普通文本输出")
	if plain != "普通文本输出" {
		t.Fatalf("非 JSON 回退异常: %q", plain)
	}
	unknown, _ := ParseHeadlessOutput("opencode", `{"type":"mystery","payload":"x"}`)
	if unknown == "" {
		t.Fatal("未知 JSONL 不应吞掉原始输出")
	}
}

func writeFakeRuntime(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "fake-runtime")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestBridgeRunCodexSandboxAndWorkspaceCopy(t *testing.T) {
	script := writeFakeRuntime(t, `cat >/dev/null
if [ -f note.txt ]; then echo "read-note"; fi
echo '{"type":"item.completed","item":{"type":"agent_message","text":"完成"}}'`)
	mgr := NewManager(Config{RuntimePaths: map[string]string{"codex": script}, TimeoutSeconds: 10})
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := mgr.Run(t.Context(), RunRequest{
		Runtime: "codex", Prompt: "读一下", Mode: "workspace", Workdir: src,
	}, true)
	if err != nil {
		t.Fatalf("Run 返回错误: %v", err)
	}
	if res.Status != "completed" || res.Output != "完成" {
		t.Fatalf("执行结果异常: %+v", res)
	}
	if !res.WorkspaceCopy {
		t.Fatal("宿主工作区应复制进临时沙箱")
	}
	if _, err := os.Stat(filepath.Join(src, "note.txt")); err != nil {
		t.Fatal("原工作区不应被破坏")
	}
	if _, err := os.Stat(src + "/out.txt"); err == nil {
		t.Fatal("写操作不应落到宿主目录")
	}
}

func TestBridgeWorkspaceGuards(t *testing.T) {
	script := writeFakeRuntime(t, `cat >/dev/null; echo '{"type":"item.completed","item":{"type":"agent_message","text":"ok"}}'`)
	mgr := NewManager(Config{RuntimePaths: map[string]string{"codex": script, "opencode": script}})
	if _, err := mgr.Run(t.Context(), RunRequest{Runtime: "codex", Prompt: "x", Mode: "workspace"}, false); !errors.Is(err, ErrWorkspaceDenied) {
		t.Fatalf("非管理员写模式应拒绝: %v", err)
	}
	if _, err := mgr.Run(t.Context(), RunRequest{Runtime: "opencode", Prompt: "x", Mode: "workspace"}, true); !errors.Is(err, ErrUnsupportedWrite) {
		t.Fatalf("不支持写模式的运行时应拒绝: %v", err)
	}
	if _, err := mgr.Run(t.Context(), RunRequest{Runtime: "sweagent", Prompt: "x"}, true); !errors.Is(err, ErrNotRunnable) {
		t.Fatalf("配置级接入不应被直接拉起: %v", err)
	}
	if _, err := mgr.Run(t.Context(), RunRequest{Runtime: "nope", Prompt: "x"}, true); !errors.Is(err, ErrUnknownRuntime) {
		t.Fatalf("未知运行时错误异常: %v", err)
	}
	if _, err := mgr.Run(t.Context(), RunRequest{Runtime: "codex", Prompt: "   "}, true); !errors.Is(err, ErrPromptInvalid) {
		t.Fatalf("空 prompt 应拒绝: %v", err)
	}
}

func TestBridgeContextCancelKillsChild(t *testing.T) {
	script := writeFakeRuntime(t, `cat >/dev/null; sleep 10`)
	mgr := NewManager(Config{RuntimePaths: map[string]string{"codex": script}, TimeoutSeconds: 30})
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, err := mgr.Run(ctx, RunRequest{Runtime: "codex", Prompt: "慢任务"}, true)
	if err != nil {
		t.Fatalf("Run 不应返回顶层错误: %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatalf("取消后未及时清理进程: %s", time.Since(start))
	}
	if res.Status == "completed" {
		t.Fatalf("被取消的任务不应标记 completed: %+v", res)
	}
	if !strings.Contains(res.Error, "取消") {
		t.Fatalf("应说明被取消: %+v", res)
	}
}

func TestBridgeTeamChainsContext(t *testing.T) {
	script := writeFakeRuntime(t, `cat`)
	mgr := NewManager(Config{RuntimePaths: map[string]string{"codex": script}, TimeoutSeconds: 10})
	res, err := mgr.RunTeam(t.Context(), TeamRequest{
		Prompt: "统一任务",
		Members: []TeamMember{
			{Runtime: "codex", Role: "规划"},
			{Runtime: "codex", Role: "复核"},
		},
	}, false)
	if err != nil {
		t.Fatalf("RunTeam 出错: %v", err)
	}
	if res.Status != "completed" || len(res.Steps) != 2 {
		t.Fatalf("团队结果异常: %+v", res)
	}
	if !strings.Contains(res.Steps[1].Output, "规划") || !strings.Contains(res.Steps[1].Output, "上一步") {
		t.Fatalf("第二步未拿到上一步上下文: %q", res.Steps[1].Output)
	}
	if res.Output != res.Steps[1].Output {
		t.Fatalf("最终输出应为最后一步: %q", res.Output)
	}
}

func TestSnapshotAndCrewAIProbe(t *testing.T) {
	script := writeFakeRuntime(t, `exit 0`)
	mgr := NewManager(Config{RuntimePaths: map[string]string{"codex": script}})
	mgr.SetProbe(
		func(name string) (string, error) {
			if name == "python3" {
				return script, nil
			}
			return "", errors.New("not found")
		},
		func(ctx context.Context, name string, args ...string) bool {
			return len(args) >= 2 && args[0] == "-c" && args[1] == "import crewai"
		},
	)
	var found bool
	for _, st := range mgr.Snapshot() {
		if st.ID == "crewai" {
			found = true
			if !st.Installed || st.Path != script {
				t.Fatalf("crewai 探测异常: %+v", st)
			}
		}
		if st.ID == "codex" && (!st.Installed || st.Path != script) {
			t.Fatalf("codex 覆盖路径未生效: %+v", st)
		}
		if st.ID == "sweagent" && st.Installed {
			t.Fatalf("未安装的 sweagent 不应显示 installed: %+v", st)
		}
	}
	if !found {
		t.Fatal("目录缺少 crewai")
	}
	caps := mgr.AvailableMeshCaps()
	joined := strings.Join(caps, ",")
	if !strings.Contains(joined, "agentbridge:codex") || !strings.Contains(joined, "agentbridge:crewai") || !strings.Contains(joined, "multi-agent") {
		t.Fatalf("能力卡标签异常: %v", caps)
	}
}

func TestCopyWorkspaceRejectsOversizeAndSkipsGit(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, ".git", "config"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "work")
	snap, err := copyWorkspace(src, dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap[".git/config"]; ok {
		t.Fatal(".git 不应复制进沙箱")
	}
	if _, ok := snap["a.txt"]; !ok {
		t.Fatal("普通文件应复制")
	}
}
