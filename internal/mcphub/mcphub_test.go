package mcphub

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	must := func(rel, body string) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	must(".mcp.json", `{
  "mcpServers": {
    "demo": {"command": "python3", "args": ["server.py"], "env": {"DEMO_TOKEN": "x"}},
    "badshell": {"command": "bash", "args": ["-c", "echo hi"]},
    "remote": {"url": "https://example.com/mcp", "type": "http"}
  }
}`)
	must("server.py", "print('hello')\n")
	must("README.md", "# Demo\nThis is an MCP server using the Model Context Protocol.\n")
	must("LICENSE", "MIT License\n")
	must(".git/config", "[core]\n")
	must("node_modules/pkg/index.js", "x")
	if err := os.Symlink(filepath.Join(dir, "server.py"), filepath.Join(dir, "link.py")); err != nil {
		// Windows 无权限创建符号链接时跳过符号链接断言
		t.Logf("symlink skipped: %v", err)
	}
	return dir
}

func TestScanDiscoversAndReviews(t *testing.T) {
	root := writeTestRepo(t)
	res, err := Scan(root, root)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if !res.SelfCheck.OK {
		t.Fatalf("selfCheck should pass: %+v", res.SelfCheck)
	}
	if !strings.Contains(res.SelfCheck.License, "MIT") {
		t.Fatalf("license not detected: %q", res.SelfCheck.License)
	}
	byName := map[string]Candidate{}
	for _, c := range res.Candidates {
		byName[c.Name] = c
	}
	demo, ok := byName["demo"]
	if !ok || !demo.Executable || demo.Transport != "stdio" || demo.ID == "" {
		t.Fatalf("demo candidate wrong: %+v", demo)
	}
	if len(demo.EnvKeys) != 1 || demo.EnvKeys[0] != "DEMO_TOKEN" {
		t.Fatalf("env keys = %v", demo.EnvKeys)
	}
	if len(demo.Risks) == 0 {
		t.Fatalf("sensitive env key should add risk note")
	}
	bad, ok := byName["badshell"]
	if !ok || bad.Executable || bad.Blocked == "" {
		t.Fatalf("shell candidate should be blocked: %+v", bad)
	}
	rem, ok := byName["remote"]
	if !ok || rem.Executable || rem.URL == "" || rem.Transport != "http" {
		t.Fatalf("remote candidate wrong: %+v", rem)
	}
}

func TestScanEmptyRepoReportsIssue(t *testing.T) {
	dir := t.TempDir()
	res, err := Scan(dir, dir)
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if res.SelfCheck.OK || len(res.SelfCheck.Issues) == 0 {
		t.Fatalf("empty repo should fail self-check: %+v", res.SelfCheck)
	}
}

func TestCopyTreeSkipsDepsAndSymlinks(t *testing.T) {
	src := writeTestRepo(t)
	dst := filepath.Join(t.TempDir(), "installed")
	stats, err := CopyTree(src, dst)
	if err != nil {
		t.Fatalf("CopyTree: %v", err)
	}
	if stats.Files < 4 || stats.Digest == "" {
		t.Fatalf("stats = %+v", stats)
	}
	if _, err := os.Stat(filepath.Join(dst, "server.py")); err != nil {
		t.Fatalf("server.py missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dst, ".git")); err == nil {
		t.Fatal(".git should be skipped")
	}
	if _, err := os.Stat(filepath.Join(dst, "node_modules")); err == nil {
		t.Fatal("node_modules should be skipped")
	}
	if _, err := os.Lstat(filepath.Join(dst, "link.py")); err == nil {
		t.Fatal("symlink should be skipped")
	}
	if _, err := CopyTree(src, dst); err == nil {
		t.Fatal("copying to existing dst must fail")
	}
}
