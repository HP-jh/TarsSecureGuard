package update

// v5.5.84 更新器的杀软误报面约束。
//
// 旧实现把 .restart.ps1 写到二进制同目录再 -ExecutionPolicy Bypass -File 执行，
// 正好凑齐"落地脚本 + 绕过执行策略"的启发式组合，脚本还永久残留。
// 这里从源码层守住：更新器不许再写 .ps1，也不许内联 Bypass。

import (
	"os"
	"strings"
	"testing"
)

func codeLines(src string) []string {
	var out []string
	for _, line := range strings.Split(src, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue // 注释里会引用旧写法做说明，不算实现
		}
		out = append(out, line)
	}
	return out
}

func TestRestartWritesNoScriptFile(t *testing.T) {
	b, err := os.ReadFile("restart.go")
	if err != nil {
		t.Fatalf("读不到 restart.go: %v", err)
	}
	src := strings.Join(codeLines(string(b)), "\n")
	for _, bad := range []string{".ps1", "-ExecutionPolicy", "Bypass", "os.WriteFile"} {
		if strings.Contains(src, bad) {
			t.Errorf("restart.go 含 %q：更新器不得落脚本文件或绕过执行策略", bad)
		}
	}
	if !strings.Contains(src, "-EncodedCommand") {
		t.Error("restart.go 应走 -EncodedCommand（不落盘）")
	}
}

func TestRestartScriptHasNoSecurityChanges(t *testing.T) {
	b, err := os.ReadFile("restart.go")
	if err != nil {
		t.Fatalf("读不到 restart.go: %v", err)
	}
	src := strings.Join(codeLines(string(b)), "\n")
	for _, bad := range []string{"Add-MpPreference", "Set-MpPreference", "vssadmin", "bcdedit", "netsh advfirewall"} {
		if strings.Contains(src, bad) {
			t.Errorf("restart.go 含 %q：更新器不得改系统安全设置", bad)
		}
	}
}
