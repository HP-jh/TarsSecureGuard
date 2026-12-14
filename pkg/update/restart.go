// restart.go: cross-platform self-restart after update.
package update

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode/utf16"
)

// Restart starts a helper that waits for this process to exit, then relaunches
// the binary. It returns immediately; the caller must let the process exit
// (returning from main is enough). Long-running servers that cannot rely on
// main returning should call RestartAndExit instead.
func Restart() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	switch runtime.GOOS {
	case "windows":
		// Windows cannot replace a running executable, so the helper waits
		// for this PID to disappear before starting the new binary.
		return restartWindows(self)
	default:
		// Unix: fork+exec the same binary with the same arguments.
		cmd := exec.Command(self, os.Args[1:]...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin
		return cmd.Start()
	}
}

// RestartAndExit is Restart for resident processes (e.g. the HTTP server):
// it schedules a clean exit 500ms after the helper has been spawned.
func RestartAndExit() error {
	if err := Restart(); err != nil {
		return err
	}
	go func() {
		time.Sleep(500 * time.Millisecond)
		os.Exit(0)
	}()
	return nil
}

func restartWindows(self string) error {
	// v5.5.84: 不再把 .restart.ps1 写到二进制同目录。
	// 旧写法留下三个问题：脚本永久残留、"落地脚本 + -ExecutionPolicy Bypass"
	// 正好是杀软启发式的组合特征、脚本内容里的 exe 路径还没做引号转义。
	// 现在整段脚本走 -EncodedCommand：不落盘、无需 Bypass（执行策略只约束
	// 脚本文件，不约束命令），参数按 PowerShell 单引号规则逐个转义。
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
	var b strings.Builder
	b.WriteString("$ErrorActionPreference = 'SilentlyContinue'\n")
	b.WriteString("Start-Sleep -Milliseconds 800\n")
	fmt.Fprintf(&b, "$p = Get-Process -Id %d -ErrorAction SilentlyContinue\n", os.Getpid())
	b.WriteString("if ($p) { $p.WaitForExit() }\n")
	if len(os.Args) > 1 {
		args := make([]string, 0, len(os.Args)-1)
		for _, a := range os.Args[1:] {
			args = append(args, quote(a))
		}
		fmt.Fprintf(&b, "Start-Process -FilePath %s -ArgumentList @(%s)\n", quote(self), strings.Join(args, ","))
	} else {
		fmt.Fprintf(&b, "Start-Process -FilePath %s\n", quote(self))
	}
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encodePowerShellCommand(b.String()))
	return cmd.Start()
}

// encodePowerShellCommand 把脚本编码成 UTF-16LE base64，供 -EncodedCommand 使用。
func encodePowerShellCommand(script string) string {
	units := utf16.Encode([]rune(script))
	buf := make([]byte, 0, len(units)*2)
	for _, u := range units {
		buf = append(buf, byte(u), byte(u>>8))
	}
	return base64.StdEncoding.EncodeToString(buf)
}
