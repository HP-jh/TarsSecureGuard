package platform

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"time"
)

// ErrTimeout 表示命令在预算内未返回。
var ErrTimeout = errors.New("platform: 命令执行超时")

// maxOutput 单次命令输出上限，防止恶意/异常程序刷爆内存。
const maxOutput = 4 << 20 // 4 MiB

// defaultTimeout 单条采集命令的默认预算。
const defaultTimeout = 8 * time.Second

// run 执行一条外部命令并返回标准输出。
//
// 安全约束：
//   - 直接 exec，不经过 sh -c / cmd /c，参数以数组传递，杜绝 shell 注入；
//   - 输出经 LimitReader 截断；
//   - 超时由 Context 强制回收进程。
func run(ctx context.Context, name string, args ...string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	c, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()

	cmd := exec.CommandContext(c, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &limitedWriter{w: &buf, n: maxOutput}
	cmd.Stderr = io.Discard
	// 不继承环境中的危险变量；PATH 保留以便找到系统工具
	cmd.Env = minimalEnv()

	err := cmd.Run()
	if c.Err() == context.DeadlineExceeded {
		return buf.String(), ErrTimeout
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			// 命令存在但返回非零：把已产出的 stdout 交给解析层判断
			return buf.String(), nil
		}
		return buf.String(), err
	}
	return buf.String(), nil
}

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n <= 0 {
		return len(p), nil // 静默丢弃超出部分
	}
	if len(p) > l.n {
		if _, err := l.w.Write(p[:l.n]); err != nil {
			return 0, err
		}
		l.n = 0
		return len(p), nil
	}
	l.n -= len(p)
	return l.w.Write(p)
}

// hasCmd 判断命令是否存在于 PATH。
func hasCmd(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
