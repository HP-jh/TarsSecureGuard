//go:build !windows

package platform

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"time"
)

func dialRustGuard() (*rustGuard, error) {
	sock := os.Getenv("TSG_GUARD_SOCK")
	if sock == "" {
		sock = "/tmp/tsg-guardd.sock"
	}
	c, err := net.DialTimeout("unix", sock, 100*time.Millisecond)
	if err != nil {
		return nil, fmt.Errorf("guardd 未就绪: %w", err)
	}
	_ = c.SetDeadline(time.Now().Add(RustGuardTimeout))
	return &rustGuard{c: c, w: bufio.NewWriter(c), r: bufio.NewReader(c), sock: sock}, nil
}
