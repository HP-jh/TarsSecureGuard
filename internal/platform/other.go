//go:build !linux && !darwin && !windows && !android

package platform

import (
	"context"
	"fmt"
	"runtime"
)

// otherProvider 是未知平台的兜底实现：所有能力返回明确错误，
// 而不是静默返回空数据——空数据会被上层误读为"系统很干净"。
type otherProvider struct{}

func currentProvider() Provider { return otherProvider{} }

func (otherProvider) Name() string { return runtime.GOOS }

func (otherProvider) Capabilities() Capabilities { return Capabilities{} }

func unsupported(what string) error {
	return fmt.Errorf("platform: 当前平台 %s 不支持 %s 采集", runtime.GOOS, what)
}

func (otherProvider) SystemInfo(ctx context.Context) (SystemInfo, error) {
	return SystemInfo{OS: runtime.GOOS, Arch: runtime.GOARCH, UpTimeSec: -1, InitSystem: "unknown"}, nil
}
func (otherProvider) Services(ctx context.Context) ([]ServiceState, error) {
	return nil, unsupported("服务")
}
func (otherProvider) Processes(ctx context.Context, limit int) ([]ProcInfo, error) {
	return nil, unsupported("进程")
}
func (otherProvider) ListeningPorts(ctx context.Context) ([]PortInfo, error) {
	return nil, unsupported("端口")
}
func (otherProvider) Firewall(ctx context.Context) (FirewallState, error) {
	return FirewallState{Backend: "unknown", DefaultIngress: "unknown", DefaultEgress: "unknown"}, unsupported("防火墙")
}
func (otherProvider) SecurityEvents(ctx context.Context, max int) ([]EventRecord, error) {
	return nil, unsupported("安全事件")
}
