# 0007 资源沙箱：只约束、不接管进程生命周期

- 状态：已采纳（v5.0.0）
- 日期：2026-11-28

## 背景

MCP 外部进程与工具子进程此前无资源上限：一个写坏了的 server 能把内存吃满、fork 炸弹能把 pids 打满。
桌面端与网关同机运行，没有上限等于把整机交给第三方代码。

## 决策

`internal/sandbox` 以 **Attach 语义** 工作：调用方负责 `exec.Cmd` 的启动与 Wait，沙箱只把已存在的 pid
挂进内核约束：

- Linux：cgroup v2，写 `memory.max` / `cpu.max` / `pids.max`，再把 pid 写入 `cgroup.procs`；
- Windows：`CreateJobObjectW` + `SetInformationJobObject`（内存/进程数/CPU 速率）+ `AssignProcessToJobObject`；
- 其他平台：显式返回降级原因，不假装隔离。

失败不阻断业务：逐项记录 `Degraded` 原因并打日志，调用方自行决定是否继续。

## 后果

- 代价：进程已经启动到入 Job/cgroup 之间存在一个短窗口，窗口内的瞬时超限拦不住；Linux 需要 cgroup v2 可写，
  rootless 容器里通常只读，会降级。
- 刻意不做：`Setrlimit`。它作用于调用进程自身，在网关里用会把**网关主进程**的内存上限设成子进程额度，
  这是错杀，不是隔离。
- 回滚：删除 `pkg/mcp/manager.go` 中的 `sandbox.Constrain` 调用即可，沙箱本身不持有全局副作用。

## 被判掉的方案

- 用 `Setrlimit` 做兜底：语义错误（见上）。
- 自己写 ptrace 监管：平台差异大、维护成本远超收益。
