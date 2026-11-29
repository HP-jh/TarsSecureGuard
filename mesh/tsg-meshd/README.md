# tsg-meshd

TarsSecureGuard 的 Mesh 数据面 sidecar，独立 Rust 进程，不通过 cgo 进入 Go 主二进制。

当前能力（v5.4.0 小版本开发线）：

- **DRF 调度**：与 `internal/mesh/scheduler.go` 同口径，输入 JSON，输出 `assignments` / `rejects`。
- **QUIC 成员探测**：`quinn` + `rustls` + ALPN `tsg-mesh/1`，自签 bootstrap 证书，JSON `Ping`/`Pong`，维护进程内成员集合。
- **SWIM 风格故障检测**：周期探测 `--seed` 与已知成员；超时按 `Alive -> Suspect -> Dead` 迁移，成功探测可复活。尚未实现 gossip/反熵、incarnation 与成员签名。
- **未实现**：gossip/反熵、动态种子发现、任务实际下发、mTLS 证书轮换。当前 pong 能证明 QUIC 链路、成员登记与超时降级可用，不等于完整 SWIM。

## 构建

```bash
cd mesh/tsg-meshd
cargo build --release
cargo test
```

产物：`target/release/tsg-meshd`（Windows 为 `tsg-meshd.exe`）。

## 调度

```bash
echo '{"nowMs":0,"jobs":[{"id":"j1","demand":{"cpu":1,"memoryMB":512,"gpu":0},"minLevel":1}],"offers":[{"nodeId":"n1","agentId":"a1","level":2,"capacity":{"cpu":8,"memoryMB":16384,"gpu":0},"used":{"cpu":0,"memoryMB":0,"gpu":0}}]}' \
  | tsg-meshd
```

或 `tsg-meshd --input request.json`。

## QUIC 成员探测

```bash
# 终端 A：启动 sidecar 监听，首次自动生成 mesh-cert/cert.der 与 key.der
tsg-meshd serve --listen 127.0.0.1:9443 --cert-dir ./mesh-cert --node node-a \
  --seed 127.0.0.1:9444 --interval-ms 5000 --suspect-ms 15000 --dead-ms 45000

# 终端 B：用同一张证书做 CA，向 A 发 ping
tsg-meshd ping --addr 127.0.0.1:9443 --ca ./mesh-cert/cert.der --node node-b
```

预期 `pong` 中 `nodeId=node-a`、`views` 包含 `node-b`；把 A 杀掉并等待超过 `dead-ms` 后，B 的 views 中 A 会变成 `dead`。

## Go 控制面接线

Go 侧通过 `TSG_MESHD_BIN` 或仓库内 `mesh/tsg-meshd/target/{release,debug}/tsg-meshd[.exe]` 定位本 sidecar；找不到时回退到 Go 单机 DRF。二进制是独立进程，Go 主二进制仍保持零第三方依赖。
