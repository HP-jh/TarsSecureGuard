# ADR-0013：根包共享状态的归属（配置快照）

- 状态：**Accepted**（2026-12-11，用户批准 A 案）
- 关联：ADR-0012（根包三层拆）
- 结论：**配置类型搬进 `internal/state`，热路径改为读不可变快照 `state.Store`；根包 `cfg` 变量作为唯一权威源，由 `publishCfg` 发布。**

## 背景

ADR-0012 把刀 3（核心层分块）卡住的原因不是"文件搬不动"，而是这批文件全都在读写同一份全局状态：

| 符号 | 被引用文件数 |
| --- | --- |
| `cfg` | 59 |
| `cfgMu` | 39 |
| `mu` / `mu2` 等运行态锁 | 26 |
| `logs` | 14 |

`cfg` 是**值变量**，79 处原地写入、59 个文件无锁读取。Go 里对 struct 的整体赋值不是原子的，热重载 `cfg = c` 的那一刻，并发读方可能读到"新 APIKey + 旧 Mode"的混搭状态。这是既有缺陷，不是拆包造成的。

## 备选

- **A（选中）**：`internal/state` 持配置类型与快照载体，热路径读快照。
- **B**：不建包，核心函数改为接收 `*Config` 参数。签名会从 `middleware → waf → audit` 一路改，diff 噪音大且难以分批回退。
- **C**：`state` 只装"指针 + 锁"，根包保留 `cfg` 直读，靠门禁禁止新增直读。中间态有两条访问路径，容易退化成"两份状态"。

用户选 A：宁可分三步走完，也不要长期停在双轨状态。

## 决定

1. **类型与生命周期分开搬**。
   - v5.5.75：39 个配置类型（`Config` 及其闭包）搬进 `internal/state/config_types.go`，根包 `config_alias.go` 以 `type X = state.X` 保留原名 → 调用点零改动，先证明"这族类型确实自成闭包"（全部零方法，跨包依赖只有 `encoding/json`、`time`）。
   - v5.5.76：`state.Store`（`atomic.Pointer[Config]`）+ `loadConfig` 出口 `defer publishCfg()`；本版无读取点改动，行为不变。
   - v5.5.77：所有运行期写入点在锁内补 `publishCfgLocked()`，并加门禁 `scripts/check-cfg-publish.py`（`check.sh` 3.55 步）。
2. **快照不可变**：`Store.Save` 复制后发布，发布后的指针只读。读方每请求取一次、全程无锁。
3. **两个发布入口**，避免自锁：
   - `publishCfg()`：自己取 `cfgMu` 写锁，用于无锁上下文（`loadConfig` defer、启动期）。
   - `publishCfgLocked()`：调用方已持写锁，用于锁内改配置的路径（`Unlock` 之前）。
4. **门禁口径**：根包任何函数只要写了 `cfg.<字段> = …`，就必须出现 `publishCfg(` / `publishCfgLocked(` / `saveConfig(` 之一；构建期函数（只从 `loadConfig` 调用）在白名单里，且脚本会**核对白名单函数的调用点只在 `config.go`**——一旦有人从别处调用，白名单立刻失效报错。

## 后果

- 好处：热路径不再有无锁结构体读；"改了不生效"从静默 bug 变成门禁错误；后续把读取点从 `cfg` 切到 `cfgSnapshot()` 时，写入侧已经全部有发布保证。
- 代价：`publishCfgLocked` 每次调用会复制一份 `Config`（浅拷贝，含 map/slice 指针）。因此**请求路径上只允许在"真的发生变更"时发布**——`setSecurityHeaders` 是唯一每请求都会走到的写入点，已改成条件发布。
- 仍未解决：`cfg` 变量本身仍是无锁写的（写入点已持锁，但 `loadConfig` 内的构建期赋值不持锁）。彻底做法是让 `loadConfig` 在临时结构里构建完再一次发布，留给刀 3 后续版本。

## 读口径的修正（v5.5.79，实测后改的）

原计划"热路径一律读 `cfgSnapshot()`"在实测里撞了墙：先把 8 个连接层读取函数
（`v32RespCache*`、`v32CircuitDefaults`、`provider{EffectiveURL,APIKey,Enabled,EffectiveModels}`）
改成读快照，**8 个测试立刻红**——原因是测试直接 `cfg.X = …` 构造场景，没有发布快照，
读方拿到零值（熔断阈值 5/30/60、缓存 TTL 全部失效）。

这不是测试写错，而是方案自身的纪律成本被低估了：只要还有任何一条"改 cfg 不发布"的路径
（测试、未来的新代码、第三方扩展），快照就会静默过期。

因此读口径定为：

- **主口径：锁保护读**（`cfgMu.RLock` 读 `cfg`）。与既有 84 个函数一致，
  不依赖发布纪律，零分配，读到的永远是最新且一致的值。
- **补充：`state.Store` 快照**，留给"需要长期持有配置"的场景（后台巡检、
  一次评估内冻结配置版本）。目前**没有生产消费者**，只有测试与 `publish` 不变量门禁
  ——这一点照实写在这里，不假装它已在主链路上生效。

迁移进度：无锁读 **24 → 16**（v5.5.79 清掉连接层 8 个），基线见
`scripts/cfg_read_baseline.txt` 与 `docs/CFG_READ_AUDIT.md`，`check.sh` 3.56 步防新增。

## 未做（如实记录）

- 仍有 16 个函数无锁读 `cfg`（清单见 `docs/CFG_READ_AUDIT.md`），
  其中 `boot.go:runGateway`、`initDynadef`、`initModelAliases`、`NewMTLSManager` 属启动期
  （单线程，风险低）；真正要在下一批处理的是 `mcp.go:callExternalMCPOpt`、
  `models.go:allCloudCfgs`、`knowledge_base.go:deriveSystemKey`、`web.go:serperSearch`。
- `loadConfig` 构建期仍是"边建边写全局"。
- 刀 2 剩余 `av_compat` / `circuit` / `pool` / `self_protect` 未搬，原因见 ADR-0012。
