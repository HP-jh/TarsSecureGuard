# 去中心化组网与资源调度（v5.0-F 技术方案）

状态：**部分落地**（v5.5.88 开发线）。已实现：Rust `mesh/tsg-meshd` 的 DRF 调度、QUIC 成员 ping/pong、SWIM 风格 `Alive -> Suspect -> Dead` 故障检测与配置式种子探测；Go `internal/mesh` 的单机 DRF、`/api/mesh/status|schedule`，以及 v5.5.87 的局域网 UDP 自动发现（签名能力卡信标、按公钥指纹信任、显式信任后才登记 Hub）。未实现：gossip/反熵、incarnation、跨机任务下发、mTLS 轮换。本文件仍是施工依据，未实现项不按“已可用”宣传。
落地顺序 F1 成员与能力 → F2 任务与调度 → F3 联邦治理，每期独立可验收、可回滚。

## 一、要解决的问题与不做的事

用户自己组网（家里几台机器、办公室几台、云上一台小机），希望把网关从"单机守护"扩展成"多节点协作"：谁的 CPU 闲、谁有磁盘、谁能跑模型，任务就往哪去。三个约束决定了架构形状：

1. **没有中心**。不设"主节点"，任何一个节点挂掉，剩余节点照常开会、照常接任务；
2. **没有模型也能跑**。调度决策是规则 + 随机采样的本地计算，不依赖 LLM；模型只作为"想干什么"的可选规划器（E4 已落地的那条链）；
3. **安全不打折**。跨节点不是"内网就信"，每个任务在接收方仍要过本地六层闸门与能力令牌，组网只扩大"谁能请求"，不降低"能不能执行"。

不做的事：不做跨节点全局共识的强一致调度（那是把中心换个名字）；不做默认开启的 P2P 发现（默认关闭，必须显式配置种子与信任锚）；不做跨公网裸奔（跨子网只走 TLS 或 WireGuard，mesh 自身不发明加密协议）。

## 二、四层结构

```
成员层   SWIM 心跳 + 反熵同步（成员表、能力表、任务摘要）
能力层   每节点广播 capability card（CPU/内存/磁盘/模型/工具/信任级）
调度层   任务信封 + 批采样 + 虚拟预留（晚绑定）+ DRF 公平
执行层   本地受限 shell / 内置检查器（复用 E1 轮子，不新造执行器）
```

成员层与能力层是"事实"，调度层是"决策"，执行层是"后果"。四层之间只通过签名信封传递，任何一层都不读别层的私有状态。

## 三、成员层：SWIM 而不是 Raft

选 SWIM（Das/Gupta/Varghese, SIGCOMM 2002）的理由很直接：它只需要"我是活的、我认识谁"，不需要全局日志。每个节点维护一份成员表，周期 gossip，超时标记 suspect，连续失败判 dead；dead 节点的任务由调度层重新投放（at-least-once，靠任务幂等键去重）。

不用 Raft 的理由：Raft（Ongaro & Ousterhout, USENIX ATC 2014）解决的是"多副本状态机选主"，而这里没有需要强一致的全局状态。唯一需要"审批"的动作是**新节点准入**，用离线信任锚（种子节点签名 + 本机 pinning）解决，不需要选主。分区时采取保守策略：拿不到多数成员确认的节点进入 `partitioned` 状态，只执行本地任务、不接受新跨节点任务——宁可少调度，不做脑裂调度。

成员表用增量反熵（anti-entropy）同步，不做全量广播：每轮随机挑 2 个邻居互换差异。表项带版本号与 HLC（Hybrid Logical Clock，Kulkarni et al. 2014）时间戳，冲突时按 HLC 取新，删除用墓碑。

## 四、能力层：能力卡是声明，不是承诺

每个节点发布一张 capability card：

```json
{"node":"n-a3f1","epoch":12,"cpu":{"cores":8,"load1":0.42},"mem":{"freeMB":5210},
 "disk":{"freeGB":310},"models":["qwen2.5-7b"],"tools":["shell.help"],
 "trust":"write","tags":["home","amd64"],"expires":1764400000}
```

规则：能力卡有效期 30 秒，过期即视为未知；卡片内容由节点自己签名，接收方只做"引用"，不代为断言；调度只看卡片上的数字，不读对方私有指标。谎报能力（说空闲实际满载）由调度层的"事后偏差分"惩罚——任务实际耗时显著超过声明时，该节点在 1 小时内降权，连续三次进黑名单（本地决策，不需要全局投票）。

## 五、调度层：批采样 + 晚绑定 + DRF

这是整套方案里最需要"看论文再抄"的部分，抄错就退化成轮询。

- **批采样**（Sparrow, NSDI/SOSP 2013）：对一批 m 个任务，随机探测 d·m 个节点（d 默认 2），取其中负载最低的 m 个。探测只交换队列长度，不拉全量状态——这是它能撑住高决策速率的原因。两两随机选择（power of two choices, Azar et al. 1996）在并行任务上会退化，批采样正是补这个洞。
- **虚拟预留 / 晚绑定**：探测到的节点不立即承诺，而是在自己的任务队列里占位；轮到队首时回连调度方取任务。好处是不用估算任务时长、也不会因为多个调度器并发决策打架。代价是节点空闲等 RPC 的损耗（Sparrow 实测约 2%），对"家里几台机器"这个规模完全可接受。
- **DRF 公平**（Ghodsi et al. NSDI 2011）：多资源（CPU/内存/磁盘）不能用单一指标比大小，按"主导资源占比"排序做公平分配，防止一个跑模型的节点把磁盘占满导致别的任务全饿死。

调度决策的输入只有三样：任务信封里的资源需求、能力卡、本地公平账本。输出是一个"投递决定"，不是一个"全局计划"——计划在 E4 的 `internal/agent` 里已经有了，这里只负责把计划里的步骤派到某台机器。

任务信封（`taskproto.go`）：

```json
{"task":"t-9c2e","plan":"plan-71ab","step":"s2","kind":"shell",
 "cmd":"kb.list","args":[],"intent":"列出知识条目",
 "idem":"sha256(plan|step|intent)","deadline":1764400300,
 "issuer":"n-home1","sig":"ed25519:..."}
```

接收方处理顺序固定：验签 → 验签发者是否在成员表 → 验 deadline 与幂等键（重复投递直接返回上次结果）→ **本地 Preflight 六层闸门** → 本地能力令牌校验 → 执行。任何一步失败都回一个结构化拒收原因，签发方据此决定重投或放弃。

## 六、执行层：复用，不重写

跨节点任务在接收方执行时，走的是 `internal/shell` 的 `Preflight/Execute` 与 `agentCheckAdapter` 这套既有轮子，F 批次**不新增执行器**。理由：多一条执行路径就多一处绕过闸门的可能。审计在两边各记一条（签发方记 `MESH_TASK_SEND`，接收方记 `MESH_TASK_RECV` + 本地 `AGENT_PLAN_STEP`），用同一个 `idem` 串起来，事后能对上账。

任务结果只回"摘要 + 证据引用"，不回全量输出：默认截断 4KB，超长内容留在接收方的知识库或文件里，回一个可验证的哈希。防止跨节点把大结果当管道滥用。

## 七、认证与信任：节点证书 + 种子锚

每个节点首次启动生成 ed25519 密钥对，节点 ID = 公钥指纹前 16 位。加入网络需要**种子节点签名**（离线或半离线，一次一条，可吊销）；种子之间互相 pinning，形成信任网。节点间通信用 Noise/TLS 通道（Go 标准库 `crypto/tls` 自签 + pinning，不引第三方），消息体再签一次，防中间人替换。

v5.5.84 起，能力卡与信封可在 Ed25519 签名之外附带 `PQ` 证明（`pkg/pqsign`）：Ed25519 身份钥给 ML-DSA 公钥签绑定消息，验签先验绑定再验 ML-DSA。`mesh.requirePQ=true` 时，卡与信封必须带可验证的 PQ 证明；默认 false，旧节点不认识 `PQ` 字段会原样忽略。私钥落盘改用 `state/mesh-key.bin` 的 v2 容器；文件存在但读不了时拒绝重建，轮换必须是显式运维动作。

### 7.1 v5.5.87 局域网自动发现（只发现，不自动信任）

默认仍是 `mesh.enabled=false`。开启后，每个节点在 UDP 18891 上每 10 秒广播一份 `TSG-DISCOVER/1` 信标，信标里带完整自签名能力卡；35 秒没收到就视为离线。接收方先验卡（Ed25519，必要时 ML-DSA），再按公钥指纹识别设备，**只写入“附近设备”列表**，不会自动登记进 Hub，也不会自动授予任务执行权。

首次连接必须由用户点“信任并连接”：`POST /api/mesh/trust` 验签、检查过期、拒绝本机、按指纹去重、写入 `mesh.trustedFingerprints` 后，才把该卡拉进 Hub。此后该设备再广播，worker 会自动登记；设备换 `nodeId` 但公钥不变时，信任仍然有效——信任钉的是公钥，不是可改的标签。发现包上限 16KB，防止大载荷拖住接收循环；发现层不解析任务、不执行任务。

三条硬规则：

1. 未签名的节点能"看见"网络但不能投递任务（observe-only）；
2. 节点被吊销后，成员表里保留 24 小时墓碑，期间其任务一律拒收；
3. 跨子网（不同 /24 或跨公网）默认只允许经显式配置的 relay 转发，relay 不解析任务内容，只看信封头。

## 八、三期施工与验收

**F1 成员与能力**（文件：`member.go` `discover.go` `capability.go` `nodecert.go`）
验收：两台机器互认（成员表 30 秒内收敛）；拔网线后 suspect→dead 判定在 90 秒内；能力卡过期即不可调度；未签名节点只能 observe。默认 `mesh.enabled=false`，关着的时候零监听端口。

### 7.2 v5.5.88 团队身份、访问密钥与老板通知

v5.5.87 解决“能看见设备”，v5.5.88 解决“看见之后怎么认人、怎么发通知”。

- **Profile 与 Card 分开签名**：`internal/mesh/profile.go` 定义 `Profile{nodeId, agentId, nickname, role}`，用同一把 mesh Ed25519 私钥签名，但**不修改 Card 的 canonical 字节**，旧能力卡验签不受影响。发现包 `TSG-DISCOVER/1` 增加可选 `profile` 字段；接收方先验 Card，再验 Profile，且 NodeID/AgentID 必须一致，才把昵称/角色标为有效。
- **角色不是安全凭证**：`owner`（老板）/`admin`（管理员）/`member`（员工）只决定本机 UI 是否显示发送框，以及接收端是否接受这类消息；真正的准入仍是访问密钥 + 公钥指纹信任。任何已信任成员都可以改自己的本地角色，所以文档不把“自称老板”写成权限提升。
- **访问密钥**：24 字节随机钥，配置只存 `sha256` 和末尾 6 位提示，明文只在生成那一次返回。设置后，`/api/mesh/trust` 必须带对密钥才接受新设备；轮换只影响下一次加入，不自动踢掉已信任设备。
- **老板指纹钉扎**：`mesh.ownerFingerprint`。老板本机设成 owner 时写入自己的公钥指纹；员工第一次信任一位 profile 角色为 owner 的设备时，如果本机还没钉过老板，会自动钉住该公钥。之后只接受这台设备发来的通知，其他已信任设备即使自称老板也会被拒。员工自己改角色不会改变钉扎。
- **通知传输**：`POST /api/mesh/notify/send` 由老板/管理员发 1–2000 字文本，消息用 mesh 私钥签名，复用发现器的 UDP socket（`TSG-TEAM/1`）点对点发送。**不再对局域网开第二个 HTTP 端口**；UDP 目标只允许私网/回环地址，消息时间窗口 ±10 分钟，按 ID 去重。
- **收件箱**：`GET /api/mesh/inbox` / `POST /api/mesh/inbox/read`，落盘 `state/team-inbox.json`，最多 200 条；前端 5 秒轮询，站内 toast + 浏览器系统通知（授权后）。
- **发现端口**：worker 必须显式绑定 `mesh.DiscoveryPort=18891`。v5.5.87 漏传 `Port`，实际绑定了随机端口，是本轮修掉的真问题。

边界：没有实现 gossip/反熵、mTLS 轮换；通知不保证跨网段/跨 VLAN 可达，UDP 丢包没有 ACK 重传。

### 7.3 v5.5.89 派工单：编号、回执与验收

v5.5.88 的通知是“说完就散”，这一版补一条有状态的线：**派出去 → 接单 → 回执 → 验收/退回**。

- **一张单一个目标**：`POST /api/mesh/tasks/dispatch` 给每个目标设备各生成一张工单（独立 ID、独立编号），避免多人共用一张单互相覆盖回执。编号在本机按 01–99 循环，只为“好找”，全局唯一性靠 16 字节 ID。
- **状态机**：`assigned`（已派工）→ `running`（执行中）→ `waiting`（待验收）→ `done` / `rejected`。退回后仍可再次回执，状态回到 `waiting`。
- **回执与验收**：`POST /api/mesh/tasks/receipt` 只能由被派工的一方发，且必须 `toFingerprint` 等于本机；`POST /api/mesh/tasks/verdict` 只能由派工人对自己派出的单发。回执原文存在同一张单上，不写进审计正文。
- **只提醒要拍板的**：前端只在“待验收”数量增加时弹通知；执行中的单只更新列表，不打断人。
- **协议隔离**：`TSG-TASK/1` 与 `TSG-TEAM/1` 共用 UDP 18891，但标记不同、回调不同；派工单不会误进聊天收件箱。
- **准入**：工单用 mesh Ed25519 私钥签名，接收端只认 Hub 中已信任卡；本机钉了 `ownerFingerprint` 时只收这台老板设备的单；时间窗口 ±10 分钟，按消息 ID 去重。
- **账本**：`state/team-tasks.json`，最多 200 条，0600；重复包按 `msgId` 吞掉，不重复入账。

边界：回执和验收都需要对方在线（UDP 点对点）。对方离线时接口返回冲突提示，结果先记在本机，等对方上线后需要重新操作；没有做离线队列自动重投。

**F2 任务与调度**（文件：`taskproto.go` `sched.go` `mesh_http.go`）
验收：1000 次调度决策 P99 < 5ms；重复投递同 `idem` 只执行一次；被闸门拦下的步骤在接收方留审计且不重试；deadline 过期任务直接拒收；跨节点执行全链路审计可用 `idem` 串起来。

**F3 联邦治理**（文件：`policy.go` `quota.go`）
验收：配额（每节点每小时被调任务数）可本地生效、可被种子节点下调；策略同步失败时保持旧策略（fail-closed 到"只跑本地"）；吊销节点 24 小时内不可复活。

## 九、红线（写进代码评审清单）

1. 不得把 sensor 档编进 relay 角色——传感器只采集与判定，不转发任务；
2. 不得默认开启 mesh；配置项缺失按关闭处理；
3. 不得在接收方跳过本地六层闸门（"签发方已经验过"不是理由）；
4. 不得为了"调度更快"去掉幂等键或 deadline；
5. 不得引入第三方依赖（与仓库零依赖红线冲突，Noise 用标准库 TLS 替代）；
6. 不得做全局强一致"总调度"——那等于把中心换个名字。

## 十、参考

- Das, Gupta, Varghese. *SWIM: Scalable Weakly-consistent Infection-style Process Group Membership Protocol*. DSN 2002.
- Ongaro, Ousterhout. *In Search of an Understandable Consensus Algorithm (Raft)*. USENIX ATC 2014（仅用于说明"为什么这里不需要选主"）。
- Kulkarni et al. *Logical Physical Clocks and Consistent Snapshots in Globally Distributed Databases (HLC)*. 2014.
- Ousterhout et al. *Sparrow: Distributed, Low Latency Scheduling*. SOSP 2013. <https://people.eecs.berkeley.edu/~matei/papers/2013/sosp_sparrow.pdf>
- Ghodsi et al. *Dominant Resource Fairness: Fair Allocation of Multiple Resource Types*. NSDI 2011.
- Hindman et al. *Mesos: A Platform for Fine-Grained Resource Sharing in the Data Center*. NSDI 2011（双层调度的对照系）。
- Schwarzkopf et al. *Omega: Flexible, Scalable Schedulers for Large Compute Clusters*. EuroSys 2013（共享状态调度的对照系）。
- Verma et al. *Large-scale Cluster Management at Google with Borg*. EuroSys 2015.
- Azar, Broder, Karlin, Upfal. *Balanced Allocations*. STOC 1994/1996（power of two choices 的源头）。
- 中文综述：集群调度结构与研究进展，《计算机研究与发展》2018。 <https://crad.ict.ac.cn/fileJSJYJYFZ/journal/article/jsjyjyfz/HTML/2018-1-53.shtml>
