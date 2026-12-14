# 宿主防护：从"配了防火墙"到"能证明它在生效"

## 为什么做这个

攻击模拟暴露的问题不是"网关挡不住"，而是"网关拦了却证明不了"。同一类缝在主机层也成立：

- Windows 防火墙默认 **出站全放行**，规则按程序路径匹配，用户可写目录里的同名程序可继承放行；WFP 分层仲裁 + callout 使"枚举过滤器"无法证明"某进程所有出站都被阻断"（微软自己的 Q&A 只承诺时点策略结论）。
- Linux 很多发行版没有宿主防火墙；nftables/iptables 规则常常重启即失；按 UID 的规则在"agent 与用户同 UID"时失效；`HTTPS_PROXY` 这类环境变量代理可被子进程 `env={}` 清掉，QUIC/UDP/DNS 直连也不认代理。
- 本地 AI 运行时（Ollama/vLLM/MCP server）默认无认证，一旦绑到 `0.0.0.0` 就是"裸 API 挂公网"；Ollama 0.17.1 之前还有 GGUF 越界读可泄漏 env/API key 的 CVE-2026-7482。

所以补两件事：**只圈 agent 进程树的出站默认拒绝**，以及**可离线验证的宿主姿态证据**。

## 交付物

| 组件 | 作用 |
|---|---|
| `internal/hostguard` | 姿态采集（默认策略/规则量/监听面/发现项）、Ed25519 + ML-DSA 双签、canary 主动探测 |
| `cmd/tsg-hostguard` | `posture` / `verify` / `canary` / `plan` 四个子命令 |
| `scripts/hostguard-linux.sh` | 按 UID 的出站 drop（nftables）+ systemd 持久化 + 一键回滚 |
| `scripts/hostguard-windows.ps1` | 姿态查看 + 对 agent 本体的临时出站阻断（子进程不覆盖，明确标注） |

## 证据链怎么闭合

1. `posture` 采集 → JSON → 用 Ed25519 私钥签名，产出 `report.json` + `report.json.sig`；
2. 可选：同一份 JSON 再用 ML-DSA 私钥签一份 `report.json.sig.pq`，Ed25519 身份钥给 PQ 公钥签绑定消息；
3. 任意一台机器 `verify -file -pub` 离线验签，不需要连回采集机；加 `-pq-sig`（或 `-require-pq`）时连 PQ 证明一起验；
4. `canary` 用真实连接结果补"策略文本证明不了"的那一段：连 `169.254.169.254:80` 期望失败、连本地服务期望成功；
5. 四者放在一起，才构成"策略声明 + 内容未改 + 抗未来伪造 + 行为实测"的完整证据。

Ed25519 验签口径与审计链一致，密钥可以复用 `tsg-sign keygen` 生成的那对；ML-DSA 私钥
同样由 `tsg-sign keygen` 生成，落盘为 v2 密钥容器。`verify` 的 `-require-pq` 是显式严格
策略：没带可验证的 `.sig.pq` 就判失败，不会静默降级成单签。

## 平台口径

**Linux（已可执行）**

```bash
# 1. 建 agent 专用低权用户（不要用登录用户，更不能用 root）
sudo useradd -r -s /usr/sbin/nologin tsg-agent
# 2. 先看现状
sudo bash scripts/hostguard-linux.sh --uid $(id -u tsg-agent) --status
# 3. 应用：只对 tsg-agent 的出站 drop，放行回环/DNS/代理端口
sudo bash scripts/hostguard-linux.sh --uid $(id -u tsg-agent) --allow-port 3128 --apply
# 4. 回滚
sudo bash scripts/hostguard-linux.sh --rollback
```

规则形态：`meta skuid <uid> drop`，不动整机 `output` 链的 policy。子进程继承 UID，`curl`/`nc`/子 shell 全部命中；清环境变量绕不过内核匹配。

**Windows（本批只到"可验证 + 本体阻断"）**

```powershell
powershell -NoProfile -File scripts/hostguard-windows.ps1 -Mode Status
powershell -NoProfile -File scripts/hostguard-windows.ps1 -Mode Apply -AgentPath "C:\...\tsg.exe"
powershell -NoProfile -File scripts/hostguard-windows.ps1 -Mode Undo
```

必须诚实标注：`-Program` 规则只挡 agent 本体，挡不住它拉起的 `curl.exe`/`pwsh.exe`。要做到进程树级，必须用 AppContainer/LPAC 令牌启动 agent（无 `internetClient` 能力即无网络，子进程继承容器），这需要 Win32 API 调用，列为 P2；在此之前不要把"加了规则"当成"进程树已隔离"。

## 实测记录（2026-11-29）

- Windows 11 本机：`framework=wfp enabled=true inbound=deny outbound=allow`，采集到 24 个非回环监听端口，结论命中"出站默认放行（high）"与"公开监听面（medium）"——和微软文档一致，不是猜的。
- v5.4.1 纠偏：首版 `rule_count` 恒为 0。原因是规则数单独走 `Get-NetFirewallRule -PolicyStore ActiveStore`，ActiveStore 是 RSOP，规则一多枚举超过 12s 被采集超时 kill，空输出被当成 0。现在改为读注册表 `FirewallPolicy\FirewallRules` 的 value 数（毫秒级），并新增 `rule_source=registry` 标注口径；GPO 与 AppIso 规则不计入，宁可少算也不再把"采不到"写成 0。
- 期间踩了一个坑：PowerShell 在重定向时会把错误/进度流以 CLIXML 写到 stderr，若与 stdout 混接，`#< CLIXML` 会把 JSON 解析毁掉，表面现象是"权限不足/采集不到"。现在 stdout/stderr 分开接，并用 `-EncodedCommand` 传脚本。
- Linux 云主机（非 root、无 nftables）：`known=false` + `FW_UNKNOWN`，没有把"读不到"说成"已关闭"；canary 连 `169.254.169.254:80` 超时判 PASS，连本地监听判 PASS。
- 签名链：`posture -key` → `verify -pub` 判 INTACT；改一个字段后判 TAMPERED。私钥同时兼容标准 PKCS#8 与仓库 `tsg-sign` 的"PEM 外壳 + 裸 64 字节"写法。


## agent 环境变量密钥扫描（v5.4.2）

`tsg-hostguard envscan [-uid N] [-path PATH] [-out env.json]`：遍历 `/proc/<pid>/status` 找到目标 UID（可再用 `-path` 限定到某个二进制）的进程，读 `environ` 只挑变量名，命中即退出码 1，可直接当门禁用。

- 只输出变量名与 PID、二进制路径，**不读取入日志、不落盘变量值**；值为空的预留变量不算泄漏。
- 匹配口径：`TOKEN / SECRET / PASSWORD / CREDENTIAL / *_API_KEY / *_ACCESS_KEY / *_PRIVATE_KEY / *_KEY` 等；`SSH_PUBLIC_KEY`、`KEYBOARD_LAYOUT` 这类公开值/无关名不误报。
- 边界：别的 UID 的进程在非 root 下读不到，报告用 `notes` 说明"只覆盖可读进程"，不把读不到当成干净；Windows 侧需要 PEB/Token 读取，列为后续项。

### 并进 posture 报告（v5.4.3）

`tsg-hostguard posture -key id_ed25519 -envscan [-env-uid N] [-agent-path PATH] -out report.json`

单独跑 `envscan` 有个现实问题：谁去跑？跑了谁看？进不进审计证据？所以现在把扫描结果并进 posture 那一份正在被签名的报告：

- 新增 `env_scan` 字段（UID、扫描进程数、命中进程、`notes`），**仍然只有变量名**；
- 命中即追加 `ENV_SECRET_EXPOSED`（high），并把 `BASELINE_OK` 摘掉——同一份报告不能既说"高风险"又说"未发现问题"；
- 变量名超过 8 个截断并标总数，几十个变量名不至于把报告撑爆；
- 一个进程都没扫到（`pids_scanned=0`）时**不写** `env_scan`，避免把"没扫到"当成干净基线。

设计取舍：扫描只做"形状判定 + 计数"，不做变量值熵值/长度判定，也不做跨进程去重统计"某密钥扩散到几个进程"——那需要读值，和"值不落盘"的红线冲突。跨进程扩散目前只能从变量名与 PID 列表人工看。


### 变量名脱敏（v5.4.4）

`tsg-hostguard envscan -uid 1000 -redact [-salt prod-01] -out env.json`
`tsg-hostguard posture -key id_ed25519 -envscan -env-redact [-env-salt prod-01] -out report.json`

报告要贴进交付文档/bug 单/验收材料，平台内部的变量命名（带业务或租户前缀的 token 名）本身就是情报：它告诉别人"凭据放在哪、叫什么"。所以给了脱敏档：

- 输出变成 `类别#8位哈希`，例如 `token#df55d111`、`access_key#1a2b3c4d`；
- 类别只保留"是什么类型"：`token / secret / password / credential / private_key / access_key / api_key / signing_key / session_key / encryption_key / key`；
- 同一盐 → 同一名字得到同一哈希，可以跨轮/跨机对账"这个变量还在不在"；换盐即换哈希；
- `redacted=true` 会写进 `env_scan`，报告读者一眼知道这份证据是否脱敏。

取舍：脱敏后不能反查名字，所以定位具体进程还得看 PID + 二进制路径（这两个保留）。不去读值算熵、不统计"同一密钥扩散到几个进程"，因为那都需要读值，和"值不落盘"的红线冲突。


## 已知边界

- canary 失败可能是"防火墙拦了"，也可能是"目标不可路由"——报告里的解释文字不把它说成后者已证。
- 姿态采集在非 root/非管理员时只能给 `known=false`，不会把"读不到"当成"已关闭"。
- Linux 规则只覆盖本机命名空间；容器 `--network host` 或 Docker 自带 iptables 链可能绕过，容器场景要配 netns/NetworkPolicy。
- Windows 的规则变更会被组策略/EDR 覆盖，采集到的是 ActiveStore 时点快照。

## 研究依据（择要）

- Microsoft Learn：Windows Firewall 默认"阻止入站、允许出站"；WFP 枚举无法证明全阻断的官方 Q&A。
- PipeLab：`HTTPS_PROXY` 的三种绕过（子进程清环境、QUIC/UDP、ICMP/DNS 直连）与内核级修法。
- gctl.io / Cosmonic / Claude Code 安全部署：Landlock ABI4+、seccomp 白名单、gVisor、microVM 分层。
- OWASP MCP Top 10：MCP03 Tool Poisoning、MCP06 Intent Flow Subversion。
- Ollama 文档与 CVE-2026-7482；nftables CVE-2024-26809 / 2025-38201 / 2025-38678。
