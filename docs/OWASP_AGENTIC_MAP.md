# OWASP Agentic Top 10 对照表

本文把 OWASP Top 10 for Agentic Applications（ASI01–ASI10）逐条对到本项目已有的机制上。目的不是"我们全防住了"，而是让人一眼看到每条风险在哪落、缺什么。条目名按 OWASP 官方 2026 版。

| 编号 | 风险 | 本项目对应机制 | 缺口 / 待补 |
| --- | --- | --- | --- |
| ASI01 | Agent Goal Hijack（目标劫持） | 意图声明必填（R5）、注入预过滤（R1 层 4）、知识库写入载荷政策、语义护栏静态 deny | 多轮渐进的间接劫持没有跨轮检测，只有单次意图与单轮参数 |
| ASI02 | Tool Misuse and Exploitation（工具滥用） | 六层闸门 + 信任级白名单、具名命令注册表（无真 shell）、参数 schema 与语义门控、限流 | 工具组合的越权链（A 读 + B 写拼出外传）没有链式分析 |
| ASI03 | Identity and Privilege Abuse（身份与权限滥用） | 角色×端点矩阵、能力令牌四要素绑定、令牌次数上限与吊销、信任级 fail-closed | 令牌不能跨节点用（F 期才做节点能力证书） |
| ASI04 | Agentic Supply Chain（供应链） | MCP 工具定义钉扎（指纹 + fail-closed）、白名单基线对账、启用服务器显式声明 | 外部 MCP 二进制本身的完整性校验没做（只看定义，不看可执行文件哈希） |
| ASI05 | Unexpected Code Execution（意外执行） | 无 os/exec 的受限 shell、无子进程、写操作只有知识库 | 自定义工具（customTools）的执行面需要单独复核 |
| ASI06 | Memory and Context Poisoning（记忆投毒） | 知识库分级（public/internal/confidential）、智能体只能写 L1、注入预过滤拦持久化指令、凭据不得入库 | 知识条目没有来源可信度与衰减机制（R7 记忆分层待做） |
| ASI07 | Insecure Inter-Agent Communication（智能体间通信） | 验证子代理与产出代理分角色（producer/verifier）、审计可区分 phase | 跨节点通信的签名与防重放（F 期节点证书 + incarnation） |
| ASI08 | Cascading Failures（级联失败） | 计划步数上限、令牌预算封顶、验证失败即中断、限流与熔断 | 多步计划的部分成功回滚语义还没有明确规则 |
| ASI09 | Human-Agent Trust Exploitation（信任滥用） | 高危操作二次确认（gatekeeper confirm_token）、验证不可自证（换角色复核） | 面向人的"这条建议可信度多高"没有显式呈现 |
| ASI10 | Rogue Agents（失控代理） | 能力表显式可查、令牌可吊销、审计链可验、节点必人工双确认入网 | 行为漂移检测（同一角色突然高频高危命令）没有告警 |

## 结论

已经覆盖得比较实的是 ASI02、ASI03、ASI05——这三个正好是"工具面"和"身份面"，也是受限 shell + 令牌 + 矩阵三件套的直接产出。薄弱的是 ASI01 的跨轮劫持、ASI04 的二进制完整性、ASI08 的部分失败语义、ASI10 的漂移检测。这四项写进 v5.0 的后续批次，不吹"全覆盖"。

## v5.5 对应批次

| 缺口 | 批次 | 做法 |
| --- | --- | --- |
| ASI01 跨轮渐进劫持 | P1 | 会话意图谱 + 偏移超阈进 `challenge`（人工确认一次，不直接拒） |
| ASI02 工具组合链式越权 | P1 | 计划级"读敏感源 + 写外部目的"组合标 `chain_risk`，只 warn 靠审计追 |
| ASI04 外部 MCP 二进制完整性 | P2 | 包摘要 + 发布签名链校验（现只钉工具定义） |
| ASI08 部分失败语义 | P1 | 已完成写操作保留并标注、后续标 skipped、整体 verify 判 fail |
| ASI10 行为漂移 | P1 | 同角色高频高危命令 / 新出现高危命令 / 凌晨集中 → warn + 面板 |
| ASI03 令牌不跨节点 | P2 | mesh 节点证书 + incarnation 防重放 + 吊销表同步 |

安全分档（L1/L4）已在 v5.5 P0 落地，见 `docs/DEFAULT_SECURE_MATRIX.md`。
