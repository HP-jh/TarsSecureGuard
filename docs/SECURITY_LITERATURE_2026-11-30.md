# 防护优化文献清单（2026-11-30，v5.5.9 轮）

本轮读了 30 篇（按主题分组），每篇只记一句"能拿来做决策的结论"，不堆摘要。
读完后的落点：**URL 层归一化**（本轮实现）、**能力/策略控制**与**可信内容标记**（下一轮候选）。

## 一、Prompt 注入与 Agent 安全（10 篇）

1. Yi et al., *Benchmarking and Defending Against Indirect Prompt Injection* (KDD 2025) — https://arxiv.org/pdf/2312.14197
   结论：间接注入（工具返回内容里藏指令）才是最主流面，靠输入过滤防不住，得管"数据进入决策"这条链。
2. Shi et al., *PromptArmor* (2025) — https://arxiv.org/pdf/2507.15219
   结论：检测器只要足够简单+放在正确的边界（数据进入提示前），就能拿到很高拦截率；复杂不等于有效。
3. Beurer-Kellner et al., *Design Patterns for Securing LLM Agents* — https://arxiv.org/pdf/2506.08837
   结论：把"能执行动作的模型"和"能看见不可信数据的模型"分开，是设计模式不是补丁。
4. Debenedetti et al., *AgentDojo* (NeurIPS 2024 D&B) — https://papers.nips.cc/paper_files/paper/2024/file/97091a5177d8dc64b1da8bf3e1f6fb54-Paper-Datasets_and_Benchmarks_Track.pdf
   结论：防御必须带"任务仍能完成"的效用指标，否则只是把功能关掉。
5. Gosmar et al., *Prompt Injection Detection and Mitigation via Multi-Agent NLP* — https://arxiv.org/pdf/2503.11517
   结论：多智能体互相校验能降误报，但延迟与成本要用在"高风险动作"上，不是每条消息。
6. Debenedetti et al., *Defeating Prompt Injections by Design (CaMeL)* — https://arxiv.org/pdf/2503.18813
   结论：只隔离控制流不够，**数据流也要带能力标签**（capability 元数据跟着值走），否则被污染的参数会驱动合法工具干坏事。
7. Wang et al., *Landscape of Prompt Injection Threats in LLM Agents* — https://arxiv.org/pdf/2602.10453
   结论：威胁分类里"工具描述污染"与"跨工具阴影"是独立类别，不能只用提示过滤对付。
8. Hossain et al., *A Multi-Agent LLM Defense Pipeline* — https://arxiv.org/pdf/2509.14285v4
   结论：流水线式（检测→校验→裁决）比单点模型稳，代价是串行延迟。
9. Liu et al., *Prompt Injection Attacks and Defenses in LLM-Integrated Applications* — https://arxiv.org/pdf/2310.12815
   结论：防御要覆盖"检索内容/工具输出"两类外部通道，不只用户输入。
10. Tallam & Miller, *Operationalizing CaMeL* — https://arxiv.org/pdf/2505.22852v1
    结论：企业落地时策略要可审计、可解释，否则运维不敢开拦截。

## 二、工具调用与 MCP（4 篇）

11. Shi et al., *Progent: Programmable Privilege Control* — https://arxiv.org/pdf/2504.11703
    结论：把权限写成"工具名 + 参数条件"的符号规则，逐调用确定性判定，默认拒绝；策略更新只允许单调收窄，扩张必须人工批。
12. Wang et al., *AgentArmor* — https://arxiv.org/pdf/2508.01249
    结论：把 agent 运行轨迹建成依赖图（数据/控制依赖）再判越权，比逐条消息过滤准；代价是 20s 级开销，只适合高风险工具。
13. Chen & Cong, *AgentGuard* — https://arxiv.org/pdf/2502.09809
    结论：用编排器自身做安全评估是可行的，但要防"审计者被同一注入污染"。
14. Jamshidi et al., *Securing MCP: Tool Poisoning / Shadowing / Rug Pulls* — https://arxiv.org/pdf/2512.06556
    结论：工具描述签manifest + 批准后不可变（防 rug pull）+ 运行期启发式，是 MCP 三件套。仓库 v5.2 的 R2 pinning 已覆盖前两条。
15. Wang et al., *MCPTox* — https://arxiv.org/pdf/2508.14925v2
    结论：真实 MCP 服务器里工具描述投毒很普遍，静态扫描 + 批准是必要项。
16. Zhao et al., *Parasites in the Toolchain* — https://arxiv.org/pdf/2509.06572v5
    结论：生态级风险来自"看起来正常的工具"，供应链审计要按行为不按名字。

## 三、WAF 对抗与编码绕过（6 篇）

17. Qu et al., *AdvSQLi* (IEEE TIFS) — https://arxiv.org/pdf/2401.02615
    结论：能绕过商业 WAF 的是**功能等价的变体**（大小写/编码/注释/空白变换），不是更强的 payload；归一化必须做在规则之前。
18. Montaruli et al., *ModSec-AdvLearn* — https://arxiv.org/pdf/2308.04964v4
    结论：CRS 的规则权重是人工拍的，对抗样本下不鲁棒；对抗训练能把鲁棒性提 85%，但前提是把变体喂进检测层。
19. Guan et al., *SSQLi: Black-Box Adversarial SQLi via RL* — https://www.mdpi.com/1999-5903/15/4/133
    结论：黑盒下靠反馈迭代就能造出绕过样本，防守方必须假设"同一语义有多种写法"。
20. Hemmati & Hadavi, *Bypassing WAFs Using Deep RL* — https://www.isecure-journal.com/index.php/isecure/article_148227_81815277f7b0dd99a9ba4a178adcf647.pdf
    结论：RL 自动搜索绕过，规则集会被系统性探测；限流+行为分是第二道闸。
21. Liang et al., *Anomaly-Based Web Attack Detection* (WWW 2017) — https://netman.aiops.org/~peidan/ANM2020/13.Security/ReadingLists/p80-Liang.pdf
    结论：字符级异常比规则更抗变形，但误报要靠阈值与观察期控制——对应 v5.5.8 的影子→打分→熔断。
22. Pan et al., *Detecting Web Attacks with End-to-End Deep Learning* — https://link.springer.com/content/pdf/10.1186/s13174-019-0115-x.pdf
    结论：端到端模型省特征工程，但可解释性差；生产上更适合做"第二意见"而不是唯一裁决。

## 四、SSRF / DNS 重绑定（3 篇）

23. Johns et al., *Eradicating DNS Rebinding with the Extended Same-Origin Policy* (USENIX Sec 2013) — https://www.usenix.org/system/files/conference/usenixsecurity13/sec13-paper_johns.pdf
    结论：重绑定的根因是"服务端把 Host 当可信"，修复点在服务端自己校验 Host/IP 归属。
24. Jackson et al., *Protecting Browsers from DNS Rebinding* (CCS 2008) — https://dl.acm.org/doi/pdf/10.1145/1462148.1462150
    结论：PIN 住解析结果、不重复解析，是这类攻击的标准解——对应 `agentbrowser/resolver.go` 的 IP 钉扎。
25. Jabiyev et al., *Preventing Server-Side Request Forgery* (SAC 2020) — https://dl.acm.org/doi/pdf/10.1145/3412841.3442036
    结论：出站请求要在**连接时**校验真实 IP，且在重定向每一跳重新校验——对应 `ssrfguard.go`。

## 五、审计日志完整性（5 篇）

26. Bellare & Yee, *Forward Integrity for Secure Audit Logs* — https://cdn.jsdelivr.net/npm/sally-js@0.3.0/doc/forward-integrity.pdf
    结论：密钥按 epoch 单向演化、旧密钥销毁，攻破当期也伪造不了历史；擦除会留下可见缺口。我们的 HMAC 链+锚点只做到"事后可验"，前向安全是下一轮候选。
27. Holt, *Logcrypt: Forward Security and Public Verification* — https://dl.acm.org/doi/pdf/10.5555/1151828.1151852
    结论：审计日志要同时满足"前向安全"和"第三方可验"，需分离签名密钥与验证密钥。
28. Schneier & Kelsey, *Automatic Event-Stream Notarization* — https://www.schneier.com/academic/paperfiles/paper-event-stream.pdf
    结论：定期把链头哈希送出去（公证），是解决"本机可改"的最便宜办法——我们的 syslog 出口已有，应把每日根哈希也送一份。
29. Ma & Tsudik, *A New Approach to Secure Logging* — https://link.springer.com/content/pdf/10.1007/978-3-540-70567-3_4.pdf
    结论：聚合签名能让验证成本与条目数解耦，适合长日志。
30. Paccagnella et al., *Logging to the Danger Zone* (CCS 2020) — https://www.cs.cmu.edu/~rpaccagn/papers/kennyloggings-ccs2020.pdf
    结论：审计框架本身有竞态攻击面（TOCTOU），写路径要加锁、单写者——我们单 goroutine 持锁写，已满足。

## 六、模型侧防护（2 篇）

31. Zhang et al., *JBShield* (USENIX Sec 2025) — https://arxiv.org/pdf/2502.07557
    结论：越狱会在模型内部激活特定概念，检测内部表征比查输出文本准；网关侧拿不到表征，只能做输入侧启发式，别过度承诺。
32. Wang et al., *SoK: Evaluating Jailbreak Guardrails* — https://arxiv.org/pdf/2506.10597
    结论：护栏评测要同时看攻击成功率、误拒率、延迟；单看拦得多是自欺。

## 本轮落点与映射

| 结论 | 落到哪 |
|------|--------|
| 变体绕过是主矛盾（17/18/19/20） | **v5.5.9**：`normalizeScanURL` 三轮解码 + 全角折叠 + 零宽剔除，URL 层与 body 层口径拉齐 |
| Host 是服务端要自己校验的（23） | v5.5.5 `hostguard.go`（已落地） |
| 出站连接时校验 IP（25） | `ssrfguard.go`（已落地） |
| 解析结果钉住（24） | `agentbrowser/resolver.go`（已落地） |
| 影子→分数→阈值（21 + CRS） | v5.5.8 `anomalyscore.go`（已落地） |
| 工具描述不可变（14/15） | v5.2 `mcppin.go`（已落地） |
| 能力标签跟着数据走（6/11） | **下一轮候选**：collab 消息与工具参数加 provenance/capability，默认拒绝 |
| 前向安全 + 外部公证（26/28） | **下一轮候选**：密钥按 epoch 演化 + 每日根哈希出机 |
