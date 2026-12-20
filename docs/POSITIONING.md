# 定位、能力矩阵与常见误读（v5.8.1）

本文用于对外介绍与投稿引用，所有结论以当前仓库代码和可复现命令为准。
不写个人身份、年龄或情绪化评价——这些不构成工程证据。

## 一句话定位

**TarsSecureGuard（TSG）是本地优先的 AI 网关安全控制面**：一个零第三方 Go 依赖的单文件二进制，
把多种 AI 客户端与模型 provider 收口到一个入口，默认带上输入拦截、内容分级、审计链与身份管理，
并给桌面用户提供双击即用的客户端窗口。

它不是模型、不是聊天应用、不是 API 转售/计费平台，也不是默认部署即用的多租户云 SaaS。

## 能力矩阵（有证据的版本）

| 维度 | 当前状态 | 证据/入口 | 边界 |
|---|---|---|---|
| 部署形态 | Go 单文件二进制，`CGO_ENABLED=0`，零第三方 Go 依赖；桌面端用系统 Edge/Chrome `--app` 窗口，Tauri 壳可选 | `go.mod` / `go.sum`、`scripts/build.sh`、`desktopui` 包 | 主支持 Windows/Linux/macOS x64；ARM64/Android 标 `experimental` |
| 模型接入与协议 | 统一模型中转、OpenAI/Anthropic/Gemini 透传、别名、熔断、缓存、真实 SSE | `docs/api-reference.md`、`gatewayPolicy.*` | 竞品 provider 覆盖与计费生态不是本项目强项 |
| 首次启动与身份 | 首次启动自动生成强随机管理密钥写 `gateway-key.txt`（0600），关闭公开默认密钥通道，创建本机管理员 | `desktop_client.go`、`client_bootstrap.go` | `TSG_ALLOW_DEFAULT_KEY=1` 是显式逃生门，不是默认 |
| 防护链 | 五层分级控制点；WAF、静态 deny、静态规则/语义灰区、出站扫描、租户限流 | `defense_ladder.go`、`scripts/spec-facts.sh` | “两层 WAF 双保险”是误读：影子流水线只记审计不阻断 |
| 语义护栏 | 默认规则降级：无本地小模型引擎时用保守规则打分，响应头 `X-TSG-Degraded: rules` 并写审计；可选严格模式直接 503 | `semantic_mode.go`、`/api/admin/security/status`、`semanticGuard.degrade` | 规则降级是保守启发式，不等价于模型判定；静态 deny 始终先行 |
| 审计与外部锚定 | 按天 HMAC 哈希链 + 本地锚点；v5.8.1 增加默认关闭的可选 Ed25519 签名检查点，可写本地 JSONL 并 POST 到外部端点 | `audit_v3.go`、`audit_external_anchor.go`、`internal/auditanchor` | 宿主机最高权限者仍可重算本地链；外部锚定只在独立可信接收方真正留存时才有意义 |
| MCP 自动发现 | 扫描目标仓库清单，识别许可证，拦截 shell 解释器与参数逃逸；复制到固定目录、只读握手探测后注册 | `mcp_discover.go`、`internal/mcphub` | 不调用业务工具；安装失败会保留文件但标记 `failed` 且不注册 |
| 发布信任链 | 确定性 `SHA256SUMS`、CycloneDX SBOM、`release-manifest.json`、Ed25519+ML-DSA 清单签名、可复现构建校验与 smoke 清单 | `internal/release`、`cmd/tsg-release`、`docs/RELEASE_TRUST_CHAIN.md` | Tauri 外壳仅承诺同平台同工具链可复现；未做代码签名证书（SmartScreen/杀软误报仍可能存在） |
| 结构边界 | 根包保留 HTTP 门面与业务编排；纯规则、协议探测、审计锚点、状态存储、桌面窗口、发布清单在 `internal/*`；Tars* MCP 仓库按“一平台一适配器”独立维护 | `docs/LAYERING.md`、`internal/` | 根包仍偏大（P1 持续减债中），不宣称“架构完美” |

## 常见误读与校正

1. **“语义护栏没配小模型就 503”**
   过期。v5.8.1 默认是规则降级，只有在管理员显式把 `semanticGuard.degrade` 设为 `false`（严格模式）时，无引擎的灰区请求才返回 503。安全总览与首次引导会直接显示当前模式。
2. **“语义护栏模块被锁定，所以模式不能改”**
   模块本身不可关闭，是“安全模块不可关”的设计；可改的是引擎不可用时的降级策略（规则降级 / 严格 Fail-Closed），入口是设置页开关或 `POST /api/admin/config`。
3. **“TSG 是 LiteLLM/New API 的替代品”**
   不是同一生态位。LiteLLM 类项目强在 provider 覆盖与生态，New API 类项目强在计费运营；TSG 的取舍是**本地优先、零依赖、单文件、防护默认开启、可带桌面窗口**。选型时应按部署约束比较，而不是只看 provider 数量。
4. **“审计哈希链不可伪造”**
   不准确。本地 HMAC 链能检出普通篡改和尾部截断，但拥有宿主机密钥与最高权限的人可以重算；需要独立信任边界时开启可选外部锚定，并让接收方独立留存。
5. **“Rust 要替换整个 Go 网关”**
   不是。核心仍是 Go；Rust 只用于可选 sidecar 与敏感模块的渐进替换，缺失时网关应能回退。
6. **“Tars* 仓库拆得太散是结构失控”**
   不是。那批 MCP 仓库是刻意的“一平台一适配器”独立插件设计，便于分平台演进和独立发布。
7. **“能编译就等于生产可用”**
   不是。名称带 `experimental` 的 ARM64/Android 构建只承诺能编译、能启动，未完成完整回归。

## 对外写作口径

- 先给可验证结论，再给设计理由；每条能力标注版本与验证入口。
- 区分“已实测”“代码存在但待实测”“明确不做”，不要把规划写成现状，也不要把竞品未验证的细节写成事实。
- 不把年龄、学生身份或自嘲式标签当卖点；不替项目拔高成“全能/吊打/颠覆”。
- 不泄露密钥、真实用户配置或个人联系方式以外的隐私信息。
- 推荐核对命令：`bash scripts/spec-facts.sh`、`bash scripts/check.sh --attacks`、`go run ./cmd/tsg-release verify -dir dist`。
