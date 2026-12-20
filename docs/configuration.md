# TarsSecureGuard 配置项详解

配置文件路径: `config.json`（默认在二进制同级目录）

## 顶层字段

| 字段 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `apiKey` | string | `"tars-gateway-key"` | 网关 API 密钥 |
| `modules` | object | 全部 true | 模块开关 |
| `providers` | object | 空 | 云端模型 provider 配置 |
| `roles` | object | 内置 3 角色 | RBAC 角色定义 |
| `guard` | object | 默认规则 | WAF / 防护规则 |
| `v32Config` | object | 默认池配置 | 连接池 / 缓存 |

## modules 字段

```json
{
  "chatApi": true,
  "webSearch": true,
  "mcpExternal": true,
  "security360": true,
  "localModels": true,
  "cloudModels": true,
  "stats": true,
  "sidecarHub": true,
  "autoDiscovery": true,
  "builtinTools": true,
  "urgentChat": true,
  "hardwareAdvisor": true,
  "contextGov": true,
  "mcpSecurity": true
}
```

关闭的模块经 `moduleRoute` 包装后返回 503。

## providers 字段

```json
{
  "openai": {
    "baseURL": "https://api.openai.com/v1",
    "apiKey": "sk-xxx",
    "models": ["gpt-4", "gpt-3.5-turbo"]
  }
}
```

| 子字段 | 类型 | 说明 |
|--------|------|------|
| `baseURL` | string | Provider API 根地址 |
| `apiKey` | string | 认证密钥（配置读取后脱敏） |
| `models` | []string | 支持的模型列表 |

## roles 字段

```json
{
  "global_admin": {"permissions": ["*"]},
  "admin": {"permissions": ["admin.read", "admin.write"]},
  "user": {"permissions": ["chat", "search"]}
}
```

## guard 字段

| 子字段 | 类型 | 默认值 | 说明 |
|--------|------|--------|------|
| `wafEnabled` | bool | true | WAF 总开关 |
| `maxBodyBytes` | int | 5242880 | 请求体上限 (5MB) |
| `rateLimitWindow` | int | 10 | 限速窗口 (秒) |
| `rateLimitMax` | int | 120 | 窗口内最大请求数 |
| `security.extraWafHeaders` | []string | 空 | v5.5.16：给受关注请求头清单**追加**要扫的头名（如反代自造的 `X-Real-IP`、`X-Client-Info`）。只增不减——默认清单（Referer/Origin/Forwarded/X-Forwarded-*）不可被配置移除；名字按 RFC 7230 token 校验并规范化，非法名/重复名/路径覆盖头自动忽略，上限 32 个。 |

## v32Config 字段

| 子字段 | 类型 | 默认值 | 说明 |
|--------|------|--------|------|
| `pool.maxIdleConnsPerHost` | int | 32 | 每主机最大空闲连接 |
| `cache.enabled` | bool | true | 响应缓存开关 |
| `cache.ttlSeconds` | int | 300 | 缓存 TTL |

## 安全签名与组网配置（v5.5.84 起）

| 字段 | 类型 | 默认值 | 说明 |
|------|------|--------|------|
| `update.trustedKeys` | []string | 空 | base64 Ed25519 公钥，可多把轮换；空表示不验发布签名 |
| `update.trustedPQKeys` | []string | 空 | base64 ML-DSA 公钥；非空即钉住，发布物没有 `.sig.pq` 直接拒装 |
| `update.requireSignature` | bool | false | true = 发布清单必须有 Ed25519 签名 |
| `update.requirePQ` | bool | false | true = 必须有可验证的 ML-DSA 附加签名 |
| `mesh.requirePQ` | bool | false | true = mesh 能力卡/信封必须带 PQ 证明；也驱动 collab 票据严格模式 |
| `community.trustedKeys` | []string | 空 | 社区 MCP 包的 Ed25519 信任锚 |
| `community.trustedPQKeys` | []string | 空 | 社区 MCP 包的 ML-DSA 信任锚 |
| `community.allowUnsigned` | bool | false | 显式放行未签名包；默认拒收 |
| `community.requirePQ` | bool | false | true = 社区包必须有可验证的 ML-DSA 证明 |

`mesh` 其余字段（`enabled` / `nodeId` / `agentId` / `level` / `endpoint` / `peers`）见
`docs/MESH_DESIGN.md`；`community` 的完整信任链见 `docs/RELEASE_SIGNING.md`。所有密钥
落盘均为 v2 容器（`TSGKEY` 头 + 算法 + keyid + 载荷 + 校验和），不是裸字节。

## 热重载

修改 `config.json` 后 3 秒内自动重载，无需重启。

## 数值字段的 0 语义（v5.5.62）

**所有数值型配置字段，0 一律表示"用默认值"，不是"零"或"关"。** 这条以前只存在于代码里，没写在任何地方；v5.5.61 那条攻击用例假红就是因为有人（包括我）把 `rateLimit.perIpTotal: 0` 读成了零配额。

| 字段 | 0 的语义 | 生效默认 |
|---|---|---|
| `rateLimit.perIpTotal` | 0 表示用默认（不是零配额） | 600 次/分 |
| `rateLimit.chatPerMin` | 0 表示用默认 | 60 次/分 |
| `rateLimit.adminPerMin` | 0 表示用默认 | 120 次/分 |
| `rateLimit.modelPerMin` | 0 表示用默认 | 60 次/分 |
| `rateLimit.windowSec` | 0 表示用默认 | 10 秒滑窗 |
| `rateLimit.maxReq` | 0 表示用默认 | 120 次/窗 |
| `semanticGuard.grayIpPerMin` | 0 表示用默认 | 5 次/分 |
| `semanticGuard.cacheTtlMin` | 0 表示用默认 | 60 分钟 |
| `semanticGuard.degrade` | 布尔；`true` 规则降级，`false` 严格模式（无引擎灰区 503）；可经 `/api/admin/config` 修改 | `true` |
| `audit.anchor.enabled` | 布尔；可选审计外部锚定开关；可经 `/api/admin/config` 修改 | `false` |
| `audit.anchor.url` | http(s) URL 或留空（仅写本地签名检查点）；禁止换行 | `""` |
| `audit.anchor.intervalMinutes` | 1–1440，后台检查点间隔 | `60` |
| `tier1.cacheTtlSeconds` | 0 表示用默认（并按 60-3600 夹取） | 300 秒 |
| `resource.memLimitMB` | 0 表示自动推导 | min(物理内存 10%, 384MB)；eco 档 128MB |

需要"现在到底生效多少"时，不要读 config.json 自己猜——问网关：

```
GET /api/admin/limits/effective     # 需 admin 及以上
```

返回已套用默认后的生效值，以及同一份"0 语义"清单。新增数值字段时，把它登记进 `config_effective.go` 的 `zeroDefaultCatalog()`，本表也要同步——`TestZeroDefaultCatalogDocumented` 会在缺项时报错。
