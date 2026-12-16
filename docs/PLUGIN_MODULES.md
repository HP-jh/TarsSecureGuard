# 外部插件模块开发指南（v5.5.95）

TSG 的外部插件复用既有 **sidecarHub**：清单发现 → SHA-256 钉扎 → 低权限子进程 →
生命周期监管 → `/api/ext/{id}/*` 反向代理。v5.5.95 在其上增加设置页集成：
用户可以在「设置 → 模块与插件」里开关插件，并按插件自己声明的 schema 自动生成设置表单。

## 1. 目录布局

```
<config.json 所在目录>/modules.d/
  hello.json                 # manifest（id 必须匹配 ^[a-z0-9][a-z0-9-]{0,31}$）
  hello/
    hello                     # artifact：可执行文件或脚本，必须位于该目录内
```

> 安全约束没有放宽：artifact 未在 `config.json` 的 `sidecar.modules.<id>.sha256` 中钉扎、
> 摘要不符、command 未引用 artifact、artifact 逃出目录都会被拒绝加载并写入审计。

## 2. manifest 字段

```json
{
  "id": "hello",
  "name": "Hello 插件",
  "version": "1.0.0",
  "description": "示例外部插件模块",
  "category": "tools",
  "enabled": true,
  "artifact": "hello",
  "command": ["./hello"],
  "settings": [
    {
      "key": "apiKey",
      "label": "API Key",
      "type": "password",
      "sensitive": true,
      "description": "留空表示保持已保存的值"
    },
    {
      "key": "timeout",
      "label": "请求超时（秒）",
      "type": "number",
      "default": 30,
      "min": 1,
      "max": 300
    },
    {
      "key": "mode",
      "label": "工作模式",
      "type": "select",
      "options": [
        {"value": "fast", "label": "速度优先"},
        {"value": "safe", "label": "稳定优先"}
      ]
    },
    {
      "key": "enabled",
      "label": "启用增强处理",
      "type": "boolean",
      "default": false
    },
    {
      "key": "prompt",
      "label": "附加说明",
      "type": "text"
    }
  ]
}
```

- `settings`（也接受 `settingsSchema` 别名）：最多 64 项；支持类型
  `string` / `text` / `password` / `number` / `boolean` / `select`；
  可选属性 `label`、`description`、`placeholder`、`default`、`options`、`min`、`max`、`sensitive`。
- 键名命中敏感词（`password` / `token` / `secret` / `apiKey` 等）或 `type=password`
  会强制当作敏感项：`GET /api/admin/modules` 返回 `[已隐藏]`，设置页留空保存不会覆盖旧值。
- 内置模块的锁定规则：`security-core`、`semanticGuard`、`chatApi`、`localModels`
  强制加载，API、配置与热重载都不能关闭；其余内置模块在设置页可直接开关。
- 插件开关保存在 `config.json` 的 `modules."plugin:<id>"`；设置保存在
  `sidecar.modules.<id>.config`（JSON 对象），变更会发布配置快照并经 `/init` 热下发。

## 3. 子进程协议（沿用 sidecarHub）

模块监听 `TSG_SIDECAR_ADDR`（Unix socket 或 Windows 回环端口），
每个请求携带 `X-TSG-Token: <TSG_SIDECAR_TOKEN>`，需实现：

| 路径 | 方法 | 作用 |
|---|---|---|
| `/health` | GET | 就绪与健康检查（200 表示健康） |
| `/init` | POST | 接收 `{"config": <插件设置 JSON>}` |
| `/start` | POST | 启动服务 |
| `/stop` | POST | 优雅停止 |
| `/config-schema` | GET | 可选：返回运行时 schema 供审计/工具展示 |
| 其他 | * | 通过网关 `/api/ext/<id>/*` 代理访问，经过 WAF/RBAC/审计 |

## 4. 最小示例（Shell + 标准库）

例如一个只返回 JSON 的健康插件，可用任意语言实现（Go、Python、Rust、Node 均可），
但需自行处理 Unix socket/回环监听与 token 校验。示例：

```sh
#!/bin/sh
# 伪代码示意：真实插件需实现 /health /init /start /stop 与 token 校验
exec /path/to/plugin-binary
```

`hello.json` 放在 `modules.d/hello.json`，`hello` 可执行文件放在 `modules.d/hello/hello`；
执行 `sha256sum modules.d/hello/hello` 将摘要填入 `sidecar.modules.hello.sha256`，
重启或 `POST /api/admin/sidecar/reload` 后即可在设置页看到它，并按 `settings` 自动生成表单。

## 5. 接口速查

- `GET /api/admin/modules`：所有内置 + 外部插件条目、schema 与状态。
- `POST /api/admin/modules`：`{"id":"plugin:hello","enabled":true}` 开关插件。
- `POST /api/admin/modules/settings`：`{"id":"plugin:hello","settings":{"timeout":60}}` 保存设置。
- `GET/POST /api/ext/hello/...`：经网关代理调用插件。
