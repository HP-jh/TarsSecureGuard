# 开源智能体内嵌桥接（v5.6.2）

## 1. 调研结论与许可证边界

| 项目 | 许可证 | 接入形态 | 网关能力 |
| --- | --- | --- | --- |
| OpenAI Codex CLI | **Apache-2.0**（非 MIT） | `runtime` | `codex exec --json` 无头执行；默认 `--sandbox read-only --ephemeral`，管理员写模式用 `workspace-write` |
| OpenCode | MIT | `runtime` | `opencode run --format json`；网关拒绝自动 `--auto`，只在临时目录运行 |
| MetaGPT | MIT | `runtime` | 多智能体 SOP 团队；只读模式强制 `--no-implement --no-code-review`，写模式在临时工作区副本内运行 |
| CrewAI | MIT | `embedded` | 网关内嵌两角色 Crew 脚本（调研员→整合编辑），不注册外部工具、不写文件 |
| SWE-agent | MIT | `connect` | 生态目录/Extender 配置接入；未核实稳定无头 CLI 前不自动拉起 |
| OpenClaw | MIT | `connect` | 经 Extender 生成 `openclaw.json` 接入 TSG OpenAI 兼容端点 |
| Microsoft Agent Framework | MIT | `connect` | 多智能体 SDK，按 `modules.d` Sidecar 插件契约接入 |
| Aider | Apache-2.0 | `connect` | 经 Extender 生成 `.aider.conf.yml` 接入 |

选择原则：优先能无头调用且支持多智能体协作的项目（OpenCode/MetaGPT/CrewAI），同时如实呈现 Codex 等 Apache-2.0 项目；不 vendor 第三方代码，保持 `go.sum` 为空与零 CGO。

## 2. 架构

- `internal/agentbridge/catalog.go`：运行时目录（许可证、接入形态、多智能体标记、Mesh 能力标签）。
- `internal/agentbridge/runner.go`：探测（15 秒缓存）、临时沙箱、并发槽、最小环境、工作区副本与快照 diff、JSONL 解析、多智能体接力。
- `internal/agentbridge/scripts.go`：内嵌 CrewAI 协作脚本（任务文件参数传递，不拼 Python 源码）。
- `internal/agentbridge/proc_{unix,windows}.go`：Unix 进程组 / Windows Job Object 进程树清理。
- `agent_bridge_http.go` / `agent_bridge_mesh.go`：HTTP 入口、配置持久化、Mesh 派工单接线与协作客户端入口。

### 安全边界

1. 所有运行时子进程使用独立临时目录；外部 CLI 写模式与宿主 `workdir` 仅 `admin/global_admin` 可请求，且宿主目录只读复制进沙箱副本（跳过 `.git/node_modules/.venv`，最多 800 文件 / 32 MB）。
2. 使用 `platform.MinimalEnv` 最小环境；只有管理员配置 `allowEnv` 的变量名才会透传，配置文件不保存任何密钥。
3. `sandbox.Constrain` 尽力加 CPU/内存/进程数约束；失败时在结果中返回降级原因，不假装隔离成功。当前未实现网络命名空间隔离（外部智能体需要访问模型 API），因此 `AllowNetwork=true`。
4. 超时/取消时清理整棵进程树；输出 2 MB 截断、结果 2.4 万字符截断、并发槽默认 2（1–8）。
5. 组网派工单只允许 `readonly`；写模式在接单端被显式拒绝并回传等待回执。协议不修改 `mesh.Task` 结构，避免旧节点验签失败。

## 3. API 摘要

- `GET /api/agents/bridge`：目录、本机探测、Mesh 能力标签、配置摘要、最近运行历史。
- `POST /api/agents/bridge/run`：`{runtime,prompt,mode,workdir,timeoutSeconds}`；返回沙箱生效项、降级原因、输出、事件、变更文件。
- `POST /api/agents/bridge/swarm`：`{prompt,members:[{runtime,role}]}`，最多 4 步。
- `GET|POST /api/agents/bridge/config`：仅管理员；`runtimePaths`、`timeoutSeconds`（5–600）、`maxConcurrent`（1–8）、`allowEnv`。
- `POST /api/collab/client/agent/run`：安卓/鸿蒙协作客户端用 `X-TSG-Collab-Token` 触发只读执行；`runtime` 留空自动选第一个已安装的可运行运行时。

## 4. 多设备与移动端

- 能力卡：模块开启且运行时已安装时，`/api/mesh/card` 的 `caps` 自动带上 `agentbridge:<runtime>`，多智能体运行时额外带 `multi-agent`。
- 派工单：`POST /api/mesh/tasks/dispatch` 可带 `runtime`、`mode=readonly`、`timeoutSeconds`；网关把指令编码到既有 `Detail`：
  `[agentbridge runtime=codex mode=readonly timeout=120]` + 换行 + 任务内容。
  接单端校验来源仍走既有“已信任 + 老板/管理员”链路，执行后发送 `running`/`waiting` 签名回执。
- Android：`android.bridge` 技能，负载 `{"runtime":"codex","prompt":"...","timeoutSeconds":60}` 或纯文本；调用长超时 200 秒。
- HarmonyOS：`harmony.bridge` 技能，负载格式相同；`TsgApi.agentRun` 同样放宽读超时。

## 5. 已知限制

- 本机未安装对应 CLI / Python 包时，运行会返回明确的安装提示，不会伪造成功；`sweagent/openclaw/agentframework/aider` 仅做生态目录与配置级接入。
- 外部智能体的模型凭据默认不向子进程暴露；需使用 CLI 自身登录态（如 `codex login`），或由管理员在 `allowEnv` 中显式声明变量名。
- 写模式仅支持 Codex CLI（`workspace-write`）与 MetaGPT（无实现模式的反向开关），仍在临时副本内执行；需要把改动合并回原目录时请自行审阅 `filesChanged`。
