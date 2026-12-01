# 模型库与职业编排（Model Library）

> v5.5.19 起生效。模型规格为**厂商文档近似值**，以厂商文档为准；未收录模型按能力标签推导，不编造。

## 为什么要有这一层

网关原本有两套"模型认知"，各管一半：

| 层 | 文件 | 知道什么 | 不知道什么 |
|---|---|---|---|
| 接入事实 | `providers/*.json` | baseURL、协议、模型清单、定价、能力标签 | 这些模型各自擅长什么 |
| 能力标签 | `capabilities.go` | vision / tools / longContext / json / reasoning | 同上；"带 tools"不等于"会写代码" |

于是职业系统（`persona.go`）只能按 `requiredCaps + contextWindowMin` 选模型——「学生」和「开发者」拿到的是同一批候选，用户感知就是"选了职业也没区别"。

`modellib.go` 补第三层：**侧重（strengths）**、**上下文近似值**、**职业×模型组合**、**编排档**，并把职业真正接到 `/api/agent/plan` 的模型提示上。

## 三段结构

### 1. ModelCard（模型卡）

```json
{
  "id": "deepseek/deepseek-chat",
  "provider": "deepseek", "model": "deepseek-chat", "tier": "cloud",
  "caps": ["tools", "json"], "capSource": "registry",
  "strengths": ["code", "cheap", "chinese"],
  "contextLen": 131072, "ready": true,
  "notes": "中文与代码性价比高，日常主力"
}
```

- `caps` 来自注册表 / 用户覆盖 / 名字推断，标注 `capSource`；注册表给不出时按侧重词回填，本地服务兜底 `local-default`（tools，Ollama/LM Studio 都支持函数调用）。
- `ready`：云端看密钥是否配置；本地只有 ollama / lmstudio 会真实探测，其余本地协议标"未就绪"——宁可标未就绪，也不假装可用。
- 侧重词表：`code` `writing` `reasoning` `vision` `cheap` `fast` `privacy` `stable` `chinese`。

### 2. 职业×模型组合（modelCombo）

每个职业 2 组，写法是「主力 + 复核 + 兜底」，各带 `why` 与 `useWhen`：

| 职业 | 组合 | 主力 | 复核 | 兜底 | 成本 |
|---|---|---|---|---|---|
| 学生 | `student.frugal` | deepseek/deepseek-chat | deepseek/deepseek-reasoner | local/qwen2.5-3b | low |
| 学生 | `student.offline` | local/qwen2.5-7b | local/qwen2.5-coder-3b | local/qwen2.5-3b | low |
| 文字创作者 | `writer.draft` | openai/gpt-4o | anthropic/claude-sonnet-4-5 | deepseek/deepseek-chat | mid |
| 文字创作者 | `writer.longform` | google-gemini/gemini-2.5-pro | anthropic/claude-sonnet-4-5 | openai/gpt-4.1 | high |
| 开发者 | `dev.code` | deepseek/deepseek-chat | openai/gpt-4o | local/qwen2.5-coder-3b | low |
| 开发者 | `dev.agent` | anthropic/claude-sonnet-4-5 | openai/o3 | deepseek/deepseek-chat | high |
| 研究者 | `research.deep` | openai/o3 | anthropic/claude-sonnet-4-5 | deepseek/deepseek-reasoner | high |
| 研究者 | `research.long` | google-gemini/gemini-2.5-pro | openai/gpt-4o | deepseek/deepseek-chat | mid |
| 通用 | `general.default` | deepseek/deepseek-chat | — | local/qwen2.5-3b | low |
| 通用 | `general.vision` | openai/gpt-4o | google-gemini/gemini-2.5-flash | deepseek/deepseek-chat | mid |

引用完整性有测试兜底：组合里出现的每个模型 ID 必须真的在模型库里，主力与兜底不能是同一个。

### 3. 编排档（orchestrationProfile）

职业 → 网关内部执行参数，不是一个提示词：

| 职业 | 任务类 | 计划深度 | 步数软上限 | 验证 | 模型改道 | 工具预算 | 成本偏向 |
|---|---|---|---|---|---|---|---|
| 学生 | study | quick | 6 | standard | 0 | 4 | 优先便宜 |
| 文字创作者 | writing | standard | 10 | standard | 1 | 6 | 不在乎价格 |
| 开发者 | code | deep | 16 | strict | 2 | 10 | 偏省 |
| 研究者 | research | deep | 16 | strict | 2 | 8 | 不在乎价格 |
| 通用 | general | standard | 10 | standard | 1 | 6 | 偏省 |

## 接口

- `GET /api/admin/v38/model-catalog?persona=&limit=`
  全库 + 按职业打分，`summary` 带 `total/local/cloud/ready/profile`。
- `GET /api/admin/v38/model-recommend?persona=&task=&limit=`
  返回 `recommended`（带 score 与 why）、`combos`、`profile`、`notes`。
- `POST /api/agent/plan` 响应新增 `orchestration`：职业编排档 + 当前职业首个组合 + 主力/兜底模型 + `overSoftLimit`。

### 真正接进编排的部分

`use_model=true` 生成计划时，取该职业组合里**第一个就绪**的主力模型（不就绪才回落 `auto`），以 `provider/model` 显式路由出计划；审计写 `persona=`、`model=`、`combo=`、`backend=`——回看时能知道"哪个职业用了哪个模型出的计划"。

`maxSteps` 只是软上限：超了不截断计划（截断会悄悄丢步骤），而是回 `overSoftLimit:true` 并提示拆计划。

## 诚实边界

- 上下文长度是近似值（gpt-4o 128k、gpt-4.1 1M、deepseek 131k…），以厂商文档为准。
- 未收录模型不编造侧重：从能力标签推导，`notes` 写明"未收录侧重"。
- 本地服务只有 ollama / lmstudio 会真探测，且探测**有界**：600ms 超时、结果缓存 30 秒（失败也缓存）。`vllm`/`llamacpp`/`localai`/`tgi`/`xinference`/`mlc-llm` 等可配置端点的协议在结构上就不发探测请求，直接标未就绪。
- 为什么不无超时探 localhost：端口被防火墙 DROP（而不是 RST）时，`http.Get` 会一直等，把管理面接口一起拖住；缓存则是为了避免一次 catalog 构建把每个本地 provider 各探一遍、每次请求再探一遍。
- 排序分数只用于相对排序，不对模型做绝对优劣承诺。

## 下一轮候选

- 组合里的"复核模型"目前只是推荐，是否在 `dev.code` 的合并前真正触发一次交叉审阅（会多一次出站调用，要算成本与超时）。
- `modelHops` 与能力改道（`capabilities.go`）尚未合并：目前是两套改道逻辑，需要定优先级。
- 模型库热更新：目前编译进二进制，若要按版本快速更新侧重表，考虑放 `providers/*.json` 同级的 `models/*.json` 并 `go:embed`。
