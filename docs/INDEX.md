# 文档索引（哪些是权威，哪些只是历史）

这份文件解决的问题：仓库里有 50 多份文档，标题看起来都很"正式"，但它们的**效力完全不同**。把归档的设计稿当现行口径读，会得出错误结论；反过来，漏读矩阵文档又会重复发明规则。

读任何文档前先在这里定位它的档位。

## 一、权威（改代码必须同步改这里，测试会检查）

| 文档 | 管什么 | 谁在检查 |
|---|---|---|
| `DEFAULT_SECURE_MATRIX.md` | 21 项默认安全矩阵 + 五层归位 + **请求链 18 阶段顺序** | `stages_order_test.go`（阶段 ID、层定义缺一项就红） |
| `configuration.md` | 配置项语义，含「数值字段 0 = 默认」清单 | `config_effective_test.go`（缺一项就红） |
| `AUDIT_CHAIN_SPEC.md` | 审计链格式、锚点与 MAC、验签规则 | `audit_*_test.go` |
| `api-reference.md` | 对外 API 口径 | 手工维护（见"待办"） |
| `CODE_STANDARD.md` | 命名、错误形状、注释语言 | `scripts/style-check.py` |
| `spec/_facts.md` | 仓库事实（文件数、行数、接口数） | `scripts/spec-facts.sh`（与工作树不一致就红） |
| `adr/` | 架构决策记录：为什么这么选，改主意要新写一篇 | 人工评审 |

## 二、参考（读懂系统用，不强制同步）

`architecture.md`、`COMPONENTS.md`、`data-persistence.md`、`deployment.md`、`enterprise-interop.md`、`AGENT_COLLAB.md`、`AUTO_LOOP.md`、`COMPATIBILITY.md`、`auto-update.md`、`BARRIER_PLAN.md`、`environment-issue.md`。

这些是"当时的说明"，代码演进后可能落后半步。发现与代码不符时，以代码 + 权威文档为准，并顺手修文档。

## 三、历史（不要当现状读）

`archive/`、`audit/`、`security-audit/`、`AUDIT_2026_11_30.md`，以及 `v*.md` 形式的版本记录。

它们记录的是"当时发生了什么"，包括已经修掉的漏洞、已经推翻的方案。**不要把里面的结论当作现在的行为**——这也正是 `CHANGELOG.md` 只追加不改写的原因。

## 四、跨仓 / 外部

`crownext/`（独立 module，实验线）、`src-tauri/`（桌面壳，与 Web 面是两套 UI，改动要两边同步）。

## 待办

- `api-reference.md` 没有自动校验：`routes.go` 有 158 条 `/api` 路由，文档只覆盖一部分。下一步应加一条测试：路由表里每条都必须出现在文档里（或显式标 `@internal`）。这条没做，是因为补全 158 条描述的工作量远大于机制本身，先记为已知缺口。
