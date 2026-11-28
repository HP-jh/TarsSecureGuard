# 站点与 GitHub Pages 发布链路

`site/` 里放的是模板，真正的静态站点由 `.github/workflows/render-site.py` 渲染到 `_site/` 再交给 Pages。这篇只记这套链路怎么跑、坏在哪一步查什么。

## 触发条件

- push 到 `main` 且改动落在 `site/**`、`.github/workflows/pages.yml`、`.github/workflows/render-site.py`
- 发布 Release（`release: published`），此时 `GITHUB_REF_NAME` 就是 tag
- 手动 `workflow_dispatch`

## 模板占位符

`site/` 下的 HTML、JSON、XML、TXT、JS、CSS 会被递归渲染，支持五个占位符：

| 占位符 | 来源 |
| --- | --- |
| `{{VERSION}}` | Release 的 `tag_name`，去掉前缀 `v` |
| `{{RELEASE_DATE}}` | Release 的 `published_at`，取前 10 位 |
| `{{ASSETS_TABLE}}` | Release 资产列表（平台 / 架构 / 文件 / 大小，跳过 `SHA256SUMS*`） |
| `{{CHECKSUMS}}` | `SHA256SUMS` 清单正文 |
| `{{RELEASE_NOTES}}` | Release 正文，转义 HTML 后截断 8000 字 |

## 取哪个 Release

按三级顺序挑，先命中先用：

1. `GITHUB_REF_NAME` 是 `v*` 时，查该 tag 的 Release；
2. 用 `git ls-remote --tags --sort=-version:refname origin` 拿版本倒序的 tag，逐个查，跳过只有 tag 没有 Release 的（例如 `v5.1.0-rc.1`）；
3. 都没命中才退到 `/releases/latest`。

只用 `/releases/latest` 会踩坑：它按设计跳过 prerelease，而仓库当前发的是 `v5.0.0-rc.N`，退回去就是几个月前的旧稳定版。Release 列表接口也别用，仓库里有几百条历史 draft，前几页翻不到新版本。

## 本地预览

```bash
GITHUB_TOKEN=<有 repo 读权限的 token> python3 .github/workflows/render-site.py --input site --output _site
```

不带 token 时未认证请求会被 403 rate limit，站点会渲染成占位状态，属于预期行为，不代表脚本坏了。

## 失败怎么查

- 构建第一步就报找不到 `render-site.py`：脚本没入仓，检查文件是否被 `.gitignore` 误伤。
- 页面显示 `v—` 或产物表为空：取 Release 那一步没命中，看 Actions 日志里的 `warn:` / `note:` 行。
- 日志里有 `::warning::仍有未替换占位符`：有占位符名字拼错，或模板里出现了脚本不认识的占位符。

## 两条纪律

- 不要提交 `__pycache__/` 与 `*.pyc`，已在 `.gitignore` 里拦掉；历史上 `.github/workflows/__pycache__/*.pyc` 曾进过仓库，已删除。
- 改占位符名单时，脚本和 `site/` 模板要一起改，否则残留检查会在 Actions 里报警告。
