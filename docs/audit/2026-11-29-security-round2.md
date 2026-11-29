# 2026-11-29 第二轮安全审计：鉴权面、SSE 与本地文件边界

本轮按“先安全、后功能”的要求，只做安全与底层架构收口，不开新功能。

审计方法不是模式扫描，而是沿真实入口读代码：

- 公开路由与首次启动引导
- SSE 事件流的鉴权、CORS、连接生命周期
- Obsidian / 工具文件读写的路径边界
- 配置、MCP 配置、备份的落盘权限与原子性
- 审计日志的字段清洗与注入面
- 更新签名策略、知识库并发

## 修复清单

### P0：首次启动引导可被远端接管

原实现把整个 `/api/onboarding/` 前缀列为公共路由，`handleOnboardingAPIKey` 不检查来源、不检查是否首次启动，任何能访问网关的进程都能 POST 一个自己的 key，覆盖 `cfg.Security.APIKey`，随后以 `global_admin` 身份进入管理面。原实现还把同一个 key 写进云端 provider 配置。

修复：

- `onboardingOpen` 必须同时满足“本机回环 + `isFirstRun()` + 引导未完成”。
- `isFirstRun` 改为同时判断管理密钥为空/默认占位、云端 key 为空。
- `validOnboardingKey` 要求 32–256 字符、无空白/控制字符、不能是默认值。
- 只设置 `Security.APIKey`，不再把管理密钥写进 OpenAI/DeepSeek provider key。
- `handleOnboardingDemo`、`handleOnboardingComplete` 同样加门；状态读写加锁。

### P0/P1：`/ws/events` 公开事件流

原 `isPublicRoute` 把 `/ws/events` 列为公共路由，且 handler 设置 `Access-Control-Allow-Origin: *`，事件里含拦截事件、来源 IP、命中路由。任意网站可用 EventSource 跨源读取本机安全事件。

修复：

- 从公共路由移除；handler 再校验身份且要求 `id.Global`。
- 删除通配 CORS；只允许同源管理面。
- 增加最大 64 个 SSE 客户端。
- 去掉断开时的 `close(ch)`，避免 `sseBroadcast` 拷贝通道后发送与 close 竞态导致 `send on closed channel` panic。
- `/api/i18n/stream` 同步去掉通配 CORS，复用连接上限。

### P1：本地文件读取边界

- `/api/obsidian/sync`、`/api/obsidian/parse` 接收任意路径并递归读取 `.md`。原 `routeClass` 归为 `app`，普通 user/readonly 也能调用。现归 `admin.write`，只允许 `global_admin`。
- `/api/v1/interop/*` 可接收命令并订阅事件流，原归 `app` 且事件流带通配 CORS。现归 `admin.write`，并去掉通配 CORS。
- `isPathAllowed` 原来只做词法 `filepath.Abs` 比对。允许根里只要有一个符号链接/junction 指向根外，`root/link/passwd` 就能绕过。现先 `EvalSymlinks` 解析已存在部分，不存在的写目标解析最近父目录再拼回；根目录同样规范化后再比对。
- 新增 `TestPathAllowedRejectsSymlinkEscape` 覆盖该绕过。

### P1：配置与备份落盘

- `saveConfig` 直接 `os.WriteFile(..., 0600)`：文件已存在时 0600 不生效，且崩溃可能留下半截配置。现统一 `writeConfigAtomic`：同目录临时文件 + `Sync` + `rename`，失败回退直接写，最后强制 `Chmod 0600`；保存失败写日志。
- `pkg/mcp` 的 MCP 配置可能含 apiKey，原 0644。现 0600。
- `pkg/data` 的备份配置原 0644。现文件 0600、目录 0700。

### P1：审计日志注入与密钥落盘

- `auditV2Write` 原来直接接收调用方 detail；`auditLogT` 也没有清洗。现两个入口统一 `kernel.SanitizeField` + `scrubSecretValues`。
- `logMsg` 统一把 `\r`/`\n` 转义，防日志伪造。

### P1：查询串密钥进入观测

慢请求采样把 `r.URL.RawQuery` 原样写进观测，`?key=`/`?code=` 会落盘。现 `redactedQuery` 只保留参数名，值统一 `<redacted>`。

### P1：更新签名策略静默降级

`requireSignature=true` 但 `trustedKeys` 为空时，原实现把 `RequireSignature` 改成 false，等于“以为开了签名、实际未签名也能装”。现保持 fail-close，只写 `UPDATE_SIG_MISCONFIG` 审计，Apply 阶段拒绝。

### P1：知识库查询数据竞争

`pkg/kb` 的 `Query` 在 `RUnlock` 后仍遍历 `k.chunks`，与并发 `Ingest/DeleteDoc` 竞争。现 scores 与 chunks 遍历放在同一 `RLock` 内，再释放锁排序。

## 验证

- `gofmt -s -l .` 无输出
- `go vet ./...` 通过
- `go test -count=1 ./...` 全绿
- `go test -race -count=1 ./...` 全绿
- `scripts/spec-check.py --baseline scripts/spec-baseline.txt`：无回归
- 新增 `security_v53_test.go`：onboarding 回环/key 校验、SSE 非公共/匿名 403/无 CORS、`redactedQuery`、Obsidian/interop 权限、符号链接逃逸

## 剩余风险

- `pkg/obsidian` 现在只有 `global_admin` 能调用，但 `global_admin` 仍可读任意本地路径；包内没有 allowed roots 校验。
- `/ws/events` 现在要求 `Authorization`/`X-API-Key`，浏览器原生 `EventSource` 不能设置 header；当前前端无消费者，未来要浏览器订阅需另设同源 ticket。
- onboarding 只允许本机回环；反向代理/容器端口映射下 `RemoteAddr` 可能表现为回环，部署侧需注意。
- MCP 市场下载 release 资产仍未校验资产摘要/签名；只有社区 MCP 包走 Ed25519 验签。该项需要与发布产物规范一起收口，不在本轮强行改，避免把现有安装链路直接打断。
- `pkg/data` 备份权限收紧只影响新备份，旧备份不会自动 chmod。
- `pkg/kb` 的锁修复未补并发测试。
