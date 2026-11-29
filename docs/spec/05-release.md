# 05 · 发布规范

## 版本源（必须同步）

- `runtime_globals.go` 的 `version`
- `src-tauri/Cargo.toml`
- `src-tauri/tauri.conf.json`
- `crownext/security/engine.go`（实验线）

四处不一致视为发布阻断。发布前用：

```bash
rg -n '5\.[0-9]+\.[0-9]+' runtime_globals.go src-tauri/Cargo.toml src-tauri/tauri.conf.json crownext/security/engine.go
```

## 版本语义

- `vX.Y.Z`：X = 架构/能力代际，Y = 功能批次，Z = 修复。
- 只改文档/测试不升 Y；安全修复单独升 Z。
- 提交信息里的版本必须与四处版本源一致，不允许“提交写 v5.5、代码仍 5.4.0”。

## 发布前检查

1. `bash scripts/check.sh` 全绿。
2. `go test -race ./...` 通过。
3. `bash scripts/spec-facts.sh` 后提交 `_facts.md`。
4. `CHANGELOG.md` 有对应条目。
5. 二进制/安装器 SHA256 已生成。
6. Release notes 引用 `_facts.md`，不手写统计。

## 产物

- 单文件二进制：linux/darwin/windows（amd64/arm64）+ android。
- Tauri 客户端：NSIS（Windows）、dmg（macOS）、deb/rpm/AppImage（Linux）。
- 安装器带 SHA256；更新器默认关闭，开启前必须换掉占位公钥并完成签名链验证。

## GitHub 工作流限制（必须记住）

GitHub App token 无 `workflows` 权限：任何修改 `.github/workflows/*` 的提交都会被拒绝。  
跨工作流改动必须：

- rebase 到包含目标工作流的远程 tip，使目标树不改 workflow 文件；或
- 用有 `workflows` 权限的凭据单独提交。

发布分支被 force-push 前必须确认远程 tip 与本地目标 SHA，避免把 marker 提交当成版本提交。

## 回滚

- 保留上一版二进制与 SHA256，至少一个版本。
- 配置迁移必须可逆；不可逆迁移先备份并写回滚脚本。
- 发布失败先回滚，再定位；不要在线上直接改配置掩盖。
