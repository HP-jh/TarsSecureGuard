# 发布信任链（v5.8.1）

发布物从"能下载"变成"能复核"需要三件事：**摘要一致、来源可验、内容可追**。
v5.8.1 在既有 Ed25519 + ML-DSA 清单签名之上补齐了 SBOM、确定性发布清单与可复现构建口径。

## 发布资产

| 文件 | 作用 |
|---|---|
| `tsg-<version>-<os>-<arch>[-experimental][.exe]` | Go 纯静态二进制（`CGO_ENABLED=0`） |
| Tauri 安装器 | 桌面客户端外壳与 sidecar |
| `SHA256SUMS-<version>.txt` / `SHA256SUMS.txt` | 所有 `tsg-*` 产物的 SHA-256 列表 |
| `SHA256SUMS-*.sig` / `.sig.pq` | 清单的 Ed25519 / ML-DSA 分离签名 |
| `SBOM.cdx.json` | CycloneDX 1.5 SBOM；零第三方 Go 依赖，`components` 显式为空 |
| `release-manifest.json` | 版本、提交、Go 版本、目标平台、构建参数、产物摘要与 smoke 清单 |

## 生成与校验

```bash
# 本地构建（Linux/macOS），自动写出 dist/ 下的信任链文件
bash scripts/build.sh full

# Windows 构建同样自动生成
pwsh scripts/build.ps1 -Version 5.8.1

# 校验已有产物
go run ./cmd/tsg-release verify -dir dist
```

清单生成是确定性的：不写时间戳，产物按文件名排序，同一输入重复执行逐字节一致。
`tsg-release manifest` 还会生成带版本号的 `SHA256SUMS-<version>.txt`，随后由发布流程
用 `tsg-sign` 对清单签名（见 `docs/RELEASE_SIGNING.md`）。

## 可复现构建

- 固定标志：`-trimpath -buildvcs=false -ldflags "-s -w -X main.version=<ver>"`，`CGO_ENABLED=0`。
- CI 与本地脚本统一 Go 版本（1.27.x）。
- `bash scripts/check-repro.sh` 验证两份不同路径源码构建逐字节一致。
- 仍然存在的边界：不同 Go 小版本/操作系统工具链可能产出不同二进制；发布页记录实际构建环境，复核时以同工具链为准。Tauri 外壳依赖系统 WebView 与打包器，只承诺同平台同工具链可复现，不跨平台逐字节一致。

## Smoke 清单（发布前逐项勾选）

1. 启动二进制后访问 `/health`，确认 `version` 与清单一致。
2. 首次启动生成 `gateway-key.txt`（0600），默认公开密钥通道关闭。
3. 回环同源 `GET /api/client/bootstrap` 返回 `api_key` 与版本。
4. `GET /api/admin/security/status` 返回 `semanticGuard` 模式说明。
5. `POST /api/admin/config` 切换 `semanticGuard.degrade` 后安全总览回显变化。
6. `SHA256SUMS.txt` 与每个产物 `sha256sum` 一致，`.sig` / `.sig.pq` 通过 `tsg-sign verify`。
7. `release-manifest.json`、`SBOM.cdx.json` 随 Release 资产一同发布。

## 排除在信任链之外的边界

- 本地审计锚点与外部锚定不替代发布签名：前者保护运行期日志，后者保护发布物。
- "实验构建"（名称带 `-experimental` 或 `experimental-`）只承诺可编译、可启动，不承诺完整回归或生产可用。
