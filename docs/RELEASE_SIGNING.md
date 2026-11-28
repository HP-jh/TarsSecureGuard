# 发布签名链（Release Signing）

> 目标：更新链路每一环都"可验证"，而不是"能下载就装"。

## 链条

```
GitHub Release
  ├─ tsg-<tag>-<os>-<arch>[.exe]      二进制
  ├─ SHA256SUMS-<tag>.txt             各产物 sha256
  └─ SHA256SUMS-<tag>.txt.sig         Ed25519(base64) 对清单的分离签名
```

客户端 `tsg update apply`：

1. 下载二进制到版本目录临时文件；
2. 下载清单，用**发布资产名**（`tsg-<tag>-<os>-<arch>`）查摘要并比对 sha256；
3. 下载 `.sig`，用 `update.trustedKeys` 里的公钥验签清单；
4. 任一步失败即拒装，`update.log` 落 `signature-fail` / `signature-missing`。

## 为什么要签清单

签住清单 = 签住"这批产物由谁发布"，一次验签锁住整条链，不必逐个文件签。
摘要与签名分离，也让清单可以人工复核（内容是可读的 hash 列表）。

## 配置

`config.json`：

```json
{
  "update": {
    "trustedKeys": ["<base64 公钥>"],
    "requireSignature": true
  }
}
```

三种策略：

| trustedKeys | requireSignature | 行为 |
|---|---|---|
| 有 | true | 没签名 / 签错 / 无 .sig 资产 → 拒装（推荐） |
| 有 | false | 有签名必须验过；没签名放行但记 `signature-missing` |
| 无 | false | 只做 sha256，日志标注未验签（兼容期） |

`requireSignature=true` 但 `trustedKeys` 为空属于配置错误，启动时审计
`UPDATE_SIG_MISCONFIG` 并退回兼容模式，避免把自己锁死。

## 生成密钥与签名

```bash
# 生成（私钥 chmod 600，别进仓库）
go run ./cmd/tsg-sign keygen -out ./keys

# 签名清单（发布侧）
go run ./cmd/tsg-sign sign -key ./keys/id_ed25519 -file SHA256SUMS-v5.0.0.txt

# 本地验签
go run ./cmd/tsg-sign verify -pub <base64> -file SHA256SUMS-v5.0.0.txt -sig SHA256SUMS-v5.0.0.txt.sig
```

CI 侧：`release.yml` 会在 `Create Release` 之前调用 `cmd/tsg-sign`，
私钥来自仓库 Secret `TSG_SIGN_KEY_B64`（raw 64 字节私钥的 base64）。
未配置该 Secret 时流水线给出 `::warning::` 并继续发布（无 `.sig`），
此时客户端若 `requireSignature=true` 会拒装——这是预期行为：没签名的发布不该被装。

## 轮换

`trustedKeys` 支持多把公钥，新旧并存即可平滑轮换：新钥上线、旧钥保留一个版本周期后移除。
`VerifyDetachedSums` 对任一锚匹配即通过。

## 顺带修掉的洞

旧 `verifySHA256` 用本地临时文件名（`.TarsSecureGuard.exe.tmp`）去清单里查摘要，
而清单里写的是发布资产名（`tsg-<tag>-<os>-<arch>`）——永远查不到，更新会在校验环节
静默失败。现在按"资产名 → tag 推导名 → 本地文件名"三级匹配，任一级命中即可。
