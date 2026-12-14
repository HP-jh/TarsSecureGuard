# 发布签名链（Release Signing）

> 目标：更新链路每一环都"可验证"，而不是"能下载就装"。
> v5.5.84 起支持 Ed25519 + ML-DSA 双签；旧 Ed25519 单签仍可验，双签是增量不是替换。

## 链条

```
GitHub Release
  ├─ tsg-<tag>-<os>-<arch>[.exe]        二进制
  ├─ SHA256SUMS-<tag>.txt               各产物 sha256
  ├─ SHA256SUMS-<tag>.txt.sig           Ed25519(base64) 对清单的分离签名
  └─ SHA256SUMS-<tag>.txt.sig.pq        ML-DSA 对同一份清单的附加签名（可选）
```

后量子签名不是"另一套清单"，而是对同一份 `SHA256SUMS` 的第二个独立签名。客户端
`tsg update apply` 的顺序：

1. 下载二进制到版本目录临时文件，按 `SHA256SUMS` 比对 sha256；
2. 下载 `.sig`，用 `update.trustedKeys` 验 Ed25519；签名里的 Ed25519 身份钥同时给
   ML-DSA 公钥签了绑定消息，换钥/塞钥都过不了这一步；
3. 若 release 带 `.sig.pq`，下载后用 `update.trustedPQKeys` 验 ML-DSA；配置
   `update.requirePQ=true` 时，缺 `.sig.pq` 直接拒装；
4. 任一步失败即拒装，`update.log` 落 `signature-fail` / `signature-missing` /
   `signature-pq-missing`。

## 为什么要签清单

签住清单 = 签住"这批产物由谁发布"，一次验签锁住整条链，不必逐个文件签。
摘要与签名分离，也让清单可以人工复核（内容是可读的 hash 列表）。

后量子附加签名解决的是"现在录走、以后用量子计算机伪造"的长期风险：Ed25519 仍负责
当下身份，ML-DSA 负责抗未来伪造。两者绑定到同一把 Ed25519 身份钥，不能拆开单独替换。

## 配置

`config.json`：

```json
{
  "update": {
    "trustedKeys": ["<base64 Ed25519 公钥>"],
    "trustedPQKeys": ["<base64 ML-DSA 公钥>"],
    "requireSignature": true,
    "requirePQ": false
  }
}
```

四种策略：

| trustedKeys | requireSignature | trustedPQKeys | requirePQ | 行为 |
|---|---|---|---|---|
| 有 | true | 空 | false | 必须有 Ed25519 签名；有 `.sig.pq` 则验，没有也放行 |
| 有 | true | 有 | false | Ed25519 必验；`.sig.pq` 存在就必须匹配钉住的 PQ 钥 |
| 有 | true | 有 | true | Ed25519 与 ML-DSA 都必需，缺一拒装（推荐新部署） |
| 无 | false | 空 | false | 只做 sha256，日志标注未验签（兼容期） |

`requireSignature=true` 但 `trustedKeys` 为空属于配置错误，启动时审计
`UPDATE_SIG_MISCONFIG` 并退回兼容模式，避免把自己锁死。
`trustedPQKeys` 非空但发布物没有 `.sig.pq` 时，按"钉住了就必须出现"处理，直接拒装；
`requirePQ=true` 则连空列表也不放行。`trustedPQKeys` 只有与 `trustedKeys` 同时配置才有
意义：PQ 证明的信任根是 Ed25519 身份钥，没有 Ed25519 锚就无法判断绑定消息是谁签的。

## 生成密钥与签名

```bash
# 生成 Ed25519 + ML-DSA-65 两把私钥（私钥 chmod 600，别进仓库）
go run ./cmd/tsg-sign keygen -out ./keys

# 签名清单（发布侧；不给 -pq-key 就只出 Ed25519，旧客户端仍可验）
go run ./cmd/tsg-sign sign -key ./keys/id_ed25519 \
  -pq-key ./keys/id_mldsa65 -pq-alg mldsa65 \
  -file SHA256SUMS-v5.0.0.txt

# 本地验签（-pq-pub 给出即钉住这把 PQ 钥）
go run ./cmd/tsg-sign verify -pub <base64> \
  -file SHA256SUMS-v5.0.0.txt -sig SHA256SUMS-v5.0.0.txt.sig \
  -pq-sig SHA256SUMS-v5.0.0.txt.sig.pq -pq-pub <base64>
```

ML-DSA 私钥落盘同样是 v2 密钥容器（`TSGKEY` 头 + alg + keyid + 载荷 + 校验和），
不是裸种子。`keygen` 会同时写出 `id_mldsa65.pub`（base64 一行），方便贴进
`trustedPQKeys`。

CI 侧：`release.yml` 在 `Create Release` 之前调用 `cmd/tsg-sign`。私钥来自仓库 Secret
`TSG_SIGN_KEY_B64`（raw 64 字节 Ed25519 私钥的 base64）；后量子私钥来自
`TSG_SIGN_PQ_KEY_B64`，参数集由 `TSG_SIGN_PQ_ALG` 指定（默认 `mldsa65`）。两把钥都在时
给两份 `SHA256SUMS` 生成 `.sig.pq`；只有 Ed25519 时打 `::warning::` 并继续，但 release
强制为 draft——没带 PQ 的发布不该被当成完整发布。

## 轮换

`trustedKeys` / `trustedPQKeys` 都支持多把公钥，新旧并存即可平滑轮换：新钥上线、旧钥
保留一个版本周期后移除。`VerifyDetachedSumsDual` 对任一锚匹配即通过；但 Ed25519 绑定
只认"签名内身份钥"，所以轮换 PQ 钥必须同时用对应 Ed25519 私钥重签绑定，不能只换 PQ 钥。

## 顺带修掉的洞

旧 `verifySHA256` 用本地临时文件名（`.TarsSecureGuard.exe.tmp`）去清单里查摘要，
而清单里写的是发布资产名（`tsg-<tag>-<os>-<arch>`）——永远查不到，更新会在校验环节
静默失败。现在按"资产名 → tag 推导名 → 本地文件名"三级匹配，任一级命中即可。
