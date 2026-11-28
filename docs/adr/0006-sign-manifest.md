# ADR-0006 发布物签清单，不逐文件签

- 状态：已采纳
- 范围：pkg/update、cmd/tsg-sign、release.yml

## 背景

自更新链路原先只有 sha256 校验，而 sha256 与二进制同源（都从 GitHub 拿），
只能防传输损坏，不能防"发布侧被替换"。逐个文件签名则让更新流程多 N 次网络往返与 N 次验签。

## 决策

- 对 `SHA256SUMS-<tag>.txt` 做 Ed25519 分离签名，产出 `SHA256SUMS-<tag>.txt.sig`（base64）。
- 客户端顺序：摘要比对 → 清单验签 → 落盘。信任锚来自 `update.trustedKeys`，支持多锚轮换。
- 发布侧 `cmd/tsg-sign`（keygen/sign/verify），CI 私钥走 Secret `TSG_SIGN_KEY_B64`。

## 后果

- 代价：发布流程多一步签名；密钥管理成为新的运维责任（私钥泄露即发布链失守）。
- 好处：一次验签锁住整批产物；清单可人工复核；密钥轮换不必重签历史产物。

## 被判掉的方案

- 逐文件签名：更新端要为每个平台各验一次，收益与"签清单"相同。
- 只信 TLS：GitHub 账号/发布权限被拿下时 TLS 无从分辨。
