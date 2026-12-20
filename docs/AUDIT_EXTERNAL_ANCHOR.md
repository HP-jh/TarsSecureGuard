# 可选审计外部锚定（v5.8.1）

本地审计链与 `state/audit-anchor.jsonl` 不变。外部锚定是**默认关闭**的增量：
按配置间隔把最近一条本地锚点做成 Ed25519 签名检查点，留本地 JSONL，并可 POST 到外部日志/时间戳服务。

## 为什么需要

本地 HMAC 链与本地锚点能发现普通篡改、尾部截断与整日删除，但拥有宿主机最高权限和密钥的人理论上可以重算整条本地链。
把“某时刻的链根”签名后送到一个独立接收方留存，攻击者事后单独改本地文件就对不上外部记录。

## 配置

```json
{
  "audit": {
    "anchor": {
      "enabled": true,
      "url": "https://anchor.example/ingest",
      "intervalMinutes": 60
    }
  }
}
```

也可经 `POST /api/admin/config` 修改白名单字段：

```json
{
  "audit.anchor.enabled": true,
  "audit.anchor.url": "https://anchor.example/ingest",
  "audit.anchor.intervalMinutes": 60
}
```

- `enabled=false`（默认）：不读写任何外部锚定文件，零配置行为不变。
- `enabled=true`、`url=""`：只写本地签名检查点（`state/audit-external-anchors.jsonl`，0600），可人工导出。
- `enabled=true` 且 `url` 为 http(s)：每次检查点额外 POST JSON；5 秒超时，非 2xx 记为投递失败，不影响本地审计写入。

## 检查点格式

```json
{
  "version": 1,
  "issuer": "tarssecureguard",
  "kind": "audit-anchor-checkpoint",
  "day": "2026-12-20",
  "seq": 42,
  "root": "<本地审计链根>",
  "anchorAt": "2026-12-20T10:00:00Z",
  "anchorMac": "<本地锚点 HMAC>",
  "prevDigest": "<上一条检查点摘要，首条为空>",
  "createdAt": "2026-12-20T10:01:00Z",
  "keyId": "<Ed25519 公钥指纹>",
  "publicKey": "<base64 Ed25519 公钥>",
  "signature": "<base64 Ed25519 签名>"
}
```

- 签名钥由现有审计 HMAC 密钥经域分离 SHA-256 派生，不新增私钥文件；`keyId` 绑定公钥防替换。
- `prevDigest` 串联检查点，删除/换序可被 `internal/auditanchor.VerifyNext` 发现。
- 检查点只含锚点元数据与签名，不含审计明文明细或任何密钥。

## 接口

- `GET /api/admin/audit/anchor/external`：需要 `global_admin` 或 `global_auditor`；返回启用状态、模式（`disabled` / `local_signed` / `remote_push`）、检查点数、最近检查点与最近投递结果。
- `POST /api/admin/audit/anchor/external`：需要 `global_admin`；立即生成（或复用同一本地锚点）并投递一次。投递失败返回 HTTP 502，响应仍带检查点与状态，本地留档不丢。

## 验证边界

- 外部接收方必须独立保存收到的检查点，且不能与网关共用同一台被攻陷的宿主机；否则不增加信任边界。
- 本功能不是可信时间戳服务（TSA），`createdAt` 来自本机时钟。
- 默认关闭，且不改变本地链校验、HMAC 锚点校验、`tsg-audit-verify` 的既有结果。
