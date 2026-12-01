# 安全基线文档

## 输入校验
- 所有外部输入必须经过严格校验
- 拒绝异常长度与非法字符
- 请求头里"改写语义"的头出现即拒：路径覆盖（`X-Original-URL`/`X-Rewrite-URL`/`X-Original-Host`/`X-HTTP-Host-Override`）、方法覆盖（`X-HTTP-Method`/`X-HTTP-Method-Override`/`X-Method-Override`/`X-Forwarded-Method`），空值同样拒
- 请求体字段扫描按"容器形状"完整遍历：JSON 对象、数组、数组套数组都递归到叶子，字段路径带数组下标（`filters[0].q`）；form 编码的数组型字段名（`q[]`）削掉 `[]` 后按同名可疑键处理
- 字段扫描的边界必须 fail-closed：可疑字段数 >64、JSON 嵌套 >32 层直接拒（`字段超量` / `JSON 嵌套过深`），不静默放行

## 边界检查
- 数组/切片访问前检查索引
- 资源使用设置上限

## 审计与日志
- 关键操作记录审计日志
- 错误信息不泄露内部路径
