# 安全基线文档

## 输入校验
- 所有外部输入必须经过严格校验
- 拒绝异常长度与非法字符
- 请求头里"改写语义"的头出现即拒：路径覆盖（`X-Original-URL`/`X-Rewrite-URL`/`X-Original-Host`/`X-HTTP-Host-Override`）、方法覆盖（`X-HTTP-Method`/`X-HTTP-Method-Override`/`X-Method-Override`/`X-Forwarded-Method`），空值同样拒

## 边界检查
- 数组/切片访问前检查索引
- 资源使用设置上限

## 审计与日志
- 关键操作记录审计日志
- 错误信息不泄露内部路径
