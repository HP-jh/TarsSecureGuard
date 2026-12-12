# 杀软误报处置：卡巴斯基（AV_COMPAT）

本文件记录「tsg.exe 一落盘就被判恶意」这件事的真实成因、本轮改动、用户侧处置步骤，以及还没解决的部分。

## 结论先说

误报的主因是代码，不是杀软的误判。v4.7.0 的「安全软件兼容」层在启动时会：

1. 以管理员身份起 PowerShell，参数带「绕过执行策略」；
2. 调 Defender 的排除接口，把自身路径与所在目录加进排除；
3. 再往注册表写一个「InstallPath」信任键；
4. 以上命令全部隐藏窗口执行。

这四步连起来，正好是杀软启发式里「无签名程序启动 → 隐藏执行 → 关闭防护」（MITRE ATT&CK T1562.001）的教科书形态。卡巴斯基判 HEUR:Trojan / HEUR:HackTool，是照规则办事。二进制里因此还留着 `Add-MpPreference` 这类字符串，扫描器不必运行程序就能判定。

## 本轮改了什么（v5.5.82）

- 兼容层改成**只读**：只用 `tasklist` 查安全软件进程，不写注册表、不调 PowerShell、不改任何安全设置。
- 删掉自动排除与「受信任登记」两个写入动作。JSON 里 `defenderExcluded` / `trustedRegistered` 两个字段保留但恒为 `false`，只为不破坏老前端与外部脚本；新增 `autoSystemChange: false` 明确表态。
- 新增 `signed` 字段：Windows 上读自身 PE 的证书表，返回 `present` / `none` / `unknown`。只判断「有没有签名块」，不校验证书链——有签名块不等于证书可信，不能说过头。
- 新增 `manualSteps`：按检测到的厂商给具体路径（卡巴斯基、Defender、360、火绒），把动作交还用户。
- 进程探测加卡巴斯基三个进程名（`avp`、`avpui`、`kavfs`）与 `klnagent`；`isProcessRunning` 改成整行精确比对，避免 `avp` 误命中 `avpui`。
- 前端体检卡的文案同步：不再宣称「已登记为受信任程序」，改为「程序不会自动修改系统安全设置」，检测到卡巴斯基时直接给菜单路径。

验证：交叉编译出的 Windows 二进制里 `Add-MpPreference`、`Set-MpPreference` 出现次数均为 0；`-ExecutionPolicy` 只剩 1 处，来自 `tier1.go` 的智能体 shell 白名单校验（只读判定，不是执行），属于防护逻辑，本轮不动。

## 用户侧处置（卡巴斯基）

程序被拦或文件被删后，按这个顺序做：

1. 先在卡巴斯基「隔离区」把文件恢复，否则原路径上没有文件可排除；
2. 设置 → 安全 → 威胁与排除 → 管理排除项 → 添加 → 选 `tsg.exe` 的完整路径（不同版本措辞略有差异，找「排除项 / 信任区」即可）；
3. 如果仍被拦，把 `tsg.exe` 的 SHA256 与下载来源一起提交误报申诉：<https://opentip.kaspersky.com/>（Kaspersky OpenTIP，选「误报」类型），通常 1–3 个工作日回执；
4. 校验文件没被改动：仓库根目录 `SHA256SUMS.txt` 记录了发布包的哈希，`certutil -hashfile tsg.exe SHA256` 对比即可。

不建议做的：不要把整个下载目录或 `D:\` 加进排除项。排除项是按路径生效的，范围开得越大，真中招时越没有防线。

## 还没解决的部分（下一轮）

- **没有代码签名。** 无签名的未知发布者是「低信誉」的直接来源，这是残余误报的主要成因。需要一张代码签名证书（OV 即可，EV 更省事），签名后再走一次 OpenTIP 申诉，误报率会明显下降。本轮没有证书，不假装已解决。
- **没有 Windows 版本资源。** exe 的属性页现在看不到公司名、产品名、文件版本，用户和杀软都少了一层「这是什么」的判断依据。计划用 `scripts/win/` 下的 rc + manifest 在打包时嵌入，需要 Windows 本机有 `rc.exe` 或 `windres`，本机（Linux）生成不了 `.syso`，所以只留源文件与校验，实测放到 Windows 那轮做。
- **更新器的 PowerShell 落盘执行。** `pkg/update` 会把脚本写到临时目录再用绕过策略执行，形态上接近 dropper。改成「直接替换二进制 + 重启」可以去掉这一段，但会动更新链路，按约定属于要先验证的改动，本轮不动。

## 门禁

- `scripts/check-av-heuristics.py`：扫 `*.go` / `*.js` / `*.ps1` / `*.sh`，命中「改 Defender 排除 / 关实时防护 / 卷影 / 改启动配置 / 批量改防火墙」即失败，已挂进 `scripts/check.sh` 第 3.85 步，并带 `--self-test` 防止门禁自身失效。
- `av_compat_test.go`：源码级断言兼容层不含高危串；断言 `autoSystemChange` 恒 `false`；断言前端不再出现「已登记为受信任程序」这类承诺。

## 参考

- MITRE ATT&CK T1562.001《Impair Defenses: Disable or Modify Tools》：<https://attack.mitre.org/techniques/T1562/001/>
- Kaspersky OpenTIP（样本分析与误报提交）：<https://opentip.kaspersky.com/>
- Microsoft Defender 排除项文档：<https://learn.microsoft.com/defender-endpoint/configure-exclusions-microsoft-defender-antivirus>
