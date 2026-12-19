# TSG UI 重构调研：iOS 26 材质 × 鸿蒙动效 × 双端一致 × Mesh 组网

> 调研基线：`ccb0eeb`（v5.5.81）。本文件是**调研与方案**，不含代码改动。
> 结论先行：现在的问题不是"圆角不够大"，而是四件事没成体系——圆角没有 token 纪律、动效是固定时长而非跟手、手机端只是桌面布局的压缩、Mesh 只存在于设置页的一张说明卡。

---

## 一、现状体检（数字来自代码）

| 维度 | 现状 | 判断 |
|---|---|---|
| 样式规模 | `app.css` 1,972 行；`frontend/*.js` 8 个模块 4,144 行 | 分模块已经做完，改造成本可控 |
| 圆角 | 99 处 `border-radius`，硬编码值 14 种（3/4/5/6/7/8/9/10/11/12/14/16/18/24/26px），token 只覆盖 23 处 | **没有纪律**：8px 一档挤了 7/8/9/10/11 五种写法 |
| 圆角 token | 两套并存：`:root` 是 8/12/16/20，`prefers-color-scheme: light` 分支又覆盖成 11/16/24/32 | 深色下半径比浅色小一圈，同一张卡切换主题会"缩水" |
| 阴影/材质 | `box-shadow` 64 处，`backdrop-filter` 22 处，但玻璃只有 `blur(16px)`，没有饱和度、没有内高光 | 像"磨砂塑料"，不是 iOS 26 的液态玻璃 |
| 动效 | 21 个 `@keyframes`、41 处 `animation`、49 处 `transition`；曲线统一 `cubic-bezier(.4,0,.2,1)`，`--t-spring` 只在浅色分支定义 | 全是**定时动画**，手势一停就断，没有速度继承 |
| 手势 | 仅 `.sheet` 抽屉一处真正跟手（`pointerdown/move/up` + `transform`），另有 2 处 `pointerdown` 关闭提示；`touch-action` 只出现 1 次 | 离手只做阈值判定，回弹固定 420ms → 鸿蒙说的"急刹车" |
| 转场 | 用了 `document.startViewTransition`，但 `view-transition-name` 只有 1 个 | 有转场能力，却没有共享元素，等于整页淡入 |
| 响应式 | 断点只有 620（8 处）/ 768 / 900（3 处）/ 1200；**没有底部 tab bar**，手机端靠汉堡抽屉 | 手机版是"窄了的桌面" |
| 安全区 | `env(safe-area-inset-*)` 5 处，只覆盖 sheet 底部 | 刘海屏/手势条未系统性处理 |
| Mesh 前端 | 只有 `/api/mesh/status` 与 `/api/mesh/schedule` 两个调用；一张状态卡 + 一个"运行 DRF 示例"按钮，输出原始 JSON | **组网在 UI 里等于不存在** |
| Mesh 后端 | 已有 `GET /card`、`POST /join`、`POST /task`、`GET /members`、`GET /status`、`POST /schedule` | 能力齐了，只是没界面 |
| 平台壳 | `src-tauri` 主窗 1280×760、`minWidth 1024`；`android/` 目录**只有一个 README**，没有工程 | "手机版"当前 = 移动浏览器访问同一套 Web |

一句话：**后端能力溢出，前端表达缺位**。

---

## 二、两套参考体系，各取什么

### iOS 26 Liquid Glass（2025 WWDC）

Apple 把这次更新定义为"跨 iOS / iPadOS / macOS / watchOS / tvOS 的统一设计"，核心是一种叫 Liquid Glass 的半透明材质：反射与折射周围内容、随上下文动态变化，并区分"透明型"与"常规型"两种用法（常规型会根据背景明暗自动切换前景色以保证可读）。落到 Web 上能拿的是三件事：

1. **材质分层**：模糊 + 饱和度提升 + 0.5px 半透明描边 + 顶部 1px 内高光，让"浮起"有物理依据；
2. **几何纪律**：大圆角 + 同心圆角（内层半径 = 外层 − 内边距），避免"外圆内方"的廉价感；
3. **形状即曲率**：iOS 的圆角是连续曲率（squircle），不是四分之一圆。

第 3 点现在**能真的做**：`corner-shape: superellipse(4)` 已在 Chrome / Edge 139 起正式发布（含 Android WebView 139），Safari 与 Firefox 仍只有预览版。所以策略是渐进增强——支持的引擎拿 squircle，不支持的退回普通 `border-radius`（半径调大一号，观感接近）。TSG 桌面壳是 WebView2、手机是 Android WebView，两者都吃得下；iOS Safari 走回退。

### HarmonyOS（UX 体验标准 + 动效规范 + 超级终端）

华为的《通用应用 UX 体验标准》写得比多数设计系统更"可执行"，三条直接抄：

1. **转场按设备分工**：手机/折叠屏/平板"层级转场用左右平移 + 弹簧曲线"；电脑/大屏"用淡入淡出"。这正好回答"双端要不要一样"——**语义一样，运动不一样**，不是简单统一。
2. **手势动效三阶段**：跟手阶段（对象必须贴着手指走）→ 离手瞬间（**继承手速**）→ 离手后（弹簧收敛）。官方原话是"离手后速度从 0 开始，就像正在运行的汽车紧急刹车"。
3. **一镜到底**：用共享元素（`geometryTransition`）做转场，点哪张卡就长成哪个页面，而不是整页换掉。Web 的对应物就是 `view-transition-name` + `View Transitions API`。

另外，《超级终端》给了 Mesh UI 一个现成母本：**本机居中，可信设备环绕成环，长按拖到一起即组合**，靠"设备能力画像"推荐可组合场景，全程不需要配对码。TSG 的 `mesh.Card` 就是能力画像，`/api/mesh/members` 就是环绕列表，缺的只是那张图。

---

## 三、要解决的问题，拆成五个判断

### 判断 1：圆角不是"调大"，是重建标尺

现在 8px 附近挤了 5 种值，说明没有人在用 token 思考。做法：

- 重排 8 阶半径：`--r-xs 6 / --r-sm 10 / --r-md 14 / --r-lg 20 / --r-xl 26 / --r-2xl 32 / --r-3xl 40 / --r-pill 999`，并**删掉浅色分支那套覆盖**（主题只改颜色，不改几何）；
- 同心规则写进文档：卡片 26 → 内嵌卡 20 → 内嵌列表 14，差值等于 padding；
- 所有"图形"（圆点、进度环、头像）保留 `50%`，不塞进 token；
- 加门禁：`scripts/check-radius.py` 扫 `frontend/*.css`，硬编码 `border-radius` 值只允许白名单（0/50%/999px/var(...)），新增硬编码直接红。

### 判断 2：材质要"有厚度"，不是只加模糊

三级 elevation + 一层内高光：

- `--e1`（卡片）：`0 1px 2px rgba(0,0,0,.06), 0 8px 24px -18px rgba(0,0,0,.35)` + `inset 0 1px 0 rgba(255,255,255,.06)`；
- `--e2`（悬浮/悬停）：加大扩散、加 `inset` 高光；
- `--e3`（模态/sheet）：最重，配 `backdrop-filter: blur(24px) saturate(180%)`；
- 玻璃边框统一 `0.5px solid color-mix(in oklab, var(--c-border), transparent 30%)`（`color-mix` Chromium 111+，WebView2/Android WebView 均可用）。

### 判断 3：动效必须"跟手 + 继承速度"，否则别做

这是本轮技术含量最高的部分，也是"动画成为交互一部分"的实质：

- 抽出 `frontend/app.9.gesture.js`（新模块，仍走 `go:embed`），提供 `bindDrag(el, {axis, onMove, onRelease, dismissPx, dismissV})`；
- 跟手阶段：`pointermove` 里直接改 `transform`（不排队、不节流），并记录最近 100ms 的速度；
- 离手阶段：**用 `element.animate()` 从当前值补到目标值**，`easing` 由离手速度反推（速度大就少回弹、速度小就多回弹），时长 220–420ms 随速度插值；
- 先把现有 sheet 拖拽换成它（现在就缺速度继承），再复用到：手机横滑切页、日志列表左滑操作、总览下拉刷新。
- 转场按平台分工：`matchMedia('(pointer: coarse)')` → 手机左右平移 + 弹簧；桌面 → 淡入 + 6px 位移。
- 一镜到底只挑三处（少即是多）：体检卡 → 防护体系、模型卡 → 模型详情、Mesh 节点 → 节点详情。

### 判断 4：双端一致 = 一套语义、两套骨架

统一的是**信息架构与页面元数据**，不是像素：

- `PAGE_META` 增加 `mobile: {tab, order}` 字段，侧栏 / 底部 tab / 命令面板 / 面包屑四处同源（现在前三处已同源，底栏是新增的第四处）；
- 手机骨架：底部 5 项 tab（总览 / 防护 / 对话 / 网络 / 我的）+ 顶部大标题 + 内容区；≥900px 回侧栏；
- 触控目标 ≥44×44、`-webkit-tap-highlight-color: transparent`、`overscroll-behavior: contain` 分层；
- 安全区全站化：`padding-bottom: calc(12px + env(safe-area-inset-bottom))` 进底栏与 sheet；
- 900–1100 区间用 72px 图标侧栏，避免 1024 的 Tauri 最小宽度掉进手机骨架。

### 判断 5：Mesh 要有"看得见的网"

网络页从"四张说明卡 + 一个 JSON 输出"重做成三块：

1. **本机身份**：nodeID / agentID / level / endpoint / 公钥指纹前 8 位，一键复制能力卡（`/api/mesh/card` 已带 `X-TSG-Mask: off`，可原样转给对端验签）；
2. **拓扑**：本机居中，`/api/mesh/members` 环绕，SVG 连线按状态上色（Alive 实线 / Suspect 虚线 / Dead 灰），点击节点开详情抽屉；
3. **配对与准入**：粘贴对端卡 → `/api/mesh/join`；任务信封编辑器 → `/api/mesh/task`；桌面端支持"拖设备球到中心"完成 join（超级终端同款手势）。

配对方式按平台给：桌面=粘贴卡/拖拽，手机=粘贴+扫码（`getUserMedia` 需 HTTPS，非 HTTPS 时按钮置灰并写明原因，不假装可用）。设置页那张 mesh 卡改成"跳转到网络页"，删掉原始 JSON。

**这条有一个前置阻塞，需要单独决策**：手机要访问电脑上的网关，监听地址必须从 `127.0.0.1` 放到局域网（`0.0.0.0` 或指定网卡），并解决密钥分发与是否上 HTTPS。这属于**改默认安全姿态**，按项目约定必须先真机验证 + 用户批准，本轮不动。

---

## 四、分批计划（每版单一主题、可回退、过门禁）

| 版本 | 主题 | 关键交付 | 验收 |
|---|---|---|---|
| v5.5.82 | 标尺与材质 | 8 阶半径 + 同心规则 + 三级 elevation + 玻璃内高光 + `corner-shape` 渐进增强 + `check-radius.py` 门禁 | 硬编码圆角归零；浅/深两套截图对比；`check.sh --attacks` ALL PASS |
| v5.5.83 | 动效与手势 | `app.9.gesture.js`（跟手 + 速度继承）；sheet 改造；手机横滑切页；下拉刷新；三处共享元素转场；`prefers-reduced-motion` 全覆盖 | 手势用例（含"离手速度越大回弹越小"）；低动效模式无动画；门禁 |
| v5.5.84 | 双端骨架 | 底部 tab bar + 图标侧栏 + 安全区全站化 + 44px 触控目标 + `PAGE_META.mobile` | 390×844 / 834×1112 / 1600×1000 三视口截图；底部 tab 与侧栏选中态一致 |
| v5.5.85 | Mesh 组网 UI | 本机身份卡 + 拓扑 + 配对/准入 + 任务信封 + 设置页瘦身 | 成员列表与拓扑一致；join 失败有可读原因；未实现能力仍显式标注 |
| v5.5.86 | 收口 | 三端视觉回归脚本（复用本地 Playwright）+ `docs/UI-DESIGN.md` + INDEX 更新 | 三端截图归档；门禁全绿 |

每版都遵守：零第三方 JS/CSS 库、不加构建链（原生 ES + `go:embed`）、前端每文件 ≤800 行、`innerHTML` 与内联事件门禁不放宽。

---

## 五、明确不做 / 需要你拍板的

**不做**：

- 不动默认监听地址、不加 HTTPS、不改 mTLS —— 属安全姿态变更，单独决策；
- 不引入 Tailwind / lit / framer-motion 这类依赖，也不加打包器；
- 不做原生 Android 工程（本轮只做响应式 + PWA 可行性评估）；
- 不在 UI 里把"未实现"包装成"可用"。

**需要拍板**：

1. **手机访问方式**：局域网 HTTP + 密钥（简单，但明文）、局域网 HTTPS 自签（要信任链）、还是先只做本机移动调试？这决定 Mesh UI 的配对面板能到什么程度；
2. **iOS 端要不要进范围**：Safari 没有 `corner-shape` 与完整 View Transitions，只能回退；如果目标是"iOS 上也要好看"，需要额外一轮降级设计；
3. **视觉基调**：现在是深色为主的"控制台"，iOS 26 的液态玻璃在浅色下更出彩。是否把浅色提为主基调（默认跟随系统不变，但截图与文档以浅色为准）。

---

## 附：参考来源

- Apple Newsroom《Apple 推出灵动活泼、赏心悦目的新软件设计》（Liquid Glass 材质与跨平台统一）：https://www.apple.com.cn/newsroom/2025/06/apple-introduces-a-delightful-and-elegant-new-software-design/
- Apple Developer《WWDC25 探索》会话（透明型/常规型 Liquid Glass、随背景切换）：https://developer.apple.com/cn/videos/play/meet-with-apple/201/
- 华为《通用应用 UX 体验标准》2.1.5.1.1（手机左右平移 / 电脑淡入淡出、弹簧曲线）：https://developer.huawei.com/consumer/cn/doc/design-guides/ux-guidelines-general-0000001760708152
- 华为《手势动效》（跟手 / 离手 / 离手后三阶段、物理引擎）：https://developer.huawei.com/consumer/cn/doc/doccenter-ux-design/gesture-animation-0000001797038213
- 华为《动画衔接》（离手继承手速，避免"急刹车"）：https://developer.huawei.com/consumer/cn/doc/harmonyOS-guides/arkts-animation-smoothing/
- 华为《超级终端控制中心》（环形拓扑、拖拽组合、能力画像）：https://developer.huawei.com/consumer/cn/blog/topic/03203189714886389
- Chrome Platform Status：`corner-shape` 自 139 起发布，Safari/Firefox 仅预览：https://chromestatus.com/feature/5357329815699456
- MDN `corner-shape` 兼容性：https://developer.mozilla.org/fr/docs/Web/CSS/Reference/Values/corner-shape-value

---

## 六、v5.5.87 实际落地（用“人话”先跑通，再谈材质）

本文件上文是方案，不等于已实现。v5.5.87 先解决“看不懂、找不到、组网不可用”三件事，不追 Liquid Glass：

| 项 | 落地内容 | 证据 |
|---|---|---|
| 侧栏收敛 | 28 个页面 → 常用 8 项（首页 / 我的设备 / 安全防护 / AI 助手 / 模型与连接 / 知识与工具 / 安全记录 / 设置），其余进“全部功能”（复用 Ctrl K 命令面板） | `frontend/app.1.core.js` 的 `NAV_SECTIONS`、`PAGE_META` |
| 页面命名 | “防护体系 / 运维出口 / 治理面板 / 审计链 / 职业系统 / WAF 日志 / Token 计量”等改成“防护设置 / 接口能力 / 共享状态 / 安全记录 / 角色模板 / 拦截记录 / 用量与费用” | `PAGE_META`、`app.6.chrome.js` 的 `NAV_LABELS` |
| 我的设备 | 新增独立页面 `app.9.network.js`：本机状态、附近设备、已连接、一键开启、搜索、首次“信任并连接”；原始 DRF/QUIC/sidecar 说明收进“高级信息（排查用）”折叠区 | `GET /api/mesh/discover`、`POST /api/mesh/trust`、`POST /api/mesh/discover/scan` |
| 自动发现 | UDP 18891 广播签名能力卡，10 秒一次、35 秒过期；只进“附近设备”，不自动授予任务执行权；用户信任后按公钥指纹钉扎 | `internal/mesh/discovery.go`、`mesh_discovery.go` |
| 桌面客户端 | 关于页新增“下载桌面客户端”入口；Tauri 版本与运行时同步到 5.5.87；发布链 `tauri-action` 改成只构建、不抢建 Release，由最终 `release` job 统一发布 | `src-tauri/Cargo.toml`、`tauri.conf.json`、`.github/workflows/release.yml`、`renderAbout()` |
| 设备页轮询 | 只在“我的设备”页 5 秒轮询，离开页面立即清定时器，避免后台空转和 429 | `renderPage()` 清理 `__tsgMeshTimer` |

仍未做：底部 tab bar、手势速度继承、共享元素转场、拓扑 SVG、二维码配对。它们留在方案里，不冒充已完成。


---

## 七、v5.6.1 实际落地（Windows 本机实测轮）

本轮把第六节列出的“仍未做”5 项与字体/触控/溢出债务一次收口，并在 Windows 本机重新构建运行实测：

| 待升级项 | v5.6.1 落地内容 | 证据 |
|---|---|---|
| 底部 tab bar | `PAGE_META.mobile` 标记主 tab 归属；`MOBILE_TABS` 5 项（首页 / 防护 / AI 助手 / 设备 / 我的）；≤899px 固定底栏 + `safe-area-inset-bottom`；≥900px 隐藏 | `frontend/app.1.core.js`、`frontend/index.html`、`frontend/app.css` 的 `.bottom-nav` |
| 手势速度继承 | 新增 `app.16.gesture.js`：`bindDrag` 记录最近 120ms 采样点；sheet 松手位移 >110px 或速度 >0.55px/ms 关闭，未关闭时按手速 180–420ms 弹簧回位（Web Animations API）；手机左缘滑出侧栏、主 tab 横滑切页、首页下拉刷新；`prefers-reduced-motion` 全部禁用 | `frontend/app.16.gesture.js` |
| 共享元素转场 | `tsgSharedTransition()` 封装 View Transitions：模型列表行 ↔ `#model-detail` body（`tsg-model-N`）；拓扑节点（SVG `<g>`）↔ `#node-detail` body（`tsg-node`）；桌面页面切换淡入 + 6px 位移，手机按 tab 方向左右平移 + 弹簧 | `frontend/app.3.chat-models.js`、`frontend/app.16.gesture.js`、`frontend/app.18.mesh-ui.js`、`frontend/app.css` |
| 拓扑 SVG | 新增 `app.18.mesh-ui.js`：本机居中、已登记成员环绕；状态只用能力卡有效期（有效 / 临期 / 过期）与 `/api/mesh/discover` 连接态，不伪造在线；点击节点打开详情 sheet | `frontend/app.18.mesh-ui.js`、`GET /api/mesh/members`、`GET /api/mesh/discover` |
| 二维码配对 | 新增纯 JS 零依赖二维码编码器 `app.17.qr.js`（Byte 模式、版本 1–10、ECC L/M、RS 纠错、掩码评分），用 jsQR 做往返解码验证；配对码为紧凑 `tsgpair:1:{...}`（节点/指纹/有效期，不含私钥与签名证明），扫码匹配后仍需 `POST /api/mesh/join` 对完整能力卡验签；摄像头扫码仅在安全上下文 + `BarcodeDetector` 可用时启用，否则显式禁用并写明原因；不支持时保留粘贴配对码 | `frontend/app.17.qr.js`、`frontend/app.18.mesh-ui.js` |
| 字体 / 溢出 / 触控 | `:root` 覆盖 Apple 中心字体栈为 Windows/HarmonyOS 现代系统栈（Segoe UI Variable → HarmonyOS Sans SC / MiSans → PingFang SC / YaHei UI），补 `font-optical-sizing`、kerning、tabular-nums；`app.8` 模块行加 `.module-row*` 类，390px 不再横向溢出；≤899px 按钮/输入/切换目标 ≥44px；900–1100px 折叠成 72px 图标侧栏；补齐 `--c-text-1/2/3`、`--c-bg-soft`、`--c-accent`、`--c-warn`、`--c-green`、`--c-red` 旧变量别名 | `frontend/app.css`、`frontend/app.8.data-init.js` |

验证：`bash scripts/check.sh --attacks` 全绿（含 `frontend_bundle_test` 脚本列表/800 行上限、`check-html-events.py` 内联事件 0、innerHTML ≤107、gofmt/vet/test/六目标交叉编译）。版本号统一升至 `5.6.1`。
