package main

// v5.5.46：视觉层回归。这一轮把 UI 从"克制的平铺"改成"体检台式"：
// 首屏一块大仪表、卡片有层次、动效只在数据变化时发生。
// 这些属于纯前端资产，check.sh 的门禁看不见，所以用文本断言兜住结构：
// 一旦有人把 hero 删掉、把动效做成无法关闭、或把评分口径改成随机数，测试就红。

import (
	"strings"
	"testing"
)

func TestFrontendHeroPanelExists(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`class="hero-panel" id="hero-panel"`,
		`id="gauge-fill"`,
		`id="gauge-score-num"`,
		// v5.5.83：内联事件改为 data-tsg-* 委派（见 scripts/check-html-events.py），
		// 断言的是"一键体检按钮绑在 runQuickScan 上"这件事，而不是绑定写法。
		`data-tsg-click="runQuickScan"`,
		`id="hero-chips"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("体检台缺少 %q", want)
		}
	}
}

func TestFrontendHeroScoreIsDerivedNotRandom(t *testing.T) {
	html := frontendIndex(t)
	if strings.Contains(html, "Math.random") {
		t.Error("评分不允许用随机数：体检结论必须能对得上真实计数")
	}
	for _, want := range []string{
		`function healthScore(d, audit)`,
		`w: 35, v: rate`,
		`audit.intact ? 1 : 0`,
		`function setGauge(score)`,
		`api/status`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("评分链路缺少 %q", want)
		}
	}
}

func TestFrontendMotionRespectsReducedPreference(t *testing.T) {
	html := frontendIndex(t)
	if !strings.Contains(html, `matchMedia('(prefers-reduced-motion: reduce)')`) {
		t.Error("脚本侧没有读取 prefers-reduced-motion")
	}
	if strings.Count(html, "@media (prefers-reduced-motion: reduce)") < 3 {
		t.Error("样式侧减少动效的分支不足：新加动画没被总闸覆盖")
	}
	if !strings.Contains(html, "if (prefersReducedMotion) return;") {
		t.Error("涟漪没做减动效短路")
	}
}

func TestFrontendNumbersDoNotReplayOnPoll(t *testing.T) {
	html := frontendIndex(t)
	if !strings.Contains(html, "el.dataset.val === String(target)") {
		t.Error("数字动画没做同值跳过：5 秒轮询会让 KPI 反复从 0 滚起")
	}
}

func TestFrontendNoExternalAssets(t *testing.T) {
	html := frontendIndex(t)
	for _, bad := range []string{"fonts.googleapis.com", "cdn.jsdelivr.net", "unpkg.com"} {
		if strings.Contains(html, bad) {
			t.Errorf("引入了外链资源 %q：网关要能离线开页面", bad)
		}
	}
}

func TestFrontendTrendChartHasRenderer(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`function drawTrend()`,
		`function pushTrend(total)`,
		`采样中`,
		`prefersReducedMotion) { paint(1); return; }`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("趋势图缺少 %q：这张卡片可能又退回空白", want)
		}
	}
}

func TestFrontendCommandPaletteIsReal(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`id="cmdk"`,
		`id="cmdk-input"`,
		`role="listbox"`,
		`function cmdkFilter(query)`,
		`localStorage.setItem('tsg_cmdk_recent'`,
		`if (e.key === 'ArrowDown')`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("命令面板缺少 %q", want)
		}
	}
	if strings.Contains(html, "搜索功能开发中") {
		t.Error("命令面板还停在 toast 占位")
	}
}

// 命令面板要覆盖全部页面，不是只索引侧栏那 7 个；页面标题也只能有一个数据源。
func TestFrontendCommandPaletteCoversEveryPage(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`const PAGE_META = [`,
		`const pages = PAGE_META.map(function(m) {`,
		`const meta = PAGE_META.find(m => m.id === page)`,
		`class="cmdk-group"`,
		`'act-copy'`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("命令面板未覆盖全量页面：缺少 %q", want)
		}
	}
	// 页面元数据条数必须 >= 24，且每条的 id 都能在渲染器表里找到
	metaCount := strings.Count(html, "crumb: '")
	if metaCount < 24 {
		t.Errorf("PAGE_META 只有 %d 条，少于页面总数", metaCount)
	}
	for _, id := range []string{"models", "risk", "waf", "logs", "about", "persona", "mcp", "audit"} {
		if !strings.Contains(html, "id: '"+id+"'") {
			t.Errorf("PAGE_META 缺少页面 %s", id)
		}
		// 渲染器表里也要有同名键，否则点到就是占位页
		if !strings.Contains(html, id+": render"+strings.ToUpper(id[:1])+id[1:]) &&
			!strings.Contains(html, id+": render") {
			t.Errorf("页面 %s 没有对应渲染器", id)
		}
	}
}

func TestFrontendScoreReadsAuditChain(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`api/admin/audit/verify`,
		`audit.intact ? 1 : 0`,
		`audit.anchorPermIssue ? 0 : 1`,
		`function healthScore(d, audit)`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("体检评分未接入审计链：缺少 %q", want)
		}
	}
}

func TestFrontendIOSSurfaceRules(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`--r-xl: 32px`,
		`border-radius: 24px`,
		`backdrop-filter: saturate(180%) blur(24px)`,
		`function initTabThumbs()`,
		`class="large-title"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("iOS 视觉层缺少 %q", want)
		}
	}
	if strings.Contains(html, "superellipse(") {
		t.Error("superellipse 在常规半径下更方，已改回大半径圆弧")
	}
}

// 弹窗必须是真的 iOS 抽屉：有抓手、能拖动、过阈值才关、Esc 可退。
func TestFrontendSheetDismissable(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`class="sheet-wrap"`,
		`class="sheet-grab"`,
		`function initSheetDrag(wrap)`,
		`SHEET_DISMISS_PX`,
		`SHEET_DISMISS_V`,
		`el.setPointerCapture(pointerId)`,
		`data-sheet-close`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("抽屉缺少 %q", want)
		}
	}
	if strings.Contains(html, `dlg.style.display = 'flex'`) {
		t.Error("密钥弹窗还是旧的 display=flex 写法，没接到 sheet")
	}
}

// 表格要按 iOS 内嵌分组列表来排：分组标题、44pt 行、内容内缩的分隔线。
func TestFrontendTablesUseInsetGroupedStyle(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`.table-wrap tbody tr {`,
		`background-size: calc(100% - 32px) 0.5px`,
		`.table-wrap tbody tr:last-child { background-image: none; }`,
		`.table-wrap thead th { padding: 10px 16px`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("表格仍是普通样式：缺少 %q", want)
		}
	}
}

// 页面切换用 View Transitions，但要能不支持时瞬时降级，并且记住每页滚动位置。
func TestFrontendRouteTransitionsDegradeGracefully(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`view-transition-name: page`,
		`::view-transition-new(page)`,
		`document.startViewTransition`,
		`!prefersReducedMotion`,
		`pageScrollMemory[pageId]`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("路由过渡缺少 %q", want)
		}
	}
	// 降级分支必须还在：不支持 startViewTransition 时直接 applyRoute
	if !strings.Contains(html, `applyRoute(pageId);`) {
		t.Error("缺少无过渡时的降级路径")
	}
}

// 系统偏好三件套要有对应分支，加载态要有骨架而不是一行"加载中"。
func TestFrontendRespectsSystemAppearance(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`@media (prefers-reduced-transparency: reduce)`,
		`@media (prefers-contrast: more)`,
		`function skeletonTable(rows, cols)`,
		`${skeletonTable(6, 3)}`,
		`${skeletonTable(7, 2)}`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("系统外观适配缺少 %q", want)
		}
	}
}

// ? 要能拉出快捷键说明，且复用同一个 sheet 组件（不是再造一个弹窗）。
func TestFrontendKeyboardShortcutsSheet(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`id="shortcuts"`,
		`class="shortcut-list"`,
		`function openShortcuts()`,
		`e.key === '?'`,
		`openSheet(document.getElementById('shortcuts'))`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("快捷键面板缺少 %q", want)
		}
	}
}

// 手机窄屏：390pt 下首屏不能横向溢出，体检台必须真的收成一列。
// 有个坑：v5.5.47 层的 .hero-panel 把 grid-template-columns 又声明成两列，
// 与 900 断点同优先级、写在后面，直接把断点里的单列盖掉了 —— 390 下 hero
// 仍是 206px+208px，右侧按钮和 chips 被挤出屏幕。所以这里既断言单列存在，
// 也断言它出现在两列声明之后。
func TestFrontendMobileNarrowLayout(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`content="width=device-width, initial-scale=1.0, viewport-fit=cover"`,
		`@supports (padding-top: env(safe-area-inset-top))`,
		`padding-bottom: calc(40px + env(safe-area-inset-bottom))`,
		`.tabs { width: 100%; }`,
		`if (tabs.scrollWidth > tabs.clientWidth + 1)`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("窄屏适配缺少 %q", want)
		}
	}
	twoCol := strings.Index(html, "grid-template-columns: minmax(0,1fr) 208px;")
	oneCol := strings.Index(html, ".hero-panel { grid-template-columns: minmax(0,1fr); padding: 20px 18px; gap: 16px; }")
	if twoCol < 0 {
		t.Fatal("找不到 v5.5.47 层的双列声明，断言失效")
	}
	if oneCol < 0 {
		t.Fatal("找不到窄屏单列声明")
	}
	if oneCol < twoCol {
		t.Error("窄屏单列写在双列之前，会被后者按顺序盖掉，390 下 hero 又变回两列")
	}
}

// 列表行操作：手指左滑和鼠标 hover 必须共用同一层按钮，
// 否则手机和电脑会各长一套 UI。顺带锁住「阻尼/回弹」的实现方式（跟手变量 + 弹簧过渡）。
func TestFrontendRowSwipeActions(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`.list-row { position: relative; overflow: hidden; touch-action: pan-y; }`,
		`.list-row.dragging .row-actions`,
		`transform: translateX(var(--swipe-tx, 100%))`,
		`.list-row:hover .row-actions, .list-row.open .row-actions, .list-row:focus-within .row-actions`,
		`const ROW_SWIPE_TRIGGER = 80`,
		`if (tx < 0) tx = tx * 0.25;`,
		`window._copyModelName`,
		`window._openModelDetail`,
		`id="model-detail"`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("行操作缺少 %q", want)
		}
	}
	// 模型页必须是分组列表而不是表格：table 行没法做跟手的操作层
	if !strings.Contains(html, `class="list-group"`) || !strings.Contains(html, `class="list-row swipe-row"`) {
		t.Error("模型页没有改成带 swipe-row 的分组列表")
	}
}

// 系统通知：只用系统自带通道（Web Notification），桌面和手机同一条 API。
// 这里锁住「权限申请 → 开关 → 发送 → 告警心跳」这条链，避免以后被改成假弹 toast。
func TestFrontendSystemNotifications(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`id="notify-toggle"`,
		`id="notify-state"`,
		`function sendSystemNotice(title, body, tag)`,
		`new Notification(title, { body: body, tag: tag })`,
		`Notification.requestPermission()`,
		`function notifyThrottled(key)`,
		`function startNotifyWatch()`,
		`setInterval(notifyTick, 10000)`,
		`navigator.setAppBadge`,
		`window._sendTestNotice`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("系统通知缺少 %q", want)
		}
	}
	// 不能在后台偷偷用第三方推送端点
	if strings.Contains(html, "firebase") || strings.Contains(html, "onesignal") {
		t.Error("通知只允许走系统自带通道，不能接第三方推送服务")
	}
}

// 首屏友好提示：必须从真实接口字段推导，不能写死「与某某软件冲突」这类文案。
// 这里锁住数据来源、四档严重度、忽略/折叠记忆和两种动作。
func TestFrontendHealthTipsAreEvidenceBased(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`function buildHealthTips(d, audit, av)`,
		`detectedAVs`,
		`dev.diskFree`,
		`st.wafBlockCount`,
		`audit.anchored === false`,
		`notifyEnabled()`,
		`api/admin/av-compat/status`,
		`tip-high`,
		`tip-mid`,
		`tip-low`,
		`tip-ok`,
		`tsg_tips_ignored`,
		`window._tipDismiss`,
		`window._toggleTipsCollapse`,
		`没有需要处理的问题`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("友好提示缺少 %q", want)
		}
	}
	// 不能把提示文案写死成"某款软件"，必须由 detectedAVs 拼出来
	if strings.Contains(html, "可能与火绒冲突") {
		t.Error("冲突提示不允许硬编码，必须由接口里的 detectedAVs 推导")
	}
}

// TestFrontendPermTierCard v5.5.59：策略页权限卡与首屏提示必须来自真实字段，
// 且「管」档口径必须能由用户自己选（deny / confirm 两个值都在）。
func TestFrontendPermTierCard(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		`id="policy-perm"`,
		`function renderPermCard`,
		`function setPermL3`,
		`API.get('/api/status')`,
		`d.permTier`,
		`d.adminScopes`,
		`adminScopes`,
		`「管」档口径`,
		`value="deny"`,
		`value="confirm"`,
		`policy: initPolicy`,
		`perm-observe`,
		`perm-deny`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("权限卡缺少 %q", want)
		}
	}
	// 默认必须是"直接拒"，不能被悄悄改成 confirm
	if !strings.Contains(html, `pt.l3 === 'deny' ? ' selected'`) {
		t.Error("L3 默认选中项必须是 deny")
	}
	// 不允许把档位写成固定三条假数据却没接状态接口
	if !strings.Contains(html, `pt.wouldBlock`) || !strings.Contains(html, `pt.denied`) {
		t.Error("计数必须读真实字段 wouldBlock/denied")
	}
}

// v5.5.83：v5.0 重构留下的 7 个占位页要真正接上后端，且不能回到占位。
func TestFrontendDataPagesWired(t *testing.T) {
	html := frontendIndex(t)

	// 1) 不允许再有页面落回 renderPlaceholder()
	for _, fn := range []string{
		"renderMeter", "renderFallback", "renderSearch", "renderMCP",
		"renderConnectors", "renderModules", "renderGovernance",
	} {
		if strings.Contains(html, "function "+fn+"() { return renderPlaceholder(); }") {
			t.Errorf("%s 又退回占位实现", fn)
		}
	}
	if strings.Contains(html, "return renderPlaceholder();") {
		t.Error("仍有页面直接返回 renderPlaceholder()")
	}

	// 2) 每个页面都要有对应的渲染实现与初始化函数
	for _, want := range []string{
		"function renderMeterPage()", "function initMeter(",
		"function renderFallbackPage()", "function initFallback(",
		"function renderSearchPage()", "function initSearch(",
		"function renderMCPPage()", "async function initMCP(",
		"function renderConnectorsPage()", "function initConnectors(",
		"function renderModulesPage()", "function initModules(",
		"function renderGovernancePage()", "async function govRender(",
		"function renderKB()", "async function initKB(", "function renderAudit()", "async function initAudit(",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("缺少 %q", want)
		}
	}

	// 3) 页面必须在 renderers / inits 两张表里注册，否则命令面板进去还是空
	for _, want := range []string{
		"kb: renderKB,", "kb: initKB,", "audit: initAudit,", "meter: initMeter,", "fallback: initFallback,",
		"modules: initModules,", "connectors: initConnectors,", "mcp: initMCP,",
		"search: initSearch,", "governance: govRender,", "agents: initAgents,",
		"{ id: 'kb', label: '知识与工具'",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("注册表缺少 %q", want)
		}
	}

	// 4) 数据必须来自真实接口，不能写死
	for _, api := range []string{
		"/api/admin/v34/meter", "/api/admin/fallback/status", "/api/admin/modules",
		"/api/admin/v34/connectors", "/api/v1/mcp/marketplace", "/api/v1/mcp/community/sources",
		"/api/search", "/api/admin/tenants/status", "/api/context/memory", "/api/context/info",
		// v5.5.83 双知识库合并后，页面只认统一的那一套：/api/kb/list 不再被页面调用
		// （它是 v1 遗留接口，仍可用），新增 /api/kb/reindex 做"索引可由存储重建"的入口。
		"/api/kb/docs", "/api/kb/stats", "/api/kb/query", "/api/kb/ingest", "/api/kb/delete", "/api/kb/reindex",
		"/api/admin/update/status", "/api/admin/update/check", "/api/admin/update/",
		"/api/admin/hardware/assessment", "/api/admin/device/scan", "/api/agents",
		"/api/admin/audit/verify", "/api/admin/audit-logs", "/api/admin/audit/group-summary", "/api/admin/audit/export",
	} {
		if !strings.Contains(html, api) {
			t.Errorf("没有接 %s", api)
		}
	}

	// 5) 过期标注清零：后端已实现的不能再写「规划中 · v5.5」
	if strings.Contains(html, "规划中 · v5.5") {
		t.Error("仍有「规划中 · v5.5」过期标注")
	}
}

// 首次启动引导在 v5.0 重构时被整块删掉，这里锁住"它真的回来了"。
func TestFrontendOnboardingRestored(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		"function onboardShow()", "window._onbShow", "window._onbSaveKey",
		"window._onbStartDemo", "window._onbFinish", "window._onbSkip",
		"/api/onboarding/apikey", "/api/onboarding/demo", "/api/onboarding/complete",
		"密码至少 32 位", // 现行密钥规则：32-256 字符，旧版 6 位校验已过时
	} {
		if !strings.Contains(html, want) {
			t.Errorf("引导缺少 %q", want)
		}
	}
	// 首启时 401 不能再叠一层密钥弹窗，否则两层互相盖
	if !strings.Contains(html, "if (State.get('firstRun')) { window._onbShow && window._onbShow(); return; }") {
		t.Error("首启时 askGatewayKey 没有让位给引导")
	}
}

// 全站 onclick 目标必须存在，不许留死按钮。
func TestFrontendNoDeadOnclickTargets(t *testing.T) {
	html := frontendIndex(t)
	if strings.Contains(html, "window._loadSecurity(") {
		t.Error("旧死按钮 window._loadSecurity 还在")
	}
	for _, want := range []string{
		"window._refreshSecurity = refreshSecurityPane",
		"window._mcpAct = mcpAct",
		"window._kbQuery = kbQuery",
		"window._kbIngest = kbIngest",
		"window._kbDel = kbDel",
		"window._updateAct = updateAct",
		"window._hwScan = hwScan",
		"window._govTab = govTabSwitch",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("onclick 目标没有挂到 window：%q", want)
		}
	}
}

// TestFrontendDefenseLadderWired —— v5.5.83：防护五层页必须接真接口，且不能退化成静态清单
//
// 这一页的价值全在"现读"：一旦有人把数据写死成常量、或者只画不读接口，
// 面板就会显示一份永远 A 级的假象。所以断言三件事：
//  1. 页面注册、渲染、初始化都在；
//  2. 初始化真的请求 /api/admin/defense/ladder，五层与缺口都有渲染路径；
//  3. 调档/解封/钉扎批准三个写动作走既有接口，且没有新增原生弹窗。
func TestFrontendDefenseLadderWired(t *testing.T) {
	html := frontendIndex(t)
	for _, want := range []string{
		"defense: renderDefensePage,",
		"defense: initDefense,",
		"function renderDefensePage()",
		"async function initDefense()",
		"API.get('/api/admin/defense/ladder')",
		"defenseLayerCard",
		"defenseGapRow",
		"{ id: 'defense', label: '防护设置'",
		// 三个写动作必须走既有接口，不许自己造端点
		"API.post('/api/admin/security/profile'",
		"API.post('/api/admin/iprep/unban'",
		"API.post('/api/admin/mcp/pins/approve'",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("防护体系页缺少 %q", want)
		}
	}
	// 缺口为 0 时不能画成空白：必须给一句"没有该开却关的项"
	if !strings.Contains(html, "当前没有该开却关的项") {
		t.Error("缺口为空时缺少解释文案，会被误读成没加载出来")
	}
	// 总览页要有入口摘要，否则这一层又变成"藏在二级页里"
	if !strings.Contains(html, "fillDefenseStrip()") {
		t.Error("总览页没有挂防护五层摘要")
	}
}

// v5.5.83：运维出口页必须真的接上——后端有接口、前端没入口，等于能力不存在。
// 这条测试盯四件事：导航里有入口、元信息注册、渲染/初始化注册、14 条接口都在清单里。
func TestFrontendOpsApiPageWired(t *testing.T) {
	s := frontendSource(t)
	for _, want := range []string{
		"id: 'opsapi'",
		"opsapi: renderOpsApiPage",
		"opsapi: initOpsApi",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("运维出口页未接上：缺 %q", want)
		}
	}
	// 14 条安全运维接口必须都出现在清单里（9 只读 + 5 写）
	for _, p := range []string{
		"/api/admin/whitelist/status",
		"/api/admin/security/anomaly",
		"/api/admin/security/csp",
		"/api/admin/security/csp/reports",
		"/api/admin/security/quarantine",
		"/api/admin/tripwire/status",
		"/api/admin/selfprotect/status",
		"/api/admin/security/mcp/servers",
		"/api/admin/agent/tokens",
		"/api/admin/security/csp/update",
		"/api/admin/security/quarantine/restore",
		"/api/admin/agent/tokens/revoke",
		"/api/admin/security/mcp/validate",
		"/api/admin/tripwire/scan",
	} {
		if !strings.Contains(s, p) {
			t.Errorf("运维出口缺接口：%s", p)
		}
	}
	// 写动作必须二次确认，并且不能把 JSON 解析失败当空对象发出去
	if !strings.Contains(s, "window.confirm('确认执行") {
		t.Error("写动作缺少二次确认")
	}
	if !strings.Contains(s, "参数不是合法 JSON，未发送") {
		t.Error("写动作缺少坏 JSON 拦截")
	}
}

// 安全中心进页面就得给结论：评级来自 /defense/ladder（与"扫没扫过"无关）。
// 旧实现 initSec360 是空函数，页面一进来只有一句"点击扫描"——33 个控制点
// 早就登记好了，用户却看不到，等于没有。
func TestFrontendSec360ShowsGradeOnInit(t *testing.T) {
	s := frontendSource(t)

	start := strings.Index(s, "async function initSec360()")
	if start < 0 {
		t.Fatal("找不到 initSec360")
	}
	body := s[start:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end]
	}
	if strings.Contains(body, "initSec360() {}") {
		t.Fatal("initSec360 仍是空函数，进页面看不到评级")
	}
	if !strings.Contains(body, "/api/admin/defense/ladder") {
		t.Error("initSec360 没有向五层分级接口取数")
	}
	// ladder 用 counts、security/status 用 gradeCounts，两个名字都得认
	if !strings.Contains(body, "d.gradeCounts || d.counts") {
		t.Error("没有兼容 counts / gradeCounts 两种字段名，会显示成“登记 0 件”")
	}
	if !strings.Contains(body, "data-sec360-placeholder") {
		t.Error("缺少占位判断：扫描换掉内容后仍可能把卡片插到骨架屏上")
	}
	// 扫描还没跑时，也要说清"哪个是权威口径"
	if !strings.Contains(s, "五层评级是实时口径") {
		t.Error("空态文案没交代评级与扫描的关系")
	}
}

// v5.6.2：浏览器云端审计回归。默认配置打开 28 个页面时曾出现 27 个 429、
// 3 个 mesh 404、职业页/防护状态卡在骨架屏、WAF 空日志显示 {"logs":null}。
// 这里锁住前端侧的修复点，防止后续重构又退回旧行为。
func TestFrontendCloudAuditFixes(t *testing.T) {
	s := frontendSource(t)
	for _, want := range []string{
		`security: initSecurity,`,
		`persona: initPersona,`,
		`function initSecurity() { await refreshSecurityPane(); }`,
		`status: [renderSecurity, initSecurity],`,
		`const NAV_PARENTS = {`,
		`{ id: 'policy', icon: 'policy', label: '策略与编排' },`,
		`function pageFromHash()`,
		`window.addEventListener('popstate', syncRouteFromLocation);`,
		`window.addEventListener('hashchange', syncRouteFromLocation);`,
		`if (!opts.fromLocation) {`,
		`_inflight: {},`,
		`if (r.status === 429 && !retried) {`,
		`Retry-After`,
		`raw == null ? [] : [raw]`,
		`window.__tsgMeshFeatureEnabled === false`,
		`page: 'audit'`,
		`if (State.get('pollTimer')) { clearInterval(State.get('pollTimer')); State.set('pollTimer', null); }`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("v5.6.2 前端修复缺失：%s", want)
		}
	}
	// 设置页必须先放 API 密钥等常用入口，模块开关沉到底部
	start := strings.Index(s, "function renderSettings()")
	if start < 0 {
		t.Fatal("找不到 renderSettings")
	}
	body := s[start:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end]
	}
	if strings.Index(body, "API 密钥") > strings.Index(body, "renderModuleSettingsCard()") {
		t.Error("设置页仍把模块卡片放在首位，常用入口被埋了")
	}
	if !strings.Contains(body, "维护与诊断") || !strings.Contains(body, `data-tsg-arg="logs"`) {
		t.Error("设置页缺少低频入口区，运行日志/功能开关/接口能力/关于仍是孤儿页")
	}
}

// 小白友好化：新手要能在三步内找到“密钥、模型、提问”，看不懂的术语和
// 高级选项要有折叠/解释，避免设置页首屏被模块开关和几十家供应商吓住。
func TestFrontendBeginnerFriendly(t *testing.T) {
	s := frontendSource(t)
	for _, want := range []string{
		`{ id: 'guide', icon: 'about', label: '新手指南', badge: '小白' }`,
		`guide: renderGuide,`,
		`guide: initGuide,`,
		`me: ['settings', 'guide',`,
		`function renderGuide()`,
		`3 分钟上手`,
		`常用词翻译`,
		`遇到问题怎么办`,
		`不是 AI 平台的 API Key`,
		`id="starter-card"`,
		`第一次用？从这里开始`,
		`starter-models-note`,
		`chat-suggest-row`,
		`自动选择（推荐）`,
		`settings-fold`,
		`展开 / 收起各平台密钥`,
		`应用管理`,
		`act-guide`,
		// 连续切页时 View Transition 会被浏览器跳过，过渡 Promise 必须接住拒绝
		`vt.finished.then(settle, settle);`,
		`vt.ready.catch(function() {});`,
		`vt.updateCallbackDone.catch(function() {});`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("小白友好化缺少：%s", want)
		}
	}
	// 折叠后关键挂载点仍在，设置页初始化不会找不到容器
	for _, id := range []string{`id="settings-key-card"`, `id="provider-list"`, `id="settings-modules-body"`} {
		if !strings.Contains(s, id) {
			t.Errorf("设置页挂载点丢失：%s", id)
		}
	}
}
