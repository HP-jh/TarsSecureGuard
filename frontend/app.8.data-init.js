'use strict';
/* TarsSecureGuard UI — 模块 8/8：数据接入层与启动初始化
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
// ===================== v5.5.60 数据接入层：通用小件 =====================
// 说明：v5.0 视觉重构时把 7 个页面留成了 renderPlaceholder()，但后端接口一直在跑。
// 这里只做"把已有数据摆出来"，不新增后端能力、不改判定。
function fmtInt(n) {
  if (n === null || n === undefined) return '0';
  const v = Number(n);
  return isNaN(v) ? '0' : v.toLocaleString('zh-CN');
}
function fmtGB(n) {
  if (n === null || n === undefined) return '—';
  return (Number(n)).toFixed(1) + ' GB';
}
function fmtCost(n) {
  const v = Number(n || 0);
  return '$' + (v < 0.01 ? v.toFixed(4) : v.toFixed(2));
}
function metricTile(label, value, sub) {
  return '<div class="card" style="padding:16px 18px">' +
    '<div class="text-xs text-muted">' + escHtml(label) + '</div>' +
    '<div style="font-size:26px;font-weight:650;letter-spacing:-.02em;margin:4px 0 2px">' + value + '</div>' +
    '<div class="text-xs text-muted">' + (sub || '') + '</div></div>';
}
function emptyRow(icon, text, hint) {
  return '<div class="empty-state"><div class="empty-icon">' + icon + '</div><p>' + escHtml(text) +
    (hint ? '<br><span class="text-muted">' + escHtml(hint) + '</span>' : '') + '</p></div>';
}
function pageHeadCard(title, sub, desc) {
  return '<div class="card" style="margin-bottom:14px">' +
    '<div class="card-header"><div class="card-title"><span class="dot"></span>' + escHtml(title) + '</div>' +
    '<span class="text-xs text-muted">' + escHtml(sub) + '</span></div>' +
    (desc ? '<p class="text-sm text-muted">' + escHtml(desc) + '</p>' : '') + '</div>';
}

// ---------------- Token 计量 ----------------
function renderMeterPage() {
  return pageHeadCard('用量与费用', '按天 / 按模型 / 最近调用',
    '数字来自网关自己的计量环（最近 2000 条），不花钱也不是估算；空视图就代表这段时间确实没有调用。') +
    '<div class="grid grid-3" id="meter-metrics" style="margin-bottom:14px">' +
    '<div class="card"><div class="skeleton" style="height:60px"></div></div>'.repeat(3) + '</div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>按天</div>' +
    '<span class="text-xs text-muted" id="meter-day-tag">—</span></div><div id="meter-days"></div></div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>按模型</div></div>' +
    '<div id="meter-models"></div></div>' +
    '<div class="card"><div class="card-header"><div class="card-title"><span class="dot"></span>最近调用</div></div>' +
    '<div id="meter-recent"></div></div>';
}
async function initMeter() {
  const box = document.getElementById('meter-metrics');
  if (!box) return;
  let d;
  try {
    d = await API.get('/api/admin/v34/meter');
  } catch (e) {
    box.innerHTML = '<div class="card" style="grid-column:1/-1">' + emptyRow('📉', '计量读数失败：' + (e && e.message ? e.message : e), '确认当前身份是 admin') + '</div>';
    return;
  }
  const t = d.total || {};
  box.innerHTML =
    metricTile('总调用', fmtInt(t.calls), '错误 ' + fmtInt(t.errors) + ' 次') +
    metricTile('Token 合计', fmtInt(t.total), '输入 ' + fmtInt(t.prompt) + ' / 输出 ' + fmtInt(t.complete)) +
    metricTile('成本', fmtCost(t.cost), '环容量 ' + fmtInt(d.ringSize) + ' 条，已省 ' + fmtInt(d.slimSaved) + ' 条');
  const days = Object.keys(d.byDay || {});
  const daysBox = document.getElementById('meter-days');
  document.getElementById('meter-day-tag').textContent = days.length ? days.length + ' 天有记录' : '暂无';
  if (!days.length) {
    daysBox.innerHTML = emptyRow('📅', '还没有跨天数据', '跑几次对话后这里会出现每天的量');
  } else {
    const max = Math.max.apply(null, days.map(function(k) { return Number((d.byDay[k] || {}).calls || 0); }).concat([1]));
    daysBox.innerHTML = '<div style="display:flex;align-items:flex-end;gap:8px;height:120px;padding:4px 2px">' +
      days.sort().map(function(k) {
        const v = Number((d.byDay[k] || {}).calls || 0);
        const h = Math.max(3, Math.round(v / max * 96));
        return '<div style="flex:1;text-align:center"><div style="height:' + h + 'px;background:var(--c-accent-blue);opacity:.75;border-radius:4px 4px 0 0"></div>' +
          '<div class="text-xs text-muted" style="margin-top:4px">' + escHtml(k.slice(5)) + '</div>' +
          '<div class="text-xs" style="font-weight:600">' + fmtInt(v) + '</div></div>';
      }).join('') + '</div>';
  }
  const mo = document.getElementById('meter-models');
  const list = d.byModel || [];
  mo.innerHTML = list.length ? list.map(function(m) {
    return '<div style="display:flex;justify-content:space-between;gap:10px;padding:8px 0;border-bottom:1px solid var(--c-border)">' +
      '<span class="text-sm">' + escHtml(m.model || m.name || '未命名') + '</span>' +
      '<span class="text-sm text-muted">' + fmtInt(m.calls) + ' 次 · ' + fmtInt(m.total) + ' token · ' + fmtCost(m.cost) + '</span></div>';
  }).join('') : emptyRow('🧮', '还没有按模型统计', '计量环是空的');
  const rc = document.getElementById('meter-recent');
  const recent = d.recent || [];
  rc.innerHTML = recent.length ? recent.slice(0, 10).map(function(r) {
    return '<div style="display:flex;justify-content:space-between;gap:10px;padding:6px 0;border-bottom:1px solid var(--c-border)">' +
      '<span class="text-sm">' + escHtml(r.model || r.model_name || '—') + '</span>' +
      '<span class="text-xs text-muted">' + escHtml(String(r.time || r.ts || '')) + ' · ' + fmtInt(r.total) + ' token</span></div>';
  }).join('') : emptyRow('🕘', '暂无最近调用', '跑一次对话再来');
}

// ---------------- 回退策略 ----------------
function renderFallbackPage() {
  return pageHeadCard('备用模型', '主模型失败时自动切换',
    '连续失败到阈值就换目标；恢复后能自动切回。这里只读当前口径，改口径走 config 的 fallback 段。') +
    '<div class="grid grid-3" id="fallback-metrics" style="margin-bottom:14px">' +
    '<div class="card"><div class="skeleton" style="height:56px"></div></div>'.repeat(3) + '</div>' +
    '<div class="card"><div class="card-header"><div class="card-title"><span class="dot"></span>切换历史</div>' +
    '<span class="text-xs text-muted" id="fallback-hist-tag">—</span></div><div id="fallback-history"></div></div>';
}
async function initFallback() {
  const box = document.getElementById('fallback-metrics');
  if (!box) return;
  let d;
  try { d = await API.get('/api/admin/fallback/status'); }
  catch (e) { box.innerHTML = '<div class="card" style="grid-column:1/-1">' + emptyRow('⚠️', '读取失败：' + (e && e.message ? e.message : e)) + '</div>'; return; }
  box.innerHTML =
    metricTile('总开关', d.enabled ? '已开启' : '已关闭', d.enabled ? '熔断与自动恢复都在生效' : '现在不会自动切换') +
    metricTile('失败阈值', fmtInt(d.threshold), '同一个模型服务连错到这个数才切') +
    metricTile('当前目标', escHtml(d.target || 'local'), d.autoRecover ? '恢复后自动切回原路' : '恢复后不自动切回');
  const hist = d.history || [];
  document.getElementById('fallback-hist-tag').textContent = hist.length ? hist.length + ' 条' : '暂无切换';
  document.getElementById('fallback-history').innerHTML = hist.length ? hist.slice(-8).reverse().map(function(h) {
    return '<div style="display:flex;justify-content:space-between;gap:10px;padding:8px 0;border-bottom:1px solid var(--c-border)">' +
      '<span class="text-sm">' + escHtml(h.from || '?') + ' → ' + escHtml(h.to || '?') + '</span>' +
      '<span class="text-xs text-muted">' + escHtml(String(h.reason || h.time || '')) + '</span></div>';
  }).join('') : emptyRow('🔁', '一次都没切换过', '说明主路一直稳，或者回退还没开');
}

// ---------------- 功能开关 ----------------
function renderModulesPage() {
  return pageHeadCard('功能开关', '按分类的功能清单',
    '这里列出网关实际加载的模块与运行状态。安全底座与核心入口锁定、不可关闭；其余模块可直接开关，外部插件按 manifest 自动生成设置表单。') +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>模块清单</div>' +
    '<span class="text-xs text-muted" id="modules-tag">读取中…</span></div><div id="modules-body"></div></div>' +
    '<div class="card"><div class="card-header"><div class="card-title"><span class="dot"></span>外部插件模块</div>' +
    '<span class="text-xs text-muted">modules.d · SHA-256 钉扎</span></div><div id="modules-extra"></div></div>';
}
async function initModules() {
  const box = document.getElementById('modules-body');
  if (!box) return;
  let d;
  try { d = await API.get('/api/admin/modules'); }
  catch (e) { box.innerHTML = emptyRow('🧩', '读取失败：' + (e && e.message ? e.message : e)); return; }
  const mods = d.modules || [];
  const builtin = mods.filter(function(m) { return m.source !== 'plugin'; });
  const groups = {};
  builtin.forEach(function(m) { (groups[m.category || 'other'] = groups[m.category || 'other'] || []).push(m); });
  const catName = { core: '核心', security: '安全', models: '模型', tools: '工具', other: '其他', agent: '智能体', net: '网络', network: '网络', ops: '运维' };
  document.getElementById('modules-tag').textContent = mods.length + ' 个 · ' +
    mods.filter(function(m) { return m.running; }).length + ' 个运行中';
  box.innerHTML = builtin.length ? Object.keys(groups).map(function(k) {
    return '<div style="margin:6px 0 2px" class="text-xs text-muted">' + escHtml(catName[k] || k) + '</div>' +
      groups[k].map(function(m) {
        const tags = (m.running ? '<span class="tag tag-green">运行中</span>' : '<span class="tag tag-yellow">未运行</span>') +
          (m.locked ? '<span class="tag tag-red" style="margin-left:6px">强制加载</span>' : '') +
          (m.enabled ? '' : '<span class="tag" style="margin-left:6px">已禁用</span>');
        const toggle = '<label class="switch" title="' + escHtml(m.locked ? (m.lockReason || '强制加载，不可关闭') : '开关模块') + '">' +
          '<input type="checkbox" data-module-toggle="' + escHtml(m.id) + '"' + (m.enabled ? ' checked' : '') + (m.locked ? ' disabled' : '') + '>' +
          '<span class="switch-slider"></span></label>';
        return '<div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--c-border)">' +
          '<div><div class="text-sm" style="font-weight:600">' + escHtml(m.name || m.id) + '</div>' +
          '<div class="text-xs text-muted" style="margin-top:2px">' + escHtml(m.description || '') + '</div></div>' +
          '<div style="white-space:nowrap;display:flex;gap:8px;align-items:center">' + tags + toggle + '</div></div>';
      }).join('');
  }).join('') : emptyRow('🧩', '没有模块信息', '后端返回为空');
  if (window._bindModuleToggles) window._bindModuleToggles(box);
  if (window._renderModulesExtra) window._renderModulesExtra(d);
}

// ---------------- 连接器 ----------------
function renderConnectorsPage() {
  return pageHeadCard('连接器', '外部系统适配模板',
    '模板是内置的，参数在配置里填；这里展示每个模板打到哪个端点、要哪几个参数，避免盲配。') +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>已启用实例</div>' +
    '<span class="text-xs text-muted" id="conn-enabled">—</span></div><div id="conn-instances"></div></div>' +
    '<div class="card"><div class="card-header"><div class="card-title"><span class="dot"></span>内置模板</div>' +
    '<span class="text-xs text-muted" id="conn-tag">读取中…</span></div><div id="conn-body"></div></div>';
}
async function initConnectors() {
  const box = document.getElementById('conn-body');
  if (!box) return;
  let d;
  try { d = await API.get('/api/admin/v34/connectors'); }
  catch (e) { box.innerHTML = emptyRow('🔌', '读取失败：' + (e && e.message ? e.message : e)); return; }
  document.getElementById('conn-tag').textContent = (d.templates || []).length + ' 个模板';
  document.getElementById('conn-enabled').textContent = '模块' + (d.module ? '已加载' : '未加载') + ' · 启用 ' + fmtInt(d.enabledNum) + ' 个';
  const inst = d.instances || [];
  document.getElementById('conn-instances').innerHTML = inst.length ? inst.map(function(i) {
    return '<div class="text-sm" style="padding:6px 0;border-bottom:1px solid var(--c-border)">' + escHtml(i.name || i.id || '—') + ' · ' + escHtml(i.category || '') + '</div>';
  }).join('') : emptyRow('📦', '还没有启用的连接器实例', '在 config 的 connectors 段加一条即可');
  box.innerHTML = (d.templates || []).map(function(t) {
    const params = (t.params || []).map(function(p) {
      return '<span class="tag" style="margin:2px 4px 2px 0">' + escHtml(p.name) + (p.required ? ' *' : '') + '</span>';
    }).join('');
    return '<div style="padding:12px 0;border-bottom:1px solid var(--c-border)">' +
      '<div style="display:flex;justify-content:space-between;gap:10px"><span class="text-sm" style="font-weight:600">' + escHtml(t.name || t.id) + '</span>' +
      '<span class="text-xs text-muted">' + escHtml(t.category || '') + (t.noAuth ? ' · 免鉴权' : '') + '</span></div>' +
      '<div class="text-xs text-muted" style="margin:4px 0">' + escHtml(t.description || '') + '</div>' +
      '<div class="text-xs" style="word-break:break-all;opacity:.85">' + escHtml(t.endpoint || '') + '</div>' +
      (params ? '<div style="margin-top:6px">' + params + '</div>' : '') + '</div>';
  }).join('');
}

// ---------------- MCP 工具（市场 + 社区源） ----------------
const MCP_ACTION_LABEL = { download: '下载', enable: '启用', disable: '停用', update: '更新' };
function renderMCPPage() {
  return pageHeadCard('MCP 工具', '生态包与社区源',
    '每个包是一个独立适配器（一平台一仓库），下载后才出现在工具列表。装和启用分开，装完不启用不会自己跑。') +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>市场包</div>' +
    '<span class="text-xs text-muted" id="mcp-tag">读取中…</span></div><div id="mcp-body"></div></div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>社区源</div>' +
    '<span class="text-xs text-muted" id="mcp-src-tag">—</span></div><div id="mcp-sources"></div></div>' +
    '<div class="card"><div class="card-header"><div class="card-title"><span class="dot"></span>工具钉扎</div>' +
    '<span class="text-xs text-muted" id="mcp-pins-tag">—</span></div>' +
    '<p class="text-xs text-muted" style="margin:2px 0 10px">外部 MCP 的工具定义按指纹钉扎：新增或改动即下线待审，不会悄悄换实现。批准是把新定义重新记进基线——先看清再点。</p>' +
    '<div id="mcp-pins"></div></div>';
}
async function initSearch() {
  const q = document.getElementById('search-q');
  if (q) q.addEventListener('keydown', function(ev) {
    if (ev.key === 'Enter') { ev.preventDefault(); doSearch(); }
  });
}
async function initMCP() {
  const box = document.getElementById('mcp-body');
  if (!box) return;
  let list = [], srcs = [];
  try { list = await API.get('/api/v1/mcp/marketplace'); } catch (e) { list = null; }
  try { srcs = await API.get('/api/v1/mcp/community/sources'); } catch (e) { srcs = []; }
  if (!Array.isArray(list)) {
    box.innerHTML = emptyRow('🔗', '市场列表读取失败', '确认当前身份能读 /api/v1/mcp/marketplace');
    return;
  }
  document.getElementById('mcp-tag').textContent =
    list.length + ' 个包 · 已装 ' + list.filter(function(x) { return x.installed; }).length +
    ' · 运行 ' + list.filter(function(x) { return x.running; }).length;
  box.innerHTML = list.map(function(x) {
    const state = x.running ? '<span class="tag tag-green">运行中</span>'
      : (x.enabled ? '<span class="tag tag-blue">已启用</span>'
      : (x.installed ? '<span class="tag tag-yellow">已下载</span>' : '<span class="tag">未安装</span>'));
    const acts = [];
    if (!x.installed) acts.push('<button class="btn btn-primary btn-sm" data-tsg-click="mcpAct" data-tsg-arg="' + escHtml(x.name) + '" data-tsg-arg2="download">下载</button>');
    else {
      acts.push('<button class="btn btn-ghost btn-sm" data-tsg-click="mcpAct" data-tsg-arg="' + escHtml(x.name) + '" data-tsg-arg2="' + (x.enabled ? 'disable' : 'enable') + '">' + (x.enabled ? '停用' : '启用') + '</button>');
      acts.push('<button class="btn btn-ghost btn-sm" data-tsg-click="mcpAct" data-tsg-arg="' + escHtml(x.name) + '" data-tsg-arg2="update">检查更新</button>');
    }
    return '<div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start;padding:12px 0;border-bottom:1px solid var(--c-border)">' +
      '<div style="min-width:0"><div style="display:flex;gap:8px;align-items:center"><span class="text-sm" style="font-weight:600">' +
      escHtml(x.name) + '</span>' + state + (x.hasUpdate ? '<span class="tag tag-yellow">有更新</span>' : '') + '</div>' +
      '<div class="text-xs text-muted" style="margin:4px 0">' + escHtml(x.description || '') + '</div>' +
      '<div class="text-xs text-muted">' + escHtml(x.repo || '') + ' · 工具 ' + (x.tools || []).length + ' 个</div></div>' +
      '<div style="white-space:nowrap;display:flex;gap:6px">' + acts.join('') + '</div></div>';
  }).join('') || emptyRow('📦', '市场还没有包', '检查 config 里的 marketplace 源');
  loadMCPPins();
  document.getElementById('mcp-src-tag').textContent = srcs.length + ' 个源';
  document.getElementById('mcp-sources').innerHTML = (srcs || []).map(function(s) {
    return '<div style="display:flex;justify-content:space-between;gap:10px;padding:8px 0;border-bottom:1px solid var(--c-border)">' +
      '<span class="text-sm">' + escHtml(s.name || s.id) + '</span>' +
      '<span class="text-xs text-muted">' + escHtml(s.type || '') + ' · ' + escHtml(s.trustLevel || '') + ' · ' + fmtInt(s.packageCount) + ' 包</span></div>';
  }).join('') || emptyRow('🌐', '没有社区源', '源列表为空');
}
async function mcpAct(name, action) {
  try {
    await API.post('/api/v1/mcp/marketplace/' + encodeURIComponent(name) + '/' + action, {});
    await initMCP();
  } catch (e) {
    const el = document.getElementById('mcp-tag');
    if (el) el.textContent = '操作失败：' + (e && e.message ? e.message : e);
  }
}
window._mcpAct = mcpAct;

// ---------------- 网页搜索 ----------------
function renderSearchPage() {
  return pageHeadCard('网页搜索', '模型可用的搜索工具',
    '这里走的是给模型用的同一条搜索链路（Bing RSS 兜底 / Serper 可选）。没有配 Serper 时用 RSS，结果一样能看。') +
    '<div class="card" style="margin-bottom:14px">' +
    '<div style="display:flex;gap:8px"><input id="search-q" class="input" placeholder="输入关键词，例如 TSG 权限分档" style="flex:1">' +
    '<button class="btn btn-primary" data-tsg-click="doSearch">搜索</button></div>' +
    '<p class="text-xs text-muted" style="margin-top:8px" id="search-meta">结果来自网关的 webSearch，不经过模型。</p></div>' +
    '<div class="card"><div id="search-results">' + emptyRow('🔎', '还没有搜索', '输入关键词后点搜索') + '</div></div>';
}
async function doSearch() {
  const q = (document.getElementById('search-q') || {}).value || '';
  if (!q.trim()) return;
  const box = document.getElementById('search-results');
  const meta = document.getElementById('search-meta');
  box.innerHTML = '<div class="skeleton" style="height:14px;width:70%;margin:10px 0"></div>';
  try {
    const d = await API.post('/api/search', { query: q.trim() });
    let rows = d.results || (d.organic || []);
    if (d.message) { meta.textContent = '搜索引擎返回：' + d.message; }
    else { meta.textContent = '引擎 ' + (d.engine || 'serper') + ' · ' + rows.length + ' 条结果'; }
    box.innerHTML = rows.length ? rows.map(function(r) {
      return '<div style="padding:10px 0;border-bottom:1px solid var(--c-border)">' +
        '<div class="text-sm" style="font-weight:600">' + escHtml(r.title || '') + '</div>' +
        '<div class="text-xs text-muted" style="margin:3px 0;word-break:break-all">' + escHtml(r.url || r.link || '') + '</div>' +
        '<div class="text-xs" style="opacity:.8">' + escHtml(r.snippet || r.description || '') + '</div></div>';
    }).join('') : emptyRow('🫙', '没有结果', '换个关键词试试');
  } catch (e) {
    box.innerHTML = emptyRow('⚠️', '搜索失败：' + (e && e.message ? e.message : e));
  }
}
window._doSearch = doSearch;

// ---------------- 共享状态（四合一） ----------------
const GOV_TABS = [
  { id: 'overview', label: '共享总览' },
  { id: 'memory', label: '共享记忆' },
  { id: 'info', label: '共享信息' },
  { id: 'chain', label: '安全记录' },
];
let govTab = 'overview';
function renderGovernancePage() {
  return pageHeadCard('共享状态', '共享总览 / 共享记忆 / 共享信息 / 安全记录',
    'v3.2.4 时这四个是独立页面，v5.0 视觉重构后并成一处。数据仍各自走真实接口。') +
    '<div class="card" style="margin-bottom:14px"><div style="display:flex;gap:8px;flex-wrap:wrap" id="gov-tabs">' +
    GOV_TABS.map(function(t) {
      return '<button class="btn ' + (t.id === govTab ? 'btn-primary' : 'btn-ghost') + ' btn-sm" data-tsg-click="govTab" data-tsg-arg="' + escHtml(t.id) + '">' + t.label + '</button>';
    }).join('') + '</div></div>' +
    '<div class="card"><div id="gov-body"><div class="skeleton" style="height:14px;width:60%;margin:10px 0"></div></div></div>';
}
async function govRender() {
  const box = document.getElementById('gov-body');
  if (!box) return;
  document.getElementById('gov-tabs').innerHTML = GOV_TABS.map(function(t) {
    return '<button class="btn ' + (t.id === govTab ? 'btn-primary' : 'btn-ghost') + ' btn-sm" data-tsg-click="govTab" data-tsg-arg="' + escHtml(t.id) + '">' + t.label + '</button>';
  }).join('');
  box.innerHTML = '<div class="skeleton" style="height:14px;width:60%;margin:10px 0"></div>';
  try {
    if (govTab === 'overview') {
      const d = await API.get('/api/admin/tenants/status');
      const tenants = d.tenants || [];
      box.innerHTML =
        '<p class="text-sm">当前身份 <b>' + escHtml((d.viewer || {}).role || '?') + '</b>，可见租户范围 <b>' +
        escHtml((d.viewer || {}).tenant || '*') + '</b>；每日用量上限 <b>' + fmtInt(d.globalTokenCapPerDay) + '</b>。</p>' +
        (tenants.length ? tenants.map(function(t) {
          return '<div style="display:flex;justify-content:space-between;gap:10px;padding:8px 0;border-bottom:1px solid var(--c-border)">' +
            '<span class="text-sm">' + escHtml(t.name || t.id || '—') + '</span>' +
            '<span class="text-xs text-muted">' + fmtInt(t.tokenCapPerDay) + ' token/天 · 用户 ' + fmtInt((t.users || []).length) + '</span></div>';
        }).join('') : emptyRow('🏛️', '还没有租户', '单机模式下只有全局管理员，建租户在 config 的 tenants 段'));
    } else if (govTab === 'memory') {
      const d = await API.get('/api/context/memory');
      const items = d.items || [];
      box.innerHTML = items.length ? items.map(function(m) {
        return '<div style="padding:8px 0;border-bottom:1px solid var(--c-border)"><div class="text-sm">' +
          escHtml(m.text || m.content || JSON.stringify(m)) + '</div>' +
          '<div class="text-xs text-muted">' + escHtml(String(m.time || m.ts || m.scope || '')) + '</div></div>';
      }).join('') : emptyRow('🧠', '共享记忆还是空的', '多智能体协作时写进来的上下文会留在这里');
    } else if (govTab === 'info') {
      const d = await API.get('/api/context/info');
      const items = d.items || [];
      box.innerHTML = '<p class="text-sm text-muted">共 ' + fmtInt(d.count) + ' 条共享信息。</p>' +
        (items.length ? items.map(function(i) {
          return '<div class="text-sm" style="padding:6px 0;border-bottom:1px solid var(--c-border)">' + escHtml(i.key || i.name || '') +
            '：' + escHtml(i.value || i.text || '') + '</div>';
        }).join('') : emptyRow('📄', '没有共享信息', '这一层是给协作方读的结构化键值'));
    } else {
      const d = await API.get('/api/admin/audit/verify');
      box.innerHTML = '<div class="grid grid-2" style="gap:12px">' +
        metricTile('链完整性', d.intact ? '通过' : '未通过', d.intact ? '锚点与日志对得上' : '去安全与审计页看断点') +
        metricTile('锚定日期', fmtInt((d.anchoredDays || d.days || []).length), '每日根哈希一条') + '</div>' +
        '<p class="text-xs text-muted" style="margin-top:10px">深校验与导出在「安全与审计」页有入口；这里只做总览。</p>';
    }
  } catch (e) {
    box.innerHTML = emptyRow('⚠️', '读取失败：' + (e && e.message ? e.message : e));
  }
}
function govTabSwitch(id) {
  govTab = id;
  govRender();
}
window._govTab = govTabSwitch;


// ---------------- 知识库（v5.5.67：一套存储 + 一个索引） ----------------
// 合并前这里并列"内置常识"和"索引库"两块，同一件事给两套事实：
// 内置的搜不到、索引的重启就没。现在只有一套条目，内置的标 builtin 且只读，
// 检索走同一个索引（索引可由存储重建，见 /api/kb/reindex）。
function renderKB() {
  return pageHeadCard('知识库', '一套存储 + 一个索引',
    '知识条目只有一份（内置常识只读；自建的随时增删）。正文支持 Markdown / YAML frontmatter / [[双向链接]] / #标签，可导入 .md 并导出到 Obsidian 或 Notion。') +
    '<div class="grid grid-3" id="kb-metrics" style="margin-bottom:14px">' +
    '<div class="card"><div class="skeleton" style="height:52px"></div></div>'.repeat(3) + '</div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>Markdown 与导出</div>' +
    '<span class="text-xs text-muted">Obsidian Vault / Notion 导入包</span></div>' +
    '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center">' +
    '<input type="file" id="kb-md-file" accept=".md,.markdown,text/markdown" multiple hidden>' +
    '<button class="btn btn-ghost btn-sm" id="kb-md-import-btn">导入 Markdown 文件</button>' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="kbExportMd" data-tsg-arg="obsidian">导出 Obsidian Vault</button>' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="kbExportMd" data-tsg-arg="notion">导出 Notion Markdown</button>' +
    '<button class="btn btn-ghost btn-sm" id="kb-md-preview-btn">预览 Markdown</button></div>' +
    '<div id="kb-md-preview" style="margin-top:10px"></div>' +
    '<p class="text-xs text-muted" id="kb-md-msg" style="margin-top:6px"></p></div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>检索</div>' +
    '<span class="text-xs text-muted" id="kb-q-tag">—</span></div>' +
    '<div style="display:flex;gap:8px"><input class="input" id="kb-q" placeholder="例如 ReDoS / 审计保留" style="flex:1">' +
    '<button class="btn btn-primary" data-tsg-click="kbQuery">检索</button></div>' +
    '<div id="kb-qres" style="margin-top:10px"></div></div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>知识条目</div>' +
    '<span class="text-xs text-muted" id="kb-idx-tag">读取中…</span></div><div id="kb-idx-list"></div>' +
    '<div style="margin-top:10px"><button class="btn btn-ghost btn-sm" data-tsg-click="kbReindex">从存储重建索引</button></div></div>' +
    '<div class="card"><div class="card-header"><div class="card-title"><span class="dot"></span>新增 / 编辑条目</div>' +
    '<span class="text-xs text-muted">POST /api/kb/ingest · Markdown</span></div>' +
    '<input type="hidden" id="kb-edit-id" value="">' +
    '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px">' +
    '<input class="input" id="kb-name" placeholder="标题" style="flex:1;min-width:180px">' +
    '<input class="input" id="kb-cat" placeholder="分类（如 policy）" style="width:180px"></div>' +
    '<textarea class="input" id="kb-content" rows="5" placeholder="正文（支持 Markdown：YAML frontmatter、[[双向链接]]、#标签、列表、代码块）" style="width:100%;resize:vertical"></textarea>' +
    '<div style="display:flex;gap:8px;margin-top:8px"><input class="input" id="kb-tags" placeholder="标签，逗号分隔" style="flex:1">' +
    '<button class="btn btn-primary" data-tsg-click="kbIngest">入库</button></div>' +
    '<p class="text-xs text-muted" id="kb-ingest-msg" style="margin-top:8px"></p></div>';
}
async function initKB() {
  const idxTag = document.getElementById('kb-idx-tag');
  if (!idxTag) return;
  let st = null, docs = null;
  try { st = await API.get('/api/kb/stats'); } catch (e) { st = null; }
  try { docs = await API.get('/api/kb/docs'); } catch (e) { docs = null; }
  const idx = (docs && docs.docs) || [];
  const index = (st && st.index) || {};
  const builtinCount = idx.filter(function(d) { return d.builtin; }).length;
  document.getElementById('kb-metrics').innerHTML =
    metricTile('知识条目', fmtInt(st ? st.entries : idx.length), '内置 ' + fmtInt(builtinCount) + ' 条，只读') +
    metricTile('索引分块', fmtInt(index.chunks || 0), '可由存储重建') +
    metricTile('索引词项', fmtInt(index.terms || 0), '按词面切分');
  idxTag.textContent = idx.length + ' 条';
  document.getElementById('kb-idx-list').innerHTML = idx.length ? idx.map(function(d) {
    const badge = d.builtin ? ' <span class="tag tag-blue" style="margin-left:6px">内置·只读</span>' : '';
    const mdTag = d.format === 'markdown' ? '<span class="tag" style="margin-left:4px">Markdown</span>' : '';
    const acts = d.builtin ? '' : '<div style="white-space:nowrap;display:flex;gap:6px">' +
      '<button class="btn btn-ghost btn-sm" data-tsg-click="kbEdit" data-tsg-arg="' + escHtml(d.id) + '">编辑</button>' +
      '<button class="btn btn-ghost btn-sm" data-tsg-click="kbDel" data-tsg-arg="' + escHtml(d.id) + '">删除</button></div>';
    return '<div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--c-border)">' +
      '<div style="min-width:0"><div class="text-sm" style="font-weight:600">' + escHtml(d.title || d.id) + badge +
      ' <span class="tag" style="margin-left:6px">' + escHtml(d.category || '') + '</span>' +
      '<span class="tag" style="margin-left:4px">L' + fmtInt(d.level) + '</span>' + mdTag + '</div>' +
      '<div class="text-xs text-muted">' + escHtml((d.preview || '').slice(0, 120)) + '</div></div>' + acts + '</div>';
  }).join('') : emptyRow('🧾', '还没有知识条目', '在下面新增一份，或调 POST /api/kb/ingest 导入');
  if (window._initKBMDExtra) window._initKBMDExtra();
}
async function kbQuery() {
  const q = (document.getElementById('kb-q') || {}).value || '';
  const box = document.getElementById('kb-qres');
  if (!q.trim()) return;
  box.innerHTML = '<div class="skeleton" style="height:12px;width:60%"></div>';
  try {
    const d = await API.post('/api/kb/query', { query: q.trim(), topK: 5 });
    const hits = d.hits || [];
    document.getElementById('kb-q-tag').textContent = hits.length + ' 条命中 · ' + fmtInt(d.latencyMs) + 'ms（存储+索引）';
    box.innerHTML = hits.length ? hits.map(function(h) {
      return '<div style="padding:8px 0;border-bottom:1px solid var(--c-border)">' +
        '<div class="text-sm" style="font-weight:600">' + escHtml(h.title || h.entryId || '') + '</div>' +
        '<div class="text-sm text-muted">' + escHtml(h.text || '') + '</div>' +
        '<div class="text-xs text-muted">条目 ' + escHtml(h.entryId || '') + ' · 块 ' + escHtml(h.chunkId || '') +
        ' · 得分 ' + (Number(h.score || 0)).toFixed(2) + '</div></div>';
    }).join('') : emptyRow('🫙', '没有命中', '索引按词面切分，中文长句容易切不准；换成原文里的短词（如「审计」「删除」）再试');
  } catch (e) { box.innerHTML = emptyRow('⚠️', '检索失败：' + (e && e.message ? e.message : e)); }
}
async function kbIngest() {
  const name = (document.getElementById('kb-name') || {}).value || '';
  const cat = (document.getElementById('kb-cat') || {}).value || 'general';
  const content = (document.getElementById('kb-content') || {}).value || '';
  const tags = ((document.getElementById('kb-tags') || {}).value || '').split(',').map(function(x) { return x.trim(); }).filter(Boolean);
  const msg = document.getElementById('kb-ingest-msg');
  if (!name.trim() || !content.trim()) { msg.textContent = '标题和正文都要填'; return; }
  try {
    const editId = ((document.getElementById('kb-edit-id') || {}).value || '').trim();
    const payload = { title: name.trim(), category: cat.trim(), content: content.trim(), tags: tags, level: 1, format: 'markdown' };
    if (editId) payload.id = editId;
    const d = await API.post('/api/kb/ingest', payload);
    msg.textContent = (editId ? '已更新 ' : '已入库 ') + (d.entryId || d.id || '');
    document.getElementById('kb-name').value = '';
    document.getElementById('kb-content').value = '';
    document.getElementById('kb-tags').value = '';
    const eid = document.getElementById('kb-edit-id'); if (eid) eid.value = '';
    await initKB();
  } catch (e) { msg.textContent = '入库失败：' + (e && e.message ? e.message : e); }
}
async function kbReindex() {
  try {
    const d = await API.post('/api/kb/reindex', {});
    toast('索引已重建：' + fmtInt(d.entries) + ' 条条目 / ' + fmtInt((d.index || {}).chunks || 0) + ' 块', 'success');
    await initKB();
  } catch (e) { toast('重建失败：' + (e && e.message ? e.message : e), 'error'); }
}
async function kbDel(id) {
  if (!window.confirm('删掉「' + id + '」？这条和它的索引分块会一起消失。')) return;
  try { await API.post('/api/kb/delete', { id: id }); await initKB(); }
  catch (e) { toast('删除失败：' + humanErrMsg(e && e.status ? e.status : 500), 'error'); }
}
window._kbQuery = kbQuery;
window._kbIngest = kbIngest;
window._kbReindex = kbReindex;
window._kbDel = kbDel;

// ---------------- 设置页：软件更新 ----------------
async function initUpdateCard() {
  const box = document.getElementById('update-body');
  if (!box) return;
  let st = null, chk = null;
  try { st = await API.get('/api/admin/update/status'); } catch (e) { st = null; }
  try { chk = await API.get('/api/admin/update/check'); } catch (e) { chk = null; }
  const tag = document.getElementById('update-tag');
  if (!st) { box.innerHTML = emptyRow('⬆️', '更新状态读不到', '确认当前身份是 admin'); return; }
  const cur = st.current || 'unknown';
  if (tag) tag.textContent = (chk && chk.hasUpdate) ? ('有新版本 ' + chk.latest) : '已是最新';
  box.innerHTML =
    '<p class="text-sm">当前 <b>' + escHtml(cur) + '</b> · 渠道 <b>' + escHtml(st.channel || 'stable') +
    '</b> · 已知稳定版 <b>' + escHtml(st.stable_known || '—') + '</b></p>' +
    (chk && chk.error ? '<p class="text-xs" style="color:var(--c-accent-yellow)">检查更新返回：' + escHtml(chk.error) + '</p>' : '') +
    (chk && chk.hasUpdate
      ? '<p class="text-sm">可以升到 <b>' + escHtml(chk.latest) + '</b>（' + escHtml(chk.assetName || '') + '）。升级会校验签名与校验和，失败可回滚。</p>'
      : '<p class="text-xs text-muted">' + (chk ? '远端没有更高版本。' : '这次没连上远端。') + '</p>') +
    '<div style="display:flex;gap:8px;margin-top:10px">' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="updateAct" data-tsg-arg="check">再检查一次</button>' +
    '<button class="btn btn-primary btn-sm"' + ((chk && chk.hasUpdate) ? '' : ' disabled') + ' data-tsg-click="updateAct" data-tsg-arg="apply">应用更新</button>' +
    '<button class="btn btn-ghost btn-sm"' + ((st.installed && st.active_version) ? '' : ' disabled') + ' data-tsg-click="updateAct" data-tsg-arg="rollback">回滚到上一版</button></div>' +
    '<p class="text-xs text-muted" id="update-msg" style="margin-top:8px">安装目录 ' + escHtml(st.install_root || '') + '</p>';
}
async function updateAct(kind) {
  const msg = document.getElementById('update-msg');
  if (kind !== 'check' && !window.confirm('确认执行「' + kind + '」？这会替换当前安装，失败可回滚。')) return;
  if (msg) msg.textContent = '执行中…';
  try {
    const d = await API.post('/api/admin/update/' + kind, {});
    if (msg) msg.textContent = '结果：' + JSON.stringify(d).slice(0, 200);
    await initUpdateCard();
  } catch (e) {
    if (msg) msg.textContent = '失败：' + (e && e.message ? e.message : e);
  }
}
window._updateAct = updateAct;

// ---------------- 设置页：硬件体检 ----------------
async function initHardwareCard() {
  const box = document.getElementById('hw-body');
  if (!box) return;
  let d = null;
  try { d = await API.get('/api/admin/hardware/assessment'); } catch (e) { d = null; }
  if (!d) { box.innerHTML = emptyRow('🖥️', '硬件评估读不到', '确认当前身份是 admin'); return; }
  const sc = d.scores || {};
  const grade = d.grade || '—';
  const color = { A: 'var(--c-accent-green)', B: 'var(--c-accent-green)', C: 'var(--c-accent-yellow)', D: 'var(--c-accent-red)' }[grade] || 'var(--c-text-2)';
  const cpu = d.cpu || {}, mem = d.memory || {}, disk = d.disk || {};
  box.innerHTML =
    '<div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap">' +
    '<div style="font-size:42px;font-weight:700;color:' + color + '">' + escHtml(grade) + '</div>' +
    '<div class="text-sm">CPU ' + escHtml(cpu.model || '') + ' · ' + fmtInt(cpu.cores) + ' 核<br>' +
    '内存 ' + fmtGB(mem.physicalGB) + ' · 磁盘剩 ' + fmtGB(disk.freeGB) + ' / ' + fmtGB(disk.totalGB) + '<br>' +
    '<span class="text-xs text-muted">总分 ' + fmtInt(sc.total) + '（CPU ' + fmtInt(sc.cpu) + ' / 内存 ' + fmtInt(sc.memory) +
    ' / 磁盘 ' + fmtInt(sc.disk) + ' / GPU ' + fmtInt(sc.gpu) + '）</span></div></div>' +
    ((d.advice || []).length ? (d.advice || []).slice(0, 3).map(function(a) {
      return '<p class="text-xs" style="margin-top:8px">• <b>' + escHtml(a.area || '') + '</b>：' + escHtml(a.recommendation || '') + '</p>';
    }).join('') : '') +
    '<div style="display:flex;gap:8px;margin-top:10px">' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="hwScan">重新扫描设备</button></div>' +
    '<p class="text-xs text-muted" id="hw-msg" style="margin-top:8px">' + escHtml(d.timestamp || '') + '</p>';
}
async function hwScan() {
  const msg = document.getElementById('hw-msg');
  if (msg) msg.textContent = '扫描中…';
  try {
    const d = await API.post('/api/admin/device/scan', {});
    const recs = d.recommendations || [];
    if (msg) msg.textContent = recs.length ? ('推荐 ' + recs.length + ' 个本地模型，已按硬件排序') : '扫描完成，没有推荐';
    await initHardwareCard();
  } catch (e) { if (msg) msg.textContent = '扫描失败：' + (e && e.message ? e.message : e); }
}
window._hwScan = hwScan;

// ---------------- 智能体：读真实清单 ----------------
async function initAgents() {
  const box = document.getElementById('agents-body');
  if (!box) return;
  let d = null;
  try { d = await API.get('/api/agents'); } catch (e) { d = null; }
  const list = (d && d.agents) || [];
  if (!list.length) { box.innerHTML = emptyRow('🤖', '没有读到智能体清单', '确认 /api/agents 可访问'); return; }
  box.innerHTML = '<div class="grid grid-3">' + list.map(function(a) {
    return '<div class="card" style="margin:0;cursor:pointer" data-tsg-click="nav" data-tsg-arg="chat">' +
      '<div class="card-header"><div class="card-title"><span class="dot"></span>' + escHtml(a.icon || '🤖') + ' ' + escHtml(a.name || a.id) + '</div>' +
      (a.builtIn ? '<span class="tag tag-blue">内置</span>' : '') + '</div>' +
      '<p class="text-sm text-muted">' + escHtml(a.description || '') + '</p></div>';
  }).join('') + '</div>';
}

// ---------------- 首次启动引导（v4.27.0 的原样恢复，按现行密钥规则改校验） ----------------
let onbStep = 1;
function onbEl(id) { return document.getElementById(id); }
function onboardShow() {
  if (onbEl('tsg-onb')) return;
  const wrap = document.createElement('div');
  wrap.id = 'tsg-onb';
  wrap.style.cssText = 'position:fixed;inset:0;z-index:10000;display:flex;align-items:center;justify-content:center;background:rgba(0,0,0,.72);backdrop-filter:blur(6px)';
  wrap.innerHTML =
    '<div style="width:min(460px,92vw);background:var(--c-bg-1,#15171c);border:1px solid var(--c-border,#2a2e36);border-radius:16px;padding:22px 22px 18px">' +
    '<div style="display:flex;gap:12px;align-items:center;margin-bottom:14px">' +
    '<div style="width:38px;height:38px;border-radius:11px;background:linear-gradient(135deg,#58a6ff,#bc8cff);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:800">T</div>' +
    '<div><div style="font-size:16px;font-weight:700">欢迎使用 TarsSecureGuard</div>' +
    '<div class="text-xs text-muted">3 步搞定，30 秒跑起来</div></div></div>' +
    '<div style="display:flex;gap:6px;align-items:center;margin-bottom:14px">' +
    '<span class="onb-dot" id="onb-d1" style="width:22px;height:22px;border-radius:50%;background:#58a6ff;color:#fff;font-size:11px;display:flex;align-items:center;justify-content:center">1</span>' +
    '<span style="flex:1;height:2px;background:#2a2e36"></span>' +
    '<span class="onb-dot" id="onb-d2" style="width:22px;height:22px;border-radius:50%;background:#2a2e36;color:#8b949e;font-size:11px;display:flex;align-items:center;justify-content:center">2</span>' +
    '<span style="flex:1;height:2px;background:#2a2e36"></span>' +
    '<span class="onb-dot" id="onb-d3" style="width:22px;height:22px;border-radius:50%;background:#2a2e36;color:#8b949e;font-size:11px;display:flex;align-items:center;justify-content:center">3</span></div>' +
    '<div id="onb-s1"><div class="text-sm" style="font-weight:600;margin-bottom:6px">设置控制台密码</div>' +
    '<p class="text-xs text-muted" style="margin-bottom:8px">设一个只有你知道的密码，至少 32 位。它只用于打开这个控制台，不是外面模型服务的 Key。</p>' +
    '<input class="input" id="onb-key" type="password" placeholder="至少 32 位，建议用密码管理器生成" style="width:100%">' +
    '<p class="text-xs" id="onb-e1" style="color:var(--c-accent-red);margin-top:6px"></p>' +
    '<div style="display:flex;justify-content:space-between;align-items:center;margin-top:14px">' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="onbSkip">先跳过</button>' +
    '<button class="btn btn-primary" data-tsg-click="onbSaveKey">保存并继续 →</button></div></div>' +
    '<div id="onb-s2" style="display:none"><div class="text-sm" style="font-weight:600;margin-bottom:6px">一键启用常用功能</div>' +
    '<p class="text-xs text-muted" style="margin-bottom:8px">自动把常用能力打开：对话、云端模型、网页搜索、请求拦截、监控看板。样样都能一键关掉。</p>' +
    '<p class="text-xs" id="onb-e2" style="color:var(--c-accent-red);margin-bottom:6px"></p>' +
    '<div style="display:flex;justify-content:space-between;margin-top:14px">' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="onbBack" data-tsg-arg="1">← 返回</button>' +
    '<button class="btn btn-primary" data-tsg-click="onbStartDemo">一键开启 🚀</button></div></div>' +
    '<div id="onb-s3" style="display:none"><div class="text-sm" style="font-weight:600;margin-bottom:6px">好了</div>' +
    '<p class="text-xs text-muted" style="margin-bottom:8px">密码已保存，常用功能已开启。首页会先把真实体检结果摆出来，红黄都带一句话怎么修。</p>' +
    '<div style="display:flex;justify-content:space-between;margin-top:14px">' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="onbBack" data-tsg-arg="2">← 返回</button>' +
    '<button class="btn btn-primary" data-tsg-click="onbFinish">进入控制台 →</button></div></div>' +
    '</div>';
  document.body.appendChild(wrap);
  onbStep = 1;
}
function onbGo(step) {
  onbStep = step;
  [1, 2, 3].forEach(function(i) {
    const el = onbEl('onb-s' + i); if (el) el.style.display = i === step ? '' : 'none';
    const dot = onbEl('onb-d' + i);
    if (dot) {
      dot.style.background = i <= step ? '#58a6ff' : '#2a2e36';
      dot.style.color = i <= step ? '#fff' : '#8b949e';
    }
  });
}
async function onbSaveKey() {
  const key = (onbEl('onb-key') || {}).value || '';
  const err = onbEl('onb-e1');
  if (key.length < 32) { err.textContent = '密码至少 32 位（当前 ' + key.length + ' 位）'; return; }
  err.textContent = '';
  try {
    await API.post('/api/onboarding/apikey', { key: key });
    State.set('apiKey', key);
    localStorage.setItem('tsg_api_key', key);
    onbGo(2);
  } catch (e) {
    err.textContent = '保存失败：' + (e && e.message ? e.message : e);
  }
}
async function onbStartDemo() {
  const err = onbEl('onb-e2');
  err.textContent = '';
  try {
    const d = await API.post('/api/onboarding/demo', {});
    onbGo(3);
    if (d && d.output) err.textContent = '';
  } catch (e) {
    err.textContent = 'Demo 开启失败：' + (e && e.message ? e.message : e) + '（不影响使用，可稍后手动开）';
  }
}
async function onbFinish() {
  try { await API.post('/api/onboarding/complete', {}); } catch (e) {}
  const el = onbEl('tsg-onb');
  if (el) el.remove();
  State.set('firstRun', false);
  renderPage();
}
function onbBack(step) { onbGo(step); }
function onbSkip() {
  const el = onbEl('tsg-onb');
  if (el) el.remove();
  State.set('firstRun', false);
}
window._onbShow = onboardShow;
window._onbSaveKey = onbSaveKey;
window._onbStartDemo = onbStartDemo;
window._onbFinish = onbFinish;
window._onbBack = onbBack;
window._onbSkip = onbSkip;

// ===================== Initialize =====================
document.addEventListener('DOMContentLoaded', async function() {
  // 桌面模式：先从 Tauri 壳取网关密钥与基址，再发起任何 API 请求
  await desktopBootstrap();

  // 检测首次运行
  if (document.body.getAttribute('data-first-run') === '1') {
    State.set('firstRun', true);
    // v5.5.60：v4.27.0 的三步引导在 v5.0 重构时被整块删了，这里按现行密钥规则恢复
    setTimeout(function() { if (State.get('firstRun')) window._onbShow(); }, 600);
  }

  // 初始化语言
  const savedLang = localStorage.getItem('tsg_lang') || 'zh';
  State.set('lang', savedLang);
  const stLang = document.getElementById('st-lang');
  if (stLang) stLang.value = savedLang;

  initTheme();
  renderNav();
  renderPage();
  startNotifyWatch(); // 开通系统通知后，页面在后台也能收到 拦截/失败/掉线告警

  // 加载初始状态 + 版本同步
  syncVerBadge();
  API.get('/api/status').then(data => {
    State.set('status', data);
    const badge = document.getElementById('ver-badge');
    if (badge) badge.textContent = 'v' + (data.version || '?');
    const sb = document.getElementById('status-badge');
    if (sb) sb.className = 'status-badge online';
    const st = document.getElementById('status-text');
    if (st) st.textContent = t('status.online');
  }).catch(() => {
    const badge = document.getElementById('status-badge');
    if (badge) badge.className = 'status-badge offline';
    const st = document.getElementById('status-text');
    if (st) st.textContent = t('status.offline');
  });
});
