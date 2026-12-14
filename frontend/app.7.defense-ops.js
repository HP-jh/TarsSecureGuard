'use strict';
/* TarsSecureGuard UI — 模块 7/8：页面：防护体系五层与运维出口
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
// ===================== v5.5.67 防护体系：五层 =====================
// 后端 /api/admin/defense/ladder 是唯一数据源：五层 × 33 个控制点的实时状态。
// 这个页面只做两件事：把"哪层薄"一眼看出来、把"哪件关了"点名并给修复入口。
// 刻意不做开关：改判定要走策略页/设置页，面板不提供"一键全开"——
// 那会把"我知道风险我要松一点"的自由也一起关掉。
const DEFENSE_STATE_META = {
  always:  { label: '强制', color: 'var(--c-accent-green)' },
  on:      { label: '生效', color: 'var(--c-accent-green)' },
  observe: { label: '观察', color: 'var(--c-accent-yellow)' },
  off:     { label: '未启用', color: 'var(--c-accent-red)' },
};

function defenseDot(state) {
  const m = DEFENSE_STATE_META[state] || { color: 'var(--c-text-muted)' };
  return '<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:' + m.color + ';margin-right:8px;vertical-align:middle"></span>';
}

function defenseControlRow(c) {
  const m = DEFENSE_STATE_META[c.state] || { label: c.state, color: 'var(--c-text-muted)' };
  return '<div style="display:flex;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--c-border)">' +
    '<div style="flex:1;min-width:0">' +
      '<div class="text-sm" style="font-weight:600">' + defenseDot(c.state) + escHtml(c.name) + '</div>' +
      '<div class="text-xs text-muted" style="margin:2px 0 0 16px">' + escHtml(c.does) + '</div>' +
      '<div class="text-xs text-muted" style="margin:2px 0 0 16px;opacity:.7">开关 · ' + escHtml(c.switch) + '</div>' +
    '</div>' +
    '<div style="flex:0 0 38%;text-align:right">' +
      '<span class="tag" style="color:' + m.color + ';border-color:' + m.color + '">' + escHtml(m.label) + '</span>' +
      '<div class="text-xs text-muted" style="margin-top:4px;word-break:break-word">' + escHtml(c.detail) + '</div>' +
    '</div>' +
  '</div>';
}

function defenseLayerCard(l) {
  const pct = l.total ? Math.round(l.on / l.total * 100) : 0;
  const thin = l.on === l.total ? 'var(--c-accent-green)' : (l.on >= l.total - 1 ? 'var(--c-accent-yellow)' : 'var(--c-accent-red)');
  return '<div class="card" style="margin-bottom:14px">' +
    '<div class="card-header" style="align-items:flex-start">' +
      '<div><div class="card-title"><span class="dot"></span>' + escHtml(l.id + ' ' + l.name) +
        '<span class="text-xs text-muted" style="margin-left:8px;font-weight:400">' + escHtml(l.on + '/' + l.total) + '</span></div>' +
        '<div class="text-xs text-muted" style="margin-top:4px">' + escHtml(l.goal) + '</div></div>' +
      '<div style="flex:0 0 120px">' +
        '<div style="height:4px;background:var(--c-border);border-radius:2px;overflow:hidden">' +
          '<div style="height:100%;width:' + pct + '%;background:' + thin + '"></div></div>' +
        '<div class="text-xs text-muted" style="margin-top:4px;text-align:right">观察 ' + l.observe + ' · 关 ' + l.off + '</div>' +
      '</div>' +
    '</div>' +
    l.controls.map(defenseControlRow).join('') +
  '</div>';
}

function defenseGapRow(g) {
  const color = g.severity === 'critical' ? 'var(--c-accent-red)' : 'var(--c-accent-yellow)';
  return '<div style="padding:12px 0;border-bottom:1px solid var(--c-border)">' +
    '<div class="text-sm" style="font-weight:600;color:' + color + '">' +
      (g.severity === 'critical' ? '严重 · ' : '注意 · ') + escHtml(g.layer) + ' ' + escHtml(g.name) + '</div>' +
    '<div class="text-xs text-muted" style="margin-top:4px">现状：' + escHtml(g.say) + '</div>' +
    '<div class="text-xs" style="margin-top:4px">怎么补：' + escHtml(g.fix) + '</div>' +
  '</div>';
}


// ===================== Page: Ops API（运维出口） =====================
// 存在理由：后端有 14 条安全运维接口一直没有界面，等于对用户不存在。
// 这里不追求"每个都做成漂亮的专属页"——先把只读可见性补齐，写动作给最小可用入口
// （确认框 + 参数 JSON + 结果原样呈现），保证"能看见、能动手、动完有审计"。
// 顺序刻意按五层排：边界 → 身份 → 数据 → 执行 → 审计，和防护页同一套心智。
const OPS_READ = [
  { key: 'whitelist', layer: 'L1', path: '/api/admin/whitelist/status', title: '白名单生效项', hint: 'Host / 路径 / IP 白名单此刻真的在放行什么。看不到它，就不知道"为什么这个请求没被拦"。' },
  { key: 'anomaly', layer: 'L1', path: '/api/admin/security/anomaly', title: '累计风险分', hint: '每个 IP 的风险分、距封禁阈值还差多少。默认只观察，AnomalyBlock 打开后才真封。' },
  { key: 'csp', layer: 'L5', path: '/api/admin/security/csp', title: 'CSP 当前生效策略', hint: '这是浏览器真正收到的指令集，不是配置文件里写的那份；改完要重启或调 update 才生效。' },
  { key: 'cspreports', layer: 'L5', path: '/api/admin/security/csp/reports', title: 'CSP 违规上报', hint: '浏览器上报了哪些被拦的资源。空 = 没有违规，或上报地址没配上。' },
  { key: 'quarantine', layer: 'L4', path: '/api/admin/security/quarantine', title: '隔离区', hint: '被隔离的组件/文件清单。隔离了但看不见 = 等于丢了。' },
  { key: 'tripwire', layer: 'L5', path: '/api/admin/tripwire/status', title: '密钥形状 tripwire', hint: '检测是否在跑、扫过多少次、命中过什么。' },
  { key: 'selfprotect', layer: 'L5', path: '/api/admin/selfprotect/status', title: '进程自保护', hint: '是否 Active、是否具备发信号关停的能力。关掉它等于把网关交给任何能发信号的进程。' },
  { key: 'mcpservers', layer: 'L4', path: '/api/admin/security/mcp/servers', title: 'MCP 服务器清单', hint: '已配置的外部 MCP 服务器与它们的信任状态。' },
  { key: 'tokens', layer: 'L4', path: '/api/admin/agent/tokens', title: '能力令牌', hint: '签发给智能体的能力令牌：给谁、什么范围、何时过期。看不到就吊销不了。' },
];

const OPS_WRITE = [
  { key: 'cspupdate', layer: 'L5', path: '/api/admin/security/csp/update', title: '改 CSP 策略', body: '{"customPolicy":"default-src \'self\'","reportOnly":true}', hint: '只接受 JSON。建议先 reportOnly=true 观察一周，没有违规再切强制。' },
  { key: 'qrestore', layer: 'L4', path: '/api/admin/security/quarantine/restore', title: '恢复隔离项', body: '{"id":""}', hint: '填隔离区里那条的 id。恢复前确认它确实被误判。' },
  { key: 'tokenrevoke', layer: 'L4', path: '/api/admin/agent/tokens/revoke', title: '吊销能力令牌', body: '{"token":""}', hint: '吊销立即生效；已发出的调用会失败，这是预期行为。' },
  { key: 'mcpvalidate', layer: 'L4', path: '/api/admin/security/mcp/validate', title: '复核 MCP 配置', body: '{"server":""}', hint: '对单个 MCP 服务器做一次配置复核，结果落审计。' },
  { key: 'tripscan', layer: 'L5', path: '/api/admin/tripwire/scan', title: '手动触发密钥扫描', body: '{"text":""}', hint: '扫描给定文本里的密钥形状；留空则按默认范围扫描。' },
];

function opsJsonRows(v, depth) {
  depth = depth || 0;
  if (v === null || v === undefined) return '<div class="text-xs text-muted">（空）</div>';
  if (Array.isArray(v)) {
    if (!v.length) return '<div class="text-xs text-muted">（空列表）</div>';
    return v.slice(0, 20).map(function(it) {
      return '<div class="detail-row" style="align-items:flex-start"><span class="text-xs">·</span><b class="text-xs" style="font-weight:500;word-break:break-all">' + escHtml(typeof it === 'object' ? JSON.stringify(it) : String(it)) + '</b></div>';
    }).join('') + (v.length > 20 ? '<div class="text-xs text-muted">…共 ' + v.length + ' 条</div>' : '');
  }
  if (typeof v === 'object') {
    return Object.keys(v).slice(0, 24).map(function(k) {
      var val = v[k];
      var text = (val !== null && typeof val === 'object') ? (Array.isArray(val) ? '[' + val.length + ' 项]' : '{…}') : String(val);
      return '<div class="detail-row"><span class="text-xs">' + escHtml(k) + '</span><b class="text-xs" style="font-weight:500">' + escHtml(text) + '</b></div>';
    }).join('');
  }
  return '<div class="text-xs">' + escHtml(String(v)) + '</div>';
}

function renderOpsApiPage() {
  var readCards = OPS_READ.map(function(e) {
    return '<div class="card" style="margin-bottom:12px" data-ops="' + e.key + '">' +
      '<div class="card-header"><div class="card-title"><span class="dot"></span>' + escHtml(e.title) + '</div>' +
      '<span class="text-xs text-muted">' + e.layer + ' · GET</span></div>' +
      '<p class="text-xs text-muted" style="margin:2px 0 8px">' + escHtml(e.hint) + '</p>' +
      '<div class="text-xs text-muted" style="margin-bottom:8px;font-family:var(--font-mono,monospace)">' + escHtml(e.path) + '</div>' +
      '<div class="card-actions" style="margin-bottom:8px"><button class="btn btn-ghost btn-sm" data-tsg-click="opsLoad" data-tsg-arg="' + escHtml(e.key) + '">刷新</button></div>' +
      '<div id="ops-body-' + e.key + '"><div class="text-xs text-muted">尚未读取</div></div></div>';
  }).join('');
  var writeCards = OPS_WRITE.map(function(e) {
    return '<div class="card" style="margin-bottom:12px">' +
      '<div class="card-header"><div class="card-title"><span class="dot"></span>' + escHtml(e.title) + '</div>' +
      '<span class="text-xs text-muted">' + e.layer + ' · POST</span></div>' +
      '<p class="text-xs text-muted" style="margin:2px 0 8px">' + escHtml(e.hint) + '</p>' +
      '<div class="text-xs text-muted" style="margin-bottom:8px;font-family:var(--font-mono,monospace)">' + escHtml(e.path) + '</div>' +
      '<textarea id="ops-in-' + e.key + '" rows="2" style="width:100%;font-family:var(--font-mono,monospace);font-size:12px;padding:8px;border-radius:8px;border:1px solid var(--c-border);background:var(--c-bg-2);color:inherit">' + escHtml(e.body) + '</textarea>' +
      '<div class="card-actions" style="margin-top:8px"><button class="btn btn-primary btn-sm" data-tsg-click="opsWrite" data-tsg-arg="' + escHtml(e.key) + '">执行（会二次确认）</button></div>' +
      '<div id="ops-out-' + e.key + '" style="margin-top:8px"></div></div>';
  }).join('');
  return pageHeadCard('接口能力', '有接口、原来没界面的能力',
    '这 14 条接口此前只能 curl。只读的先做成"点一下就看见"，写动作给最小可用入口：确认框 + 参数 JSON + 结果原样呈现。每个写动作都落审计，界面只负责把它调出来。') +
    '<div class="text-xs text-muted" style="margin:0 0 10px">只读（' + OPS_READ.length + '）</div>' + readCards +
    '<div class="text-xs text-muted" style="margin:14px 0 10px">写动作（' + OPS_WRITE.length + '）· 都会二次确认</div>' + writeCards;
}

window._opsLoad = async function(key) {
  var el = document.getElementById('ops-body-' + key);
  var item = OPS_READ.filter(function(x) { return x.key === key; })[0];
  if (!el || !item) return;
  el.innerHTML = '<div class="skeleton" style="height:14px;width:60%"></div>';
  try {
    var d = await API.get(item.path);
    el.innerHTML = opsJsonRows(d);
  } catch (e) {
    el.innerHTML = '<div class="text-xs" style="color:var(--c-accent-red)">读取失败：' + escHtml(e && e.message ? e.message : String(e)) + '</div>';
  }
};

window._opsWrite = async function(key) {
  var item = OPS_WRITE.filter(function(x) { return x.key === key; })[0];
  var out = document.getElementById('ops-out-' + key);
  var box = document.getElementById('ops-in-' + key);
  if (!item || !out || !box) return;
  var payload;
  try {
    payload = JSON.parse(box.value || '{}');
  } catch (e) {
    out.innerHTML = '<div class="text-xs" style="color:var(--c-accent-red)">参数不是合法 JSON，未发送</div>';
    return;
  }
  if (!window.confirm('确认执行「' + item.title + '」？\n\n' + item.path + '\n' + JSON.stringify(payload))) return;
  out.innerHTML = '<div class="text-xs text-muted">执行中…</div>';
  try {
    var r = await API.post(item.path, payload);
    out.innerHTML = '<div class="text-xs" style="color:var(--c-accent-green);margin-bottom:6px">已执行，结果如下（已落审计）</div>' + opsJsonRows(r);
    if (typeof toast === 'function') toast('已执行：' + item.title, 'success');
    if (item.layer === 'L5' || item.layer === 'L4') { window._opsLoad('quarantine'); }
  } catch (e) {
    out.innerHTML = '<div class="text-xs" style="color:var(--c-accent-red)">执行失败：' + escHtml(e && e.message ? e.message : String(e)) + '</div>';
  }
};

async function initOpsApi() {
  var host = document.querySelector('[data-ops]');
  if (!host) return;
  for (var i = 0; i < OPS_READ.length; i++) {
    // 串行读取：P 机 HIPS 对并发长响应不友好，而且这些接口都很轻
    await window._opsLoad(OPS_READ[i].key);
  }
}

function renderDefensePage() {
  return pageHeadCard('防护设置', '五层 · 只读面板',
    '自下而上：请求还没进业务先筛（L1）→ 认人（L2）→ 管数据出入（L3）→ 管工具与模型动作（L4）→ 事后能证明（L5）。数字全部现读配置与运行时，不缓存。') +
    '<div class="grid grid-4" id="defense-tiles" style="margin-bottom:14px">' +
      '<div class="card"><div class="skeleton" style="height:58px"></div></div>'.repeat(4) + '</div>' +
    '<div class="card" style="margin-bottom:14px;padding:10px 16px">' +
      '<div class="text-xs text-muted">图例：' +
        '<span style="margin-right:12px">' + defenseDot('always') + '强制（代码里没有关闭路径）</span>' +
        '<span style="margin-right:12px">' + defenseDot('on') + '生效</span>' +
        '<span style="margin-right:12px">' + defenseDot('observe') + '观察（记着但不处置）</span>' +
        defenseDot('off') + '未启用' +
      '</div>' +
    '</div>' +
    '<div id="defense-gaps"></div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>IP 信誉分档</div>' +
      '<span class="text-xs text-muted" id="defense-profile-tag">读取中…</span></div>' +
      '<p class="text-xs text-muted" style="margin:2px 0 10px">分档只决定"查多深"，不决定"查不查"。strict 全端点深度扫描、relaxed 只保 chat 与工具参数；切档会落 SEC_PROFILE_CHANGED 审计。</p>' +
      '<div id="defense-profile"></div></div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>IP 信誉明细</div>' +
      '<span class="text-xs text-muted" id="defense-iprep-tag">读取中…</span></div>' +
      '<p class="text-xs text-muted" style="margin:2px 0 10px">分数来自危险请求命中、扫描 404、诱饵令牌回传；被误封时可以在这里解封（不影响审计记录）。</p>' +
      '<div id="defense-iprep"></div></div>' +
    '<div id="defense-layers"><div class="card"><div class="skeleton" style="height:180px"></div></div></div>';
}

async function initDefense() {
  const tiles = document.getElementById('defense-tiles');
  if (!tiles) return;
  let d;
  try {
    d = await API.get('/api/admin/defense/ladder');
  } catch (e) {
    tiles.innerHTML = '<div class="card" style="grid-column:1/-1">' +
      emptyRow('🛡️', '防护面板读不到：' + (e && e.message ? e.message : e), '这接口在 admin 档；确认当前身份是 global_admin') + '</div>';
    const gaps = document.getElementById('defense-gaps');
    if (gaps) gaps.innerHTML = '';
    const layers = document.getElementById('defense-layers');
    if (layers) layers.innerHTML = '';
    return;
  }
  const c = d.counts || {};
  const gapN = (c.critical || 0) + (c.warn || 0);
  const gradeColor = d.grade === 'A' ? 'var(--c-accent-green)' : (d.grade === 'B' ? 'var(--c-accent-cyan)' : (d.grade === 'C' ? 'var(--c-accent-yellow)' : 'var(--c-accent-red)'));
  tiles.innerHTML =
    metricTile('控制点', fmtInt(c.total), '五层合计') +
    metricTile('生效', fmtInt(c.on), '含强制项') +
    metricTile('缺口', fmtInt(gapN), '严重 ' + fmtInt(c.critical) + ' · 注意 ' + fmtInt(c.warn)) +
    '<div class="card" style="padding:16px 18px"><div class="text-xs text-muted">评级</div>' +
      '<div style="font-size:26px;font-weight:650;letter-spacing:-.02em;margin:4px 0 2px;color:' + gradeColor + '">' + escHtml(d.grade) + '</div>' +
      '<div class="text-xs text-muted">最弱层 ' + escHtml(d.weakest || '—') + '</div></div>';

  const gaps = d.gaps || [];
  const gapsBox = document.getElementById('defense-gaps');
  if (gapsBox) {
    gapsBox.innerHTML = gaps.length
      ? '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>缺口</div>' +
        '<span class="text-xs text-muted">' + gaps.length + ' 条 · 按严重度排序</span></div>' +
        gaps.map(defenseGapRow).join('') + '</div>'
      : '<div class="card" style="margin-bottom:14px;padding:14px 16px"><div class="text-sm">' +
        '<span style="color:var(--c-accent-green)">✓</span> 当前没有该开却关的项；可选未启用项（mTLS、租户等）不计入缺口。</div></div>';
  }
  const layers = d.layers || [];
  document.getElementById('defense-layers').innerHTML = layers.map(defenseLayerCard).join('');
  loadDefenseProfile();
  loadDefenseIPRep();
}

// 钉扎基线与批准：fail-closed 必须留一条人工出路，否则一改定义就永久拒载
async function loadMCPPins() {
  const box = document.getElementById('mcp-pins');
  if (!box) return;
  let d;
  try { d = await API.get('/api/admin/mcp/pins'); }
  catch (e) { box.innerHTML = '<div class="text-xs text-muted">读不到钉扎基线：' + escHtml(e && e.message ? e.message : e) + '</div>'; return; }
  const servers = d.servers || {};
  const names = Object.keys(servers);
  const tag = document.getElementById('mcp-pins-tag');
  if (tag) tag.textContent = names.length ? names.length + ' 台已钉扎 · ' + (d.updatedAt || '—') : '尚无钉扎记录';
  if (!names.length) {
    box.innerHTML = '<div class="text-xs text-muted">还没有外部 MCP 被钉扎。接上第一台时，这里会列出它的工具指纹。</div>';
    return;
  }
  box.innerHTML = names.map(function(name) {
    const tools = servers[name] || [];
    return '<div style="padding:10px 0;border-bottom:1px solid var(--c-border)">' +
      '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px">' +
        '<span class="text-sm" style="font-weight:600">' + escHtml(name) + ' <span class="text-xs text-muted" style="font-weight:400">' + tools.length + ' 个工具</span></span>' +
        '<button class="btn btn-ghost btn-sm" data-pin-server="' + escHtml(name) + '">批准全部</button></div>' +
      tools.map(function(t) {
        return '<div class="text-xs text-muted" style="margin:4px 0 0 2px;display:flex;justify-content:space-between;gap:10px">' +
          '<span>' + escHtml(t.tool) + '</span><code style="font-size:10px;opacity:.7">' + escHtml(String(t.pin || '').slice(0, 12)) + '</code></div>';
      }).join('') +
    '</div>';
  }).join('');
  box.querySelectorAll('[data-pin-server]').forEach(function(el) {
    el.addEventListener('click', function() { approveMCPPin(el.getAttribute('data-pin-server')); });
  });
}

async function approveMCPPin(server) {
  const tag = document.getElementById('mcp-pins-tag');
  try {
    const r = await API.post('/api/admin/mcp/pins/approve', { server: server });
    if (tag) tag.textContent = '已批准 ' + server + '（重新钉扎 ' + (r.pinned || 0) + ' 个工具）';
    loadMCPPins();
  } catch (e) {
    if (tag) tag.textContent = '批准失败：' + (e && e.message ? e.message : e);
  }
}

// 分档读写：走既有 /api/admin/security/profile，不新增后端开关
function defenseProfileRow(name, sub, cur, onPick) {
  const active = cur ? ' style="border-color:var(--c-accent-blue);color:var(--c-accent-blue)"' : '';
  return '<div class="card" style="padding:10px 12px;cursor:pointer' + (cur ? ';border-color:var(--c-accent-blue)' : '') + '" data-profile="' + name + '">' +
    '<div class="text-sm" style="font-weight:' + (cur ? '650' : '500') + '">' + escHtml(name) + '</div>' +
    '<div class="text-xs text-muted" style="margin-top:2px">' + escHtml(sub) + '</div></div>';
}

async function loadDefenseProfile() {
  const box = document.getElementById('defense-profile');
  if (!box) return;
  let d;
  try { d = await API.get('/api/admin/security/profile'); }
  catch (e) { box.innerHTML = '<div class="text-xs text-muted">读不到分档：' + escHtml(e && e.message ? e.message : e) + '</div>'; return; }
  const cur = (d.profile || 'balanced');
  document.getElementById('defense-profile-tag').textContent =
    '当前 ' + cur + ' · mode ' + (d.mode || 'normal') +
    ' · 确认 ' + (d.challenge ? '开' : '关') + ' · 影子 ' + (d.shadow ? '开' : '关');
  box.innerHTML = '<div class="grid grid-3">' +
    defenseProfileRow('balanced', '默认。与 v5.4 行为一致，只按路由类做既有深度', cur === 'balanced') +
    defenseProfileRow('strict', '所有端点全文深度扫描。误报会变多，但覆盖最全', cur === 'strict') +
    defenseProfileRow('relaxed', 'chat 与工具仍扫，其余只扫参数值。不关任何一层', cur === 'relaxed') +
  '</div>';
  box.querySelectorAll('[data-profile]').forEach(function(el) {
    el.addEventListener('click', function() { applyDefenseProfile(el.getAttribute('data-profile')); });
  });
}

async function applyDefenseProfile(profile) {
  const tag = document.getElementById('defense-profile-tag');
  try {
    await API.post('/api/admin/security/profile', { profile: profile });
    if (tag) tag.textContent = '已切到 ' + profile + '（已写审计）';
    loadDefenseProfile();
    // 顶部的 WAF 控制点 detail 会跟着变，一并刷新
    initDefense();
  } catch (e) {
    if (tag) tag.textContent = '切换失败：' + (e && e.message ? e.message : e);
  }
}

// IP 信誉：读分值表，解封按钮走 /api/admin/iprep/unban
async function loadDefenseIPRep() {
  const box = document.getElementById('defense-iprep');
  if (!box) return;
  let d;
  try { d = await API.get('/api/admin/iprep/status'); }
  catch (e) { box.innerHTML = '<div class="text-xs text-muted">读不到信誉表：' + escHtml(e && e.message ? e.message : e) + '</div>'; return; }
  const scores = d.scores || {};
  const ips = Object.keys(scores);
  const tag = document.getElementById('defense-iprep-tag');
  if (tag) tag.textContent = (d.enabled ? '已启用' : '已关闭') + ' · ' + ips.length + ' 个 IP 有记录';
  if (!ips.length) {
    box.innerHTML = '<div class="text-xs text-muted">暂无记录（还没有 IP 被扣过分）。白名单 ' + ((d.whitelist || []).length) + ' 条。</div>';
    return;
  }
  box.innerHTML = ips.sort(function(a, b) { return scores[b] - scores[a]; }).slice(0, 12).map(function(ip) {
    const v = Number(scores[ip]);
    const color = v >= 60 ? 'var(--c-accent-red)' : (v >= 30 ? 'var(--c-accent-yellow)' : 'var(--c-text-muted)');
    return '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;padding:7px 0;border-bottom:1px solid var(--c-border)">' +
      '<span class="text-sm" style="font-family:var(--font-mono)">' + escHtml(ip) + '</span>' +
      '<span style="display:flex;align-items:center;gap:10px">' +
        '<span class="text-sm" style="color:' + color + ';font-weight:600">' + v.toFixed(0) + ' 分</span>' +
        '<button class="btn btn-ghost btn-sm" data-unban="' + escHtml(ip) + '">解封</button></span></div>';
  }).join('');
  box.querySelectorAll('[data-unban]').forEach(function(el) {
    el.addEventListener('click', function() { unbanIP(el.getAttribute('data-unban')); });
  });
}

async function unbanIP(ip) {
  const tag = document.getElementById('defense-iprep-tag');
  try {
    await API.post('/api/admin/iprep/unban', { ip: ip });
    if (tag) tag.textContent = '已解封 ' + ip;
    loadDefenseIPRep();
  } catch (e) {
    if (tag) tag.textContent = '解封失败：' + (e && e.message ? e.message : e);
  }
}

// 总览页的薄摘要：只回答"最弱那层是谁"，详情点进防护体系页
async function fillDefenseStrip() {
  const box = document.getElementById('defense-strip');
  if (!box) return;
  try {
    const d = await API.get('/api/admin/defense/ladder');
    const c = d.counts || {};
    const gapN = (c.critical || 0) + (c.warn || 0);
    const weak = (d.layers || []).filter(function(l) { return l.id === d.weakest; })[0];
    const color = gapN === 0 ? 'var(--c-accent-green)' : (c.critical ? 'var(--c-accent-red)' : 'var(--c-accent-yellow)');
    box.innerHTML = '<div class="card" style="margin-bottom:14px;padding:14px 16px;display:flex;gap:14px;align-items:center;flex-wrap:wrap">' +
      '<span class="text-sm" style="font-weight:600;color:' + color + '">防护五层 ' + escHtml(d.grade) + '</span>' +
      (d.layers || []).map(function(l) {
        return '<span class="text-xs text-muted">' + escHtml(l.id) + ' <b style="color:var(--c-text)">' + l.on + '/' + l.total + '</b></span>';
      }).join('') +
      '<span class="text-xs text-muted" style="margin-left:auto">' +
        (gapN ? '缺口 ' + gapN + ' 条' + (weak ? ' · 最弱 ' + escHtml(weak.id + ' ' + weak.name) : '') : '没有该开却关的项') +
      '</span>' +
      '<button class="btn btn-ghost btn-sm" data-tsg-click="nav" data-tsg-arg="defense">查看防护设置</button>' +
    '</div>';
  } catch (e) {
    box.innerHTML = '';
  }
}
