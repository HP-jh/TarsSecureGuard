'use strict';
/* TarsSecureGuard UI — 模块 5/8：页面：设置、通知、关于与枢纽页
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
// ===================== Page: Settings =====================
function renderSettings() {
  return `
    <div class="card" style="margin-bottom:14px">
      <div class="card-header"><div class="card-title"><span class="dot"></span>软件更新</div>
        <span class="tag tag-blue" id="update-tag">读取中…</span></div>
      <div id="update-body"><div class="skeleton" style="height:14px;width:60%;margin:10px 0"></div></div>
    </div>
    <div class="card" style="margin-bottom:14px">
      <div class="card-header"><div class="card-title"><span class="dot"></span>硬件体检</div>
        <span class="text-xs text-muted">本机 CPU / 内存 / 磁盘与模型推荐</span></div>
      <div id="hw-body"><div class="skeleton" style="height:14px;width:60%;margin:10px 0"></div></div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>API 密钥</div></div>
      <div class="form-group">
        <label class="form-label">当前密钥</label>
        <div class="password-wrap">
          <input class="input" type="password" id="settings-key" value="${escHtml(State.get('apiKey'))}" placeholder="输入 API Key">
          <button class="password-toggle" data-tsg-click="togglePwdVisibility" data-tsg-arg="settings-key">👁</button>
        </div>
      </div>
      <button class="btn btn-primary" data-tsg-click="saveApiKey">保存密钥</button>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>安全配置</div></div>
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-sm" style="font-weight:600">WAF 防护</div><div class="text-xs text-muted">Web 应用防火墙（始终开启）</div></div>
        <label class="switch"><input type="checkbox" checked disabled><span class="switch-slider"></span></label>
      </div>
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-sm" style="font-weight:600">语义防护</div><div class="text-xs text-muted">AI 语义检测分级分流</div></div>
        <label class="switch"><input type="checkbox" checked disabled><span class="switch-slider"></span></label>
      </div>
      <div class="flex items-center justify-between mb-4">
        <div><div class="text-sm" style="font-weight:600">PII 脱敏</div><div class="text-xs text-muted">响应中自动脱敏个人信息</div></div>
        <label class="switch"><input type="checkbox" checked disabled><span class="switch-slider"></span></label>
      </div>
    </div>
    <div class="card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>系统通知</div>
        <div class="card-actions"><button class="btn btn-ghost btn-sm" data-tsg-click="sendTestNotice">发送测试通知</button></div>
      </div>
      <div class="flex items-center justify-between mb-4">
        <div>
          <div class="text-sm" style="font-weight:600">WAF 拦截 / 请求失败 / 网关掉线</div>
          <div class="text-xs notify-state muted" id="notify-state">正在检测本机通知权限…</div>
        </div>
        <label class="switch"><input type="checkbox" id="notify-toggle" data-tsg-change="toggleNotify"><span class="switch-slider"></span></label>
      </div>
      <p class="text-xs text-muted" style="margin:0">走系统自带的通知通道：桌面浏览器和桌面客户端都进系统通知中心，手机浏览器用同一条 API（需 HTTPS 或本机访问才会授权）。页面切到后台也照发。</p>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>模型供应商密钥</div>
        <button class="btn btn-ghost btn-sm" data-tsg-click="initSettings">刷新</button></div>
      <p class="text-xs text-muted" style="margin-bottom:var(--s-4)">这里的密钥只写入本机 config.json，不会回显明文；也可以继续用同名环境变量。保存后模型页状态会变为可用。</p>
      <div id="provider-list" class="text-muted">正在读取供应商…</div>
    </div>
  `;
}

// ===================== v5.5.56 系统通知 =====================
// 只借系统自带的通道（Web Notification）：浏览器、桌面客户端、手机浏览器都是同一条 API，
// 桌面进 Windows/macOS 通知中心，手机进下拉通知栏。不引入任何推送服务，也不发到外部。
const NOTIFY_PREF_KEY = 'tsg_notify_enabled';
const NOTIFY_GAP_MS = 60000;
const notifySentAt = {};
let notifyBaseline = null;
let notifyOfflineStreak = 0;

function notifySupported() { return typeof window.Notification === 'function'; }
function notifyPermission() { return notifySupported() ? Notification.permission : 'unsupported'; }
function notifyEnabled() {
  try { return localStorage.getItem(NOTIFY_PREF_KEY) === '1'; } catch (_) { return false; }
}
function setNotifyEnabled(on) {
  try { localStorage.setItem(NOTIFY_PREF_KEY, on ? '1' : '0'); } catch (_) {}
  updateNotifyUi();
}
// 同一类告警 60 秒内只推一次，避免轮询把通知栏刷屏
function notifyThrottled(key) {
  const now = Date.now();
  if (notifySentAt[key] && now - notifySentAt[key] < NOTIFY_GAP_MS) return true;
  notifySentAt[key] = now;
  return false;
}
function sendSystemNotice(title, body, tag) {
  if (!notifyEnabled() || notifyPermission() !== 'granted') return false;
  try {
    const n = new Notification(title, { body: body, tag: tag });
    if (typeof n.addEventListener === 'function') n.addEventListener('click', function() { try { window.focus(); } catch (_) {} });
    setTimeout(function() { try { n.close(); } catch (_) {} }, 12000);
    if (navigator.setAppBadge) { try { navigator.setAppBadge(); } catch (_) {} }
    return true;
  } catch (e) { return false; }
}
window._sendTestNotice = function() {
  if (!notifyEnabled()) { toast('先打开上面的开关再发测试通知', 'error'); return; }
  if (notifyPermission() !== 'granted') { toast('系统还没授权通知，请先允许', 'error'); return; }
  sendSystemNotice('TarsSecureGuard', '这是一条测试通知：能看到它，说明系统通知链路已经通了。', 'tsg-test');
};
window._toggleNotify = async function(el) {
  if (!el.checked) { setNotifyEnabled(false); return; }
  if (!notifySupported()) {
    el.checked = false; setNotifyEnabled(false);
    toast('当前环境不支持系统通知', 'error'); return;
  }
  let perm = notifyPermission();
  if (perm === 'default') {
    try { perm = await Notification.requestPermission(); } catch (_) { perm = Notification.permission; }
  }
  if (perm !== 'granted') {
    el.checked = false; setNotifyEnabled(false); updateNotifyUi();
    toast('系统没有授权通知，需要在浏览器或系统设置里手动允许', 'error');
    return;
  }
  setNotifyEnabled(true);
  sendSystemNotice('TarsSecureGuard', '系统通知已开启：WAF 拦截、请求失败、成功率跌破和网关掉线会推到这里。', 'tsg-on');
};
function updateNotifyUi() {
  const el = document.getElementById('notify-state');
  if (!el) return;
  const perm = notifyPermission();
  const toggle = document.getElementById('notify-toggle');
  if (toggle && toggle.checked !== notifyEnabled()) toggle.checked = notifyEnabled();
  let txt = '', cls = 'muted';
  if (!notifySupported()) { txt = '当前环境不支持系统通知（需要现代浏览器或桌面客户端）'; }
  else if (perm === 'denied') { txt = '系统已拒绝通知：请在浏览器标签页或系统设置里允许'; cls = 'warn'; }
  else if (notifyEnabled() && perm === 'granted') { txt = '已开启：告警进系统通知中心，页面切到后台也照发'; cls = 'ok'; }
  else { txt = '已关闭：打开后走系统自带的通知通道'; }
  el.textContent = txt;
  el.className = 'notify-state ' + cls;
}
// 心跳：10 秒一拍，只在开启通知且已授权时真的发请求
async function notifyTick() {
  if (!notifyEnabled() || notifyPermission() !== 'granted') return;
  let d = null;
  try { d = await API.get('/api/status'); }
  catch (e) {
    notifyOfflineStreak++;
    if (notifyOfflineStreak >= 2 && !notifyThrottled('offline')) {
      sendSystemNotice('网关连接中断', '已连续两次心跳失败，本机网关可能已退出或端口被占用。', 'tsg-offline');
    }
    return;
  }
  notifyOfflineStreak = 0;
  const st = d.stats || {};
  const snap = {
    waf: typeof st.wafBlockCount === 'number' ? st.wafBlockCount : 0,
    fail: typeof st.failRequest === 'number' ? st.failRequest : 0,
    total: typeof st.totalRequest === 'number' ? st.totalRequest : 0,
    succ: typeof st.successRequest === 'number' ? st.successRequest : 0,
  };
  const prev = notifyBaseline;
  notifyBaseline = snap;
  if (!prev) return; // 第一拍只记基线，别把历史拦截一股脑推过去
  if (snap.waf > prev.waf && !notifyThrottled('waf')) {
    sendSystemNotice('WAF 拦截了 ' + (snap.waf - prev.waf) + ' 个请求',
      '累计拦截 ' + snap.waf + ' 次，点开 WAF 日志可看原始记录。', 'tsg-waf');
  }
  if (snap.fail > prev.fail && !notifyThrottled('fail')) {
    sendSystemNotice('有 ' + (snap.fail - prev.fail) + ' 个请求失败',
      '累计失败 ' + snap.fail + ' 次，建议去系统日志确认原因。', 'tsg-fail');
  }
  const rate = snap.total > 0 ? snap.succ / snap.total : 1;
  if (snap.total >= 5 && rate < 0.5 && !notifyThrottled('rate')) {
    sendSystemNotice('成功率跌破 50%',
      '当前成功率 ' + (rate * 100).toFixed(1) + '%（' + snap.succ + '/' + snap.total + '）。', 'tsg-rate');
  }
}
function startNotifyWatch() {
  updateNotifyUi();
  if (startNotifyWatch._timer) return;
  startNotifyWatch._timer = setInterval(notifyTick, 10000);
  document.addEventListener('visibilitychange', function() {
    updateNotifyUi();
    if (!document.hidden && notifyEnabled()) notifyTick();
  });
  setTimeout(notifyTick, 1500);
}

async function initSettings() {
  updateNotifyUi();
  initUpdateCard();
  initHardwareCard(); // 设置页刚渲染出来，先把通知权限的真实状态填进去
  const box = document.getElementById('provider-list');
  if (!box) return;
  try {
    let list = [], off = 0, total = 1;
    while (off < total && off < 80) {
      const data = await API.get('/api/admin/v32/providers?lite=1&limit=10&offset=' + off);
      list = list.concat(data.providers || []);
      total = typeof data.total === 'number' ? data.total : list.length;
      off += 10;
    }
    if (!list.length) { box.innerHTML = '<div class="text-muted">没有注册供应商</div>'; return; }
    box.innerHTML = list.map(pr => {
      const ready = pr.ready ? '<span class="tag tag-green">可用</span>' : '<span class="tag" style="background:var(--c-bg-3);color:var(--c-text-2)">' + escHtml(pr.reason || '未就绪') + '</span>';
      const key = pr.keySet ? '<span class="tag tag-blue">已配置</span>' : '<span class="tag" style="background:rgba(248,81,73,.12);color:#f85149">未配置</span>';
      const link = pr.applyUrl ? '<a class="text-xs" href="' + escHtml(pr.applyUrl) + '" target="_blank" rel="noreferrer" style="color:var(--c-accent)">申请密钥 ↗</a>' : '';
      return `
        <div style="padding:var(--s-3) 0;border-top:1px solid var(--c-border)">
          <div class="flex items-center justify-between" style="gap:var(--s-3);flex-wrap:wrap">
            <div><b>${escHtml(pr.name)}</b> <span class="text-xs text-muted">${escHtml(pr.id)} · ${escHtml(pr.kind)}</span> ${ready}</div>
            <div class="flex items-center gap-2">${key}${link}</div>
          </div>
          <div class="text-xs text-muted" style="margin:6px 0">${escHtml(pr.baseURL || '')} ${pr.keyEnv ? '· 环境变量 ' + escHtml(pr.keyEnv) : ''}</div>
          <div class="flex gap-2" style="margin-top:6px">
            <input class="input" type="password" id="provider-key-${escHtml(pr.id)}" placeholder="${pr.keySet ? '已配置，输入新密钥可覆盖' : '粘贴 ' + escHtml(pr.name) + ' API Key'}" style="flex:1">
            <button class="btn btn-primary btn-sm" data-tsg-click="saveProviderKey" data-tsg-arg="${escHtml(pr.id)}">保存</button>
          </div>
        </div>`;
    }).join('');
  } catch (e) {
    box.innerHTML = '<div class="text-muted">读取失败：' + escHtml(e.message) + '</div>';
  }
}

window._saveProviderKey = async function(id) {
  const el = document.getElementById('provider-key-' + id);
  const val = (el && el.value || '').trim();
  if (!val) { toast('请先填入密钥', 'error'); return; }
  try {
    await API.post('/api/admin/config', { ['providers.' + id + '.apiKey']: val });
    if (el) el.value = '';
    toast('密钥已保存', 'success');
    initSettings();
  } catch (e) { toast('保存失败：' + e.message, 'error'); }
};

window._saveApiKey = function() {
  const key = document.getElementById('settings-key').value.trim();
  if (!key) { toast('密钥不能为空', 'error'); return; }
  State.set('apiKey', key);
  localStorage.setItem('tsg_api_key', key);
  toast('密钥已保存', 'success');
};

// ===================== Page: About =====================
function renderAbout() {
  return `
    <div class="card" style="text-align:center;padding:var(--s-10)">
      <div class="logo-mark" style="width:64px;height:64px;font-size:28px;margin:0 auto var(--s-4)">T</div>
      <h2 style="font-size:22px;margin-bottom:var(--s-2)">TarsSecureGuard</h2>
      <p class="text-muted mb-4">AI 时代的路由器与配置器，自带安全带</p>
      <div class="flex gap-3 items-center" style="justify-content:center;flex-wrap:wrap">
        <span class="tag tag-blue">v${State.get('status').version || '?'}</span>
        <span class="tag tag-green">MIT License</span>
        <span class="tag tag-purple">Go 1.23</span>
        <span class="tag tag-cyan">Zero Dependencies</span>
      </div>
      <p class="text-sm text-muted mt-4" style="max-width:500px;margin:var(--s-4) auto 0">
        本地优先的 AI 安全网关：WAF / 语义防护 / 限流 / IP 信誉 / RBAC / 审计 / PII 脱敏。
        解压即用，安全常驻。
      </p>
    </div>
  `;
}

// ===================== v5.4 Hub Pages =====================
function hubCard(id, icon, title, desc, meta, planned) {
  return `<div class="hub-card" ${planned ? '' : `data-tsg-click="nav" data-tsg-arg="${escHtml(id)}"`} style="${planned ? 'opacity:.62;cursor:default' : ''}">
    <div class="flex items-center gap-2" style="margin-bottom:8px"><span class="nav-icon">${ICONS[icon] || ''}</span><h3>${title}</h3></div>
    <p>${desc}</p><div class="hub-meta">${meta || ''}</div>
  </div>`;
}

function renderConnectHub() {
  return `
    <div class="card" style="margin-bottom:14px">
      <div class="card-header"><div class="card-title"><span class="dot"></span>连接</div>
        <span class="text-xs text-muted">模型、智能体与外部工具的入口</span></div>
      <p class="text-sm text-muted">先把模型接上，再按需挂智能体和工具；未实现的连接器不占导航，也不会伪装成可用。</p>
    </div>
    <div class="hub-grid">
      ${hubCard('models', 'connect', '模型运行时', '本地模型、云端 Provider 与健康探测。', '已实现')}
      ${hubCard('agents', 'chat', '智能体', '多智能体协作与角色配置。', '已实现')}
      ${hubCard('mcp', 'connect', 'MCP 工具', '第三方 MCP 服务与工具市场。', '已实现')}
      ${hubCard('connectors', 'network', '连接器', '飞书、Notion 等外部系统适配。', '已实现')}
      ${hubCard('search', 'network', '网页搜索', '搜索源、抓取与引用链路。', '已实现')}
      ${hubCard('kb', 'network', '知识库', '内置常识与可检索索引，可增删。', '已实现')}
    </div>`;
}

function renderPolicyHub() {
  return `
    <div class="card" style="margin-bottom:14px">
      <div class="card-header"><div class="card-title"><span class="dot"></span>策略</div>
        <span class="text-xs text-muted">角色、配额与容灾口径</span></div>
      <p class="text-sm text-muted">策略是控制面的“规则层”：先定角色与预算，再定回退；所有判定都应可审计。</p>
    </div>
    <div class="card" style="margin-bottom:14px" id="policy-perm">
      <div class="card-header"><div class="card-title"><span class="dot"></span>权限分档</div>
        <span class="tag tag-blue" id="perm-mode-tag">读取中…</span></div>
      <div id="perm-body"><p class="text-sm text-muted">正在读取真实计数…</p></div>
    </div>
    <div class="hub-grid">
      ${hubCard('persona', 'policy', '职业与角色', '按职业约束模型能力、上下文与并发。', '已实现')}
      ${hubCard('governance', 'policy', '配额与治理', '租户/用户/组三层日配额与共享状态。', '已实现')}
      ${hubCard('meter', 'policy', 'Token 计量', '成本、用量与预算预警。', '已实现')}
      ${hubCard('fallback', 'policy', '回退策略', 'Provider 熔断、降级与重试顺序。', '已实现')}
    </div>`;
}

// v5.5.59：权限分档卡。只读真实计数，唯一可写的是「管」档口径（用户自己定）。
function permDaysLeft(pt) {
  if (!pt || !pt.observeSince) return (pt && pt.observeWindow) || 7;
  const t = Date.parse(pt.observeSince);
  if (!isFinite(t)) return (pt && pt.observeWindow) || 7;
  const left = ((pt && pt.observeWindow) || 7) - Math.floor((Date.now() - t) / 86400000);
  return Math.max(0, left);
}

function permTierBodyHtml(pt, scopes) {
  pt = pt || {}; scopes = scopes || [];
  const rows = [
    { k: 'L1', n: '看', what: '只读、查询、纯计算', how: '直接放行，不打扰' },
    { k: 'L2', n: '动', what: '写入、启停、可回滚', how: '首次一次确认，30 分钟免问' },
    { k: 'L3', n: '管', what: '删除、执行、外发、改安全配置', how: '默认拒绝，需显式解锁' },
  ];
  let h = '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px">' +
    rows.map(function(r) {
      return '<div style="border:1px solid var(--line,#e5e5ea);border-radius:10px;padding:10px">' +
        '<div><b>' + r.n + '</b> <span class="text-xs text-muted">' + r.k + '</span></div>' +
        '<div class="text-sm">' + r.what + '</div>' +
        '<div class="text-xs text-muted">' + r.how + '</div></div>';
    }).join('') + '</div>';
  const isObserve = (pt.mode || 'observe') === 'observe';
  h += '<p class="text-sm" style="margin-top:10px">' + (isObserve ? '观察期' : '生效中') +
    '：本会被拦 <b>' + (pt.wouldBlock || 0) + '</b> 次，已拦 <b>' + (pt.denied || 0) + '</b> 次。' +
    ((pt.recent && pt.recent.length) ? '最近：' + escHtml(pt.recent.join('、')) + '。' : '') + '</p>';
  h += '<p class="text-sm text-muted">「管」档口径：' +
    '<select data-tsg-change="permL3" style="margin-left:6px;min-width:190px">' +
    '<option value="deny"' + (pt.l3 === 'deny' ? ' selected' : '') + '>直接拒绝（推荐）</option>' +
    '<option value="confirm"' + (pt.l3 === 'confirm' ? ' selected' : '') + '>每次确认后放行</option>' +
    '</select><span id="perm-saved" class="text-xs" style="margin-left:8px;opacity:0;transition:opacity .2s"></span></p>';
  (pt.risks || []).slice(0, 2).forEach(function(r) {
    h += '<p class="text-sm" style="color:#c0392b">• ' + escHtml(r.title || 'MCP 配置过宽') +
      '：' + escHtml(r.detail || '') + '<br><span class="text-muted">需要做：' +
      escHtml(r.fix || '检查 mcp.externalServers 根路径') + '</span></p>';
  });
  if (scopes.length) {
    h += '<p class="text-sm text-muted">管理面 9 个子面：' + scopes.map(function(x) {
      return escHtml((x.label || x.sub) + ' ' + x.tier);
    }).join(' · ') + '</p>';
  }
  return h;
}

async function renderPermCard() {
  const box = document.getElementById('perm-body');
  if (!box) return;
  try {
    const d = await API.get('/api/status');
    const pt = d.permTier || {};
    box.innerHTML = permTierBodyHtml(pt, d.adminScopes || []);
    const tag = document.getElementById('perm-mode-tag');
    if (tag) {
      const mode = pt.mode || 'observe';
      tag.textContent = mode === 'observe'
        ? ('观察期 · 剩 ' + permDaysLeft(pt) + ' 天')
        : (mode === 'auto' ? '已生效' : '已关闭');
    }
  } catch (e) {
    box.innerHTML = '<p class="text-sm text-muted">读取失败：' +
      escHtml(String(e && e.message ? e.message : e)) + '</p>';
  }
}

function initPolicy() { renderPermCard(); }

/** 保存「管」档口径；失败不弹窗，就地提示（headless/窄屏都安全） */
async function setPermL3(v) {
  const el = function() { return document.getElementById('perm-saved'); };
  try {
    await API.post('/api/admin/config', { 'permTier.l3': v });
    await renderPermCard();
    const s = el();
    if (s) {
      s.textContent = '已保存：' + (v === 'deny' ? '直接拒绝' : '每次确认');
      s.style.opacity = '1';
      setTimeout(function() { s.style.opacity = '0'; }, 2200);
    }
  } catch (e) {
    const msg = '保存失败：' + (e && e.message ? e.message : e);
    const s = el();
    if (s) s.textContent = msg; else console.error(msg);
  }
}
window._permL3 = setPermL3;

function renderNetwork() {
  return `
    <div class="card" style="margin-bottom:14px">
      <div class="card-header"><div class="card-title"><span class="dot"></span>Mesh 组网与资源调度</div>
        <span class="tag tag-blue" id="mesh-status-tag">检测 sidecar…</span></div>
      <p class="text-sm text-muted" id="mesh-status-text">数据面由独立 Rust <code>tsg-meshd</code> sidecar 承担；不在位时自动回退 Go 单机 DRF，主 Go 二进制保持零第三方依赖。</p>
    </div>
    <div class="hub-grid">
      ${hubCard('network', 'network', '成员发现', 'QUIC 成员 ping/pong 与 Alive/Suspect/Dead 故障检测已可验证；gossip/反熵待接。', 'QUIC+SWIM 检测 · 反熵待接', true)}
      ${hubCard('network', 'network', '能力卡', '节点/智能体身份、等级与能力声明。', '已实现 · internal/mesh', true)}
      ${hubCard('network', 'network', '任务信封', '签名、内容哈希、截止时间与重放防护。', '已实现 · internal/mesh', true)}
      ${hubCard('network', 'policy', 'DRF 调度', '满足等级/能力/容量后，选主导资源占比最小的节点。', 'Rust/Go 双引擎 · 单机可验证', true)}
    </div>
    <div class="card" style="margin-top:14px">
      <div class="card-header"><div class="card-title"><span class="dot"></span>跑一次放置</div>
        <button class="btn btn-sm" id="mesh-run-btn">运行 DRF 示例</button></div>
      <pre id="mesh-schedule-result" class="text-xs text-muted" style="white-space:pre-wrap;margin:0">点击按钮，向 /api/mesh/schedule 提交一个任务与一个节点，查看 engine 与放置结果。</pre>
    </div>
    <div class="card" style="margin-top:14px"><p class="text-xs text-muted">v5.4 已交付单机可验证的 DRF 调度、Rust QUIC 成员探测与 Alive/Suspect/Dead 故障检测；跨机任务下发、gossip 反熵与 mTLS 轮换仍未实现，不在 UI 里假装可用。</p></div>`;
}

async function initNetwork() {
  const runBtn = document.getElementById('mesh-run-btn');
  if (runBtn) runBtn.addEventListener('click', runMeshSchedule);
  const tag = document.getElementById('mesh-status-tag');
  const text = document.getElementById('mesh-status-text');
  if (!tag || !text) return;
  try {
    const s = await API.get('/api/mesh/status');
    if (s.available) {
      tag.textContent = 'Rust sidecar 可用';
      tag.className = 'tag tag-green';
      text.innerHTML = `<code>${s.path || 'tsg-meshd'}</code> 可执行（${s.version || 'unknown'}）；调度请求将优先交给 Rust，进程边界不经过 cgo。`;
    } else {
      tag.textContent = 'Go 回退可用';
      tag.className = 'tag tag-yellow';
      text.textContent = '未检测到 tsg-meshd 可执行文件；DRF 调度回退到 Go 单机内核，响应 engine=go。';
    }
  } catch (e) {
    tag.textContent = '状态不可读';
    tag.className = 'tag tag-yellow';
    text.textContent = '无法读取 /api/mesh/status：' + (e.message || e);
  }
}

async function runMeshSchedule() {
  const out = document.getElementById('mesh-schedule-result');
  if (out) out.textContent = '运行中…';
  const req = {
    nowMs: 0,
    jobs: [{ id: 'demo-job', demand: { cpu: 1, memoryMB: 64, gpu: 0 }, minLevel: 1, priority: 0, deadlineMs: 0 }],
    offers: [{ nodeId: 'demo-node', agentId: 'demo-agent', level: 2, capacity: { cpu: 8, memoryMB: 1024, gpu: 0 }, used: { cpu: 0, memoryMB: 0, gpu: 0 } }],
  };
  try {
    const res = await API.post('/api/mesh/schedule', req);
    if (out) out.textContent = 'engine: ' + res.engine + '\n' + JSON.stringify(res, null, 2);
  } catch (e) {
    if (out) out.textContent = '失败：' + (e.message || e);
  }
}

function renderSecurityHub() {
  return `
    <div class="tabs" id="sec-hub-tabs">
      <button class="tab active" data-tsg-click="switchSecurityTab" data-tsg-arg="overview">安全中心</button>
      <button class="tab" data-tsg-click="switchSecurityTab" data-tsg-arg="risk">防护决策</button>
      <button class="tab" data-tsg-click="switchSecurityTab" data-tsg-arg="waf">WAF 日志</button>
      <button class="tab" data-tsg-click="switchSecurityTab" data-tsg-arg="status">安全总览</button>
    </div>
    <div id="sec-hub-body">${renderSec360()}</div>`;
}

function switchSecurityTab(tab, btn) {
  const map = {
    overview: [renderSec360, initSec360],
    risk: [renderRisk, initRisk],
    waf: [renderWAF, initWAF],
    status: [renderSecurity, null],
  };
  const pair = map[tab]; if (!pair) return;
  const body = document.getElementById('sec-hub-body');
  if (!body) return;
  body.innerHTML = pair[0]();
  document.querySelectorAll('#sec-hub-tabs .tab').forEach(el => el.classList.remove('active'));
  if (btn) btn.classList.add('active');
  if (pair[1]) setTimeout(pair[1], 50);
}

window.switchSecurityTab = switchSecurityTab;
function initSecurityHub() { setTimeout(() => { if (typeof initSec360 === 'function') initSec360(); }, 50); }

// ===================== Placeholder Pages =====================
function renderPlaceholder() {
  const page = State.get('currentPage');
  return `<div class="card"><div class="empty-state"><div class="empty-icon">🚧</div><p><b>${page}</b> 页面正在建设中</p></div></div>`;
}
function renderPersona() {
  return `
    <div class="card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>当前职业</div>
        <button class="btn btn-ghost btn-sm" data-tsg-click="initPersona">刷新</button></div>
      <div id="persona-hero" class="text-muted">正在读取职业配置…</div>
    </div>
    <div id="persona-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:var(--s-4);margin:var(--s-4) 0"></div>
    <div class="card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>调用链与资源策略</div></div>
      <div id="persona-strategy" class="text-muted">加载中…</div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>模型匹配</div>
        <span class="text-xs text-muted">按当前职业的必需能力与上下文窗口筛选</span></div>
      <div id="persona-matrix" class="text-muted">加载中…</div>
    </div>
  `;
}

async function initPersona() {
  const grid = document.getElementById('persona-grid');
  if (!grid) return;
  try {
    const [pl, ch, mm, ml] = await Promise.all([
      API.get('/api/admin/v38/personas?lite=1'),
      API.get('/api/admin/v38/chainopt/status'),
      API.get('/api/admin/v38/model-matrix?limit=8'),
      API.get('/api/models?limit=8&offset=0'),
    ]);
    const personas = pl.personas || [];
    const curId = pl.current || 'general';
    const cur = personas.find(p => p.id === curId) || {};
    document.getElementById('persona-hero').innerHTML = `
      <div class="flex items-center gap-4" style="flex-wrap:wrap">
        <div style="font-size:42px;line-height:1">${escHtml(cur.icon || '🎭')}</div>
        <div style="flex:1;min-width:220px">
          <div class="flex items-center gap-2"><b style="font-size:18px">${escHtml(cur.name || '未设置')}</b>
            <span class="tag tag-green">生效中</span><span class="text-xs text-muted">id: ${escHtml(curId)}</span></div>
          <div class="text-sm text-muted" style="margin-top:4px">${escHtml(cur.description || '')}</div>
        </div>
      </div>`;
    grid.innerHTML = personas.map(p => {
      const active = p.id === curId;
      const tags = (p.shortTags || []).map(t => `<span class="tag" style="background:var(--c-bg-3);color:var(--c-text-2)">${escHtml(t)}</span>`).join(' ');
      const pref = (p.preferredProviders || []).map(escHtml).join(' → ') || '—';
      const caps = (p.requiredCaps || []).map(c => `<span class="tag tag-blue">${escHtml(c)}</span>`).join(' ');
      return `
        <div class="card" style="padding:var(--s-4);border-color:${active ? 'var(--c-accent)' : 'var(--c-border)'};box-shadow:${active ? '0 0 0 1px var(--c-accent) inset' : 'none'}">
          <div class="flex items-start gap-3">
            <div style="font-size:32px;line-height:1">${escHtml(p.icon || '🎭')}</div>
            <div style="flex:1">
              <div class="flex items-center justify-between" style="gap:var(--s-2)">
                <b>${escHtml(p.name)}</b>${active ? '<span class="tag tag-green">当前</span>' : ''}
              </div>
              <div class="text-xs text-muted">${escHtml(p.ageRange || '')}</div>
            </div>
          </div>
          <p class="text-sm" style="margin:var(--s-3) 0;color:var(--c-text-2);min-height:42px">${escHtml(p.description || '')}</p>
          <div class="flex gap-1" style="flex-wrap:wrap;margin-bottom:var(--s-3)">${tags}</div>
          <div class="text-xs text-muted">偏好模型：${pref}</div>
          <div class="flex gap-1" style="flex-wrap:wrap;margin:6px 0">${caps}</div>
          <div class="text-xs text-muted">并发 ${escHtml(String(p.maxConcurrent || '—'))} · 上下文 ≥ ${escHtml(String(p.contextWindowMin || '—'))}</div>
          <button class="btn ${active ? 'btn-ghost' : 'btn-primary'} btn-sm" style="margin-top:var(--s-3);width:100%" data-tsg-click="selectPersona" data-tsg-arg="${escHtml(p.id)}" ${active ? 'disabled' : ''}>${active ? '正在使用' : '切换到此职业'}</button>
        </div>`;
    }).join('');
    const rs = ch.resource || {};
    const hints = ch.hints || {};
    document.getElementById('persona-strategy').innerHTML = `
      <div class="flex gap-2" style="flex-wrap:wrap;margin-bottom:var(--s-3)">
        <span class="tag tag-blue">最大并发 ${escHtml(String(rs.maxConcurrent || '—'))}</span>
        <span class="tag ${hints.cacheFirst ? 'tag-green' : 'tag-blue'}">缓存优先 ${hints.cacheFirst ? '开' : '关'}</span>
        <span class="tag ${hints.stabilityFirst ? 'tag-green' : 'tag-blue'}">稳定优先 ${hints.stabilityFirst ? '开' : '关'}</span>
        <span class="tag ${ch.throttle ? 'tag-red' : 'tag-green'}">${ch.throttle ? '已降载' : '未降载'}</span>
        <span class="tag" style="background:var(--c-bg-3);color:var(--c-text-2)">失败计数 ${escHtml(String(ch.failCount || 0))}</span>
      </div>
      <div class="text-sm text-muted">超时加成 ${escHtml(String(Math.round((hints.timeoutBoost || 0) / 1e6)))} ms · 工具链偏好 ${escHtml(hints.toolChainPref || '—')} · 重试策略 ${escHtml(hints.retryPolicy || '—')} · 文本生成优化 ${hints.optimizeText ? '开' : '关'}</div>`;
    let matrix = mm.matrix || [];
    const styles = (mm.summary || {});
    if (!matrix.length && ml && ml.models) {
      matrix = (ml.models || []).map(m => ({
        model: m.name || m.id || '', provider: m.provider || 'local', caps: m.caps || [],
        contextLen: m.contextLen || 0, suitable: m.status === 'online',
      }));
    }
    const totalModels = (ml && ml.total) || styles.total || matrix.length;
    const top = matrix.slice(0, 8);
    document.getElementById('persona-matrix').innerHTML = `
      <div class="text-xs text-muted" style="margin-bottom:var(--s-2)">共 ${escHtml(String(totalModels))} 个模型，符合当前职业 ${escHtml(String(styles.suitable || 0))} 个；必需能力 ${escHtml((styles.required || []).join(', ') || '无')}</div>
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:8px">
        ${top.length ? top.map(m => `<div style="padding:10px 12px;border:1px solid var(--c-border);border-radius:8px;background:var(--c-bg-2)">
          <div class="flex items-center justify-between"><b class="text-sm">${escHtml(m.model)}</b>${m.suitable ? '<span class="tag tag-green">可用</span>' : '<span class="tag" style="background:var(--c-bg-3);color:var(--c-text-2)">未就绪</span>'}</div>
          <div class="text-xs text-muted">${escHtml(m.provider)} · 上下文 ${escHtml(String(m.contextLen || 0))}</div>
          <div class="text-xs text-muted">${escHtml((m.caps || []).join(' / ') || '能力待评估')}</div>
        </div>`).join('') : '<div class="text-muted">暂无可展示模型</div>'}
      </div>`;
  } catch (e) {
    const g = document.getElementById('persona-grid');
    if (g) g.innerHTML = `<div class="card"><div class="text-muted">职业系统读取失败：${escHtml(e.message)}</div></div>`;
  }
}

window._selectPersona = async function(id) {
  try {
    const r = await API.post('/api/admin/v38/persona/select', { id });
    toast((r && r.message) || '职业已切换', 'success');
    await initPersona();
    API.get('/api/status').then(d => State.set('status', d)).catch(() => {});
  } catch (e) { toast('切换失败：' + e.message, 'error'); }
};

function renderMeter() { return renderMeterPage(); }
function renderFallback() { return renderFallbackPage(); }
function renderSearch() { return renderSearchPage(); }
function renderMCP() { return renderMCPPage(); }
function renderConnectors() { return renderConnectorsPage(); }
function renderModules() { return renderModulesPage(); }
function renderGovernance() { return renderGovernancePage(); }
function renderAudit() {
  return pageHeadCard('审计链', '锚点 / 日志 / 导出',
    '锚点每写一条就追加一行，链断了能定位到具体序号。导出是 ndjson，一行一条，方便直接入库。') +
    '<div class="grid grid-3" id="audit-metrics" style="margin-bottom:14px">' +
    '<div class="card"><div class="skeleton" style="height:52px"></div></div>'.repeat(3) + '</div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>链状态</div>' +
    '<div class="card-actions"><button class="btn btn-ghost btn-sm" data-tsg-click="auditDeep">深校验</button>' +
    '<button class="btn btn-ghost btn-sm" data-tsg-click="auditExport">导出 ndjson</button></div></div>' +
    '<div id="audit-chain"><div class="skeleton" style="height:14px;width:70%;margin:8px 0"></div></div></div>' +
    '<div class="card" style="margin-bottom:14px"><div class="card-header"><div class="card-title"><span class="dot"></span>分组摘要</div>' +
    '<span class="text-xs text-muted" id="audit-group-tag">—</span></div><div id="audit-groups"></div></div>' +
    '<div class="card"><div class="card-header"><div class="card-title"><span class="dot"></span>最近审计</div>' +
    '<span class="text-xs text-muted" id="audit-log-tag">读取中…</span></div>' +
    '<input class="input" id="audit-filter" placeholder="按动作名筛选，例如 TIER / DLP / ADMIN_SCOPE" style="margin-bottom:8px">' +
    '<div id="audit-logs" style="max-height:420px;overflow:auto;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12px"></div></div>';
}
let auditLogs = [];
async function initAudit() {
  const box = document.getElementById('audit-chain');
  if (!box) return;
  let verify = null, logs = null, groups = null;
  try { verify = await API.get('/api/admin/audit/verify'); } catch (e) {}
  try { logs = await API.get('/api/admin/audit-logs?limit=500'); } catch (e) {}
  try { groups = await API.get('/api/admin/audit/group-summary'); } catch (e) {}
  const a = (verify && verify.anchor) || {};
  const metrics = document.getElementById('audit-metrics');
  metrics.innerHTML =
    metricTile('审计条数', fmtInt((logs && logs.count) || 0), '租户 ' + escHtml((logs && logs.tenant) || '*')) +
    metricTile('锚点', a.exists ? fmtInt(a.lines) + ' 行' : '未建立', a.exists ? fmtBytes(a.bytes) + ' · ' + fmtInt(a.days) + ' 天' : '首次写入时自动建') +
    metricTile('链完整性', verify && verify.intact ? '通过' : '未通过', verify && verify.intact ? '锚点与日志对得上' : (verify && verify.problem ? verify.problem.slice(0, 40) : '—'));
  box.innerHTML =
    '<p class="text-sm">锚点链 ' + (verify && verify.anchorChainOk ? '<span class="tag tag-green">OK</span>' : '<span class="tag tag-red">断链</span>') +
    ' · MAC 校验 ' + (a.mac_checked ? (a.bad_mac ? '<span class="tag tag-red">' + fmtInt(a.bad_mac) + ' 条坏</span>' : '<span class="tag tag-green">全通过</span>') : '<span class="tag">未启用</span>') +
    ' · 断链 ' + fmtInt(a.chain_breaks) + ' 处 · 坏行 ' + fmtInt(a.bad_lines) + ' 行</p>' +
    (verify && verify.problem ? '<p class="text-sm" style="color:var(--c-accent-red)">' + escHtml(verify.problem) + '</p>' : '') +
    '<p class="text-xs text-muted">可用日期：' + ((verify && verify.availableDates) || []).join('、') + '；深校验会逐条重算哈希，慢一些。</p>';
  const g = (groups && groups.groups) || {};
  const keys = Object.keys(g);
  document.getElementById('audit-group-tag').textContent = keys.length ? keys.length + ' 组' : '租户未配置';
  document.getElementById('audit-groups').innerHTML = keys.length ? keys.map(function(k) {
    return '<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--c-border)">' +
      '<span class="text-sm">' + escHtml(k) + '</span><span class="text-xs text-muted">' + fmtInt(typeof g[k] === 'number' ? g[k] : (g[k] || {}).count) + '</span></div>';
  }).join('') : emptyRow('🏷️', '没有分组（' + escHtml((groups && groups.note) || '该租户未配置') + '）', '配好租户后按租户分组');
  auditLogs = (logs && logs.logs) || [];
  document.getElementById('audit-log-tag').textContent = auditLogs.length + ' 条';
  renderAuditLogs();
  const filter = document.getElementById('audit-filter');
  if (filter) filter.addEventListener('input', renderAuditLogs);
}
function fmtBytes(n) {
  const v = Number(n || 0);
  if (v < 1024) return v + ' B';
  if (v < 1048576) return (v / 1024).toFixed(1) + ' KB';
  return (v / 1048576).toFixed(1) + ' MB';
}
function renderAuditLogs() {
  const box = document.getElementById('audit-logs');
  if (!box) return;
  const q = ((document.getElementById('audit-filter') || {}).value || '').trim().toUpperCase();
  const rows = (q ? auditLogs.filter(function(l) { return String(l).toUpperCase().indexOf(q) >= 0; }) : auditLogs).slice(0, 120);
  box.innerHTML = rows.length ? rows.map(function(l) {
    return '<div style="padding:3px 0;border-bottom:1px solid var(--c-border);word-break:break-all;opacity:.9">' + escHtml(String(l)) + '</div>';
  }).join('') : emptyRow('🗄️', '没有匹配的审计', '换个筛选词');
}
async function auditDeep() {
  const box = document.getElementById('audit-chain');
  if (box) box.innerHTML = '<p class="text-sm text-muted">深校验中，逐条重算哈希…</p>';
  try {
    await API.post('/api/admin/audit/verify', { deep: true });
    await initAudit();
  } catch (e) {
    if (box) box.innerHTML = emptyRow('⚠️', '深校验失败：' + (e && e.message ? e.message : e));
  }
}
async function auditExport() {
  try {
    const resp = await fetch(API._url('/api/admin/audit/export'), { headers: { 'Authorization': 'Bearer ' + State.get('apiKey') } });
    if (!resp.ok) throw new Error(humanErrMsg(resp.status));
    const blob = await resp.blob();
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'tsg-audit-' + new Date().toISOString().slice(0, 10) + '.ndjson';
    document.body.appendChild(a);
    a.click();
    setTimeout(function() { URL.revokeObjectURL(a.href); a.remove(); }, 500);
  } catch (e) {
    const box = document.getElementById('audit-chain');
    if (box) box.insertAdjacentHTML('afterbegin', '<p class="text-sm" style="color:var(--c-accent-red)">导出失败：' + escHtml(e && e.message ? e.message : String(e)) + '</p>');
  }
}
window._auditDeep = auditDeep;
window._auditExport = auditExport;
