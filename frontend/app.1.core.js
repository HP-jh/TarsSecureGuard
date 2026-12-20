'use strict';
/* TarsSecureGuard UI — 核心：状态、API 层、事件委派、路由
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
/* ================================================================
   TarsSecureGuard UI v5.0 — 组件化 JavaScript
   架构：类 React 组件模型，纯 vanilla JS 实现
   - State: 集中式状态管理
   - Router: 基于 hash 的页面路由
   - Components: 声明式组件函数
   - API: 统一的 API 层
   ================================================================ */


// ===================== State Management =====================
const State = {
  _data: {
    currentPage: 'dashboard',
    status: { version: '', shieldMode: '', stats: {}, models: [], device: {} },
    apiKey: localStorage.getItem('tsg_api_key') || '',
    clientAutoKey: false,
    clientIdentity: null,
    logs: [],
    wafLogs: [],
    modules: [],
    pollTimer: null,
    firstRun: false,
  },
  get(key) { return this._data[key]; },
  set(key, value) { this._data[key] = value; this._notify(key, value); },
  _listeners: {},
  on(key, fn) { (this._listeners[key] = this._listeners[key] || []).push(fn); },
  _notify(key, value) { (this._listeners[key] || []).forEach(fn => fn(value)); }
};

// ===================== Desktop / API Base =====================
// 浏览器直连网关时页面由 127.0.0.1:18889 提供，相对路径即可；
// Tauri 客户端页面由 tauri://localhost（Win 为 http://tauri.localhost）提供，
// 必须显式指向本机网关，否则 /api/* 会打到 WebView 自己的 origin 上。
const IS_DESKTOP = location.protocol === 'tauri:' || location.hostname === 'tauri.localhost';
const API_BASE = IS_DESKTOP ? 'http://127.0.0.1:18889' : '';

// 桌面壳把 gateway-key.txt 里的自动生成密钥通过 IPC 下发；同时等本机网关 /health 就绪，
// 避免窗口先加载、引擎后启动造成的“离线”假象。v5.8.0 起不再回退公开默认密钥。
// v5.8.2：Windows 冷启动可能因安全软件扫描让 sidecar 超过 45 秒才监听，
// 原 45 秒上限会让页面带着空密钥渲染并弹出旧式“密钥录入”兜底框；现延长到 180 秒并持续重取密钥。
const DESKTOP_BOOT_WAIT_MS = 180000;
async function desktopPullKey() {
  if (!IS_DESKTOP) return false;
  const invoke = window.__TAURI_INTERNALS__ && window.__TAURI_INTERNALS__.invoke;
  if (!invoke) return false;
  try {
    const info = await invoke('desktop_bootstrap');
    if (info && info.api_key) {
      State.set('apiKey', info.api_key);
      localStorage.setItem('tsg_api_key', info.api_key);
      return true;
    }
  } catch (e) { /* 壳未就绪：等下一轮重试 */ }
  return false;
}
async function desktopBootstrap() {
  if (!IS_DESKTOP) return;
  await desktopPullKey();
  const deadline = Date.now() + DESKTOP_BOOT_WAIT_MS;
  while (Date.now() < deadline) {
    if (!State.get('apiKey')) await desktopPullKey();
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort(), 2500);
    let healthy = false;
    try {
      const r = await fetch(API_BASE + '/health', { cache: 'no-store', signal: ctl.signal });
      healthy = r.ok;
    } catch (e) { /* 引擎还没监听或单次探活超时，继续等 */ }
    finally { clearTimeout(timer); }
    if (healthy) {
      // 健康后再重试几次取密钥，覆盖“已监听但 key 文件刚写完”的极短窗口。
      for (let i = 0; i < 10 && !State.get('apiKey'); i++) {
        await desktopPullKey();
        if (State.get('apiKey')) break;
        await new Promise(res => setTimeout(res, 200));
      }
      return;
    }
    await new Promise(res => setTimeout(res, 400));
  }
}

// v5.8.0 双击即用：只在本机回环同源接口取自动生成的管理密钥与身份，不再要求用户手填。
// 返回 true 表示拿到了有效密钥（页面已自动写入 State + localStorage）。
let _clientBootstrapInflight = null;
async function clientAutoBootstrap() {
  if (_clientBootstrapInflight) return _clientBootstrapInflight;
  _clientBootstrapInflight = (async function() {
    try {
      const r = await fetch(API_BASE + '/api/client/bootstrap', { cache: 'no-store', credentials: 'same-origin' });
      if (!r.ok) return false;
      const data = await r.json();
      if (!data || !data.api_key) return false;
      State.set('apiKey', data.api_key);
      localStorage.setItem('tsg_api_key', data.api_key);
      State.set('clientAutoKey', true);
      if (data.identity) {
        State.set('clientIdentity', data.identity);
        applyIdentityView(data.identity);
      }
      if (data.first_run && !data.auto_key) State.set('firstRun', true);
      return true;
    } catch (e) {
      return false;
    } finally {
      _clientBootstrapInflight = null;
    }
  })();
  return _clientBootstrapInflight;
}

// 双击启动时由本机一次性令牌自动登录（?dt=...），令牌用后即废；不写入日志。
async function desktopTokenBootstrap() {
  let token = '';
  try { token = new URLSearchParams(location.search).get('dt') || ''; } catch (e) { token = ''; }
  if (!token) return false;
  try {
    const r = await fetch(API_BASE + '/api/desktop/bootstrap', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-TSG-Desktop': '1' },
      body: JSON.stringify({ token: token }),
      cache: 'no-store',
      credentials: 'same-origin',
    });
    if (!r.ok) return false;
    const data = await r.json();
    if (!data || !data.apiKey) return false;
    State.set('apiKey', data.apiKey);
    localStorage.setItem('tsg_api_key', data.apiKey);
    State.set('clientAutoKey', true);
    if (data.identity) { State.set('clientIdentity', data.identity); applyIdentityView(data.identity); }
    try { history.replaceState(null, '', location.pathname + location.hash); } catch (e) { /* 忽略 */ }
    return true;
  } catch (e) { return false; }
}

// 把当前身份写到侧栏用户块（纯 textContent，不拼 HTML）。
function applyIdentityView(ident) {
  if (!ident) return;
  const name = ident.displayName || ident.name || '管理员';
  const role = ident.roleLabel || (ident.role === 'global_admin' ? '管理员' : (ident.role || '成员'));
  const scope = ident.multiUser ? (ident.teamName || ident.roleLabel || role) : (ident.roleLabel || role);
  const elName = document.querySelector('.user-name');
  const elRole = document.querySelector('.user-role');
  const elAv = document.querySelector('.user-avatar');
  if (elName) elName.textContent = name;
  if (elRole) elRole.textContent = scope + ' · 点击可改名';
  if (elAv) elAv.textContent = Array.from(name)[0] || '管';
  const box = document.querySelector('.user-info');
  if (box) box.title = '当前身份：' + name + '（' + role + '）';
}
async function loadIdentityView() {
  try {
    const r = await API.get('/api/identity/me', { fresh: true });
    if (r && r.identity) {
      State.set('clientIdentity', r.identity);
      applyIdentityView(r.identity);
    }
  } catch (e) { /* 401 时由 API 层触发自动填充/密钥框 */ }
}

// ===================== API Layer =====================
// v5.6.2：控制台同一页面会并行发多个请求（首屏 /api/status 曾一次发 3 份）。
// 这里做 700ms 短缓存 + 在途请求合并 + 429 单次温和重试，并保留 HTTP 状态到 Error，
// 防止按钮/页面把 503「模块未启用」误报成笼统的「内部错误」。
const API = {
  _cache: {},
  _inflight: {},
  _epoch: 0,
  _url(path) { return API_BASE + path; },
  _headers() {
    return {
      'Content-Type': 'application/json',
      'Authorization': 'Bearer ' + State.get('apiKey'),
    };
  },
  async _fail(r) {
    let detail = '';
    try {
      const d = await r.json();
      if (d && typeof d.error === 'string') detail = d.error;
    } catch (_) { /* 非 JSON 错误体按状态码兜底 */ }
    let msg = humanErrMsg(r.status);
    if (r.status === 503 && detail) msg = detail;
    const err = new Error(msg);
    err.status = r.status;
    err.detail = detail;
    return err;
  },
  _sleep(ms) { return new Promise(function(resolve) { setTimeout(resolve, ms); }); },
  async _getOnce(path, retried) {
    const r = await fetch(this._url(path), { headers: this._headers() });
    if (r.status === 401) {
      // 桌面端优先向壳重新取一次自动密钥（sidecar 晚就绪时 State 里可能还是空值）。
      if (!retried && IS_DESKTOP && await desktopPullKey()) return this._getOnce(path, true);
      if (!retried && await clientAutoBootstrap()) return this._getOnce(path, true);
      if (State.get('firstRun')) { window._onbShow && window._onbShow(); return Promise.reject(await this._fail(r)); }
      askGatewayKey(); throw await this._fail(r);
    }
    if (r.status === 429 && !retried) {
      const sec = parseInt(r.headers.get('Retry-After') || '1', 10);
      await this._sleep(Math.min(3000, Math.max(400, (isFinite(sec) ? sec : 1) * 1000)));
      return this._getOnce(path, true);
    }
    if (!r.ok) throw await this._fail(r);
    return r.json();
  },
  get(path, opts) {
    const fresh = !!(opts && opts.fresh);
    const now = Date.now();
    const hit = this._cache[path];
    if (!fresh && hit && now - hit.at < 700) return Promise.resolve(hit.data);
    if (!fresh && this._inflight[path]) return this._inflight[path];
    const epoch = this._epoch;
    const p = this._getOnce(path, false).then(data => {
      if (epoch === this._epoch) this._cache[path] = { at: Date.now(), data: data };
      return data;
    }).finally(() => {
      if (this._inflight[path] === p) delete this._inflight[path];
    });
    if (!fresh) this._inflight[path] = p;
    return p;
  },
  invalidate() {
    this._epoch++;
    this._cache = {};
  },
  async post(path, body, retried) {
    const r = await fetch(this._url(path), { method: 'POST', headers: this._headers(), body: JSON.stringify(body || {}) });
    if (r.status === 401) {
      if (!retried && IS_DESKTOP && await desktopPullKey()) return this.post(path, body, true);
      if (!retried && await clientAutoBootstrap()) return this.post(path, body, true);
      if (State.get('firstRun')) { window._onbShow && window._onbShow(); throw await this._fail(r); }
      askGatewayKey(); throw await this._fail(r);
    }
    if (!r.ok) throw await this._fail(r);
    const data = await r.json();
    this.invalidate(); // 写操作后清掉 GET 短缓存，避免页面读回旧配置
    return data;
  },
};

// ===================== 事件委派 =====================
// 页面里不再写内联事件（onclick="…"）：参数一旦被拼进属性里的 JS 字符串字面量，
// HTML 转义就失效了——转义只保护 HTML 层，不保护 JS 层（单引号能被闭合并逃出字符串）。
// 统一改成 data-tsg-click / data-tsg-change / data-tsg-move 加 data-tsg-arg(N) 参数，
// 由这一层按事件类型分派。动作名与处理函数一一对应，配套门禁 scripts/check-html-events.py
// 会检查：源码零内联事件、每个动作名都有实现、没有登记了却没人用的动作。
const TSG_ACTIONS = {
  click: {
    auditDeep: el => window._auditDeep(),
    bridgeLoad: el => window._bridgeLoad(),
    bridgeRun: el => window._bridgeCall(false),
    bridgeSwarm: el => window._bridgeCall(true),
    auditExport: el => window._auditExport(),
    closeCommandPalette: el => closeCommandPalette(),
    closeModelDetail: el => closeModelDetail(),
    closeShortcuts: el => closeShortcuts(),
    cmdkRun: el => cmdkRun(Number(el.dataset.tsgIdx)),
    copyModelName: el => window._copyModelName(el),
    cycleTheme: el => cycleTheme(),
    editIdentity: el => window._editIdentity(),
    editIdentityCancel: el => window._editIdentityCancel(),
    editIdentitySave: el => window._editIdentitySave(),
    mcpScan: el => window._mcpScan(),
    mcpDiscRefresh: el => window._mcpDiscRefresh(),
    mcpDiscInstall: el => window._mcpDiscInstall(el.dataset.tsgArg),
    mcpDiscTest: el => window._mcpDiscTest(el.dataset.tsgArg),
    mcpDiscRemove: el => window._mcpDiscRemove(el.dataset.tsgArg),
    doSearch: el => window._doSearch(),
    govTab: el => window._govTab(el.dataset.tsgArg),
    hwScan: el => window._hwScan(),
    initPersona: el => initPersona(),
    initSettings: el => initSettings(),
    kbDel: el => window._kbDel(el.dataset.tsgArg),
    kbEdit: el => window._kbEdit(el.dataset.tsgArg),
    kbExportMd: el => window._kbExportMd(el.dataset.tsgArg),
    kbIngest: el => window._kbIngest(),
    kbQuery: el => window._kbQuery(),
    kbReindex: el => window._kbReindex(),
    keyDlgCancel: el => keyDlgCancel(),
    keyDlgSubmit: el => keyDlgSubmit(),
    loadLogs: el => window._loadLogs(),
    loadModels: el => window._loadModels(),
    modelLibraryCheck: el => window._modelLibraryCheck(),
    modelLibraryRefresh: el => window._modelLibraryRefresh(),
    saveGatewayPolicy: el => window._saveGatewayPolicy(),
    loadWAF: el => window._loadWAF(),
    mcpAct: el => window._mcpAct(el.dataset.tsgArg, el.dataset.tsgArg2),
    nav: el => window._nav(el.dataset.tsgArg),
    onbBack: el => window._onbBack(Number(el.dataset.tsgArg)),
    onbFinish: el => window._onbFinish(),
    onbSaveKey: el => window._onbSaveKey(),
    onbSkip: el => window._onbSkip(),
    onbStartDemo: el => window._onbStartDemo(),
    openCommandPalette: el => openCommandPalette(),
    openModelDetail: el => window._openModelDetail(el),
    opsLoad: el => window._opsLoad(el.dataset.tsgArg),
    opsWrite: el => window._opsWrite(el.dataset.tsgArg),
    refreshSecurity: el => window._refreshSecurity(),
    riskFilter: el => window._riskFilter(el.dataset.tsgArg, el.dataset.tsgArg2),
    riskLoad: el => window._riskLoad(el.dataset.tsgArg, el.dataset.tsgArg2),
    runQuickScan: el => runQuickScan(),
    saveApiKey: el => window._saveApiKey(),
    saveProviderKey: el => window._saveProviderKey(el.dataset.tsgArg),
    sec360Scan: el => window._sec360Scan(),
    secExtLoad: el => window._secExtLoad(),
    secExtScan: el => window._secExtScan(el.dataset.tsgArg || ''),
    selectPersona: el => window._selectPersona(el.dataset.tsgArg),
    sendChat: el => window._sendChat(),
    sendTestNotice: el => window._sendTestNotice(),
    switchSecurityTab: el => switchSecurityTab(el.dataset.tsgArg, el),
    tipAct: el => window._tipAct(el),
    tipDismiss: el => window._tipDismiss(el),
    togglePwdVisibility: el => togglePwdVisibility(el.dataset.tsgArg, el),
    toggleSidebar: el => toggleSidebar(),
    toggleTipsCollapse: el => window._toggleTipsCollapse(),
    updateAct: el => window._updateAct(el.dataset.tsgArg),
    voiceToggle: el => window._voiceToggle(),
  },
  change: {
    gatewayPolicyMode: el => window._gatewayPolicyModeChange(el),
    loadLogs: el => window._loadLogs(),
    modelLibraryAutoUpdate: el => window._modelLibraryAutoUpdate(el),
    permL3: el => window._permL3(el.value),
    semanticDegrade: el => window._toggleSemanticDegrade(el),
    setLang: el => setLang(el.value),
    toggleNotify: el => window._toggleNotify(el),
  },
  move: {
    cmdkHover: el => cmdkHover(Number(el.dataset.tsgIdx)),
  },
};

const TSG_EVENTS = { click: 'click', change: 'change', move: 'mouseover' };

Object.keys(TSG_EVENTS).forEach(kind => {
  document.addEventListener(TSG_EVENTS[kind], ev => {
    const t = ev.target;
    const el = t && t.closest ? t.closest('[data-tsg-' + kind + ']') : null;
    if (!el) return;
    // mouseover 会冒泡；这里模拟原来的 mouseenter：只在真正进入该元素时触发一次
    if (kind === 'move' && ev.relatedTarget && el.contains(ev.relatedTarget)) return;
    const key = 'tsg' + kind.charAt(0).toUpperCase() + kind.slice(1);
    const fn = TSG_ACTIONS[kind] && TSG_ACTIONS[kind][el.dataset[key]];
    if (!fn) { console.warn('tsg: 未登记的动作', kind, el.dataset[key]); return; }
    fn(el, ev);
  });
});

// ===================== Navigation Config =====================
// v5.4：一级导航收敛为 7 项；细分子页从 Hub 进入，避免 20 个入口平铺。
const ICONS = {
  dashboard: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>',
  chat: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M21 12a8.5 8.5 0 0 1-8.5 8.5H7l-4 3v-6.5A8.5 8.5 0 1 1 21 12Z"/></svg>',
  connect: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M9 7V3M15 7V3M7 7h10v4a5 5 0 0 1-10 0V7ZM12 16v5"/></svg>',
  policy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="8" cy="6" r="2"/><circle cx="16" cy="12" r="2"/><circle cx="10" cy="18" r="2"/></svg>',
  network: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="18" r="2.5"/><circle cx="19" cy="18" r="2.5"/><path d="M10.5 7.2 6.8 15.8M13.5 7.2l3.7 8.6M7.5 18h9"/></svg>',
  security: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 3 4.5 6v5c0 5 3.2 8.4 7.5 10 4.3-1.6 7.5-5 7.5-10V6L12 3Z"/><path d="m9 12 2 2 4-4"/></svg>',
  settings: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1-2 2-.1-.1a1.7 1.7 0 0 0-1.9-.3 1.7 1.7 0 0 0-1 1.6V20h-3v-.8a1.7 1.7 0 0 0-1-1.6 1.7 1.7 0 0 0-1.9.3l-.1.1-2-2 .1-.1A1.7 1.7 0 0 0 4.6 15a1.7 1.7 0 0 0-1.6-1H3v-3h.8a1.7 1.7 0 0 0 1.6-1 1.7 1.7 0 0 0-.3-1.9l-.1-.1 2-2 .1.1a1.7 1.7 0 0 0 1.9.3H9a1.7 1.7 0 0 0 1-1.6V4h3v.8a1.7 1.7 0 0 0 1 1.6 1.7 1.7 0 0 0 1.9-.3l.1-.1 2 2-.1.1a1.7 1.7 0 0 0-.3 1.9V10a1.7 1.7 0 0 0 1.6 1h.8v3h-.8a1.7 1.7 0 0 0-1.6 1Z"/></svg>',
  risk: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 4.5 3.5 19h17L12 4.5Z"/><path d="M12 10v4M12 16.6v.4"/></svg>',
  waf: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M4 5h16l-6 7v6l-4 2v-8L4 5Z"/></svg>',
  meter: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M4 17a8 8 0 1 1 16 0"/><path d="M12 17l4-5"/><circle cx="12" cy="17" r="1.4"/></svg>',
  fallback: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M4 8h11a4 4 0 0 1 0 8H9"/><path d="m7 5 3 3-3 3M12 13l-3 3 3 3"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="11" cy="11" r="6.5"/><path d="m16 16 4.5 4.5"/></svg>',
  mcp: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M9 3v5M15 3v5"/><path d="M6 8h12v4a6 6 0 0 1-12 0V8ZM12 18v3"/></svg>',
  kb: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M4 5h9a3 3 0 0 1 3 3v12H7a3 3 0 0 1-3-3V5Z"/><path d="M19 8v12H7"/></svg>',
  connectors: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M9.5 14.5 14.5 9.5"/><path d="M8 12 5.8 14.2a3 3 0 0 0 4.2 4.2L12 16"/><path d="M16 12l2.2-2.2a3 3 0 0 0-4.2-4.2L12 8"/></svg>',
  governance: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path d="M12 4v16M6 8h12M4 20h16"/><path d="M6 8 3.5 14h5L6 8ZM18 8l-2.5 6h5L18 8Z"/></svg>',
  audit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="4.5" y="3.5" width="15" height="17" rx="2.5"/><path d="M8.5 9h7M8.5 13h7M8.5 17h4"/></svg>',
  logs: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="3.5" y="4" width="17" height="16" rx="2.5"/><path d="m7 9 2.5 2L7 13M12.5 13H17"/></svg>',
  modules: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="3.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="3.5" width="7" height="7" rx="1.5"/><rect x="3.5" y="13.5" width="7" height="7" rx="1.5"/><rect x="13.5" y="13.5" width="7" height="7" rx="1.5"/></svg>',
  about: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="12" r="8.5"/><path d="M12 11v5M12 8v.4"/></svg>',
  agents: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><circle cx="12" cy="5.5" r="2.5"/><circle cx="5.5" cy="18" r="2.5"/><circle cx="18.5" cy="18" r="2.5"/><path d="M12 8v3M12 11 6.8 15.8M12 11l5.2 4.8"/></svg>',
  persona: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><rect x="3" y="5" width="18" height="14" rx="2.5"/><circle cx="9" cy="11" r="2"/><path d="M6 16c.6-1.6 1.7-2.4 3-2.4s2.4.8 3 2.4M15 10h3M15 13.5h3"/></svg>'
};
const NAV_SECTIONS = [
  { title: '常用', items: [
    { id: 'dashboard', icon: 'dashboard', label: '首页' },
    { id: 'network', icon: 'network', label: '我的团队', badge: '核心' },
    { id: 'security_hub', icon: 'security', label: '安全防护' },
    { id: 'chat', icon: 'chat', label: 'AI 助手' },
    { id: 'guide', icon: 'about', label: '新手指南', badge: '小白' },
  ]},
  { title: '工作区', items: [
    { id: 'connect', icon: 'connect', label: '模型与连接' },
    { id: 'kb', icon: 'kb', label: '知识与工具' },
    { id: 'policy', icon: 'policy', label: '策略与编排' },
  ]},
  { title: '系统', items: [
    { id: 'audit', icon: 'audit', label: '安全记录' },
    { id: 'settings', icon: 'settings', label: '设置' },
  ]},
];
// 子页面归属：侧栏停在所属枢纽项上，避免进入 models/defense/persona 后侧栏“全不亮”。
const NAV_PARENTS = {
  models: 'connect', agents: 'connect', mcp: 'connect', connectors: 'connect', search: 'connect',
  persona: 'policy', orchestration: 'policy', mindmap: 'policy', governance: 'policy', meter: 'policy', fallback: 'policy',
  defense: 'security_hub', sec360: 'security_hub', risk: 'security_hub', security: 'security_hub', waf: 'security_hub',
  logs: 'audit',
  modules: 'settings', about: 'settings', opsapi: 'settings',
};
function navParentFor(pageId) { return NAV_PARENTS[pageId] || pageId; }
// 手机骨架：底部 5 项 tab；PAGE_META.mobile 是唯一“主 tab 归属”声明。
const MOBILE_TABS = [
  { id: 'dashboard', tab: 'home', label: '首页', icon: 'dashboard' },
  { id: 'security_hub', tab: 'security', label: '防护', icon: 'security' },
  { id: 'chat', tab: 'chat', label: 'AI 助手', icon: 'chat' },
  { id: 'network', tab: 'network', label: '设备', icon: 'network' },
  { id: 'settings', tab: 'me', label: '我的', icon: 'settings' },
];
const MOBILE_TAB_PAGES = {
  home: ['dashboard'],
  security: ['security_hub', 'defense', 'sec360', 'risk', 'security', 'waf', 'audit'],
  chat: ['chat'],
  network: ['network'],
  me: ['settings', 'guide', 'connect', 'models', 'meter', 'fallback', 'kb', 'mcp', 'connectors', 'search', 'modules', 'governance', 'persona', 'agents', 'orchestration', 'mindmap', 'logs', 'about', 'policy', 'opsapi'],
};
function mobileTabForPage(pageId) {
  // PAGE_META.mobile.tab 是唯一声明源；查不到时才回退到兼容分组表
  if (typeof PAGE_META !== 'undefined') {
    const meta = PAGE_META.find(function(m) { return m.id === pageId; });
    if (meta && meta.mobile && meta.mobile.tab) return meta.mobile.tab;
  }
  for (const tab of MOBILE_TABS) {
    if ((MOBILE_TAB_PAGES[tab.tab] || []).indexOf(pageId) >= 0) return tab.tab;
  }
  return 'home';
}
function mobileTabIndex(pageId) {
  const tab = mobileTabForPage(pageId);
  for (let i = 0; i < MOBILE_TABS.length; i++) if (MOBILE_TABS[i].tab === tab) return i;
  return -1;
}

// ===================== Router =====================
// 每个页面记住自己的滚动位置，切回来还在原处；页面切换优先走 View Transitions，
// 不支持或用户要求减动效时退回瞬时替换（功能不受影响）。
const pageScrollMemory = {};

function pageFromHash() {
  const raw = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
  if (!raw) return '';
  return PAGE_META.some(function(m) { return m.id === raw; }) ? raw : '';
}

function applyRoute(pageId) {
  State.set('currentPage', pageId);
  renderNav();
  renderPage();
  // 关闭移动端侧边栏
  closeSidebar();
}

function navigateTo(pageId, opts) {
  // 只接受白名单页面，避免手输 hash 进入占位页或空页
  if (!PAGE_META.some(function(m) { return m.id === pageId; })) return;
  opts = opts || {};
  if (!opts.fromLocation) {
    const hash = '#/' + pageId;
    if (location.hash !== hash) history.pushState({ page: pageId }, '', hash);
  }
  const prev = State.get('currentPage');
  if (prev && prev !== pageId) pageScrollMemory[prev] = window.scrollY;
  const targetY = pageScrollMemory[pageId] || 0;
  const oldIdx = mobileTabIndex(prev), newIdx = mobileTabIndex(pageId);
  const dir = oldIdx >= 0 && newIdx >= 0 && newIdx < oldIdx ? 'back' : 'forward';
  document.documentElement.dataset.vtDir = dir;
  const canTransition = !!document.startViewTransition && !prefersReducedMotion && prev !== pageId;
  if (!canTransition) {
    applyRoute(pageId);
    window.scrollTo(0, targetY);
    return;
  }
  const vt = document.startViewTransition(function() { applyRoute(pageId); });
  // 连续快速切换页面时浏览器会 skip 上一段过渡：finished / ready 都可能 reject，
  // 必须显式接住（ready 即使没用到也会产生未处理拒绝），否则控制台报未处理异常
  const settle = function() { window.scrollTo(0, targetY); };
  vt.finished.then(settle, settle);
  if (vt.ready && typeof vt.ready.catch === 'function') vt.ready.catch(function() {});
  if (vt.updateCallbackDone && typeof vt.updateCallbackDone.catch === 'function') vt.updateCallbackDone.catch(function() {});
  // 过渡期间先把位置落定，避免旧快照带着上一页的偏移
  window.scrollTo(0, 0);
}

// 前进/后退或手改 hash 时，路由跟着 URL 走；刷新不再回到首页、后退不再没反应。
function syncRouteFromLocation() {
  const page = pageFromHash() || 'dashboard';
  if (page !== State.get('currentPage')) navigateTo(page, { fromLocation: true });
}
window.addEventListener('popstate', syncRouteFromLocation);
window.addEventListener('hashchange', syncRouteFromLocation);

function closeSidebar() {
  const sb = document.getElementById('sidebar');
  const mask = document.getElementById('sidebar-mask');
  if (sb) sb.classList.remove('open');
  if (mask) { mask.classList.remove('show'); mask.style.opacity = ''; }
  document.body.classList.remove('sidebar-open');
}
function toggleSidebar() {
  const sb = document.getElementById('sidebar');
  const mask = document.getElementById('sidebar-mask');
  if (!sb) return;
  const open = !sb.classList.contains('open');
  sb.classList.toggle('open', open);
  if (mask) {
    mask.classList.toggle('show', open);
    mask.style.opacity = open ? '1' : '';
  }
  document.body.classList.toggle('sidebar-open', open);
}

// ===================== Render: Navigation =====================
function renderNav() {
  const nav = document.getElementById('sidebar-nav');
  const pageId = State.get('currentPage');
  const activeId = navParentFor(pageId);
  let html = '';
  for (const section of NAV_SECTIONS) {
    html += `<div class="nav-section"><div class="nav-section-title">${section.title}</div>`;
    for (const item of section.items) {
      const active = item.id === activeId ? ' active' : '';
      const badge = item.badge ? `<span class="nav-badge">${item.badge}</span>` : '';
      const ariaCurrent = active ? ' aria-current="page"' : '';
      html += `<button type="button" class="nav-item${active}"${ariaCurrent} title="${item.label}" aria-label="${item.label}" data-tsg-click="nav" data-tsg-arg="${escHtml(item.id)}"><span class="nav-icon">${ICONS[item.icon] || ''}</span><span class="nav-label">${item.label}</span>${badge}</button>`;
    }
    html += '</div>';
  }
  // 不把 28 个页面全塞进侧栏：固定入口之外，统一从“全部功能”与 Ctrl K 找。
  html += `<button type="button" class="nav-item nav-more" title="全部功能" aria-label="全部功能" data-tsg-click="openCommandPalette">
    <span class="nav-icon">${ICONS.search || ''}</span><span class="nav-label">全部功能</span><span class="nav-more-hint">Ctrl K</span></button>`;
  nav.innerHTML = html;
  renderBottomNav(pageId);
}

function renderBottomNav(current) {
  const nav = document.getElementById('bottom-nav');
  if (!nav) return;
  const activeTab = mobileTabForPage(current);
  nav.replaceChildren();
  MOBILE_TABS.forEach(function(tab) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'bottom-tab' + (tab.tab === activeTab ? ' active' : '');
    btn.dataset.tsgClick = 'nav';
    btn.dataset.tsgArg = tab.id;
    btn.setAttribute('aria-label', tab.label);
    if (tab.tab === activeTab) btn.setAttribute('aria-current', 'page');
    const ico = document.createElement('span');
    ico.className = 'bottom-tab-icon';
    ico.insertAdjacentHTML('afterbegin', ICONS[tab.icon] || '');
    const label = document.createElement('span');
    label.className = 'bottom-tab-label';
    label.textContent = tab.label;
    btn.appendChild(ico);
    btn.appendChild(label);
    nav.appendChild(btn);
  });
}
window._nav = navigateTo;
window.toggleSidebar = toggleSidebar;

// ===================== 页面元数据 =====================
// 一处声明，渲染宏标题、面包屑、命令面板索引都从这里取，避免三处各写一份走偏。
const PAGE_META = [
  // 常用（侧栏常用组）
  { id: 'dashboard', label: '首页', crumb: '先看安全评分，再按“新手三步”开始', group: '常用', icon: 'dashboard', mobile: { tab: 'home', order: 1 } },
  { id: 'network', label: '我的团队', crumb: '给设备组网、给角色分工的地方', group: '常用', icon: 'network', mobile: { tab: 'network', order: 4 } },
  { id: 'security_hub', label: '安全防护', crumb: '给网关做体检、看拦截记录的地方', group: '常用', icon: 'security', mobile: { tab: 'security', order: 2 } },
  { id: 'chat', label: 'AI 助手', crumb: '直接提问就能用，不用记命令', group: '常用', icon: 'chat', mobile: { tab: 'chat', order: 3 } },
  { id: 'guide', label: '新手指南', crumb: '3 分钟看懂这个网关怎么用（点这里就对了）', group: '常用', icon: 'about', mobile: { tab: 'me' } },
  // 模型与连接
  { id: 'connect', label: '模型与连接', crumb: '选 AI 模型、挂外部工具和服务的入口', group: '模型与连接', icon: 'connect', mobile: { tab: 'me' } },
  { id: 'models', label: '模型管理', crumb: '看看哪些 AI 模型可用、挑一个顺手的', group: '模型与连接', icon: 'models' , mobile: { tab: 'me' } },
  { id: 'agents', label: '自动化助手', crumb: '让多个助手分工', group: '模型与连接', icon: 'agents' , mobile: { tab: 'me' } },
  { id: 'mcp', label: '扩展工具', crumb: '通过 MCP 接入的工具', group: '模型与连接', icon: 'mcp' , mobile: { tab: 'me' } },
  { id: 'connectors', label: '外部服务', crumb: '飞书、Notion 等外部系统', group: '模型与连接', icon: 'connectors' , mobile: { tab: 'me' } },
  { id: 'search', label: '网页搜索', crumb: '搜索来源与抓取', group: '模型与连接', icon: 'search' , mobile: { tab: 'me' } },
  // 知识与策略
  { id: 'kb', label: '知识与工具', crumb: '搜索、知识库与可调用的工具', group: '知识与策略', icon: 'kb', mobile: { tab: 'me' } },
  { id: 'policy', label: '策略与编排', crumb: '权限、职业与画布编排', group: '知识与策略', icon: 'policy' , mobile: { tab: 'me' } },
  { id: 'persona', label: '职业模板', crumb: '按职业预设能力与模型', group: '知识与策略', icon: 'persona' , mobile: { tab: 'me' } },
  { id: 'orchestration', label: '关键点与画布', crumb: '编排关键点链路，画布直连智能体', group: '知识与策略', icon: 'policy' , mobile: { tab: 'me' } },
  { id: 'mindmap', label: '思维导图', crumb: '3D 分层导图：定位、提示词、智能体协作、人工选择与模块沉淀', group: '知识与策略', icon: 'policy', mobile: { tab: 'me' } },
  { id: 'governance', label: '共享状态', crumb: '配额与团队共享信息', group: '知识与策略', icon: 'governance' , mobile: { tab: 'me' } },
  { id: 'meter', label: '用量与费用', crumb: '模型调用花了多少', group: '知识与策略', icon: 'meter' , mobile: { tab: 'me' } },
  { id: 'fallback', label: '备用模型', crumb: '主模型失败时用哪个', group: '知识与策略', icon: 'fallback' , mobile: { tab: 'me' } },
  // 安全与记录
  { id: 'audit', label: '安全记录', crumb: '谁在什么时候做了什么，都记在这里', group: '安全与记录', icon: 'audit', mobile: { tab: 'security' } },
  { id: 'defense', label: '防护设置', crumb: '五层防护的开关与状态', group: '安全与记录', icon: 'security' , mobile: { tab: 'security' } },
  { id: 'sec360', label: '一键体检', crumb: '检查这台电脑的防护状态', group: '安全与记录', icon: 'security' , mobile: { tab: 'security' } },
  { id: 'risk', label: '风险判定', crumb: '哪些请求被拦下、为什么', group: '安全与记录', icon: 'risk' , mobile: { tab: 'security' } },
  { id: 'security', label: '防护状态', crumb: '各项防护是否正常', group: '安全与记录', icon: 'security' , mobile: { tab: 'security' } },
  { id: 'waf', label: '拦截记录', crumb: '被规则挡住的请求', group: '安全与记录', icon: 'waf' , mobile: { tab: 'security' } },
  { id: 'logs', label: '运行日志', crumb: '系统运行信息', group: '安全与记录', icon: 'logs' , mobile: { tab: 'me' } },
  // 系统
  { id: 'settings', label: '设置', crumb: '常用设置放前面，高级选项可以不管', group: '系统', icon: 'settings', mobile: { tab: 'me', order: 5 } },
  { id: 'modules', label: '功能开关', crumb: '像手机“应用管理”一样按需开关功能', group: '系统', icon: 'modules' , mobile: { tab: 'me' } },
  { id: 'opsapi', label: '接口能力', crumb: '高级：只有接口、没有独立页面的能力', group: '系统', icon: 'policy' , mobile: { tab: 'me' } },
  { id: 'about', label: '关于', crumb: '版本与桌面客户端', group: '系统', icon: 'about' , mobile: { tab: 'me' } },
];


// ===================== Render: Pages =====================
function renderPage() {
  const page = State.get('currentPage');
  const content = document.getElementById('page-content');
  // 离开页面立即停掉它的轮询与事件监听，避免后台定时器继续打接口、把额度吃光。
  if (State.get('pollTimer')) { clearInterval(State.get('pollTimer')); State.set('pollTimer', null); }
  if (window.__tsgMeshTimer) { clearInterval(window.__tsgMeshTimer); window.__tsgMeshTimer = null; }
  if (window.__tsgMeshCleanup) { try { window.__tsgMeshCleanup(); } catch (_) {} }
  if (window.__tsgMindmapCleanup) { try { window.__tsgMindmapCleanup(); } catch (_) {} }

  // 更新顶栏标题（PAGE_META 是唯一数据源，命令面板共用同一份）
  const meta = PAGE_META.find(m => m.id === page) || { label: page, crumb: '' };
  const title = meta.label;
  const crumb = meta.crumb;
  document.getElementById('page-title').textContent = title;
  document.getElementById('page-breadcrumb').textContent = crumb;

  // 渲染对应页面组件
  const renderers = {
    dashboard: renderDashboard,
    connect: renderConnectHub,
    defense: renderDefensePage,
    opsapi: renderOpsApiPage,
    policy: renderPolicyHub,
    network: renderNetwork,
    security_hub: renderSecurityHub,
    chat: renderChat,
    guide: renderGuide,
    models: renderModels,
    agents: renderAgents,
    sec360: renderSec360,
    risk: renderRisk,
    security: renderSecurity,
    waf: renderWAF,
    logs: renderLogs,
    settings: renderSettings,
    about: renderAbout,
    persona: renderPersona,
    orchestration: renderOrchestration,
    mindmap: renderMindmap,
    meter: renderMeter,
    fallback: renderFallback,
    search: renderSearch,
    mcp: renderMCP,
    connectors: renderConnectors,
    kb: renderKB,
    modules: renderModules,
    governance: renderGovernance,
    audit: renderAudit,
  };

  const renderer = renderers[page] || renderPlaceholder;
  // iOS 大标题：滚动后由顶栏小标题接手
  content.innerHTML = '<div class="page-head"><h1 class="large-title">' + title +
    '</h1><p class="page-sub">' + crumb + '</p></div>' + renderer();
  content.dataset.page = page;
  document.body.dataset.page = page;
  scheduleTabThumbs();

  // 页面加载后初始化
  const inits = {
    dashboard: initDashboard,
    network: initNetwork,
    security_hub: initSecurityHub,
    security: initSecurity,
    chat: initChat,
    guide: initGuide,
    persona: initPersona,
    models: initModels,
    sec360: initSec360,
    risk: initRisk,
    logs: initLogs,
    waf: initWAF,
    settings: initSettings,
    defense: initDefense,
    opsapi: initOpsApi,
    policy: initPolicy,
    meter: initMeter,
    fallback: initFallback,
    modules: initModules,
    connectors: initConnectors,
    mcp: initMCP,
    search: initSearch,
    governance: govRender,
    kb: initKB,
    agents: initAgents,
    audit: initAudit,
    orchestration: initOrchestration,
    mindmap: initMindmap,
  };
  if (inits[page]) setTimeout(inits[page], 50);
  window.dispatchEvent(new CustomEvent('tsg:page', { detail: { page: page } }));
}
