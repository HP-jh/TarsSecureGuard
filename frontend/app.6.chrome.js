'use strict';
/* TarsSecureGuard UI — 模块 6/8：外壳：主题、Toast、命令面板、工具函数与弹窗
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
// ===================== Theme =====================
const THEME_KEY = 'tsg_theme';
function currentTheme() { return localStorage.getItem(THEME_KEY) || 'system'; }
function applyTheme(mode) {
  const root = document.documentElement;
  if (mode === 'light' || mode === 'dark') root.setAttribute('data-theme', mode);
  else root.removeAttribute('data-theme');
  const btn = document.getElementById('theme-btn');
  if (btn) {
    const icon = mode === 'light'
      ? '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>'
      : mode === 'dark'
        ? '<path d="M21 12.8A8.5 8.5 0 1 1 11.2 3 6.5 6.5 0 0 0 21 12.8Z"/>'
        : '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>';
    btn.innerHTML = '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7">' + icon + '</svg>';
    btn.title = '主题：' + ({system:'跟随系统',light:'浅色',dark:'深色'}[mode] || mode);
  }
}
function cycleTheme() {
  const order = ['system', 'light', 'dark'];
  const next = order[(order.indexOf(currentTheme()) + 1) % order.length];
  localStorage.setItem(THEME_KEY, next);
  applyTheme(next);
  toast('主题：' + ({system:'跟随系统',light:'浅色',dark:'深色'}[next]), 'info');
}
window.cycleTheme = cycleTheme;
function initTheme() {
  applyTheme(currentTheme());
  const mq = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)');
  if (mq && mq.addEventListener) mq.addEventListener('change', () => { if (currentTheme() === 'system') applyTheme('system'); });
}

// ===================== Toast System =====================
function toast(message, type) {
  type = type || 'info';
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = 'toast ' + type;
  el.textContent = message;
  container.appendChild(el);
  setTimeout(() => { el.classList.add('hiding'); setTimeout(() => el.remove(), 300); }, 3500);
}
window.toast = toast;

// 按钮涟漪：纯装饰，减动效环境直接不挂
document.addEventListener('pointerdown', function(e) {
  if (prefersReducedMotion) return;
  const btn = e.target && e.target.closest ? e.target.closest('.btn') : null;
  if (!btn || btn.disabled) return;
  const r = btn.getBoundingClientRect();
  const dot = document.createElement('span');
  dot.className = 'ripple';
  dot.style.left = (e.clientX - r.left) + 'px';
  dot.style.top = (e.clientY - r.top) + 'px';
  btn.appendChild(dot);
  setTimeout(function() { dot.remove(); }, 650);
});

// ===================== Command Palette（Ctrl/Cmd+K）=====================
// 页面入口 + 少量动作，全部走键盘：↑↓ 选择、↵ 执行、esc 关闭。
// 不做"假搜索"——没有匹配就明确显示空结果。
const cmdk = { rows: [], index: 0, opener: null, open: false };

function cmdkActions() {
  return [
    { id: 'act-refresh', label: '刷新运行状态', hint: '重新拉取 /api/status 并重算体检分数', icon: '↻', run: async () => {
        try { const d = await API.get('/api/status'); updateHero(d); toast('状态已刷新', 'success'); }
        catch (e) { toast('刷新失败：' + ((e && e.message) || '后端不可达'), 'error'); }
      } },
    { id: 'act-theme', label: '切换主题', hint: '跟随系统 / 浅色 / 深色', icon: '◐', run: () => cycleTheme() },
    { id: 'act-key', label: '录入 API Key', hint: '打开密钥弹窗', icon: '⌘', run: () => askGatewayKey() },
    { id: 'act-audit', label: '查看安全记录', hint: '操作记录 / 校验', icon: '⛓', page: 'security_hub' },
    { id: 'act-copy', label: '复制当前页链接', hint: '把地址复制到剪贴板', icon: '⧉', run: async () => {
        try { await navigator.clipboard.writeText(location.href); toast('链接已复制', 'success'); }
        catch (e) { toast('复制失败：浏览器不允许剪贴板', 'error'); }
      } },
    { id: 'act-reload', label: '刷新页面', hint: '重新加载前端资源', icon: '⟳', run: () => location.reload() },
  ];
}

function cmdkAllItems() {
  // 全量页面（不是只覆盖侧栏那 7 个），分组按 PAGE_META 里写死的顺序，不再靠面包屑猜
  const pages = PAGE_META.map(function(m) {
    return {
      id: 'page-' + m.id, label: m.label, hint: m.crumb, group: m.group,
      icon: ICONS[m.icon] || ICONS.dashboard || '›', page: m.id,
    };
  });
  const acts = cmdkActions().map(a => Object.assign({ group: '操作' }, a));
  return pages.concat(acts);
}

function cmdkScore(query, item) {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const hay = (item.label + ' ' + item.hint).toLowerCase();
  if (hay.indexOf(q) >= 0) return 100 - hay.indexOf(q);
  // 子序列匹配，容忍跳字（"安审" -> "安全与审计"）
  let i = 0;
  for (const ch of hay) { if (ch === q[i]) i++; if (i === q.length) break; }
  return i === q.length ? 10 : 0;
}

function cmdkFilter(query) {
  const items = cmdkAllItems();
  const scored = items.map(it => ({ it, s: cmdkScore(query, it) }))
    .filter(x => x.s > 0)
    .sort((a, b) => b.s - a.s)
    .map(x => x.it);
  if (!query.trim()) {
    let recent = [];
    try { recent = JSON.parse(localStorage.getItem('tsg_cmdk_recent') || '[]'); } catch (e) { recent = []; }
    const head = recent.map(id => items.find(it => it.id === id)).filter(Boolean);
    const rest = scored.filter(it => head.indexOf(it) < 0);
    return head.concat(rest);
  }
  return scored;
}

function cmdkRender() {
  const list = document.getElementById('cmdk-list');
  const input = document.getElementById('cmdk-input');
  if (!list || !input) return;
  const q = input.value;
  cmdk.rows = cmdkFilter(q);
  if (!cmdk.rows.length) {
    list.innerHTML = '<div class="cmdk-empty">没有匹配的页面或操作</div>';
    return;
  }
  if (cmdk.index >= cmdk.rows.length) cmdk.index = 0;
  let lastGroup = null;
  list.innerHTML = cmdk.rows.map((it, i) => {
    let head = '';
    if (it.group && it.group !== lastGroup) {
      lastGroup = it.group;
      head = '<div class="cmdk-group" role="presentation">' + it.group + '</div>';
    }
    return head +
    '<button type="button" class="cmdk-row" role="option" id="cmdk-opt-' + i + '"' +
    ' data-index="' + i + '" aria-selected="' + (i === cmdk.index) + '"' +
    ' style="animation-delay:' + Math.min(i * 18, 140) + 'ms"' +
    ' data-tsg-click="cmdkRun" data-tsg-idx="' + i + '" data-tsg-move="cmdkHover" data-tsg-idx="' + i + '">' +
      '<span class="cmdk-ico">' + it.icon + '</span>' +
      '<span class="cmdk-txt">' + it.label + '<small>' + it.hint + '</small></span>' +
      '<span class="cmdk-enter">↵</span>' +
    '</button>';
  }).join('');
  const active = document.getElementById('cmdk-opt-' + cmdk.index);
  if (active && active.scrollIntoView) active.scrollIntoView({ block: 'nearest' });
}

function cmdkMove(delta) {
  if (!cmdk.rows.length) return;
  cmdk.index = (cmdk.index + delta + cmdk.rows.length) % cmdk.rows.length;
  cmdkRender();
}

function cmdkHover(i) {
  if (cmdk.index === i) return;
  cmdk.index = i;
  const list = document.getElementById('cmdk-list');
  if (!list) return;
  list.querySelectorAll('.cmdk-row').forEach(r => r.setAttribute('aria-selected', String(Number(r.dataset.index) === i)));
}

function cmdkRun(i) {
  const item = cmdk.rows[i === undefined ? cmdk.index : i];
  if (!item) return;
  try {
    const recent = JSON.parse(localStorage.getItem('tsg_cmdk_recent') || '[]').filter(id => id !== item.id);
    recent.unshift(item.id);
    localStorage.setItem('tsg_cmdk_recent', JSON.stringify(recent.slice(0, 4)));
  } catch (e) { /* 隐私模式禁用存储时忽略 */ }
  closeCommandPalette();
  if (item.page) navigateTo(item.page);
  else if (item.run) item.run();
}

function openCommandPalette() {
  const el = document.getElementById('cmdk');
  const input = document.getElementById('cmdk-input');
  if (!el || !input) return;
  cmdk.opener = document.activeElement;
  cmdk.index = 0;
  cmdk.open = true;
  el.hidden = false;
  input.value = '';
  cmdkRender();
  requestAnimationFrame(() => input.focus());
}
window.openCommandPalette = openCommandPalette;
window.closeCommandPalette = closeCommandPalette;
window.cmdkRun = cmdkRun;
window.cmdkHover = cmdkHover;

function closeCommandPalette() {
  const el = document.getElementById('cmdk');
  if (!el || el.hidden) return;
  el.hidden = true;
  cmdk.open = false;
  if (cmdk.opener && cmdk.opener.focus) cmdk.opener.focus();
  cmdk.opener = null;
}

(document.getElementById('cmdk-input') || { addEventListener: function() {} }).addEventListener('input', function() {
  cmdk.index = 0;
  cmdkRender();
});

document.addEventListener('keydown', function(e) {
  if (!cmdk.open) return;
  if (e.key === 'ArrowDown') { e.preventDefault(); cmdkMove(1); }
  else if (e.key === 'ArrowUp') { e.preventDefault(); cmdkMove(-1); }
  else if (e.key === 'Enter') { e.preventDefault(); cmdkRun(); }
  else if (e.key === 'Escape') { e.preventDefault(); closeCommandPalette(); }
  else if (e.key === 'Tab') { e.preventDefault(); }
}, true);

// Ctrl+K 快捷键
document.addEventListener('keydown', function(e) {
  if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
    e.preventDefault();
    openCommandPalette();
    return;
  }
  if (e.key === 'Escape') {
    const dlg = document.getElementById('key-dlg');
    if (dlg && dlg.style.display !== 'none') {
      e.preventDefault();
      keyDlgCancel();
    }
  }
});

// ===================== 分段控件滑块 =====================
// 纯 CSS 没法把选中的"药丸"从旧位置滑到新位置，这里补一帧测量：
// 每次页面渲染后把 .tab-thumb 摆到 .tab.active 下面，切换时由 transition 自己滑过去。
let tabThumbFrame = 0;
function initTabThumbs() {
  document.querySelectorAll('.tabs').forEach(function(tabs) {
    let thumb = tabs.querySelector('.tab-thumb');
    if (!thumb) {
      thumb = document.createElement('span');
      thumb.className = 'tab-thumb';
      tabs.insertBefore(thumb, tabs.firstChild);
    }
    const active = tabs.querySelector('.tab.active');
    if (!active) { thumb.style.opacity = '0'; return; }
    if (!active.offsetWidth) {
      thumb.style.opacity = '0';
      setTimeout(initTabThumbs, 120); // 首帧布局未就绪时再量一次
      return;
    }
    thumb.style.opacity = '1';
    thumb.style.width = active.offsetWidth + 'px';
    thumb.style.transform = 'translateX(' + active.offsetLeft + 'px)';
    // 窄屏分段控件铺满后可横滑：选中项若在可视区外，滚回来（只滚容器，不带动整页）
    if (tabs.scrollWidth > tabs.clientWidth + 1) {
      const l = active.offsetLeft - 4;
      const r = active.offsetLeft + active.offsetWidth + 4;
      if (l < tabs.scrollLeft) tabs.scrollLeft = Math.max(0, l);
      else if (r > tabs.scrollLeft + tabs.clientWidth) tabs.scrollLeft = r - tabs.clientWidth;
    }
  });
}
function scheduleTabThumbs() {
  if (tabThumbFrame) return;
  tabThumbFrame = requestAnimationFrame(function() { tabThumbFrame = 0; initTabThumbs(); });
}
document.addEventListener('click', function(e) {
  const t = e.target && e.target.closest ? e.target.closest('.tab') : null;
  if (t) scheduleTabThumbs();
});
window.addEventListener('resize', scheduleTabThumbs);

// ===================== 滚动状态（顶栏小标题接手大标题）=====================
let scrollFrame = 0;
window.addEventListener('scroll', function() {
  if (scrollFrame) return;
  scrollFrame = requestAnimationFrame(function() {
    document.body.classList.toggle('scrolled', window.scrollY > 28);
    scrollFrame = 0;
  });
}, { passive: true });

// ===================== Utility Functions =====================
function escHtml(s) {
  if (!s) return '';
  // 五个字符全转：漏掉单引号时，值一旦落进 HTML 属性里的 JS 字符串就能闭合逃逸
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
    .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

function formatDuration(ms) {
  if (!ms || ms < 0) return '0s';
  const s = Math.floor(ms / 1000);
  if (s < 60) return s + 's';
  if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
  const h = Math.floor(s / 3600);
  return h + 'h ' + Math.floor((s % 3600) / 60) + 'm';
}

function togglePwdVisibility(inputId, btn) {
  const input = document.getElementById(inputId);
  if (!input) return;
  input.type = input.type === 'password' ? 'text' : 'password';
  btn.textContent = input.type === 'password' ? '👁' : '🔒';
}
window.togglePwdVisibility = togglePwdVisibility;

// ===================== I18N (多语言) =====================
const I18N_MSGS = {
  zh: {
    'nav.dashboard': '仪表盘', 'nav.chat': 'AI 对话', 'nav.security': '安全中心',
    'nav.logs': '日志', 'nav.settings': '设置', 'nav.about': '关于',
    'nav.models': '模型管理', 'nav.waf': '拦截记录', 'nav.agents': '自动化助手',
    'nav.persona': '职业模板', 'nav.meter': '用量与费用', 'nav.fallback': '备用模型',
    'nav.search': '网页搜索', 'nav.mcp': 'MCP 工具', 'nav.connectors': '连接器',
    'nav.modules': '功能开关', 'nav.governance': '共享状态', 'nav.audit': '安全记录',
    'nav.security_overview': '安全总览',
    'err.unauthorized': '未授权，请输入正确的 API Key',
    'err.forbidden': '没有权限做这个操作',
    'err.rate_limit': '操作太快啦，请稍后再试',
    'err.server': '网关内部出了点问题，请稍后重试',
    'err.not_found': '找不到请求的资源',
    'err.network': '网络连接失败，请检查后端是否运行',
    'status.online': '运行中', 'status.offline': '离线',
    'btn.scan': '一键扫描', 'btn.send': '发送', 'btn.refresh': '刷新',
    'msg.key_prompt': '请输入 API Key',
    'msg.key_hint': '你的「门禁卡」就是 API Key，它写在 gateway-key.txt 里，打开它把内容粘贴到下面即可。',
    'chat.placeholder': '输入消息... (Enter 发送, Shift+Enter 换行)',
    'chat.greeting': '你好！我是 TarsSecureGuard AI 助手。可以使用本地/云端模型、联网搜索和多种专业工具。有什么可以帮你的吗？',
  },
  en: {
    'nav.dashboard': 'Dashboard', 'nav.chat': 'AI Chat', 'nav.security': 'Security',
    'nav.logs': 'Logs', 'nav.settings': 'Settings', 'nav.about': 'About',
    'nav.models': 'Models', 'nav.waf': 'Blocked Requests', 'nav.agents': 'Assistants',
    'nav.persona': 'Persona', 'nav.meter': 'Usage', 'nav.fallback': 'Backup Model',
    'nav.search': 'Search', 'nav.mcp': 'MCP Tools', 'nav.connectors': 'Connectors',
    'nav.modules': 'Modules', 'nav.governance': 'Governance', 'nav.audit': 'Audit',
    'nav.security_overview': 'Security Overview',
    'err.unauthorized': 'Unauthorized. Please enter a valid API key.',
    'err.forbidden': 'You do not have permission for this operation.',
    'err.rate_limit': 'Too many requests. Please slow down.',
    'err.server': 'Gateway internal error. Please retry later.',
    'err.not_found': 'Resource not found.',
    'err.network': 'Network error. Is the backend running?',
    'status.online': 'Online', 'status.offline': 'Offline',
    'btn.scan': 'Scan', 'btn.send': 'Send', 'btn.refresh': 'Refresh',
    'msg.key_prompt': 'Enter API Key',
    'msg.key_hint': 'Your "access card" is the API Key in gateway-key.txt. Open it and paste the content below.',
    'chat.placeholder': 'Type a message... (Enter to send, Shift+Enter for newline)',
    'chat.greeting': 'Hello! I am TarsSecureGuard AI assistant. How can I help you?',
  },
};

function currentLang() {
  return State.get('lang') || 'zh';
}

function setLang(lang) {
  State.set('lang', lang);
  localStorage.setItem('tsg_lang', lang);
  renderNav();
  renderPage();
  toast(lang === 'zh' ? '已切换到中文' : 'Switched to English', 'success');
}

function t(key) {
  const lang = currentLang();
  const msgs = I18N_MSGS[lang] || I18N_MSGS.zh;
  return msgs[key] || I18N_MSGS.zh[key] || key;
}
window.currentLang = currentLang;
window.setLang = setLang;

// ===================== Human Error Messages =====================
function humanErrMsg(code) {
  const lang = currentLang();
  if (lang === 'zh') {
    switch (true) {
      case code === 401: return '未授权——请输入正确的 API Key';
      case code === 403: return '没有权限做这个操作';
      case code === 404: return '找不到请求的资源';
      case code === 429: return '操作太快啦，请稍后再试';
      case code >= 500: return '网关内部出了点问题，请稍后重试';
      default: return '请求出错（' + code + '）';
    }
  }
  switch (true) {
    case code === 401: return 'Unauthorized — please enter a valid API key';
    case code === 403: return 'You do not have permission for this operation';
    case code === 404: return 'Resource not found';
    case code === 429: return 'Too many requests. Please slow down.';
    case code >= 500: return 'Gateway internal error. Please retry later.';
    default: return 'Request failed (' + code + ')';
  }
}
window.humanErrMsg = humanErrMsg;

// ===================== Key Dialog (替代 prompt) =====================
let keyDlgReturnFocus = null;

// ===================== iOS Sheet（底部抽屉）=====================
// 拖动手柄跟手位移；松手位移 > 110px 或速度 > 0.55px/ms 才关，否则弹回原位。
// 减动效环境下不做位移动画，直接开关。
const SHEET_DISMISS_PX = 110;
const SHEET_DISMISS_V = 0.55;

function openSheet(wrap) {
  if (!wrap || !wrap.hidden) return;
  keyDlgReturnFocus = document.activeElement;
  wrap.hidden = false;
  const panel = wrap.querySelector('.sheet');
  if (panel) {
    panel.classList.remove('settle', 'dragging');
    panel.style.transform = '';
    wrap.querySelectorAll('.sheet-backdrop').forEach(b => { b.style.opacity = '1'; });
    // 优先把焦点给输入框；没有输入框就落在面板上，别让关闭按钮一开始就吃焦点环
    const focusTarget = wrap.querySelector('input, textarea, select') || panel;
    if (focusTarget && focusTarget.focus) focusTarget.focus();
  }
}

function closeSheet(wrap, instant) {
  if (!wrap || wrap.hidden) return;
  const panel = wrap.querySelector('.sheet');
  const finish = function() {
    wrap.hidden = true;
    if (panel) { panel.style.transform = ''; panel.classList.remove('settle', 'dragging'); }
    if (keyDlgReturnFocus && keyDlgReturnFocus.focus) keyDlgReturnFocus.focus();
    keyDlgReturnFocus = null;
  };
  if (!panel || instant || prefersReducedMotion) { finish(); return; }
  panel.classList.remove('dragging');
  panel.classList.add('settle');
  panel.style.transform = 'translateY(100%)';
  setTimeout(finish, 220);
}

// 拖动：pointerdown 在抓手或抽屉顶部 44px 内才接管，避免抢输入框的选区手势
function initSheetDrag(wrap) {
  const panel = wrap && wrap.querySelector('.sheet');
  if (!panel || panel.dataset.dragReady === '1') return;
  panel.dataset.dragReady = '1';
  let startY = 0, startT = 0, dy = 0, active = false, pointerId = null;
  const backdrop = wrap.querySelector('.sheet-backdrop');

  function onDown(e) {
    const grab = e.target.closest('.sheet-grab');
    const topZone = !grab && e.target.closest('.sheet-head');
    if (!grab && !topZone) return;
    active = true; pointerId = e.pointerId;
    startY = e.clientY; startT = e.timeStamp; dy = 0;
    panel.classList.add('dragging');
    panel.classList.remove('settle');
    try { panel.setPointerCapture(pointerId); } catch (err) { /* 老浏览器忽略 */ }
  }
  function onMove(e) {
    if (!active) return;
    dy = Math.max(0, e.clientY - startY);
    panel.style.transform = 'translateY(' + dy + 'px)';
    if (backdrop) backdrop.style.opacity = String(Math.max(0.15, 1 - dy / 260));
  }
  function onUp(e) {
    if (!active) return;
    active = false;
    const dt = Math.max(1, e.timeStamp - startT);
    const v = dy / dt;
    if (dy > SHEET_DISMISS_PX || v > SHEET_DISMISS_V) {
      closeSheet(wrap);
      return;
    }
    panel.classList.remove('dragging');
    panel.classList.add('settle');
    panel.style.transform = '';
    if (backdrop) backdrop.style.opacity = '1';
    setTimeout(function() { panel.classList.remove('settle'); }, 420);
  }
  panel.addEventListener('pointerdown', onDown);
  panel.addEventListener('pointermove', onMove);
  panel.addEventListener('pointerup', onUp);
  panel.addEventListener('pointercancel', onUp);
}

document.querySelectorAll('.sheet-wrap').forEach(function(w) {
  initSheetDrag(w);
  w.addEventListener('click', function(e) {
    if (e.target.closest('[data-sheet-close]')) closeSheet(w);
  });
});

document.addEventListener('keydown', function(e) {
  if (e.key !== 'Escape') return;
  const open = Array.prototype.filter.call(document.querySelectorAll('.sheet-wrap'), w => !w.hidden).pop();
  if (!open) return;
  e.preventDefault();
  closeSheet(open);
});

function openShortcuts() { openSheet(document.getElementById('shortcuts')); }
function closeShortcuts() { closeSheet(document.getElementById('shortcuts')); }
window.openShortcuts = openShortcuts;
window.closeShortcuts = closeShortcuts;

// 全局快捷键：? 出说明，/ 聚焦顶栏搜索（输入框里不抢）
document.addEventListener('keydown', function(e) {
  const t = e.target;
  const typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.isContentEditable);
  if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === '?') { e.preventDefault(); openShortcuts(); }
  else if (e.key === '/') {
    const btn = document.querySelector('.search-pill');
    if (btn) { e.preventDefault(); btn.focus(); }
  }
});

function askGatewayKey() {
  // 首次启动走三步引导（第 1 步就是设密钥）；401 时不要再叠一层密钥弹窗
  if (State.get('firstRun')) { window._onbShow && window._onbShow(); return; }
  openSheet(document.getElementById('key-dlg'));
}

function closeKeyDialog() {
  closeSheet(document.getElementById('key-dlg'));
}

function keyDlgSubmit() {
  const input = document.getElementById('key-dlg-input');
  if (input && input.value.trim()) {
    State.set('apiKey', input.value.trim());
    localStorage.setItem('tsg_api_key', input.value.trim());
    input.value = '';
    closeKeyDialog();
    toast(currentLang() === 'zh' ? '密钥已保存，正在重试...' : 'Key saved. Retrying...', 'success');
    renderPage(); // 重试当前页面
  }
}

function keyDlgCancel() {
  closeKeyDialog();
}
window.askGatewayKey = askGatewayKey;
window.keyDlgSubmit = keyDlgSubmit;
window.keyDlgCancel = keyDlgCancel;

// ===================== Shutdown Gateway =====================
async function shutdownGateway() {
  if (!confirm(currentLang() === 'zh' ? '确认关闭网关？关闭后所有服务将停止。' : 'Confirm gateway shutdown? All services will stop.')) return;
  try {
    await API.post('/api/admin/shutdown', {});
    toast(currentLang() === 'zh' ? '网关正在关闭...' : 'Gateway shutting down...', 'warning');
  } catch (e) {
    toast(humanErrMsg(403), 'error');
  }
}
window.shutdownGateway = shutdownGateway;

// ===================== AV Compat Status =====================
async function loadAVCompat() {
  try {
    const data = await API.get('/api/admin/av-compat/status');
    toast(currentLang() === 'zh' ? '安全软件兼容: ' + (data.platform || '—') : 'AV compat: ' + (data.platform || '—'), 'info');
  } catch (e) {
    // silent fail
  }
}
window.loadAVCompat = loadAVCompat;

// ===================== Sync Version Badge =====================
function syncVerBadge() {
  const badge = document.getElementById('ver-badge');
  if (!badge) return;
  API.get('/api/status').then(data => {
    badge.textContent = 'v' + (data.version || '?');
  }).catch(() => {
    badge.textContent = 'v?';
  });
}
window.syncVerBadge = syncVerBadge;

function promptApiKey() {
  // 首启时引导第 1 步就是设密钥，两层弹窗会打架
  if (State.get('firstRun')) { window._onbShow && window._onbShow(); return; }
  askGatewayKey();
}
