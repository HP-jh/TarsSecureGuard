'use strict';
/* TarsSecureGuard UI — 模块 4/8：页面：安全中心与防护决策
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
// ===================== Page: Security Center =====================
function renderSec360() {
  return `
    <div class="card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>一键体检</div>
        <div class="card-actions"><button class="btn btn-primary btn-lg" id="sec360-scan-btn" data-tsg-click="sec360Scan">本地安全自检</button></div>
      </div>
      <div id="sec360-content">
        <div class="empty-state" data-sec360-placeholder><div class="empty-icon">🛡️</div><p>点击「本地安全自检」检查网关配置、WAF、防火墙、审计与 MCP 状态。它不扫描磁盘文件，也不调用杀毒引擎；五层评级是实时口径（来自防护分级接口），与是否点过扫描无关。外部引擎请用下方卡片。</p></div>
      </div>
    </div>
    <div class="card sec-ext-card" id="sec-ext-card" style="margin-top:var(--s-4)">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>外部安全引擎</div>
        <div class="card-actions">
          <button class="btn btn-ghost btn-sm" data-tsg-click="secExtLoad">重新检测引擎</button>
        </div>
      </div>
      <p class="text-sm text-muted" style="margin:0 0 var(--s-3)">按需调用本机已安装的开源 CLI（Gitleaks / Nuclei / Trivy / OSV-Scanner / YARA / ClamAV）、Windows Defender 或 360 文件云查；不引入 Go 依赖，也不随包分发第三方二进制。</p>
      <div class="sec-ext-controls">
        <label class="orch-field"><span>扫描路径（文件引擎）</span><input class="orch-input" id="sec-ext-path" placeholder="留空 = 网关目录；须在允许根目录内"></label>
        <label class="orch-field"><span>Nuclei 目标（仅回环）</span><input class="orch-input" id="sec-ext-target" placeholder="http://127.0.0.1:18889"></label>
      </div>
      <div id="sec-ext-body" class="sec-ext-list"><div class="skeleton" style="height:64px"></div></div>
      <div id="sec-ext-out" class="sec-ext-out" hidden></div>
    </div>
  `;
}

// 进页面先给权威口径：五层评级来自 /defense/ladder，与"有没有扫过"无关。
// 旧实现要等用户点扫描才出现任何数字——工具装好了却先给一屏空白，等于没装。
async function initSec360() {
  const box = document.getElementById('sec360-content');
  if (!box) return;
  try {
    const d = await API.get('/api/admin/defense/ladder');
    // ladder 用 counts，security/status 用 gradeCounts：同一份数，两个字段名，
    // 前端两处都认，免得换个入口就变成"登记 0 件"。
    const gc = d.gradeCounts || d.counts || {};
    const grade = d.grade || '—';
    const tone = grade === 'A' ? 'var(--c-accent-green)' : grade === 'B' ? 'var(--c-accent-green)' : grade === 'C' ? 'var(--c-accent-yellow)' : 'var(--c-accent-red)';
    // 扫描一开始会把 content 整块换掉；此时不要再往里插，避免插到骨架屏上
    if (!box.querySelector('[data-sec360-placeholder]')) return;
    box.insertAdjacentHTML('afterbegin', `<div class="card" style="margin-bottom:var(--s-4)">
      <div class="flex justify-between items-center" style="padding:var(--s-4)">
        <div>
          <div class="text-xs text-muted">防护五层评级（唯一权威口径）</div>
          <div style="font-size:32px;font-weight:700;color:${tone}">${escHtml(String(grade))}</div>
        </div>
        <div class="text-sm text-muted" style="text-align:right">
          登记 ${gc.total || 0} 件 · 生效 ${gc.on || 0} 件<br>
          缺口 ${(gc.critical || 0) + (gc.warn || 0)}（critical ${gc.critical || 0}）
        </div>
      </div>
    </div>`);
  } catch (e) {
    // 拿不到分级不影响扫描，保持空态即可
  }
  if (window._secExtLoad) window._secExtLoad();
}

// ===================== Page: Guard Decisions =====================
// 设计取径（2026 安全运营 UI 调研）：
//   1. 先给结论再给证据：顶部只放"拒绝 / 待确认 / DLP 命中 / 事件总数"四个数；
//   2. 队列按风险排序，默认只看最近 30 条，避免把审计长日志倒进页面；
//   3. 状态不能只靠颜色：每个徽标同时带文字（拒绝/待确认/已放行），色盲可读；
//   4. 原因是人话，工具名与用户是证据，不展示参数原文（参数可能含密钥/PII）。
function renderRisk() {
  return `
    <div class="card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>运行时防护决策</div>
        <div class="card-actions">
          <span class="text-xs text-muted" id="risk-dlp-state">DLP 检测中…</span>
          <button class="btn btn-ghost btn-sm" data-tsg-click="riskLoad" data-tsg-arg="" data-tsg-arg2="">刷新</button>
        </div>
      </div>
      <div class="text-sm text-muted" style="margin-bottom:var(--s-3)">
        最近 30 条守门人 / 出站 DLP / MCP 钉扎判定。先看红色「拒绝」，再看黄色「待确认」；长期证据仍以审计链为准。
      </div>
      <div class="grid grid-4 gap-3" id="risk-stats">
        ${[
          ['risk-deny', '拒绝', '已阻断的高风险动作', 'var(--c-accent-red)'],
          ['risk-confirm', '待确认', '等待人工二次确认', 'var(--c-accent-yellow)'],
          ['risk-dlp', 'DLP 命中', '参数外泄被拦', 'var(--c-accent-purple)'],
          ['risk-total', '事件总数', '本次运行账本', 'var(--c-accent-blue)'],
        ].map(([id, label, sub, color]) => `
          <div class="stat-card" style="--stat-c1:${color};--stat-c2:${color};--stat-tint:rgba(255,255,255,.03)">
            <div class="stat-label">${label}</div>
            <div class="stat-value" id="${id}" style="font-size:28px">—</div>
            <div class="stat-sub">${sub}</div>
          </div>
        `).join('')}
      </div>
    </div>
    <div class="card" style="margin-top:var(--s-4)">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>判定队列</div>
        <div class="card-actions" style="flex-wrap:wrap">
          <button class="btn btn-ghost btn-sm" data-tsg-click="riskFilter" data-tsg-arg="" data-tsg-arg2="">全部</button>
          <button class="btn btn-ghost btn-sm" data-tsg-click="riskFilter" data-tsg-arg="dlp" data-tsg-arg2="">数据外泄</button>
          <button class="btn btn-ghost btn-sm" data-tsg-click="riskFilter" data-tsg-arg="gatekeeper" data-tsg-arg2="">动作策略</button>
          <button class="btn btn-danger btn-sm" data-tsg-click="riskFilter" data-tsg-arg="" data-tsg-arg2="deny">只看拒绝</button>
        </div>
      </div>
      <div class="table-wrap" id="risk-events">
        <div class="empty-state"><div class="empty-icon">🧭</div><p>正在读取判定账本…</p></div>
      </div>
    </div>
  `;
}

async function initRisk() { await window._riskLoad('', ''); }

window._riskLoad = async function(kind, verdict) {
  const el = document.getElementById('risk-events');
  if (!el) return;
  let qs = '?limit=30';
  if (kind) qs += '&kind=' + encodeURIComponent(kind);
  if (verdict) qs += '&verdict=' + encodeURIComponent(verdict);
  try {
    const data = await API.get('/api/admin/security/decisions' + qs);
    const stats = data.stats || {};
    const byVerdict = stats.byVerdict || {};
    const byKind = stats.byKind || {};
    const setNum = (id, n) => { const x = document.getElementById(id); if (x) x.textContent = (n == null ? '—' : n); };
    setNum('risk-deny', byVerdict.deny || 0);
    setNum('risk-confirm', byVerdict.confirm || 0);
    setNum('risk-dlp', byKind.dlp || 0);
    setNum('risk-total', stats.total || 0);
    const state = document.getElementById('risk-dlp-state');
    if (state) state.textContent = data.dlpEnabled === false ? 'DLP 已显式关闭' : '● DLP 出站防护已启用';

    const events = data.events || [];
    if (!events.length) {
      el.innerHTML = '<div class="empty-state"><div class="empty-icon">✅</div><p>这个筛选条件下还没有判定记录</p></div>';
      return;
    }
    const verdictMeta = {
      deny: ['拒绝', 'var(--c-accent-red)', 'rgba(248,81,73,.12)'],
      confirm: ['待确认', 'var(--c-accent-yellow)', 'rgba(210,153,34,.12)'],
      allow: ['已放行', 'var(--c-accent-green)', 'rgba(63,185,80,.12)'],
      quarantine: ['隔离', 'var(--c-accent-purple)', 'rgba(188,140,255,.12)'],
    };
    const kindLabel = { dlp: '数据外泄', gatekeeper: '动作策略', 'mcp-pin': 'MCP 钉扎', output: '输出检测' };
    const rows = events.map(e => {
      const [vLabel, vColor, vBg] = verdictMeta[e.verdict] || [e.verdict || '—', 'var(--c-text-muted)', 'transparent'];
      const t = e.time ? e.time.replace('T', ' ').replace(/(\+[0-9:]+|Z)$/, '') : '—';
      return `<tr>
        <td style="white-space:nowrap"><span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;color:${vColor};background:${vBg};border:1px solid ${vColor}33">${vLabel}</span></td>
        <td style="white-space:nowrap" class="text-xs text-muted">${escHtml(kindLabel[e.kind] || e.kind || '')}</td>
        <td><div class="text-sm" style="font-weight:600">${escHtml(e.tool || '')}</div><div class="text-xs text-muted">${escHtml(e.user || '')}</div></td>
        <td class="text-sm">${escHtml(e.reason || '')}</td>
        <td style="white-space:nowrap" class="text-xs text-muted">${escHtml(t)}</td>
      </tr>`;
    }).join('');
    el.innerHTML = `<table><thead><tr><th>判定</th><th>环节</th><th>工具 / 用户</th><th>原因</th><th>时间</th></tr></thead><tbody>${rows}</tbody></table>`;
  } catch (e) {
    el.innerHTML = `<div class="empty-state"><div class="empty-icon">❌</div><p>读取失败: ${escHtml(e.message)}</p></div>`;
  }
};

window._riskFilter = function(kind, verdict) { window._riskLoad(kind, verdict); };


window._sec360Scan = async function() {
  const btn = document.getElementById('sec360-scan-btn');
  const content = document.getElementById('sec360-content');
  if (btn) { btn.disabled = true; btn.textContent = '扫描中...'; }
  content.innerHTML = '<div style="text-align:center;padding:40px"><div class="skeleton" style="width:60%;height:14px;margin:10px auto"></div><div class="skeleton" style="width:40%;height:14px;margin:10px auto"></div></div>';

  try {
    // v5.2：扫描是异步任务，POST 只负责启动；结果从 /status 轮询，
    // 不再用 GET 打 /scan（旧实现必然 405，按钮看起来永远没反应）。
    let before = null;
    try { before = await API.get('/api/admin/security/status'); } catch (e) { /* 首次运行没有旧结果 */ }
    const oldScanTime = before && before.scanTime;
    await API.post('/api/admin/security/scan', {});
    let data = null;
    for (let i = 0; i < 20; i++) {
      await new Promise(res => setTimeout(res, 500));
      data = await API.get('/api/admin/security/status');
      if (data.scanned && data.scanTime !== oldScanTime) break;
    }
    const score = data.score || 0;
    const categories = data.categories || [];
    // 威胁列表单独拉：/status 只带分类分数，避免整体响应越过 P 机 HIPS 截断线。
    let threats = [];
    try {
      const tr = await API.get('/api/admin/security/threats?limit=5');
      threats = tr.threats || [];
    } catch (e) { /* 没有威胁库时保持空列表 */ }
    const circumference = 2 * Math.PI * 60;
    const offset = circumference * (1 - score / 100);
    const scoreColor = score >= 80 ? 'var(--c-accent-green)' : score >= 60 ? 'var(--c-accent-yellow)' : 'var(--c-accent-red)';

    // v5.5.67：安全口径统一到五层评级。这里的数字只表示"检查项覆盖率"，
    // 不再叫"安全评分"——三个分数并列会互相打脸，用户不知道该信哪个。
    const grade = (data.grade || '—');
    const gc = data.gradeCounts || {};
    const gradeTone = grade === 'A' ? 'var(--c-accent-green)' : grade === 'B' ? 'var(--c-accent-blue, var(--c-accent-green))' : grade === 'C' ? 'var(--c-accent-yellow)' : 'var(--c-accent-red)';
    let html = `<div class="card" style="margin-bottom:var(--s-4)">
      <div class="flex justify-between items-center" style="padding:var(--s-4)">
        <div>
          <div class="text-xs text-muted">防护五层评级（唯一权威口径）</div>
          <div style="font-size:32px;font-weight:700;color:${gradeTone}">${escHtml(String(grade))}</div>
        </div>
        <div class="text-sm text-muted" style="text-align:right">
          登记 ${gc.total || 0} 件 · 生效 ${gc.on || 0} 件<br>
          缺口 ${(gc.critical || 0) + (gc.warn || 0)}（critical ${gc.critical || 0}）
        </div>
      </div>
    </div>
    <div class="flex items-center gap-4" style="padding:var(--s-4)">
      <div class="score-ring">
        <svg><circle class="score-ring-bg" cx="70" cy="70" r="60"/><circle class="score-ring-fill" cx="70" cy="70" r="60" stroke="${scoreColor}" stroke-dasharray="${circumference}" stroke-dashoffset="${offset}"/></svg>
        <div class="score-ring-text"><div class="score-ring-value" style="color:${scoreColor}">${score}</div><div class="score-ring-label">检查项覆盖率</div></div>
      </div>
      <div style="flex:1"><div class="grid grid-3 gap-2">
        ${(categories || []).map(c => {
          const cls = c.score >= 80 ? 'var(--c-accent-green)' : c.score >= 60 ? 'var(--c-accent-yellow)' : 'var(--c-accent-red)';
          return `<div style="padding:var(--s-3);border-radius:var(--r-md);background:var(--c-bg-2);border:1px solid var(--c-border)">
            <div class="flex justify-between items-center mb-2"><span class="text-sm" style="font-weight:600">${c.name || ''}</span><span style="color:${cls};font-weight:700">${c.score || 0}</span></div>
            <div class="progress"><div class="progress-bar" style="width:${c.score || 0}%;background:${cls}"></div></div>
          </div>`;
        }).join('')}
      </div></div>
    </div>`;

    if (threats.length > 0) {
      html += `<div style="margin-top:var(--s-4)"><h4 class="text-sm" style="font-weight:700;margin-bottom:var(--s-3)">发现 ${threats.length} 个风险项</h4>`;
      threats.forEach(t => {
        const severity = t.level || t.severity || 'low';
        const color = severity === 'high' ? 'var(--c-accent-red)' : severity === 'medium' ? 'var(--c-accent-yellow)' : 'var(--c-accent-blue)';
        html += `<div style="padding:var(--s-3);border-radius:var(--r-sm);background:var(--c-bg-2);border:1px solid var(--c-border);margin-bottom:var(--s-2);display:flex;align-items:center;gap:var(--s-3)">
          <div style="width:8px;height:8px;border-radius:50%;background:${color};box-shadow:0 0 6px ${color};flex-shrink:0"></div>
          <div style="flex:1"><div class="text-sm" style="font-weight:600">${t.title || t.name || ''}</div><div class="text-xs text-muted">${t.description || t.detail || ''}</div></div>
        </div>`;
      });
      html += '</div>';
    }

    content.innerHTML = html;
  } catch (e) {
    content.innerHTML = `<div class="empty-state"><div class="empty-icon">❌</div><p>扫描失败: ${escHtml(e.message)}</p></div>`;
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '本地安全自检'; }
  }
};

// ===================== 外部安全引擎（v5.5.99） =====================
// 关键口径：上面「本地安全自检」只读网关状态；这里是真实外部引擎调用，
// 结果会写入威胁库（/api/admin/security/threats），未安装/未配置绝不伪装成功。
window._secExtLoad = async function() {
  const body = document.getElementById('sec-ext-body');
  if (!body) return;
  try {
    const d = await API.get('/api/admin/security/external/status');
    const list = d.scanners || [];
    const parts = [];
    parts.push('<div class="sec-ext-meta text-xs text-muted">允许扫描根目录：' + escHtml((d.scanRoots || []).join('；') || '—') + '</div>');
    list.forEach(s => {
      const ok = !!s.available;
      const badge = ok ? '<span class="tag tag-green">已就绪</span>' : '<span class="tag">' + (s.id === '360' ? '未配置 Key' : '未安装') + '</span>';
      const btnLabel = s.id === '360' ? '云查目录' : '运行扫描';
      parts.push('<div class="sec-ext-row">' +
        '<div class="sec-ext-main">' +
          '<div class="sec-ext-title">' + escHtml(s.name || s.id) + ' ' + badge + ' <span class="tag">' + escHtml(s.license || '') + '</span></div>' +
          '<div class="text-xs text-muted">' + escHtml(s.note || '') + '</div>' +
          (ok ? '<div class="text-xs sec-ext-ok-line">可用：' + escHtml(s.path || (s.id === '360' ? (d.cloud360 || {}).endpoint || '360 云查 API' : '已配置')) + '</div>' :
                '<div class="text-xs text-muted">接入方式：' + escHtml(s.installHint || '') + '</div>') +
        '</div>' +
        '<button class="btn ' + (ok ? 'btn-primary' : 'btn-ghost') + ' btn-sm" data-tsg-click="secExtScan" data-tsg-arg="' + escHtml(s.id) + '"' + (ok ? '' : ' disabled') + '>' + btnLabel + '</button>' +
      '</div>');
    });
    body.innerHTML = parts.join('');
    const target = document.getElementById('sec-ext-target');
    if (target && !target.value) target.value = window.location.origin;
    const path = document.getElementById('sec-ext-path');
    if (path && !path.value && d.defaultPath) path.placeholder = '留空 = ' + d.defaultPath;
  } catch (e) {
    body.textContent = '读取外部引擎状态失败：' + (e && e.message ? e.message : e);
  }
};

window._secExtScan = async function(scanner) {
  if (!scanner) return;
  const out = document.getElementById('sec-ext-out');
  const pathEl = document.getElementById('sec-ext-path');
  const targetEl = document.getElementById('sec-ext-target');
  if (out) {
    out.hidden = false;
    out.textContent = '正在调用外部引擎 ' + scanner + '…（最长 100 秒）';
  }
  try {
    const payload = {
      scanner: scanner,
      path: pathEl ? pathEl.value.trim() : '',
      target: targetEl ? targetEl.value.trim() : '',
    };
    const res = await API.post('/api/admin/security/external/scan', payload);
    if (!out) return;
    out.replaceChildren();
    const head = document.createElement('div');
    head.className = 'sec-ext-result-head';
    const okTag = document.createElement('span');
    okTag.className = 'tag ' + ((res.findings || []).length ? 'tag-red' : 'tag-green');
    okTag.textContent = (res.findings || []).length ? ((res.findings || []).length + ' 个发现') : '未发现风险';
    head.appendChild(okTag);
    const title = document.createElement('span');
    title.className = 'text-sm';
    title.textContent = (res.summary || '扫描完成') + ' · ' + (res.license || '') + ' · ' + (res.durationMs || 0) + 'ms';
    head.appendChild(title);
    out.appendChild(head);
    const findings = res.findings || [];
    findings.forEach(f => {
      const row = document.createElement('div');
      row.className = 'sec-ext-finding';
      const dot = document.createElement('span');
      dot.className = 'sec-ext-dot is-' + (f.severity || 'low');
      row.appendChild(dot);
      const info = document.createElement('div');
      const t = document.createElement('div');
      t.className = 'text-sm sec-ext-finding-title';
      t.textContent = f.title || f.id || '发现';
      const d = document.createElement('div');
      d.className = 'text-xs text-muted';
      d.textContent = f.detail || '';
      info.appendChild(t); info.appendChild(d);
      row.appendChild(info);
      out.appendChild(row);
    });
    toast('外部扫描完成：' + ((res.findings || []).length) + ' 个发现', (res.findings || []).length ? 'info' : 'success');
  } catch (e) {
    if (out) {
      out.hidden = false;
      out.replaceChildren();
      const err = document.createElement('div');
      err.className = 'sec-ext-error text-sm';
      err.textContent = '外部引擎调用失败：' + (e && e.message ? e.message : e);
      out.appendChild(err);
    }
    toast('外部引擎调用失败：' + (e && e.message ? e.message : e), 'error');
  }
};

// ===================== Page: Security Overview =====================
async function refreshSecurityPane() {
  try {
    const d = await API.get('/api/admin/security/status');
    const box = document.getElementById('security-content');
    if (!box) return;
    const sem = d.semanticGuard || {};
    const wafOn = (d.wafEnabled !== undefined ? d.wafEnabled : d.waf) !== false;
    const semLabel = sem.label || (d.semantic ? '已开启' : '未开启');
    const blocked = (d.wafBlockCount !== undefined ? d.wafBlockCount : d.blocked);
    box.innerHTML = '<p class="text-sm">请求拦截 ' + (wafOn ? '开启' : '关闭') +
      ' · 语义防护 ' + escHtml(semLabel) +
      ' · 拦截 ' + fmtInt(blocked) + ' 次' +
      (sem.description ? '<br><span class="text-xs text-muted">' + escHtml(sem.description) + '</span>' : '') + '</p>';
  } catch (e) {
    const box = document.getElementById('security-content');
    if (box) box.innerHTML = emptyRow('⚠️', '刷新失败：' + (e && e.message ? e.message : e));
  }
}
async function initSecurity() { await refreshSecurityPane(); }
window._refreshSecurity = refreshSecurityPane;
window.initSecurity = initSecurity;

function renderSecurity() {
  return `
    <div class="card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>安全总览</div>
        <div class="card-actions"><button class="btn btn-success btn-sm" data-tsg-click="refreshSecurity">刷新</button></div>
      </div>
      <div id="security-content"><div class="skeleton" style="width:80%;height:14px;margin:10px 0"></div></div>
    </div>
  `;
}

// ===================== Page: WAF Logs =====================
function renderWAF() {
  return `
    <div class="card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>拦截记录</div>
        <div class="card-actions"><button class="btn btn-success btn-sm" data-tsg-click="loadWAF">刷新</button></div>
      </div>
      <div class="log-viewer" id="waf-logs" style="min-height:400px">${skeletonTable(7, 2)}</div>
    </div>
  `;
}

async function initWAF() { await window._loadWAF(); }
window._loadWAF = async function() {
  try {
    const data = await API.get('/api/admin/security/waf-logs');
    const raw = data && Object.prototype.hasOwnProperty.call(data, 'logs') ? data.logs : data;
    const logs = Array.isArray(raw) ? raw : (raw == null ? [] : [raw]);
    const el = document.getElementById('waf-logs');
    if (!el) return;
    if (logs.length === 0) {
      el.innerHTML = '<span style="color:var(--c-text-muted)">暂无拦截记录 ✨</span>';
      return;
    }
    el.innerHTML = logs.map(l =>
      `<span class="log-line"><span class="ts">${typeof l === 'string' ? '' : (l.time || '')}</span>${escHtml(typeof l === 'string' ? l : JSON.stringify(l))}</span>`
    ).join('');
  } catch(e) { document.getElementById('waf-logs').textContent = '加载失败: ' + e.message; }
};

// ===================== Page: Agents =====================
function renderAgents() {
  return pageHeadCard('智能体', '内置与自定义角色',
    '角色决定语气与默认能力，清单来自 /api/agents；点卡片直接进对话。') +
    '<div id="agents-body"><div class="skeleton" style="height:80px"></div></div>' +
    '<div class="card" id="agent-bridge-card" style="margin-top:var(--s-4)">' +
      '<div class="card-header"><div class="card-title"><span class="dot"></span>开源智能体桥</div>' +
      '<div class="card-actions"><button class="btn btn-ghost btn-sm" data-tsg-click="bridgeLoad">刷新探测</button></div></div>' +
      '<p class="text-sm text-muted" style="margin:0 0 var(--s-3)">经网关沙箱调用本机 Codex（Apache-2.0）、OpenCode / MetaGPT / CrewAI（MIT）等开源智能体；默认只读，写模式仅管理员在临时副本中执行。</p>' +
      '<div class="flex gap-2" style="flex-wrap:wrap;align-items:center">' +
        '<select class="input" id="agent-bridge-runtime" style="width:auto" aria-label="选择开源智能体"></select>' +
        '<input class="input" id="agent-bridge-prompt" style="flex:1;min-width:220px" placeholder="输入任务，例如：审查当前模块的并发风险">' +
        '<button class="btn btn-primary btn-sm" data-tsg-click="bridgeRun">执行</button>' +
        '<button class="btn btn-ghost btn-sm" data-tsg-click="bridgeSwarm">多智能体接力</button>' +
      '</div>' +
      '<div id="agent-bridge-result" class="text-sm" style="margin-top:var(--s-3);white-space:pre-wrap"></div>' +
      '<div id="agent-bridge-list" class="grid grid-2" style="margin-top:var(--s-3)"><div class="skeleton" style="height:60px"></div></div>' +
    '</div>';
}
function renderLogs() {
  return `
    <div class="card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>系统日志</div>
        <div class="card-actions">
          <select class="input" id="log-level" style="width:auto" data-tsg-change="loadLogs">
            <option value="ALL">全部</option>
            <option value="INFO">信息</option>
            <option value="WARN">警告</option>
            <option value="ERROR">错误</option>
            <option value="WAF">WAF</option>
          </select>
          <button class="btn btn-success btn-sm" data-tsg-click="loadLogs">刷新</button>
        </div>
      </div>
      <div class="log-viewer" id="system-logs" style="min-height:500px">加载中...</div>
    </div>
  `;
}

async function initLogs() { await window._loadLogs(); }
window._loadLogs = async function() {
  try {
    const data = await API.get('/api/admin/logs');
    const logs = data.logs || data || [];
    const el = document.getElementById('system-logs');
    if (!el) return;
    const level = document.getElementById('log-level')?.value || 'ALL';
    const filtered = Array.isArray(logs) ? logs.filter(l => {
      if (level === 'ALL') return true;
      return String(l).toUpperCase().includes(level);
    }) : [logs];
    el.innerHTML = filtered.slice(-200).map(l =>
      `<span class="log-line">${escHtml(typeof l === 'string' ? l : JSON.stringify(l))}</span>`
    ).join('') || '<span class="text-muted">暂无日志</span>';
    el.scrollTop = el.scrollHeight;
  } catch(e) { document.getElementById('system-logs').textContent = '加载失败: ' + e.message; }
};
