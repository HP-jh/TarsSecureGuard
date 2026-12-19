'use strict';
/* TarsSecureGuard UI — 模块 2/8：页面：仪表盘（体检台、请求趋势）
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
// ===================== Page: Dashboard =====================
// ===================== Dashboard: 体检台与数字动效 =====================
// 动效只服务"状态变化"：数字从旧值滚到新值，仪表环从满格扫到实际分；
// 系统开了"减弱动态"就一步到位，不播任何中间帧。
const prefersReducedMotion = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);

function animateNumber(el, to, opts) {
  if (!el) return;
  const target = Number(to);
  if (!isFinite(target)) { el.textContent = '—'; return; }
  const o = opts || {};
  const dur = prefersReducedMotion ? 0 : (o.dur || 800);
  const decimals = o.decimals || 0;
  const suffix = o.suffix || '';
  const fmt = (n) => (decimals ? n.toFixed(decimals) : Math.round(n).toLocaleString()) + suffix;
  // 轮询每 5s 刷一次：值没变就直接落字，不重播动画
  if (el.dataset.val === String(target)) { el.textContent = fmt(target); return; }
  el.dataset.val = String(target);

  const prevText = parseFloat(String(el.textContent).replace(/[^\d.-]/g, ''));
  let startVal = (o.from !== undefined) ? o.from : (isFinite(prevText) ? prevText : 0);
  // 计数器不该出现负数：读到的旧值若是脏的，就从 0 起
  if (target >= 0 && (!isFinite(startVal) || startVal < 0)) startVal = 0;
  if (!dur) { el.textContent = fmt(target); return; }

  let done = false;
  const finish = () => { if (!done) { done = true; el.textContent = fmt(target); } };
  const t0 = performance.now();
  const frame = (t) => {
    if (done) return;
    const p = Math.min(1, Math.max(0, (t - t0) / dur));
    const eased = 1 - Math.pow(1 - p, 3);
    el.textContent = fmt(startVal + (target - startVal) * eased);
    if (p < 1) requestAnimationFrame(frame); else finish();
  };
  requestAnimationFrame(frame);
  // rAF 在后台标签/无头浏览器里可能不调度，用定时器兜底落终值
  setTimeout(finish, dur + 120);
}

// 评分口径：五个可测维度按权重归一化（拿不到审计结果时不硬扣分，只把该项移出分母，
// 免得后端旧版本没这个接口就显示成"不及格"）。权重合计 100：
// 成功率 35 / 模型可用 10 / 防护模式 5 / WAF 计数上报 5 / 审计链完整 30 /
// 锚点链与 MAC 校验 10 / 锚点权限无问题 5。
function healthScore(d, audit) {
  const s = (d && d.stats) || {};
  const total = s.totalRequest || 0;
  const succ = s.successRequest || 0;
  const rate = total > 0 ? succ / total : 1;
  const modelsTotal = (typeof d.models_total === 'number') ? d.models_total : ((d && d.models) || []).length;
  const parts = [{ w: 35, v: rate }];
  parts.push({ w: 10, v: modelsTotal > 0 ? 1 : 0 });
  parts.push({ w: 5, v: (d && d.shield_mode) ? 1 : 0 });
  parts.push({ w: 5, v: (typeof s.wafBlockCount === 'number') ? 1 : 0 });
  if (audit) {
    const anchor = audit.anchor || {};
    parts.push({ w: 30, v: audit.intact ? 1 : 0 });
    parts.push({ w: 10, v: (audit.anchorChainOk !== false && anchor.mac_checked) ? 1 : 0 });
    parts.push({ w: 5, v: audit.anchorPermIssue ? 0 : 1 });
  }
  const tw = parts.reduce((a, p) => a + p.w, 0);
  const got = parts.reduce((a, p) => a + p.w * p.v, 0);
  return Math.round(Math.max(0, Math.min(100, (got / tw) * 100)));
}

function todayStr() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, '0');
  return d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
}

// 审计校验可能失败（无权限 / 旧版本 / 链文件缺失），失败就返回 null，由评分口径决定降级方式
async function fetchAudit() {
  try { return await API.get('/api/admin/audit/verify?date=' + todayStr()); }
  catch (e) { return null; }
}

function setGauge(score) {
  const fill = document.getElementById('gauge-fill');
  const num = document.getElementById('gauge-score-num');
  if (!fill) return;
  const C = 2 * Math.PI * 82;
  const pct = Math.max(0, Math.min(100, score));
  fill.style.stroke = pct >= 85 ? '#2fd48a' : (pct >= 70 ? '#39a9ff' : '#f2b23c');
  fill.style.strokeDasharray = C.toFixed(1);
  fill.style.strokeDashoffset = (C * (1 - pct / 100)).toFixed(1);
  if (num) animateNumber(num, pct, { dur: 1100, from: 0 });
}

function updateHero(d, audit) {
  const s = (d && d.stats) || {};
  const total = s.totalRequest || 0;
  const succ = s.successRequest || 0;
  const rate = total > 0 ? ((succ / total) * 100).toFixed(1) : '100.0';
  const modelsTotal = (typeof d.models_total === 'number') ? d.models_total : ((d && d.models) || []).length;
  const score = healthScore(d, audit);
  setGauge(score);

  const anchor = (audit && audit.anchor) || {};
  const auditText = !audit ? '不可用' : (audit.intact ? '完整' : '异常');
  const anchorText = !audit ? '—' : (audit.anchorPermIssue ? '有风险' : (audit.anchored ? '已存证' : '待存证'));

  const desc = document.getElementById('hero-desc');
  if (desc) {
    if (!audit) {
      desc.textContent = '运行状态正常，但安全记录校验没拿到结果（可能无权限或链尚未建立）。';
    } else if (!audit.intact) {
      desc.textContent = '安全记录校验未通过，先看「安全防护」里的断点与缺失日期。';
    } else if (audit.anchorPermIssue) {
      desc.textContent = '安全记录的存证可被他人改写，记录被截断或整日删除时无法证明。';
    } else if (score >= 85) {
      desc.textContent = '防护、审计与模型通道都在线，当前没有需要立刻处理的项。';
    } else if (score >= 70) {
      desc.textContent = '主体防护正常，有个别指标值得复查。';
    } else {
      desc.textContent = '有需要关注的项，建议先去「安全防护」看看。';
    }
  }
  const chips = document.getElementById('hero-chips');
  if (chips) {
    chips.innerHTML = [
      '<span class="hero-chip"><b>' + rate + '%</b> 成功率</span>',
      '<span class="hero-chip"><b>' + modelsTotal + '</b> 模型在线</span>',
      '<span class="hero-chip"><b>' + (s.wafBlockCount || 0) + '</b> 危险请求拦截</span>',
      '<span class="hero-chip"><b>' + auditText + '</b> 记录校验</span>',
      '<span class="hero-chip"><b>' + anchorText + '</b> 存证</span>',
    ].join('');
  }
}

// "一键体检"不做假扫描：重新拉一次 /api/status，按当前真实计数重算评分。
async function runQuickScan() {
  const panel = document.getElementById('hero-panel');
  const btn = document.getElementById('hero-scan-btn');
  if (!panel || panel.classList.contains('scanning')) return;
  panel.classList.add('scanning');
  if (btn) { btn.disabled = true; btn.textContent = '体检中…'; }
  const fill = document.getElementById('gauge-fill');
  if (fill && !prefersReducedMotion) {
    fill.style.strokeDashoffset = (2 * Math.PI * 82).toFixed(1);
  }
  try {
    const d = await API.get('/api/status');
    const audit = await fetchAudit();
    updateHero(d, audit);
    const score = healthScore(d, audit);
    toast('体检完成：安全评分 ' + score + '（基于刚拉取的运行状态）', score >= 85 ? 'success' : 'warning');
  } catch (e) {
    toast('体检失败：' + ((e && e.message) || '无法连接后端'), 'error');
  } finally {
    setTimeout(function() {
      panel.classList.remove('scanning');
      if (btn) { btn.disabled = false; btn.textContent = '一键体检'; }
    }, 650);
  }
}
window.runQuickScan = runQuickScan;


// ===================== Dashboard: 请求趋势（5s 采样增量）=====================
// 原先这张卡片只有 <canvas> 没有绘制代码，一直空白。这里用真实计数器做差分：
// 每次轮询把 totalRequest 的增量记一个点，最多留 30 个（约 2.5 分钟）。
// 没有数据时明确写"采样中"，不用假曲线撑场面。
const trend = { samples: [], max: 30, last: null, raf: 0 };

function pushTrend(total) {
  if (typeof total !== 'number' || !isFinite(total)) return;
  if (trend.last === null) { trend.last = total; drawTrend(); return; }
  const delta = Math.max(0, total - trend.last);
  trend.last = total;
  trend.samples.push(delta);
  if (trend.samples.length > trend.max) trend.samples.shift();
  drawTrend();
}

function drawTrend() {
  const canvas = document.getElementById('trend-chart');
  if (!canvas || !canvas.getContext) return;
  const wrap = canvas.parentElement;
  const w = Math.max(1, wrap.clientWidth);
  const h = Math.max(1, wrap.clientHeight);
  const dpr = window.devicePixelRatio || 1;
  canvas.width = Math.round(w * dpr);
  canvas.height = Math.round(h * dpr);
  canvas.style.width = '100%';
  canvas.style.height = '100%';
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, w, h);

  const padL = 8, padR = 8, padT = 12, padB = 22;
  const iw = w - padL - padR, ih = h - padT - padB;
  const data = trend.samples;

  // 网格：4 条横线，用当前文字色，低透明度
  const gridColor = getComputedStyle(document.documentElement).getPropertyValue('--c-border').trim() || 'rgba(139,148,158,.2)';
  ctx.strokeStyle = gridColor;
  ctx.globalAlpha = .55;
  ctx.lineWidth = 1;
  for (let i = 0; i <= 3; i++) {
    const y = padT + (ih / 3) * i;
    ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
  }
  ctx.globalAlpha = 1;

  if (data.length < 2) {
    ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--c-text-muted').trim() || '#8b949e';
    ctx.font = '12px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('采样中 · 每 5 秒记一次请求增量', w / 2, padT + ih / 2);
    return;
  }

  const peak = Math.max(1, ...data);
  const maxV = Math.max(4, peak); // 给个下限，别让 1 个请求就把图撑满一整屏
  // 采样少的时候用实际点数铺满宽度，别把折线挤在左边缘
  const denom = Math.max(1, data.length - 1);
  const xAt = (i) => padL + (iw * i) / denom;
  const yAt = (v) => padT + ih - (ih * v) / maxV;

  const paint = (progress) => {
    ctx.clearRect(0, 0, w, h);
    ctx.globalAlpha = .55;
    ctx.strokeStyle = gridColor;
    for (let i = 0; i <= 3; i++) {
      const y = padT + (ih / 3) * i;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
    }
    ctx.globalAlpha = 1;

    const upto = Math.max(2, Math.round(data.length * progress));
    const pts = data.slice(0, upto);

    // 面积
    const grad = ctx.createLinearGradient(0, padT, 0, padT + ih);
    grad.addColorStop(0, 'rgba(43,140,255,.34)');
    grad.addColorStop(1, 'rgba(18,214,192,.02)');
    ctx.beginPath();
    ctx.moveTo(xAt(0), padT + ih);
    pts.forEach((v, i) => ctx.lineTo(xAt(i), yAt(v)));
    ctx.lineTo(xAt(pts.length - 1), padT + ih);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // 折线
    const line = ctx.createLinearGradient(padL, 0, w - padR, 0);
    line.addColorStop(0, '#2b8cff');
    line.addColorStop(1, '#12d6c0');
    ctx.beginPath();
    pts.forEach((v, i) => { i ? ctx.lineTo(xAt(i), yAt(v)) : ctx.moveTo(xAt(i), yAt(v)); });
    ctx.strokeStyle = line;
    ctx.lineWidth = 2;
    ctx.lineJoin = 'round';
    ctx.stroke();

    // 末端点
    const lx = xAt(pts.length - 1), ly = yAt(pts[pts.length - 1]);
    ctx.beginPath(); ctx.arc(lx, ly, 3.2, 0, Math.PI * 2);
    ctx.fillStyle = '#12d6c0'; ctx.fill();
    ctx.beginPath(); ctx.arc(lx, ly, 7, 0, Math.PI * 2);
    ctx.fillStyle = 'rgba(18,214,192,.18)'; ctx.fill();

    // 轴标：只看最大值与采样窗口
    ctx.fillStyle = getComputedStyle(document.documentElement).getPropertyValue('--c-text-muted').trim() || '#8b949e';
    ctx.font = '11px system-ui, sans-serif';
    ctx.textAlign = 'left';
    ctx.fillText('峰值 ' + peak + '/5s', padL, h - 6);
    ctx.textAlign = 'right';
    ctx.fillText(pts.length + ' 个采样点', w - padR, h - 6);
  };

  if (prefersReducedMotion) { paint(1); return; }
  if (trend.raf) cancelAnimationFrame(trend.raf);
  const t0 = performance.now();
  const step = (t) => {
    const p = Math.min(1, (t - t0) / 480);
    paint(p);
    if (p < 1) trend.raf = requestAnimationFrame(step); else trend.raf = 0;
  };
  trend.raf = requestAnimationFrame(step);
}

window.addEventListener('resize', function() { drawTrend(); });

function renderDashboard() {
  return `
    <section class="hero-panel" id="hero-panel" aria-label="安全体检">
      <div class="hero-left">
        <div class="hero-eyebrow"><span class="live-dot"></span>实时防护中</div>
        <h3 class="hero-title">安全体检</h3>
        <p class="hero-desc" id="hero-desc">正在读取运行状态…</p>
        <div class="hero-actions">
          <button class="btn btn-hero" id="hero-scan-btn" data-tsg-click="runQuickScan">一键体检</button>
          <button class="btn btn-ghost" data-tsg-click="nav" data-tsg-arg="defense">查看防护设置</button>
        </div>
        <div class="hero-chips" id="hero-chips"></div>
      </div>
      <div class="hero-ring">
        <svg class="gauge" viewBox="0 0 200 200" aria-hidden="true">
          <circle class="gauge-track" cx="100" cy="100" r="82"></circle>
          <circle class="gauge-fill" id="gauge-fill" cx="100" cy="100" r="82" stroke-dasharray="515.2" stroke-dashoffset="515.2"></circle>
        </svg>
        <div class="gauge-center">
          <div class="gauge-score" id="gauge-score-num">0</div>
          <div class="gauge-label">安全评分</div>
        </div>
      </div>
    </section>

    <section class="card" id="starter-card" style="margin-bottom:14px" aria-label="新手三步">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>第一次用？从这里开始</div>
        <button type="button" class="btn btn-ghost btn-sm" data-tsg-click="nav" data-tsg-arg="guide">打开新手指南</button>
      </div>
      <p class="text-sm text-muted" style="margin:0 0 10px">不用一次搞懂所有按钮：先确认密钥、挑一个模型；其他保持默认就能正常用。</p>
      <div class="hub-grid starter-steps">
        <button type="button" class="hub-card" data-tsg-click="nav" data-tsg-arg="settings">
          <h3>① 确认门禁密钥</h3>
          <p>自己电脑一般已经填好；别人要访问你的网关时才会用到。</p>
          <div class="hub-meta">去设置里看一眼 ›</div>
        </button>
        <button type="button" class="hub-card" data-tsg-click="nav" data-tsg-arg="models">
          <h3>② 挑一个 AI 模型</h3>
          <p id="starter-models-note">看看哪些模型显示“可用”，挑一个顺手的就行。</p>
          <div class="hub-meta">打开模型管理 ›</div>
        </button>
        <button type="button" class="hub-card" data-tsg-click="nav" data-tsg-arg="chat">
          <h3>③ 和 AI 说句话</h3>
          <p>去 AI 助手直接提问，输入框下面有示例；不确定就点“新手指南”。</p>
          <div class="hub-meta">打开 AI 助手 ›</div>
        </button>
      </div>
    </section>

    <div id="health-tips"></div>
    <div id="defense-strip"></div>

    <div class="stats-grid">
      <div class="stat-card" style="--stat-c1:#58a6ff;--stat-c2:#39c5cf;--stat-tint:rgba(88,166,255,.08)">
        <div class="stat-label">总请求数</div>
        <div class="stat-value" id="stat-total">—</div>
        <div class="stat-sub">自启动以来</div>
      </div>
      <div class="stat-card" style="--stat-c1:#3fb950;--stat-c2:#39c5cf;--stat-tint:rgba(63,185,80,.08)">
        <div class="stat-label">成功率</div>
        <div class="stat-value" id="stat-rate">—</div>
        <div class="stat-sub" id="stat-ok-sub">—</div>
      </div>
      <div class="stat-card" style="--stat-c1:#d29922;--stat-c2:#f85149;--stat-tint:rgba(210,153,34,.08)">
        <div class="stat-label">拦截请求</div>
        <div class="stat-value" id="stat-waf">0</div>
        <div class="stat-sub">已拦截威胁</div>
      </div>
      <div class="stat-card" style="--stat-c1:#bc8cff;--stat-c2:#f778ba;--stat-tint:rgba(188,140,255,.08)">
        <div class="stat-label"><span class="live-dot"></span> 模型状态</div>
        <div class="stat-value" id="stat-models">—</div>
        <div class="stat-sub" id="stat-models-sub">可用模型</div>
      </div>
    </div>

    <div class="grid grid-2">
      <div class="card" style="grid-column:1/-1">
        <div class="card-header">
          <div class="card-title"><span class="dot"></span>请求趋势</div>
          <div class="card-actions"><span class="tag tag-cyan">自动刷新 5s</span></div>
        </div>
        <div class="chart-container">
          <canvas id="trend-chart"></canvas>
          <div class="chart-tooltip" id="trend-tooltip"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title"><span class="dot"></span>系统信息</div>
        </div>
        <div id="sys-info" class="text-sm" style="line-height:2">
          <div class="skeleton" style="width:70%;height:14px;margin:8px 0"></div>
          <div class="skeleton" style="width:55%;height:14px;margin:8px 0"></div>
          <div class="skeleton" style="width:60%;height:14px;margin:8px 0"></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title"><span class="dot"></span>资源监控</div>
        </div>
        <div id="resource-info" class="text-sm" style="line-height:2.2">
          <div><span class="text-muted">后端：</span><b id="res-backend">—</b></div>
          <div><span class="text-muted">内存：</span><b id="res-mem">—</b></div>
          <div><span class="text-muted">运行时长：</span><b id="res-uptime">—</b></div>
          <div><span class="text-muted">平均时延：</span><b id="res-latency">—</b></div>
        </div>
      </div>

      <div class="card">
        <div class="card-header">
          <div class="card-title"><span class="dot"></span>快捷操作</div>
        </div>
        <div class="flex gap-2" style="flex-wrap:wrap">
          <button class="btn btn-primary" data-tsg-click="nav" data-tsg-arg="network">👥 我的团队</button>
          <button class="btn btn-success" data-tsg-click="nav" data-tsg-arg="chat">💬 AI 助手</button>
          <button class="btn btn-ghost" data-tsg-click="nav" data-tsg-arg="waf">🛡️ 查看拦截</button>
          <button class="btn btn-ghost" data-tsg-click="nav" data-tsg-arg="settings">⚙️ 设置</button>
        </div>
      </div>
    </div>
  `;
}

async function initDashboard() {
  fillDefenseStrip();
  try {
    const [data, audit] = await Promise.all([API.get('/api/status'), fetchAudit()]);
    const s = data.stats || {};
    const total = s.totalRequest || 0;
    const succ = s.successRequest || 0;
    const rate = total > 0 ? ((succ / total) * 100).toFixed(1) + '%' : '—';

    animateNumber(document.getElementById('stat-total'), total, { dur: 900 });
    pushTrend(total);
    if (rate === '—') document.getElementById('stat-rate').textContent = '—';
    else {
      animateNumber(document.getElementById('stat-rate'), parseFloat(rate), { dur: 900, decimals: 1, suffix: '%' });
      // 成功率语义色：99% 以上绿，95% 以上橙，其余红（0% 不该是绿色）
      const rateCard = document.getElementById('stat-rate') && document.getElementById('stat-rate').closest('.stat-card');
      if (rateCard) {
        const v = parseFloat(rate);
        rateCard.style.setProperty('--stat-c1', v >= 99 ? 'var(--c-accent-green)' : (v >= 95 ? 'var(--c-accent-yellow)' : 'var(--c-accent-red)'));
      }
    }
    document.getElementById('stat-ok-sub').textContent = succ + ' 成功';
    animateNumber(document.getElementById('stat-waf'), s.wafBlockCount || 0, { dur: 900 });

    const models = data.models || [];
    const modelsTotal = (typeof data.models_total === 'number') ? data.models_total : models.length;
    const starterNote = document.getElementById('starter-models-note');
    if (starterNote) starterNote.textContent = modelsTotal > 0 ? ('已发现 ' + modelsTotal + ' 个可用模型，挑一个顺手的就行。') : '暂时没发现可用模型，点进去按提示接入一个。';
    animateNumber(document.getElementById('stat-models'), modelsTotal, { dur: 700 });
    document.getElementById('stat-models-sub').textContent = modelsTotal + ' 个可用模型';
    updateHero(data, audit);
    State.set('audit', audit);
    renderHealthTips(data, audit);

    // 系统信息
    const uptime = s.uptime || 0;
    document.getElementById('sys-info').innerHTML = `
      <div><span class="text-muted">版本：</span><b>${data.version || '—'}</b></div>
      <div><span class="text-muted">安全模式：</span><b>${data.shield_mode || 'normal'}</b></div>
      <div><span class="text-muted">平台：</span><b>${(data.device || {}).os || '—'}</b></div>
      <div><span class="text-muted">离线模式：</span><b>${data.offline ? '是' : '否'}</b></div>
    `;

    // 资源信息
    const running = (typeof data.models_running === 'number') ? data.models_running : models.filter(m => m.running).length;
    document.getElementById('res-backend').textContent = running > 0 ? '运行中' : '待命';
    document.getElementById('res-mem').textContent = (data.device || {}).memory || '—';
    document.getElementById('res-uptime').textContent = formatDuration(uptime);

    // 更新版本号和状态栏
    State.set('status', data);
    document.getElementById('ver-badge').textContent = 'v' + (data.version || '?');
    document.getElementById('uptime-display').textContent = formatDuration(uptime);
    const sb = document.getElementById('status-badge');
    const st = document.getElementById('status-text');
    if (sb && st) { sb.className = 'status-badge online'; st.textContent = t('status.online'); }

  } catch (e) {
    console.error('Dashboard load failed:', e);
    if (State.get('currentPage') === 'dashboard') {
      const sb = document.getElementById('status-badge');
      const st = document.getElementById('status-text');
      if (sb && st) { sb.className = 'status-badge offline'; st.textContent = t('status.offline'); }
    }
  }

  // 启动轮询：页面已切走时不再创建新定时器，避免后台继续请求
  if (State.get('pollTimer')) clearInterval(State.get('pollTimer'));
  State.set('pollTimer', null);
  if (State.get('currentPage') !== 'dashboard') return;
  const timer = setInterval(() => {
    if (State.get('currentPage') === 'dashboard') initDashboard();
    else clearInterval(timer);
  }, 5000);
  State.set('pollTimer', timer);
}
