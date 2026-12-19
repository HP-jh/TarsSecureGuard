'use strict';
// v5.5.98 画布扩展：定时执行、跨客户端智能体协作面板与模块/插件/跨端节点联动。
let orchLastCollabToken = '';
let orchLastCollabHint = '';
let orchCollabLoading = false;

function orchExtraField(box, label, el) {
  const wrap = orchEl('label', 'orch-field');
  wrap.appendChild(orchEl('span', '', label));
  wrap.appendChild(el);
  box.appendChild(wrap);
  return el;
}

function orchFmtTime(v) {
  if (!v || v === '0001-01-01T00:00:00Z') return '—';
  const d = new Date(v);
  return isNaN(d.getTime()) ? String(v) : d.toLocaleString();
}

function orchScheduleDraft() {
  const c = OrchState.canvas;
  if (!c) return null;
  if (!c.schedule) {
    c.schedule = {
      enabled: false, mode: 'interval', intervalMinutes: 30, cron: '0 9 * * *',
      timezone: 'Local', goal: '', model: '', persona: '',
    };
  }
  return c.schedule;
}

function orchRenderScheduleBox(root) {
  const box = orchEl('div', 'orch-extra-card');
  const head = orchEl('div', 'orch-extra-head');
  head.appendChild(orchEl('div', 'orch-inspector-title', '定时执行'));
  const refresh = orchEl('button', 'btn btn-ghost btn-sm', '刷新状态');
  refresh.type = 'button';
  refresh.addEventListener('click', async () => {
    try {
      const cv = await orchFetch('/api/admin/canvas');
      OrchState.modules = cv.modules || []; OrchState.plugins = cv.plugins || [];
      OrchState.remoteAgents = cv.remoteAgents || []; OrchState.scheduleStatus = cv.scheduleStatus || {};
      OrchState.collabEnabled = !!cv.collabEnabled;
      if (window.orchRenderExtra) window.orchRenderExtra();
      toast('调度状态已刷新', 'success');
    } catch (e) { toast('刷新失败：' + e.message, 'error'); }
  });
  head.appendChild(refresh);
  box.appendChild(head);
  box.appendChild(orchEl('div', 'text-xs text-muted', '定时器每 10 秒检查一次（间隔 1-10080 分钟，或 5 段 cron：分 时 日 月 周）；同一画布不重入，保存后生效。'));

  const c = OrchState.canvas;
  if (!c) {
    box.appendChild(orchEl('div', 'text-sm text-muted', '选择或新建画布后可配置定时执行。'));
    root.appendChild(box);
    return;
  }
  const sc = orchScheduleDraft();
  const en = orchInput('input', 'orch-sched-enabled', '');
  en.type = 'checkbox'; en.checked = !!sc.enabled;
  const enWrap = orchEl('label', 'orch-check');
  enWrap.appendChild(en);
  enWrap.appendChild(orchEl('span', '', '启用定时执行'));
  box.appendChild(enWrap);
  en.addEventListener('change', () => { sc.enabled = en.checked; orchSetDirty(true); });

  const mode = orchInput('select', 'orch-input');
  [['interval', '固定间隔（分钟）'], ['cron', 'cron 表达式（5 段）']].forEach(([v, lab]) => {
    const o = document.createElement('option'); o.value = v; o.textContent = lab;
    if ((sc.mode || 'interval') === v) o.selected = true;
    mode.appendChild(o);
  });
  orchExtraField(box, '触发方式', mode).addEventListener('change', () => {
    sc.mode = mode.value; orchSetDirty(true); orchRenderExtra();
  });

  const interval = orchInput('input', 'orch-input', sc.intervalMinutes || '');
  interval.type = 'number'; interval.min = '1'; interval.max = '10080'; interval.placeholder = '1-10080 分钟';
  interval.disabled = sc.mode === 'cron';
  orchExtraField(box, '间隔分钟', interval).addEventListener('input', () => {
    if (interval.value) sc.intervalMinutes = Number(interval.value); else delete sc.intervalMinutes;
    orchSetDirty(true);
  });

  const cron = orchInput('input', 'orch-input', sc.cron || '');
  cron.placeholder = '分 时 日 月 周，例如 0 9 * * 1-5';
  cron.disabled = sc.mode !== 'cron';
  orchExtraField(box, 'cron 表达式', cron).addEventListener('input', () => {
    sc.cron = cron.value.trim(); orchSetDirty(true);
  });

  const tz = orchInput('input', 'orch-input', sc.timezone || '');
  tz.placeholder = 'Local / UTC / Asia/Shanghai';
  orchExtraField(box, '时区', tz).addEventListener('input', () => {
    sc.timezone = tz.value.trim(); orchSetDirty(true);
  });

  const goal = orchInput('input', 'orch-input', sc.goal || '');
  goal.placeholder = '每次定时执行交给画布的目标（必填，≤4000 字）';
  orchExtraField(box, '定时目标', goal).addEventListener('input', () => {
    sc.goal = goal.value; orchSetDirty(true);
  });

  const model = orchInput('input', 'orch-input', sc.model || '');
  model.setAttribute('list', 'orch-model-options');
  model.placeholder = '模型覆盖（可选，留空自动）';
  orchExtraField(box, '模型覆盖', model).addEventListener('input', () => {
    sc.model = model.value.trim(); orchSetDirty(true);
  });

  const persona = orchInput('input', 'orch-input', sc.persona || '');
  persona.placeholder = '职业标识（可选，如 writer / developer）';
  orchExtraField(box, '职业覆盖', persona).addEventListener('input', () => {
    sc.persona = persona.value.trim(); orchSetDirty(true);
  });

  const cid = c.id || '';
  const st = cid ? (OrchState.scheduleStatus || {})[cid] : null;
  const statusEl = orchEl('div', 'orch-extra-status text-xs');
  if (!cid) {
    statusEl.textContent = '新画布尚未保存，保存后调度器才会接管。';
  } else if (!st) {
    statusEl.textContent = '尚无运行记录；保存启用后由调度器安排下一次执行。';
  } else {
    const parts = ['状态：' + (st.lastStatus || '待首次执行')];
    if (st.nextRunAt) parts.push('下次：' + orchFmtTime(st.nextRunAt));
    if (st.lastRunAt) parts.push('上次：' + orchFmtTime(st.lastRunAt));
    if (st.lastDurationMs) parts.push('耗时：' + st.lastDurationMs + 'ms');
    if (st.lastError) parts.push('错误：' + st.lastError);
    statusEl.textContent = parts.join(' · ');
  }
  box.appendChild(statusEl);
  root.appendChild(box);
}

function orchRefreshCollabLists() {
  const clientsEl = document.getElementById('orch-collab-clients');
  const tasksEl = document.getElementById('orch-collab-tasks');
  if (!OrchState.collabEnabled) return;
  if (orchCollabLoading) return;
  orchCollabLoading = true;
  const finish = () => { orchCollabLoading = false; };
  Promise.all([orchFetch('/api/collab/clients'), orchFetch('/api/collab/tasks?limit=10')]).then(([cr, tr]) => {
    const clients = cr.clients || [];
    OrchState.remoteAgents = clients.map(c => ({
      agent: c.agent, name: c.name || '', skills: c.skills || [],
      online: !!c.online, revoked: !!c.revoked, pending: c.pending || 0, running: c.running || 0,
    }));
    const toSel = document.getElementById('orch-collab-target');
    if (toSel) {
      const prev = toSel.value;
      toSel.replaceChildren();
      if (!clients.length) {
        const o = document.createElement('option'); o.value = ''; o.textContent = '（暂无已登记客户端）'; toSel.appendChild(o);
      }
      clients.forEach(c => {
        const o = document.createElement('option'); o.value = c.agent; o.textContent = c.agent + (c.revoked ? '（已吊销）' : ''); toSel.appendChild(o);
      });
      if (prev && Array.from(toSel.options).some(o => o.value === prev)) toSel.value = prev;
    }
    if (clientsEl) {
      clientsEl.replaceChildren();
      if (!clients.length) clientsEl.appendChild(orchEl('div', 'text-xs text-muted', '尚未登记客户端。登记后把令牌写入客户端配置即可接入网关任务队列。'));
      clients.forEach(c => {
        const row = orchEl('div', 'orch-collab-row');
        const st = c.revoked ? '已吊销' : (c.online ? '在线' : '离线');
        const info = orchEl('div', 'orch-collab-row-main');
        info.appendChild(orchEl('div', 'orch-collab-agent', (c.online ? '● ' : '○ ') + c.agent + ' · ' + st));
        const meta = ['技能：' + ((c.skills || []).join(', ') || '—'), '排队 ' + (c.pending || 0), '运行 ' + (c.running || 0)];
        if (c.lastSeen) meta.push('最近心跳 ' + orchFmtTime(c.lastSeen));
        if (c.expiresAt) meta.push('过期 ' + orchFmtTime(c.expiresAt));
        info.appendChild(orchEl('div', 'text-xs text-muted', meta.join(' · ')));
        row.appendChild(info);
        if (!c.revoked) {
          const rv = orchEl('button', 'btn btn-ghost btn-sm', '吊销');
          rv.type = 'button';
          rv.addEventListener('click', async () => {
            if (!window.confirm('确认吊销客户端 ' + c.agent + '？其排队/运行中任务会被取消。')) return;
            try {
              await orchFetch('/api/collab/clients/revoke', 'POST', { agent: c.agent });
              toast('已吊销 ' + c.agent, 'success');
              orchRefreshCollabLists();
            } catch (e) { toast('吊销失败：' + e.message, 'error'); }
          });
          row.appendChild(rv);
        }
        clientsEl.appendChild(row);
      });
    }
    if (tasksEl) {
      tasksEl.replaceChildren();
      const tasks = tr.tasks || [];
      if (!tasks.length) tasksEl.appendChild(orchEl('div', 'text-xs text-muted', '暂无跨客户端任务。'));
      tasks.forEach(t => {
        const item = orchEl('div', 'orch-collab-task');
        item.appendChild(orchEl('div', 'orch-collab-agent', t.status + ' · ' + t.id + ' · ' + t.from + ' → ' + t.to));
        const meta = ['技能 ' + (t.skill || '—'), t.intent ? '意图 ' + t.intent : '', '创建 ' + orchFmtTime(t.createdAt)];
        item.appendChild(orchEl('div', 'text-xs text-muted', meta.filter(Boolean).join(' · ')));
        if (t.result) item.appendChild(orchEl('div', 'text-sm orch-collab-result', '结果：' + String(t.result).slice(0, 240)));
        if (t.error) item.appendChild(orchEl('div', 'text-xs orch-collab-error', '错误：' + t.error));
        tasksEl.appendChild(item);
      });
    }
    finish();
  }).catch(e => {
    finish();
    if (clientsEl) { clientsEl.replaceChildren(); clientsEl.appendChild(orchEl('div', 'text-xs orch-collab-error', '读取协作状态失败：' + e.message)); }
  });
}

function orchRenderCollabBox(root) {
  const box = orchEl('div', 'orch-extra-card');
  const head = orchEl('div', 'orch-extra-head');
  head.appendChild(orchEl('div', 'orch-inspector-title', '跨客户端智能体协作（网关任务队列）'));
  const refresh = orchEl('button', 'btn btn-ghost btn-sm', '刷新');
  refresh.type = 'button';
  refresh.addEventListener('click', () => orchRefreshCollabLists());
  const audit = orchEl('button', 'btn btn-ghost btn-sm', '校验审计链');
  audit.type = 'button';
  const auditOut = orchEl('span', 'text-xs text-muted', '');
  audit.addEventListener('click', async () => {
    try {
      const a = await orchFetch('/api/collab/audit');
      auditOut.textContent = '审计链：' + (a.chain === 'intact' ? '完好' : '异常 @ ' + (a.brokenAt || '?')) + ' · ' + ((a.entries || []).length) + ' 条';
      auditOut.className = 'text-xs ' + (a.chain === 'intact' ? 'orch-collab-ok' : 'orch-collab-error');
    } catch (e) { auditOut.textContent = '校验失败：' + e.message; auditOut.className = 'text-xs orch-collab-error'; }
  });
  head.appendChild(refresh); head.appendChild(audit); head.appendChild(auditOut);
  box.appendChild(head);
  if (!OrchState.collabEnabled) {
    box.appendChild(orchEl('div', 'text-sm text-muted', '协作面未启用（state/collab-policy.json enabled=false），跨端客户端接口全部 404。启用后可在此登记客户端并派发任务。'));
    root.appendChild(box);
    return;
  }
  box.appendChild(orchEl('div', 'text-xs text-muted', '客户端凭令牌调用 /api/collab/client/* 心跳/收件箱/领取/回传；网关只保存令牌 SHA-256 哈希，持久化到 state/collab-bus.json。'));
  const clientsEl = orchEl('div', 'orch-collab-list'); clientsEl.id = 'orch-collab-clients';
  box.appendChild(orchEl('div', 'orch-inspector-subtitle', '已登记客户端'));
  box.appendChild(clientsEl);

  box.appendChild(orchEl('div', 'orch-inspector-subtitle', '登记 / 轮换客户端令牌'));
  const enrollRow = orchEl('div', 'orch-collab-form-row');
  const agInp = orchInput('input', 'orch-input', ''); agInp.placeholder = '客户端标识，如 laptop:writer';
  const nmInp = orchInput('input', 'orch-input', ''); nmInp.placeholder = '显示名称（可选）';
  const skInp = orchInput('input', 'orch-input', ''); skInp.placeholder = '技能，逗号分隔，如 draft,review';
  const expInp = orchInput('input', 'orch-input', '1440'); expInp.type = 'number'; expInp.min = '1'; expInp.max = '10080'; expInp.placeholder = '有效分钟 1-10080';
  orchExtraField(enrollRow, '标识', agInp); orchExtraField(enrollRow, '名称', nmInp);
  orchExtraField(enrollRow, '技能', skInp); orchExtraField(enrollRow, '有效分钟', expInp);
  box.appendChild(enrollRow);
  const enrollBar = orchEl('div', 'orch-inspector-actions');
  const replaceWrap = orchEl('label', 'orch-check');
  const replace = orchInput('input', '', ''); replace.type = 'checkbox';
  replaceWrap.appendChild(replace); replaceWrap.appendChild(orchEl('span', '', '已存在则轮换令牌'));
  enrollBar.appendChild(replaceWrap);
  const enrollBtn = orchEl('button', 'btn btn-primary btn-sm', '生成客户端令牌');
  enrollBtn.type = 'button';
  enrollBar.appendChild(enrollBtn);
  box.appendChild(enrollBar);
  enrollBtn.addEventListener('click', async () => {
    const agent = agInp.value.trim();
    if (!agent) { toast('请填写客户端标识', 'error'); return; }
    const skills = skInp.value.split(/[,，\s]+/).map(s => s.trim()).filter(Boolean);
    try {
      const res = await orchFetch('/api/collab/clients', 'POST', {
        agent, name: nmInp.value.trim(), skills, expiresMinutes: Number(expInp.value) || 1440, replace: replace.checked,
      });
      orchLastCollabToken = res.token || ''; orchLastCollabHint = res.tokenHint || '';
      agInp.value = ''; nmInp.value = '';
      const tokenBox = document.getElementById('orch-collab-token');
      if (tokenBox) {
        tokenBox.replaceChildren();
        tokenBox.appendChild(orchEl('div', 'text-xs orch-collab-ok', '令牌仅显示一次，请立即保存到客户端配置：'));
        tokenBox.appendChild(orchEl('pre', 'orch-collab-token', orchLastCollabToken));
        if (orchLastCollabHint) tokenBox.appendChild(orchEl('div', 'text-xs text-muted', orchLastCollabHint));
      }
      toast('已生成 ' + agent + ' 的客户端令牌', 'success');
      orchRefreshCollabLists();
    } catch (e) { toast('生成令牌失败：' + e.message, 'error'); }
  });
  const tokenBox = orchEl('div', 'orch-collab-token-box'); tokenBox.id = 'orch-collab-token';
  if (orchLastCollabToken) {
    tokenBox.appendChild(orchEl('div', 'text-xs orch-collab-ok', '令牌仅显示一次，请立即保存到客户端配置：'));
    tokenBox.appendChild(orchEl('pre', 'orch-collab-token', orchLastCollabToken));
  }
  box.appendChild(tokenBox);

  box.appendChild(orchEl('div', 'orch-inspector-subtitle', '直接派发任务'));
  const dispRow = orchEl('div', 'orch-collab-form-row');
  const toSel = orchInput('select', 'orch-input'); toSel.id = 'orch-collab-target';
  const ras = OrchState.remoteAgents || [];
  if (!ras.length) { const o = document.createElement('option'); o.value = ''; o.textContent = '（暂无已登记客户端）'; toSel.appendChild(o); }
  ras.forEach(r => { const o = document.createElement('option'); o.value = r.agent; o.textContent = r.agent + (r.revoked ? '（已吊销）' : ''); toSel.appendChild(o); });
  const fromInp = orchInput('input', 'orch-input', ''); fromInp.placeholder = '来源，默认 gateway:<登录用户>';
  const dSkillInp = orchInput('input', 'orch-input', ''); dSkillInp.placeholder = '目标技能，如 draft';
  const waitInp = orchInput('input', 'orch-input', '30'); waitInp.type = 'number'; waitInp.min = '0'; waitInp.max = '120'; waitInp.placeholder = '等待秒数 0-120';
  orchExtraField(dispRow, '目标客户端', toSel); orchExtraField(dispRow, '来源', fromInp);
  orchExtraField(dispRow, '技能', dSkillInp); orchExtraField(dispRow, '等待秒数', waitInp);
  box.appendChild(dispRow);
  const dIntentRow = orchEl('div', 'orch-collab-form-row');
  const intentFull = orchInput('input', 'orch-input', ''); intentFull.placeholder = '任务意图（可空）';
  const dSkillHidden = dSkillInp;
  orchExtraField(dIntentRow, '意图', intentFull);
  box.appendChild(dIntentRow);
  const payload = orchInput('textarea', 'orch-input', ''); payload.rows = 2; payload.placeholder = '任务负载（发往目标客户端的具体内容）';
  orchExtraField(box, '负载', payload);
  const dispBar = orchEl('div', 'orch-inspector-actions');
  const dispBtn = orchEl('button', 'btn btn-primary btn-sm', '发送跨端任务');
  dispBtn.type = 'button'; dispBar.appendChild(dispBtn); box.appendChild(dispBar);
  const dispOut = orchEl('div', 'orch-collab-dispatch-out text-xs'); box.appendChild(dispOut);
  dispBtn.addEventListener('click', async () => {
    const to = toSel.value.trim();
    if (!to) { toast('请选择目标客户端', 'error'); return; }
    if (!dSkillHidden.value.trim()) { toast('请填写目标技能', 'error'); return; }
    dispBtn.disabled = true;
    dispOut.textContent = '任务派发中…';
    try {
      const res = await orchFetch('/api/collab/dispatch', 'POST', {
        from: fromInp.value.trim(), to, skill: dSkillHidden.value.trim(), intent: intentFull.value.trim(),
        payload: payload.value, waitSeconds: Number(waitInp.value) || 0,
      });
      const t = res.task || {};
      const lines = ['任务 ' + (t.id || '') + ' · 状态 ' + (t.status || '') + (res.pending ? '（等待超时，仍在排队/运行）' : '')];
      if (t.result) lines.push('结果：' + t.result);
      if (t.error) lines.push('错误：' + t.error);
      dispOut.textContent = lines.join('\n');
      toast(res.pending ? '任务已排队，客户端尚未回传' : '任务状态：' + (t.status || ''), res.pending ? 'info' : 'success');
      orchRefreshCollabLists();
    } catch (e) { dispOut.textContent = '派发失败：' + e.message; toast('派发失败：' + e.message, 'error'); }
    finally { dispBtn.disabled = false; }
  });

  box.appendChild(orchEl('div', 'orch-inspector-subtitle', '最近任务'));
  const tasksEl = orchEl('div', 'orch-collab-list'); tasksEl.id = 'orch-collab-tasks';
  box.appendChild(tasksEl);
  root.appendChild(box);
}

function orchTidyLayout() {
  const c = OrchState.canvas;
  if (!c || !Array.isArray(c.nodes) || !c.nodes.length) { toast('当前画布没有节点', 'info'); return; }
  const nodes = c.nodes.slice();
  const byId = {};
  nodes.forEach(n => { byId[n.id] = n; });
  const adj = {}, indeg = {};
  nodes.forEach(n => { adj[n.id] = []; indeg[n.id] = 0; });
  (c.edges || []).forEach(e => {
    if (!byId[e.from] || !byId[e.to] || e.from === e.to) return;
    adj[e.from].push(e.to);
    indeg[e.to] = (indeg[e.to] || 0) + 1;
  });
  const level = {}, queue = [];
  nodes.forEach(n => { if (!indeg[n.id]) { level[n.id] = 0; queue.push(n.id); } });
  nodes.forEach(n => { if (level[n.id] === undefined) { level[n.id] = 1; queue.push(n.id); } });
  let guard = 0;
  while (queue.length && guard++ < 2000) {
    const id = queue.shift();
    (adj[id] || []).forEach(to => {
      const next = Math.max(level[to] || 0, (level[id] || 0) + 1);
      if (next !== level[to]) { level[to] = next; }
      indeg[to]--;
      if (indeg[to] === 0) queue.push(to);
    });
  }
  const groups = {};
  nodes.forEach(n => {
    const lv = Math.min(5, Math.max(0, level[n.id] || 0));
    (groups[lv] = groups[lv] || []).push(n);
  });
  const lvs = Object.keys(groups).map(Number).sort((a, b) => a - b);
  if (lvs.length === 1) {
    const perRow = Math.min(4, Math.ceil(Math.sqrt(nodes.length)));
    nodes.forEach((n, i) => {
      n.x = 80 + (i % perRow) * 300;
      n.y = 70 + Math.floor(i / perRow) * 130;
    });
  } else {
    lvs.forEach(lv => {
      const list = groups[lv].sort((a, b) => String(a.id).localeCompare(String(b.id)));
      const step = Math.max(96, Math.min(118, Math.floor(820 / Math.max(1, list.length))));
      const startY = Math.max(40, Math.round((900 - step * (list.length - 1) - 60) / 2));
      list.forEach((n, i) => {
        n.x = Math.min(1420, 56 + lv * 252);
        n.y = Math.max(20, Math.min(820, startY + i * step));
      });
    });
  }
  orchSetDirty(true);
  orchRenderStage();
  orchRenderInspector();
  toast('已按连线关系整理布局（记得保存画布）', 'success');
}

function orchRenderExtra() {
  const root = document.getElementById('orch-extra-root');
  if (!root) return;
  root.replaceChildren();
  orchRenderScheduleBox(root);
  orchRenderCollabBox(root);
  if (OrchState.collabEnabled) setTimeout(orchRefreshCollabLists, 0);
}

window.orchRenderExtra = orchRenderExtra;
window._orchTidyLayout = orchTidyLayout;
window.orchAfterLoad = function () {
  OrchState.collabEnabled = !!OrchState.collabEnabled;
  if (OrchState.collabEnabled) setTimeout(orchRefreshCollabLists, 0);
};
