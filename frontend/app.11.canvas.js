'use strict';
/* TarsSecureGuard UI — 关键点编排 + 画布工作流（v5.5.97）
   纯 DOM API 构建动态内容（零 innerHTML），画布节点图可拖拽、连线、保存、
   编译成关键点计划并直接交给 /api/agent/canvas/run 执行智能体。 */
const OrchState = {
  loaded: false,
  kp: null,
  cv: null,
  flows: [],
  templates: [],
  agents: [],
  tools: [],
  models: [],
  personas: [],
  keypoints: [],
  active: '',
  canvas: null,
  selectedNode: '',
  linkFrom: '',
  dirty: false,
  busy: false,
  drag: null,
  stageSvg: null,
  io: false,
  modelListEl: null,
  canvasData: {},
  modules: [], plugins: [], remoteAgents: [], scheduleStatus: {}, collabEnabled: false,
};
const ORCH_NODE_TYPES = [
  ['keypoint', '关键点'], ['model', '模型'], ['agent', '智能体'], ['tool', '工具'],
  ['module', '模块动作'], ['plugin', '插件动作'], ['collab', '跨端智能体'],
  ['condition', '条件分支'], ['review', '复核'], ['trigger', '触发器'], ['note', '备注'],
];
function orchEl(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
function orchInput(tag, cls, value) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (tag === 'input' || tag === 'textarea') e.value = value == null ? '' : String(value);
  return e;
}
function orchClone(obj) { return JSON.parse(JSON.stringify(obj)); }
async function orchFetch(path, method, body) {
  const opts = { method: method || 'GET', headers: API._headers() };
  if (body !== undefined) opts.body = JSON.stringify(body);
  const r = await fetch(API._url(path), opts);
  let data = {};
  try { data = await r.json(); } catch (e) { data = {}; }
  if (!r.ok) {
    let msg = data && data.error ? String(data.error) : ('HTTP ' + r.status);
    if (data && data.validation && data.validation.errors && data.validation.errors.length) {
      msg += '：' + data.validation.errors.join('；');
    } else if (data && data.errors && data.errors.length) {
      msg += '：' + data.errors.join('；');
    }
    const err = new Error(msg);
    err.data = data;
    err.status = r.status;
    throw err;
  }
  return data;
}
function orchSetDirty(flag) {
  OrchState.dirty = !!flag;
  const tag = document.getElementById('orch-dirty');
  if (tag) {
    tag.textContent = OrchState.dirty ? '未保存' : (OrchState.canvas ? '已保存' : '');
    tag.className = 'tag ' + (OrchState.dirty ? 'tag-red' : 'tag-green');
  }
}
function orchFindNode(id) {
  if (!OrchState.canvas) return null;
  return (OrchState.canvas.nodes || []).find(n => n.id === id) || null;
}
function orchFlowMeta(id) {
  return (OrchState.flows || []).find(f => f.id === id) || null;
}
function orchSafeModelLabel(m) { return String(m || ''); }
// ===================== 静态页面骨架 =====================
function renderOrchestration() {
  return `
  <div class="card orch-summary-card">
    <div class="card-header"><div class="card-title"><span class="dot"></span>关键点与画布</div>
      <div class="flex gap-2">
        <button class="btn btn-ghost btn-sm" id="orch-refresh-btn">刷新</button>
        <button class="btn btn-primary btn-sm" id="orch-save-kp-btn">保存关键点</button>
      </div></div>
    <div id="orch-summary" class="text-muted">正在读取关键点链路…</div>
    <div class="text-xs text-muted orch-note">安全锁定：security.inbound / tool.guard / model.execute / audit.trace 不可关闭或后移。用户显式「速度/均衡/稳定」策略优先于职业默认档。</div>
  </div>
  <div class="orch-layout">
    <section class="card orch-panel">
      <div class="card-header"><div class="card-title"><span class="dot"></span>关键点编排</div>
        <span class="text-xs text-muted">职业 × 模型库 × 网关键点</span></div>
      <div class="orch-kp-controls">
        <label class="orch-field"><span>预览职业</span><select id="orch-persona-select" class="orch-input"></select></label>
        <label class="orch-field"><span>策略预设</span><select id="orch-preset-select" class="orch-input">
          <option value="">auto（跟随职业/网关策略）</option>
          <option value="speed">speed（速度优先）</option>
          <option value="balanced">balanced（均衡）</option>
          <option value="stability">stability（稳定优先）</option>
        </select></label>
      </div>
      <div id="orch-kp-plan" class="orch-kp-summary text-sm text-muted"></div>
      <div id="orch-kp-list" class="orch-kp-list"></div>
    </section>
    <section class="card orch-panel orch-canvas-panel">
      <div class="card-header"><div class="card-title"><span class="dot"></span>画布工作流</div><div id="orch-canvas-badge"></div></div>
      <div class="orch-toolbar">
        <select id="orch-flow-select" class="orch-input"></select>
        <select id="orch-template-select" class="orch-input"></select>
        <button class="btn btn-ghost btn-sm" id="orch-new-template-btn">从模板新建</button>
        <button class="btn btn-ghost btn-sm" id="orch-activate-btn">激活</button>
        <button class="btn btn-ghost btn-sm" id="orch-validate-btn">校验</button>
        <button class="btn btn-ghost btn-sm" id="orch-tidy-btn" title="按连线关系自动分层排列节点">整理布局</button>
        <button class="btn btn-primary btn-sm" id="orch-save-canvas-btn">保存画布</button>
        <button class="btn btn-ghost btn-sm" id="orch-delete-canvas-btn">删除</button>
      </div>
      <div class="orch-toolbar orch-toolbar-second">
        <input id="orch-flow-name" class="orch-input" placeholder="画布名称" />
        <select id="orch-flow-persona" class="orch-input"></select>
        <input id="orch-flow-desc" class="orch-input orch-grow" placeholder="画布描述（可选）" />
        <span id="orch-dirty" class="tag"></span>
      </div>
      <div class="orch-palette" id="orch-palette"></div>
      <div class="orch-editor">
        <div class="orch-stage-wrap">
          <div id="canvas-stage" class="canvas-stage" tabindex="0"></div>
          <div id="orch-validation" class="orch-validation text-sm"></div>
        </div>
        <aside class="orch-inspector" id="orch-inspector"></aside>
      </div>
      <div class="orch-run-box">
        <div class="orch-toolbar">
          <input id="orch-run-goal" class="orch-input orch-grow" placeholder="交给智能体的目标，例如：检查当前网关状态并说明异常" />
          <input id="orch-run-model" class="orch-input" list="orch-model-options" placeholder="模型（空=画布/模型库自动）" />
          <button class="btn btn-ghost btn-sm" id="orch-compile-btn">试编译</button>
          <button class="btn btn-primary btn-sm" id="orch-run-btn">运行并接入智能体</button>
        </div>
        <datalist id="orch-model-options"></datalist>
        <div id="orch-run-output" class="orch-run-output text-sm"></div>
      </div>
    </section>
  </div>
  <div id="orch-extra-root" class="orch-extra-root"></div>`;
}
// ===================== 初始化与加载 =====================
async function initOrchestration() {
  if (!document.getElementById('canvas-stage')) return;
  orchBindStatic();
  await orchLoadAll();
  if (window.orchAfterLoad) window.orchAfterLoad();
}
function orchBindStatic() {
  document.getElementById('orch-refresh-btn').addEventListener('click', () => orchLoadAll(true));
  document.getElementById('orch-save-kp-btn').addEventListener('click', () => orchSaveKeypoints());
  document.getElementById('orch-persona-select').addEventListener('change', () => orchReloadPlanForPersona());
  document.getElementById('orch-new-template-btn').addEventListener('click', () => orchNewFromTemplate());
  document.getElementById('orch-flow-select').addEventListener('change', e => {
    const id = e.target.value;
    if (id) orchSelectFlow(id); else { OrchState.canvas = null; orchRenderEditor(); }
  });
  document.getElementById('orch-activate-btn').addEventListener('click', () => orchToggleActive());
  document.getElementById('orch-validate-btn').addEventListener('click', () => orchValidateCanvas());
  document.getElementById('orch-tidy-btn').addEventListener('click', () => { if (window._orchTidyLayout) window._orchTidyLayout(); });
  const stageEl = document.getElementById('canvas-stage');
  if (stageEl) stageEl.addEventListener('pointerdown', ev => {
    if (ev.target === stageEl) { OrchState.selectedNode = ''; orchRenderInspector(); orchRenderStage(); }
  });
  document.getElementById('orch-save-canvas-btn').addEventListener('click', () => orchSaveCanvas(false));
  document.getElementById('orch-delete-canvas-btn').addEventListener('click', () => orchDeleteCanvas());
  document.getElementById('orch-flow-name').addEventListener('input', e => {
    if (!OrchState.canvas) return;
    OrchState.canvas.name = e.target.value; orchSetDirty(true);
  });
  document.getElementById('orch-flow-desc').addEventListener('input', e => {
    if (!OrchState.canvas) return;
    OrchState.canvas.description = e.target.value; orchSetDirty(true);
  });
  document.getElementById('orch-flow-persona').addEventListener('change', e => {
    if (!OrchState.canvas) return;
    OrchState.canvas.persona = e.target.value; orchSetDirty(true);
  });
  document.getElementById('orch-compile-btn').addEventListener('click', () => orchCompileCanvas());
  document.getElementById('orch-run-btn').addEventListener('click', () => orchRunCanvas());
  if (!window.__orchStageBound) {
    window.addEventListener('pointermove', orchOnPointerMove);
    window.addEventListener('pointerup', orchOnPointerUp);
    window.__orchStageBound = true;
  }
  orchBuildPalette();
}
async function orchLoadAll(showToast) {
  const box = document.getElementById('orch-summary');
  if (box) box.textContent = '正在读取关键点链路与画布…';
  try {
    const [kp, cv] = await Promise.all([orchFetch('/api/admin/keypoints'), orchFetch('/api/admin/canvas')]);
    OrchState.kp = kp;
    OrchState.cv = cv;
    OrchState.flows = cv.flows || [];
    OrchState.templates = cv.templates || [];
    OrchState.agents = cv.agents || [];
    OrchState.tools = cv.tools || [];
    OrchState.models = cv.models || [];
    OrchState.personas = cv.personas || [];
    OrchState.keypoints = cv.keypoints || kp.registry || [];
    OrchState.modules = cv.modules || []; OrchState.plugins = cv.plugins || [];
    OrchState.remoteAgents = cv.remoteAgents || []; OrchState.scheduleStatus = cv.scheduleStatus || {};
    OrchState.collabEnabled = !!cv.collabEnabled;
    OrchState.active = cv.active || '';
    OrchState.loaded = true;
    orchFillSelects();
    orchRenderKeypoints();
    if (!OrchState.canvas) {
      const pick = OrchState.active || (OrchState.flows[0] && OrchState.flows[0].id) || '';
      if (pick) orchSelectFlow(pick);
      else orchRenderEditor();
    } else if (OrchState.canvas.id) {
      const fresh = orchFlowMeta(OrchState.canvas.id);
      if (fresh) { OrchState.canvas = orchClone(fresh); orchSetInputs(); }
      orchRenderEditor();
    }
    if (showToast) toast('关键点与画布已刷新', 'success');
  } catch (e) {
    if (box) box.textContent = '加载失败：' + e.message;
    toast('加载关键点失败：' + e.message, 'error');
  }
}

function orchFillSelects() {
  const personaSel = document.getElementById('orch-persona-select');
  const flowPersona = document.getElementById('orch-flow-persona');
  if (personaSel) {
    const cur = OrchState.kp && OrchState.kp.plan ? OrchState.kp.plan.persona : '';
    personaSel.replaceChildren();
    OrchState.personas.forEach(p => {
      const o = document.createElement('option');
      o.value = p.id; o.textContent = (p.icon ? p.icon + ' ' : '') + p.name + ' (' + p.id + ')';
      if (p.id === cur) o.selected = true;
      personaSel.appendChild(o);
    });
  }
  if (flowPersona) {
    flowPersona.replaceChildren();
    const auto = document.createElement('option');
    auto.value = ''; auto.textContent = '跟随当前职业';
    flowPersona.appendChild(auto);
    OrchState.personas.forEach(p => {
      const o = document.createElement('option');
      o.value = p.id; o.textContent = (p.icon ? p.icon + ' ' : '') + p.name;
      flowPersona.appendChild(o);
    });
  }
  const tplSel = document.getElementById('orch-template-select');
  if (tplSel) {
    tplSel.replaceChildren();
    OrchState.templates.forEach(t => {
      const o = document.createElement('option');
      o.value = t.id; o.textContent = t.name + ' (' + t.persona + ')';
      tplSel.appendChild(o);
    });
  }
  const list = document.getElementById('orch-model-options');
  if (list) {
    list.replaceChildren();
    OrchState.models.forEach(m => {
      const o = document.createElement('option');
      o.value = m;
      list.appendChild(o);
    });
  }
}

// ===================== 关键点 UI =====================
async function orchReloadPlanForPersona() {
  const persona = document.getElementById('orch-persona-select').value;
  try {
    const q = persona ? ('?persona=' + encodeURIComponent(persona)) : '';
    const kp = await orchFetch('/api/admin/keypoints' + q);
    OrchState.kp = kp;
    // 保留本地未保存编辑？切换预览职业时以服务器配置为准重建，避免把其他人的配置误存。
    orchRenderKeypoints();
  } catch (e) { toast('读取职业计划失败：' + e.message, 'error'); }
}

function orchKpDef(id) {
  return (OrchState.keypoints || []).find(d => d.id === id) || {};
}

function orchRenderKeypoints() {
  const kp = OrchState.kp;
  if (!kp || !kp.plan) return;
  const plan = kp.plan || {};
  const cfg = kp.config || {};
  const summary = document.getElementById('orch-summary');
  if (summary) {
    summary.replaceChildren();
    const chips = [
      ['职业', (plan.personaName || plan.persona || '通用') + ' / ' + (plan.persona || '')],
      ['模式', (plan.mode || 'balanced') + '（' + (plan.modeSource || 'default') + '）'],
      ['主力模型', plan.primaryModel || '自动路由'],
      ['复核模型', plan.reviewerModel || '未配置'],
      ['模型组合', plan.comboId || '—'],
      ['启用关键点', String((plan.active || []).length) + ' / ' + String((plan.steps || []).length)],
    ];
    chips.forEach(([k, v]) => {
      const c = orchEl('span', 'tag tag-blue', k + '：' + v);
      c.style.marginRight = '6px'; c.style.marginBottom = '4px'; c.style.display = 'inline-block';
      summary.appendChild(c);
    });
    if (!kp.moduleEnabled) {
      const warn = orchEl('div', 'text-sm', '模块 Keypoint & Canvas 当前关闭：运行时不会应用关键点/画布。可在「功能开关」重新启用。');
      warn.style.color = 'var(--c-danger, #c0392b)'; warn.style.marginTop = '6px';
      summary.appendChild(warn);
    }
    if (plan.warnings && plan.warnings.length) {
      const w = orchEl('div', 'text-xs text-muted', '提示：' + plan.warnings.slice(0, 4).join('；'));
      w.style.marginTop = '6px'; summary.appendChild(w);
    }
    if ((plan.policy || {}).Derivation) {
      const p = orchEl('div', 'text-xs text-muted', '策略推导：' + plan.policy.Derivation + ' · 超时 ' + plan.policy.TimeoutMs + 'ms · 重试 ' + plan.policy.MaxRetries + ' · 缓存 ' + plan.policy.CacheMode);
      p.style.marginTop = '4px'; summary.appendChild(p);
    }
  }
  const presetSel = document.getElementById('orch-preset-select');
  if (presetSel) presetSel.value = cfg.preset || '';
  const list = document.getElementById('orch-kp-list');
  if (!list) return;
  list.replaceChildren();
  (plan.steps || []).forEach((st, idx) => {
    const def = orchKpDef(st.id);
    const row = orchEl('div', 'orch-kp-row' + (st.enabled ? '' : ' is-off') + (st.locked ? ' is-locked' : ''));
    row.dataset.kpId = st.id;
    row.dataset.phase = st.phase || '';
    row.dataset.phaseRank = String(orchPhaseRank(st.phase));
    const cb = document.createElement('input');
    cb.type = 'checkbox'; cb.checked = !!st.enabled; cb.disabled = !!st.locked;
    cb.title = st.locked ? '安全锁定关键点，不可关闭' : '启用/关闭该关键点';
    cb.addEventListener('change', () => { row.classList.toggle('is-off', !cb.checked); orchSetDirty(true); });
    const ord = orchEl('span', 'orch-kp-order', String(idx + 1));
    const info = orchEl('div', 'orch-kp-info');
    const title = orchEl('div', 'orch-kp-title');
    title.appendChild(orchEl('b', '', st.name || st.id));
    title.appendChild(orchEl('span', 'tag tag-blue', st.phaseLabel || st.phase || ''));
    if (st.locked) title.appendChild(orchEl('span', 'tag tag-green', '安全锁定'));
    if (st.source === 'canvas') title.appendChild(orchEl('span', 'tag tag-blue', '画布'));
    if (st.source === 'user') title.appendChild(orchEl('span', 'tag', '用户配置'));
    info.appendChild(title);
    info.appendChild(orchEl('div', 'text-xs text-muted', st.description || ''));
    if (st.reason) info.appendChild(orchEl('div', 'text-xs', '状态：' + st.reason));
    const ctl = orchEl('div', 'orch-kp-ctl');
    if (def.supportsModel) {
      const mi = orchInput('input', 'orch-input orch-model-mini', st.model || '');
      mi.placeholder = '模型（空=跟随组合/覆盖）';
      mi.title = '该关键点使用的模型（provider/model）';
      mi.dataset.kpModel = st.id;
      mi.addEventListener('change', () => orchSetDirty(true));
      ctl.appendChild(mi);
    }
    if (st.id === 'policy.tune') {
      const sel = orchInput('select', 'orch-input');
      [['', '策略跟随模式'], ['speed', '速度优先'], ['balanced', '均衡'], ['stability', '稳定优先']].forEach(([v, label]) => {
        const o = document.createElement('option'); o.value = v; o.textContent = label;
        if ((st.strategy || '') === v) o.selected = true;
        sel.appendChild(o);
      });
      sel.dataset.kpStrategy = st.id;
      sel.addEventListener('change', () => orchSetDirty(true));
      ctl.appendChild(sel);
    }
    const up = orchEl('button', 'orch-icon-btn', '↑');
    up.type = 'button'; up.title = '在同一阶段上移'; up.disabled = !!st.locked || idx === 0;
    up.addEventListener('click', () => orchMoveKpRow(row, -1));
    const down = orchEl('button', 'orch-icon-btn', '↓');
    down.type = 'button'; down.title = '在同一阶段下移'; down.disabled = !!st.locked || idx === (plan.steps || []).length - 1;
    down.addEventListener('click', () => orchMoveKpRow(row, 1));
    ctl.appendChild(up); ctl.appendChild(down);
    row.appendChild(cb); row.appendChild(ord); row.appendChild(info); row.appendChild(ctl);
    list.appendChild(row);
  });
  orchSetDirty(OrchState.dirty);
}

function orchPhaseRank(phase) {
  const map = { security: 10, context: 20, routing: 30, orchestration: 40, execution: 50, verify: 60, audit: 70 };
  return map[phase] || 50;
}

function orchRenumberKpRows() {
  const list = document.getElementById('orch-kp-list');
  if (!list) return;
  Array.from(list.children).forEach((row, i) => {
    const o = row.querySelector('.orch-kp-order');
    if (o) o.textContent = String(i + 1);
  });
}

function orchMoveKpRow(row, dir) {
  const sib = dir < 0 ? row.previousElementSibling : row.nextElementSibling;
  if (!sib) return;
  if (row.dataset.phaseRank !== sib.dataset.phaseRank) {
    toast('只能在同一个阶段内调整顺序（安全阶段固定最前）', 'error');
    return;
  }
  if (row.classList.contains('is-locked') || sib.classList.contains('is-locked')) {
    toast('安全锁定关键点不可移动', 'error');
    return;
  }
  const parent = row.parentNode;
  if (dir < 0) parent.insertBefore(row, sib);
  else parent.insertBefore(sib, row);
  orchRenumberKpRows();
  orchSetDirty(true);
}

async function orchSaveKeypoints() {
  const list = document.getElementById('orch-kp-list');
  if (!list) return;
  const cfg = (OrchState.kp && OrchState.kp.config) || {};
  const overrides = {};
  if (cfg.overrides) {
    Object.keys(cfg.overrides).forEach(id => {
      overrides[id] = { model: '', strategy: '' };
      const old = cfg.overrides[id] || {};
      if (old.model) overrides[id].model = old.model;
      if (old.strategy) overrides[id].strategy = old.strategy;
      if (old.options) overrides[id].options = old.options;
    });
  }
  const order = [];
  const disabled = [];
  Array.from(list.children).forEach(row => {
    const id = row.dataset.kpId;
    const locked = row.classList.contains('is-locked');
    order.push(id);
    const cb = row.querySelector('input[type=checkbox]');
    if (cb && !cb.checked && !locked) disabled.push(id);
    const modelEl = row.querySelector('[data-kp-model]');
    const stratEl = row.querySelector('[data-kp-strategy]');
    let changed = false;
    if (modelEl || stratEl) {
      const ov = overrides[id] || { model: '', strategy: '' };
      if (modelEl) { ov.model = (modelEl.value || '').trim(); changed = true; }
      if (stratEl) { ov.strategy = (stratEl.value || '').trim(); changed = true; }
      if (changed) {
        if (ov.model) overrides[id] = Object.assign(overrides[id] || {}, { model: ov.model });
        else if (overrides[id]) delete overrides[id].model;
        if (ov.strategy) overrides[id] = Object.assign(overrides[id] || {}, { strategy: ov.strategy });
        else if (overrides[id]) delete overrides[id].strategy;
        if (overrides[id] && !overrides[id].model && !overrides[id].strategy && !overrides[id].options) delete overrides[id];
      }
    }
  });
  const payload = {
    preset: document.getElementById('orch-preset-select').value || '',
    order: order,
    disabled: disabled,
    overrides: overrides,
    activeCanvas: OrchState.active || '',
  };
  try {
    const res = await orchFetch('/api/admin/keypoints', 'POST', payload);
    OrchState.kp = await orchFetch('/api/admin/keypoints' + (document.getElementById('orch-persona-select').value ? '?persona=' + encodeURIComponent(document.getElementById('orch-persona-select').value) : ''));
    OrchState.kp.config = res.config || OrchState.kp.config;
    orchRenderKeypoints();
    orchSetDirty(false);
    toast('关键点编排已保存', 'success');
    if (OrchState.canvas) orchCompileCanvas(true);
  } catch (e) {
    toast('保存关键点失败：' + e.message, 'error');
    orchShowValidation('关键点保存失败：' + e.message, true);
  }
}

// ===================== 画布 UI =====================
function orchSelectFlow(id) {
  const f = orchFlowMeta(id);
  if (!f) return;
  OrchState.canvas = orchClone(f);
  OrchState.selectedNode = '';
  OrchState.linkFrom = '';
  OrchState.dirty = false;
  orchSetInputs();
  orchRenderEditor();
}

function orchSetInputs() {
  const c = OrchState.canvas;
  const nameEl = document.getElementById('orch-flow-name');
  const descEl = document.getElementById('orch-flow-desc');
  const personaEl = document.getElementById('orch-flow-persona');
  if (!c) {
    if (nameEl) nameEl.value = '';
    if (descEl) descEl.value = '';
    return;
  }
  if (nameEl) nameEl.value = c.name || '';
  if (descEl) descEl.value = c.description || '';
  if (personaEl) personaEl.value = c.persona || '';
}

function orchRenderFlowSelect() {
  const sel = document.getElementById('orch-flow-select');
  if (!sel) return;
  sel.replaceChildren();
  const none = document.createElement('option');
  none.value = ''; none.textContent = OrchState.flows.length ? '（选择已保存画布）' : '（暂无已保存画布）';
  sel.appendChild(none);
  OrchState.flows.forEach(f => {
    const o = document.createElement('option');
    o.value = f.id;
    o.textContent = f.name + (f.id === OrchState.active ? ' ★ 生效中' : '') + ' · v' + (f.version || 1);
    if (OrchState.canvas && OrchState.canvas.id === f.id) o.selected = true;
    sel.appendChild(o);
  });
  if (OrchState.canvas && !OrchState.canvas.id) sel.value = '';
}

function orchRenderActiveBadge() {
  const box = document.getElementById('orch-canvas-badge');
  const btn = document.getElementById('orch-activate-btn');
  if (!box) return;
  box.replaceChildren();
  const isActive = !!(OrchState.canvas && OrchState.canvas.id && OrchState.active === OrchState.canvas.id);
  box.appendChild(orchEl('span', 'tag ' + (isActive ? 'tag-green' : 'tag-blue'), isActive ? '当前生效中' : (OrchState.active ? '已激活其他画布' : '未激活')));
  if (btn) btn.textContent = isActive ? '停用' : '激活';
}

function orchBuildPalette() {
  const box = document.getElementById('orch-palette');
  if (!box) return;
  box.replaceChildren();
  box.appendChild(orchEl('span', 'text-xs text-muted', '添加节点：'));
  ORCH_NODE_TYPES.forEach(([type, label]) => {
    const b = orchEl('button', 'btn btn-ghost btn-sm', '+ ' + label);
    b.type = 'button';
    b.addEventListener('click', () => orchAddNode(type));
    box.appendChild(b);
  });
  const tip = orchEl('span', 'text-xs text-muted', '拖拽节点移动 · 选中后在右侧编辑 · 连线时先选中源节点点「从此连线」再点目标节点');
  box.appendChild(tip);
}

function orchAddNode(type) {
  if (!OrchState.canvas) {
    // 没有画布时用空白模板起步
    OrchState.canvas = { id: '', name: '未命名画布', description: '', persona: '', nodes: [], edges: [], version: 0 };
    OrchState.dirty = true;
  }
  const c = OrchState.canvas;
  c.nodes = c.nodes || []; c.edges = c.edges || [];
  let seq = c.nodes.length + 1;
  let id = 'n-' + type.slice(0, 3) + '-' + seq;
  while (c.nodes.some(n => n.id === id)) { seq += 1; id = 'n-' + type.slice(0, 3) + '-' + seq; }
  const n = { id: id, type: type, label: '', x: 50 + (c.nodes.length % 6) * 170, y: 50 + Math.floor(c.nodes.length / 6) * 95, config: {} };
  if (type === 'trigger') n.label = '开始';
  if (type === 'keypoint') n.keypoint = 'persona.profile';
  if (type === 'agent') n.agentId = 'default';
  if (type === 'tool') n.tool = (OrchState.tools && OrchState.tools[0]) || 'tars_status';
  if (type === 'module') { const m = (OrchState.modules || []).find(x => x.enabled) || (OrchState.modules || [])[0]; n.module = m ? m.module : 'builtinTools'; n.action = m ? m.action : 'status'; }
  if (type === 'plugin') { const p = (OrchState.plugins || []).find(x => x.invokeReady) || (OrchState.plugins || [])[0]; n.plugin = p ? p.id : ''; n.action = p && p.actions && p.actions[0] || ''; }
  if (type === 'collab') { const r = (OrchState.remoteAgents || [])[0]; n.remoteAgent = r ? r.agent : ''; n.skill = r && r.skills && r.skills[0] || 'agent.run'; n.config = { waitSeconds: '60' }; }
  if (type === 'condition') n.config = { when: 'always' };
  if (type === 'note') n.label = '说明';
  c.nodes.push(n);
  OrchState.selectedNode = id;
  orchSetInputs();
  orchSetDirty(true);
  orchRenderEditor();
}

function orchNewFromTemplate() {
  const sel = document.getElementById('orch-template-select');
  const tplId = sel ? sel.value : '';
  const tpl = (OrchState.templates || []).find(t => t.id === tplId) || (OrchState.templates || [])[0];
  if (!tpl) { toast('没有可用模板', 'error'); return; }
  const f = orchClone(tpl);
  f.id = '';
  f.name = '副本 · ' + tpl.name;
  f.version = 0;
  (f.nodes || []).forEach(n => {
    if (typeof n.x !== 'number') n.x = 40;
    if (typeof n.y !== 'number') n.y = 40;
  });
  OrchState.canvas = f;
  OrchState.selectedNode = '';
  OrchState.linkFrom = '';
  OrchState.dirty = true;
  orchSetInputs();
  orchRenderEditor();
  toast('已从模板创建草稿，保存后会生成为新画布', 'info');
}

function orchRenderEditor() {
  orchRenderFlowSelect();
  orchRenderActiveBadge();
  orchSetDirty(OrchState.dirty);
  orchRenderStage();
  orchRenderInspector();
  if (window.orchRenderExtra) window.orchRenderExtra();
}

function orchNodeSubtitle(n) {
  if (n.type === 'keypoint') {
    const def = orchKpDef(n.keypoint);
    return (def.name || n.keypoint || '选择关键点');
  }
  if (n.type === 'model') return n.model ? n.model : '自动选择模型';
  if (n.type === 'agent') return '智能体：' + (n.agentId || '默认');
  if (n.type === 'tool') return '工具：' + (n.tool || '未选择');
  if (n.type === 'module') return '模块：' + (n.module || '未选') + '.' + (n.action || '');
  if (n.type === 'plugin') return '插件：' + (n.plugin || '未选') + '.' + (n.action || '');
  if (n.type === 'collab') return '跨端：' + (n.remoteAgent || '未选') + ' / ' + (n.skill || '');
  if (n.type === 'condition') return '当 ' + ((n.config || {}).when || 'always');
  if (n.type === 'review') return n.model ? '复核：' + n.model : '自动复核';
  if (n.type === 'note') return '备注';
  return n.type || '';
}

function orchRenderStage() {
  const stage = document.getElementById('canvas-stage');
  if (!stage) return;
  stage.replaceChildren();
  const c = OrchState.canvas;
  if (!c) {
    const empty = orchEl('div', 'orch-empty', '请选择已保存画布，或在右上角「从模板新建」创建一张。画布可拖拽节点、连接分支，并直接编译运行智能体。');
    stage.appendChild(empty);
    return;
  }
  c.nodes = c.nodes || []; c.edges = c.edges || [];
  c.nodes.forEach((n, i) => {
    if (typeof n.x !== 'number' || !isFinite(n.x)) n.x = 40 + (i % 5) * 180;
    if (typeof n.y !== 'number' || !isFinite(n.y)) n.y = 40 + Math.floor(i / 5) * 100;
  });
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('class', 'canvas-edge-layer');
  svg.setAttribute('width', '1600');
  svg.setAttribute('height', '900');
  svg.setAttribute('viewBox', '0 0 1600 900');
  stage.appendChild(svg);
  OrchState.stageSvg = svg;

  c.nodes.forEach(n => {
    const el = orchEl('div', 'canvas-node canvas-type-' + n.type + (OrchState.selectedNode === n.id ? ' selected' : '') + (OrchState.linkFrom === n.id ? ' linking' : ''));
    el.dataset.nodeId = n.id;
    el.style.left = n.x + 'px';
    el.style.top = n.y + 'px';
    const typeLabel = (ORCH_NODE_TYPES.find(t => t[0] === n.type) || [n.type, n.type])[1];
    const head = orchEl('div', 'canvas-node-head');
    head.appendChild(orchEl('span', 'canvas-node-type', typeLabel));
    if (n.type === 'keypoint' && orchKpDef(n.keypoint).locked) head.appendChild(orchEl('span', 'canvas-lock', '锁'));
    head.appendChild(orchEl('span', 'canvas-node-id', n.id));
    el.appendChild(head);
    el.appendChild(orchEl('div', 'canvas-node-label', n.label || n.id));
    el.appendChild(orchEl('div', 'canvas-node-sub', orchNodeSubtitle(n)));
    el.addEventListener('pointerdown', ev => orchOnNodePointerDown(ev, n));
    el.addEventListener('click', ev => orchOnNodeClick(ev, n));
    stage.appendChild(el);
  });
  orchDrawEdges();
}

function orchNodeCenter(n) { return { x: n.x + 80, y: n.y + 30 }; }

function orchDrawEdges() {
  const svg = OrchState.stageSvg;
  const c = OrchState.canvas;
  if (!svg || !c) return;
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  const defs = document.createElementNS('http://www.w3.org/2000/svg', 'defs');
  const marker = document.createElementNS('http://www.w3.org/2000/svg', 'marker');
  marker.setAttribute('id', 'orch-arrow');
  marker.setAttribute('viewBox', '0 0 10 10');
  marker.setAttribute('refX', '9'); marker.setAttribute('refY', '5');
  marker.setAttribute('markerWidth', '7'); marker.setAttribute('markerHeight', '7');
  marker.setAttribute('orient', 'auto-start-reverse');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', 'M 0 0 L 10 5 L 0 10 z');
  path.setAttribute('fill', 'var(--c-accent, #5b6cf9)');
  marker.appendChild(path); defs.appendChild(marker); svg.appendChild(defs);
  const byId = {};
  (c.nodes || []).forEach(n => { byId[n.id] = n; });
  (c.edges || []).forEach((e, idx) => {
    const a = byId[e.from], b = byId[e.to];
    if (!a || !b) return;
    const p1 = orchNodeCenter(a), p2 = orchNodeCenter(b);
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', p1.x); line.setAttribute('y1', p1.y);
    line.setAttribute('x2', p2.x); line.setAttribute('y2', p2.y);
    line.setAttribute('class', 'canvas-edge');
    line.setAttribute('marker-end', 'url(#orch-arrow)');
    svg.appendChild(line);
    if (e.label) {
      const txt = document.createElementNS('http://www.w3.org/2000/svg', 'text');
      txt.setAttribute('x', (p1.x + p2.x) / 2); txt.setAttribute('y', (p1.y + p2.y) / 2 - 6);
      txt.setAttribute('class', 'canvas-edge-label');
      txt.textContent = e.label;
      svg.appendChild(txt);
    }
    void idx;
  });
}

function orchOnNodePointerDown(ev, n) {
  if (ev.button !== undefined && ev.button !== 0) return;
  const stage = document.getElementById('canvas-stage');
  if (!stage) return;
  const rect = stage.getBoundingClientRect();
  const nodeEl = ev.currentTarget;
  const nodeRect = nodeEl.getBoundingClientRect();
  OrchState.drag = {
    id: n.id,
    startX: ev.clientX, startY: ev.clientY,
    ox: ev.clientX - nodeRect.left, oy: ev.clientY - nodeRect.top,
    moved: false,
  };
  void rect;
  ev.preventDefault();
}

function orchOnPointerMove(ev) {
  const d = OrchState.drag;
  if (!d) return;
  if (Math.abs(ev.clientX - d.startX) + Math.abs(ev.clientY - d.startY) > 4) d.moved = true;
  if (!d.moved) return;
  const stage = document.getElementById('canvas-stage');
  const n = orchFindNode(d.id);
  if (!stage || !n) return;
  const rect = stage.getBoundingClientRect();
  let x = Math.round((ev.clientX - rect.left - d.ox) / 10) * 10;
  let y = Math.round((ev.clientY - rect.top - d.oy) / 10) * 10;
  x = Math.max(0, Math.min(1420, x));
  y = Math.max(0, Math.min(820, y));
  n.x = x; n.y = y;
  const el = stage.querySelector('[data-node-id="' + n.id + '"]');
  if (el) { el.style.left = x + 'px'; el.style.top = y + 'px'; }
  orchDrawEdges();
}

function orchOnPointerUp() {
  const d = OrchState.drag;
  if (!d) return;
  OrchState.drag = null;
  if (d.moved) {
    OrchState.dirty = true;
    orchSetDirty(true);
    // 拖拽结束不触发 click 选中
    OrchState.suppressClick = true;
    setTimeout(() => { OrchState.suppressClick = false; }, 0);
  }
}

function orchOnNodeClick(ev, n) {
  if (OrchState.suppressClick) return;
  if (ev && ev.stopPropagation) ev.stopPropagation();
  if (OrchState.linkFrom && OrchState.linkFrom !== n.id) {
    orchAddEdge(OrchState.linkFrom, n.id);
    OrchState.linkFrom = '';
    orchRenderStage();
    orchRenderInspector();
    return;
  }
  if (OrchState.linkFrom === n.id) {
    OrchState.linkFrom = '';
    orchRenderStage();
    orchRenderInspector();
    return;
  }
  OrchState.selectedNode = n.id;
  orchRenderStage();
  orchRenderInspector();
}

function orchAddEdge(fromId, toId) {
  const c = OrchState.canvas;
  if (!c) return;
  c.edges = c.edges || [];
  const from = orchFindNode(fromId), to = orchFindNode(toId);
  if (!from || !to || fromId === toId) { toast('不能连向自身或空节点', 'error'); return; }
  let label = '';
  if (from.type === 'condition') {
    const labels = c.edges.filter(e => e.from === fromId).map(e => (e.label || '').toLowerCase());
    if (!labels.includes('true')) label = 'true';
    else if (!labels.includes('false')) label = 'false';
    else { toast('条件节点最多两条分支（true / false）', 'error'); return; }
  } else {
    // 非条件节点只保留一条出边，新连线替换旧出边
    c.edges = c.edges.filter(e => e.from !== fromId);
  }
  if (c.edges.some(e => e.from === fromId && e.to === toId && (e.label || '') === label)) {
    toast('这条连线已存在', 'info'); return;
  }
  c.edges.push({ from: fromId, to: toId, label: label });
  orchSetDirty(true);
}

