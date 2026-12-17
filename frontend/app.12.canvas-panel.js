'use strict';
/* TarsSecureGuard UI — 关键点画布：属性检查器、校验保存、试编译与接入智能体运行（v5.5.97） */

function orchRenderInspector() {
  const box = document.getElementById('orch-inspector');
  if (!box) return;
  box.replaceChildren();
  const c = OrchState.canvas;
  if (!c) {
    box.appendChild(orchEl('div', 'text-sm text-muted', '未选择画布。'));
    return;
  }
  const n = orchFindNode(OrchState.selectedNode);
  if (!n) {
    box.appendChild(orchEl('div', 'orch-inspector-title', '节点属性'));
    box.appendChild(orchEl('p', 'text-sm text-muted', '点击画布节点后可编辑属性、模型、工具或条件；先选中节点后点「从此连线」再点目标节点即可连线。'));
    orchRenderEdgeList(box);
    return;
  }
  box.appendChild(orchEl('div', 'orch-inspector-title', '编辑节点 · ' + n.id));
  const typeLine = orchEl('div', 'text-xs text-muted', '类型：' + ((ORCH_NODE_TYPES.find(t => t[0] === n.type) || [n.type, n.type])[1]) + ' · 坐标 ' + Math.round(n.x) + ',' + Math.round(n.y));
  box.appendChild(typeLine);

  const addField = (label, el) => {
    const wrap = orchEl('label', 'orch-field');
    wrap.appendChild(orchEl('span', '', label));
    wrap.appendChild(el);
    box.appendChild(wrap);
    return el;
  };

  const labelInput = orchInput('input', 'orch-input', n.label || '');
  addField('显示名称', labelInput).addEventListener('input', e => {
    n.label = e.target.value; orchSetDirty(true); orchRefreshNodeLabel(n);
  });

  if (n.type === 'keypoint') {
    const sel = orchInput('select', 'orch-input');
    OrchState.keypoints.forEach(k => {
      const o = document.createElement('option');
      o.value = k.id; o.textContent = k.name + ' (' + k.id + ')' + (k.locked ? ' 🔒' : '');
      if (k.id === n.keypoint) o.selected = true;
      sel.appendChild(o);
    });
    addField('绑定关键点', sel).addEventListener('change', e => {
      n.keypoint = e.target.value; orchSetDirty(true); orchRefreshNodeLabel(n); orchRenderStage();
    });
    const mi = orchInput('input', 'orch-input', n.model || '');
    mi.placeholder = '模型覆盖（可选）';
    addField('模型覆盖', mi).addEventListener('input', e => { n.model = e.target.value.trim(); orchSetDirty(true); });
    const en = orchInput('select', 'orch-input');
    [['', '默认（启用）'], ['true', '启用'], ['false', '停用（安全锁定无效）']].forEach(([v, lab]) => {
      const o = document.createElement('option'); o.value = v; o.textContent = lab;
      if (((n.config || {}).enabled || '') === v) o.selected = true;
      en.appendChild(o);
    });
    addField('节点开关', en).addEventListener('change', e => {
      n.config = n.config || {};
      if (e.target.value) n.config.enabled = e.target.value; else delete n.config.enabled;
      orchSetDirty(true); orchRenderStage();
    });
    if (n.keypoint === 'policy.tune') {
      const st = orchInput('select', 'orch-input');
      [['', '跟随默认'], ['speed', 'speed 速度优先'], ['balanced', 'balanced 均衡'], ['stability', 'stability 稳定优先']].forEach(([v, lab]) => {
        const o = document.createElement('option'); o.value = v; o.textContent = lab;
        if (((n.config || {}).strategy || '') === v) o.selected = true;
        st.appendChild(o);
      });
      addField('策略模式', st).addEventListener('change', e => {
        n.config = n.config || {};
        if (e.target.value) n.config.strategy = e.target.value; else delete n.config.strategy;
        orchSetDirty(true);
      });
    }
  } else if (n.type === 'model') {
    const mi = orchInput('input', 'orch-input', n.model || '');
    mi.setAttribute('list', 'orch-model-options');
    mi.placeholder = '留空=自动选择职业/模型库';
    addField('模型（provider/model）', mi).addEventListener('input', e => {
      n.model = e.target.value.trim(); orchSetDirty(true); orchRefreshNodeLabel(n);
    });
  } else if (n.type === 'agent') {
    const sel = orchInput('select', 'orch-input');
    const optAuto = document.createElement('option'); optAuto.value = ''; optAuto.textContent = '按职业默认'; sel.appendChild(optAuto);
    OrchState.agents.forEach(a => {
      const o = document.createElement('option');
      o.value = a.id; o.textContent = a.name + ' (' + a.id + ')' + (a.builtIn ? '' : ' 自定义');
      if (a.id === n.agentId) o.selected = true;
      sel.appendChild(o);
    });
    addField('智能体角色', sel).addEventListener('change', e => {
      n.agentId = e.target.value; orchSetDirty(true); orchRefreshNodeLabel(n);
    });
    const mt = orchInput('input', 'orch-input', (n.config || {}).maxTurns || '');
    mt.type = 'number'; mt.min = '1'; mt.max = '16'; mt.placeholder = '巡次上限（空=职业默认）';
    addField('最大轮次', mt).addEventListener('change', e => {
      n.config = n.config || {};
      if (e.target.value) n.config.maxTurns = e.target.value; else delete n.config.maxTurns;
      orchSetDirty(true);
    });
    const mc = orchInput('input', 'orch-input', (n.config || {}).maxToolCalls || '');
    mc.type = 'number'; mc.min = '1'; mc.max = '32'; mc.placeholder = '工具调用上限（空=职业默认）';
    addField('最大工具调用', mc).addEventListener('change', e => {
      n.config = n.config || {};
      if (e.target.value) n.config.maxToolCalls = e.target.value; else delete n.config.maxToolCalls;
      orchSetDirty(true);
    });
  } else if (n.type === 'tool') {
    const sel = orchInput('select', 'orch-input');
    (OrchState.tools || []).forEach(t => {
      const o = document.createElement('option');
      o.value = t; o.textContent = t;
      if (t === n.tool) o.selected = true;
      sel.appendChild(o);
    });
    if (n.tool && !(OrchState.tools || []).includes(n.tool)) {
      const o = document.createElement('option'); o.value = n.tool; o.textContent = n.tool + '（未知）'; o.selected = true; sel.appendChild(o);
    }
    addField('工具（白名单内）', sel).addEventListener('change', e => {
      n.tool = e.target.value; orchSetDirty(true); orchRefreshNodeLabel(n);
    });
  } else if (n.type === 'condition') {
    const wi = orchInput('input', 'orch-input', (n.config || {}).when || 'always');
    wi.placeholder = 'always / len>=120 / contains:关键词 / persona:developer';
    addField('条件表达式', wi).addEventListener('input', e => {
      n.config = n.config || {}; n.config.when = e.target.value.trim();
      orchSetDirty(true); orchRefreshNodeLabel(n);
    });
    const hint = orchEl('div', 'text-xs text-muted', '条件节点必须有两条出边，标签分别为 true 与 false（保存/校验时检查）。输入为空视为 always。');
    box.appendChild(hint);
  } else if (n.type === 'review') {
    const mi = orchInput('input', 'orch-input', n.model || '');
    mi.setAttribute('list', 'orch-model-options'); mi.placeholder = '复核模型（空=模型库复核模型）';
    addField('复核模型', mi).addEventListener('input', e => {
      n.model = e.target.value.trim(); orchSetDirty(true); orchRefreshNodeLabel(n);
    });
    const en = orchInput('select', 'orch-input');
    [['', '启用'], ['false', '停用此复核节点']].forEach(([v, lab]) => {
      const o = document.createElement('option'); o.value = v; o.textContent = lab;
      if (((n.config || {}).enabled || '') === v) o.selected = true;
      en.appendChild(o);
    });
    addField('节点开关', en).addEventListener('change', e => {
      n.config = n.config || {};
      if (e.target.value) n.config.enabled = e.target.value; else delete n.config.enabled;
      orchSetDirty(true);
    });
    const ta = orchInput('textarea', 'orch-input', (n.config || {}).prompt || '');
    ta.rows = 3; ta.placeholder = '复核系统提示词（可选，留空用默认）';
    addField('复核提示词', ta).addEventListener('input', e => {
      n.config = n.config || {};
      if (e.target.value.trim()) n.config.prompt = e.target.value; else delete n.config.prompt;
      orchSetDirty(true);
    });
  } else if (n.type === 'note') {
    const ta = orchInput('textarea', 'orch-input', n.label || '');
    ta.rows = 2; ta.placeholder = '备注内容（不参与执行，只做说明）';
    addField('备注内容', ta).addEventListener('input', e => {
      n.label = e.target.value; orchSetDirty(true); orchRefreshNodeLabel(n);
    });
  }

  const actions = orchEl('div', 'orch-inspector-actions');
  const linkBtn = orchEl('button', 'btn btn-ghost btn-sm', OrchState.linkFrom === n.id ? '取消连线' : '从此连线');
  linkBtn.type = 'button';
  linkBtn.addEventListener('click', () => {
    OrchState.linkFrom = OrchState.linkFrom === n.id ? '' : n.id;
    orchRenderStage(); orchRenderInspector();
    if (OrchState.linkFrom) toast('连线模式：再点击目标节点', 'info');
  });
  const delBtn = orchEl('button', 'btn btn-ghost btn-sm', '删除节点');
  delBtn.type = 'button';
  delBtn.addEventListener('click', () => orchDeleteNode(n.id));
  actions.appendChild(linkBtn); actions.appendChild(delBtn);
  box.appendChild(actions);
  orchRenderEdgeList(box);
}

function orchRefreshNodeLabel(n) {
  const stage = document.getElementById('canvas-stage');
  if (!stage) return;
  const el = stage.querySelector('[data-node-id="' + n.id + '"]');
  if (!el) return;
  const label = el.querySelector('.canvas-node-label');
  const sub = el.querySelector('.canvas-node-sub');
  if (label) label.textContent = n.label || n.id;
  if (sub) sub.textContent = orchNodeSubtitle(n);
}

function orchDeleteNode(id) {
  const c = OrchState.canvas;
  if (!c) return;
  c.nodes = (c.nodes || []).filter(n => n.id !== id);
  c.edges = (c.edges || []).filter(e => e.from !== id && e.to !== id);
  if (OrchState.selectedNode === id) OrchState.selectedNode = '';
  if (OrchState.linkFrom === id) OrchState.linkFrom = '';
  orchSetDirty(true);
  orchRenderStage(); orchRenderInspector();
}

function orchRenderEdgeList(box) {
  const c = OrchState.canvas;
  if (!c) return;
  const edges = c.edges || [];
  box.appendChild(orchEl('div', 'orch-inspector-subtitle', '连线（' + edges.length + '）'));
  if (!edges.length) {
    box.appendChild(orchEl('div', 'text-xs text-muted', '还没有连线。'));
    return;
  }
  edges.forEach((e, idx) => {
    const row = orchEl('div', 'orch-edge-row');
    row.appendChild(orchEl('span', 'text-xs', e.from + ' → ' + e.to + (e.label ? ' [' + e.label + ']' : '')));
    const b = orchEl('button', 'orch-icon-btn', '×');
    b.type = 'button'; b.title = '删除连线';
    b.addEventListener('click', () => {
      c.edges.splice(idx, 1); orchSetDirty(true); orchRenderStage(); orchRenderInspector();
    });
    row.appendChild(b);
    box.appendChild(row);
  });
}

// ===================== 校验 / 保存 / 激活 / 运行 =====================
function orchShowValidation(textOrErrors, isError) {
  const box = document.getElementById('orch-validation');
  if (!box) return;
  box.replaceChildren();
  box.className = 'orch-validation text-sm ' + (isError ? 'is-error' : '');
  if (Array.isArray(textOrErrors)) {
    if (!textOrErrors.length) {
      box.textContent = '校验通过';
      box.className = 'orch-validation text-sm is-ok';
      return;
    }
    textOrErrors.forEach(msg => box.appendChild(orchEl('div', '', '• ' + msg)));
  } else {
    box.textContent = textOrErrors || '';
  }
}

function orchFlowPayload() {
  const c = OrchState.canvas;
  return {
    id: c.id || '',
    name: (c.name || '').trim(),
    description: c.description || '',
    persona: c.persona || '',
    nodes: (c.nodes || []).map(n => ({
      id: n.id, type: n.type, label: n.label || '',
      keypoint: n.keypoint || '', model: n.model || '', agentId: n.agentId || '', tool: n.tool || '',
      config: n.config || {}, x: Number(n.x) || 0, y: Number(n.y) || 0,
    })),
    edges: (c.edges || []).map(e => ({ from: e.from, to: e.to, label: e.label || '' })),
    version: c.version || 0,
  };
}

async function orchValidateCanvas() {
  if (!OrchState.canvas) { toast('请先选择或新建画布', 'error'); return; }
  try {
    const res = await orchFetch('/api/admin/canvas/validate', 'POST', orchFlowPayload());
    const v = res.validation || res;
    const lines = [];
    (v.errors || []).forEach(x => lines.push('错误：' + x));
    (v.warnings || []).forEach(x => lines.push('提示：' + x));
    if (!lines.length) lines.push('校验通过，共 ' + (v.nodeCount || 0) + ' 个节点 / ' + (v.edgeCount || 0) + ' 条连线');
    orchShowValidation(lines, !!(v.errors && v.errors.length));
    toast(v.ok ? '画布校验通过' : '画布校验未通过', v.ok ? 'success' : 'error');
  } catch (e) { orchShowValidation('校验失败：' + e.message, true); toast(e.message, 'error'); }
}

async function orchSaveCanvas(silent) {
  if (!OrchState.canvas) { toast('请先选择或新建画布', 'error'); return false; }
  const payload = orchFlowPayload();
  try {
    const res = await orchFetch('/api/admin/canvas', 'POST', payload);
    const saved = res.flow;
    OrchState.canvas = orchClone(saved);
    OrchState.flows = (OrchState.flows || []).filter(f => f.id !== saved.id).concat([orchClone(saved)]);
    OrchState.dirty = false;
    orchSetInputs();
    orchRenderEditor();
    orchShowValidation('已保存 ' + saved.name + '（v' + (saved.version || 1) + '）', false);
    if (!silent) toast('画布已保存', 'success');
    return true;
  } catch (e) {
    if (e.data && e.data.validation) {
      const v = e.data.validation;
      const lines = (v.errors || []).concat(v.warnings || []);
      orchShowValidation(lines.map(x => x), true);
    } else {
      orchShowValidation(e.message, true);
    }
    toast('保存画布失败：' + e.message, 'error');
    return false;
  }
}

async function orchToggleActive() {
  if (!OrchState.canvas) { toast('请先选择画布', 'error'); return; }
  if (OrchState.dirty || !OrchState.canvas.id) {
    const ok = await orchSaveCanvas(true);
    if (!ok) return;
  }
  const id = OrchState.canvas.id;
  const isActive = OrchState.active === id;
  try {
    const res = await orchFetch('/api/admin/canvas/activate', 'POST', { id: isActive ? '' : id });
    OrchState.active = res.active || '';
    OrchState.cv.active = OrchState.active;
    orchRenderActiveBadge(); orchRenderFlowSelect();
    orchSetDirty(OrchState.dirty);
    toast(isActive ? '已停用画布工作流' : '画布已激活：新请求会按此画布调整关键点链路', 'success');
    await orchReloadPlanForPersona();
  } catch (e) { toast('激活失败：' + e.message, 'error'); }
}

async function orchDeleteCanvas() {
  if (!OrchState.canvas || !OrchState.canvas.id) { toast('草稿尚未保存，无需删除', 'info'); return; }
  if (!window.confirm('确认删除画布「' + (OrchState.canvas.name || OrchState.canvas.id) + '」？此操作不可恢复。')) return;
  try {
    await orchFetch('/api/admin/canvas/delete', 'POST', { id: OrchState.canvas.id });
    const oldId = OrchState.canvas.id;
    OrchState.flows = OrchState.flows.filter(f => f.id !== oldId);
    if (OrchState.active === oldId) OrchState.active = '';
    OrchState.canvas = null; OrchState.selectedNode = ''; OrchState.linkFrom = '';
    orchSetDirty(false);
    if (OrchState.flows.length) orchSelectFlow(OrchState.flows[0].id); else orchRenderEditor();
    toast('画布已删除', 'success');
  } catch (e) { toast('删除失败：' + e.message, 'error'); }
}

function orchRunOutput(title, opts) {
  const box = document.getElementById('orch-run-output');
  if (!box) return;
  box.replaceChildren();
  if (!title) return;
  box.appendChild(orchEl('div', 'orch-run-title', title));
  opts = opts || {};
  if (opts.lines && opts.lines.length) {
    const ul = orchEl('div', 'orch-run-lines');
    opts.lines.forEach(x => ul.appendChild(orchEl('div', '', x)));
    box.appendChild(ul);
  }
  if (opts.answer) {
    box.appendChild(orchEl('div', 'orch-run-label', '智能体回答'));
    const pre = orchEl('pre', 'orch-run-answer', opts.answer);
    box.appendChild(pre);
  }
  if (opts.review) {
    box.appendChild(orchEl('div', 'orch-run-label', '复核结果' + (opts.reviewBackend ? '（' + opts.reviewBackend + '）' : '')));
    box.appendChild(orchEl('pre', 'orch-run-answer', opts.review));
  }
  if (opts.reviewError) {
    box.appendChild(orchEl('div', 'orch-run-label', '复核提示'));
    box.appendChild(orchEl('div', 'text-xs', opts.reviewError));
  }
  if (opts.raw) {
    const d = orchEl('details', 'orch-run-details');
    d.appendChild(orchEl('summary', 'text-xs text-muted', '查看编译详情（关键点/agent 计划）'));
    const pre = orchEl('pre', 'orch-run-answer', JSON.stringify(opts.raw, null, 2));
    d.appendChild(pre); box.appendChild(d);
  }
}

async function orchCompileCanvas(silent) {
  if (!OrchState.canvas) { toast('请先选择或新建画布', 'error'); return; }
  const goal = (document.getElementById('orch-run-goal').value || '').trim();
  const model = (document.getElementById('orch-run-model').value || '').trim();
  try {
    const res = await orchFetch('/api/admin/canvas/compile', 'POST', { flow: orchFlowPayload(), goal: goal, model: model });
    const cc = res.compiled || {};
    const kp = cc.keypoint || {};
    const lines = [
      '路径：' + (cc.nodeIds || []).join(' → '),
      '职业：' + (cc.persona || '—') + ' · 智能体：' + (cc.agentId || '默认') + ' · 模型：' + (cc.model || '自动'),
      '关键点：' + (kp.active || []).join(' → '),
      '策略：' + (kp.mode || '—') + '（' + (kp.modeSource || '—') + '） · 轮次上限 ' + (cc.maxTurns || '—') + ' · 工具上限 ' + (cc.maxToolCalls || '—'),
    ];
    if (cc.tools && cc.tools.length) lines.push('工具：' + cc.tools.join('、'));
    if (cc.reviewEnabled) lines.push('复核：' + (cc.reviewer || '未配置模型'));
    if (cc.warnings && cc.warnings.length) lines.push('提示：' + cc.warnings.join('；'));
    const steps = ((cc.agentPlan || {}).steps || []).map(s => s.title || s.id).join(' · ');
    if (steps) lines.push('agent 计划步骤：' + steps);
    if (!silent) orchRunOutput('试编译通过（未调用模型）', { lines: lines, raw: res });
    const v = res.validation || {};
    if (v.errors && v.errors.length) orchShowValidation(v.errors, true);
  } catch (e) {
    orchShowValidation(e.message, true);
    toast('试编译失败：' + e.message, 'error');
  }
}

async function orchRunCanvas() {
  if (OrchState.busy) return;
  if (!OrchState.canvas) { toast('请先选择或新建画布', 'error'); return; }
  const goal = (document.getElementById('orch-run-goal').value || '').trim();
  if (!goal) { toast('请先填写要交给智能体的目标', 'error'); return; }
  if (OrchState.dirty || !OrchState.canvas.id) {
    const ok = await orchSaveCanvas(true);
    if (!ok) return;
  }
  const btn = document.getElementById('orch-run-btn');
  OrchState.busy = true;
  if (btn) { btn.disabled = true; btn.textContent = '运行中…'; }
  orchRunOutput('正在运行画布并接入智能体…', { lines: ['调用 /api/agent/canvas/run，安全链与工具守门照常生效'] });
  const model = (document.getElementById('orch-run-model').value || '').trim();
  try {
    const res = await orchFetch('/api/agent/canvas/run', 'POST', {
      canvasId: OrchState.canvas.id,
      goal: goal,
      model: model,
      persona: OrchState.canvas.persona || '',
    });
    const r = res.result || {};
    const cc = res.compiled || {};
    const lines = [
      '结果：' + (r.passed ? '通过' : '未通过') + (r.reason ? '（' + r.reason + '）' : ''),
      '模型：' + (cc.model || '自动') + ' · 轮次 ' + (r.turns || 0) + ' · 工具调用 ' + (r.tool_calls || 0) + ' · 耗时 ' + (r.duration_ms || 0) + 'ms',
      '智能体计划：' + ((r.plan_id || cc.agentPlan && cc.agentPlan.id) || '—'),
    ];
    if (cc.warnings && cc.warnings.length) lines.push('提示：' + cc.warnings.join('；'));
    orchRunOutput('画布智能体运行完成', {
      lines: lines,
      answer: r.answer || '（模型没有返回文本，查看下方详情）',
      review: res.review || '',
      reviewBackend: res.reviewBackend || '',
      reviewError: res.reviewError || '',
      raw: res,
    });
    toast('画布智能体运行完成', 'success');
  } catch (e) {
    orchRunOutput('运行失败', { lines: [e.message], raw: e.data || null });
    toast('运行画布失败：' + e.message, 'error');
  } finally {
    OrchState.busy = false;
    if (btn) { btn.disabled = false; btn.textContent = '运行并接入智能体'; }
  }
}

window.renderOrchestration = renderOrchestration;
window.initOrchestration = initOrchestration;
