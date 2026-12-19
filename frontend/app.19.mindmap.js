'use strict';
const MM_STATE = {
    maps: [], id: '', doc: null, rt: null, snap: null, selected: '',
    engine: null, timer: null, busy: false, kb: null, moduleEnabled: true, modal: null,
};
function mmById(id) { return document.getElementById(id); }
function mmEl(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls)
        e.className = cls;
    if (text !== undefined && text !== null)
        e.textContent = String(text);
    return e;
}
function mmBtn(text, cls, fn) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'btn btn-sm ' + (cls || 'btn-ghost');
    b.textContent = text;
    b.addEventListener('click', fn);
    return b;
}
function mmInput(tag, cls, value, placeholder) {
    const e = document.createElement(tag);
    if (cls)
        e.className = cls;
    if (tag === 'input' || tag === 'textarea')
        e.value = value == null ? '' : String(value);
    if (placeholder)
        e.placeholder = placeholder;
    return e;
}
function mmField(label, input) {
    const wrap = mmEl('label', 'mm-field');
    wrap.appendChild(mmEl('span', '', label));
    wrap.appendChild(input);
    return wrap;
}
async function mmReq(path, method, body) {
    const opts = { method: method || 'GET', headers: API._headers() };
    if (body !== undefined)
        opts.body = JSON.stringify(body);
    const r = await fetch(API._url(path), opts);
    let data = {};
    try {
        data = await r.json();
    }
    catch (e) {
        data = {};
    }
    if (!r.ok) {
        let msg = data && data.error ? String(data.error) : ('请求失败（HTTP ' + r.status + '）');
        if (data && data.validation && data.validation.errors && data.validation.errors.length) {
            msg += '：' + data.validation.errors.join('；');
        }
        else if (data && data.errors && data.errors.length) {
            msg += '：' + data.errors.join('；');
        }
        const err = new Error(msg);
        err.status = r.status;
        throw err;
    }
    return data;
}
function mmSetStatus(text, kind) {
    const box = mmById('mm-status');
    if (!box)
        return;
    box.textContent = text;
    box.className = 'mm-status' + (kind ? ' mm-status-' + kind : '');
}
function mmSelectedNode() {
    if (!MM_STATE.doc)
        return null;
    return (MM_STATE.doc.nodes || []).find(n => n.id === MM_STATE.selected) || null;
}
function mmBusy() {
    const st = MM_STATE.rt && MM_STATE.rt.status;
    return st === 'running' || st === 'waiting_choice';
}
// ===================== 静态页面骨架 =====================
function renderMindmap() {
    return `
  <div class="card mm-hero">
    <div class="card-header"><div class="card-title"><span class="dot"></span>3D 分层思维导图工作台</div>
      <span class="tag tag-blue">v5.8.0 · 独立导图文件</span></div>
    <p class="text-sm text-muted">把项目定位放在最上层，向下依次排布提示词、智能体、多智能体协作、审计、人工选择、总结、模块沉淀与后续开发；每个节点都可以直接派给本机模型、内置智能体桥、已组网客户端或知识库。</p>
    <div class="mm-toolbar">
      <select id="mm-map-select" class="mm-input" title="选择导图"></select>
      <button type="button" class="btn btn-primary btn-sm" id="mm-new-story">新建故事导图</button>
      <button type="button" class="btn btn-ghost btn-sm" id="mm-new-empty">新建空白导图</button>
      <button type="button" class="btn btn-ghost btn-sm" id="mm-import-btn">导入 JSON</button>
      <input type="file" id="mm-import-file" accept=".json,.mindmap.json" hidden />
      <button type="button" class="btn btn-ghost btn-sm" id="mm-export-btn">导出导图</button>
      <button type="button" class="btn btn-ghost btn-sm" id="mm-refresh-btn">刷新</button>
    </div>
    <div class="mm-toolbar">
      <input id="mm-model" class="mm-input" list="mm-model-list" placeholder="模型（空=自动选择）" />
      <datalist id="mm-model-list"></datalist>
      <button type="button" class="btn btn-primary btn-sm" id="mm-run-btn">运行整张导图</button>
      <button type="button" class="btn btn-ghost btn-sm" id="mm-validate-btn">校验</button>
      <button type="button" class="btn btn-ghost btn-sm" id="mm-layout-btn">整理 3D 布局</button>
      <button type="button" class="btn btn-ghost btn-sm" id="mm-delete-btn">删除导图</button>
    </div>
    <div id="mm-status" class="mm-status">正在读取思维导图…</div>
  </div>
  <div class="mm-layout">
    <section class="card mm-stage-card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>3D 分层视图</div>
        <span class="text-xs text-muted">拖动旋转 · 滚轮缩放 · 双击回正 · 点击节点编辑</span></div>
      <div id="mm3d-stage" class="mm3d-stage">
        <svg id="mm3d-svg" class="mm3d-svg" aria-hidden="true"></svg>
        <div id="mm3d-nodes" class="mm3d-nodes"></div>
        <div class="mm3d-legend">
          <span class="mm3d-lg mm3d-lg-pos">定位</span><span class="mm3d-lg mm3d-lg-prompt">提示词</span>
          <span class="mm3d-lg mm3d-lg-agent">智能体</span><span class="mm3d-lg mm3d-lg-collab">协作</span>
          <span class="mm3d-lg mm3d-lg-choice">决策</span><span class="mm3d-lg mm3d-lg-module">模块</span>
        </div>
      </div>
      <div id="mm-validation" class="mm-validation text-sm"></div>
    </section>
    <aside class="card mm-inspector" id="mm-inspector"></aside>
  </div>
  <div class="mm-lower">
    <section class="card mm-timeline-card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>协作时间线</div><span id="mm-run-badge" class="tag"></span></div>
      <div id="mm-choice" class="mm-choice"></div>
      <div id="mm-timeline" class="mm-timeline"></div>
    </section>
    <section class="card mm-side-card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>知识库联动</div>
        <div class="flex gap-2"><button type="button" class="btn btn-ghost btn-sm" id="mm-kb-sync">同步到知识库</button><button type="button" class="btn btn-ghost btn-sm" id="mm-kb-preview">查看条目</button></div></div>
      <div id="mm-kb-box" class="mm-kb-box text-sm text-muted">导图保存时会自动同步到知识库分类 mindmap，也可以手动立即同步。</div>
      <div class="card-header mm-mt"><div class="card-title"><span class="dot"></span>可复用模块</div><span class="text-xs text-muted">模块沉淀后可被画布和定时任务复用</span></div>
      <div id="mm-modules" class="mm-modules"></div>
      <div class="card-header mm-mt"><div class="card-title"><span class="dot"></span>上下文与自动化</div></div>
      <div class="mm-toolbar">
        <button type="button" class="btn btn-ghost btn-sm" id="mm-context-btn">预览智能体上下文</button>
        <button type="button" class="btn btn-ghost btn-sm" id="mm-promote-btn">沉淀为模块</button>
        <button type="button" class="btn btn-ghost btn-sm" id="mm-canvas-btn">生成画布流</button>
        <button type="button" class="btn btn-ghost btn-sm" id="mm-schedule-btn">启用 60 分钟定时</button>
      </div>
      <pre id="mm-context-box" class="mm-context-box"></pre>
    </section>
  </div>`;
}
// ===================== 初始化与清理 =====================
function mmCleanup() {
    if (MM_STATE.timer) {
        clearInterval(MM_STATE.timer);
        MM_STATE.timer = null;
    }
    if (MM_STATE.engine) {
        try {
            MM_STATE.engine.destroy();
        }
        catch (_) { }
        MM_STATE.engine = null;
    }
    if (MM_STATE.modal) {
        MM_STATE.modal.remove();
        MM_STATE.modal = null;
    }
    window.__tsgMindmapCleanup = null;
}
async function initMindmap() {
    const stage = mmById('mm3d-stage');
    if (!stage)
        return;
    if (window.__tsgMindmapCleanup)
        window.__tsgMindmapCleanup();
    const svg = mmById('mm3d-svg');
    const nodesEl = mmById('mm3d-nodes');
    if (window.TsgMindmap3D) {
        MM_STATE.engine = new window.TsgMindmap3D(stage, svg, nodesEl, {
            onSelect: id => mmSelect(id),
            onBackground: () => mmSelect(''),
        });
    }
    window.__tsgMindmapCleanup = mmCleanup;
    mmBindStatic();
    await mmLoadMaps();
}
function mmBindStatic() {
    mmById('mm-map-select').addEventListener('change', (e) => {
        if (e.target.value)
            mmLoadSnap(e.target.value);
    });
    mmById('mm-new-story').addEventListener('click', () => mmCreate('story'));
    mmById('mm-new-empty').addEventListener('click', () => mmCreate('empty'));
    mmById('mm-import-btn').addEventListener('click', () => mmById('mm-import-file').click());
    mmById('mm-import-file').addEventListener('change', (e) => mmImport(e.target));
    mmById('mm-export-btn').addEventListener('click', () => mmExport());
    mmById('mm-refresh-btn').addEventListener('click', () => mmLoadMaps());
    mmById('mm-run-btn').addEventListener('click', () => mmRun());
    mmById('mm-validate-btn').addEventListener('click', () => mmValidate());
    mmById('mm-layout-btn').addEventListener('click', () => mmLayout());
    mmById('mm-delete-btn').addEventListener('click', () => mmDelete());
    mmById('mm-kb-sync').addEventListener('click', () => mmKBSync());
    mmById('mm-kb-preview').addEventListener('click', () => mmKBPreview());
    mmById('mm-context-btn').addEventListener('click', () => mmContextPreview());
    mmById('mm-promote-btn').addEventListener('click', () => mmPromote());
    mmById('mm-canvas-btn').addEventListener('click', () => mmSchedule(false));
    mmById('mm-schedule-btn').addEventListener('click', () => mmSchedule(true));
}
// ===================== 数据加载 =====================
async function mmLoadMaps() {
    try {
        const data = await mmReq('/api/mindmaps');
        MM_STATE.maps = data.maps || [];
        MM_STATE.moduleEnabled = data.moduleEnabled !== false;
        const sel = mmById('mm-map-select');
        if (!sel)
            return;
        sel.textContent = '';
        if (!MM_STATE.maps.length) {
            const opt = document.createElement('option');
            opt.value = '';
            opt.textContent = '（还没有导图）';
            sel.appendChild(opt);
            MM_STATE.id = '';
            mmSetStatus('还没有导图：点击「新建故事导图」，会自动生成从项目定位到后续开发的完整协作链路。');
            mmRenderEmpty();
            return;
        }
        MM_STATE.maps.forEach(m => {
            const opt = document.createElement('option');
            opt.value = m.id;
            opt.textContent = (m.name || m.id) + ' · ' + (m.runtime || 'idle') + ' · ' + (m.nodeCount || 0) + ' 节点';
            sel.appendChild(opt);
        });
        let target = MM_STATE.id;
        if (!target || !MM_STATE.maps.some(m => m.id === target))
            target = MM_STATE.maps[0].id;
        sel.value = target;
        await mmLoadSnap(target);
    }
    catch (e) {
        mmSetStatus('读取导图失败：' + e.message, 'error');
    }
}
async function mmLoadSnap(id) {
    try {
        const snap = await mmReq('/api/mindmaps/' + encodeURIComponent(id));
        MM_STATE.id = id;
        mmApplySnap(snap, false);
    }
    catch (e) {
        mmSetStatus('读取导图详情失败：' + e.message, 'error');
    }
}
function mmApplySnap(snap, preferSelection) {
    MM_STATE.snap = snap;
    MM_STATE.doc = snap.document || null;
    MM_STATE.rt = snap.runtime || { status: 'idle', events: [] };
    MM_STATE.selected = preferSelection ? MM_STATE.selected : '';
    const sel = mmById('mm-map-select');
    if (sel && snap.document && sel.value !== snap.document.id)
        sel.value = snap.document.id;
    mmFillModels(snap.models || []);
    if (MM_STATE.engine && MM_STATE.doc) {
        MM_STATE.engine.setData(MM_STATE.doc, snap.layers || [], MM_STATE.rt);
        MM_STATE.engine.select(MM_STATE.selected);
    }
    mmRenderHeader();
    mmRenderValidation(snap.validation);
    mmRenderInspector();
    mmRenderRuntime();
    mmRenderTimeline();
    mmRenderChoice();
    mmRenderModules(snap.modules || []);
    mmEnsurePoll();
}
function mmFillModels(models) {
    const list = mmById('mm-model-list');
    if (!list)
        return;
    list.textContent = '';
    models.forEach(m => {
        const id = typeof m === 'string' ? m : (m && (m.id || m.name || m.model)) || '';
        if (!id)
            return;
        const opt = document.createElement('option');
        opt.value = String(id);
        list.appendChild(opt);
    });
}
function mmRenderEmpty() {
    MM_STATE.doc = null;
    MM_STATE.rt = null;
    MM_STATE.snap = null;
    MM_STATE.selected = '';
    if (MM_STATE.engine)
        MM_STATE.engine.setData(null, [], null);
    const tl = mmById('mm-timeline');
    if (tl)
        tl.textContent = '';
    const chip = mmById('mm-choice');
    if (chip)
        chip.textContent = '';
    mmRenderModules([]);
}
function mmRenderHeader() {
    const doc = MM_STATE.doc;
    if (!doc)
        return;
    const rt = MM_STATE.rt || {};
    const statusMap = { idle: '待运行', running: '运行中', waiting_choice: '等待人工选择', done: '已完成', failed: '失败' };
    const badgeEl = mmById('mm-run-badge');
    if (badgeEl) {
        badgeEl.textContent = statusMap[rt.status] || rt.status || '待运行';
        badgeEl.className = 'tag ' + (rt.status === 'done' ? 'tag-green' : (rt.status === 'failed' ? 'tag-red' : (rt.status === 'running' ? 'tag-blue' : 'tag-amber')));
    }
    const v = MM_STATE.snap && MM_STATE.snap.validation;
    let text = (doc.name || doc.id) + ' · 版本 v' + (doc.version || 0) + ' · ' + ((doc.nodes || []).length) + ' 节点';
    if (MM_STATE.moduleEnabled === false)
        text += ' · ⚠ mindmap 模块已在设置中关闭（接口会被裁剪）';
    if (rt.lastError)
        text += ' · 最近错误：' + rt.lastError;
    mmSetStatus(text, rt.status === 'failed' ? 'error' : (v && v.ok === false ? 'warn' : ''));
}
function mmRenderValidation(v) {
    const box = mmById('mm-validation');
    if (!box)
        return;
    if (!v) {
        box.textContent = '';
        return;
    }
    if (v.ok) {
        box.textContent = '✓ 校验通过：' + (v.nodeCount || 0) + ' 节点 / ' + (v.edgeCount || 0) + ' 条额外连线';
        box.className = 'mm-validation text-sm mm-ok';
    }
    else {
        box.textContent = '✗ 校验未通过：' + ((v.errors || []).join('；') || '未知错误');
        box.className = 'mm-validation text-sm mm-bad';
    }
}
function mmRenderRuntime() {
    const rt = MM_STATE.rt;
    const box = mmById('mm-validation');
    if (!rt || !box)
        return;
    if (rt.status === 'done' && rt.output) {
        box.textContent = (box.textContent ? box.textContent + ' · ' : '') + '运行结果：' + String(rt.output).slice(0, 320);
        box.className = 'mm-validation text-sm mm-ok';
    }
    else if (rt.status === 'failed' && rt.lastError) {
        box.textContent = '运行失败：' + rt.lastError;
        box.className = 'mm-validation text-sm mm-bad';
    }
}
// ===================== 选中节点与检查器 =====================
function mmSelect(id) {
    MM_STATE.selected = id || '';
    if (MM_STATE.engine)
        MM_STATE.engine.select(MM_STATE.selected);
    mmRenderInspector();
}
function mmRenderInspector() {
    const box = mmById('mm-inspector');
    if (!box)
        return;
    if (document.activeElement && box.contains(document.activeElement) && document.activeElement.tagName !== 'BUTTON' && mmBusy())
        return;
    box.textContent = '';
    if (!MM_STATE.doc) {
        box.appendChild(mmEl('p', 'text-sm text-muted', '先新建一张导图。'));
        return;
    }
    const doc = MM_STATE.doc;
    const busy = mmBusy();
    box.appendChild(mmEl('div', 'card-title', selectedTitle()));
    const pos = mmInput('textarea', 'mm-textarea', doc.positioning, '项目定位：目标、边界与验收标准');
    pos.rows = 3;
    box.appendChild(mmField('项目定位（最顶层根节点）', pos));
    const savePos = mmBtn('保存项目定位', 'btn-primary', async () => {
        const copy = JSON.parse(JSON.stringify(doc));
        copy.positioning = pos.value;
        const root = (copy.nodes || []).find(n => n.id === 'root') || (copy.nodes || [])[0];
        if (root)
            root.prompt = pos.value;
        await mmWrite(async () => {
            await mmReq('/api/mindmaps/' + encodeURIComponent(doc.id), 'PUT', copy);
            await mmLoadSnap(doc.id);
            mmSetStatus('项目定位已保存并同步到知识库。', 'ok');
        });
    });
    savePos.disabled = busy;
    box.appendChild(mmEl('div', 'mm-actions')).appendChild(savePos);
    const node = mmSelectedNode();
    if (!node) {
        box.appendChild(mmEl('p', 'text-sm text-muted mm-hint', '点击 3D 视图里的节点可以编辑提示词、执行目标与设备；点击空白处取消选择。'));
        return;
    }
    box.appendChild(mmEl('div', 'mm-node-meta', node.id + ' · ' + node.type + ' · 第 ' + node.layer + ' 层 · ' + (node.status || 'idle')));
    if (node.error)
        box.appendChild(mmEl('p', 'text-sm mm-bad', '错误：' + node.error));
    const title = mmInput('input', 'mm-input', node.title || '');
    box.appendChild(mmField('节点标题', title));
    const prompt = mmInput('textarea', 'mm-textarea', node.prompt || '', '给智能体的提示词，支持 {{goal}} {{positioning}} {{prev}} {{context}} {{node}}');
    prompt.rows = 5;
    box.appendChild(mmField('提示词 / 说明', prompt));
    const layer = mmInput('input', 'mm-input', node.layer == null ? 0 : node.layer);
    layer.type = 'number';
    layer.min = '0';
    layer.max = '8';
    box.appendChild(mmField('所属层（0 顶 → 8 底）', layer));
    const kind = document.createElement('select');
    kind.className = 'mm-input';
    [['local', '本机模型 / 路由'], ['bridge', '内置智能体桥（沙箱）'], ['client', '已组网客户端'], ['kb', '知识库检索']].forEach(pair => {
        const o = document.createElement('option');
        o.value = pair[0];
        o.textContent = pair[1];
        if ((node.targetKind || 'local') === pair[0])
            o.selected = true;
        kind.appendChild(o);
    });
    box.appendChild(mmField('执行目标类型', kind));
    const target = mmInput('input', 'mm-input', node.target || '', '客户端名 / 智能体桥运行时 / KB；auto 表示按心跳自动选设备');
    box.appendChild(mmField('目标（客户端或运行时）', target));
    const skill = mmInput('input', 'mm-input', node.skill || '', '跨端客户端技能，如 agent.bridge / code.review');
    box.appendChild(mmField('客户端技能', skill));
    const runtime = mmInput('input', 'mm-input', node.runtime || '', '例如 codex / opencode / aider / crewai');
    box.appendChild(mmField('智能体桥运行时', runtime));
    let optA = null, optB = null;
    if (node.type === 'choice') {
        const opts = (node.options && node.options.length >= 2) ? node.options : [{ key: 'A', label: '路径 A' }, { key: 'B', label: '路径 B' }];
        optA = mmInput('input', 'mm-input', opts[0].label || '路径 A');
        optB = mmInput('input', 'mm-input', opts[1].label || '路径 B');
        box.appendChild(mmField('选项 A 文案', optA));
        box.appendChild(mmField('选项 B 文案', optB));
    }
    const actions = mmEl('div', 'mm-actions');
    actions.appendChild(mmBtn('保存节点', 'btn-primary', async () => {
        const body = {
            title: title.value, prompt: prompt.value, layer: parseInt(layer.value, 10) || 0,
            targetKind: kind.value, target: target.value, runtime: runtime.value,
            skill: skill.value, mode: node.mode || 'readonly', pinned: !!node.pinned, meta: node.meta || {},
        };
        if (node.type === 'choice') {
            body.options = [
                { key: 'A', label: optA.value || '路径 A' },
                { key: 'B', label: optB.value || '路径 B' },
            ];
        }
        await mmWrite(async () => {
            await mmReq('/api/mindmaps/' + encodeURIComponent(doc.id) + '/nodes/' + encodeURIComponent(node.id), 'PUT', body);
            await mmLoadSnap(doc.id);
            mmSelect(node.id);
            mmSetStatus('节点已保存。', 'ok');
        });
    }));
    actions.appendChild(mmBtn('添加子节点', 'btn-ghost', async () => {
        await mmWrite(async () => {
            const res = await mmReq('/api/mindmaps/' + encodeURIComponent(doc.id) + '/nodes', 'POST', {
                parentId: node.id, type: 'prompt', title: '新节点', layer: Math.min(8, (node.layer || 0) + 1),
            });
            await mmLoadSnap(doc.id);
            if (res.nodeId)
                mmSelect(res.nodeId);
            mmSetStatus('已添加子节点。', 'ok');
        });
    }));
    if (node.parentId) {
        actions.appendChild(mmBtn('删除节点', 'btn-ghost', async () => {
            if (!window.confirm('删除节点「' + (node.title || node.id) + '」及其全部子节点？'))
                return;
            await mmWrite(async () => {
                await mmReq('/api/mindmaps/' + encodeURIComponent(doc.id) + '/nodes/' + encodeURIComponent(node.id), 'DELETE');
                await mmLoadSnap(doc.id);
                mmSetStatus('节点已删除。', 'ok');
            });
        }));
    }
    box.appendChild(actions);
    if (node.output) {
        box.appendChild(mmEl('div', 'mm-output-title', '最近输出'));
        const pre = mmEl('pre', 'mm-output-box', node.output);
        box.appendChild(pre);
    }
    if (busy) {
        box.appendChild(mmEl('p', 'text-xs text-muted', '导图正在运行或等待选择，编辑已暂时锁定；在右侧选择 A/B 或等待运行完成。'));
    }
}
function selectedTitle() {
    const n = mmSelectedNode();
    if (n)
        return '节点：' + (n.title || n.id);
    return MM_STATE.doc ? '导图设置：' + (MM_STATE.doc.name || MM_STATE.doc.id) : '导图设置';
}
async function mmWrite(fn) {
    if (MM_STATE.busy)
        return;
    MM_STATE.busy = true;
    try {
        await fn();
    }
    catch (e) {
        mmSetStatus(e.message, 'error');
    }
    finally {
        MM_STATE.busy = false;
    }
}
// ===================== 运行、时间线、人工选择 =====================
async function mmRun() {
    if (!MM_STATE.id)
        return;
    const modelEl = mmById('mm-model');
    await mmWrite(async () => {
        await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/run', 'POST', {
            model: modelEl ? modelEl.value.trim() : '', persona: '',
        });
        await mmLoadSnap(MM_STATE.id);
        mmSetStatus('导图已开始运行，节点状态与协作事件会自动刷新。', 'ok');
    });
}
function mmRenderTimeline() {
    const box = mmById('mm-timeline');
    if (!box)
        return;
    box.textContent = '';
    const events = (MM_STATE.rt && MM_STATE.rt.events) || [];
    if (!events.length) {
        box.appendChild(mmEl('p', 'text-sm text-muted', '还没有运行记录。点「运行整张导图」后，这里会显示每个节点的开始、完成、并行协作分支、审计与人工选择过程。'));
        return;
    }
    events.forEach(ev => {
        const row = mmEl('div', 'mm-ev mm-ev-' + String(ev.status || 'idle').replace(/[^a-z_]/g, ''));
        let tm = '';
        try {
            tm = new Date(ev.time).toLocaleTimeString('zh-CN', { hour12: false });
        }
        catch (_) {
            tm = '';
        }
        row.appendChild(mmEl('span', 'mm-ev-time', tm));
        row.appendChild(mmEl('span', 'mm-ev-dot'));
        const body = mmEl('div', 'mm-ev-body');
        body.appendChild(mmEl('div', 'mm-ev-title', (ev.title || ev.type || '事件') + (ev.nodeId ? ' · ' + ev.nodeId : '')));
        if (ev.message)
            body.appendChild(mmEl('div', 'mm-ev-msg', ev.message));
        row.appendChild(body);
        if (ev.durationMs)
            row.appendChild(mmEl('span', 'mm-ev-dur', ev.durationMs + 'ms'));
        box.appendChild(row);
    });
    box.scrollTop = box.scrollHeight;
}
function mmRenderChoice() {
    const box = mmById('mm-choice');
    if (!box)
        return;
    box.textContent = '';
    const pc = MM_STATE.rt && MM_STATE.rt.pendingChoice;
    if (!pc)
        return;
    box.appendChild(mmEl('div', 'mm-choice-title', '需要你决定：' + (pc.title || pc.nodeId) + '（路径 A / B）'));
    const row = mmEl('div', 'mm-choice-row');
    (pc.options || []).forEach(opt => {
        row.appendChild(mmBtn('选择 ' + opt.key + ' · ' + (opt.label || ('路径 ' + opt.key)), 'btn-primary', async () => {
            await mmWrite(async () => {
                await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/choice', 'POST', { optionKey: opt.key });
                await mmLoadSnap(MM_STATE.id);
                mmSetStatus('已选择路径 ' + opt.key + '，导图继续执行。', 'ok');
            });
        }));
    });
    box.appendChild(row);
}
function mmEnsurePoll() {
    if (MM_STATE.timer) {
        clearInterval(MM_STATE.timer);
        MM_STATE.timer = null;
    }
    if (!mmBusy() || !MM_STATE.id)
        return;
    MM_STATE.timer = setInterval(async () => {
        if (!mmById('mm3d-stage') || !MM_STATE.id) {
            mmCleanup();
            return;
        }
        try {
            const snap = await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id));
            mmApplySnap(snap, true);
        }
        catch (_) { /* 轮询失败不打断页面，下次重试 */ }
    }, 1600);
}
// ===================== 列表操作 =====================
function mmAskName(title, def, onOk) {
    if (MM_STATE.modal) {
        MM_STATE.modal.remove();
        MM_STATE.modal = null;
    }
    const back = mmEl('div', 'mm-modal-back');
    const box = mmEl('div', 'mm-modal');
    box.appendChild(mmEl('div', 'mm-modal-title', title));
    const input = mmInput('input', 'mm-input', def);
    box.appendChild(input);
    const row = mmEl('div', 'mm-actions');
    const close = () => { back.remove(); if (MM_STATE.modal === back)
        MM_STATE.modal = null; };
    const ok = mmBtn('创建导图', 'btn-primary', () => { const v = input.value.trim(); close(); if (v)
        onOk(v); });
    row.appendChild(mmBtn('取消', 'btn-ghost', close));
    row.appendChild(ok);
    box.appendChild(row);
    input.addEventListener('keydown', ev => { if (ev.key === 'Enter')
        ok.click(); if (ev.key === 'Escape')
        close(); });
    back.appendChild(box);
    back.addEventListener('click', ev => { if (ev.target === back)
        close(); });
    document.body.appendChild(back);
    MM_STATE.modal = back;
    input.focus();
    input.select();
}
async function mmCreate(template) {
    mmAskName(template === 'story' ? '新故事导图名称' : '新空白导图名称', template === 'story' ? '智能体协作故事' : '我的导图', async (name) => {
        await mmWrite(async () => {
            const res = await mmReq('/api/mindmaps', 'POST', { name: name, template: template, positioning: '' });
            const id = res.document && res.document.id;
            MM_STATE.id = id || '';
            await mmLoadMaps();
            mmSetStatus(template === 'story' ? '已创建故事导图：定位 → 提示词 → 协作 → 审计 → A/B 选择 → 总结 → 模块 → 继续开发。' : '已创建空白导图。', 'ok');
        });
    });
}
async function mmImport(input) {
    const file = input.files && input.files[0];
    input.value = '';
    if (!file)
        return;
    const text = await file.text();
    let doc;
    try {
        doc = JSON.parse(text);
    }
    catch (e) {
        mmSetStatus('导入失败：不是合法 JSON', 'error');
        return;
    }
    await mmWrite(async () => {
        const res = await mmReq('/api/mindmaps/import', 'POST', doc);
        const id = res.document && res.document.id;
        if (id)
            MM_STATE.id = id;
        await mmLoadMaps();
        mmSetStatus('导图已导入并同步知识库。', 'ok');
    });
}
async function mmExport() {
    if (!MM_STATE.id)
        return;
    try {
        const r = await fetch(API._url('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/export'), { headers: API._headers() });
        if (!r.ok)
            throw new Error('请求失败（HTTP ' + r.status + '）');
        const blob = await r.blob();
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = MM_STATE.id + '.mindmap.json';
        document.body.appendChild(a);
        a.click();
        setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 500);
    }
    catch (e) {
        mmSetStatus('导出失败：' + e.message, 'error');
    }
}
async function mmValidate() {
    if (!MM_STATE.id)
        return;
    await mmWrite(async () => {
        const res = await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/validate', 'POST', {});
        mmRenderValidation(res.validation);
        mmSetStatus(res.validation && res.validation.ok ? '校验通过。' : '校验发现错误。', res.validation && res.validation.ok ? 'ok' : 'warn');
    });
}
async function mmLayout() {
    if (!MM_STATE.id)
        return;
    await mmWrite(async () => {
        await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/layout', 'POST', {});
        await mmLoadSnap(MM_STATE.id);
        mmSetStatus('已按 3D 分层语义重新整理布局。', 'ok');
    });
}
async function mmDelete() {
    if (!MM_STATE.id)
        return;
    if (!window.confirm('删除导图「' + (MM_STATE.doc && MM_STATE.doc.name || MM_STATE.id) + '」？该操作会写入审计日志。'))
        return;
    await mmWrite(async () => {
        await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id), 'DELETE');
        MM_STATE.id = '';
        MM_STATE.selected = '';
        await mmLoadMaps();
        mmSetStatus('导图已删除。', 'ok');
    });
}
// ===================== 知识库、模块、上下文与自动化 =====================
async function mmKBSync() {
    if (!MM_STATE.id)
        return;
    await mmWrite(async () => {
        const res = await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/kb', 'POST', {});
        MM_STATE.kb = res;
        mmRenderKB('已同步：条目 ' + res.entryId + '，版本 v' + res.version);
        mmSetStatus('已写入知识库分类 mindmap。', 'ok');
    });
}
async function mmKBPreview() {
    if (!MM_STATE.id)
        return;
    try {
        const res = await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/kb');
        MM_STATE.kb = res;
        mmRenderKB('条目 ' + res.entryId + ' · 分类 ' + res.category + ' · 级别 ' + res.level + ' · 版本 v' + res.version + '\n' + (res.preview || ''));
    }
    catch (e) {
        mmRenderKB('尚未同步到知识库（' + e.message + '）');
    }
}
function mmRenderKB(text) {
    const box = mmById('mm-kb-box');
    if (!box)
        return;
    box.textContent = text;
    box.className = 'mm-kb-box text-sm';
}
function mmRenderModules(mods) {
    const box = mmById('mm-modules');
    if (!box)
        return;
    box.textContent = '';
    if (!mods.length) {
        box.appendChild(mmEl('p', 'text-sm text-muted', '还没有沉淀模块。运行导图完成总结后，点「沉淀为模块」会生成可复用模块并同步画布。'));
        return;
    }
    mods.slice().reverse().forEach(m => {
        const card = mmEl('div', 'mm-module-card');
        card.appendChild(mmEl('div', 'mm-module-name', (m.name || m.id) + ' · ' + m.id));
        card.appendChild(mmEl('div', 'text-xs text-muted', (m.summary || m.positioning || '').slice(0, 180)));
        if (m.canvasId)
            card.appendChild(mmEl('div', 'text-xs mm-ok', '已生成画布流：' + m.canvasId));
        if (m.canvasError)
            card.appendChild(mmEl('div', 'text-xs mm-warn', '画布同步：' + m.canvasError));
        box.appendChild(card);
    });
}
async function mmContextPreview() {
    if (!MM_STATE.id)
        return;
    try {
        const r = await fetch(API._url('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/context?format=markdown&maxRunes=5000'), { headers: API._headers() });
        const text = await r.text();
        if (!r.ok)
            throw new Error(text.slice(0, 200) || ('请求失败（HTTP ' + r.status + '）'));
        const box = mmById('mm-context-box');
        if (box)
            box.textContent = text;
    }
    catch (e) {
        mmSetStatus('读取上下文失败：' + e.message, 'error');
    }
}
async function mmPromote() {
    if (!MM_STATE.id)
        return;
    await mmWrite(async () => {
        const res = await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/promote', 'POST', {});
        await mmLoadSnap(MM_STATE.id);
        mmSetStatus('已沉淀模块 ' + res.moduleId + (res.canvasId ? '，并生成画布流 ' + res.canvasId : '') + '。', 'ok');
    });
}
async function mmSchedule(enabled) {
    if (!MM_STATE.id)
        return;
    const modelEl = mmById('mm-model');
    const goal = MM_STATE.doc && MM_STATE.doc.positioning ? MM_STATE.doc.positioning : '按导图项目定位执行一次协作流程';
    await mmWrite(async () => {
        const res = await mmReq('/api/mindmaps/' + encodeURIComponent(MM_STATE.id) + '/schedule', 'POST', {
            enabled: !!enabled, mode: 'interval', intervalMinutes: 60, timezone: 'Asia/Shanghai',
            goal: goal, model: modelEl ? modelEl.value.trim() : '', persona: '',
        });
        mmSetStatus((enabled ? '已生成画布流并启用每 60 分钟定时：' : '已生成画布流（未启用定时）：') + res.flowId + '。可在「关键点与画布」继续编辑。', 'ok');
    });
}
