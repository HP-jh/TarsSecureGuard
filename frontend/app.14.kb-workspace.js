'use strict';
/* TarsSecureGuard UI — 知识库工作台（v5.5.99）
   参考 Obsidian 的「库 → 编辑器 → 上下文」三栏结构：
   左侧检索/分类/条目列表，中间 Markdown 编辑与实时预览双栏，
   右侧概览、当前条目信息与导出说明。保留全部旧 DOM id 与 /api/kb/* 契约。 */
const KBUI = {
  docs: [],
  stats: null,
  activeId: '',
  activeDoc: null,
  category: '',
  readOnly: false,
  previewTimer: null,
};

function kbNode(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function kbFmtTime(v) {
  if (!v || v === '0001-01-01T00:00:00Z') return '—';
  const d = new Date(v);
  return isNaN(d.getTime()) ? String(v) : d.toLocaleString();
}

function renderKB() {
  return `
  <div class="kb-shell">
    <aside class="card kb-side">
      <div class="kb-side-head">
        <div><div class="kb-eyebrow">LIBRARY</div><div class="kb-side-title">知识条目</div></div>
        <button class="btn btn-primary btn-sm" id="kb-new-btn" type="button">＋ 新建</button>
      </div>
      <div class="kb-search-row">
        <input class="input kb-search-input" id="kb-q" placeholder="搜索标题 / 标签，或回车语义检索">
        <button class="btn btn-primary btn-sm" type="button" data-tsg-click="kbQuery">检索</button>
      </div>
      <div class="kb-side-sub"><span id="kb-q-tag" class="text-xs text-muted">支持 [[双向链接]]、#标签与 Markdown</span></div>
      <div id="kb-qres" class="kb-qres"></div>
      <div class="kb-filter-row">
        <select id="kb-cat-filter" class="input input-sm"><option value="">全部分类</option></select>
        <span id="kb-idx-tag" class="text-xs text-muted">读取中…</span>
      </div>
      <div id="kb-idx-list" class="kb-doc-list"></div>
      <div class="kb-side-foot">
        <button class="btn btn-ghost btn-sm" type="button" data-tsg-click="kbReindex">重建索引</button>
        <button class="btn btn-ghost btn-sm" type="button" data-tsg-click="kbExportMd" data-tsg-arg="obsidian">导出 Obsidian</button>
        <button class="btn btn-ghost btn-sm" type="button" data-tsg-click="kbExportMd" data-tsg-arg="notion">导出 Notion</button>
      </div>
    </aside>
    <section class="card kb-main" id="kb-main">
      <div class="kb-view-tabs" role="tablist" aria-label="知识库视图">
        <button class="kb-view-tab is-active" id="kb-tab-doc" type="button" role="tab" aria-selected="true">文档工作台</button>
        <button class="kb-view-tab" id="kb-tab-3d" type="button" role="tab" aria-selected="false">3D 语义星图</button>
        <span class="kb-view-hint text-xs text-muted">3D 中语义越近，节点距离越近；拖动节点可保存布局，智能体可读 /api/kb/graph3d</span>
      </div>
      <div class="kb-editor-top">
        <div>
          <div class="kb-eyebrow">WORKSPACE</div>
          <div class="kb-doc-state" id="kb-doc-state">未选择条目</div>
        </div>
        <div class="kb-editor-actions">
          <input type="file" id="kb-md-file" accept=".md,.markdown,text/markdown" multiple hidden>
          <button class="btn btn-ghost btn-sm" id="kb-md-import-btn" type="button">导入 Markdown</button>
          <button class="btn btn-primary btn-sm" type="button" data-tsg-click="kbIngest">保存条目</button>
        </div>
      </div>
      <input type="hidden" id="kb-edit-id" value="">
      <div class="kb-title-row">
        <input class="kb-title-input" id="kb-name" placeholder="条目标题（例如：WAF 规则维护说明）">
        <div class="kb-meta-row">
          <input class="orch-input" id="kb-cat" placeholder="分类（如 policy）">
          <input class="orch-input" id="kb-tags" placeholder="标签，逗号分隔">
        </div>
      </div>
      <p class="text-xs text-muted kb-save-msg" id="kb-ingest-msg"></p>
      <div class="kb-split">
        <div class="kb-pane">
          <div class="kb-pane-head">
            <span>Markdown</span>
            <button class="btn btn-ghost btn-xs" id="kb-md-preview-btn" type="button">刷新预览</button>
          </div>
          <textarea class="kb-textarea" id="kb-content" spellcheck="false" placeholder="正文支持 Markdown：YAML frontmatter、[[双向链接]]、#标签、列表、代码块…"></textarea>
        </div>
        <div class="kb-pane kb-pane-preview">
          <div class="kb-pane-head"><span>实时预览</span><span class="text-xs text-muted" id="kb-preview-stat"></span></div>
          <div id="kb-md-preview" class="kb-preview"></div>
        </div>
      </div>
      <div class="kb-status-line"><span class="text-xs text-muted" id="kb-md-msg"></span></div>
      <div id="kb-3d-view" class="kb-3d-view">
        <div class="kb-3d-head">
          <div><div class="kb-eyebrow">SEMANTIC SPACE</div><div class="kb-3d-title">知识语义星图</div></div>
          <div class="kb-3d-actions">
            <span class="text-xs text-muted" id="kb-3d-stat">读取布局中…</span>
            <button class="btn btn-ghost btn-sm" type="button" id="kb-3d-reload">刷新星图</button>
            <button class="btn btn-ghost btn-sm" type="button" id="kb-3d-reset">重置我的布局</button>
          </div>
        </div>
        <div class="kb-3d-stage">
          <canvas id="kb-3d-canvas" aria-label="知识库 3D 语义星图"></canvas>
          <div class="kb-3d-side" id="kb-3d-side"></div>
          <div class="kb-3d-tip" id="kb-3d-tip">拖动空白旋转 · 滚轮缩放 · 拖节点改布局 · 点击节点看邻居</div>
        </div>
        <div class="kb-3d-legend">
          <span><i class="kb-dot" style="--dot:#58a6ff"></i>节点大小=词面权重</span>
          <span><i class="kb-dot" style="--dot:#bc8cff"></i>连线=语义相似</span>
          <span><i class="kb-dot" style="--dot:#3fb950"></i>手动改过布局</span>
          <span>低内存静态贴图渲染，无常驻动画循环</span>
        </div>
      </div>
    </section>
    <aside class="card kb-aside">
      <div class="kb-aside-block">
        <div class="kb-eyebrow">OVERVIEW</div>
        <div id="kb-metrics" class="kb-metrics"><div class="skeleton" style="height:52px"></div></div>
      </div>
      <div class="kb-aside-block">
        <div class="kb-eyebrow">CURRENT</div>
        <div id="kb-doc-info" class="kb-doc-info"><p class="text-xs text-muted">选择一个条目后显示标签、分类与更新时间。</p></div>
      </div>
      <div class="kb-aside-block">
        <div class="kb-eyebrow">EXPORT</div>
        <p class="text-xs text-muted">Obsidian Vault 保留 Markdown、YAML frontmatter 与 [[双向链接]]；Notion 导出为可直接导入的 Markdown 压缩包。</p>
      </div>
      <div class="kb-aside-block">
        <div class="kb-eyebrow">TIPS</div>
        <p class="text-xs text-muted">用 <code>[[条目名]]</code> 建立链接，用 <code>#标签</code> 归类；编辑内容会自动刷新右侧预览。</p>
      </div>
    </aside>
  </div>`;
}

function kbDocRowHTML(d) {
  const active = d.id === KBUI.activeId ? ' is-active' : '';
  const badges = (d.builtin ? '<span class="tag tag-blue">内置只读</span>' : '') +
    (d.format === 'markdown' ? '<span class="tag">Markdown</span>' : '');
  const del = d.builtin ? '' : '<button class="kb-doc-del" type="button" title="删除条目" data-tsg-click="kbDel" data-tsg-arg="' + escHtml(d.id) + '">×</button>';
  const tags = (d.tags || []).slice(0, 3).map(t => '<span class="kb-mini-tag">#' + escHtml(t) + '</span>').join('');
  return '<div class="kb-doc-item' + active + '">' +
    '<button class="kb-doc-open" type="button" data-tsg-click="kbEdit" data-tsg-arg="' + escHtml(d.id) + '">' +
      '<span class="kb-doc-title">' + escHtml(d.title || d.id) + '</span>' +
      '<span class="kb-doc-preview">' + escHtml((d.preview || '').slice(0, 96)) + '</span>' +
      '<span class="kb-doc-meta"><span class="tag">' + escHtml(d.category || 'general') + '</span>' + badges + tags + '</span>' +
    '</button>' + del + '</div>';
}

function kbRenderList() {
  const box = document.getElementById('kb-idx-list');
  if (!box) return;
  const q = ((document.getElementById('kb-q') || {}).value || '').trim().toLowerCase();
  const cat = KBUI.category;
  const list = KBUI.docs.filter(d => {
    if (cat && (d.category || '') !== cat) return false;
    if (!q) return true;
    const hay = [d.title, d.category, (d.tags || []).join(' '), d.preview].join(' ').toLowerCase();
    return hay.indexOf(q) >= 0;
  });
  box.replaceChildren();
  if (!list.length) {
    box.insertAdjacentHTML('beforeend', '<div class="kb-empty text-xs text-muted">没有符合条件的条目。可清空筛选，或点击右上角「新建」。</div>');
    return;
  }
  box.insertAdjacentHTML('beforeend', list.map(kbDocRowHTML).join(''));
}

function kbRenderMetrics() {
  const box = document.getElementById('kb-metrics');
  if (!box) return;
  box.replaceChildren();
  const st = KBUI.stats || {};
  const idx = st.index || {};
  const builtin = KBUI.docs.filter(d => d.builtin).length;
  const tiles = [
    ['知识条目', fmtInt(st.entries != null ? st.entries : KBUI.docs.length), '内置 ' + fmtInt(builtin) + ' 条，只读'],
    ['索引分块', fmtInt(idx.chunks || 0), '可由存储重建'],
    ['索引词项', fmtInt(idx.terms || 0), '语义检索的底层词面索引'],
  ];
  tiles.forEach(([label, value, sub]) => {
    const tile = kbNode('div', 'kb-metric');
    tile.appendChild(kbNode('div', 'kb-metric-value', value));
    tile.appendChild(kbNode('div', 'kb-metric-label', label));
    tile.appendChild(kbNode('div', 'kb-metric-sub', sub));
    box.appendChild(tile);
  });
}

function kbRenderFilter() {
  const sel = document.getElementById('kb-cat-filter');
  if (!sel) return;
  const cur = KBUI.category;
  const cats = Array.from(new Set(KBUI.docs.map(d => d.category || 'general'))).sort();
  sel.replaceChildren();
  const all = document.createElement('option');
  all.value = ''; all.textContent = '全部分类';
  sel.appendChild(all);
  cats.forEach(c => {
    const o = document.createElement('option');
    o.value = c; o.textContent = c + ' (' + KBUI.docs.filter(d => (d.category || 'general') === c).length + ')';
    sel.appendChild(o);
  });
  sel.value = cats.indexOf(cur) >= 0 ? cur : '';
}

function kbRenderInfo() {
  const box = document.getElementById('kb-doc-info');
  if (!box) return;
  box.replaceChildren();
  const d = KBUI.activeDoc;
  if (!d) {
    box.appendChild(kbNode('p', 'text-xs text-muted', '选择一个条目后显示标签、分类与更新时间。'));
    return;
  }
  const rows = [
    ['标题', d.name || d.title || d.id || '—'],
    ['分类', d.category || 'general'],
    ['格式', d.format || 'markdown'],
    ['版本', 'v' + (d.version || 1)],
    ['更新', kbFmtTime(d.updatedAt)],
  ];
  rows.forEach(([k, v]) => {
    const row = kbNode('div', 'kb-info-row');
    row.appendChild(kbNode('span', 'kb-info-key', k));
    row.appendChild(kbNode('span', 'kb-info-val', v));
    box.appendChild(row);
  });
  const tags = d.tags || [];
  if (tags.length) {
    const wrap = kbNode('div', 'kb-info-tags');
    tags.forEach(t => wrap.appendChild(kbNode('span', 'kb-mini-tag', '#' + t)));
    box.appendChild(wrap);
  }
  const links = d.links || [];
  if (links.length) {
    box.appendChild(kbNode('div', 'kb-info-section', '双向链接（' + links.length + '）'));
    links.forEach(l => box.appendChild(kbNode('div', 'text-xs text-muted', '↗ ' + (typeof l === 'string' ? l : JSON.stringify(l)))));
  }
}

function kbUpdatePreview() {
  const ta = document.getElementById('kb-content');
  const box = document.getElementById('kb-md-preview');
  const stat = document.getElementById('kb-preview-stat');
  if (!ta || !box) return;
  const text = ta.value || '';
  if (window.renderMarkdownPreview) renderMarkdownPreview(box, text);
  if (!box.childNodes.length) box.appendChild(kbNode('div', 'text-xs text-muted', '开始输入 Markdown，右侧会实时预览标题、列表、代码块、[[双向链接]] 与 #标签。'));
  if (stat) stat.textContent = fmtInt(text.length) + ' 字符';
}

function kbSchedulePreview() {
  const st = document.getElementById('kb-doc-state');
  if (st && !KBUI.readOnly) st.textContent = '编辑中 · ' + (((document.getElementById('kb-name') || {}).value || '未命名').trim() || '未命名');
  if (KBUI.previewTimer) clearTimeout(KBUI.previewTimer);
  KBUI.previewTimer = setTimeout(kbUpdatePreview, 180);
}

function kbSetReadOnly(ro) {
  KBUI.readOnly = !!ro;
  ['kb-name', 'kb-cat', 'kb-tags', 'kb-content'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.readOnly = KBUI.readOnly;
  });
  const save = document.querySelector('.kb-editor-actions [data-tsg-click="kbIngest"]');
  if (save) {
    save.disabled = KBUI.readOnly;
    save.title = KBUI.readOnly ? '内置知识只读，不能修改' : '';
  }
  const nameEl = document.getElementById('kb-name');
  if (nameEl) nameEl.classList.toggle('is-readonly', KBUI.readOnly);
}

function kbResetEditor(focus) {
  KBUI.activeId = ''; KBUI.activeDoc = null;
  ['kb-name', 'kb-cat', 'kb-tags', 'kb-content'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; });
  const hid = document.getElementById('kb-edit-id'); if (hid) hid.value = '';
  const msg = document.getElementById('kb-ingest-msg'); if (msg) msg.textContent = '新条目：填写标题和正文后点击「保存条目」。';
  const st = document.getElementById('kb-doc-state'); if (st) st.textContent = '新建条目';
  kbSetReadOnly(false);
  kbUpdatePreview();
  kbRenderInfo();
  kbRenderList();
  if (focus) { const n = document.getElementById('kb-name'); if (n) n.focus(); }
}

async function kbOpenDoc(id) {
  if (!id) return;
  try {
    const e = await API.get('/api/kb/get?id=' + encodeURIComponent(id));
    KBUI.activeId = e.id || id;
    KBUI.activeDoc = e;
    const ro = !!e.builtin;
    const setVal = (id, v) => { const el = document.getElementById(id); if (el) el.value = v == null ? '' : String(v); };
    setVal('kb-name', e.name || '');
    setVal('kb-cat', e.category || '');
    setVal('kb-tags', (e.tags || []).join(', '));
    setVal('kb-content', e.content || '');
    const hid = document.getElementById('kb-edit-id'); if (hid) hid.value = ro ? '' : (e.id || id);
    kbSetReadOnly(ro);
    const st = document.getElementById('kb-doc-state');
    if (st) st.textContent = (e.name || e.id || id) + (ro ? ' · 内置只读' : ' · 编辑中');
    const msg = document.getElementById('kb-ingest-msg');
    if (msg) msg.textContent = ro ? '内置常识随版本提供，只读；可复制正文另存为自建条目。' : '修改后点击「保存条目」更新原条目。';
    kbUpdatePreview();
    kbRenderInfo();
    kbRenderList();
  } catch (err) {
    toast('读取条目失败：' + (err && err.message ? err.message : err), 'error');
  }
}

async function kbQuery() {
  const qEl = document.getElementById('kb-q');
  const box = document.getElementById('kb-qres');
  const tag = document.getElementById('kb-q-tag');
  if (!qEl || !box) return;
  const q = qEl.value.trim();
  if (!q) {
    box.replaceChildren();
    if (tag) tag.textContent = '支持 [[双向链接]]、#标签与 Markdown';
    kbRenderList();
    return;
  }
  box.replaceChildren(kbNode('div', 'skeleton kb-q-skeleton'));
  if (tag) tag.textContent = '正在检索…';
  try {
    const d = await API.post('/api/kb/query', { query: q, topK: 5 });
    const hits = d.hits || [];
    if (tag) tag.textContent = hits.length + ' 条命中 · ' + fmtInt(d.latencyMs) + 'ms';
    box.replaceChildren();
    if (!hits.length) {
      box.appendChild(kbNode('div', 'kb-empty text-xs text-muted', '没有命中。索引按词面切分，可换原文里的短词（如「审计」「删除」）再试。'));
      return;
    }
    hits.forEach(h => {
      const row = kbNode('button', 'kb-hit');
      row.type = 'button';
      row.dataset.tsgClick = 'kbEdit';
      row.dataset.tsgArg = h.entryId || '';
      row.appendChild(kbNode('span', 'kb-hit-title', h.title || h.entryId || '未命名'));
      row.appendChild(kbNode('span', 'kb-hit-text', h.text || ''));
      row.appendChild(kbNode('span', 'kb-hit-meta', '得分 ' + Number(h.score || 0).toFixed(2) + ' · 块 ' + (h.chunkId || '—')));
      box.appendChild(row);
    });
  } catch (e) {
    box.replaceChildren(kbNode('div', 'text-xs sec-ext-error', '检索失败：' + (e && e.message ? e.message : e)));
    if (tag) tag.textContent = '检索失败';
  }
}

async function kbIngest() {
  if (KBUI.readOnly) { toast('内置常识只读，不能修改', 'error'); return; }
  const get = id => ((document.getElementById(id) || {}).value || '');
  const name = get('kb-name').trim();
  const cat = get('kb-cat').trim() || 'general';
  const content = get('kb-content').trim();
  const tags = get('kb-tags').split(/[,，]/).map(x => x.trim()).filter(Boolean);
  const msg = document.getElementById('kb-ingest-msg');
  if (!name || !content) {
    if (msg) { msg.textContent = '标题和正文都要填写。'; msg.className = 'text-xs kb-save-msg is-error'; }
    return;
  }
  try {
    const editId = get('kb-edit-id').trim();
    const payload = { title: name, category: cat, content: content, tags: tags, level: 1, format: 'markdown' };
    if (editId) payload.id = editId;
    const d = await API.post('/api/kb/ingest', payload);
    const savedId = d.entryId || d.id || editId;
    if (msg) { msg.textContent = (editId ? '已更新 ' : '已入库 ') + savedId; msg.className = 'text-xs kb-save-msg is-ok'; }
    toast(editId ? '条目已更新' : '条目已入库', 'success');
    await initKB();
    if (savedId) await kbOpenDoc(savedId);
  } catch (e) {
    if (msg) { msg.textContent = '保存失败：' + (e && e.message ? e.message : e); msg.className = 'text-xs kb-save-msg is-error'; }
    toast('保存失败：' + (e && e.message ? e.message : e), 'error');
  }
}

async function kbReindex() {
  try {
    const d = await API.post('/api/kb/reindex', {});
    toast('索引已重建：' + fmtInt(d.entries) + ' 条条目 / ' + fmtInt((d.index || {}).chunks || 0) + ' 块', 'success');
    await initKB();
  } catch (e) { toast('重建失败：' + (e && e.message ? e.message : e), 'error'); }
}

async function kbDel(id) {
  if (!window.confirm('删掉「' + id + '」？这条和它的索引分块会一起消失。')) return;
  try {
    await API.post('/api/kb/delete', { id: id });
    if (KBUI.activeId === id) { KBUI.activeId = ''; KBUI.activeDoc = null; }
    toast('条目已删除', 'success');
    await initKB();
  } catch (e) { toast('删除失败：' + (e && e.message ? e.message : e), 'error'); }
}

async function kbImportFiles(fileList) {
  const list = Array.prototype.slice.call(fileList || []);
  if (!list.length) return;
  const msg = document.getElementById('kb-md-msg');
  if (msg) msg.textContent = '正在读取 ' + list.length + ' 个 Markdown 文件…';
  try {
    const files = [];
    for (const f of list) files.push({ name: f.name, content: await f.text() });
    const d = await API.post('/api/kb/markdown/import', { files: files, category: '' });
    if (msg) msg.textContent = '已导入 ' + fmtInt(d.count) + ' 条 Markdown（YAML frontmatter / [[双向链接]] / #标签已解析）';
    toast('已导入 ' + fmtInt(d.count) + ' 条 Markdown', 'success');
    await initKB();
  } catch (e) {
    if (msg) msg.textContent = '导入失败：' + (e && e.message ? e.message : e);
    toast('导入失败：' + (e && e.message ? e.message : e), 'error');
  }
}

async function initKB() {
  const listEl = document.getElementById('kb-idx-list');
  if (!listEl) return;
  const qEl = document.getElementById('kb-q');
  const fileEl = document.getElementById('kb-md-file');
  const importBtn = document.getElementById('kb-md-import-btn');
  const newBtn = document.getElementById('kb-new-btn');
  const prevBtn = document.getElementById('kb-md-preview-btn');
  const contentEl = document.getElementById('kb-content');
  const catEl = document.getElementById('kb-cat-filter');
  if (newBtn) newBtn.addEventListener('click', () => kbResetEditor(true));
  if (importBtn && fileEl) importBtn.addEventListener('click', () => fileEl.click());
  if (fileEl) fileEl.addEventListener('change', async () => {
    await kbImportFiles(fileEl.files);
    fileEl.value = '';
  });
  if (prevBtn) prevBtn.addEventListener('click', kbUpdatePreview);
  if (contentEl) contentEl.addEventListener('input', kbSchedulePreview);
  if (qEl) {
    qEl.addEventListener('input', kbRenderList);
    qEl.addEventListener('keydown', ev => { if (ev.key === 'Enter') { ev.preventDefault(); kbQuery(); } });
  }
  if (catEl) catEl.addEventListener('change', () => { KBUI.category = catEl.value; kbRenderList(); });
  if (window._kbBind3D) window._kbBind3D();
  try {
    const [st, docs] = await Promise.all([API.get('/api/kb/stats'), API.get('/api/kb/docs')]);
    KBUI.stats = st || null;
    KBUI.docs = (docs && docs.docs) || [];
  } catch (e) {
    KBUI.stats = null; KBUI.docs = [];
    listEl.replaceChildren(kbNode('div', 'text-xs sec-ext-error', '读取知识库失败：' + (e && e.message ? e.message : e)));
    return;
  }
  const idxTag = document.getElementById('kb-idx-tag');
  if (idxTag) idxTag.textContent = KBUI.docs.length + ' 条';
  kbRenderMetrics();
  kbRenderFilter();
  kbRenderList();
  const stillThere = KBUI.activeId && KBUI.docs.some(d => d.id === KBUI.activeId);
  if (stillThere) await kbOpenDoc(KBUI.activeId);
  else if (KBUI.docs.length) await kbOpenDoc(KBUI.docs[0].id);
  else kbResetEditor(false);
  if (window._kb3dMarkDirty) window._kb3dMarkDirty();
}

window._kbQuery = kbQuery;
window._kbIngest = kbIngest;
window._kbReindex = kbReindex;
window._kbDel = kbDel;
window._kbEdit = kbOpenDoc;
window.renderKB = renderKB;
window.initKB = initKB;