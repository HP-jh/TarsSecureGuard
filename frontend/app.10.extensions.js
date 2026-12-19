'use strict';
/* TarsSecureGuard UI — 模块 10：设置页模块/插件管理、知识库 Markdown 扩展（v5.5.95）
   只使用 DOM API + textContent 构建动态内容，不新增 innerHTML 赋值。 */

function extEl(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function renderModuleSettingsCard() {
  return `
    <details class="card settings-fold" style="margin-bottom:14px">
      <summary class="card-header" style="margin-bottom:0"><div class="card-title"><span class="dot"></span>模块与插件</div>
        <span class="text-xs text-muted">像手机“应用管理”：不熟可保持默认，点开查看</span></summary>
      <div style="margin-top:10px">
        <p class="text-xs text-muted" style="margin:0 0 8px">把网关当成一部手机，这里是“应用管理”：安全底座和核心入口不能关；其他功能可以按需开关。外部开发者安装的插件也会出现在这里，并按插件自带的说明自动生成设置项。</p>
        <div id="settings-modules-body"><div class="skeleton" style="height:14px;width:60%;margin:10px 0"></div></div>
      </div>
    </details>`;
}

function extModuleSwitch(m, locked) {
  const label = extEl('label', 'switch');
  label.title = locked ? (m.lockReason || '强制加载，不可关闭') : '开关模块';
  const input = document.createElement('input');
  input.type = 'checkbox';
  input.checked = !!m.enabled;
  input.disabled = !!locked;
  input.dataset.moduleToggle = m.id;
  const slider = extEl('span', 'switch-slider');
  label.appendChild(input);
  label.appendChild(slider);
  return label;
}

function extPluginForm(m, isPlugin) {
  const schema = Array.isArray(m.settingsSchema) ? m.settingsSchema : [];
  const wrap = extEl('div', '');
  wrap.style.cssText = 'margin-top:8px;padding-top:8px;border-top:1px dashed var(--c-border)';
  if (!isPlugin) return null;
  if (!schema.length) {
    wrap.appendChild(extEl('div', 'text-xs text-muted', '该插件未声明 settings schema；可在 manifest 的 settings 中声明后自动生成表单。'));
    return wrap;
  }
  const values = m.settings || {};
  schema.forEach(function(s) {
    const field = extEl('div', 'form-group');
    field.style.marginBottom = '8px';
    const lab = extEl('label', 'form-label', (s.label || s.key) + (s.description ? ' · ' + s.description : ''));
    field.appendChild(lab);
    let ctrl;
    const cur = values[s.key];
    const sensitive = s.sensitive || s.type === 'password';
    if (s.type === 'boolean') {
      ctrl = document.createElement('input');
      ctrl.type = 'checkbox';
      ctrl.checked = !!cur;
    } else if (s.type === 'select') {
      ctrl = document.createElement('select');
      ctrl.className = 'input';
      (s.options || []).forEach(function(o) {
        const opt = document.createElement('option');
        const ov = o && Object.prototype.hasOwnProperty.call(o, 'value') ? o.value : o;
        opt.value = String(ov);
        opt.textContent = (o && o.label) ? o.label : String(ov);
        if (String(ov) === String(cur === undefined || cur === null ? '' : cur)) opt.selected = true;
        ctrl.appendChild(opt);
      });
    } else if (s.type === 'text') {
      ctrl = document.createElement('textarea');
      ctrl.className = 'input';
      ctrl.rows = 2;
      ctrl.value = cur === undefined || cur === null ? '' : String(cur);
    } else {
      ctrl = document.createElement('input');
      ctrl.className = 'input';
      ctrl.type = s.type === 'number' ? 'number' : (s.type === 'password' ? 'password' : 'text');
      if (s.type === 'number') ctrl.step = 'any';
      if (s.min !== undefined && s.min !== null) ctrl.min = String(s.min);
      if (s.max !== undefined && s.max !== null) ctrl.max = String(s.max);
      if (sensitive) {
        ctrl.value = '';
        ctrl.placeholder = (cur === '[已隐藏]' || cur === true || (cur && String(cur).length)) ? '已保存，留空保持不变' : (s.placeholder || '输入敏感值');
      } else {
        ctrl.value = cur === undefined || cur === null ? (s.default !== undefined ? String(s.default) : '') : String(cur);
        if (s.placeholder) ctrl.placeholder = s.placeholder;
      }
    }
    ctrl.dataset.settingKey = s.key;
    ctrl.dataset.settingType = s.type || 'string';
    ctrl.dataset.settingSensitive = sensitive ? '1' : '0';
    field.appendChild(ctrl);
    wrap.appendChild(field);
  });
  const act = extEl('div', '');
  act.style.cssText = 'display:flex;gap:8px;align-items:center;margin-top:6px';
  const save = extEl('button', 'btn btn-primary btn-sm', '保存插件设置');
  const msg = extEl('span', 'text-xs text-muted', '');
  save.addEventListener('click', async function() {
    const payload = {};
    let bad = '';
    wrap.querySelectorAll('[data-setting-key]').forEach(function(el) {
      const key = el.dataset.settingKey;
      const type = el.dataset.settingType;
      const sens = el.dataset.settingSensitive === '1';
      if (type === 'boolean') { payload[key] = !!el.checked; return; }
      if (sens && el.value === '') return;
      if (type === 'number') {
        if (el.value === '') return;
        const n = Number(el.value);
        if (isNaN(n)) { bad = key + ' 需要数字'; return; }
        payload[key] = n;
      } else {
        payload[key] = el.value;
      }
    });
    if (bad) { msg.textContent = bad; return; }
    msg.textContent = '保存中…';
    try {
      await API.post('/api/admin/modules/settings', { id: m.id, settings: payload });
      toast('插件设置已保存并热下发', 'success');
      refreshModuleViews();
    } catch (e) {
      msg.textContent = '保存失败：' + (e && e.message ? e.message : e);
    }
  });
  act.appendChild(save);
  act.appendChild(msg);
  wrap.appendChild(act);
  return wrap;
}

function extModuleRow(m, includeSettings) {
  const row = extEl('div', '');
  row.style.cssText = 'display:flex;justify-content:space-between;gap:12px;align-items:flex-start;padding:10px 0;border-bottom:1px solid var(--c-border)';
  const left = extEl('div', '');
  left.style.minWidth = '0';
  const nameLine = extEl('div', 'text-sm');
  nameLine.style.cssText = 'font-weight:600;display:flex;gap:6px;align-items:center;flex-wrap:wrap';
  nameLine.appendChild(extEl('span', '', m.name || m.id));
  if (m.source === 'plugin') nameLine.appendChild(extEl('span', 'tag tag-blue', '插件'));
  if (m.version) nameLine.appendChild(extEl('span', 'tag', m.version));
  if (m.category) nameLine.appendChild(extEl('span', 'tag', m.category));
  if (m.locked) nameLine.appendChild(extEl('span', 'tag tag-red', '强制加载'));
  if (m.source === 'plugin') {
    if (m.running) nameLine.appendChild(extEl('span', 'tag tag-green', '运行中'));
    else if (m.enabled) nameLine.appendChild(extEl('span', 'tag tag-yellow', m.rejectedReason || m.state || '未运行'));
    else nameLine.appendChild(extEl('span', 'tag', '已停用'));
  } else if (m.enabled) {
    nameLine.appendChild(extEl('span', 'tag tag-green', '已开启'));
  } else {
    nameLine.appendChild(extEl('span', 'tag tag-yellow', '已关闭'));
  }
  left.appendChild(nameLine);
  if (m.description) {
    const desc = extEl('div', 'text-xs text-muted', m.description);
    desc.style.marginTop = '2px';
    left.appendChild(desc);
  }
  if (m.locked && m.lockReason) {
    const why = extEl('div', 'text-xs text-muted', '不可关闭：' + m.lockReason);
    why.style.marginTop = '2px';
    left.appendChild(why);
  }
  if (m.source === 'plugin' && m.lastError) {
    const err = extEl('div', 'text-xs', '最近错误：' + m.lastError);
    err.style.color = 'var(--c-accent-red)';
    err.style.marginTop = '2px';
    left.appendChild(err);
  }
  if (includeSettings && m.source === 'plugin') {
    const form = extPluginForm(m, true);
    if (form) left.appendChild(form);
  }
  row.appendChild(left);
  const right = extEl('div', '');
  right.style.whiteSpace = 'nowrap';
  right.appendChild(extModuleSwitch(m, m.locked));
  row.appendChild(right);
  return row;
}

function extPluginHelp(d) {
  const card = extEl('div', '');
  card.style.cssText = 'margin-top:10px;padding:10px 12px;border:1px dashed var(--c-border);border-radius:10px';
  card.appendChild(extEl('div', 'text-sm', '添加外部插件模块'));
  const dir = (d && d.pluginDir) ? d.pluginDir : 'modules.d';
  const p1 = extEl('div', 'text-xs text-muted', '在 ' + dir + '/ 放入 {id}.json 与 {id}/ 下的可执行 artifact；manifest 支持 name/version/description/category/artifact/command 以及 settings schema（string/text/password/number/boolean/select，支持 label、default、options、min、max、sensitive）。');
  p1.style.marginTop = '4px';
  const p2 = extEl('div', 'text-xs text-muted', '把 artifact 的 SHA-256 写入 config.json 的 sidecar.modules.<id>.sha256 才会加载；详情见 docs/PLUGIN_MODULES.md。');
  p2.style.marginTop = '4px';
  card.appendChild(p1);
  card.appendChild(p2);
  return card;
}

function renderModulesInto(box, d, opts) {
  box.replaceChildren();
  const mods = Array.isArray(d.modules) ? d.modules : [];
  const onlyPlugins = !!(opts && opts.onlyPlugins);
  const withForms = !(opts && opts.onlyPlugins);
  const builtins = onlyPlugins ? [] : mods.filter(function(m) { return m.source !== 'plugin'; });
  const plugins = mods.filter(function(m) { return m.source === 'plugin'; });
  if (!onlyPlugins && builtins.length) {
    const head = extEl('div', 'text-xs text-muted', '内置模块（' + builtins.length + '）');
    head.style.margin = '4px 0';
    box.appendChild(head);
    builtins.forEach(function(m) { box.appendChild(extModuleRow(m, false)); });
  }
  const ph = extEl('div', 'text-xs text-muted', '外部插件（' + plugins.length + '）');
  ph.style.margin = onlyPlugins ? '4px 0' : '12px 0 4px';
  box.appendChild(ph);
  if (plugins.length) {
    plugins.forEach(function(m) { box.appendChild(extModuleRow(m, withForms)); });
  } else {
    const empty = extEl('div', 'text-xs text-muted', '还没有外部插件模块；按下面说明放入 modules.d 后会出现在这里。');
    empty.style.padding = '8px 0';
    box.appendChild(empty);
  }
  box.appendChild(extPluginHelp(d));
  if (window._bindModuleToggles) window._bindModuleToggles(box);
}

window._bindModuleToggles = function(root) {
  (root || document).querySelectorAll('input[data-module-toggle]').forEach(function(input) {
    input.addEventListener('change', async function() {
      const id = input.dataset.moduleToggle;
      try {
        await API.post('/api/admin/modules', { id: id, enabled: !!input.checked });
        toast('模块 ' + id + (input.checked ? ' 已开启' : ' 已关闭'), 'success');
        refreshModuleViews();
      } catch (e) {
        input.checked = !input.checked;
        toast('切换失败：' + (e && e.message ? e.message : e), 'error');
      }
    });
  });
};

async function refreshModuleViews() {
  if (document.getElementById('settings-modules-body')) {
    await window._initModuleSettingsCard();
  }
  if (document.getElementById('modules-body')) {
    await initModules();
  }
}

window._initModuleSettingsCard = async function() {
  const box = document.getElementById('settings-modules-body');
  if (!box) return;
  let d;
  try { d = await API.get('/api/admin/modules'); }
  catch (e) {
    box.replaceChildren(extEl('div', 'text-xs text-muted', '读取模块失败：' + (e && e.message ? e.message : e)));
    return;
  }
  renderModulesInto(box, d, { onlyPlugins: false });
};

window._renderModulesExtra = function(d) {
  const box = document.getElementById('modules-extra');
  if (!box) return;
  renderModulesInto(box, d || { modules: [] }, { onlyPlugins: true });
};

// ---------------- 知识库 Markdown 扩展 ----------------
function appendMarkdownInline(parent, text) {
  const re = /(\*\*[^*]+\*\*|`[^`]+`|\[\[[^\]]+\]\]|(?:^|\s)#[^\s#]+)/g;
  let last = 0, m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    const tok = m[0];
    if (tok.indexOf('**') === 0) {
      parent.appendChild(extEl('strong', '', tok.slice(2, -2)));
    } else if (tok.charAt(0) === '`') {
      const c = extEl('code', '', tok.slice(1, -1));
      c.style.cssText = 'background:var(--c-bg-3);padding:1px 4px;border-radius:4px';
      parent.appendChild(c);
    } else if (tok.indexOf('[[') === 0) {
      let inner = tok.slice(2, -2);
      const cut = inner.indexOf('|');
      let target = cut >= 0 ? inner.slice(0, cut) : inner;
      const alias = cut >= 0 ? inner.slice(cut + 1) : target;
      const s = extEl('span', 'tag', '↗ ' + alias);
      s.title = '双向链接：' + target;
      s.style.margin = '0 2px';
      parent.appendChild(s);
    } else {
      const lead = tok.charAt(0) === ' ' ? ' ' : '';
      if (lead) parent.appendChild(document.createTextNode(lead));
      const tag = tok.trim().slice(1);
      const s = extEl('span', 'tag', '#' + tag);
      s.style.margin = '0 2px';
      parent.appendChild(s);
    }
    last = re.lastIndex;
  }
  if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
}

function renderMarkdownPreview(box, src) {
  box.replaceChildren();
  const raw = String(src || '');
  if (!raw.trim()) {
    box.appendChild(extEl('div', 'text-xs text-muted', '编辑器里还没有内容'));
    return;
  }
  let body = raw.replace(/^\ufeff/, '');
  if (body.indexOf('---\n') === 0) {
    const end = body.indexOf('\n---', 4);
    if (end >= 0) {
      const fm = body.slice(4, end).trim();
      const meta = extEl('div', 'text-xs text-muted', 'YAML frontmatter：' + fm.replace(/\s*\n\s*/g, ' · '));
      meta.style.marginBottom = '6px';
      box.appendChild(meta);
      body = body.slice(end + 4).replace(/^\n/, '');
    }
  }
  const out = extEl('div', 'text-sm');
  const lines = body.split(/\r?\n/);
  let inCode = false, codeLines = [], pre = null, code = null;
  lines.forEach(function(line) {
    if (/^```/.test(line.trim())) {
      if (!inCode) {
        inCode = true; codeLines = [];
        pre = document.createElement('pre');
        pre.style.cssText = 'background:var(--c-bg-3);padding:8px 10px;border-radius:8px;overflow:auto';
        code = document.createElement('code');
        pre.appendChild(code);
      } else {
        code.textContent = codeLines.join('\n');
        out.appendChild(pre);
        inCode = false; pre = null; code = null;
      }
      return;
    }
    if (inCode) { codeLines.push(line); return; }
    const t = line.trim();
    if (!t) return;
    let node;
    const hm = t.match(/^(#{1,6})\s+(.*)$/);
    if (hm) {
      node = extEl('div', '');
      node.style.cssText = 'font-weight:650;font-size:' + (hm[1].length <= 2 ? '16px' : '14px') + ';margin:6px 0 2px';
      appendMarkdownInline(node, hm[2]);
    } else if (/^[-*]\s+/.test(t)) {
      node = extEl('div', '');
      node.style.cssText = 'padding-left:12px;margin:2px 0';
      node.appendChild(document.createTextNode('• '));
      appendMarkdownInline(node, t.replace(/^[-*]\s+/, ''));
    } else if (/^>\s?/.test(t)) {
      node = extEl('div', 'text-muted');
      node.style.cssText = 'border-left:3px solid var(--c-border);padding-left:8px;margin:4px 0';
      appendMarkdownInline(node, t.replace(/^>\s?/, ''));
    } else if (/^---+$/.test(t)) {
      node = document.createElement('hr');
    } else {
      node = extEl('div', '');
      node.style.margin = '3px 0';
      appendMarkdownInline(node, t);
    }
    out.appendChild(node);
  });
  if (inCode && code) {
    code.textContent = codeLines.join('\n');
    out.appendChild(pre);
  }
  box.appendChild(out);
}

window._initKBMDExtra = function() {
  const file = document.getElementById('kb-md-file');
  const btn = document.getElementById('kb-md-import-btn');
  const prevBtn = document.getElementById('kb-md-preview-btn');
  const prevBox = document.getElementById('kb-md-preview');
  const msg = document.getElementById('kb-md-msg');
  if (msg && window.__kbMdNotice) {
    msg.textContent = window.__kbMdNotice;
    window.__kbMdNotice = '';
  }
  if (btn && file) {
    btn.addEventListener('click', function() { file.click(); });
    file.addEventListener('change', async function() {
      const list = Array.prototype.slice.call(file.files || []);
      if (!list.length) return;
      if (msg) msg.textContent = '正在读取 ' + list.length + ' 个 Markdown 文件…';
      try {
        const files = [];
        for (const f of list) files.push({ name: f.name, content: await f.text() });
        const d = await API.post('/api/kb/markdown/import', { files: files, category: '' });
        window.__kbMdNotice = '已导入 ' + fmtInt(d.count) + ' 条 Markdown（YAML frontmatter / [[双向链接]] / #标签已解析）';
        toast('已导入 ' + fmtInt(d.count) + ' 条 Markdown', 'success');
        await initKB();
      } catch (e) {
        if (msg) msg.textContent = '导入失败：' + (e && e.message ? e.message : e);
        toast('导入失败：' + (e && e.message ? e.message : e), 'error');
      } finally { file.value = ''; }
    });
  }
  if (prevBtn && prevBox) {
    prevBtn.addEventListener('click', function() {
      const ta = document.getElementById('kb-content');
      renderMarkdownPreview(prevBox, ta ? ta.value : '');
    });
  }
  if (prevBox && !prevBox.childNodes.length) {
    const hint = extEl('div', 'text-xs text-muted', '点击「预览 Markdown」可安全预览编辑器中的标题、列表、代码块、**加粗**、[[双向链接]] 与 #标签。');
    prevBox.appendChild(hint);
  }
};

window._kbExportMd = async function(target) {
  const msg = document.getElementById('kb-md-msg');
  if (msg) msg.textContent = '正在打包 ' + (target === 'notion' ? 'Notion' : 'Obsidian') + ' 导出包…';
  try {
    const d = await API.post('/api/kb/markdown/export', { target: target || 'obsidian' });
    const bin = atob(d.base64 || '');
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const blob = new Blob([bytes], { type: d.mime || 'application/zip' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = d.filename || ('tsg-kb-' + (target || 'obsidian') + '.zip');
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function() { URL.revokeObjectURL(url); }, 5000);
    toast('已导出 ' + fmtInt(d.count) + ' 条（' + d.filename + '）', 'success');
    if (msg) msg.textContent = d.instructions || '';
  } catch (e) {
    if (msg) msg.textContent = '导出失败：' + (e && e.message ? e.message : e);
    toast('导出失败：' + (e && e.message ? e.message : e), 'error');
  }
};

window._kbEdit = async function(id) {
  try {
    const e = await API.get('/api/kb/get?id=' + encodeURIComponent(id));
    if (e.builtin) { toast('内置常识只读，不能编辑', 'error'); return; }
    document.getElementById('kb-name').value = e.name || '';
    document.getElementById('kb-cat').value = e.category || '';
    document.getElementById('kb-content').value = e.content || '';
    document.getElementById('kb-tags').value = (e.tags || []).join(', ');
    const hid = document.getElementById('kb-edit-id'); if (hid) hid.value = e.id || id;
    const msg = document.getElementById('kb-ingest-msg');
    if (msg) msg.textContent = '正在编辑：' + (e.name || id) + '（保存将更新原条目，支持 Markdown）';
    const ta = document.getElementById('kb-content');
    if (ta) ta.scrollIntoView({ behavior: 'smooth', block: 'center' });
  } catch (err) {
    toast('读取条目失败：' + (err && err.message ? err.message : err), 'error');
  }
};
