'use strict';
/* v5.8.0：本机身份改名 + 目标仓库 MCP 自动发现（扫描 → 自检 → 落地 → 接入验证）。
   动态区域全部使用 DOM API + textContent 构建，不新增 HTML 字符串拼接。 */

let mcpDiscScan = null;
let mcpDiscBusy = false;

function mcpDiscEl(id) { return document.getElementById(id); }
function mcpDiscClear(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }
function mcpDiscNode(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}
function mcpDiscButton(label, cls) {
  const b = document.createElement('button');
  b.className = 'btn ' + (cls || 'btn-ghost') + ' btn-sm';
  b.textContent = label;
  return b;
}
function mcpDiscTag(text, color) {
  const t = mcpDiscNode('span', 'tag' + (color ? ' tag-' + color : ''), text);
  return t;
}

function renderMCPDiscovery() {
  const listBox = mcpDiscEl('mcp-disc-list');
  if (!listBox) return;
  const status = mcpDiscEl('mcp-disc-result');
  const tag = mcpDiscEl('mcp-disc-tag');
  if (status && mcpDiscScan) {
    const sc = mcpDiscScan.selfCheck || {};
    const sm = mcpDiscScan.summary || {};
    const bits = [];
    bits.push('仓库自检 ' + (sc.ok ? '通过' : '未通过'));
    bits.push('文件 ' + (sc.files || 0) + ' 个');
    bits.push('候选 ' + (sm.total || 0) + ' 个');
    bits.push('可自动验证 ' + (sm.executable || 0) + ' 个');
    if (sc.license) bits.push('许可证：' + sc.license);
    if (mcpDiscScan.gitHead) bits.push('commit ' + String(mcpDiscScan.gitHead).slice(0, 10));
    status.textContent = bits.join(' · ') + '。以下候选来自声明文件静态解析，安装前不会执行仓库代码。';
  }
  if (tag && !mcpDiscBusy && !mcpDiscScan) tag.textContent = '';
  mcpDiscClear(listBox);

  if (mcpDiscScan) {
    const wrap = mcpDiscNode('div', '', '');
    wrap.style.marginTop = '10px';
    const sc = mcpDiscScan.selfCheck || {};
    (sc.issues || []).forEach(function(it) {
      const row = mcpDiscNode('div', 'text-xs', '⚠️ ' + it);
      row.style.color = 'var(--c-accent-red, #f85149)';
      row.style.margin = '4px 0';
      wrap.appendChild(row);
    });
    (sc.warnings || []).forEach(function(it) {
      const row = mcpDiscNode('div', 'text-xs text-muted', '提示：' + it);
      row.style.margin = '3px 0';
      wrap.appendChild(row);
    });
    const cands = mcpDiscScan.candidates || [];
    if (!cands.length && sc.ok) {
      wrap.appendChild(mcpDiscNode('div', 'text-xs text-muted', '仓库里有 MCP 声明文件，但没有解析出候选服务。'));
    }
    cands.forEach(function(c) {
      const card = mcpDiscNode('div', '', '');
      card.style.cssText = 'padding:10px 12px;margin-top:8px;border:1px solid var(--c-border,#2a2e36);border-radius:10px;background:var(--c-bg-2,rgba(255,255,255,.02))';
      const head = mcpDiscNode('div', '', '');
      head.style.cssText = 'display:flex;align-items:center;gap:8px;flex-wrap:wrap';
      head.appendChild(mcpDiscNode('span', 'text-sm', c.name || '未命名'));
      head.appendChild(mcpDiscNode('span', 'text-xs text-muted', (c.source || '') + ' · ' + (c.transport || 'unknown')));
      if (c.executable && !c.blocked) head.appendChild(mcpDiscTag('可自动验证', 'green'));
      else if (c.blocked) head.appendChild(mcpDiscTag('安全审查拒绝', 'red'));
      else head.appendChild(mcpDiscTag('仅线索/需人工', 'yellow'));
      card.appendChild(head);
      if (c.description) {
        const d = mcpDiscNode('div', 'text-xs text-muted', c.description);
        d.style.marginTop = '4px';
        card.appendChild(d);
      }
      if (c.command) {
        const cmd = mcpDiscNode('div', 'text-xs', '启动：' + c.command + (c.args && c.args.length ? ' ' + c.args.join(' ') : ''));
        cmd.style.cssText = 'margin-top:4px;font-family:ui-monospace,monospace;word-break:break-all';
        card.appendChild(cmd);
      }
      if (c.url) {
        const u = mcpDiscNode('div', 'text-xs text-muted', '地址：' + c.url);
        u.style.marginTop = '4px'; u.style.wordBreak = 'break-all';
        card.appendChild(u);
      }
      (c.risks || []).forEach(function(r) {
        const rr = mcpDiscNode('div', 'text-xs', '风险：' + r);
        rr.style.cssText = 'margin-top:3px;color:#d29922';
        card.appendChild(rr);
      });
      (c.notes || []).forEach(function(n) {
        const nn = mcpDiscNode('div', 'text-xs text-muted', '说明：' + n);
        nn.style.marginTop = '3px';
        card.appendChild(nn);
      });
      if (c.blocked) {
        const bl = mcpDiscNode('div', 'text-xs', '拒绝原因：' + c.blocked);
        bl.style.cssText = 'margin-top:4px;color:var(--c-accent-red,#f85149)';
        card.appendChild(bl);
      }
      const foot = mcpDiscNode('div', '', '');
      foot.style.cssText = 'margin-top:8px;display:flex;gap:6px;flex-wrap:wrap';
      if (c.executable && !c.blocked) {
        const btn = document.createElement('button');
        btn.className = 'btn btn-primary btn-sm';
        btn.setAttribute('data-tsg-click', 'mcpDiscInstall');
        btn.setAttribute('data-tsg-arg', String(mcpDiscScan.scanId) + ':' + String(c.id));
        btn.textContent = '落地到固定目录并测试接入';
        if (mcpDiscBusy) btn.disabled = true;
        foot.appendChild(btn);
      }
      if (c.envKeys && c.envKeys.length) {
        foot.appendChild(mcpDiscNode('span', 'text-xs text-muted', '声明环境变量：' + c.envKeys.join(', ') + '（不会读取/保存值）'));
      }
      card.appendChild(foot);
      wrap.appendChild(card);
    });
    listBox.appendChild(wrap);
  }
}

function renderMCPInstalled(packages, meta) {
  const listBox = mcpDiscEl('mcp-disc-list');
  if (!listBox) return;
  const tag = mcpDiscEl('mcp-disc-tag');
  const wrap = mcpDiscNode('div', '', '');
  wrap.style.marginTop = '14px';
  const title = mcpDiscNode('div', 'text-sm', '固定板块 · 已落地 MCP 包（' + packages.length + '）');
  title.style.fontWeight = '600';
  wrap.appendChild(title);
  const hint = mcpDiscNode('div', 'text-xs text-muted',
    '保存位置：' + ((meta && meta.fixedDir) || 'mcp-discovered/') + '。只有通过真实 tools/list 握手并成功写入网关的包才标记“已验证”。');
  hint.style.margin = '4px 0 8px';
  wrap.appendChild(hint);
  if (!packages.length) {
    wrap.appendChild(mcpDiscNode('div', 'text-xs text-muted', '还没有落地任何 MCP 包。'));
  }
  packages.forEach(function(p) {
    const card = mcpDiscNode('div', '', '');
    card.style.cssText = 'padding:10px 12px;margin-top:8px;border:1px solid var(--c-border,#2a2e36);border-radius:10px';
    const head = mcpDiscNode('div', '', '');
    head.style.cssText = 'display:flex;align-items:center;gap:8px;flex-wrap:wrap';
    head.appendChild(mcpDiscNode('span', 'text-sm', p.name || p.id));
    if (p.status === 'verified') head.appendChild(mcpDiscTag('已验证', 'green'));
    else if (p.status === 'installed') head.appendChild(mcpDiscTag('已落地 · 待启用模块', 'yellow'));
    else head.appendChild(mcpDiscTag('未通过', 'red'));
    if (p.registeredName) head.appendChild(mcpDiscNode('span', 'text-xs text-muted', '网关名：' + p.registeredName));
    card.appendChild(head);
    const src = mcpDiscNode('div', 'text-xs text-muted', '来源：' + (p.source || '') + (p.gitHead ? ' @ ' + String(p.gitHead).slice(0, 10) : ''));
    src.style.cssText = 'margin-top:4px;word-break:break-all';
    card.appendChild(src);
    const tc = p.test && p.test.toolCount !== undefined ? p.test.toolCount : ((p.test && p.test.tools) ? p.test.tools.length : 0);
    const dirLine = mcpDiscNode('div', 'text-xs text-muted',
      '目录：mcp-discovered/' + (p.dir || '') + ' · 工具 ' + tc + ' 个' + (p.test && p.test.durationMs !== undefined ? ' · 耗时 ' + p.test.durationMs + 'ms' : '') +
      (p.test && p.test.pingOk ? ' · ping ✓' : ''));
    dirLine.style.marginTop = '4px';
    card.appendChild(dirLine);
    if (p.test && p.test.tools && p.test.tools.length) {
      const tools = mcpDiscNode('div', 'text-xs', '工具：' + p.test.tools.map(function(t) { return t.name; }).join('、'));
      tools.style.cssText = 'margin-top:4px;word-break:break-all';
      card.appendChild(tools);
    }
    if (p.error) {
      const err = mcpDiscNode('div', 'text-xs', '失败原因：' + p.error);
      err.style.cssText = 'margin-top:4px;color:var(--c-accent-red,#f85149);word-break:break-word';
      card.appendChild(err);
    }
    if (p.message) {
      const msg = mcpDiscNode('div', 'text-xs text-muted', p.message);
      msg.style.marginTop = '4px';
      card.appendChild(msg);
    }
    const foot = mcpDiscNode('div', '', '');
    foot.style.cssText = 'margin-top:8px;display:flex;gap:6px;flex-wrap:wrap';
    if (p.registeredName) {
      const testBtn = mcpDiscButton('经网关重新测试', 'btn-ghost');
      testBtn.setAttribute('data-tsg-click', 'mcpDiscTest');
      testBtn.setAttribute('data-tsg-arg', String(p.id));
      foot.appendChild(testBtn);
    }
    const delBtn = mcpDiscButton('删除', 'btn-ghost');
    delBtn.setAttribute('data-tsg-click', 'mcpDiscRemove');
    delBtn.setAttribute('data-tsg-arg', String(p.id));
    foot.appendChild(delBtn);
    card.appendChild(foot);
    wrap.appendChild(card);
  });
  listBox.appendChild(wrap);
  if (tag) {
    const verified = packages.filter(function(p) { return p.status === 'verified'; }).length;
    tag.textContent = packages.length + ' 个包 · 已验证 ' + verified + (meta && meta.moduleEnabled === false ? ' · mcpExternal 模块未启用' : '');
  }
}

async function refreshMCPDiscovery() {
  let data = null;
  try { data = await API.get('/api/admin/mcp/discover/list', { fresh: true }); } catch (e) {
    const st = mcpDiscEl('mcp-disc-result');
    if (st) st.textContent = '读取已落地列表失败：' + (e && e.message ? e.message : e);
    return;
  }
  renderMCPInstalled((data && data.packages) || [], data || {});
  if (!mcpDiscScan) renderMCPDiscovery();
}
async function initMCPDiscovery() {
  const box = mcpDiscEl('mcp-disc-list');
  if (!box) return;
  await refreshMCPDiscovery();
}

async function mcpScan() {
  if (mcpDiscBusy) return;
  const input = mcpDiscEl('mcp-disc-src');
  const raw = input ? input.value.trim() : '';
  const st = mcpDiscEl('mcp-disc-result');
  if (!raw) { if (st) st.textContent = '请先填写 GitHub 仓库地址或本机仓库目录路径。'; return; }
  mcpDiscBusy = true;
  if (st) st.textContent = '正在扫描仓库并做安全检查（远程仓库会浅克隆，可能需要几十秒）…';
  const isURL = /^(https?|ssh|git):\/\//i.test(raw) || /^git@[^:]+:/i.test(raw);
  const payload = isURL ? { repoUrl: raw } : { repoPath: raw };
  try {
    const res = await API.post('/api/admin/mcp/discover/scan', payload);
    mcpDiscScan = res;
    mcpDiscBusy = false;
    await refreshMCPDiscovery();
    renderMCPDiscovery();
  } catch (e) {
    mcpDiscBusy = false;
    mcpDiscScan = null;
    if (st) st.textContent = '扫描失败：' + (e && (e.detail || e.message) ? (e.detail || e.message) : e);
  }
}

async function mcpDiscInstall(arg) {
  if (mcpDiscBusy || !arg) return;
  const parts = String(arg).split(':');
  const scanId = parts[0];
  const candidateId = parts.slice(1).join(':');
  mcpDiscBusy = true;
  const st = mcpDiscEl('mcp-disc-result');
  if (st) st.textContent = '正在落地到固定目录并执行 MCP 握手探测（initialize / tools/list）…';
  renderMCPDiscovery();
  try {
    const res = await API.post('/api/admin/mcp/discover/install', { scanId: scanId, candidateId: candidateId });
    mcpDiscBusy = false;
    if (res && res.package && res.package.status === 'failed') {
      if (st) st.textContent = '未通过接入验证：' + (res.error || res.package.error || '未知原因') + '（文件已保留在固定目录，未注册进网关）';
    } else if (res && res.ok) {
      if (st) st.textContent = res.verified ? ('接入成功：' + (res.message || '')) : ('已落地：' + (res.message || ''));
    }
    await refreshMCPDiscovery();
    renderMCPDiscovery();
  } catch (e) {
    mcpDiscBusy = false;
    if (st) st.textContent = '安装/验证失败：' + (e && (e.detail || e.message) ? (e.detail || e.message) : e);
    renderMCPDiscovery();
  }
}

async function mcpDiscTest(id) {
  if (!id) return;
  const st = mcpDiscEl('mcp-disc-result');
  if (st) st.textContent = '正在通过网关重新测试 ' + id + ' …';
  try {
    const res = await API.post('/api/admin/mcp/discover/test', { id: id });
    if (st) st.textContent = res && res.ok ? ('重新测试通过，工具 ' + ((res.package && res.package.test && res.package.test.toolCount) || 0) + ' 个') : ('重新测试失败：' + ((res && (res.error || (res.package && res.package.error))) || '未知原因'));
  } catch (e) {
    if (st) st.textContent = '重新测试失败：' + (e && (e.detail || e.message) ? (e.detail || e.message) : e);
  }
  await refreshMCPDiscovery();
}

async function mcpDiscRemove(id) {
  if (!id) return;
  try {
    await API.post('/api/admin/mcp/discover/remove', { id: id });
    const st = mcpDiscEl('mcp-disc-result');
    if (st) st.textContent = '已删除 ' + id + ' 的落地目录与网关注册。';
  } catch (e) {
    const st = mcpDiscEl('mcp-disc-result');
    if (st) st.textContent = '删除失败：' + (e && (e.detail || e.message) ? (e.detail || e.message) : e);
  }
  await refreshMCPDiscovery();
}

function mcpDiscRefresh() { return refreshMCPDiscovery(); }

window._mcpScan = mcpScan;
window._mcpDiscInstall = mcpDiscInstall;
window._mcpDiscTest = mcpDiscTest;
window._mcpDiscRemove = mcpDiscRemove;
window._mcpDiscRefresh = mcpDiscRefresh;
window._initMCPDiscovery = initMCPDiscovery;

// ===================== 本机身份改名 =====================
function closeIdentityDialog() {
  const old = document.getElementById('identity-edit-dlg');
  if (old && old.parentNode) old.parentNode.removeChild(old);
}

async function editIdentity() {
  let ident = State.get('clientIdentity');
  try {
    const r = await API.get('/api/identity/me', { fresh: true });
    if (r && r.identity) { ident = r.identity; State.set('clientIdentity', ident); }
  } catch (e) { /* 使用缓存身份 */ }
  if (!ident) ident = { displayName: '本机管理员', role: 'global_admin', roleLabel: '管理员' };
  if (ident.multiUser || ident.editable === false) {
    toast('多用户模式请在用户管理里修改身份', 'info');
    return;
  }
  closeIdentityDialog();
  const overlay = mcpDiscNode('div', '', '');
  overlay.id = 'identity-edit-dlg';
  overlay.style.cssText = 'position:fixed;inset:0;z-index:10050;display:flex;align-items:center;justify-content:center;background:rgba(0,0,0,.62)';
  const panel = mcpDiscNode('div', '', '');
  panel.style.cssText = 'width:min(420px,92vw);background:var(--c-bg-1,#15171c);border:1px solid var(--c-border,#2a2e36);border-radius:14px;padding:20px';
  const title = mcpDiscNode('div', 'text-sm', '本机管理员身份');
  title.style.cssText = 'font-weight:700;margin-bottom:6px';
  panel.appendChild(title);
  const desc = mcpDiscNode('div', 'text-xs text-muted',
    '当前角色：' + (ident.roleLabel || '管理员') + ' · 范围：' + (ident.scope || '本机 · 单用户模式') + '。这里只修改显示名，不会改变权限或密钥。');
  desc.style.marginBottom = '10px';
  panel.appendChild(desc);
  const input = document.createElement('input');
  input.className = 'input';
  input.id = 'identity-edit-input';
  input.maxLength = 40;
  input.placeholder = '例如：小张 / 本机管理员';
  input.value = ident.displayName || '';
  input.style.width = '100%';
  panel.appendChild(input);
  const err = mcpDiscNode('div', 'text-xs', '');
  err.id = 'identity-edit-err';
  err.style.cssText = 'color:var(--c-accent-red,#f85149);margin-top:6px;min-height:16px';
  panel.appendChild(err);
  const foot = mcpDiscNode('div', '', '');
  foot.style.cssText = 'display:flex;justify-content:flex-end;gap:8px;margin-top:10px';
  const cancel = mcpDiscButton('取消', 'btn-ghost');
  cancel.setAttribute('data-tsg-click', 'editIdentityCancel');
  const save = mcpDiscButton('保存显示名', 'btn-primary');
  save.setAttribute('data-tsg-click', 'editIdentitySave');
  foot.appendChild(cancel);
  foot.appendChild(save);
  panel.appendChild(foot);
  overlay.appendChild(panel);
  overlay.addEventListener('click', function(ev) { if (ev.target === overlay) closeIdentityDialog(); });
  document.body.appendChild(overlay);
  input.focus();
}

async function editIdentitySave() {
  const input = document.getElementById('identity-edit-input');
  const err = document.getElementById('identity-edit-err');
  const name = input ? input.value.trim() : '';
  if (!name || Array.from(name).length > 40) { if (err) err.textContent = '显示名需为 1-40 个字符'; return; }
  try {
    const res = await API.post('/api/identity/profile', { displayName: name });
    if (res && res.identity) {
      State.set('clientIdentity', res.identity);
      applyIdentityView(res.identity);
    } else {
      const cur = State.get('clientIdentity') || {};
      cur.displayName = name;
      State.set('clientIdentity', cur);
      applyIdentityView(cur);
    }
    closeIdentityDialog();
    toast('显示名已更新', 'success');
  } catch (e) {
    if (err) err.textContent = '保存失败：' + (e && (e.detail || e.message) ? (e.detail || e.message) : e);
  }
}

window._editIdentity = editIdentity;
window._editIdentitySave = editIdentitySave;
window._editIdentityCancel = closeIdentityDialog;
