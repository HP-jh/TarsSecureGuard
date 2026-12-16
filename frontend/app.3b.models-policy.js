'use strict';
/* TarsSecureGuard UI — 模型库与网关运行策略（v5.5.94 拆出，避免 app.3 超过 800 行） */

// ===================== v5.5.94 模型库 / 网关策略 =====================
window.__modelLibraryQuery = '';
window.__gatewayPolicyPresets = [];

window._loadGatewayPolicy = async function() {
  try {
    const data = await API.get('/api/admin/gateway-policy');
    window.__gatewayPolicyPresets = data.presets || [];
    const modeEl = document.getElementById('gw-policy-mode');
    const timeoutEl = document.getElementById('gw-policy-timeout');
    const retriesEl = document.getElementById('gw-policy-retries');
    const cacheEl = document.getElementById('gw-policy-cache');
    const fallbackEl = document.getElementById('gw-policy-fallback');
    if (modeEl) modeEl.value = data.mode || 'balanced';
    if (timeoutEl) timeoutEl.value = data.timeoutMs || 0;
    if (retriesEl) retriesEl.value = (data.maxRetries === null || data.maxRetries === undefined) ? '' : data.maxRetries;
    if (cacheEl) cacheEl.value = data.cacheMode || 'auto';
    if (fallbackEl) fallbackEl.value = data.fallbackModel || '';
    window.__renderGatewayPolicyInfo(data.effective || {});
  } catch (e) { toast('加载网关策略失败: ' + e.message, 'error'); }
};

window.__renderGatewayPolicyInfo = function(eff) {
  const descEl = document.getElementById('gw-policy-preset-desc');
  const effEl = document.getElementById('gw-policy-effective');
  const modeEl = document.getElementById('gw-policy-mode');
  const mode = modeEl ? modeEl.value : (eff.mode || 'balanced');
  const preset = (window.__gatewayPolicyPresets || []).find(function(p) { return p.mode === mode; });
  if (descEl) descEl.textContent = preset ? (preset.label + '：' + preset.description) : '';
  if (effEl) {
    effEl.textContent = eff.mode
      ? ('当前有效参数：模式 ' + eff.mode + ' · 超时 ' + eff.timeoutMs + 'ms · 流式 ' + eff.streamTimeoutMs + 'ms · 重试 ' + eff.maxRetries + ' · 缓存 ' + eff.cacheMode + (eff.fallbackModel ? ' · 兜底 ' + eff.fallbackModel : '') + (eff.derivation ? ' · ' + eff.derivation : ''))
      : '';
  }
};

window._gatewayPolicyModeChange = function(el) {
  const mode = el.value;
  const preset = (window.__gatewayPolicyPresets || []).find(function(p) { return p.mode === mode; });
  const timeoutEl = document.getElementById('gw-policy-timeout');
  const retriesEl = document.getElementById('gw-policy-retries');
  const cacheEl = document.getElementById('gw-policy-cache');
  if (preset) {
    if (timeoutEl) timeoutEl.value = 0;
    if (retriesEl) retriesEl.value = preset.maxRetries;
    if (cacheEl) cacheEl.value = preset.cacheMode;
  }
  window.__renderGatewayPolicyInfo({});
};

window._saveGatewayPolicy = async function() {
  const val = function(id) { const el = document.getElementById(id); return el ? el.value : ''; };
  const timeoutMs = parseInt(val('gw-policy-timeout') || '0', 10);
  const retriesRaw = val('gw-policy-retries');
  const body = {
    mode: val('gw-policy-mode') || 'balanced',
    timeoutMs: isNaN(timeoutMs) ? 0 : timeoutMs,
    cacheMode: val('gw-policy-cache') || 'auto',
    fallbackModel: val('gw-policy-fallback').trim(),
  };
  if (retriesRaw !== '') {
    const r = parseInt(retriesRaw, 10);
    if (!isNaN(r)) body.maxRetries = r;
  }
  try {
    const data = await API.post('/api/admin/gateway-policy', body);
    toast('网关策略已保存', 'success');
    if (data.policy) {
      window.__gatewayPolicyPresets = data.policy.presets || window.__gatewayPolicyPresets;
      window.__renderGatewayPolicyInfo(data.policy.effective || {});
    }
  } catch (e) { toast('保存网关策略失败: ' + e.message, 'error'); }
};

window._loadModelLibrary = async function() {
  const qEl = document.getElementById('model-library-q');
  const q = qEl ? qEl.value.trim() : '';
  window.__modelLibraryQuery = q;
  try {
    const data = await API.get('/api/admin/model-library?limit=30&q=' + encodeURIComponent(q));
    const st = data.status || {};
    const statusEl = document.getElementById('model-library-status');
    const autoEl = document.getElementById('model-library-auto');
    if (autoEl) autoEl.checked = !!st.autoUpdate;
    if (statusEl) {
      let txt = '共 ' + (st.total || 0) + ' 条（内置 ' + (st.builtin || 0) + ' · 接入 ' + (st.providers || 0) + ' · 本地 ' + (st.local || 0) + ' · Hugging Face ' + (st.huggingface || 0) + '）';
      txt += ' · 自动更新 ' + (st.autoUpdate ? ('每 ' + (st.updateHours || 24) + ' 小时') : '已关闭');
      if (st.updateAvailable) txt += ' · 待更新 ' + (st.pendingUpdates || 0) + ' 条（新增 ' + (st.pendingNew || 0) + ' / 变更 ' + (st.pendingUpdated || 0) + '）';
      if (st.syncing) txt += ' · 同步中…';
      if (st.lastChecked) txt += ' · 上次检查 ' + st.lastChecked;
      if (st.lastError) txt += ' · 最近错误：' + st.lastError;
      statusEl.textContent = txt;
    }
    const listEl = document.getElementById('model-library-list');
    if (!listEl) return;
    const models = data.models || [];
    if (!models.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      const icon = document.createElement('div');
      icon.className = 'empty-icon';
      icon.textContent = '📚';
      const p = document.createElement('p');
      p.textContent = '没有匹配的模型，可点击「刷新模型库」从 Hugging Face 拉取索引';
      empty.appendChild(icon);
      empty.appendChild(p);
      listEl.replaceChildren(empty);
      return;
    }
    const group = document.createElement('div');
    group.className = 'list-group';
    const head = document.createElement('div');
    head.className = 'list-head';
    ['模型', '来源', '上下文'].forEach(function(label) {
      const sp = document.createElement('span');
      sp.textContent = label;
      head.appendChild(sp);
    });
    group.appendChild(head);
    models.forEach(function(m) {
      const row = document.createElement('div');
      row.className = 'list-row';
      const main = document.createElement('div');
      main.className = 'list-main';
      const title = document.createElement('span');
      title.className = 'list-title';
      title.textContent = m.id || m.model || '—';
      title.title = title.textContent;
      const source = document.createElement('span');
      source.className = 'tag tag-purple';
      source.textContent = m.source || '—';
      const ready = document.createElement('span');
      ready.className = 'tag ' + (m.ready ? 'tag-green' : 'tag-yellow');
      ready.textContent = m.ready ? '就绪' : '未接入';
      const meta = document.createElement('div');
      meta.className = 'text-sm text-muted';
      const parts = [];
      if (m.provider) parts.push(m.provider);
      if (m.paramsB) parts.push(m.paramsB + 'B');
      if (m.downloads) parts.push('↓' + m.downloads);
      if (m.caps && m.caps.length) parts.push(m.caps.join(','));
      meta.textContent = parts.join(' · ');
      main.appendChild(title);
      main.appendChild(source);
      main.appendChild(ready);
      main.appendChild(meta);
      const ctx = document.createElement('span');
      ctx.className = 'text-sm text-muted';
      ctx.textContent = m.contextLen ? String(m.contextLen) : '—';
      row.appendChild(main);
      row.appendChild(ctx);
      group.appendChild(row);
    });
    const foot = document.createElement('div');
    foot.className = 'text-sm text-muted';
    foot.textContent = '显示前 ' + models.length + ' / ' + (data.total || models.length) + ' 条' + (q ? '（筛选：' + q + '）' : '');
    listEl.replaceChildren(group, foot);
  } catch (e) { toast('加载模型库失败: ' + e.message, 'error'); }
};

window._modelLibrarySearch = async function() {
  if (window.__modelLibrarySearchTimer) clearTimeout(window.__modelLibrarySearchTimer);
  window.__modelLibrarySearchTimer = setTimeout(function() { window._loadModelLibrary(); }, 250);
};

window._modelLibraryRefresh = async function() {
  const qEl = document.getElementById('model-library-q');
  const q = qEl ? qEl.value.trim() : '';
  try {
    toast('正在刷新模型库…', 'info');
    const data = await API.post('/api/admin/model-library/refresh', { q: q });
    const rep = data.report || {};
    toast('模型库已刷新：拉取 ' + (rep.fetched || 0) + ' 条（新增 ' + (rep.added || 0) + ' / 更新 ' + (rep.updated || 0) + '）', 'success');
    await window._loadModelLibrary();
  } catch (e) { toast('刷新模型库失败: ' + e.message, 'error'); }
};

window._modelLibraryCheck = async function() {
  const qEl = document.getElementById('model-library-q');
  const q = qEl ? qEl.value.trim() : '';
  try {
    toast('正在检查模型更新…', 'info');
    const data = await API.post('/api/admin/model-library/check', { q: q });
    const rep = data.report || {};
    toast('检查完成：拉取 ' + (rep.fetched || 0) + ' 条，待更新 ' + ((rep.added || 0) + (rep.updated || 0)) + ' 条', 'success');
    await window._loadModelLibrary();
  } catch (e) { toast('检查模型更新失败: ' + e.message, 'error'); }
};

window._modelLibraryAutoUpdate = async function(el) {
  try {
    await API.post('/api/admin/config', { 'modelLibrary.autoUpdate': !!el.checked });
    toast(el.checked ? '已开启模型库自动更新' : '已关闭模型库自动更新', 'success');
    await window._loadModelLibrary();
  } catch (e) {
    el.checked = !el.checked;
    toast('切换自动更新失败: ' + e.message, 'error');
  }
};

// 搜索框输入时防抖加载（页面初始化后绑定一次，避免内联事件）
document.addEventListener('input', function(ev) {
  if (ev.target && ev.target.id === 'model-library-q') window._modelLibrarySearch();
});
