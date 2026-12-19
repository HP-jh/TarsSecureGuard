'use strict';
// ===================== app.18.mesh-ui.js =====================
// v5.6.1 可见组网 UI：
// 1) 本机组网身份卡（/api/mesh/card，展示公开字段，不暴露私钥）；
// 2) 配对二维码（紧凑配对码 tsgpair:1:{...}，纯 JS QR；摄像头扫码按能力诚实降级）；
// 3) 组网拓扑 SVG（本机居中，成员环绕；状态按能力卡有效期 + /api/mesh/discover 连接态，不伪造在线）；
// 4) 粘贴对端能力卡登记（POST /api/mesh/join）与任务信封准入（POST /api/mesh/task）。
// 不改变默认监听地址、HTTPS/mTLS 或任何安全姿态。
(function() {
  const SVG_NS = 'http://www.w3.org/2000/svg';
  let pairState = { card: null, fingerprint: '', members: [], discover: null, pairCode: '' };
  let scanStream = null, scanTimer = null;
  let lastNodeEl = null;

  function $(id) { return document.getElementById(id); }
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function clearNode(node) { while (node && node.firstChild) node.removeChild(node.firstChild); }
  function clip(s, n) {
    s = String(s || '');
    return s.length > n ? s.slice(0, n) + '…' : s;
  }
  function fmtTime(v) {
    if (!v) return '—';
    const d = new Date(v);
    if (isNaN(d.getTime())) return '—';
    return d.toLocaleString('zh-CN', { hour12: false });
  }
  function shortTime(v) {
    if (!v) return '—';
    const d = new Date(v);
    if (isNaN(d.getTime())) return '—';
    return d.toLocaleTimeString('zh-CN', { hour12: false, hour: '2-digit', minute: '2-digit' });
  }
  function levelLabel(lv) {
    const map = { 0: '只读', 1: '协作', 2: '执行', 3: '管理' };
    return (map[String(lv)] || 'L' + lv) + '（level=' + lv + '）';
  }
  async function meshGet(path) {
    const r = await fetch(API._url(path), { headers: API._headers(), cache: 'no-store' });
    let data = null;
    try { data = await r.json(); } catch (_) {}
    if (!r.ok) {
      const e = new Error((data && data.error) || (typeof humanErrMsg === 'function' ? humanErrMsg(r.status) : ('HTTP ' + r.status)));
      e.status = r.status;
      throw e;
    }
    return data;
  }
  async function meshPost(path, body) {
    const r = await fetch(API._url(path), {
      method: 'POST',
      headers: API._headers(),
      body: JSON.stringify(body || {}),
    });
    let data = null;
    try { data = await r.json(); } catch (_) {}
    if (!r.ok) {
      const e = new Error((data && data.error) || (typeof humanErrMsg === 'function' ? humanErrMsg(r.status) : ('HTTP ' + r.status)));
      e.status = r.status;
      throw e;
    }
    return data;
  }
  function expiryState(card) {
    if (!card || !card.expiresAt) return { key: 'unknown', label: '有效期未知' };
    const exp = new Date(card.expiresAt).getTime();
    if (isNaN(exp)) return { key: 'unknown', label: '有效期未知' };
    const left = exp - Date.now();
    if (left <= 0) return { key: 'expired', label: '已过期' };
    if (left < 2 * 3600 * 1000) return { key: 'soon', label: '临期 · 剩 ' + Math.max(1, Math.round(left / 60000)) + ' 分钟' };
    return { key: 'valid', label: '有效 · 剩 ' + (left / 3600000).toFixed(1) + ' 小时' };
  }
  function fmtMs(ms) {
    if (!ms) return '—';
    const d = new Date(Number(ms));
    if (isNaN(d.getTime())) return '—';
    const s = Math.max(0, Math.floor((Date.now() - Number(ms)) / 1000));
    if (s < 60) return s + ' 秒前';
    if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
    return Math.floor(s / 3600) + ' 小时前';
  }
  function makePairCode(card, fp) {
    if (!card) return '';
    const compact = {
      v: 1,
      n: card.nodeId || '',
      a: card.agentId || '',
      l: typeof card.level === 'number' ? card.level : 0,
      e: card.endpoint || '',
      f: fp || '',
      x: card.expiresAt ? Math.floor(new Date(card.expiresAt).getTime() / 1000) : 0,
    };
    return 'tsgpair:1:' + JSON.stringify(compact);
  }
  function parsePairCode(raw) {
    let s = String(raw || '').trim();
    if (!s) return null;
    if (s.indexOf('tsgpair:1:') === 0) s = s.slice('tsgpair:1:'.length);
    let obj = null;
    try { obj = JSON.parse(s); } catch (_) { return null; }
    if (!obj || typeof obj !== 'object' || obj.v !== 1) return null;
    if (typeof obj.n !== 'string' || !obj.n || typeof obj.f !== 'string' || !obj.f) return null;
    return obj;
  }
  function copySafe(text, okMsg) {
    const p = (typeof copyToClipboard === 'function')
      ? copyToClipboard(text)
      : (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject(new Error('no clipboard')));
    return p.then(function() { if (typeof toast === 'function') toast(okMsg, 'success'); })
      .catch(function() { if (typeof toast === 'function') toast('复制失败，请手动选中文本', 'error'); });
  }

  // ---------- 二维码绘制 ----------
  function drawPairQR(text, errText) {
    const canvas = $('mesh-qr-canvas'), empty = $('mesh-qr-empty'), video = $('mesh-scan-video');
    if (!canvas || !empty) return;
    if (scanStream) return; // 摄像头扫码中不重绘，停止后恢复
    if (!text) {
      canvas.hidden = true;
      empty.hidden = false;
      empty.textContent = errText || '读取本机能力卡后生成配对码…';
      return;
    }
    let qr = window.TSGQR ? window.TSGQR.encode(text, 'M') : null;
    if (!qr && window.TSGQR) qr = window.TSGQR.encode(text, 'L');
    if (!qr) {
      canvas.hidden = true;
      empty.hidden = false;
      empty.textContent = '配对码超过二维码容量，已保留文本配对码；可复制文本发送。';
      return;
    }
    const quiet = 4;
    const scale = Math.max(3, Math.floor(246 / (qr.size + quiet * 2)));
    const dim = (qr.size + quiet * 2) * scale;
    canvas.width = dim;
    canvas.height = dim;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, dim, dim);
    ctx.fillStyle = '#0b0f14';
    for (let r = 0; r < qr.size; r++) {
      for (let c = 0; c < qr.size; c++) {
        if (qr.modules[r * qr.size + c]) {
          ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
        }
      }
    }
    canvas.hidden = false;
    if (video) video.hidden = true;
    empty.hidden = true;
    empty.textContent = '';
  }

  // ---------- 身份卡渲染 ----------
  function renderIdentity(card, cardErr, discover) {
    const tag = $('mesh-id-tag');
    const set = function(id, val) { const n = $(id); if (n) n.textContent = val; };
    const pairCodeEl = $('mesh-pair-code');
    if (!card) {
      if (tag) { tag.textContent = '未启用'; tag.className = 'tag tag-yellow'; }
      ['mesh-id-node', 'mesh-id-agent', 'mesh-id-level', 'mesh-id-endpoint', 'mesh-id-fp', 'mesh-id-exp']
        .forEach(function(id) { set(id, '—'); });
      if (pairCodeEl) pairCodeEl.textContent = '—';
      pairState.pairCode = '';
      drawPairQR('', cardErr ? ('无法读取能力卡：' + cardErr.message) : '组网尚未启用或能力卡不可用。');
      return;
    }
    const fp = (discover && discover.local && discover.local.fingerprint) || pairState.fingerprint || '';
    pairState.fingerprint = fp;
    const exp = expiryState(card);
    if (tag) {
      tag.className = 'tag ' + (exp.key === 'valid' ? 'tag-green' : (exp.key === 'soon' ? 'tag-yellow' : 'tag-red'));
      tag.textContent = exp.label;
    }
    set('mesh-id-node', card.nodeId || '—');
    set('mesh-id-agent', card.agentId || '—');
    set('mesh-id-level', levelLabel(typeof card.level === 'number' ? card.level : 0));
    set('mesh-id-endpoint', card.endpoint || '未填写接入地址');
    set('mesh-id-fp', fp || '暂未取得指纹');
    set('mesh-id-exp', fmtTime(card.expiresAt) + ' · ' + exp.label);
    const code = makePairCode(card, fp);
    pairState.pairCode = code;
    if (pairCodeEl) pairCodeEl.textContent = code || '—';
    if (!fp) {
      drawPairQR('', '未取得本机指纹，暂不生成配对码；可在高级信息中查看指纹。');
    } else {
      drawPairQR(code, '');
    }
  }

  // ---------- 拓扑 SVG ----------
  function svgEl(tag, attrs) {
    const n = document.createElementNS(SVG_NS, tag);
    if (attrs) Object.keys(attrs).forEach(function(k) { n.setAttribute(k, String(attrs[k])); });
    return n;
  }
  function peerDiscoverInfo(discover, card) {
    if (!discover || !Array.isArray(discover.peers) || !card) return null;
    for (let i = 0; i < discover.peers.length; i++) {
      const p = discover.peers[i];
      if (p.card && card.nodeId && p.card.nodeId === card.nodeId) return p;
    }
    return null;
  }
  function memberStatus(card, peerInfo) {
    const exp = expiryState(card);
    if (peerInfo && peerInfo.connected) return { key: 'connected', label: '已连接', exp: exp.label };
    return exp;
  }
  function openDetailRow(parent, label, value, mono) {
    const row = el('div', 'mesh-detail-row');
    row.appendChild(el('span', 'mesh-detail-label', label));
    const b = el('b', mono ? 'mesh-detail-value mesh-mono' : 'mesh-detail-value', value || '—');
    row.appendChild(b);
    parent.appendChild(row);
  }
  function closeNodeDetailShared() {
    const sheet = $('node-detail'), body = $('node-detail-body');
    if (!sheet || sheet.hidden) return;
    const swap = function() {
      if (body) body.style.viewTransitionName = '';
      if (lastNodeEl && lastNodeEl.isConnected) lastNodeEl.style.viewTransitionName = 'tsg-node';
      closeSheet(sheet);
    };
    const vt = window.tsgSharedTransition ? window.tsgSharedTransition(swap) : null;
    if (vt && vt.finished) {
      vt.finished.catch(function() {}).then(function() {
        if (lastNodeEl) lastNodeEl.style.viewTransitionName = '';
      });
    } else {
      swap();
      if (lastNodeEl) lastNodeEl.style.viewTransitionName = '';
    }
    lastNodeEl = null;
  }
  function openNodeDetail(rec, nodeEl) {
    const sheet = $('node-detail'), body = $('node-detail-body');
    if (!sheet || !body) return;
    clearNode(body);
    const list = el('div', 'detail-list');
    if (rec.kind === 'self') {
      const c = rec.card;
      openDetailRow(list, '角色', '本机节点');
      openDetailRow(list, '节点 ID', c.nodeId, true);
      openDetailRow(list, '智能体 ID', c.agentId, true);
      openDetailRow(list, '权限等级', levelLabel(c.level || 0));
      openDetailRow(list, '接入地址', c.endpoint || '未填写');
      openDetailRow(list, '指纹', rec.fingerprint || '暂未取得', true);
      openDetailRow(list, '有效期', fmtTime(c.expiresAt) + ' · ' + expiryState(c).label);
      openDetailRow(list, '能力标签', (c.caps || []).join('、') || '无');
    } else {
      const c = rec.card || {};
      const p = rec.peer || {};
      const st = memberStatus(c, p);
      openDetailRow(list, '名称', p.nickname || c.nodeId || '未命名设备');
      openDetailRow(list, '节点 ID', c.nodeId, true);
      openDetailRow(list, '智能体 ID', c.agentId, true);
      openDetailRow(list, '权限等级', levelLabel(c.level || 0));
      openDetailRow(list, '接入地址', c.endpoint || p.addr || '未填写');
      openDetailRow(list, '指纹', p.fingerprint || rec.fingerprint || '未发现（仅已登记成员）', true);
      openDetailRow(list, '状态', st.label + ' · ' + st.exp);
      openDetailRow(list, '有效期', fmtTime(c.expiresAt));
      openDetailRow(list, '能力标签', (c.caps || []).join('、') || '无');
      openDetailRow(list, '发现记录', p.fingerprint ? ('最近发现 ' + fmtMs(p.lastSeen) + ' · ' + (p.trusted ? '已信任' : '未信任')) : '未在附近设备列表中发现');
    }
    const detailActions = el('div', 'mesh-extra-actions');
    const copyBtn = el('button', 'btn btn-ghost btn-sm', '复制能力卡 JSON');
    copyBtn.type = 'button';
    copyBtn.addEventListener('click', function() { copySafe(JSON.stringify(rec.card || {}, null, 2), '已复制能力卡 JSON'); });
    detailActions.appendChild(copyBtn);
    body.appendChild(list);
    body.appendChild(detailActions);
    if (lastNodeEl && lastNodeEl !== nodeEl) lastNodeEl.style.viewTransitionName = '';
    lastNodeEl = nodeEl || null;
    if (lastNodeEl) lastNodeEl.style.viewTransitionName = 'tsg-node';
    const swap = function() {
      if (lastNodeEl) lastNodeEl.style.viewTransitionName = '';
      body.style.viewTransitionName = 'tsg-node';
      openSheet(sheet);
    };
    if (window.tsgSharedTransition) window.tsgSharedTransition(swap);
    else swap();
  }
  function renderTopology(card, members, discover, cardErr) {
    const svg = $('mesh-topology-svg'), countTag = $('mesh-topo-count'), hint = $('mesh-topo-hint');
    if (!svg) return;
    clearNode(svg);
    if (!card) {
      if (countTag) countTag.textContent = '未启用';
      const t = svgEl('text', { x: 320, y: 184, 'text-anchor': 'middle', class: 'topo-empty-text' });
      t.textContent = cardErr ? ('组网不可用：' + cardErr.message) : '组网尚未启用';
      svg.appendChild(t);
      if (hint) hint.textContent = '开启多设备互联后会显示本机与已登记成员。';
      return;
    }
    const ownId = card.nodeId || '';
    const seen = {};
    const others = [];
    (members || []).forEach(function(m) {
      if (!m || !m.nodeId || m.nodeId === ownId) return;
      const key = m.nodeId + '|' + (m.pubKey || '');
      if (seen[key]) return;
      seen[key] = true;
      others.push(m);
    });
    if (countTag) countTag.textContent = others.length + ' 个已登记成员';
    const cx = 320, cy = 176, rx = 224, ry = 116;
    const peerRecs = others.map(function(m, i) {
      const ang = others.length === 1 ? -Math.PI / 2 : (-Math.PI / 2 + i * (2 * Math.PI / others.length));
      return { card: m, x: cx + Math.cos(ang) * rx, y: cy + Math.sin(ang) * ry, peer: peerDiscoverInfo(discover, m) };
    });
    peerRecs.forEach(function(r) {
      const st = memberStatus(r.card, r.peer);
      const line = svgEl('line', { x1: cx, y1: cy, x2: r.x.toFixed(1), y2: r.y.toFixed(1), class: 'topo-edge topo-edge-' + st.key });
      svg.appendChild(line);
    });
    if (others.length === 0) {
      const t = svgEl('text', { x: 320, y: 312, 'text-anchor': 'middle', class: 'topo-empty-text' });
      t.textContent = '还没有已登记的其他成员';
      svg.appendChild(t);
    }
    // 本机节点
    const selfG = svgEl('g', { class: 'topo-node-group topo-self-node', tabindex: '0', role: 'button', 'aria-label': '查看本机节点详情' });
    selfG.appendChild(svgEl('circle', { cx: cx, cy: cy, r: 38, class: 'topo-node topo-self' }));
    const selfTitle = svgEl('text', { x: cx, y: cy - 2, 'text-anchor': 'middle', class: 'topo-node-title' });
    selfTitle.textContent = '本机';
    const selfSub = svgEl('text', { x: cx, y: cy + 15, 'text-anchor': 'middle', class: 'topo-node-sub' });
    selfSub.textContent = clip(ownId, 14);
    selfG.appendChild(selfTitle);
    selfG.appendChild(selfSub);
    const selfFp = svgEl('text', { x: cx, y: cy + 56, 'text-anchor': 'middle', class: 'topo-node-sub' });
    selfFp.textContent = pairState.fingerprint ? ('fp ' + clip(pairState.fingerprint, 16)) : 'fp —';
    selfG.appendChild(selfFp);
    svg.appendChild(selfG);
    const selfRec = { kind: 'self', card: card, fingerprint: pairState.fingerprint || '' };
    const selfActivate = function() { openNodeDetail(selfRec, selfG); };
    selfG.addEventListener('click', selfActivate);
    selfG.addEventListener('keydown', function(e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); selfActivate(); } });
    // 对端节点
    peerRecs.forEach(function(r) {
      const st = memberStatus(r.card, r.peer);
      const g = svgEl('g', { class: 'topo-node-group topo-peer', tabindex: '0', role: 'button', 'aria-label': '查看节点 ' + (r.card.nodeId || '设备') });
      g.appendChild(svgEl('title'));
      g.firstChild.textContent = (r.card.nodeId || '') + ' · ' + st.label;
      g.appendChild(svgEl('circle', { cx: r.x.toFixed(1), cy: r.y.toFixed(1), r: 24, class: 'topo-node topo-' + st.key }));
      const nameT = svgEl('text', { x: r.x.toFixed(1), y: (r.y + 40).toFixed(1), 'text-anchor': 'middle', class: 'topo-node-title' });
      nameT.textContent = clip(r.card.nodeId || '未命名', 16);
      const stT = svgEl('text', { x: r.x.toFixed(1), y: (r.y + 54).toFixed(1), 'text-anchor': 'middle', class: 'topo-node-sub' });
      stT.textContent = st.label;
      g.appendChild(nameT);
      g.appendChild(stT);
      const rec = { kind: 'peer', card: r.card, peer: r.peer, fingerprint: r.peer ? r.peer.fingerprint : '' };
      const activate = function() { openNodeDetail(rec, g); };
      g.addEventListener('click', activate);
      g.addEventListener('keydown', function(e) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); activate(); } });
      svg.appendChild(g);
    });
    if (hint) hint.textContent = '点击节点查看详情。连线颜色按能力卡有效期或已连接状态标注，不代表实时在线探测。';
  }

  // ---------- 摄像头扫码 ----------
  function scanUnsupportedReason() {
    if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) return '当前浏览器不支持摄像头（getUserMedia 不可用），可粘贴配对码。';
    if (!window.isSecureContext) return '摄像头扫码需要安全上下文（HTTPS 或 localhost），当前页面不是；可粘贴配对码。';
    if (typeof window.BarcodeDetector === 'undefined') return '当前浏览器没有 BarcodeDetector，无法在页内识别二维码；可粘贴配对码。';
    return '';
  }
  function stopScan() {
    if (scanTimer) { clearInterval(scanTimer); scanTimer = null; }
    if (scanStream) {
      try { scanStream.getTracks().forEach(function(t) { t.stop(); }); } catch (_) {}
      scanStream = null;
    }
    const video = $('mesh-scan-video'), canvas = $('mesh-qr-canvas'), empty = $('mesh-qr-empty'), btn = $('mesh-scan-toggle');
    if (video) { try { video.pause(); } catch (_) {} video.srcObject = null; video.hidden = true; }
    if (btn) btn.textContent = '打开摄像头扫码';
    if (canvas && canvas.width > 0) {
      canvas.hidden = false;
      if (empty) empty.hidden = true;
    } else if (empty) {
      empty.hidden = false;
    }
  }
  async function applyPairCode(raw) {
    const msg = $('mesh-scan-hint');
    const setMsg = function(t) { if (msg) msg.textContent = t; };
    const obj = parsePairCode(raw);
    if (!obj) { setMsg('配对码格式不对，应为 tsgpair:1:{...}，且包含节点 ID 与指纹。'); return false; }
    let discover = pairState.discover;
    try { discover = await meshGet('/api/mesh/discover'); pairState.discover = discover; } catch (_) {}
    const peers = (discover && discover.peers) || [];
    let hit = peers.find(function(p) { return p.fingerprint && obj.f && p.fingerprint === obj.f; });
    if (!hit && !obj.f) hit = peers.find(function(p) { return p.card && p.card.nodeId === obj.n; });
    if (!hit) {
      setMsg('附近设备中没有匹配指纹 ' + clip(obj.f, 16) + '；请确认对方设备在线并点“搜索附近设备”，或直接粘贴对方完整能力卡 JSON。');
      return false;
    }
    if (!hit.card) { setMsg('匹配到设备，但对方能力卡为空，无法登记。'); return false; }
    const input = $('mesh-join-input');
    if (input) input.value = JSON.stringify(hit.card, null, 2);
    setMsg('已匹配 ' + (hit.nickname || hit.card.nodeId || '设备') + '，能力卡已填入；点击“登记这张能力卡”完成验签准入。');
    const joinBtn = $('mesh-join-btn');
    if (joinBtn) joinBtn.focus();
    return true;
  }
  async function startScan() {
    const btn = $('mesh-scan-toggle'), hint = $('mesh-scan-hint');
    const reason = scanUnsupportedReason();
    if (reason) {
      if (hint) hint.textContent = reason;
      if (btn) btn.disabled = true;
      return;
    }
    const video = $('mesh-scan-video'), canvas = $('mesh-qr-canvas'), empty = $('mesh-qr-empty');
    try {
      scanStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
      if (!video) throw new Error('缺少视频预览元素');
      video.srcObject = scanStream;
      video.hidden = false;
      if (canvas) canvas.hidden = true;
      if (empty) empty.hidden = true;
      await video.play();
      if (btn) btn.textContent = '停止扫码';
      if (hint) hint.textContent = '把二维码对准摄像头，识别后会自动填入设备能力卡。';
      const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
      let busy = false;
      scanTimer = setInterval(async function() {
        if (busy || !scanStream || video.readyState < 2) return;
        busy = true;
        try {
          const codes = await detector.detect(video);
          if (codes && codes.length && codes[0].rawValue) {
            const val = codes[0].rawValue;
            stopScan();
            await applyPairCode(val);
          }
        } catch (_) {}
        busy = false;
      }, 350);
    } catch (e) {
      stopScan();
      if (hint) hint.textContent = '无法打开摄像头：' + (e && e.message ? e.message : e) + '；可粘贴配对码。';
    }
  }

  function meshExtraTemplate() {
    return `
    <section class="card mesh-extra-card mesh-identity-card" id="mesh-identity-card">
      <div class="mesh-extra-head">
        <div><div class="mesh-subtitle">本机组网身份</div><div class="mesh-extra-desc">能力卡只包含公开字段与签名，不包含私钥。配对码同样不含私钥，登记时由网关对完整能力卡重新验签。</div></div>
        <span class="tag tag-yellow" id="mesh-id-tag">读取中…</span>
      </div>
      <div class="mesh-id-grid">
        <div class="mesh-id-cell"><span>节点 ID</span><b id="mesh-id-node" class="mesh-mono">—</b></div>
        <div class="mesh-id-cell"><span>智能体 ID</span><b id="mesh-id-agent" class="mesh-mono">—</b></div>
        <div class="mesh-id-cell"><span>权限等级</span><b id="mesh-id-level">—</b></div>
        <div class="mesh-id-cell"><span>接入地址</span><b id="mesh-id-endpoint" class="mesh-mono">—</b></div>
        <div class="mesh-id-cell mesh-id-wide"><span>公钥指纹</span><b id="mesh-id-fp" class="mesh-mono">—</b></div>
        <div class="mesh-id-cell mesh-id-wide"><span>能力卡有效期</span><b id="mesh-id-exp">—</b></div>
      </div>
      <div class="mesh-extra-actions">
        <button class="btn btn-ghost btn-sm" id="mesh-id-copy" type="button">复制能力卡 JSON</button>
        <button class="btn btn-ghost btn-sm" id="mesh-pair-copy" type="button">复制配对码</button>
        <span class="mesh-inline-msg" id="mesh-id-msg"></span>
      </div>
    </section>

    <section class="card mesh-extra-card mesh-pair-card" id="mesh-pair-card">
      <div class="mesh-extra-head">
        <div><div class="mesh-subtitle">配对与准入</div><div class="mesh-extra-desc">让新设备通过二维码或文本配对码找到彼此；配对码只用于匹配，不替代完整能力卡验签。</div></div>
        <span class="tag tag-blue" id="mesh-pair-tag">本机二维码</span>
      </div>
      <div class="mesh-pair-grid">
        <div class="mesh-pair-col">
          <div class="mesh-mini-title">本机配对码</div>
          <div class="mesh-qr-stage">
            <canvas id="mesh-qr-canvas" hidden aria-label="本机配对二维码"></canvas>
            <video id="mesh-scan-video" playsinline muted hidden aria-label="摄像头扫码预览"></video>
            <p class="mesh-qr-empty" id="mesh-qr-empty">读取本机能力卡后生成配对码…</p>
          </div>
          <code class="mesh-pair-code mesh-mono" id="mesh-pair-code">—</code>
        </div>
        <div class="mesh-pair-col">
          <div class="mesh-mini-title">扫码或粘贴配对码</div>
          <p class="mesh-help">识别到配对码后会在“附近设备 / 已发现节点”中按指纹匹配，并把对方能力卡填入下方，由你确认登记。</p>
          <div class="mesh-extra-actions">
            <button class="btn btn-ghost btn-sm" id="mesh-scan-toggle" type="button">打开摄像头扫码</button>
            <button class="btn btn-ghost btn-sm" id="mesh-scan-paste" type="button">粘贴并匹配</button>
          </div>
          <p class="mesh-help" id="mesh-scan-hint"></p>
          <textarea id="mesh-scan-input" rows="2" placeholder="tsgpair:1:{...}" aria-label="粘贴配对码"></textarea>
          <div class="mesh-join-divider"><span>或粘贴对端能力卡 JSON</span></div>
          <textarea id="mesh-join-input" rows="3" placeholder='{"nodeId":"...","agentId":"...","pubKey":"...","sig":"..."}' aria-label="对端能力卡 JSON"></textarea>
          <div class="mesh-extra-actions">
            <button class="btn btn-primary btn-sm" id="mesh-join-btn" type="button">登记这张能力卡</button>
            <span class="mesh-inline-msg" id="mesh-join-msg"></span>
          </div>
        </div>
      </div>
    </section>

    <section class="card mesh-extra-card mesh-topology-card" id="mesh-topology-card">
      <div class="mesh-extra-head">
        <div><div class="mesh-subtitle">组网拓扑</div><div class="mesh-extra-desc">本机居中，已登记成员环绕。状态按能力卡有效期与附近发现连接态标注，不伪造在线状态。</div></div>
        <div class="mesh-topo-head-right">
          <span class="tag" id="mesh-topo-count">读取中…</span>
          <button class="btn btn-ghost btn-sm" id="mesh-topo-refresh" type="button">刷新拓扑</button>
        </div>
      </div>
      <div class="mesh-topo-layout">
        <div class="mesh-topo-stage">
          <svg id="mesh-topology-svg" viewBox="0 0 640 360" role="img" aria-label="组网拓扑图"></svg>
        </div>
        <div class="mesh-topo-side">
          <div class="mesh-mini-title">图例</div>
          <ul class="mesh-topo-legend">
            <li><i class="topo-dot topo-dot-self"></i>本机节点</li>
            <li><i class="topo-dot topo-dot-valid"></i>能力卡有效</li>
            <li><i class="topo-dot topo-dot-soon"></i>临期（不足 2 小时）</li>
            <li><i class="topo-dot topo-dot-expired"></i>能力卡已过期</li>
            <li><i class="topo-dot topo-dot-connected"></i>发现连接已建立</li>
          </ul>
          <p class="mesh-help" id="mesh-topo-hint">正在读取拓扑…</p>
        </div>
      </div>
    </section>

    <section class="card mesh-extra-card mesh-envelope-card" id="mesh-envelope-card">
      <div class="mesh-extra-head">
        <div><div class="mesh-subtitle">任务信封准入</div><div class="mesh-extra-desc">POST /api/mesh/task 校验来源签名、目标、等级、期限与防重放。当前网关只做准入，不自动执行 payload，也不会替用户代签。</div></div>
        <span class="tag tag-yellow" id="mesh-env-tag">仅准入</span>
      </div>
      <div class="mesh-env-grid">
        <label class="mesh-env-field"><span>任务信封 JSON（envelope）</span><textarea id="mesh-env-input" rows="5" placeholder='{"id":"task-001","fromNode":"...","fromAgent":"...","toNode":"...","level":1,"payloadHash":"...","deadline":"...","nonce":"...","sig":"..."}'></textarea></label>
        <label class="mesh-env-field"><span>payloadBase64（可留空）</span><textarea id="mesh-env-payload" rows="5" placeholder="正文的 Base64；当前仅用于校验 payloadHash"></textarea></label>
      </div>
      <div class="mesh-extra-actions">
        <button class="btn btn-ghost btn-sm" id="mesh-env-template" type="button">填入结构模板</button>
        <button class="btn btn-primary btn-sm" id="mesh-env-submit" type="button">提交准入</button>
        <span class="mesh-inline-msg" id="mesh-env-msg"></span>
      </div>
    </section>`;
  }

  async function refreshAll() {
    // 先查 discover：mesh 默认关闭时 /api/mesh/card|members 会按后端契约返回 404，
    // 前端确认未开启后就不去碰这两个端点。
    let discover = null, discoverErr = null;
    try { discover = await meshGet('/api/mesh/discover'); }
    catch (e) { discoverErr = e; }
    const enabled = !!(discover && discover.enabled);
    window.__tsgMeshFeatureEnabled = discover ? (enabled && discover.moduleEnabled !== false) : false;
    if (State.get('currentPage') !== 'network') return;
    let card = null, cardErr = discoverErr, members = [];
    if (discover && discover.enabled !== false) {
      const results = await Promise.allSettled([meshGet('/api/mesh/card'), meshGet('/api/mesh/members')]);
      card = results[0].status === 'fulfilled' ? results[0].value : null;
      cardErr = results[0].status === 'rejected' ? results[0].reason : null;
      members = results[1].status === 'fulfilled' ? (results[1].value.members || []) : [];
    }
    pairState.card = card;
    pairState.members = members;
    pairState.discover = discover;
    if (discover && discover.local && discover.local.fingerprint) pairState.fingerprint = discover.local.fingerprint;
    renderIdentity(card, cardErr, discover);
    renderTopology(card, members, discover, cardErr);
  }
  window.__tsgMeshRefreshAll = refreshAll;
  async function refreshTopologyOnly() {
    if (document.body.dataset.page !== 'network' || document.hidden) return;
    if (!pairState.card) {
      if (pairState.discover && pairState.discover.enabled) await refreshAll();
      return;
    }
    const results = await Promise.allSettled([meshGet('/api/mesh/members'), meshGet('/api/mesh/discover')]);
    const members = results[0].status === 'fulfilled' ? (results[0].value.members || []) : pairState.members;
    const discover = results[1].status === 'fulfilled' ? results[1].value : pairState.discover;
    pairState.members = members;
    pairState.discover = discover;
    if (discover && discover.local && discover.local.fingerprint && discover.local.fingerprint !== pairState.fingerprint) {
      pairState.fingerprint = discover.local.fingerprint;
      renderIdentity(pairState.card, null, discover);
    }
    renderTopology(pairState.card, members, discover, null);
  }

  function bindMeshExtra() {
    const idCopy = $('mesh-id-copy');
    if (idCopy) idCopy.addEventListener('click', function() {
      if (!pairState.card) { const m = $('mesh-id-msg'); if (m) m.textContent = '还没有可复制的能力卡'; return; }
      copySafe(JSON.stringify(pairState.card, null, 2), '已复制能力卡 JSON');
    });
    const pairCopy = $('mesh-pair-copy');
    if (pairCopy) pairCopy.addEventListener('click', function() {
      if (!pairState.pairCode) { const m = $('mesh-id-msg'); if (m) m.textContent = '还没有可复制的配对码'; return; }
      copySafe(pairState.pairCode, '已复制配对码');
    });
    const scanInput = $('mesh-scan-input'), scanToggle = $('mesh-scan-toggle'), scanHint = $('mesh-scan-hint');
    if (scanToggle) {
      const reason = scanUnsupportedReason();
      if (reason) {
        scanToggle.disabled = true;
        if (scanHint) scanHint.textContent = reason;
      }
      scanToggle.addEventListener('click', function() {
        if (scanStream) stopScan(); else startScan();
      });
    }
    const scanPaste = $('mesh-scan-paste');
    if (scanPaste) scanPaste.addEventListener('click', function() {
      const raw = scanInput ? scanInput.value.trim() : '';
      if (!raw) { if (scanHint) scanHint.textContent = '先粘贴配对码，例如 tsgpair:1:{...}。'; return; }
      applyPairCode(raw);
    });
    const joinBtn = $('mesh-join-btn'), joinInput = $('mesh-join-input'), joinMsg = $('mesh-join-msg');
    if (joinBtn) joinBtn.addEventListener('click', async function() {
      const raw = joinInput ? joinInput.value.trim() : '';
      const setMsg = function(t, ok) { if (joinMsg) { joinMsg.textContent = t; joinMsg.className = 'mesh-inline-msg ' + (ok ? 'is-ok' : 'is-err'); } };
      if (!raw) { setMsg('先粘贴对端能力卡 JSON。', false); return; }
      let card = null;
      try { card = JSON.parse(raw); } catch (e) { setMsg('能力卡不是合法 JSON：' + e.message, false); return; }
      if (!card || typeof card !== 'object' || Array.isArray(card)) { setMsg('能力卡应为 JSON 对象。', false); return; }
      joinBtn.disabled = true;
      setMsg('正在验签并登记…', true);
      try {
        const res = await meshPost('/api/mesh/join', card);
        setMsg('已登记：' + (res.node || card.nodeId || '') + ' / ' + (res.agent || card.agentId || '') + '；网关已验签。', true);
        if (typeof toast === 'function') toast('能力卡已登记：' + (res.node || card.nodeId || ''), 'success');
        joinInput.value = '';
        await refreshAll();
      } catch (e) {
        setMsg('登记失败：' + (e && e.message ? e.message : e), false);
      } finally {
        joinBtn.disabled = false;
      }
    });
    const topoRefresh = $('mesh-topo-refresh');
    if (topoRefresh) topoRefresh.addEventListener('click', async function() {
      topoRefresh.disabled = true;
      try { await Promise.all([refreshAll()]); if (typeof refreshMesh === 'function') await refreshMesh(); }
      catch (_) {} finally { topoRefresh.disabled = false; }
    });
    const envInput = $('mesh-env-input'), envPayload = $('mesh-env-payload'), envMsg = $('mesh-env-msg');
    const envTemplate = $('mesh-env-template'), envSubmit = $('mesh-env-submit');
    if (envTemplate) envTemplate.addEventListener('click', function() {
      const card = pairState.card;
      const sample = {
        id: 'task-' + Date.now(),
        fromNode: card ? card.nodeId : '<fromNode>',
        fromAgent: card ? card.agentId : 'gateway',
        toNode: '<peerNodeId>',
        level: 1,
        payloadHash: '<sha256 hex>',
        deadline: new Date(Date.now() + 3600 * 1000).toISOString(),
        nonce: 'nonce-' + Date.now().toString(36) + '-' + Math.floor((window.performance && performance.now ? performance.now() : 0) * 1000).toString(36),
        sig: '<base64 ed25519 signature>',
      };
      if (envInput) envInput.value = JSON.stringify(sample, null, 2);
      if (envMsg) { envMsg.textContent = '已填入结构模板；payloadHash 与 sig 需由发送方真实生成，UI 不代签。'; envMsg.className = 'mesh-inline-msg'; }
    });
    if (envSubmit) envSubmit.addEventListener('click', async function() {
      const setMsg = function(t, ok) { if (envMsg) { envMsg.textContent = t; envMsg.className = 'mesh-inline-msg ' + (ok ? 'is-ok' : 'is-err'); } };
      const raw = envInput ? envInput.value.trim() : '';
      if (!raw) { setMsg('先填入任务信封 JSON。', false); return; }
      let envelope = null;
      try { envelope = JSON.parse(raw); } catch (e) { setMsg('信封不是合法 JSON：' + e.message, false); return; }
      if (!envelope || typeof envelope !== 'object' || Array.isArray(envelope)) { setMsg('信封应为 JSON 对象。', false); return; }
      envSubmit.disabled = true;
      setMsg('正在提交准入…', true);
      try {
        const res = await meshPost('/api/mesh/task', { envelope: envelope, payloadBase64: envPayload ? envPayload.value.trim() : '' });
        setMsg('已准入：' + (res.id || envelope.id || '') + '（accepted=' + String(res.accepted) + '）。网关当前只准入，不执行 payload。', true);
        if (typeof toast === 'function') toast('任务信封已通过准入校验', 'success');
      } catch (e) {
        setMsg('准入失败：' + (e && e.message ? e.message : e), false);
      } finally {
        envSubmit.disabled = false;
      }
    });
    // 列表行点击打开节点详情（信任按钮不拦截）
    const content = $('page-content');
    const onRowActivate = function(e) {
      if (e.target.closest && e.target.closest('button, a, input, textarea, select')) return;
      const row = e.target.closest ? e.target.closest('.mesh-device-tappable') : null;
      if (!row) return;
      const fp = row.dataset.nodeFp || '', nid = row.dataset.nodeId || '';
      let rec = null;
      if (typeof _meshPeers !== 'undefined' && fp && _meshPeers[fp]) {
        const p = _meshPeers[fp];
        rec = { kind: 'peer', card: p.card || null, peer: p, fingerprint: p.fingerprint || fp };
      } else if (pairState.members) {
        const c = pairState.members.find(function(m) { return m && m.nodeId === nid; });
        if (c) rec = { kind: 'peer', card: c, peer: peerDiscoverInfo(pairState.discover, c), fingerprint: fp };
      }
      if (rec && rec.card) openNodeDetail(rec, null);
    };
    const onRowKey = function(e) {
      if (e.key !== 'Enter' && e.key !== ' ') return;
      const row = e.target.closest ? e.target.closest('.mesh-device-tappable') : null;
      if (row) { e.preventDefault(); onRowActivate({ target: row }); }
    };
    if (content) {
      content.addEventListener('click', onRowActivate);
      content.addEventListener('keydown', onRowKey);
    }
    const nearList = $('mesh-near-list');
    if (nearList) nearList.addEventListener('click', function(e) {
      if (!e.target.closest || !e.target.closest('button')) return;
      setTimeout(function() { refreshTopologyOnly(); }, 1500);
      setTimeout(function() { refreshTopologyOnly(); }, 3500);
    });
    const nodeSheet = $('node-detail');
    const nodeClose = function(e) {
      if (!e.target.closest || !e.target.closest('[data-sheet-close]')) return;
      if (!nodeSheet || nodeSheet.hidden) return;
      e.preventDefault();
      e.stopPropagation();
      closeNodeDetailShared();
    };
    const escHandler = function(e) {
      if (e.key !== 'Escape' || !nodeSheet || nodeSheet.hidden) return;
      e.preventDefault();
      e.stopPropagation();
      closeNodeDetailShared();
    };
    if (nodeSheet) nodeSheet.addEventListener('click', nodeClose, true);
    window.addEventListener('keydown', escHandler, true);
    if (window.__tsgTopoTimer) { clearInterval(window.__tsgTopoTimer); window.__tsgTopoTimer = null; }
    window.__tsgTopoTimer = setInterval(function() { refreshTopologyOnly(); }, 20000);
    const cleanup = function() {
      stopScan();
      if (window.__tsgTopoTimer) { clearInterval(window.__tsgTopoTimer); window.__tsgTopoTimer = null; }
      if (content) { content.removeEventListener('click', onRowActivate); content.removeEventListener('keydown', onRowKey); }
      if (nodeSheet) nodeSheet.removeEventListener('click', nodeClose, true);
      window.removeEventListener('keydown', escHandler, true);
      if (window.__tsgMeshCleanup === cleanup) window.__tsgMeshCleanup = null;
    };
    window.__tsgMeshCleanup = cleanup;
  }

  async function initMeshExtra() {
    if (!pairState.card) {
      const qrEmpty = $('mesh-qr-empty');
      if (qrEmpty) qrEmpty.textContent = '读取本机能力卡后生成配对码…';
    }
    bindMeshExtra();
    await refreshAll();
  }

  // 把额外区块拼接在原有“我的团队”页末尾；不改 app.9 的巨型模板。
  const baseRenderNetwork = renderNetwork;
  renderNetwork = function() { return baseRenderNetwork() + meshExtraTemplate(); };
  const baseInitNetwork = initNetwork;
  initNetwork = async function() {
    if (typeof window.__tsgMeshCleanup === 'function') window.__tsgMeshCleanup();
    await baseInitNetwork();
    await initMeshExtra();
  };
})();