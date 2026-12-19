'use strict';
/* TarsSecureGuard UI — 知识库 3D 语义星图（v5.5.99）
   Canvas2D 静态投影 + 预烘 orb 贴图：无常驻 rAF、无 WebGL 上下文，
   仅在拖动/缩放/切换时事件驱动重绘。坐标来自 /api/kb/graph3d，
   用户拖动后 POST /api/kb/graph3d/layout 持久化，智能体可 GET 同一图。 */
var KB3D = {
  graph: null,
  yaw: 0.55,
  pitch: -0.28,
  zoom: 1,
  selectedId: '',
  hoverId: '',
  dragging: null,
  rotating: false,
  lastX: 0,
  lastY: 0,
  moved: false,
  screen: [],
  sprites: {},
  dirty: true,
  bound: false,
};

function kb3dColor(n) {
  const c = String(n.color || '#58a6ff');
  return /^#[0-9a-fA-F]{6}$/.test(c) ? c : '#58a6ff';
}

function kb3dSprite(color) {
  if (KB3D.sprites[color]) return KB3D.sprites[color];
  const s = 64;
  const cv = document.createElement('canvas');
  cv.width = s; cv.height = s;
  const ctx = cv.getContext('2d');
  // halo
  const halo = ctx.createRadialGradient(s / 2, s / 2, s * 0.12, s / 2, s / 2, s * 0.5);
  halo.addColorStop(0, color + '88');
  halo.addColorStop(0.55, color + '22');
  halo.addColorStop(1, color + '00');
  ctx.fillStyle = halo;
  ctx.fillRect(0, 0, s, s);
  // glossy orb
  const orb = ctx.createRadialGradient(s * 0.36, s * 0.3, s * 0.04, s / 2, s / 2, s * 0.32);
  orb.addColorStop(0, '#ffffff');
  orb.addColorStop(0.22, color);
  orb.addColorStop(0.78, color);
  orb.addColorStop(1, 'rgba(0,0,0,.55)');
  ctx.fillStyle = orb;
  ctx.beginPath();
  ctx.arc(s / 2, s / 2, s * 0.28, 0, Math.PI * 2);
  ctx.fill();
  // rim light
  ctx.strokeStyle = 'rgba(255,255,255,.35)';
  ctx.lineWidth = 1.2;
  ctx.beginPath();
  ctx.arc(s / 2, s / 2, s * 0.275, Math.PI * 0.9, Math.PI * 1.75);
  ctx.stroke();
  KB3D.sprites[color] = cv;
  return cv;
}

function kb3dNodes() {
  return (KB3D.graph && KB3D.graph.nodes) || [];
}

function kb3dProject() {
  const cv = document.getElementById('kb-3d-canvas');
  if (!cv) return null;
  const W = cv.width || 720, H = cv.height || 440;
  const cy = Math.cos(KB3D.yaw), sy = Math.sin(KB3D.yaw);
  const cx = Math.cos(KB3D.pitch), sx = Math.sin(KB3D.pitch);
  const base = Math.min(W, H) * 0.34 * KB3D.zoom;
  const out = [];
  kb3dNodes().forEach(n => {
    const x = Number(n.x) || 0, y = Number(n.y) || 0, z = Number(n.z) || 0;
    const x1 = x * cy + z * sy;
    const z1 = -x * sy + z * cy;
    const y2 = y * cx - z1 * sx;
    const z2 = y * sx + z1 * cx;
    const persp = 3.1 / (3.1 - z2 * 0.72);
    out.push({
      n: n, sx: W / 2 + x1 * base * persp, sy: H / 2 + y2 * base * persp,
      z2: z2, persp: persp, r: (7 + Math.min(11, (Number(n.weight) || 0.2) * 12)) * persp * Math.sqrt(KB3D.zoom),
    });
  });
  out.sort((a, b) => a.z2 - b.z2);
  KB3D.screen = out;
  return out;
}

function kb3dResize(cv) {
  const rect = cv.getBoundingClientRect();
  if (!rect.width || !rect.height) return false;
  const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
  const W = Math.min(960, Math.max(360, Math.round(rect.width * dpr)));
  const H = Math.min(600, Math.max(300, Math.round(rect.height * dpr)));
  if (cv.width !== W || cv.height !== H) { cv.width = W; cv.height = H; }
  return true;
}

function kb3dDraw() {
  const cv = document.getElementById('kb-3d-canvas');
  if (!cv || !cv.getContext) return;
  if (!kb3dResize(cv)) return;
  const ctx = cv.getContext('2d');
  const W = cv.width, H = cv.height;
  ctx.clearRect(0, 0, W, H);
  const bg = ctx.createRadialGradient(W * 0.5, H * 0.45, 10, W * 0.5, H * 0.5, Math.max(W, H) * 0.72);
  bg.addColorStop(0, 'rgba(56,105,190,.22)');
  bg.addColorStop(0.55, 'rgba(15,23,42,.20)');
  bg.addColorStop(1, 'rgba(0,0,0,.34)');
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, W, H);
  const nodes = kb3dProject() || [];
  if (!nodes.length) {
    ctx.fillStyle = 'rgba(230,237,243,.65)';
    ctx.font = '14px system-ui, sans-serif';
    ctx.textAlign = 'center';
    ctx.fillText('暂无知识条目，先导入或新建一个条目后再看 3D 星图。', W / 2, H / 2);
    return;
  }
  const pos = {};
  nodes.forEach(p => { pos[p.n.id] = p; });
  const selId = KB3D.selectedId;
  const edges = (KB3D.graph.edges || []);
  // similarity edges first
  edges.forEach(e => {
    const a = pos[e.from], b = pos[e.to];
    if (!a || !b) return;
    const alpha = Math.min(0.55, 0.10 + Number(e.similarity || 0) * 0.55) * (a.z2 + b.z2 > 0 ? 1 : 0.5);
    const hit = selId && (e.from === selId || e.to === selId);
    ctx.strokeStyle = hit ? 'rgba(188,140,255,.85)' : 'rgba(124,160,255,' + alpha.toFixed(3) + ')';
    ctx.lineWidth = (hit ? 1.6 : 1) * (W / 720);
    ctx.beginPath();
    ctx.moveTo(a.sx, a.sy);
    ctx.lineTo(b.sx, b.sy);
    ctx.stroke();
  });
  const neighbors = {};
  if (selId) edges.forEach(e => {
    if (e.from === selId) neighbors[e.to] = true;
    if (e.to === selId) neighbors[e.from] = true;
  });
  nodes.forEach(p => {
    const n = p.n;
    const col = kb3dColor(n);
    const img = kb3dSprite(col);
    const sz = Math.max(14, p.r * 2.35);
    ctx.globalAlpha = 0.72 + (p.z2 + 1) * 0.14;
    ctx.drawImage(img, p.sx - sz / 2, p.sy - sz / 2, sz, sz);
    ctx.globalAlpha = 1;
    if (n.id === selId) {
      ctx.strokeStyle = '#ffffff';
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(p.sx, p.sy, p.r + 3, 0, Math.PI * 2);
      ctx.stroke();
    } else if (n.id === KB3D.hoverId) {
      ctx.strokeStyle = 'rgba(255,255,255,.75)';
      ctx.lineWidth = 1.3;
      ctx.beginPath();
      ctx.arc(p.sx, p.sy, p.r + 2, 0, Math.PI * 2);
      ctx.stroke();
    }
  });
  let labels = 0;
  nodes.forEach(p => {
    const n = p.n;
    const important = n.id === selId || n.id === KB3D.hoverId || neighbors[n.id] || n.custom || (Number(n.weight) || 0) >= 0.34;
    if (!important && labels >= 12) return;
    if (!important && p.z2 < -0.1) return;
    labels++;
    const text = String(n.title || n.id || '');
    const short = text.length > 13 ? text.slice(0, 12) + '…' : text;
    ctx.font = (n.id === selId ? '600 ' : '') + Math.round(12 * Math.min(1.25, Math.sqrt(KB3D.zoom))) + 'px system-ui, "Microsoft YaHei UI", sans-serif';
    ctx.textAlign = 'center';
    ctx.fillStyle = 'rgba(4,10,20,.82)';
    ctx.fillText(short, p.sx + 1, p.sy - p.r - 6);
    ctx.fillStyle = n.id === selId ? '#ffffff' : 'rgba(226,236,248,.88)';
    ctx.fillText(short, p.sx, p.sy - p.r - 7);
  });
}

function kb3dSelect(id) {
  KB3D.selectedId = id || '';
  kb3dRenderSide();
  kb3dDraw();
}

function kb3dRenderSide() {
  const box = document.getElementById('kb-3d-side');
  if (!box) return;
  box.replaceChildren();
  const nodes = kb3dNodes();
  const cur = nodes.find(n => n.id === KB3D.selectedId);
  if (!cur) {
    const head = document.createElement('div');
    head.className = 'kb-3d-side-title';
    head.textContent = '选择一个节点';
    const p = document.createElement('p');
    p.className = 'text-xs text-muted';
    p.textContent = '点击星图节点查看语义邻居；拖动节点即可改变位置并持久化。';
    box.appendChild(head); box.appendChild(p);
    return;
  }
  const title = document.createElement('div');
  title.className = 'kb-3d-side-title';
  title.textContent = cur.title || cur.id;
  const meta = document.createElement('div');
  meta.className = 'kb-3d-side-meta';
  meta.textContent = (cur.category || 'general') + ' · ' + (cur.custom ? '已手动布局' : '自动布局');
  box.appendChild(title); box.appendChild(meta);
  if (cur.preview) {
    const pv = document.createElement('p');
    pv.className = 'text-xs text-muted kb-3d-preview';
    pv.textContent = cur.preview;
    box.appendChild(pv);
  }
  const open = document.createElement('button');
  open.type = 'button'; open.className = 'btn btn-primary btn-sm'; open.textContent = '在文档中打开';
  open.addEventListener('click', () => {
    if (window._kbEdit) window._kbEdit(cur.id);
    kbSetView('doc');
  });
  box.appendChild(open);
  const edges = (KB3D.graph.edges || []).filter(e => e.from === cur.id || e.to === cur.id)
    .sort((a, b) => Number(b.similarity || 0) - Number(a.similarity || 0)).slice(0, 8);
  const lab = document.createElement('div');
  lab.className = 'kb-eyebrow kb-3d-side-sub';
  lab.textContent = '语义邻居（' + edges.length + '）';
  box.appendChild(lab);
  if (!edges.length) {
    const none = document.createElement('p'); none.className = 'text-xs text-muted'; none.textContent = '暂无相似边，说明该条目语义较独立。';
    box.appendChild(none); return;
  }
  edges.forEach(e => {
    const otherId = e.from === cur.id ? e.to : e.from;
    const other = nodes.find(n => n.id === otherId);
    if (!other) return;
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'kb-3d-neighbor';
    const dot = document.createElement('i'); dot.className = 'kb-dot'; dot.style.setProperty('--dot', kb3dColor(other));
    const nm = document.createElement('span'); nm.textContent = other.title || other.id;
    const sc = document.createElement('span'); sc.className = 'kb-3d-sim'; sc.textContent = Math.round(Number(e.similarity || 0) * 100) + '%';
    btn.appendChild(dot); btn.appendChild(nm); btn.appendChild(sc);
    btn.addEventListener('click', () => kb3dSelect(other.id));
    box.appendChild(btn);
  });
}

function kb3dHit(cv, ev) {
  const rect = cv.getBoundingClientRect();
  const x = (ev.clientX - rect.left) * (cv.width / Math.max(1, rect.width));
  const y = (ev.clientY - rect.top) * (cv.height / Math.max(1, rect.height));
  let best = null, bestD = Infinity;
  KB3D.screen.forEach(p => {
    const d = Math.hypot(p.sx - x, p.sy - y);
    if (d <= Math.max(12, p.r + 6) && d < bestD) { best = p; bestD = d; }
  });
  return best;
}

function kb3dWorldFromPointer(cv, ev, node, z2) {
  const rect = cv.getBoundingClientRect();
  const px = (ev.clientX - rect.left) * (cv.width / Math.max(1, rect.width));
  const py = (ev.clientY - rect.top) * (cv.height / Math.max(1, rect.height));
  const W = cv.width, H = cv.height;
  const base = Math.min(W, H) * 0.34 * KB3D.zoom;
  const persp = 3.1 / (3.1 - z2 * 0.72);
  const rx = (px - W / 2) / (base * persp);
  const ry = (py - H / 2) / (base * persp);
  const cy = Math.cos(KB3D.yaw), sy = Math.sin(KB3D.yaw);
  const cx = Math.cos(KB3D.pitch), sx = Math.sin(KB3D.pitch);
  const x1 = rx * cy - z2 * sy;
  const z1 = rx * sy + z2 * cy;
  const y = ry * cx + z1 * sx;
  const z = -ry * sx + z1 * cx;
  const clamp = v => Math.max(-1, Math.min(1, v));
  return { x: clamp(x1), y: clamp(y), z: clamp(z) };
}

function kb3dBindCanvas() {
  const cv = document.getElementById('kb-3d-canvas');
  if (!cv || cv.dataset.kb3dBound === '1') return;
  cv.dataset.kb3dBound = '1';
  cv.addEventListener('pointerdown', ev => {
    const hit = kb3dHit(cv, ev);
    KB3D.moved = false; KB3D.lastX = ev.clientX; KB3D.lastY = ev.clientY;
    if (hit) {
      KB3D.dragging = hit.n;
      kb3dSelect(hit.n.id);
    } else {
      KB3D.rotating = true;
    }
    try { cv.setPointerCapture(ev.pointerId); } catch (e) {}
  });
  cv.addEventListener('pointermove', ev => {
    if (KB3D.dragging) {
      const cur = KB3D.screen.find(p => p.n.id === KB3D.dragging.id);
      if (!cur) return;
      const w = kb3dWorldFromPointer(cv, ev, KB3D.dragging, cur.z2);
      KB3D.dragging.x = w.x; KB3D.dragging.y = w.y; KB3D.dragging.z = w.z;
      KB3D.dragging.custom = true;
      KB3D.moved = true;
      kb3dDraw();
      return;
    }
    if (KB3D.rotating) {
      const dx = ev.clientX - KB3D.lastX, dy = ev.clientY - KB3D.lastY;
      KB3D.lastX = ev.clientX; KB3D.lastY = ev.clientY;
      if (Math.abs(dx) + Math.abs(dy) > 0) KB3D.moved = true;
      KB3D.yaw += dx * 0.008;
      KB3D.pitch = Math.max(-1.25, Math.min(1.25, KB3D.pitch + dy * 0.006));
      kb3dDraw();
      return;
    }
    const hit = kb3dHit(cv, ev);
    const id = hit ? hit.n.id : '';
    if (id !== KB3D.hoverId) {
      KB3D.hoverId = id;
      cv.style.cursor = id ? 'grab' : 'default';
      kb3dDraw();
    }
  });
  const endDrag = async ev => {
    const moving = KB3D.dragging;
    KB3D.rotating = false;
    if (moving) {
      KB3D.dragging = null;
      if (KB3D.moved) {
        try {
          await API.post('/api/kb/graph3d/layout', { id: moving.id, x: moving.x, y: moving.y, z: moving.z });
          moving.custom = true;
          kb3dRenderSide();
          kb3dUpdateStat();
          toast('已保存节点布局', 'success');
        } catch (e) {
          toast('保存布局失败：' + (e && e.message ? e.message : e), 'error');
        }
      }
    }
    try { if (cv.hasPointerCapture && cv.hasPointerCapture(ev.pointerId)) cv.releasePointerCapture(ev.pointerId); } catch (e2) {}
  };
  cv.addEventListener('pointerup', endDrag);
  cv.addEventListener('pointercancel', endDrag);
  cv.addEventListener('wheel', ev => {
    ev.preventDefault();
    const f = ev.deltaY > 0 ? 0.9 : 1.1;
    KB3D.zoom = Math.max(0.55, Math.min(1.85, KB3D.zoom * f));
    kb3dDraw();
  }, { passive: false });
  window.addEventListener('resize', () => { if (KBUI.view === '3d') kb3dDraw(); });
}

function kb3dUpdateStat() {
  const el = document.getElementById('kb-3d-stat');
  const g = KB3D.graph;
  if (!el || !g) return;
  el.textContent = fmtInt(g.nodeCount || 0) + ' 节点 · ' + fmtInt(g.edgeCount || 0) + ' 相似边 · ' + fmtInt(g.customCount || 0) + ' 手动布局';
}

async function kbLoadGraph3D(force) {
  const cv = document.getElementById('kb-3d-canvas');
  if (!cv) return;
  if (!force && KB3D.graph && !KB3D.dirty) { kb3dDraw(); return; }
  try {
    const g = await API.get('/api/kb/graph3d');
    KB3D.graph = g || { nodes: [], edges: [] };
    KB3D.dirty = false;
    if (!KB3D.selectedId || !kb3dNodes().some(n => n.id === KB3D.selectedId)) {
      KB3D.selectedId = (kb3dNodes()[0] || {}).id || '';
    }
    kb3dUpdateStat();
    kb3dRenderSide();
    kb3dDraw();
  } catch (e) {
    const side = document.getElementById('kb-3d-side');
    if (side) {
      side.replaceChildren();
      const p = document.createElement('p'); p.className = 'text-xs sec-ext-error';
      p.textContent = '读取 3D 星图失败：' + (e && e.message ? e.message : e);
      side.appendChild(p);
    }
  }
}

async function kb3dResetLayout() {
  if (!window.confirm('重置所有手动拖动过的 3D 节点布局？')) return;
  try {
    await API.post('/api/kb/graph3d/layout', { resetAll: true });
    toast('已重置 3D 布局', 'success');
    await kbLoadGraph3D(true);
  } catch (e) {
    toast('重置布局失败：' + (e && e.message ? e.message : e), 'error');
  }
}

function kbSetView(view) {
  KBUI.view = view === '3d' ? '3d' : 'doc';
  const main = document.getElementById('kb-main');
  if (main) main.classList.toggle('kb-show-3d', KBUI.view === '3d');
  const tDoc = document.getElementById('kb-tab-doc');
  const t3d = document.getElementById('kb-tab-3d');
  if (tDoc) { tDoc.classList.toggle('is-active', KBUI.view === 'doc'); tDoc.setAttribute('aria-selected', KBUI.view === 'doc' ? 'true' : 'false'); }
  if (t3d) { t3d.classList.toggle('is-active', KBUI.view === '3d'); t3d.setAttribute('aria-selected', KBUI.view === '3d' ? 'true' : 'false'); }
  if (KBUI.view === '3d') {
    setTimeout(() => { kbLoadGraph3D(false); }, 0);
  }
}

function kbBind3D() {
  if (!KB3D.bound) {
    KB3D.bound = true;
    const tDoc = document.getElementById('kb-tab-doc');
    const t3d = document.getElementById('kb-tab-3d');
    if (tDoc) tDoc.addEventListener('click', () => kbSetView('doc'));
    if (t3d) t3d.addEventListener('click', () => kbSetView('3d'));
    const rel = document.getElementById('kb-3d-reload');
    const rst = document.getElementById('kb-3d-reset');
    if (rel) rel.addEventListener('click', () => kbLoadGraph3D(true));
    if (rst) rst.addEventListener('click', kb3dResetLayout);
  }
  kb3dBindCanvas();
  if (KBUI.view === '3d') setTimeout(() => kbLoadGraph3D(false), 0);
}

window._kb3dMarkDirty = function() { KB3D.dirty = true; };
window._kbSetView = kbSetView;