/* TarsSecureGuard v5.7.0 — 3D 分层思维导图投影引擎（TypeScript 源码）
 * 设计口径：事件驱动 + 预烘 CSS 贴图，无 WebGL、无常驻 rAF，内存开销与普通列表相近。
 * 语义：项目定位在最上层（layer 0），层间沿垂直轴堆叠并向深处错位；同层节点沿 X/Z 平铺。
 * 导出的 app.19b.mindmap3d.js 供 app.19.mindmap.js 使用，不依赖任何第三方库。 */

interface MM3DNode {
  id: string;
  parentId?: string;
  type?: string;
  title?: string;
  layer?: number;
  status?: string;
  x?: number;
  z?: number;
  output?: string;
}
interface MM3DDoc {
  id?: string;
  name?: string;
  nodes?: MM3DNode[];
}
interface MM3DLayer {
  index: number;
  key?: string;
  name?: string;
}
interface MM3DView {
  yaw: number;
  pitch: number;
  zoom: number;
}
interface MM3DOptions {
  onSelect?: (id: string) => void;
  onBackground?: () => void;
}
interface Projected {
  x: number;
  y: number;
  scale: number;
  depth: number;
}

class Mindmap3D {
  private stage: HTMLElement;
  private svg: SVGSVGElement;
  private nodesEl: HTMLElement;
  private opts: MM3DOptions;
  private doc: MM3DDoc | null = null;
  private layers: MM3DLayer[] = [];
  private runtime: any = null;
  private nodeEls: { [id: string]: HTMLElement } = {};
  private nodeData: { [id: string]: MM3DNode } = {};
  private edges: { from: string; to: string }[] = [];
  private world: {
    id: string; x: number; y: number; z: number; layer: number; w: number; h: number;
  }[] = [];
  private layerPlanes: { el: SVGPolygonElement; label: SVGTextElement; index: number; corners: number[][] }[] = [];
  private edgeEls: { el: SVGLineElement; from: string; to: string; kind: string }[] = [];
  private view: MM3DView = { yaw: 0.42, pitch: 0.3, zoom: 1 };
  private selectedId = '';
  private drag: { x: number; y: number; yaw: number; pitch: number; moved: boolean; id: string } | null = null;
  private pointers: { [id: number]: { x: number; y: number } } = {};
  private pinch: { dist: number; zoom: number } | null = null;
  private bound: Array<[string, EventListener, EventTarget]> = [];
  private raf = 0;

  constructor(stage: HTMLElement, svg: SVGSVGElement, nodesEl: HTMLElement, opts: MM3DOptions) {
    this.stage = stage;
    this.svg = svg;
    this.nodesEl = nodesEl;
    this.opts = opts || {};
    this.bind();
  }

  private listen(target: EventTarget, type: string, fn: EventListener): void {
    target.addEventListener(type, fn);
    this.bound.push([type, fn, target]);
  }

  private bind(): void {
    this.listen(this.stage, 'pointerdown', ((ev: PointerEvent) => {
      const el = (ev.target as HTMLElement).closest('.mm3d-node') as HTMLElement | null;
      const id = el ? (el.getAttribute('data-node-id') || '') : '';
      this.pointers[ev.pointerId] = { x: ev.clientX, y: ev.clientY };
      const ids = Object.keys(this.pointers);
      if (ids.length === 2) {
        const a = this.pointers[Number(ids[0])];
        const b = this.pointers[Number(ids[1])];
        this.pinch = { dist: Math.hypot(a.x - b.x, a.y - b.y) || 1, zoom: this.view.zoom };
        this.drag = null;
        return;
      }
      this.drag = { x: ev.clientX, y: ev.clientY, yaw: this.view.yaw, pitch: this.view.pitch, moved: false, id: id };
      if (el) el.classList.add('is-grabbing');
    }) as EventListener);
    this.listen(window, 'pointermove', ((ev: PointerEvent) => {
      if (this.pointers[ev.pointerId]) this.pointers[ev.pointerId] = { x: ev.clientX, y: ev.clientY };
      const ids = Object.keys(this.pointers);
      if (this.pinch && ids.length === 2) {
        const a = this.pointers[Number(ids[0])];
        const b = this.pointers[Number(ids[1])];
        const d = Math.hypot(a.x - b.x, a.y - b.y) || 1;
        this.view.zoom = Math.max(0.45, Math.min(2.6, this.pinch.zoom * d / this.pinch.dist));
        this.schedule();
        return;
      }
      if (!this.drag) return;
      const dx = ev.clientX - this.drag.x;
      const dy = ev.clientY - this.drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 5) this.drag.moved = true;
      this.view.yaw = this.drag.yaw - dx * 0.0065;
      this.view.pitch = Math.max(-0.25, Math.min(1.15, this.drag.pitch - dy * 0.005));
      this.schedule();
    }) as EventListener);
    const up = ((ev: PointerEvent) => {
      delete this.pointers[ev.pointerId];
      if (Object.keys(this.pointers).length < 2) this.pinch = null;
      if (!this.drag) return;
      const d = this.drag;
      this.drag = null;
      const el = this.nodesEl.querySelector('.is-grabbing');
      if (el) el.classList.remove('is-grabbing');
      if (!d.moved) {
        if (d.id) this.opts.onSelect && this.opts.onSelect(d.id);
        else this.opts.onBackground && this.opts.onBackground();
      }
    }) as EventListener;
    this.listen(window, 'pointerup', up);
    this.listen(window, 'pointercancel', up);
    this.listen(this.stage, 'wheel', ((ev: WheelEvent) => {
      ev.preventDefault();
      const factor = ev.deltaY < 0 ? 1.1 : 0.9;
      this.view.zoom = Math.max(0.45, Math.min(2.6, this.view.zoom * factor));
      this.schedule();
    }) as EventListener);
    this.listen(this.stage, 'dblclick', (() => this.resetView()) as EventListener);
  }

  resetView(): void {
    this.view = { yaw: 0.42, pitch: 0.3, zoom: 1 };
    this.schedule();
  }

  getView(): MM3DView { return { yaw: this.view.yaw, pitch: this.view.pitch, zoom: this.view.zoom }; }

  setData(doc: MM3DDoc | null, layers: MM3DLayer[], runtime: any): void {
    this.doc = doc || null;
    this.layers = layers || [];
    this.runtime = runtime || null;
    this.build();
  }

  select(id: string): void {
    if (this.selectedId && this.nodeEls[this.selectedId]) this.nodeEls[this.selectedId].classList.remove('is-selected');
    this.selectedId = id || '';
    if (this.selectedId && this.nodeEls[this.selectedId]) this.nodeEls[this.selectedId].classList.add('is-selected');
  }

  private build(): void {
    this.nodeEls = {};
    this.nodeData = {};
    this.world = [];
    this.edges = [];
    this.nodesEl.textContent = '';
    while (this.svg.firstChild) this.svg.removeChild(this.svg.firstChild);
    this.layerPlanes = [];
    this.edgeEls = [];
    const ns = 'http://www.w3.org/2000/svg';
    const defs = document.createElementNS(ns, 'defs');
    const grad = document.createElementNS(ns, 'linearGradient');
    grad.setAttribute('id', 'mm3d-topo');
    grad.setAttribute('x1', '0'); grad.setAttribute('y1', '0'); grad.setAttribute('x2', '1'); grad.setAttribute('y2', '1');
    ['#1b2c4d', '#0b1020'].forEach((c, i) => {
      const st = document.createElementNS(ns, 'stop');
      st.setAttribute('offset', String(i * 100) + '%');
      st.setAttribute('stop-color', c);
      st.setAttribute('stop-opacity', i === 0 ? '0.55' : '0.06');
      grad.appendChild(st);
    });
    defs.appendChild(grad);
    this.svg.appendChild(defs);

    const layerEls = document.createElementNS(ns, 'g');
    this.svg.appendChild(layerEls);
    const edgeGroup = document.createElementNS(ns, 'g');
    this.svg.appendChild(edgeGroup);

    const nodes = (this.doc && Array.isArray(this.doc.nodes)) ? this.doc.nodes : [];
    const maxLayer = Math.max(0, ...nodes.map(n => Math.max(0, Math.min(8, Number(n.layer) || 0))));
    for (let li = 0; li <= maxLayer; li++) {
      const poly = document.createElementNS(ns, 'polygon');
      poly.setAttribute('class', 'mm3d-plane mm3d-plane-l' + li);
      layerEls.appendChild(poly);
      const label = document.createElementNS(ns, 'text');
      label.setAttribute('class', 'mm3d-plane-label');
      const def = this.layers.find(l => Number(l.index) === li);
      label.textContent = String(li) + ' · ' + (def && def.name ? def.name : ('层 ' + li));
      layerEls.appendChild(label);
      const corners = [[-560, -230], [560, -230], [560, 230], [-560, 230]];
      this.layerPlanes.push({ el: poly, label: label, index: li, corners: corners });
    }

    // 同层节点沿 X 排开，第二排起向 Z 轴错位，形成可旋转的 3D 展台。
    const byLayer: { [layer: number]: MM3DNode[] } = {};
    nodes.forEach(n => {
      const layer = Math.max(0, Math.min(8, Number(n.layer) || 0));
      (byLayer[layer] = byLayer[layer] || []).push(n);
      this.nodeData[n.id] = n;
    });
    Object.keys(byLayer).forEach(k => {
      const list = byLayer[Number(k)];
      const rows = Math.ceil(list.length / 4);
      const baseY = (Number(k) - 4) * 124;
      list.forEach((n, i) => {
        const row = Math.floor(i / 4);
        const col = i % 4;
        const count = Math.min(4, list.length - row * 4);
        const x = (col - (count - 1) / 2) * 280;
        const z = (row - (rows - 1) / 2) * 190;
        const w = n.type === 'collab' || n.type === 'root' ? 176 : 162;
        const h = 78;
        this.world.push({ id: n.id, x: x, y: baseY, z: z, layer: Number(k), w: w, h: h });
        const el = document.createElement('div');
        el.className = 'mm3d-node mm3d-type-' + (n.type || 'note') + ' mm3d-st-' + (n.status || 'idle');
        el.setAttribute('data-node-id', n.id);
        const badge = document.createElement('span');
        badge.className = 'mm3d-badge';
        badge.textContent = this.typeLabel(n.type || '');
        const title = document.createElement('span');
        title.className = 'mm3d-title';
        title.textContent = n.title || n.id;
        const sub = document.createElement('span');
        sub.className = 'mm3d-sub';
        sub.textContent = this.subLabel(n);
        el.appendChild(badge); el.appendChild(title); el.appendChild(sub);
        if (this.selectedId === n.id) el.classList.add('is-selected');
        this.nodesEl.appendChild(el);
        this.nodeEls[n.id] = el;
      });
    });

    const edgeSet: { [key: string]: boolean } = {};
    nodes.forEach(n => {
      if (n.parentId && this.nodeData[n.parentId]) {
        const key = n.parentId + '>' + n.id;
        if (!edgeSet[key]) { edgeSet[key] = true; this.edges.push({ from: n.parentId, to: n.id }); }
      }
    });
    (this.doc && Array.isArray((this.doc as any).edges) ? (this.doc as any).edges : []).forEach((e: any) => {
      if (e && this.nodeData[e.from] && this.nodeData[e.to]) {
        const key = e.from + '>' + e.to;
        if (!edgeSet[key]) { edgeSet[key] = true; this.edges.push({ from: e.from, to: e.to }); }
      }
    });
    this.edges.forEach(e => {
      const line = document.createElementNS(ns, 'line');
      const kind = (this.nodeData[e.to] && this.nodeData[e.to].type) || 'edge';
      line.setAttribute('class', 'mm3d-edge mm3d-edge-' + kind);
      edgeGroup.appendChild(line);
      this.edgeEls.push({ el: line, from: e.from, to: e.to, kind: kind });
    });
    this.render();
  }

  private typeLabel(t: string): string {
    const map: { [k: string]: string } = {
      root: '定位', positioning: '定位', prompt: '提示词', agent: '智能体', collab: '协作',
      review: '审计', choice: '决策', summary: '总结', module: '模块', develop: '开发',
      kb: '知识库', note: '备注',
    };
    return map[t] || t || '节点';
  }

  private subLabel(n: MM3DNode): string {
    const t = n.type || '';
    let head = '';
    if (t === 'agent') head = '目标 ' + (n.status === 'done' ? '已完成' : (n.status === 'running' ? '执行中' : '待运行'));
    else if (t === 'collab') head = '并行协作';
    else if (t === 'choice') head = '等待人工选择';
    else if (t === 'review') head = '自动复核';
    else if (t === 'module') head = '可复用模块';
    else if (t === 'kb') head = '知识库检索';
    else head = '第 ' + String(Number(n.layer) || 0) + ' 层';
    if (n.status === 'failed') head += ' · 失败';
    if (n.status === 'skipped') head += ' · 已跳过';
    return head;
  }

  private project(wx: number, wy: number, wz: number, w: number, h: number): Projected {
    const cy = Math.cos(this.view.yaw), sy = Math.sin(this.view.yaw);
    const cp = Math.cos(this.view.pitch), sp = Math.sin(this.view.pitch);
    const x1 = wx * cy + wz * sy;
    const z1 = -wx * sy + wz * cy;
    const y2 = wy * cp - z1 * sp;
    const z2 = wy * sp + z1 * cp;
    const fit = Math.min(w / 1160, h / 1400);
    const base = Math.max(0.42, Math.min(1.4, fit * 1.18));
    const zoom = base * this.view.zoom;
    const persp = Math.max(0.62, Math.min(1.65, 980 / (980 - z2 * 0.45)));
    const scale = zoom * persp;
    return {
      x: w * 0.5 + x1 * scale * 1.04,
      y: h * 0.5 + y2 * scale + 10,
      scale: scale,
      depth: z2,
    };
  }

  private schedule(): void {
    if (this.raf) return;
    this.raf = window.requestAnimationFrame(() => { this.raf = 0; this.render(); });
  }

  render(): void {
    const rect = this.stage.getBoundingClientRect();
    const W = Math.max(360, Math.floor(rect.width || 900));
    const H = Math.max(420, Math.floor(rect.height || 560));
    this.svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
    this.svg.setAttribute('width', String(W));
    this.svg.setAttribute('height', String(H));
    // 层平面
    this.layerPlanes.forEach(plane => {
      const y = (plane.index - 4) * 124;
      const pts: Projected[] = plane.corners.map(c => this.project(c[0], y, c[1], W, H));
      plane.el.setAttribute('points', pts.map(p => p.x.toFixed(1) + ',' + p.y.toFixed(1)).join(' '));
      let lp = pts[0];
      pts.forEach(p => { if (p.x < lp.x) lp = p; });
      plane.label.setAttribute('x', String(Math.max(12, Math.min(W - 150, lp.x + 8))));
      plane.label.setAttribute('y', String(Math.max(16, lp.y - 4)));
    });
    // 预计算节点屏幕位置
    const screen: { [id: string]: Projected & { z: number; w: number; h: number } } = {};
    this.world.forEach(w => {
      const p = this.project(w.x, w.y, w.z, W, H);
      screen[w.id] = { x: p.x, y: p.y, scale: p.scale, depth: p.depth, z: p.depth, w: w.w, h: w.h };
    });
    // 边
    this.edgeEls.forEach(edge => {
      const a = screen[edge.from];
      const b = screen[edge.to];
      if (!a || !b) return;
      const ax = a.x, ay = a.y + 8 * a.scale;
      const bx = b.x, by = b.y - 8 * b.scale;
      edge.el.setAttribute('x1', ax.toFixed(1)); edge.el.setAttribute('y1', ay.toFixed(1));
      edge.el.setAttribute('x2', bx.toFixed(1)); edge.el.setAttribute('y2', by.toFixed(1));
      const op = Math.max(0.22, Math.min(0.9, 0.62 * (a.scale + b.scale) / 1.5));
      edge.el.setAttribute('stroke-opacity', op.toFixed(2));
    });
    // 节点
    this.world.forEach(w => {
      const el = this.nodeEls[w.id];
      const p = screen[w.id];
      if (!el || !p) return;
      el.style.transform = 'translate(' + p.x.toFixed(1) + 'px,' + p.y.toFixed(1) + 'px) translate(-50%,-50%) scale(' + Math.max(0.76, Math.min(1.24, p.scale * 1.22)).toFixed(3) + ')';
      el.style.zIndex = String(Math.round(1000 + p.z));
      el.style.opacity = String(Math.max(0.62, Math.min(1, 0.78 + p.scale * 0.3)));
    });
  }

  destroy(): void {
    if (this.raf) { window.cancelAnimationFrame(this.raf); this.raf = 0; }
    this.bound.forEach(([type, fn, target]) => target.removeEventListener(type, fn));
    this.bound = [];
    this.nodesEl.textContent = '';
    while (this.svg.firstChild) this.svg.removeChild(this.svg.firstChild);
    this.nodeEls = {};
    this.world = [];
    this.edgeEls = [];
    this.layerPlanes = [];
  }
}

(window as any).TsgMindmap3D = Mindmap3D;