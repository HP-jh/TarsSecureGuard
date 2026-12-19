'use strict';
// ===================== app.16.gesture.js =====================
// v5.6.1 手势层：
// 1) 统一的速度采样 / 速度继承动画（Web Animations API），不引入依赖；
// 2) 底部 sheet 拖拽（跟手 + 最近 100ms 速度决定松手关闭与回弹时长）；
// 3) 手机边缘滑出侧栏；手机主 tab 横滑切页；
// 4) Dashboard 下拉刷新；共享元素转场封装 tsgSharedTransition。
// 减动效（prefers-reduced-motion）下全部禁用，行为退回同步开关。
(function() {
  const reduced = function() {
    return !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  };
  const clamp = function(v, a, b) { return Math.max(a, Math.min(b, v)); };
  // 手势速度（px/ms）越大，动画越短、越不回弹：220–420ms 区间
  function springDuration(speed, min, max) {
    const lo = min || 180, hi = max || 420;
    const v = Math.max(0, Math.abs(speed || 0));
    return Math.round(clamp(hi - v * 180, lo, hi));
  }
  function prefersReducedMotionNow() { return reduced(); }
  const SHEET_DISMISS_PX = 110;
  const SHEET_DISMISS_V = 0.55;

  // 通用拖动手势：记录最近 100ms 采样点，松手时给出 vx/vy（px/ms）
  function bindDrag(el, opts) {
    if (!el || el.dataset.tsgDragBound === '1') return;
    el.dataset.tsgDragBound = '1';
    let active = false, pointerId = null, sx = 0, sy = 0, samples = [];
    function stop() { if (el._tsgDragReset) el._tsgDragReset(); }
    function down(e) {
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      if (opts.canStart && !opts.canStart(e)) return;
      active = true; pointerId = e.pointerId; sx = e.clientX; sy = e.clientY;
      samples = [{ t: e.timeStamp, x: sx, y: sy }];
      try { el.setPointerCapture(pointerId); } catch (_) {}
      if (opts.onStart) opts.onStart(e);
    }
    function move(e) {
      if (!active || e.pointerId !== pointerId) return;
      const dx = e.clientX - sx, dy = e.clientY - sy;
      samples.push({ t: e.timeStamp, x: e.clientX, y: e.clientY });
      while (samples.length > 2 && e.timeStamp - samples[0].t > 120) samples.shift();
      if (opts.onMove) opts.onMove(e, { dx: dx, dy: dy });
    }
    function finish(e) {
      if (!active || (pointerId !== null && e.pointerId !== pointerId && e.type !== 'pointercancel')) return;
      active = false;
      let vx = 0, vy = 0;
      if (samples.length >= 2) {
        const first = samples[0], last = samples[samples.length - 1];
        const dt = Math.max(1, last.t - first.t);
        vx = (last.x - first.x) / dt;
        vy = (last.y - first.y) / dt;
      }
      const dx = e.clientX - sx, dy = e.clientY - sy;
      if (opts.onEnd) opts.onEnd(e, { dx: dx, dy: dy, vx: vx, vy: vy, cancelled: e.type === 'pointercancel' });
      pointerId = null; samples = [];
    }
    el.addEventListener('pointerdown', down);
    el.addEventListener('pointermove', move);
    el.addEventListener('pointerup', finish);
    el.addEventListener('pointercancel', finish);
  }

  // 共享元素转场：不支持或减动效时同步执行
  function tsgSharedTransition(fn) {
    if (!document.startViewTransition || reduced()) { fn(); return null; }
    try {
      return document.startViewTransition(fn);
    } catch (_) {
      fn();
      return null;
    }
  }
  window.tsgSharedTransition = tsgSharedTransition;
  window.tsgSpringDuration = springDuration;

  // ---------- 1) 底部 sheet 拖拽（替代旧 app.6 内的实现）----------
  function initSheetDrag(wrap) {
    const panel = wrap && wrap.querySelector('.sheet');
    if (!panel) return;
    const backdrop = wrap.querySelector('.sheet-backdrop');
    let anim = null;
    function cancelAnim() {
      if (anim) { try { anim.cancel(); } catch (_) {} anim = null; }
    }
    bindDrag(panel, {
      canStart: function(e) {
        if (wrap.hidden) return false;
        const grab = e.target.closest('.sheet-grab');
        const head = !grab && e.target.closest('.sheet-head');
        if (!grab && !head) return false;
        if (e.target.closest('button, a, input, textarea, select')) return false;
        return true;
      },
      onStart: function() {
        cancelAnim();
        panel.classList.add('dragging');
        panel.classList.remove('settle');
      },
      onMove: function(e, st) {
        if (reduced()) return;
        const dy = Math.max(0, st.dy);
        panel.style.transform = 'translateY(' + dy + 'px)';
        if (backdrop) backdrop.style.opacity = String(Math.max(0.15, 1 - dy / 260));
      },
      onEnd: function(e, st) {
        panel.classList.remove('dragging');
        if (reduced()) { panel.style.transform = ''; if (backdrop) backdrop.style.opacity = '1'; return; }
        const dy = Math.max(0, st.dy);
        const v = Math.max(0, st.vy);
        if (st.cancelled) {
          panel.style.transform = ''; if (backdrop) backdrop.style.opacity = '1';
          return;
        }
        if (dy > SHEET_DISMISS_PX || (dy > 24 && v > SHEET_DISMISS_V)) {
          // 速度够快时由 closeSheet 的 settle 过渡接管（220ms），当前位移不断裂
          closeSheet(wrap);
          return;
        }
        const dur = springDuration(v, 180, 420);
        anim = panel.animate(
          [{ transform: 'translateY(' + dy + 'px)' }, { transform: 'translateY(0px)' }],
          { duration: dur, easing: 'cubic-bezier(0.22, 1, 0.36, 1)', fill: 'both' }
        );
        if (backdrop) {
          backdrop.animate([{ opacity: backdrop.style.opacity || '1' }, { opacity: '1' }],
            { duration: dur, easing: 'ease-out', fill: 'both' });
        }
        anim.finished.then(function() {
          panel.style.transform = '';
          if (backdrop) backdrop.style.opacity = '1';
          cancelAnim();
        }).catch(function() { cancelAnim(); });
      },
    });
  }
  document.querySelectorAll('.sheet-wrap').forEach(initSheetDrag);

  // ---------- 2) 手机左边缘滑出侧栏 ----------
  (function initEdgeSidebar() {
    const sb = document.getElementById('sidebar');
    const mask = document.getElementById('sidebar-mask');
    if (!sb) return;
    const narrow = function() { return window.matchMedia && window.matchMedia('(max-width: 899px)').matches; };
    let tracking = false, dragging = false, pid = null, sx = 0, sy = 0, samples = [], width = 0;
    function reset() { tracking = false; dragging = false; pid = null; samples = []; }
    document.addEventListener('pointerdown', function(e) {
      if (!narrow() || reduced()) return;
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      if (sb.classList.contains('open')) return;
      if (document.querySelector('.sheet-wrap:not([hidden])')) return;
      if (e.clientX > 24) return;
      tracking = true; dragging = false; pid = e.pointerId;
      sx = e.clientX; sy = e.clientY; width = sb.offsetWidth || 280;
      samples = [{ t: e.timeStamp, x: sx }];
    }, { capture: true, passive: true });
    document.addEventListener('pointermove', function(e) {
      if (!tracking || e.pointerId !== pid) return;
      const dx = e.clientX - sx, dy = e.clientY - sy;
      samples.push({ t: e.timeStamp, x: e.clientX });
      while (samples.length > 2 && e.timeStamp - samples[0].t > 120) samples.shift();
      if (!dragging) {
        if (Math.abs(dx) < 8 || Math.abs(dy) > Math.abs(dx)) {
          if (Math.abs(dy) > 12) reset();
          return;
        }
        dragging = true;
      }
      if (dx <= 0) return;
      const x = clamp(-width + dx, -width, 0);
      sb.classList.add('open');
      sb.style.transform = 'translateX(' + x + 'px)';
      if (mask) {
        mask.classList.add('show');
        mask.style.display = 'block';
        mask.style.opacity = String(clamp((x + width) / width, 0, 1));
      }
    }, { passive: true });
    function finish(e) {
      if (!tracking || e.pointerId !== pid) return;
      const dx = e.clientX - sx;
      let vx = 0;
      if (samples.length >= 2) {
        const dt = Math.max(1, e.timeStamp - samples[0].t);
        vx = (samples[samples.length - 1].x - samples[0].x) / dt;
      }
      if (dragging && (dx > width * 0.3 || (dx > 30 && vx > 0.4))) {
        if (mask) { mask.style.opacity = '1'; }
        sb.classList.add('open');
        sb.style.transform = '';
        const dur = springDuration(vx, 160, 360);
        sb.animate([{ transform: 'translateX(' + clamp(-width + dx, -width, 0) + 'px)' }, { transform: 'translateX(0px)' }],
          { duration: dur, easing: 'cubic-bezier(0.22,1,0.36,1)' });
        if (mask) { mask.style.display = ''; mask.style.opacity = ''; mask.classList.add('show'); }
        document.body.classList.add('sidebar-open');
      } else {
        let closeDur = 0;
        if (dragging) {
          closeDur = springDuration(vx, 140, 280);
          sb.animate([{ transform: 'translateX(' + clamp(-width + dx, -width, 0) + 'px)' }, { transform: 'translateX(' + (-width) + 'px)' }],
            { duration: closeDur, easing: 'ease-out' });
        }
        setTimeout(function() {
          sb.classList.remove('open');
          sb.style.transform = '';
          if (mask) { mask.classList.remove('show'); mask.style.display = ''; mask.style.opacity = ''; }
          document.body.classList.remove('sidebar-open');
        }, closeDur);
      }
      reset();
    }
    document.addEventListener('pointerup', finish);
    document.addEventListener('pointercancel', finish);
  })();

  // ---------- 3) 手机主 tab 横滑切页 ----------
  (function initTabSwipe() {
    const content = document.getElementById('page-content');
    if (!content) return;
    const narrow = function() { return window.matchMedia && window.matchMedia('(max-width: 899px)').matches; };
    let tracking = false, dragging = false, pid = null, sx = 0, sy = 0, lastDx = 0, samples = [];
    const blocked = function(t) {
      return !!(t.closest && t.closest('input,textarea,select,button,a,[data-tsg-click],.sheet-wrap,.modal,.kb-tree,.kb-main,.kb-editor,.kb-3d-stage,.canvas-wrap,.orch-wrap,.tabs,.chip-row,.code-block,pre'));
    };
    content.addEventListener('pointerdown', function(e) {
      if (!narrow() || reduced()) return;
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      if (blocked(e.target)) return;
      tracking = true; dragging = false; pid = e.pointerId; sx = e.clientX; sy = e.clientY; lastDx = 0;
      samples = [{ t: e.timeStamp, x: sx }];
    }, { passive: true });
    content.addEventListener('pointermove', function(e) {
      if (!tracking || e.pointerId !== pid) return;
      const dx = e.clientX - sx, dy = e.clientY - sy;
      samples.push({ t: e.timeStamp, x: e.clientX });
      while (samples.length > 2 && e.timeStamp - samples[0].t > 120) samples.shift();
      if (!dragging) {
        if (Math.abs(dx) < 10) return;
        if (Math.abs(dy) > Math.abs(dx) * 1.25) { tracking = false; return; }
        dragging = true;
        if (content._tsgResetAnim) content._tsgResetAnim();
      }
      lastDx = dx;
      content.style.transform = 'translateX(' + (dx * 0.35) + 'px)';
      content.style.opacity = String(Math.max(0.72, 1 - Math.abs(dx) / 700));
    }, { passive: true });
    content.addEventListener('pointerup', function(e) {
      if (!tracking || e.pointerId !== pid) return;
      tracking = false;
      if (!dragging) return;
      dragging = false;
      const dx = lastDx;
      let vx = 0;
      if (samples.length >= 2) {
        const dt = Math.max(1, samples[samples.length - 1].t - samples[0].t);
        vx = (samples[samples.length - 1].x - samples[0].x) / dt;
      }
      const cur = (typeof State !== 'undefined' ? State.get('currentPage') : document.body.dataset.page);
      const idx = typeof mobileTabIndex === 'function' ? mobileTabIndex(cur) : -1;
      const w = content.clientWidth || 390;
      const threshold = Math.min(96, w * 0.2);
      const goNext = (dx < -threshold || (dx < -24 && vx < -0.45)) && idx >= 0 && idx < MOBILE_TABS.length - 1;
      const goPrev = (dx > threshold || (dx > 24 && vx > 0.45)) && idx > 0;
      const targetTab = goNext ? MOBILE_TABS[idx + 1] : (goPrev ? MOBILE_TABS[idx - 1] : null);
      content.style.transform = '';
      content.style.opacity = '';
      if (targetTab && typeof navigateTo === 'function') {
        navigateTo(targetTab.id);
      } else {
        const dur = springDuration(vx, 160, 320);
        const anim = content.animate(
          [{ transform: 'translateX(' + (dx * 0.35) + 'px)', opacity: content.style.opacity || '1' },
           { transform: 'translateX(0px)', opacity: '1' }],
          { duration: dur, easing: 'cubic-bezier(0.22,1,0.36,1)' }
        );
        content._tsgResetAnim = function() { try { anim.cancel(); } catch (_) {} content._tsgResetAnim = null; };
        anim.finished.catch(function() {}).then(function() {
          content.style.transform = ''; content.style.opacity = ''; content._tsgResetAnim = null;
        });
      }
    }, { passive: true });
    content.addEventListener('pointercancel', function() {
      if (!tracking) return;
      tracking = false; dragging = false;
      content.style.transform = ''; content.style.opacity = '';
    }, { passive: true });
  })();

  // ---------- 4) Dashboard 下拉刷新 ----------
  (function initPullToRefresh() {
    const content = document.getElementById('page-content');
    const indicator = document.getElementById('ptr-indicator');
    if (!content || !indicator) return;
    const narrow = function() { return window.matchMedia && window.matchMedia('(max-width: 899px)').matches; };
    let tracking = false, pulling = false, pid = null, sy = 0, pull = 0, busy = false;
    content.addEventListener('pointerdown', function(e) {
      if (!narrow() || reduced() || busy) return;
      if (e.pointerType === 'mouse') return;
      if (document.body.dataset.page !== 'dashboard') return;
      if (window.scrollY > 0) return;
      if (e.target.closest && e.target.closest('input,textarea,select,button,a,.sheet-wrap')) return;
      tracking = true; pulling = false; pid = e.pointerId; sy = e.clientY; pull = 0;
    }, { passive: true });
    content.addEventListener('pointermove', function(e) {
      if (!tracking || e.pointerId !== pid) return;
      const dy = e.clientY - sy;
      if (dy <= 0) return;
      pulling = true;
      pull = Math.min(86, dy * 0.5);
      indicator.style.transform = 'translate(-50%, ' + (pull - 48) + 'px)';
      indicator.style.opacity = String(Math.min(1, pull / 48));
      indicator.textContent = pull >= 56 ? '松开刷新' : '下拉刷新';
    }, { passive: true });
    function end(e) {
      if (!tracking || e.pointerId !== pid) return;
      tracking = false;
      if (!pulling) return;
      pulling = false;
      if (pull >= 56) {
        busy = true;
        indicator.textContent = '正在刷新…';
        indicator.style.transform = 'translate(-50%, 12px)';
        indicator.style.opacity = '1';
        Promise.resolve()
          .then(function() { return typeof initDashboard === 'function' ? initDashboard() : null; })
          .catch(function() {})
          .then(function() {
            setTimeout(function() {
              indicator.style.opacity = '0';
              indicator.style.transform = 'translate(-50%, -48px)';
              busy = false;
              pull = 0;
            }, 280);
          });
      } else {
        indicator.style.opacity = '0';
        indicator.style.transform = 'translate(-50%, -48px)';
        pull = 0;
      }
    }
    content.addEventListener('pointerup', end, { passive: true });
    content.addEventListener('pointercancel', end, { passive: true });
  })();
})();