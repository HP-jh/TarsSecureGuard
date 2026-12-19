'use strict';
/* TarsSecureGuard UI — 边说边改语音听写（v5.5.99）
   浏览器 Web Speech API 识别（音频不经过网关），final 文本交网关
   /api/voice/dictation/apply 做领域词纠错、口述标点与编辑指令规划，
   再把 nextText 写回当前聚焦的输入框/编辑器并触发 input 刷新预览。 */
var VOICE = {
  panel: null,
  rec: null,
  listening: false,
  wantListen: false,
  target: null,
  targetName: '',
  stack: [],
  interim: '',
  supported: false,
  status: null,
};

function voiceFindEditor(el) {
  if (!el || !el.closest) return null;
  if (VOICE.panel && VOICE.panel.contains(el)) return null;
  if (el.id === 'kb-name' || el.id === 'kb-cat' || el.id === 'kb-tags') return null;
  if (el.tagName === 'TEXTAREA' || (el.tagName === 'INPUT' && (!el.type || el.type === 'text' || el.type === 'search'))) return el;
  return null;
}

function voiceSetTarget(el) {
  const ed = voiceFindEditor(el);
  if (!ed) return;
  VOICE.target = ed;
  VOICE.targetName = ed.id ? '#' + ed.id : (ed.placeholder || ed.tagName.toLowerCase());
  const lab = VOICE.panel && VOICE.panel.querySelector('#voice-target');
  if (lab) lab.textContent = '目标：' + VOICE.targetName;
}

function voiceTargetKind() {
  const id = VOICE.target && VOICE.target.id;
  if (id === 'kb-content') return 'kb';
  if (id && id.indexOf('chat') >= 0) return 'chat';
  return VOICE.target ? 'input' : '';
}

function voiceEl(tag, cls, text) {
  const el = document.createElement(tag);
  if (cls) el.className = cls;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function voiceLog(text, cls) {
  if (!VOICE.panel) return;
  const box = VOICE.panel.querySelector('#voice-log');
  if (!box) return;
  const row = voiceEl('div', 'voice-log-row ' + (cls || ''), text);
  box.insertBefore(row, box.firstChild);
  while (box.childNodes.length > 5) box.removeChild(box.lastChild);
}

function voiceSetState(text, cls) {
  if (!VOICE.panel) return;
  const st = VOICE.panel.querySelector('#voice-state');
  if (st) { st.textContent = text; st.className = 'voice-state ' + (cls || ''); }
  const btn = VOICE.panel.querySelector('#voice-start');
  if (btn) btn.textContent = VOICE.listening ? '停止听写' : '开始听写';
  const orb = VOICE.panel.querySelector('#voice-orb');
  if (orb) orb.classList.toggle('is-live', VOICE.listening);
}

function voiceBuildPanel() {
  if (VOICE.panel) return;
  const p = voiceEl('section', 'voice-panel');
  p.id = 'voice-panel';
  p.setAttribute('role', 'dialog');
  p.setAttribute('aria-label', '边说边改语音听写');
  const head = voiceEl('div', 'voice-head');
  const titleWrap = voiceEl('div');
  titleWrap.appendChild(voiceEl('div', 'kb-eyebrow', 'DICTATION'));
  titleWrap.appendChild(voiceEl('div', 'voice-title', '边说边改 · 语音听写'));
  const close = voiceEl('button', 'voice-x', '✕');
  close.type = 'button';
  close.setAttribute('aria-label', '关闭语音面板');
  close.addEventListener('click', () => voiceToggle());
  head.appendChild(titleWrap); head.appendChild(close);
  p.appendChild(head);

  const body = voiceEl('div', 'voice-body');
  const orbRow = voiceEl('div', 'voice-orb-row');
  const orb = voiceEl('span', 'voice-orb'); orb.id = 'voice-orb';
  const state = voiceEl('span', 'voice-state', '点击开始听写'); state.id = 'voice-state';
  orbRow.appendChild(orb); orbRow.appendChild(state);
  body.appendChild(orbRow);

  const interim = voiceEl('div', 'voice-interim', '识别中的文字会显示在这里…'); interim.id = 'voice-interim';
  body.appendChild(interim);
  const target = voiceEl('div', 'voice-target', '目标：请先点一下输入框或知识库正文'); target.id = 'voice-target';
  body.appendChild(target);

  const chips = voiceEl('div', 'voice-chips');
  ['换行', '删除最后一句', '撤销', '清空', '保存'].forEach(cmd => {
    const b = voiceEl('button', 'voice-chip', cmd);
    b.type = 'button';
    b.addEventListener('click', () => voiceApplyText(cmd));
    chips.appendChild(b);
  });
  body.appendChild(chips);

  const btns = voiceEl('div', 'voice-btns');
  const start = voiceEl('button', 'btn btn-primary btn-sm', '开始听写'); start.id = 'voice-start'; start.type = 'button';
  start.addEventListener('click', () => { if (VOICE.listening) voiceStop(); else voiceStart(); });
  const retry = voiceEl('button', 'btn btn-ghost btn-sm', '重新识别'); retry.type = 'button';
  retry.addEventListener('click', () => { voiceStop(); setTimeout(voiceStart, 200); });
  btns.appendChild(start); btns.appendChild(retry);
  body.appendChild(btns);

  const manualRow = voiceEl('div', 'voice-manual');
  const ta = voiceEl('textarea', 'input voice-manual-input');
  ta.id = 'voice-manual-text'; ta.rows = 2;
  ta.placeholder = '浏览器不支持语音识别？在这里粘贴/输入转写文本，点「应用」走同一套纠错与指令。';
  const apply = voiceEl('button', 'btn btn-primary btn-sm', '应用'); apply.type = 'button';
  apply.addEventListener('click', () => {
    const v = ta.value.trim();
    if (!v) return;
    ta.value = '';
    voiceApplyText(v);
  });
  manualRow.appendChild(ta); manualRow.appendChild(apply);
  body.appendChild(manualRow);

  const log = voiceEl('div', 'voice-log'); log.id = 'voice-log';
  body.appendChild(log);
  const note = voiceEl('p', 'text-xs text-muted voice-note', '音频只在浏览器内由 Web Speech API 识别，不上传网关；网关只接收文字做领域纠错与编辑指令。若浏览器禁用语音服务，可手动粘贴转写文本。');
  body.appendChild(note);
  p.appendChild(body);
  document.body.appendChild(p);
  VOICE.panel = p;
  const sr = window.SpeechRecognition || window.webkitSpeechRecognition;
  VOICE.supported = !!sr;
  if (!VOICE.supported) {
    const st = p.querySelector('#voice-state');
    if (st) st.textContent = '当前浏览器不支持 Web Speech API，请用下方手动转写文本';
  }
  ta.value = '';
}

function voiceStop() {
  VOICE.wantListen = false;
  VOICE.listening = false;
  if (VOICE.rec) { try { VOICE.rec.stop(); } catch (e) {} }
  voiceSetState(VOICE.supported ? '已停止，点击开始继续' : '手动转写模式', '');
}

function voiceStart() {
  voiceBuildPanel();
  if (!VOICE.supported) {
    voiceSetState('当前浏览器不支持语音识别，可用手动转写', 'warn');
    const ta = VOICE.panel.querySelector('#voice-manual-text');
    if (ta) ta.focus();
    return;
  }
  if (VOICE.listening) return;
  const sr = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!VOICE.rec) {
    VOICE.rec = new sr();
    VOICE.rec.lang = 'zh-CN';
    VOICE.rec.continuous = true;
    VOICE.rec.interimResults = true;
    VOICE.rec.maxAlternatives = 1;
    VOICE.rec.onstart = () => { VOICE.listening = true; voiceSetState('正在听写…', 'live'); };
    VOICE.rec.onresult = ev => {
      let interim = '';
      for (let i = ev.resultIndex; i < ev.results.length; i++) {
        const r = ev.results[i];
        const text = (r[0] && r[0].transcript) ? r[0].transcript : '';
        if (r.isFinal) {
          const finalText = text.trim();
          if (finalText) {
            const box = VOICE.panel.querySelector('#voice-interim');
            if (box) box.textContent = '识别：' + finalText;
            voiceApplyText(finalText, 'speech');
          }
        } else {
          interim += text;
        }
      }
      VOICE.interim = interim;
      const box = VOICE.panel.querySelector('#voice-interim');
      if (box && interim) box.textContent = '正在识别：' + interim;
    };
    VOICE.rec.onerror = ev => {
      const code = (ev && ev.error) || 'unknown';
      if (code === 'no-speech' || code === 'aborted') return;
      if (code === 'not-allowed' || code === 'service-not-allowed') {
        VOICE.wantListen = false; VOICE.listening = false;
        voiceSetState('浏览器拒绝麦克风/语音服务，请允许权限或用手动转写', 'warn');
        return;
      }
      voiceSetState('识别异常：' + code + '（可重试或手动转写）', 'warn');
    };
    VOICE.rec.onend = () => {
      VOICE.listening = false;
      if (VOICE.wantListen) {
        setTimeout(() => { if (VOICE.wantListen && !VOICE.listening) voiceStart(); }, 350);
      } else {
        voiceSetState(VOICE.supported ? '已停止，点击开始继续' : '手动转写模式', '');
      }
    };
  }
  VOICE.wantListen = true;
  try {
    VOICE.rec.start();
    voiceSetState('正在启动麦克风…', 'live');
  } catch (e) {
    VOICE.listening = false;
    voiceSetState('启动识别失败：' + (e && e.message ? e.message : e), 'warn');
  }
}

function voiceWriteTarget(text) {
  const el = VOICE.target;
  if (!el || !el.isConnected) return false;
  const before = el.value;
  el.value = text == null ? '' : String(text);
  try { el.dispatchEvent(new Event('input', { bubbles: true })); } catch (e) {}
  return before !== el.value;
}

async function voiceApplyText(text, source) {
  const clean = String(text || '').trim();
  if (!clean || !VOICE.panel) return;
  const target = VOICE.target;
  const current = target ? String(target.value || '') : '';
  const targetKind = voiceTargetKind();
  if (target && VOICE.stack[VOICE.stack.length - 1] !== current) {
    VOICE.stack.push(current);
    if (VOICE.stack.length > 10) VOICE.stack.shift();
  }
  try {
    const res = await API.post('/api/voice/dictation/apply', {
      text: clean, current: current, target: targetKind || 'input', mode: 'append',
    });
    if (res.action === 'undo') {
      const prev = VOICE.stack.length ? VOICE.stack.pop() : current;
      if (target) voiceWriteTarget(prev);
    } else if (res.action === 'save') {
      if (target && res.nextText !== current) voiceWriteTarget(res.nextText);
      if (targetKind === 'kb' && window._kbIngest) {
        setTimeout(() => { try { window._kbIngest(); } catch (e) {} }, 30);
      }
    } else if (res.action === 'replace_all' || res.action === 'replace' || res.action === 'clear') {
      if (target) voiceWriteTarget(res.action === 'clear' ? '' : res.nextText);
    } else {
      if (target) voiceWriteTarget(res.nextText);
    }
    const box = VOICE.panel.querySelector('#voice-interim');
    if (box) box.textContent = source === 'speech' ? '已写入：' + (res.corrected || clean) : (res.corrected || clean);
    const chg = (res.changes || []).map(c => c.from + '→' + c.to).join('；');
    voiceLog((res.action || 'append') + ' · ' + (res.hint || '') + (chg ? ' · ' + chg : ''), res.ok ? '' : 'warn');
    voiceSetState(VOICE.listening ? '正在听写…' : (res.hint || '已完成'), VOICE.listening ? 'live' : '');
  } catch (e) {
    voiceLog('处理失败：' + (e && e.message ? e.message : e), 'warn');
    voiceSetState('网关纠错失败，可直接手动编辑输入框', 'warn');
  }
}

function voiceToggle() {
  voiceBuildPanel();
  const open = VOICE.panel.classList.toggle('is-open');
  if (open) {
    if (!VOICE.target) {
      const active = voiceFindEditor(document.activeElement);
      if (active) voiceSetTarget(active);
    }
    voiceSetState(VOICE.listening ? '正在听写…' : '点击开始听写', VOICE.listening ? 'live' : '');
    const btn = document.getElementById('voice-btn');
    if (btn) btn.classList.add('is-active');
    if (VOICE.supported) voiceStart();
  } else {
    voiceStop();
    VOICE.wantListen = false;
    const btn = document.getElementById('voice-btn');
    if (btn) btn.classList.remove('is-active');
  }
}

document.addEventListener('focusin', ev => {
  if (VOICE.panel && VOICE.panel.classList.contains('is-open')) voiceSetTarget(ev.target);
  else {
    const ed = voiceFindEditor(ev.target);
    if (ed) { VOICE.target = ed; VOICE.targetName = ed.id ? '#' + ed.id : (ed.placeholder || ed.tagName.toLowerCase()); }
  }
});

window._voiceToggle = voiceToggle;
window._voiceApplyText = voiceApplyText;
window._voiceStart = voiceStart;
window._voiceStop = voiceStop;