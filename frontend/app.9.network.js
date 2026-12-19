'use strict';
/* TarsSecureGuard UI — 模块 9/11：我的团队（v5.5.88）
   从 app.5.settings-hub.js 拆出：组网页有自己的状态轮询与信任交互，
   继续塞在设置模块里会变成第二个巨石文件。 */

function renderNetwork() {
  return `
    <section class="mesh-team-card card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>我的团队身份</div>
        <span class="tag tag-blue" id="mesh-team-role-tag">读取中</span></div>
      <div class="mesh-profile-grid">
        <label class="mesh-field"><span>昵称</span><input id="mesh-nickname" maxlength="32" placeholder="例如：王老板 / 小李"></label>
        <label class="mesh-field"><span>团队角色</span><select id="mesh-role">
          <option value="owner">老板（可发团队通知）</option>
          <option value="admin">管理员（可发团队通知）</option>
          <option value="member">员工（只接收）</option>
        </select></label>
        <button class="btn btn-primary" id="mesh-profile-save" type="button">保存身份</button>
      </div>
      <p class="text-xs text-muted" id="mesh-profile-note">昵称和角色会随设备身份一起广播；角色是团队分工，不是安全权限。</p>
      <div class="mesh-key-row">
        <div><b class="text-sm">团队访问密钥</b><div class="text-xs text-muted" id="mesh-key-state">读取中…</div></div>
        <button class="btn btn-ghost btn-sm" id="mesh-key-gen" type="button">生成 / 轮换</button>
      </div>
      <div id="mesh-key-output-wrap" style="display:none">
        <p class="text-xs" style="color:var(--c-warn);margin:8px 0 4px">只显示这一次，复制给要加入的同事；关闭后不再回显。</p>
        <div class="flex gap-2"><input id="mesh-key-output" readonly style="flex:1"><button class="btn btn-ghost btn-sm" id="mesh-key-copy" type="button">复制</button></div>
      </div>
      <label class="mesh-field" style="margin-top:10px"><span>加入别人的团队（填老板给的访问密钥，可留空）</span><input id="mesh-access-key" placeholder="信任设备时自动带上这把钥匙"></label>
    </section>

    <section class="mesh-career-card card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>我的职业</div>
        <button class="btn btn-ghost btn-sm" data-tsg-click="nav" data-tsg-arg="persona" type="button">查看职业模板</button></div>
      <div class="flex items-center gap-3" style="flex-wrap:wrap">
        <div id="mesh-persona-now" class="text-sm text-muted" style="flex:1;min-width:220px">正在读取职业…</div>
        <select id="mesh-persona-select" style="min-width:180px"></select>
        <button class="btn btn-primary btn-sm" id="mesh-persona-save" type="button">切换职业</button>
      </div>
      <p class="text-xs text-muted" style="margin-top:8px">职业决定 AI 怎么回答、用哪类模型；团队角色决定谁能发通知。两者可以分开设。</p>
    </section>

    <section class="mesh-hero card">
      <div class="mesh-hero-copy">
        <div class="mesh-eyebrow"><span class="live-dot"></span>多设备互联</div>
        <h2>让另一台电脑，帮你一起干活</h2>
        <p>同一 Wi-Fi 或同一个路由器下，设备会自动出现。你只需要点一次“信任并连接”，以后打开就会自动记住。</p>
        <div class="mesh-actions">
          <button class="btn btn-primary" id="mesh-enable-btn" type="button">开启多设备互联</button>
          <button class="btn btn-ghost" id="mesh-scan-btn" type="button">搜索附近设备</button>
        </div>
        <p class="mesh-local" id="mesh-local-line">正在读取本机状态…</p>
      </div>
      <div class="mesh-hero-side">
        <span class="tag tag-yellow" id="mesh-state-tag">读取中</span>
        <div class="mesh-orbit" aria-hidden="true"><span></span><span></span><span></span></div>
        <p class="mesh-side-note">只在本机局域网内寻找设备，不会暴露到公网。</p>
      </div>
    </section>

    <div class="mesh-grid">
      <section class="card">
        <div class="card-header">
          <div class="card-title"><span class="dot"></span>附近设备</div>
          <span class="text-xs text-muted" id="mesh-near-count">0 台</span>
        </div>
        <div class="mesh-device-list" id="mesh-near-list">
          <p class="mesh-empty">开启后，同一网络里的设备会自动出现在这里。</p>
        </div>
      </section>

      <section class="card">
        <div class="card-header">
          <div class="card-title"><span class="dot"></span>已连接</div>
          <span class="text-xs text-muted" id="mesh-connected-count">0 台</span>
        </div>
        <div class="mesh-device-list" id="mesh-connected-list">
          <p class="mesh-empty">还没有已连接的设备。</p>
        </div>
      </section>
    </div>

    <section class="card mesh-message-card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>团队通知</div>
        <span class="tag tag-yellow" id="mesh-inbox-badge">0 条未读</span></div>
      <div id="mesh-msg-compose">
        <textarea id="mesh-msg-text" maxlength="2000" rows="3" placeholder="例如：下午 3 点全体到会议室；客户报价已更新，请查收。"></textarea>
        <div class="flex items-center gap-2" style="justify-content:flex-end;margin-top:8px">
          <span class="text-xs text-muted" id="mesh-msg-hint">只有老板/管理员能发；员工只接收。</span>
          <button class="btn btn-primary btn-sm" id="mesh-msg-send" type="button">发送到已连接设备</button>
        </div>
      </div>
      <div id="mesh-inbox-list" class="mesh-inbox-list"><p class="mesh-empty">还没有团队通知。</p></div>
      <div class="flex gap-2" style="justify-content:flex-end;margin-top:8px">
        <button class="btn btn-ghost btn-sm" id="mesh-notify-perm" type="button">开启系统通知</button>
        <button class="btn btn-ghost btn-sm" id="mesh-inbox-read" type="button">全部标记已读</button>
      </div>
    </section>

    <section class="card mesh-task-card">
      <div class="card-header"><div class="card-title"><span class="dot"></span>派工单</div>
        <span class="tag tag-green" id="mesh-task-badge">0 张待验收</span></div>
      <div id="mesh-task-compose">
        <div class="mesh-task-form">
          <input id="mesh-task-title" maxlength="60" placeholder="要做什么，一句话，例如：跑一轮样本">
          <select id="mesh-task-to"><option value="">所有已连接设备</option></select>
          <button class="btn btn-primary btn-sm" id="mesh-task-send" type="button">派工</button>
        </div>
        <textarea id="mesh-task-detail" rows="2" maxlength="1000" placeholder="补充说明（可选）：交付什么、什么时候要。对方回执会回到这张单上。"></textarea>
        <p class="text-xs text-muted" id="mesh-task-hint">每张单都有编号和状态；只有“待验收”会提醒你。</p>
      </div>
      <div id="mesh-task-list" class="mesh-task-list"><p class="mesh-empty">还没有派工单。</p></div>
    </section>

    <section class="card mesh-note">
      <p><b>第一次连接为什么要点一下？</b>自动发现只负责“看见”，不会把控制权直接交给陌生设备。点“信任并连接”后，系统会记下这台设备的身份（一串指纹）；下次它再出现就自动连上。</p>
    </section>

    <details class="card mesh-advanced">
      <summary>高级信息（排查用）</summary>
      <div class="mesh-advanced-body">
        <p class="text-sm text-muted" id="mesh-advanced-text">这里显示设备身份、指纹和发现端口，平时不用管。</p>
        <p class="text-xs text-muted">自动发现使用局域网 UDP 18891；只接收通过签名校验的设备身份。任务执行仍需要对方的信任关系。</p>
      </div>
    </details>`;
}

let _meshPeers = {};

function meshEmpty(text) {
  const p = document.createElement('p');
  p.className = 'mesh-empty';
  p.textContent = text;
  return p;
}

function meshLastSeen(ms) {
  if (!ms) return '刚刚';
  const s = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (s < 60) return s + ' 秒前';
  if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
  return Math.floor(s / 3600) + ' 小时前';
}

function meshDeviceRow(p, connected) {
  const row = document.createElement('div');
  row.className = 'mesh-device mesh-device-tappable';
  row.dataset.nodeFp = p.fingerprint || (p.card && p.card.nodeId) || '';
  row.dataset.nodeId = (p.card && p.card.nodeId) || '';
  row.tabIndex = 0;
  row.setAttribute('role', 'button');
  row.setAttribute('aria-label', '查看节点详情：' + (p.nickname || (p.card && p.card.nodeId) || '设备'));
  const avatar = document.createElement('div');
  avatar.className = 'mesh-device-avatar';
  avatar.textContent = '💻';
  const info = document.createElement('div');
  info.className = 'mesh-device-info';
  const name = document.createElement('div');
  name.className = 'mesh-device-name';
  name.textContent = p.nickname || (p.card && p.card.nodeId ? p.card.nodeId : '未命名设备');
  const meta = document.createElement('div');
  meta.className = 'mesh-device-meta';
  const roleText = p.role ? meshRoleName(p.role) : (p.profileValid === false ? '身份未签名' : '未设置角色');
  meta.textContent = roleText + ' · ' + (p.addr || '局域网设备') + ' · ' + meshLastSeen(p.lastSeen);
  info.appendChild(name);
  info.appendChild(meta);
  row.appendChild(avatar);
  row.appendChild(info);
  if (connected) {
    const tag = document.createElement('span');
    tag.className = 'tag tag-green';
    tag.textContent = '已连接';
    row.appendChild(tag);
  } else if (p.trusted) {
    const tag = document.createElement('span');
    tag.className = 'tag tag-blue';
    tag.textContent = '已信任';
    row.appendChild(tag);
  } else {
    const btn = document.createElement('button');
    btn.className = 'btn btn-primary btn-sm';
    btn.type = 'button';
    btn.textContent = '信任并连接';
    btn.addEventListener('click', async function() {
      btn.disabled = true;
      btn.textContent = '连接中…';
      try {
        const keyEl = document.getElementById('mesh-access-key');
        await API.post('/api/mesh/trust', { card: p.card, accessKey: keyEl ? keyEl.value.trim() : '' });
        toast('已连接：' + (p.card.nodeId || '设备'), 'success');
        await refreshMesh();
      } catch (e) {
        toast('连接失败：' + (e && e.message ? e.message : e), 'error');
        btn.disabled = false;
        btn.textContent = '信任并连接';
      }
    });
    row.appendChild(btn);
  }
  return row;
}

async function refreshMesh() {
  const near = document.getElementById('mesh-near-list');
  const conn = document.getElementById('mesh-connected-list');
  const tag = document.getElementById('mesh-state-tag');
  const local = document.getElementById('mesh-local-line');
  if (!near || !conn || !tag || !local) return;
  try {
    const data = await API.get('/api/mesh/discover');
    const enabled = !!data.enabled;
    window.__tsgMeshFeatureEnabled = enabled && data.moduleEnabled !== false;
    const running = !!data.running;
    tag.textContent = !enabled ? '未开启' : (running ? '正在搜索' : '正在启动');
    tag.className = 'tag ' + (!enabled ? 'tag-yellow' : (running ? 'tag-green' : 'tag-blue'));
    document.getElementById('mesh-enable-btn').style.display = enabled ? 'none' : '';
    document.getElementById('mesh-scan-btn').style.display = enabled ? '' : 'none';
    const node = data.local && data.local.nodeId ? data.local.nodeId : '本机';
    local.textContent = enabled ? ('本机：' + node + ' · 已开启') : '还没有开启。开启后，同一网络里的设备会自动出现。';
    if (enabled && !running && data.error) local.textContent = '启动失败：' + data.error;
    if (enabled && data.moduleEnabled === false) local.textContent = '“Mesh”功能开关还没打开，请到「设置 → 功能开关」打开。';
    const adv = document.getElementById('mesh-advanced-text');
    if (adv) {
      adv.textContent = (data.local && data.local.fingerprint ? '本机指纹 ' + data.local.fingerprint + ' · ' : '') +
        (data.addr ? '监听 ' + data.addr + ' · ' : '') + '发现不等于信任，首次连接需要你确认。';
    }

    _meshPeers = {};
    const peers = data.peers || [];
    near.replaceChildren();
    conn.replaceChildren();
    let nearCount = 0, connCount = 0;
    peers.forEach(function(p) {
      if (p.fingerprint) _meshPeers[p.fingerprint] = p;
      if (p.connected) {
        conn.appendChild(meshDeviceRow(p, true));
        connCount++;
      } else {
        near.appendChild(meshDeviceRow(p, false));
        nearCount++;
      }
    });
    if (!nearCount) near.appendChild(meshEmpty(enabled ? '正在搜索…另一台电脑也要打开 TSG 并开启多设备互联。' : '开启后自动发现同一网络里的设备。'));
    if (!connCount) conn.appendChild(meshEmpty('还没有已连接的设备。'));
    document.getElementById('mesh-near-count').textContent = nearCount + ' 台';
    document.getElementById('mesh-connected-count').textContent = connCount + ' 台';
    const taskTo = document.getElementById('mesh-task-to');
    if (taskTo) {
      const cur = taskTo.value;
      taskTo.replaceChildren();
      const all = document.createElement('option');
      all.value = ''; all.textContent = '所有已连接设备';
      taskTo.appendChild(all);
      Object.keys(_meshPeers).forEach(function(fp) {
        const p = _meshPeers[fp];
        if (!p.connected) return;
        const o = document.createElement('option');
        o.value = fp;
        o.textContent = (p.nickname || (p.card && p.card.nodeId) || '设备') + ' · ' + meshRoleName(p.role);
        taskTo.appendChild(o);
      });
      taskTo.value = cur;
    }
  } catch (e) {
    tag.textContent = '读取失败';
    tag.className = 'tag tag-yellow';
    local.textContent = '无法读取设备状态：' + (e && e.message ? e.message : e);
  }
}

async function meshEnable() {
  const btn = document.getElementById('mesh-enable-btn');
  if (!btn) return;
  btn.disabled = true;
  btn.textContent = '正在开启…';
  try {
    await API.post('/api/admin/config', { 'mesh.enabled': true, 'mesh.autoDiscover': true });
    await new Promise(function(resolve) { setTimeout(resolve, 700); });
    try { await API.post('/api/mesh/discover/scan', {}); } catch (e) { /* worker 可能还在启动，轮询会接上 */ }
    window.__tsgMeshFeatureEnabled = true;
    await refreshMesh();
    if (typeof window.__tsgMeshRefreshAll === 'function') {
      try { await window.__tsgMeshRefreshAll(); } catch (e) { /* 能力卡刷新失败由面板提示 */ }
    }
    await refreshTasks();
    toast('多设备互联已开启', 'success');
  } catch (e) {
    toast('开启失败：' + (e && e.message ? e.message : e), 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = '开启多设备互联';
  }
}

async function meshScan() {
  const btn = document.getElementById('mesh-scan-btn');
  if (!btn) return;
  btn.disabled = true;
  btn.textContent = '搜索中…';
  try {
    await API.post('/api/mesh/discover/scan', {});
    await new Promise(function(resolve) { setTimeout(resolve, 900); });
    await refreshMesh();
  } catch (e) {
    toast('搜索失败：' + (e && e.message ? e.message : e), 'error');
  } finally {
    btn.disabled = false;
    btn.textContent = '搜索附近设备';
  }
}

let _meshTeamProfile = null;
let _meshInboxReady = false;
let _meshKnownIDs = {};

function meshRoleName(role) {
  if (role === 'owner') return '老板';
  if (role === 'admin') return '管理员';
  return '员工';
}

function meshTeamTime(sec) {
  if (!sec) return '';
  const d = new Date(sec * 1000);
  const pad = n => String(n).padStart(2, '0');
  return (d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
}

function renderTeamInbox(messages) {
  const box = document.getElementById('mesh-inbox-list');
  const badge = document.getElementById('mesh-inbox-badge');
  if (!box) return;
  const list = messages || [];
  if (!list.length) {
    const p = document.createElement('p');
    p.className = 'mesh-empty';
    p.textContent = '还没有团队通知。';
    box.replaceChildren(p);
  } else {
    box.replaceChildren();
    list.slice().reverse().forEach(function(m) {
      const item = document.createElement('div');
      item.className = 'mesh-inbox-item' + (m.read ? '' : ' mesh-inbox-unread');
      const head = document.createElement('div');
      head.className = 'mesh-inbox-head';
      const who = document.createElement('b');
      who.textContent = (m.fromNickname || m.fromNode || '同事') + ' · ' + meshRoleName(m.fromRole);
      const when = document.createElement('span');
      when.className = 'text-xs text-muted';
      when.textContent = meshTeamTime(m.sentAt);
      head.appendChild(who); head.appendChild(when);
      const body = document.createElement('p');
      body.className = 'mesh-inbox-text';
      body.textContent = m.text || '';
      item.appendChild(head); item.appendChild(body);
      box.appendChild(item);
    });
  }
  if (badge) {
    const unread = list.filter(function(m) { return !m.read; }).length;
    badge.textContent = unread + ' 条未读';
    badge.className = 'tag ' + (unread ? 'tag-yellow' : 'tag-green');
  }
}

function meshNotifyNew(messages) {
  const fresh = (messages || []).filter(function(m) { return m && m.id && !_meshKnownIDs[m.id] && !m.read; });
  fresh.forEach(function(m) { _meshKnownIDs[m.id] = true; });
  if (!_meshInboxReady || !fresh.length) return;
  const m = fresh[fresh.length - 1];
  const title = '团队通知 · ' + (m.fromNickname || '同事');
  if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
    try { new Notification(title, { body: m.text || '' }); } catch (e) { /* 用 toast 兜底 */ }
  }
  toast(title + '：' + (m.text || ''), 'info');
}

async function refreshTeam() {
  try {
    const profile = await API.get('/api/mesh/profile');
    _meshTeamProfile = profile;
    window.__tsgMeshFeatureEnabled = profile.enabled !== false;
    const nick = document.getElementById('mesh-nickname');
    const role = document.getElementById('mesh-role');
    if (nick && document.activeElement !== nick) nick.value = profile.nickname || '';
    if (role && document.activeElement !== role) role.value = profile.role || 'member';
    const tag = document.getElementById('mesh-team-role-tag');
    if (tag) { tag.textContent = profile.roleLabel || meshRoleName(profile.role); tag.className = 'tag ' + (profile.canNotify ? 'tag-green' : 'tag-blue'); }
    const keyState = document.getElementById('mesh-key-state');
    if (keyState) keyState.textContent = profile.accessKeySet ? ('已设置，末尾 ' + (profile.accessKeyHint || '******') + '；新设备加入时需要它') : '还没有设置。生成后发给要加入的同事。';
    const hint = document.getElementById('mesh-msg-hint');
    const compose = document.getElementById('mesh-msg-compose');
    if (compose) compose.style.display = profile.canNotify ? '' : 'none';
    if (hint) hint.textContent = profile.canNotify ? '只有老板/管理员能发；员工只接收。' : '你是员工，只接收老板/管理员的通知。';
  } catch (e) {
    const tag = document.getElementById('mesh-team-role-tag');
    if (tag) tag.textContent = '读取失败';
  }
  if (State.get('currentPage') !== 'network') return;
  try {
    const pl = await API.get('/api/admin/v38/personas?lite=1');
    const sel = document.getElementById('mesh-persona-select');
    const now = document.getElementById('mesh-persona-now');
    const personas = pl.personas || [];
    const cur = personas.find(function(p) { return p.id === (pl.current || 'general'); }) || {};
    if (now) now.textContent = (cur.icon || '🎭') + ' ' + (cur.name || '通用') + ' · ' + (cur.description || '');
    if (sel && !sel.dataset.loaded) {
      sel.replaceChildren();
      personas.forEach(function(p) {
        const o = document.createElement('option');
        o.value = p.id; o.textContent = (p.icon || '') + ' ' + p.name;
        sel.appendChild(o);
      });
      sel.dataset.loaded = '1';
    }
    if (sel) sel.value = pl.current || 'general';
  } catch (e) { /* 职业读取失败不影响设备页 */ }
  if (State.get('currentPage') !== 'network') return;
  try {
    const inbox = await API.get('/api/mesh/inbox');
    renderTeamInbox(inbox.messages || []);
    meshNotifyNew(inbox.messages || []);
    _meshInboxReady = true;
  } catch (e) {
    const box = document.getElementById('mesh-inbox-list');
    if (box) { box.replaceChildren(); const p = document.createElement('p'); p.className = 'mesh-empty'; p.textContent = '收件箱读取失败：' + (e.message || e); box.appendChild(p); }
  }
}

async function meshSaveProfile() {
  const btn = document.getElementById('mesh-profile-save');
  if (!btn) return;
  btn.disabled = true;
  try {
    const nickname = (document.getElementById('mesh-nickname').value || '').trim();
    const role = document.getElementById('mesh-role').value;
    await API.post('/api/mesh/profile', { nickname: nickname, role: role });
    toast('团队身份已保存', 'success');
    await refreshTeam();
  } catch (e) { toast('保存失败：' + (e.message || e), 'error'); }
  finally { btn.disabled = false; }
}

async function meshGenerateKey() {
  const btn = document.getElementById('mesh-key-gen');
  if (!btn) return;
  btn.disabled = true;
  try {
    const r = await API.post('/api/mesh/access-key', { rotate: true });
    const wrap = document.getElementById('mesh-key-output-wrap');
    const out = document.getElementById('mesh-key-output');
    if (r.accessKey) { out.value = r.accessKey; wrap.style.display = ''; toast('新访问密钥已生成，只显示这一次', 'success'); }
    else toast(r.message || '访问密钥已存在；要换新密钥请再点一次', 'info');
    await refreshTeam();
  } catch (e) { toast('生成失败：' + (e.message || e), 'error'); }
  finally { btn.disabled = false; }
}

function meshCopyKey() {
  const out = document.getElementById('mesh-key-output');
  if (!out || !out.value) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(out.value).then(function() { toast('已复制访问密钥', 'success'); }).catch(function() { out.select(); });
  } else { out.select(); document.execCommand('copy'); toast('已复制访问密钥', 'success'); }
}

async function meshSavePersona() {
  const sel = document.getElementById('mesh-persona-select');
  if (!sel) return;
  try {
    const r = await API.post('/api/admin/v38/persona/select', { id: sel.value });
    toast(r.message || '职业已切换', 'success');
    await refreshTeam();
  } catch (e) { toast('切换失败：' + (e.message || e), 'error'); }
}

async function meshSendMessage() {
  const btn = document.getElementById('mesh-msg-send');
  const text = document.getElementById('mesh-msg-text');
  if (!btn || !text) return;
  const value = (text.value || '').trim();
  if (!value) { toast('先写一条通知', 'info'); return; }
  btn.disabled = true; btn.textContent = '发送中…';
  try {
    const r = await API.post('/api/mesh/notify/send', { text: value });
    if (r.delivered > 0) {
      toast('已发送到 ' + r.delivered + ' 台设备' + (r.failed ? '，' + r.failed + ' 台失败' : ''), r.failed ? 'info' : 'success');
      text.value = '';
    } else {
      toast((r.message || '没有已连接设备') + (r.errors && r.errors.length ? '：' + r.errors[0] : ''), 'error');
    }
  } catch (e) { toast('发送失败：' + (e.message || e), 'error'); }
  finally { btn.disabled = false; btn.textContent = '发送到已连接设备'; }
}

async function meshMarkInboxRead() {
  try { await API.post('/api/mesh/inbox/read', {}); await refreshTeam(); }
  catch (e) { toast('标记失败：' + (e.message || e), 'error'); }
}

let _meshTaskWaiting = -1;

function meshTaskStateName(state) {
  if (state === 'assigned') return '已派工';
  if (state === 'running') return '执行中';
  if (state === 'waiting') return '待验收';
  if (state === 'done') return '已完成';
  if (state === 'rejected') return '已退回';
  return state || '未知';
}

// v5.5.89：不再用原生 prompt（门禁不允许，样式也不统一）。
// 点“交回执/退回”时在工单下面展开一行输入，确定后收起。
function meshTaskNote(row, placeholder, onSubmit) {
  const wrap = document.createElement('div');
  wrap.className = 'mesh-task-note';
  const input = document.createElement('input');
  input.maxLength = 500;
  input.placeholder = placeholder;
  const ok = document.createElement('button');
  ok.type = 'button'; ok.className = 'btn btn-primary btn-sm'; ok.textContent = '确定';
  const cancel = document.createElement('button');
  cancel.type = 'button'; cancel.className = 'btn btn-ghost btn-sm'; cancel.textContent = '取消';
  ok.addEventListener('click', async function() {
    ok.disabled = true;
    try { await onSubmit(input.value.trim()); } finally { ok.disabled = false; }
  });
  cancel.addEventListener('click', function() { wrap.remove(); });
  wrap.appendChild(input); wrap.appendChild(ok); wrap.appendChild(cancel);
  row.appendChild(wrap);
  input.focus();
}

function meshTaskBtn(text, cls, onClick) {
  const b = document.createElement('button');
  b.type = 'button';
  b.className = 'btn btn-sm ' + cls;
  b.textContent = text;
  b.addEventListener('click', async function() {
    b.disabled = true;
    try { await onClick(); } finally { b.disabled = false; }
  });
  return b;
}

function renderMeshTasks(data) {
  const box = document.getElementById('mesh-task-list');
  const badge = document.getElementById('mesh-task-badge');
  if (!box) return;
  const list = (data && data.tasks) || [];
  const counts = (data && data.counts) || {};
  const waiting = counts.waiting || 0;
  if (badge) {
    badge.textContent = waiting + ' 张待验收';
    badge.className = 'tag ' + (waiting ? 'tag-yellow' : 'tag-green');
  }
  if (_meshTaskWaiting >= 0 && waiting > _meshTaskWaiting) {
    const title = '有工单等你验收';
    if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
      try { new Notification(title, { body: '打开「我的团队 → 派工单」看一眼' }); } catch (e) { /* toast 兜底 */ }
    }
    toast(title + '：' + waiting + ' 张', 'info');
  }
  _meshTaskWaiting = waiting;

  const compose = document.getElementById('mesh-task-compose');
  if (compose) compose.style.display = (data && data.canDispatch === false) ? 'none' : '';
  const hint = document.getElementById('mesh-task-hint');
  if (hint && data && data.canDispatch === false) hint.textContent = '你是员工：工单会派到你这里，回执后等老板验收。';

  if (!list.length) {
    const p = document.createElement('p');
    p.className = 'mesh-empty';
    p.textContent = '还没有派工单。老板派一张，对方回执，你验收，就这三步。';
    box.replaceChildren(p);
    return;
  }
  box.replaceChildren();
  list.forEach(function(t) {
    const row = document.createElement('div');
    row.className = 'mesh-task' + (t.state === 'waiting' ? ' mesh-task-waiting' : '');
    const seq = document.createElement('div');
    seq.className = 'mesh-task-seq';
    seq.textContent = String(t.seq || 0).padStart(2, '0');
    const main = document.createElement('div');
    main.className = 'mesh-task-main';
    const title = document.createElement('div');
    title.className = 'mesh-task-title';
    title.textContent = t.title || '未命名工单';
    const meta = document.createElement('div');
    meta.className = 'mesh-task-meta';
    const who = t.direction === 'out'
      ? ('派给 ' + (t.toNickname || t.toNode || '同事'))
      : ('来自 ' + (t.fromNickname || t.fromNode || '同事'));
    const tag = document.createElement('span');
    tag.className = 'tag ' + (t.state === 'waiting' ? 'tag-yellow' : (t.state === 'done' ? 'tag-green' : 'tag-blue'));
    tag.textContent = meshTaskStateName(t.state);
    meta.appendChild(tag);
    const detail = document.createElement('span');
    detail.className = 'mesh-task-detail';
    detail.textContent = who + (t.detail ? ' · ' + t.detail : '') + (t.text ? ' · 回执：' + t.text : '');
    meta.appendChild(detail);
    main.appendChild(title);
    main.appendChild(meta);
    row.appendChild(seq);
    row.appendChild(main);

    const acts = document.createElement('div');
    acts.className = 'mesh-task-acts';
    if (t.direction === 'in' && t.state !== 'done') {
      if (t.state === 'assigned') {
        acts.appendChild(meshTaskBtn('接单', 'btn-ghost', async function() {
          try { await API.post('/api/mesh/tasks/receipt', { id: t.id, state: 'running', text: '已接单，开始处理' }); toast('已接单', 'success'); await refreshTasks(); }
          catch (e) { toast('接单失败：' + (e.message || e), 'error'); }
        }));
      }
      if (t.state === 'running') {
        acts.appendChild(meshTaskBtn('交回执', 'btn-primary', async function() {
          meshTaskNote(row, '这次做到哪一步？写一句给派工人', async function(note) {
            try { await API.post('/api/mesh/tasks/receipt', { id: t.id, state: 'waiting', text: note }); toast('回执已发出', 'success'); await refreshTasks(); }
            catch (e) { toast('回执失败：' + (e.message || e), 'error'); }
          });
        }));
      }
    }
    if (t.direction === 'out' && (t.state === 'running' || t.state === 'waiting' || t.state === 'rejected')) {
      acts.appendChild(meshTaskBtn('通过验收', 'btn-primary', async function() {
        try { await API.post('/api/mesh/tasks/verdict', { id: t.id, accept: true }); toast('已验收', 'success'); await refreshTasks(); }
        catch (e) { toast('验收失败：' + (e.message || e), 'error'); }
      }));
      acts.appendChild(meshTaskBtn('退回', 'btn-ghost', async function() {
        meshTaskNote(row, '退回原因（对方会看到）', async function(note) {
          try { await API.post('/api/mesh/tasks/verdict', { id: t.id, accept: false, note: note }); toast('已退回', 'info'); await refreshTasks(); }
          catch (e) { toast('退回失败：' + (e.message || e), 'error'); }
        });
      }));
    }
    row.appendChild(acts);
    box.appendChild(row);
  });
}

async function refreshTasks() {
  // 默认配置 mesh.enabled=false 时，/api/mesh/tasks 按后端约定返回 404；
  // 前端已知未开启就不再发这个请求，只显示提示，避免控制台一片红。
  if (window.__tsgMeshFeatureEnabled === false) {
    const box = document.getElementById('mesh-task-list');
    if (box) {
      const p = document.createElement('p');
      p.className = 'mesh-empty';
      p.textContent = '开启多设备互联后，这里会显示派给设备的任务。';
      box.replaceChildren(p);
    }
    const badge = document.getElementById('mesh-task-badge');
    if (badge) { badge.textContent = '未开启'; badge.className = 'tag tag-yellow'; }
    const compose = document.getElementById('mesh-task-compose');
    if (compose) compose.style.display = 'none';
    return;
  }
  try {
    const data = await API.get('/api/mesh/tasks');
    renderMeshTasks(data);
  } catch (e) {
    const box = document.getElementById('mesh-task-list');
    if (box) {
      const p = document.createElement('p');
      p.className = 'mesh-empty';
      p.textContent = '派工单读取失败：' + (e.message || e);
      box.replaceChildren(p);
    }
  }
}

async function meshDispatchTask() {
  const titleEl = document.getElementById('mesh-task-title');
  const detailEl = document.getElementById('mesh-task-detail');
  const toEl = document.getElementById('mesh-task-to');
  const btn = document.getElementById('mesh-task-send');
  if (!titleEl || !btn) return;
  const title = (titleEl.value || '').trim();
  if (!title) { toast('先写一句要做什么', 'info'); return; }
  btn.disabled = true;
  btn.textContent = '派出中…';
  try {
    const r = await API.post('/api/mesh/tasks/dispatch', {
      title: title,
      detail: (detailEl && detailEl.value || '').trim(),
      to: toEl ? toEl.value : ''
    });
    if (r.delivered > 0) {
      toast('已派出 ' + r.delivered + ' 张，编号 ' + String(r.seq || 0).padStart(2, '0'));
      titleEl.value = '';
      if (detailEl) detailEl.value = '';
    } else {
      toast((r.message || '没有送达') + (r.errors && r.errors.length ? '：' + r.errors[0] : ''), 'error');
    }
    await refreshTasks();
  } catch (e) { toast('派工失败：' + (e.message || e), 'error'); }
  finally { btn.disabled = false; btn.textContent = '派工'; }
}

async function meshAskNotifyPermission() {
  if (typeof Notification === 'undefined') { toast('当前浏览器不支持系统通知，站内提示仍可用', 'info'); return; }
  try {
    const p = await Notification.requestPermission();
    toast(p === 'granted' ? '系统通知已开启' : '未授权系统通知，继续用站内提示', p === 'granted' ? 'success' : 'info');
  } catch (e) { toast('无法申请系统通知：' + (e.message || e), 'error'); }
}

async function initNetwork() {
  const enableBtn = document.getElementById('mesh-enable-btn');
  const scanBtn = document.getElementById('mesh-scan-btn');
  if (enableBtn) enableBtn.addEventListener('click', meshEnable);
  if (scanBtn) scanBtn.addEventListener('click', meshScan);
  const profileBtn = document.getElementById('mesh-profile-save');
  if (profileBtn) profileBtn.addEventListener('click', meshSaveProfile);
  const keyBtn = document.getElementById('mesh-key-gen');
  if (keyBtn) keyBtn.addEventListener('click', meshGenerateKey);
  const copyBtn = document.getElementById('mesh-key-copy');
  if (copyBtn) copyBtn.addEventListener('click', meshCopyKey);
  const personaBtn = document.getElementById('mesh-persona-save');
  if (personaBtn) personaBtn.addEventListener('click', meshSavePersona);
  const sendBtn = document.getElementById('mesh-msg-send');
  if (sendBtn) sendBtn.addEventListener('click', meshSendMessage);
  const readBtn = document.getElementById('mesh-inbox-read');
  if (readBtn) readBtn.addEventListener('click', meshMarkInboxRead);
  const permBtn = document.getElementById('mesh-notify-perm');
  if (permBtn) permBtn.addEventListener('click', meshAskNotifyPermission);
  const taskBtn = document.getElementById('mesh-task-send');
  if (taskBtn) taskBtn.addEventListener('click', meshDispatchTask);
  window.__tsgMeshFeatureEnabled = false;
  await refreshTeam();
  if (State.get('currentPage') !== 'network') return;
  await refreshMesh();
  if (State.get('currentPage') !== 'network') return;
  await refreshTasks();
  if (State.get('currentPage') !== 'network') return;
  if (window.__tsgMeshTimer) clearInterval(window.__tsgMeshTimer);
  window.__tsgMeshTimer = setInterval(function() { refreshTeam(); refreshMesh(); refreshTasks(); }, 5000);
}

