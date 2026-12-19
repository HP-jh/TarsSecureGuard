'use strict';
/* TarsSecureGuard UI — 模块 3/8：页面：对话与模型
   拆分自 v5.5.68：原来这些都在 index.html 的同一个 <script> 里，
   现在按分节切成独立文件，按顺序加载，共享同一全局脚本作用域。 */
// ===================== Page: Chat =====================
function renderChat() {
  return `
    <div class="chat-container">
      <div class="chat-header">
        <select class="input" id="chat-model" style="width:auto;min-width:140px" title="选择用哪个模型回答你">
          <option value="auto">自动选择（推荐）</option>
          <option value="local">只在本机运行（不联网）</option>
          <option value="cloud">只用云端模型（需要联网）</option>
        </select>
        <label class="flex items-center gap-2 text-sm text-muted" style="cursor:pointer" title="打开后 AI 会先查网页资料再回答">
          <input type="checkbox" id="chat-search"> 联网搜索（可选）
        </label>
      </div>
      <div class="chat-messages" id="chat-messages">
        <div class="message assistant">
          <div class="message-avatar">AI</div>
          <div>
            <div class="message-body">你好！直接把问题打在下面就能开始，不用记命令。不知道选哪个模型时，保持“自动选择（推荐）”就好。</div>
            <div class="message-time">系统</div>
            <div class="chat-suggest-row" aria-label="试试这些问题">
              <button type="button" class="chat-suggest" data-prompt="用三句话解释什么是 API 密钥">解释一个词</button>
              <button type="button" class="chat-suggest" data-prompt="帮我写一段 100 字左右的自我介绍">写一段话</button>
              <button type="button" class="chat-suggest" data-prompt="把“我今天上午的时候去了学校图书馆看书”改得更通顺">改一句句子</button>
            </div>
          </div>
        </div>
      </div>
      <div class="chat-input-area">
        <textarea id="chat-input" placeholder="在这里输入问题…（Enter 发送，Shift+Enter 换行）" rows="1"></textarea>
        <button class="send-btn" id="chat-send" data-tsg-click="sendChat">发送</button>
      </div>
    </div>
  `;
}

function initChat() {
  const input = document.getElementById('chat-input');
  if (!input) return;
  input.addEventListener('keydown', function(e) {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      window._sendChat();
    }
  });
  input.addEventListener('input', function() {
    this.style.height = 'auto';
    this.style.height = Math.min(this.scrollHeight, 120) + 'px';
  });
  document.querySelectorAll('.chat-suggest').forEach(function(btn) {
    btn.addEventListener('click', function() {
      input.value = btn.dataset.prompt || '';
      input.focus();
      input.dispatchEvent(new Event('input'));
    });
  });
}

window._sendChat = async function() {
  const input = document.getElementById('chat-input');
  const sendBtn = document.getElementById('chat-send');
  const msgs = document.getElementById('chat-messages');
  const text = input.value.trim();
  if (!text) return;
  // 首次发送后收起示例问题，聊天区留白给正文
  msgs.querySelectorAll('.chat-suggest-row').forEach(function(el) { el.remove(); });

  // 用户消息
  msgs.innerHTML += `
    <div class="message user">
      <div class="message-avatar">我</div>
      <div>
        <div class="message-body">${escHtml(text)}</div>
        <div class="message-time">${new Date().toLocaleTimeString()}</div>
      </div>
    </div>`;
  input.value = '';
  input.style.height = 'auto';
  sendBtn.disabled = true;

  // 加载指示
  const loadingId = 'loading-' + Date.now();
  msgs.innerHTML += `<div class="message assistant" id="${loadingId}"><div class="message-avatar">AI</div><div><div class="message-body"><span class="skeleton" style="width:120px;height:14px;display:inline-block"></span></div></div></div>`;
  msgs.scrollTop = msgs.scrollHeight;

  try {
    const model = document.getElementById('chat-model').value;
    const search = document.getElementById('chat-search').checked;
    const data = await API.post('/api/chat/completions', {
      messages: [{ role: 'user', content: text }],
      model: model,
      search: search,
    });

    const el = document.getElementById(loadingId);
    if (el) el.remove();

    const content = data.content || data.choices?.[0]?.message?.content || '(无响应)';
    const backend = data.backend || '';
    msgs.innerHTML += `
      <div class="message assistant">
        <div class="message-avatar">AI</div>
        <div>
          <div class="message-body">${escHtml(content)}</div>
          <div class="message-time">${backend ? 'via ' + backend + ' · ' : ''}${new Date().toLocaleTimeString()}</div>
        </div>
      </div>`;
  } catch (e) {
    const el = document.getElementById(loadingId);
    if (el) el.remove();
    msgs.innerHTML += `
      <div class="message assistant">
        <div class="message-avatar" style="background:linear-gradient(135deg,#f85149,#d29922)">!</div>
        <div><div class="message-body" style="border-color:rgba(248,81,73,.3)">请求失败: ${escHtml(e.message)}</div></div>
      </div>`;
  } finally {
    sendBtn.disabled = false;
    msgs.scrollTop = msgs.scrollHeight;
  }
};

// 骨架表格：等接口时先占位，别让用户盯着一行"加载中"
function skeletonTable(rows, cols) {
  const widths = ['72%', '46%', '34%', '58%', '40%'];
  let html = '<div class="sk-table" aria-hidden="true">';
  for (let r = 0; r < rows; r++) {
    html += '<div class="sk-row" style="grid-template-columns:repeat(' + cols + ',1fr)">';
    for (let c = 0; c < cols; c++) {
      const w = widths[(r + c) % widths.length];
      html += '<div class="skeleton' + (c === 0 ? ' sk-strong' : '') + '" style="width:' + w + '"></div>';
    }
    html += '</div>';
  }
  return html + '</div>';
}

// ===================== Page: Models =====================
function renderModels() {
  return `
    <div class="card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>模型运行时</div>
        <div class="card-actions"><button class="btn btn-success btn-sm" data-tsg-click="loadModels">刷新</button></div>
      </div>
      <div id="models-list">${skeletonTable(6, 3)}</div>
    </div>

    <div class="card" id="gateway-policy-card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>网关运行策略（模型驱动）</div>
        <div class="card-actions"><button class="btn btn-success btn-sm" data-tsg-click="saveGatewayPolicy">保存策略</button></div>
      </div>
      <div class="card-body">
        <p class="text-sm text-muted">选择速度优先 / 均衡 / 稳定优先后，网关会按模型画像自动调整超时、重试、缓存与候选回退；也可手动覆盖。</p>
        <div class="form-row">
          <label>运行模式
            <select class="input" id="gw-policy-mode" data-tsg-change="gatewayPolicyMode">
              <option value="speed">速度优先</option>
              <option value="balanced">均衡</option>
              <option value="stability">稳定优先</option>
            </select>
          </label>
          <label>单次超时（ms，0=自动）
            <input class="input" id="gw-policy-timeout" type="number" min="0" max="280000" step="1000" placeholder="自动">
          </label>
          <label>最大重试次数（0-4）
            <input class="input" id="gw-policy-retries" type="number" min="0" max="4" step="1" placeholder="按模式">
          </label>
          <label>缓存模式
            <select class="input" id="gw-policy-cache">
              <option value="auto">自动</option>
              <option value="prefer">优先命中缓存</option>
              <option value="bypass">跳过缓存</option>
            </select>
          </label>
          <label>兜底模型（可选）
            <input class="input" id="gw-policy-fallback" type="text" maxlength="128" placeholder="例如 openai/gpt-4o-mini 或 qwen2.5-3b">
          </label>
        </div>
        <div id="gw-policy-preset-desc" class="text-sm text-muted"></div>
        <div id="gw-policy-effective" class="text-sm text-muted"></div>
      </div>
    </div>

    <div class="card" id="model-library-card">
      <div class="card-header">
        <div class="card-title"><span class="dot"></span>统一模型库（主流模型 + Hugging Face）</div>
        <div class="card-actions">
          <button class="btn btn-ghost btn-sm" data-tsg-click="modelLibraryCheck">检查更新</button>
          <button class="btn btn-success btn-sm" data-tsg-click="modelLibraryRefresh">刷新模型库</button>
        </div>
      </div>
      <div class="card-body">
        <div id="model-library-status" class="text-sm text-muted">加载中…</div>
        <div class="form-row">
          <input class="input" id="model-library-q" type="search" placeholder="搜索模型 / 家族 / 能力（如 qwen、vision、reasoning）">
          <label class="flex items-center gap-2 text-sm text-muted" style="cursor:pointer">
            <input type="checkbox" id="model-library-auto" data-tsg-change="modelLibraryAutoUpdate"> 自动检查并更新 Hugging Face 索引
          </label>
        </div>
        <div id="model-library-list">${skeletonTable(5, 3)}</div>
      </div>
    </div>
  `;
}

async function initModels() {
  await Promise.all([window._loadModels(), window._loadGatewayPolicy(), window._loadModelLibrary()]);
}
window._loadModels = async function() {
  try {
    // v5.1：模型目录单列分页接口，每页 15 条；小批量拉取可避免单响应过大被本机安全软件卡住
    const models = [];
    let offset = 0, guard = 0;
    while (guard++ < 40) {
      const data = await API.get('/api/models?limit=15&offset=' + offset);
      const batch = data.models || [];
      models.push(...batch);
      offset += batch.length;
      if (!batch.length || offset >= (data.total || 0)) break;
    }
    const el = document.getElementById('models-list');
    if (!el) return;
    if (models.length === 0) {
      el.innerHTML = '<div class="empty-state"><div class="empty-icon">🤖</div><p>暂无可用模型<br>请在设置中配置云端 API Key 或启动本地模型</p></div>';
      return;
    }
    window.__modelsCache = models;
    // v5.5.55：这页改成 iOS 分组列表（不再是 table），因为行操作要整行横移而表格行做不到
    el.innerHTML = `<div class="list-group">
      <div class="list-head"><span>模型</span><span>类型</span><span>状态</span></div>
      ${models.map(function(m, i) {
        const name = m.name || m.id || '—';
        return `<div class="list-row swipe-row" data-index="${i}" data-name="${escHtml(name)}">
          <div class="list-main">
            <span class="list-title" title="${escHtml(name)}">${escHtml(name)}</span>
            <span class="tag ${m.type === 'local' ? 'tag-cyan' : 'tag-purple'}">${escHtml(m.type || '—')}</span>
            <span class="tag ${m.status === 'online' ? 'tag-green' : 'tag-yellow'}">${m.status === 'online' ? '运行中' : '待命'}</span>
          </div>
          <div class="row-actions">
            <button type="button" class="row-act" data-tsg-click="copyModelName">复制</button>
            <button type="button" class="row-act row-act-accent" data-tsg-click="openModelDetail">详情</button>
          </div>
        </div>`;
      }).join('')}
    </div>`;
    // 共享元素转场：列表行 ↔ 详情 sheet body（由 app.16 的 tsgSharedTransition 驱动）
    el.querySelectorAll('.list-row').forEach(function(row, i) {
      row.style.viewTransitionName = 'tsg-model-' + i;
    });
  } catch(e) { toast('加载模型失败: ' + e.message, 'error'); }
};

// ===================== v5.5.57 首屏友好提示 =====================
// 数据全部取自真实接口（/api/status、审计验签、/api/admin/av-compat/status），
// 不编造"某软件冲突"这种事；每条提示都写清「看到什么 → 为什么要管 → 下一步做什么」。
const TIPS_IGNORE_KEY = 'tsg_tips_ignored';
const TIPS_COLLAPSE_KEY = 'tsg_tips_collapsed';
const TIP_ICONS = {
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3 2.5 20h19L12 3Z"/><path d="M12 9v5M12 17.2v.1"/></svg>',
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M12 3 4 6v6c0 4.4 3.4 7.6 8 9 4.6-1.4 8-4.6 8-9V6L12 3Z"/><path d="M9 12.5l2 2 4-4.5"/></svg>',
  disk: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><circle cx="7" cy="7.5" r="1"/><circle cx="7" cy="16.5" r="1"/></svg>',
  audit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M6 3h9l4 4v14H6z"/><path d="M14 3v5h5"/><path d="M9 13h6M9 17h4"/></svg>',
  wifi: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M3 8.5a15 15 0 0 1 18 0"/><path d="M6.5 12a9.5 9.5 0 0 1 11 0"/><path d="M9.5 15.4a4.5 4.5 0 0 1 5 0"/><circle cx="12" cy="19" r="1"/></svg>',
  bell: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M18 8a6 6 0 1 0-12 0c0 7-3 8-3 8h18s-3-1-3-8"/><path d="M10.5 21a2 2 0 0 0 3 0"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M8 12.4l2.6 2.6L16 9.5"/></svg>',
  block: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/></svg>'
};

function tipsIgnoredMap() {
  try { return JSON.parse(localStorage.getItem(TIPS_IGNORE_KEY) || '{}') || {}; } catch (_) { return {}; }
}
function saveTipsIgnored(m) {
  try { localStorage.setItem(TIPS_IGNORE_KEY, JSON.stringify(m)); } catch (_) {}
}
function formatGB(bytes) {
  if (typeof bytes !== 'number' || bytes <= 0) return '—';
  const gb = bytes / (1024 * 1024 * 1024);
  return (gb >= 10 ? gb.toFixed(0) : gb.toFixed(1)) + ' GB';
}

let avStatusCache = null, avStatusAt = 0;
async function fetchAVStatus(force) {
  const now = Date.now();
  if (!force && avStatusCache && now - avStatusAt < 120000) return avStatusCache;
  try {
    const d = await API.get('/api/admin/av-compat/status');
    avStatusCache = d; avStatusAt = now;
    return d;
  } catch (_) { return avStatusCache; }
}

// 只按真实字段判断，条件不满足就不出条目（宁可不提示，也不吓人）
function buildHealthTips(d, audit, av) {
  const tips = [];
  const st = (d && d.stats) || {};
  const dev = (d && d.device) || {};
  const total = st.totalRequest || 0;
  const succ = st.successRequest || 0;
  const rate = total > 0 ? succ / total : 1;

  // 1) 安全软件疑似冲突（v5.5.82：程序只读检测，不再自称"已加排除"）
  const avs = (av && av.detectedAVs) || [];
  const vendors = (av && av.vendors) || [];
  if (avs.length) {
    const signedNote = (av && av.signed === 'none')
      ? '当前二进制没有数字签名，未知发布者更容易被启发式拦截。'
      : '';
    const vendorTip = vendors.indexOf('kaspersky') >= 0
      ? '（卡巴斯基：设置 → 安全 → 威胁与排除 → 管理排除项）'
      : '';
    tips.push({
      id: 'av', level: 'high', icon: 'shield',
      title: '检测到 ' + avs.join('、') + '，可能和它冲突',
      desc: '本程序是独立可执行文件，安全软件可能把它当作可疑进程拦截、锁文件或直接删掉。程序不会自动修改系统安全设置。' + signedNote,
      todo: '需要做：把本程序路径加进安全软件的「白名单 / 信任区」' + vendorTip,
      action: { type: 'copy', label: '复制程序路径', value: (av && av.selfPath) || '' }
    });
  }

  // 2) 磁盘
  const free = dev.diskFree || 0, size = dev.diskTotal || 0;
  if (free > 0 && size > 0) {
    const ratio = free / size;
    if (ratio < 0.1 || free < 1.5 * 1024 * 1024 * 1024) {
      tips.push({
        id: 'disk', level: 'high', icon: 'disk',
        title: '磁盘快满了：剩 ' + formatGB(free) + ' / ' + formatGB(size),
        desc: '剩不到 10%。日志、审计文件、本地模型都会继续往里写，写满后请求会被直接拒绝。',
        todo: '需要做：清理旧日志或迁走本地模型目录（' + (dev.modelDir || dev.llamaDir || '模型目录') + '）',
        action: { type: 'nav', label: '去看系统日志', value: 'logs' }
      });
    } else if (ratio < 0.2) {
      tips.push({
        id: 'disk', level: 'mid', icon: 'disk',
        title: '磁盘剩余 ' + formatGB(free) + '（' + Math.round(ratio * 100) + '%）',
        desc: '还能跑，但按当前写入量不算宽裕，建议早点清一轮日志。',
        todo: '需要做：确认日志轮转是否生效',
        action: { type: 'nav', label: '看日志', value: 'logs' }
      });
    }
  }

  // 3) 请求成功率
  if (total >= 10 && rate < 0.8) {
    tips.push({
      id: 'rate', level: rate < 0.5 ? 'high' : 'mid', icon: 'alert',
      title: '成功率只有 ' + (rate * 100).toFixed(1) + '%（' + succ + '/' + total + '）',
      desc: rate < 0.5 ? '一半以上请求失败，正常业务会直接受影响。' : '失败比例偏高，通常是上游模型密钥失效或超时。',
      todo: '需要做：先看日志里的失败原因，再检查模型供应商密钥',
      action: { type: 'nav', label: '查失败原因', value: 'logs' }
    });
  }

  // 4) WAF 拦截
  const waf = st.wafBlockCount || 0;
  if (waf > 0) {
    tips.push({
      id: 'waf', level: 'low', icon: 'block',
      title: '已拦截 ' + waf + ' 个危险请求',
      desc: '拦截本身是好事，但如果里面有你自己在用的客户端或命令行工具，说明规则把它误伤了。',
      todo: '需要做：核对拦截记录，确认没有误伤自己的工具',
      action: { type: 'nav', label: '看拦截记录', value: 'waf' }
    });
  }

  // 5) 审计链
  if (audit && audit.intact === false) {
    tips.push({
      id: 'audit', level: 'high', icon: 'audit',
      title: '审计链校验未通过',
      desc: '日志链和锚点对不上：可能是文件被改过、被截断，或者整天缺失。这直接影响事后取证。',
      todo: '需要做：到审计链页跑一次深校验，确认是哪一天断的',
      action: { type: 'nav', label: '去查审计链', value: 'audit' }
    });
  } else if (audit && audit.intact !== false && audit.anchored === false) {
    tips.push({
      id: 'audit-anchor', level: 'mid', icon: 'audit',
      title: '审计链还没锚定',
      desc: '日志能自洽，但没有锚点就挡不住"整链重算"——改完之后内部校验照样过。',
      todo: '需要做：确认锚点写入任务是否在跑',
      action: { type: 'nav', label: '看审计链', value: 'audit' }
    });
  }

  // 6) 掉线 / 离线模式
  if (d && d.offline) {
    tips.push({
      id: 'offline', level: 'mid', icon: 'wifi',
      title: '网关处于离线模式',
      desc: '上游模型现在不可达，只有本地模型能用。云端请求会直接失败。',
      todo: '需要做：检查外网连通性，或切换到本地模型',
      action: { type: 'nav', label: '看连接', value: 'connect' }
    });
  }

  // 7) 通知没开（上轮刚做的能力，这里顺手提醒）
  if (typeof notifySupported === 'function' && notifySupported() && !notifyEnabled()) {
    tips.push({
      id: 'notify', level: 'low', icon: 'bell',
      title: '系统通知还没开',
      desc: '拦截、失败、掉线这些事现在只能盯着这个页面看；开了之后会推到系统通知中心，手机也能收到。',
      todo: '需要做：在设置里打开「系统通知」并允许授权',
      action: { type: 'nav', label: '去设置', value: 'settings' }
    });
  }

  // 8) 权限档：观察期"本会被拦" / 生效后"已拦" / MCP 根过宽
  const pt = (d && d.permTier) || {};
  const ptRecent = pt.recent || [];
  if (pt.mode === 'observe' && (pt.wouldBlock || 0) > 0) {
    tips.push({
      id: 'perm-observe', level: 'mid', icon: 'shield',
      title: '权限观察期：已记录 ' + pt.wouldBlock + ' 次本会被拦的调用',
      desc: '模型或外部工具请求了后果较重的动作（' + (ptRecent.length ? ptRecent.join('、') : '如删除文件、执行命令') + '）。现在只记录不拦截，观察期满自动生效。',
      todo: '需要做：确认这些动作是你要的，不想要就在策略页收掉对应工具',
      action: { type: 'nav', label: '去策略页', value: 'policy' }
    });
  }
  if (pt.mode !== 'observe' && (pt.denied || 0) > 0) {
    tips.push({
      id: 'perm-deny', level: 'mid', icon: 'shield',
      title: '已拦下 ' + pt.denied + ' 次越档调用',
      desc: '被拦的是「管」档动作（删除、执行、外发、改安全配置）。不是报错，是权限不够；本人需要就升级身份或在策略页放开。',
      todo: '需要做：核对是不是本人操作',
      action: { type: 'nav', label: '看策略', value: 'policy' }
    });
  }
  (pt.risks || []).slice(0, 2).forEach(function(r) {
    tips.push({
      id: r.id || 'perm-risk', level: (r.level === 'red' ? 'high' : 'mid'), icon: 'shield',
      title: r.title || 'MCP 服务器配置过宽',
      desc: r.detail || '',
      todo: '需要做：' + (r.fix || '检查 mcp.externalServers 的根路径'),
      action: { type: 'nav', label: '看策略', value: 'policy' }
    });
  });

  const order = { high: 0, mid: 1, low: 2 };
  tips.sort(function(a, b) { return order[a.level] - order[b.level]; });
  return tips;
}
window.__buildHealthTips = buildHealthTips;

let tipsLastSig = '';
// 纯渲染：给一组 tip 就出一张卡，便于预览与复用
function tipsCardHtml(tips) {
  const collapsed = (localStorage.getItem(TIPS_COLLAPSE_KEY) || '0') === '1';
  if (!tips.length) {
    return '<section class="tips-card"><div class="tips-head"><div class="tips-title is-ok">' +
      '<span class="tips-ico">' + TIP_ICONS.check + '</span>没有需要处理的问题</div></div>' +
      '<ul class="tips-list"><li class="tip-item tip-ok"><div class="tip-ico">' + TIP_ICONS.check +
      '</div><div><div class="tip-title">一切正常</div><div class="tip-desc">磁盘、审计链、请求成功率、安全软件兼容都没检出异常。</div></div></li></ul></section>';
  }
  const head = '<div class="tips-head"><div class="tips-title"><span class="tips-ico">' + TIP_ICONS.alert +
    '</span><span class="tips-count">' + tips.length + '</span> 项需要关注</div>' +
    '<button type="button" class="tips-collapse" data-tsg-click="toggleTipsCollapse">' +
    (collapsed ? '展开' : '收起') + '</button></div>';
  if (collapsed) return '<section class="tips-card">' + head + '</section>';
  const items = tips.map(function(t) {
    const btn = t.action
      ? '<button type="button" class="tip-act" data-tsg-click="tipAct" data-type="' + t.action.type +
        '" data-value="' + escHtml(t.action.value || '') + '">' + escHtml(t.action.label) + '</button>'
      : '';
    return '<li class="tip-item tip-' + t.level + '">' +
      '<div class="tip-ico">' + (TIP_ICONS[t.icon] || TIP_ICONS.alert) + '</div>' +
      '<div><div class="tip-title">' + escHtml(t.title) + '</div>' +
      '<div class="tip-desc">' + escHtml(t.desc) + '</div>' +
      '<div class="tip-todo">' + escHtml(t.todo) + '</div></div>' +
      '<div class="tip-acts">' + btn +
      '<button type="button" class="tip-dismiss" title="不再提醒（状态变化后会重新出现）" aria-label="忽略" ' +
      'data-id="' + t.id + '" data-sig="' + escHtml(t.id + '|' + t.level + '|' + t.title) + '" data-tsg-click="tipDismiss">✕</button>' +
      '</div></li>';
  }).join('');
  return '<section class="tips-card">' + head + '<ul class="tips-list">' + items + '</ul></section>';
}
window.__tipsPreview = function(arr) {
  const el = document.getElementById('health-tips');
  if (el) el.innerHTML = tipsCardHtml(arr || []);
};

function renderHealthTips(d, audit) {
  const box = document.getElementById('health-tips');
  if (!box) return;
  fetchAVStatus().then(function(av) {
    const el = document.getElementById('health-tips');
    if (!el) return;
    const ignored = tipsIgnoredMap();
    let tips = buildHealthTips(d, audit, av);
    tips = tips.filter(function(t) { return ignored[t.id] !== t.id + '|' + t.level + '|' + t.title; });
    const sig = tips.map(function(t) { return t.id + t.level + t.title; }).join('~') +
      '|' + (tips.length ? '' : 'ok') + '|' + (localStorage.getItem(TIPS_COLLAPSE_KEY) || '0');
    if (sig === tipsLastSig) return; // 5 秒轮询不重排，避免鼠标悬停状态被打断
    tipsLastSig = sig;
    el.innerHTML = tipsCardHtml(tips);
  }).catch(function() {});
}
window._tipAct = function(btn) {
  const type = btn.getAttribute('data-type');
  const value = btn.getAttribute('data-value') || '';
  if (type === 'nav' && value) { window._nav(value); return; }
  if (type === 'copy') {
    copyToClipboard(value)
      .then(function() { toast('已复制：' + value, 'success'); })
      .catch(function() { toast('复制失败，请手动选择路径', 'error'); });
  }
};
window._tipDismiss = function(btn) {
  const m = tipsIgnoredMap();
  m[btn.getAttribute('data-id')] = btn.getAttribute('data-sig');
  saveTipsIgnored(m);
  tipsLastSig = '';
  const st = State.get('status');
  renderHealthTips(st || {}, State.get('audit'));
};
window._toggleTipsCollapse = function() {
  const cur = (localStorage.getItem(TIPS_COLLAPSE_KEY) || '0') === '1';
  try { localStorage.setItem(TIPS_COLLAPSE_KEY, cur ? '0' : '1'); } catch (_) {}
  tipsLastSig = '';
  renderHealthTips(State.get('status') || {}, State.get('audit'));
};

// ===================== 列表行操作：触屏左滑 / 桌面 hover 共用一层按钮 =====================
// 手势只接管「横向为主」的位移，纵向留给页面滚动；松手按位移阈值吸附或回弹（CSS 弹簧曲线）。
const ROW_SWIPE_TRIGGER = 80;
let rowSwipe = null;

function rowActionsWidth(row) {
  const p = row && row.querySelector('.row-actions');
  return p ? Math.round(p.getBoundingClientRect().width) : 0;
}
// 让按钮层跟手：tx 是面板相对右缘的位移，0 = 完全展开；超拉的部分按 0.25 阻尼
function setRowReveal(row, pos) {
  const w = rowActionsWidth(row) || 1;
  let tx = w + pos;
  if (tx < 0) tx = tx * 0.25;
  const p = Math.max(0, Math.min(1, 1 - tx / w));
  row.style.setProperty('--swipe-tx', tx.toFixed(1) + 'px');
  row.style.setProperty('--swipe-p', p.toFixed(3));
}
function clearRowReveal(row) {
  if (!row) return;
  row.classList.remove('open', 'dragging');
  row.style.removeProperty('--swipe-tx');
  row.style.removeProperty('--swipe-p');
}
function closeSwipeRow(row) { clearRowReveal(row); }
function closeAllSwipeRows(except) {
  document.querySelectorAll('.list-row.open').forEach(function(r) { if (r !== except) closeSwipeRow(r); });
}
window.closeAllSwipeRows = closeAllSwipeRows;

document.addEventListener('pointerdown', function(e) {
  if (e.button > 0) return;
  const row = e.target.closest ? e.target.closest('.swipe-row') : null;
  if (!row) { closeAllSwipeRows(); return; }
  if (e.target.closest('.row-actions')) return; // 按到按钮本身就别当拖动了
  closeAllSwipeRows(row);
  rowSwipe = {
    row: row, id: e.pointerId, x0: e.clientX, y0: e.clientY,
    base: row.classList.contains('open') ? -rowActionsWidth(row) : 0,
    active: false, pos: 0
  };
}, { passive: true });

document.addEventListener('pointermove', function(e) {
  const s = rowSwipe;
  if (!s || e.pointerId !== s.id) return;
  const dx = e.clientX - s.x0, dy = e.clientY - s.y0;
  if (!s.active) {
    // 先横后竖：横向位移没超过 8px，或纵向更大，就当滚动/点击，不抢手势
    if (Math.abs(dx) < 8 || Math.abs(dx) < Math.abs(dy) + 4) return;
    s.active = true;
    s.row.classList.add('dragging');
    try { s.row.setPointerCapture(e.pointerId); } catch (_) {}
  }
  const max = rowActionsWidth(s.row) + 10;
  let pos = s.base + dx;
  if (pos > 0) pos = pos * 0.32;                          // 已经合上还继续右拉：阻尼
  else if (pos < -max) pos = -max + (pos + max) * 0.28;    // 拉过按钮区还继续左拉：阻尼
  s.pos = pos;
  setRowReveal(s.row, pos);
  e.preventDefault();
}, { passive: false });

document.addEventListener('pointerup', function(e) {
  const s = rowSwipe;
  if (!s || e.pointerId !== s.id) return;
  rowSwipe = null;
  if (!s.active) return; // 没拖动成功就交给 click
  s.row.classList.remove('dragging');
  const max = Math.max(64, rowActionsWidth(s.row));
  const opened = s.pos <= -Math.min(ROW_SWIPE_TRIGGER, max * 0.45) || (e.clientX - s.x0) <= -56;
  s.row.classList.toggle('open', opened);
  clearRowReveal(s.row);
  if (opened) s.row.classList.add('open');
});
document.addEventListener('pointercancel', function() {
  const s = rowSwipe;
  if (!s) return;
  rowSwipe = null;
  closeSwipeRow(s.row);
});
// 页面一滚就把开着的行收回去，免得按钮悬在半空
document.addEventListener('scroll', function() {
  if (!rowSwipe) closeAllSwipeRows();
}, { passive: true, capture: true });

function copyToClipboard(text) {
  if (navigator.clipboard && navigator.clipboard.writeText) return navigator.clipboard.writeText(text);
  return new Promise(function(resolve, reject) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed'; ta.style.top = '-1000px'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy') ? resolve() : reject(new Error('execCommand copy 失败')); }
    catch (err) { reject(err); }
    document.body.removeChild(ta);
  });
}
window._copyModelName = function(btn) {
  const row = btn.closest('.list-row');
  const name = row ? (row.dataset.name || '') : '';
  closeAllSwipeRows();
  copyToClipboard(name)
    .then(function() { toast('已复制模型名：' + name, 'success'); })
    .catch(function() { toast('复制失败，请手动选中文本', 'error'); });
};
window._openModelDetail = function(btn) {
  const row = btn.closest('.list-row');
  const i = row ? Number(row.dataset.index) : -1;
  const m = (window.__modelsCache || [])[i];
  const body = document.getElementById('model-detail-body');
  const title = document.getElementById('model-detail-title');
  if (!body || !m) return;
  const name = m.name || m.id || '—';
  if (title) title.textContent = name;
  let rows = '';
  Object.keys(m).forEach(function(k) {
    let v = m[k];
    if (v !== null && typeof v === 'object') { try { v = JSON.stringify(v); } catch (_) { v = '…'; } }
    rows += '<div class="detail-row"><span>' + escHtml(k) + '</span><b>' + escHtml(String(v)) + '</b></div>';
  });
  body.innerHTML = '<div class="detail-list">' + rows + '</div>';
  body.dataset.vtIdx = String(i);
  closeAllSwipeRows();
  const sheet = document.getElementById('model-detail');
  const swap = function() {
    if (row) row.style.viewTransitionName = '';
    body.style.viewTransitionName = i >= 0 ? 'tsg-model-' + i : '';
    openSheet(sheet);
  };
  if (typeof window.tsgSharedTransition === 'function') window.tsgSharedTransition(swap);
  else swap();
};
function closeModelDetail() {
  const sheet = document.getElementById('model-detail');
  const body = document.getElementById('model-detail-body');
  const i = body ? body.dataset.vtIdx : '';
  const row = i !== '' ? document.querySelector('#models-list .list-row[data-index="' + i + '"]') : null;
  const swap = function() {
    if (body) body.style.viewTransitionName = '';
    if (row) row.style.viewTransitionName = 'tsg-model-' + i;
    closeSheet(sheet);
  };
  if (typeof window.tsgSharedTransition === 'function') window.tsgSharedTransition(swap);
  else swap();
}
window.closeModelDetail = closeModelDetail;
