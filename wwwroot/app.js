const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];

const iconPaths = {
  grid: '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
  workspace: '<rect x="3" y="4" width="18" height="16" rx="2"/><polyline points="7 14 10 11 7 8"/><line x1="13" y1="14" x2="17" y2="14"/>',
  terminal: '<polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/>',
  transfer: '<path d="M4 7h16m-4-4 4 4-4 4M20 17H4m4-4-4 4 4 4"/>',
  document: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9zM14 3v6h6M8 13h8M8 17h6"/>',
  connect: '<path d="m8 8-4 4 4 4m8-8 4 4-4 4m-3-11-2 14"/>',
  shield: '<path d="m12 3 8 3v6c0 5-8 9-8 9s-8-4-8-9V6zM8 12l3 3 5-6"/>',
  refresh: '<path d="M20 7v5h-5M4 17v-5h5M6 7a7 7 0 0 1 12-1l2 3M4 15l2 3a7 7 0 0 0 12-1"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  close: '<path d="m6 6 12 12M6 18 18 6"/>',
  logout: '<path d="M9 4H5v16h4m5-12 4 4-4 4M9 12h12"/>',
  folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  file: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><polyline points="14 3 14 9 20 9"/>',
  server: '<rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><line x1="7" y1="7" x2="7.01" y2="7"/><line x1="7" y1="17" x2="7.01" y2="17"/>',
  key: '<circle cx="7.5" cy="15.5" r="4.5"/><path d="m21 2-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/>',
  search: '<circle cx="11" cy="11" r="7"/><line x1="20" y1="20" x2="16.65" y2="16.65"/>'
};

function lineIcon(name) {
  return `<svg class="ui-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${iconPaths[name]}</svg>`;
}

for (const [selector, name] of Object.entries({
  '.nav-item[data-view="servers"]>span': 'grid',
  '.nav-item[data-view="workspace"]>span': 'workspace',
  '.nav-item[data-view="keys"]>span': 'key',
  '.nav-item[data-view="batch"]>span': 'terminal',
  '.nav-item[data-view="files"]>span': 'transfer',
  '.nav-item[data-view="connect"]>span': 'connect',
  '.nav-item[data-view="audit"]>span': 'document',
  '.nav-item[data-view="security"]>span': 'shield',
  '#empty-servers .empty-icon': 'server',
  '#empty-keys .empty-icon': 'key',
  '#empty-files .empty-icon': 'transfer',
  '#workspace-server-icon': 'server',
  '#quick-jump-btn .qk-icon': 'search',
  '.hint>span': 'shield'
})) {
  const el = $(selector);
  if (el) el.innerHTML = lineIcon(name);
}

$$('[data-metric-icon]').forEach(el => {
  const k = el.dataset.metricIcon;
  if (iconPaths[k]) el.innerHTML = lineIcon(k);
});

$('#refresh-servers').innerHTML = lineIcon('refresh');
$('#refresh-keys').innerHTML = lineIcon('refresh');
$('#logout').innerHTML = lineIcon('logout') + '退出登录';
$$('.close').forEach(el => { el.innerHTML = lineIcon('close'); el.setAttribute('aria-label', '关闭'); });

// --- State ---
let servers = [];
let sharedKeys = [];
let sharedKeyHistory = [];
const selectedKeyIds = new Set();
let currentEditingServerId = '';
let snapshots = new Map();
const collectingSnapshots = new Set();
let serverViewMode = localStorage.getItem('sp_view_mode') === 'table' ? 'table' : 'cards';
let serverStatusFilter = 'all';
let serverTagFilter = '';
let activeRowMenuServerId = null;
let currentView = 'servers';
let probeTimer = null;
let snippets = [];
let tokens = [];
let mcpClients = [];
let allowDirectConnect = false;
let stagingRetentionHours = 24;
let directRiskConfirmedServerId = '';
let selected = null;
let lastCreatedKey = null;
let currentSftpPath = '/';
let editorPath = '';
let textIncomplete = false;
let lastProbeFp = '';
let parsedImportHosts = [];
let auditPage = 1, auditPages = 1;
let lastAuditItems = [];

// WebSSH state
let xterm = null, fitAddon = null, termWs = null, termResizeObserver = null;
const textEncoder = new TextEncoder();

// Job polling state
let jobPollTimer = null;
let jobPollOffset = null;
let jobBufferText = '';

// --- Utilities ---
const escapeHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function fmtBytes(n) {
  if (n == null || isNaN(n)) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1048576).toFixed(1)} MB`;
  if (n < 1024 * 1024 * 1024 * 1024) return `${(n / 1073741824).toFixed(2)} GB`;
  return `${(n / 1099511627776).toFixed(2)} TB`;
}

function fmtRate(bytesPerSec) {
  if (bytesPerSec == null || isNaN(bytesPerSec)) return '—';
  if (bytesPerSec < 1024) return `${bytesPerSec} B/s`;
  if (bytesPerSec < 1048576) return `${(bytesPerSec / 1024).toFixed(1)} KB/s`;
  if (bytesPerSec < 1073741824) return `${(bytesPerSec / 1048576).toFixed(2)} MB/s`;
  return `${(bytesPerSec / 1073741824).toFixed(2)} GB/s`;
}

function fmtCompactBytes(n) {
  if (n == null || isNaN(n)) return '—';
  if (n < 1024) return `${n}B`;
  if (n < 1048576) return `${Math.round(n / 1024)}K`;
  if (n < 1073741824) return `${(n / 1048576).toFixed(1).replace(/\.0$/, '')}M`;
  if (n < 1099511627776) return `${(n / 1073741824).toFixed(1).replace(/\.0$/, '')}G`;
  return `${(n / 1099511627776).toFixed(2)}T`;
}

function fmtBillingCycle(c) {
  return { monthly: '月付', quarterly: '季付', semiannual: '半年付', yearly: '年付', biennial: '两年付', triennial: '三年付', onetime: '一次性' }[c] || '';
}

function getExpiryInfo(expiresAt) {
  if (!expiresAt) return null;
  const end = new Date(expiresAt + 'T23:59:59');
  if (isNaN(end.getTime())) return null;
  const days = Math.ceil((end.getTime() - Date.now()) / 86400000);
  if (days < 0) return { days, text: `已过期 ${Math.abs(days)} 天`, cls: 'danger' };
  if (days === 0) return { days, text: '今日到期', cls: 'danger' };
  if (days <= 7) return { days, text: `剩 ${days} 天`, cls: 'danger' };
  if (days <= 30) return { days, text: `剩 ${days} 天`, cls: 'warn' };
  return { days, text: `剩 ${days} 天`, cls: 'ok' };
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleString();
}

let toastTimer;
function toast(text) {
  const t = $('#toast');
  const openDialogs = document.querySelectorAll('dialog[open]');
  const mount = openDialogs.length ? openDialogs[openDialogs.length - 1] : document.body;
  if (t.parentElement !== mount) mount.appendChild(t);
  t.textContent = text;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 3200);
}
$$('dialog').forEach(d => d.addEventListener('close', () => {
  const t = $('#toast');
  if (t && t.parentElement === d) document.body.appendChild(t);
}));

async function copyText(text, msg = '已复制') {
  if (!text) return false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      toast(msg);
      return true;
    } catch {}
  }
  const prevFocus = document.activeElement;
  const openDialogs = document.querySelectorAll('dialog[open]');
  const host = openDialogs.length ? openDialogs[openDialogs.length - 1] : document.body;
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.setAttribute('readonly', '');
  ta.style.cssText = 'position:fixed;left:-9999px;top:0;opacity:0;';
  host.appendChild(ta);
  ta.focus({ preventScroll: true });
  ta.select();
  let ok = false;
  try { ok = document.execCommand('copy'); } catch {}
  ta.remove();
  if (prevFocus && typeof prevFocus.focus === 'function' && prevFocus.isConnected) {
    try { prevFocus.focus({ preventScroll: true }); } catch {}
  }
  toast(ok ? msg : '复制失败，请手动 Ctrl+C');
  return ok;
}

async function api(path, { method = 'GET', body } = {}) {
  const headers = method === 'GET' ? {} : { 'X-ServerPilot': '1' };
  if (body && !(body instanceof FormData)) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {
    method,
    headers,
    body: body instanceof FormData ? body : body !== undefined ? JSON.stringify(body) : undefined,
    credentials: 'same-origin'
  });
  if (res.status === 401 && path !== '/api/login') {
    closeTerminal();
    stopJobPoll();
    $('#vault-lock')?.classList.add('hidden');
    showLogin();
    throw new Error('登录已过期，请重新登录。');
  }
  if (!res.ok) {
    let msg = '操作失败，请稍后重试。';
    let data = null;
    try {
      data = await res.json();
      msg = data.error || msg;
    } catch {}
    if (res.status === 423 && data?.lockedTier) {
      openTierUnlockDialog(data.lockedTier, msg);
    } else if (res.status === 423 || data?.vaultSealed) {
      closeTerminal();
      stopJobPoll();
      showVaultLock(msg);
    }
    const err = new Error(msg);
    if (data) {
      err.vaultSealed = !!(data.vaultSealed || (res.status === 423 && !data.lockedTier));
      err.lockedTier = data.lockedTier || null;
      err.mfaRequired = !!data.mfaRequired;
      err.requiresConfirmation = !!data.requiresConfirmation;
      err.guardLevel = data.guardLevel || null;
      err.guardRule = data.guardRule || null;
      err.guardSummary = data.guardSummary || null;
      err.guardImpact = data.guardImpact || null;
    }
    throw err;
  }
  if (res.status === 204 || !res.headers.get('content-type')?.includes('json')) return null;
  return res.json();
}

function confirmDangerousCommand({ rule, summary, impact, message, command, targetLabel }) {
  const dlg = $('#guard-confirm-dialog');
  $('#guard-confirm-rule').textContent = rule ? `L2 高危拦截 · ${rule}` : 'L2 高危命令确认';
  if ($('#guard-confirm-summary')) $('#guard-confirm-summary').textContent = summary || rule || '高危或敏感操作命令';
  $('#guard-confirm-reason').textContent = impact || message || '';
  $('#guard-confirm-target').textContent = targetLabel || '—';
  $('#guard-confirm-cmd').textContent = command || '';
  return new Promise(resolve => {
    let settled = false;
    const finish = ok => {
      if (settled) return;
      settled = true;
      dlg.onclose = null;
      $('#guard-approve-btn').onclick = null;
      $('#guard-cancel-btn').onclick = null;
      $('#guard-close-btn').onclick = null;
      if (dlg.open) dlg.close();
      resolve(ok);
    };
    dlg.onclose = () => finish(false);
    $('#guard-close-btn').onclick = () => finish(false);
    $('#guard-cancel-btn').onclick = () => finish(false);
    $('#guard-approve-btn').onclick = () => finish(true);
    dlg.showModal();
  });
}

async function runWithGuard(sendRequest, command, targetLabel) {
  try {
    return await sendRequest(false);
  } catch (err) {
    if (!err.requiresConfirmation) throw err;
    const approved = await confirmDangerousCommand({
      rule: err.guardRule,
      summary: err.guardSummary,
      impact: err.guardImpact,
      message: err.message,
      command,
      targetLabel
    });
    if (!approved) throw new Error('已取消高危命令执行。');
    return await sendRequest(true);
  }
}

// --- Real-Time MCP L2 High-Risk Command Approval ---
let pendingApprovals = [];
let activeApprovalId = '';
let approvalPollTimer = null;
let approvalCountdownTimer = null;
let approvalPollingInFlight = false;
const deferredApprovalIds = new Set();
const baseDocTitle = document.title || 'ServerPilot';

function stopApprovalPolling() {
  if (approvalPollTimer) { clearInterval(approvalPollTimer); approvalPollTimer = null; }
  if (approvalCountdownTimer) { clearInterval(approvalCountdownTimer); approvalCountdownTimer = null; }
  pendingApprovals = [];
  activeApprovalId = '';
  deferredApprovalIds.clear();
  $('#header-approval-pill')?.classList.add('hidden');
  document.title = baseDocTitle;
}

function updateApprovalPill() {
  const pill = $('#header-approval-pill');
  const txt = $('#header-approval-text');
  if (!pill || !txt) return;
  const count = pendingApprovals.length;
  pill.classList.toggle('hidden', count === 0);
  txt.textContent = `待审批 ${count}`;
  document.title = count > 0 ? `(${count} 待审批) ${baseDocTitle}` : baseDocTitle;
}

function updateApprovalCountdown() {
  const item = pendingApprovals.find(x => x.id === activeApprovalId);
  const el = $('#mcp-appr-countdown');
  if (!item || !el) return;
  const sec = Math.max(0, Math.ceil((new Date(item.expiresAt).getTime() - Date.now()) / 1000));
  el.textContent = sec > 0 ? `剩余 ${sec}s` : '已过期';
}

function openMcpApprovalDialog(item) {
  const dlg = $('#mcp-approval-dialog');
  if (!dlg || !item) return;
  activeApprovalId = item.id;
  $('#mcp-appr-rule').textContent = `${item.level || 'L2'} 高危审批 · ${item.rule || '敏感命令'}`;
  $('#mcp-appr-queue').textContent = pendingApprovals.length > 1 ? `共 ${pendingApprovals.length} 条待审批` : '1 条待审批';
  const clientDesc = item.clientName ? `${item.clientName} (${item.actor})` : item.actor;
  $('#mcp-appr-client').textContent = clientDesc || 'MCP 客户端';
  $('#mcp-appr-ip').textContent = `${item.clientIp || '—'} · #${item.id}`;
  $('#mcp-appr-server').textContent = item.server || '—';
  if ($('#mcp-appr-summary')) $('#mcp-appr-summary').textContent = item.summary || item.rule || '敏感系统命令';
  $('#mcp-appr-reason').textContent = item.impact || item.reason || '';
  $('#mcp-appr-cmd').textContent = item.command || '';
  $('#mcp-appr-error').textContent = '';
  $('#mcp-appr-approve').disabled = false;
  $('#mcp-appr-reject').disabled = false;
  updateApprovalCountdown();
  if (approvalCountdownTimer) clearInterval(approvalCountdownTimer);
  approvalCountdownTimer = setInterval(updateApprovalCountdown, 1000);
  if (!dlg.open) dlg.showModal();
}

function closeMcpApprovalDialog(markDeferred = false) {
  const dlg = $('#mcp-approval-dialog');
  if (markDeferred && activeApprovalId) deferredApprovalIds.add(activeApprovalId);
  activeApprovalId = '';
  if (approvalCountdownTimer) { clearInterval(approvalCountdownTimer); approvalCountdownTimer = null; }
  if (dlg?.open) dlg.close();
}

async function decideActiveApproval(approve) {
  const id = activeApprovalId;
  if (!id) return;
  const btnApprove = $('#mcp-appr-approve');
  const btnReject = $('#mcp-appr-reject');
  btnApprove.disabled = true;
  btnReject.disabled = true;
  $('#mcp-appr-error').textContent = '';
  try {
    await api(`/api/approvals/${encodeURIComponent(id)}/decide`, { method: 'POST', body: { approve } });
    deferredApprovalIds.delete(id);
    pendingApprovals = pendingApprovals.filter(x => x.id !== id);
    closeMcpApprovalDialog(false);
    updateApprovalPill();
    toast(approve ? '已批准放行该 AI 高危命令' : '已拒绝并拦截该 AI 高危命令');
    if (currentView === 'audit') loadAudit(auditPage);
    if (pendingApprovals.length > 0) openMcpApprovalDialog(pendingApprovals[0]);
  } catch (err) {
    $('#mcp-appr-error').textContent = err.message;
    btnApprove.disabled = false;
    btnReject.disabled = false;
    pollPendingApprovals();
  }
}

$('#mcp-appr-approve')?.addEventListener('click', () => decideActiveApproval(true));
$('#mcp-appr-reject')?.addEventListener('click', () => decideActiveApproval(false));
$('#mcp-appr-defer')?.addEventListener('click', () => closeMcpApprovalDialog(true));
$('#mcp-appr-close')?.addEventListener('click', () => closeMcpApprovalDialog(true));
$('#mcp-approval-dialog')?.addEventListener('cancel', e => {
  e.preventDefault();
  closeMcpApprovalDialog(true);
});
$('#header-approval-pill')?.addEventListener('click', () => {
  if (!pendingApprovals.length) return;
  deferredApprovalIds.clear();
  openMcpApprovalDialog(pendingApprovals[0]);
});

async function pollPendingApprovals() {
  if (approvalPollingInFlight || document.hidden || $('#app')?.classList.contains('hidden')) return;
  approvalPollingInFlight = true;
  try {
    const res = await fetch('/api/approvals/pending', { credentials: 'same-origin', cache: 'no-store' });
    if (res.status === 401) { stopApprovalPolling(); return; }
    if (!res.ok) return;
    const list = await res.json();
    pendingApprovals = Array.isArray(list) ? list : [];
    const activeSet = new Set(pendingApprovals.map(x => x.id));
    for (const id of [...deferredApprovalIds]) {
      if (!activeSet.has(id)) deferredApprovalIds.delete(id);
    }
    updateApprovalPill();

    const dlg = $('#mcp-approval-dialog');
    if (dlg?.open) {
      if (!activeSet.has(activeApprovalId)) {
        closeMcpApprovalDialog(false);
        const next = pendingApprovals.find(x => !deferredApprovalIds.has(x.id));
        if (next) openMcpApprovalDialog(next);
      } else {
        $('#mcp-appr-queue').textContent = pendingApprovals.length > 1 ? `共 ${pendingApprovals.length} 条待审批` : '1 条待审批';
        updateApprovalCountdown();
      }
    } else {
      const next = pendingApprovals.find(x => !deferredApprovalIds.has(x.id));
      if (next) openMcpApprovalDialog(next);
    }
  } catch { /* Ignore transient network blips */ }
  finally { approvalPollingInFlight = false; }
}

function startApprovalPolling() {
  stopApprovalPolling();
  pollPendingApprovals();
  approvalPollTimer = setInterval(pollPendingApprovals, 2500);
}

window.addEventListener('focus', () => { if (approvalPollTimer) pollPendingApprovals(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && approvalPollTimer) pollPendingApprovals(); });

let currentSessionMeta = { externalAuthEnabled: false, externalAuthName: '', externalAuthApprovals: false, offlineEmergencyReady: false, offlineEmergencyHasKms: false };
let appBuildMeta = { version: '', buildTimeUtc: '' };

function formatBuildTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  const pad = n => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function applyAppBuildMeta(info) {
  if (!info || (!info.version && !info.buildTimeUtc)) return;
  if (info.version) appBuildMeta.version = info.version;
  if (info.buildTimeUtc) appBuildMeta.buildTimeUtc = info.buildTimeUtc;
  const ver = appBuildMeta.version ? `v${appBuildMeta.version}` : '';
  const built = formatBuildTime(appBuildMeta.buildTimeUtc);
  const title = [ver ? `后端版本：${ver}` : '', built ? `编译时间：${built}` : ''].filter(Boolean).join('\n');
  $$('[data-app-build-meta]').forEach(el => {
    if (el.classList.contains('sidebar-build-meta')) {
      el.textContent = '';
      if (ver) {
        const s1 = document.createElement('span');
        s1.className = 'build-ver';
        s1.textContent = ver;
        el.appendChild(s1);
      }
      if (built) {
        const s2 = document.createElement('span');
        s2.className = 'build-time';
        s2.textContent = `编译 ${built}`;
        el.appendChild(s2);
      }
    } else {
      el.textContent = ver && built ? `${ver} · 编译 ${built}` : (ver || (built ? `编译 ${built}` : ''));
    }
    if (title) el.title = title;
  });
}

function syncLoginOidcButton() {
  const wrap = $('#login-oidc-wrap');
  const btn = $('#login-oidc-btn');
  const offBtn = $('#login-offline-phone-btn');
  if (!wrap || !btn) return;
  const showOidc = !$('#login-form')?.classList.contains('hidden') && !!currentSessionMeta.externalAuthEnabled;
  const showOff = !$('#login-form')?.classList.contains('hidden') && !!currentSessionMeta.offlineEmergencyReady;
  wrap.classList.toggle('hidden', !showOidc && !showOff);
  btn.classList.toggle('hidden', !showOidc);
  if (showOidc) {
    const label = currentSessionMeta.externalAuthName || 'ZeroGate 零信任中心';
    btn.textContent = `使用 ${label} 登录`;
  }
  if (offBtn) {
    offBtn.classList.toggle('hidden', !showOff);
    offBtn.textContent = currentSessionMeta.offlineEmergencyHasKms
      ? 'ZeroGate 失联？手机离线应急扫码（含 KMS 解封）'
      : 'ZeroGate 失联？手机离线应急扫码';
  }
}

let offlinePhonePollTimer = null;
function stopOfflinePhonePoll() {
  if (offlinePhonePollTimer) { clearInterval(offlinePhonePollTimer); offlinePhonePollTimer = null; }
}
async function openOfflinePhoneDialog() {
  const dlg = $('#offline-phone-dialog');
  if (!dlg) return;
  if (!dlg.open) dlg.showModal();
  await loadOfflinePhoneChallenge();
}
async function loadOfflinePhoneChallenge() {
  stopOfflinePhonePoll();
  const stage = $('#offline-phone-stage');
  const errEl = $('#offline-phone-error');
  if (errEl) errEl.textContent = '';
  if (stage) stage.innerHTML = '<p class="muted" style="text-align:center;padding:16px 0">正在生成一次性硬件指纹离线挑战…</p>';
  try {
    const ch = await api('/api/auth/offline/challenge', { method: 'POST', body: '{}' });
    let rem = ch.expiresIn || 120;
    if (stage) {
      stage.innerHTML = `
        <div style="text-align:center;background:#fff;padding:12px;border-radius:10px;border:1px solid var(--line);margin-bottom:10px">
          <canvas id="offline-phone-canvas"></canvas>
        </div>
        <p class="footnote" style="text-align:center;margin:0 0 10px">等待手机指纹签发… 剩余 <strong id="offline-phone-rem">${rem}</strong>s</p>
        <details>
          <summary class="footnote" style="cursor:pointer">手机无法直连本站？手动粘贴离线回填码 (zgoff1.)</summary>
          <div style="margin-top:8px;display:flex;flex-direction:column;gap:8px">
            <textarea id="offline-phone-paste" rows="3" placeholder="粘贴手机显示的 zgoff1.... 回填码" class="mono"></textarea>
            <button type="button" id="offline-phone-paste-btn" class="button primary wide">验证回填码并登录</button>
          </div>
        </details>`;
      const cv = $('#offline-phone-canvas');
      if (cv && window.ZeroGateQR) window.ZeroGateQR.renderToCanvas(cv, ch.qrUri, 200);
      $('#offline-phone-paste-btn')?.addEventListener('click', async () => {
        const token = ($('#offline-phone-paste')?.value || '').trim();
        if (!token) return;
        try {
          await api('/api/auth/offline/verify', { method: 'POST', body: JSON.stringify({ token }) });
          stopOfflinePhonePoll();
          $('#offline-phone-dialog')?.close();
          location.reload();
        } catch (e) { if (errEl) errEl.textContent = e.message; }
      });
    }
    offlinePhonePollTimer = setInterval(async () => {
      rem = Math.max(0, rem - 2);
      const rEl = $('#offline-phone-rem');
      if (rEl) rEl.textContent = String(rem);
      if (rem <= 0) { stopOfflinePhonePoll(); if (errEl) errEl.textContent = '离线挑战已过期，请刷新二维码'; return; }
      try {
        const st = await api(`/api/auth/offline/status?challengeId=${encodeURIComponent(ch.challengeId)}`);
        if (st.status === 'approved') {
          stopOfflinePhonePoll();
          $('#offline-phone-dialog')?.close();
          location.reload();
        }
      } catch {}
    }, 2000);
  } catch (e) {
    if (stage) stage.innerHTML = '';
    if (errEl) errEl.textContent = e.message || '生成离线应急挑战失败';
  }
}
$('#login-offline-phone-btn')?.addEventListener('click', openOfflinePhoneDialog);
$('#offline-phone-refresh')?.addEventListener('click', loadOfflinePhoneChallenge);
$('#offline-phone-close')?.addEventListener('click', () => { stopOfflinePhonePoll(); $('#offline-phone-dialog')?.close(); });
$('#offline-phone-cancel')?.addEventListener('click', () => { stopOfflinePhonePoll(); $('#offline-phone-dialog')?.close(); });

// --- Auth & Navigation ---
function showAuthPanel(isSetup) {
  setNavigationOpen(false, false);
  $('#password-form').reset();
  $('#login-form').reset();
  $('#setup-form').reset();
  $('#login-error').textContent = '';
  $('#setup-error').textContent = '';
  selected = null;
  closeTerminal();
  stopJobPoll();
  stopProbeTimer();
  stopApprovalPolling();
  window.SPWorkspace?.resetAll?.();
  $$('dialog[open]').forEach(d => d.close());
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  $('#login-form').classList.toggle('hidden', isSetup);
  $('#login-mfa-box')?.classList.add('hidden');
  pendingLoginMfaToken = '';
  $('#setup-form').classList.toggle('hidden', !isSetup);
  $('#auth-title').textContent = isSetup ? '设置管理员密码' : '登录管理控制台';
  $('#auth-desc').textContent = isSetup
    ? '此密码用于登录网页后台（后续可在 MCP 接入页签发独立 AI 令牌），需 8–1024 个非空白 ASCII 字符。'
    : '请输入管理员密码。';
  syncLoginOidcButton();
}
const showLogin = () => showAuthPanel(false);
const showSetup = () => showAuthPanel(true);

let appStartup = null;
async function showApp() {
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  renderMcpSnippets();
  const initialView = viewFromPath(location.pathname);
  // Reveal the requested page immediately, but load its data only once.
  await activateView(initialView, { push: false, replace: location.pathname !== VIEW_PATHS[initialView], load: false });
  const settingsRequest = api('/api/settings').then(s => {
    allowDirectConnect = s.allowDirectConnect ?? false;
    stagingRetentionHours = s.stagingRetentionHours ?? 24;
    return s;
  }).catch(() => null);
  appStartup = Promise.all([
    settingsRequest,
    loadSharedKeys(),
    loadServers(),
    loadCachedSnapshots(),
    loadTokens(),
    loadSnippets()
  ]);
  await appStartup;
  appStartup = null;
  $('#ws-direct-btn')?.classList.toggle('hidden', !allowDirectConnect);
  $('#workspace-direct-btn')?.classList.toggle('hidden', !allowDirectConnect);
  updateMetrics();
  if ($('#app').classList.contains('hidden')) return;
  if (currentView === initialView && initialView === 'workspace') await window.SPWorkspace?.onEnter?.();
  if (currentView === initialView) {
    await loadViewData(initialView, { initial: true, settings: await settingsRequest });
  }
  if (currentView === 'servers') collectMissingSnapshots();
  startApprovalPolling();
}

let pendingLoginMfaToken = '';

$('#login-form').addEventListener('submit', async e => {
  e.preventDefault();
  $('#login-error').textContent = '';
  const b = e.submitter;
  b.disabled = true;
  try {
    const res = await api('/api/login', { method: 'POST', body: { password: e.target.elements.namedItem('password').value } });
    if (res?.mfaRequired && res?.mfaToken) {
      pendingLoginMfaToken = res.mfaToken;
      e.target.reset();
      $('#login-form').classList.add('hidden');
      $('#login-oidc-wrap')?.classList.add('hidden');
      $('#login-mfa-box')?.classList.remove('hidden');
      $('#login-mfa-error').textContent = '';
      if ($('#login-push-status')) { $('#login-push-status').textContent = ''; $('#login-push-status').classList.add('hidden'); }
      const canPush = !!res.pushApproveEnabled;
      $('#login-push-wrap')?.classList.toggle('hidden', !canPush);
      if (canPush && $('#login-push-btn')) {
        const chNames = (res.pushApproveChannels || []).map(c => c === 'telegram' ? 'Telegram' : 'Gotify').join(' + ');
        $('#login-push-btn').textContent = `📲 一键推送审批登录（${chNames || 'Telegram / Gotify'}）`;
        $('#login-push-btn').disabled = false;
      }
      const canPasskey = !!(res.passkeyEnabled && window.isSecureContext && navigator.credentials?.get);
      $('#login-passkey-btn')?.classList.toggle('hidden', !canPasskey);
      $('#login-mfa-form')?.classList.toggle('hidden', !res.totpEnabled);
      if (res.passkeyEnabled && !window.isSecureContext && !canPush) {
        $('#login-mfa-error').textContent = '当前为非 HTTPS 页面，浏览器已禁用 Passkey 指纹确认；请使用 6 位动态验证码或切换至 HTTPS/localhost。';
      }
      if (res.totpEnabled) setTimeout(() => $('#login-mfa-code')?.focus(), 40);
      return;
    }
    e.target.reset();
    const session = await api('/api/session');
    applyAppBuildMeta(session);
    if (session?.vaultSealed) showVaultLock();
    else await showApp();
  } catch (err) {
    $('#login-error').textContent = err.message === '操作失败，请稍后重试。' ? '登录失败，请检查管理员密码。' : err.message;
  } finally { b.disabled = false; }
});

let loginPushPollAbort = null;
function stopLoginPushPoll() {
  if (loginPushPollAbort) { loginPushPollAbort.aborted = true; loginPushPollAbort = null; }
}

$('#login-mfa-back')?.addEventListener('click', () => {
  stopLoginPushPoll();
  pendingLoginMfaToken = '';
  $('#login-mfa-box')?.classList.add('hidden');
  $('#login-form').classList.remove('hidden');
  $('#login-mfa-error').textContent = '';
  syncLoginOidcButton();
});

$('#login-push-btn')?.addEventListener('click', async e => {
  const b = e.currentTarget;
  const stEl = $('#login-push-status');
  $('#login-mfa-error').textContent = '';
  stopLoginPushPoll();
  b.disabled = true;
  try {
    const start = await api('/api/push-approve/login/start', { method: 'POST', body: { mfaToken: pendingLoginMfaToken } });
    const chNames = (start.sentChannels || []).map(c => c === 'telegram' ? 'Telegram' : 'Gotify').join(' / ');
    if (stEl) {
      stEl.textContent = `已发送至 ${chNames}，请在手机或 Gotify 弹窗中点击批准（剩余 ${start.expiresInSeconds}s）…`;
      stEl.classList.remove('hidden');
    }
    const token = { aborted: false };
    loginPushPollAbort = token;
    while (!token.aborted) {
      await new Promise(r => setTimeout(r, 1200));
      if (token.aborted) return;
      const st = await api(`/api/push-approve/login/${encodeURIComponent(start.ticketId)}/status?mfaToken=${encodeURIComponent(pendingLoginMfaToken)}`);
      if (st.status === 'approved') {
        await api('/api/push-approve/login/complete', {
          method: 'POST',
          body: { mfaToken: pendingLoginMfaToken, ticketId: start.ticketId, trustDevice: !!$('#login-trust-device')?.checked }
        });
        stopLoginPushPoll();
        pendingLoginMfaToken = '';
        const session = await api('/api/session');
        applyAppBuildMeta(session);
        if (session?.vaultSealed) showVaultLock();
        else await showApp();
        return;
      }
      if (st.status === 'rejected') {
        $('#login-mfa-error').textContent = '本次登录审批已被拒绝。';
        break;
      }
      if (st.status === 'expired' || st.remainingSeconds <= 0) {
        $('#login-mfa-error').textContent = '推送审批已超时，请重新点击发起或改用 6 位动态码。';
        break;
      }
      if (stEl) stEl.textContent = `已发送至 ${chNames}，等待您点击批准（剩余 ${st.remainingSeconds}s）…`;
    }
  } catch (err) {
    $('#login-mfa-error').textContent = err.message;
  } finally {
    if (stEl && $('#login-mfa-error').textContent) stEl.classList.add('hidden');
    b.disabled = false;
  }
});

$('#login-mfa-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  $('#login-mfa-error').textContent = '';
  try {
    await api('/api/login/mfa', {
      method: 'POST',
      body: { mfaToken: pendingLoginMfaToken, code: $('#login-mfa-code')?.value || '', trustDevice: !!$('#login-trust-device')?.checked }
    });
    stopLoginPushPoll();
    pendingLoginMfaToken = '';
    const session = await api('/api/session');
    applyAppBuildMeta(session);
    if (session?.vaultSealed) showVaultLock();
    else await showApp();
  } catch (err) {
    $('#login-mfa-error').textContent = err.message;
  } finally { if (b) b.disabled = false; }
});

$('#login-passkey-btn')?.addEventListener('click', async e => {
  const b = e.currentTarget;
  b.disabled = true;
  $('#login-mfa-error').textContent = '';
  try {
    const opts = await api('/api/mfa/webauthn/login/options', { method: 'POST', body: { mfaToken: pendingLoginMfaToken } });
    const cred = await performWebAuthnGet(opts);
    await api('/api/mfa/webauthn/login/verify', { method: 'POST', body: { ...cred, mfaToken: pendingLoginMfaToken, trustDevice: !!$('#login-trust-device')?.checked } });
    stopLoginPushPoll();
    pendingLoginMfaToken = '';
    const session = await api('/api/session');
    applyAppBuildMeta(session);
    if (session?.vaultSealed) showVaultLock();
    else await showApp();
  } catch (err) {
    $('#login-mfa-error').textContent = err.message || 'Passkey 验证已取消或失败';
  } finally { b.disabled = false; }
});

$('#setup-form').addEventListener('submit', async e => {
  e.preventDefault();
  $('#setup-error').textContent = '';
  const f = e.target;
  const newPassword = f.elements.namedItem('newPassword').value;
  const confirmPassword = f.elements.namedItem('confirmPassword').value;
  if (newPassword !== confirmPassword) {
    $('#setup-error').textContent = '两次输入的密码不一致。';
    return;
  }
  const b = e.submitter;
  b.disabled = true;
  try {
    await api('/api/setup', { method: 'POST', body: { newPassword, confirmPassword } });
    f.reset();
    await showApp();
    toast('管理员密码已设置');
  } catch (err) {
    $('#setup-error').textContent = err.message;
  } finally { b.disabled = false; }
});

$('#logout').onclick = async () => {
  try { await api('/api/logout', { method: 'POST' }); } catch {}
  showLogin();
};

const VIEW_PATHS = {
  servers: '/',
  workspace: '/workspace',
  keys: '/keys',
  batch: '/batch',
  files: '/files',
  connect: '/connect',
  audit: '/audit',
  security: '/settings'
};

function viewFromPath(pathname) {
  const p = (pathname || '/').replace(/\/+$/, '') || '/';
  if (p === '/' || p === '/servers') return 'servers';
  if (p === '/workspace') return 'workspace';
  if (p === '/keys') return 'keys';
  if (p === '/batch') return 'batch';
  if (p === '/files') return 'files';
  if (p === '/connect') return 'connect';
  if (p === '/audit') return 'audit';
  if (p === '/settings' || p === '/security') return 'security';
  return 'servers';
}

async function activateView(view, { push = true, replace = false, load = true } = {}) {
  const targetView = VIEW_PATHS[view] ? view : 'servers';
  const b = $(`.nav-item[data-view="${targetView}"]`);
  if (!b) return;
  currentView = targetView;
  $$('.nav-item').forEach(x => {
    x.classList.toggle('active', x === b);
    if (x === b) x.setAttribute('aria-current', 'page');
    else x.removeAttribute('aria-current');
  });
  $$('.page').forEach(x => x.classList.add('hidden'));
  $('#view-' + targetView).classList.remove('hidden');
  $('#page-title').textContent = b.textContent.trim().replace(/\d+$/, '').trim();

  const inWs = targetView === 'workspace';
  $('#app').classList.toggle('in-workspace', inWs);
  $('#app').classList.toggle('nav-collapsed', inWs && !!window.SPWorkspace?.isNavCollapsed?.());
  $('#app').classList.toggle('ws-immersive-dark', inWs && !!window.SPWorkspace?.isDarkMode?.());

  const targetPath = VIEW_PATHS[targetView];
  if (push && location.pathname !== targetPath) history.pushState({ view: targetView }, '', targetPath);
  else if (replace && location.pathname !== targetPath) history.replaceState({ view: targetView }, '', targetPath);

  if (!load) return;
  if (inWs) {
    if (appStartup) await appStartup;
    if (currentView !== targetView || $('#app').classList.contains('hidden')) return;
    $('#ws-direct-btn')?.classList.toggle('hidden', !allowDirectConnect);
    await window.SPWorkspace?.onEnter?.();
  }
  await loadViewData(targetView);
}

async function loadViewData(targetView, { initial = false, settings = null } = {}) {
  if (targetView === 'servers' && !initial) collectMissingSnapshots();
  if (targetView === 'keys' && !initial) await loadSharedKeys();
  if (targetView === 'files') await loadFiles();
  if (targetView === 'audit') await loadAudit(1);
  if (targetView === 'batch') { if (!initial) await loadSnippets(); renderBatchTargets(); }
  if (targetView === 'connect') {
    await Promise.all(initial ? [loadMcpClients()] : [loadTokens(), loadMcpClients()]);
    renderMcpSnippets();
    renderMcpTools();
  }
  if (targetView === 'security') {
    activateSettingsTab(resolveInitialSettingsTab(), { updateHash: false });
    await loadSettings(settings);
  }
}

function navigateTo(view) {
  activateView(view, { push: true });
}

const mobileNavMedia = matchMedia('(max-width: 820px)');
const navToggle = $('#mobile-nav-toggle');
const mainContent = $('#main-content');

function setNavigationOpen(open, focus = true) {
  const showing = open && mobileNavMedia.matches;
  const app = $('#app');
  const wasOpen = app.classList.contains('nav-open');
  app.classList.toggle('nav-open', showing);
  navToggle.setAttribute('aria-expanded', String(showing));
  mainContent.inert = showing;
  if (showing && focus) $('.nav-item.active')?.focus();
  else if (!showing && wasOpen && focus && mobileNavMedia.matches) navToggle.focus();
}

navToggle.onclick = () => setNavigationOpen(true);
$('#nav-scrim').onclick = () => setNavigationOpen(false);
mobileNavMedia.addEventListener('change', () => setNavigationOpen(false, false));
document.addEventListener('keydown', e => {
  if (!$('#app').classList.contains('nav-open')) return;
  if (e.key === 'Escape') { e.preventDefault(); setNavigationOpen(false); }
  if (e.key === 'Tab') {
    const buttons = $$('.sidebar button');
    const first = buttons[0], last = buttons.at(-1);
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
});
$$('.nav-item').forEach(b => b.onclick = () => {
  const fromDrawer = $('#app').classList.contains('nav-open');
  setNavigationOpen(false, false);
  activateView(b.dataset.view, { push: true });
  if (fromDrawer) mainContent.focus();
});

window.addEventListener('popstate', () => {
  if (!$('#app').classList.contains('hidden'))
    activateView(viewFromPath(location.pathname), { push: false });
});

$$('[data-close]').forEach(b => b.onclick = () => {
  const dlg = $('#' + b.dataset.close);
  if (b.dataset.close === 'operation-dialog') { closeTerminal(); stopJobPoll(); }
  dlg.close();
});
$('#operation-dialog').addEventListener('close', () => { closeTerminal(); stopJobPoll(); });

// --- Metrics & Servers ---
function barClass(pct) {
  if (pct == null) return '';
  if (pct >= 90) return 'danger';
  if (pct >= 75) return 'warn';
  return '';
}

function updateHeaderClusterStatus(snaps, onlineCount, alertsCount) {
  const btn = $('#header-cluster-status');
  if (!btn) return;
  const txt = btn.querySelector('span');
  const enabledServers = servers.filter(s => !s.disabled);
  if (!servers.length) {
    btn.className = 'status';
    txt.textContent = '服务运行中';
    return;
  }
  if (!enabledServers.length) {
    btn.className = 'status';
    txt.textContent = `${servers.length} 台均已禁用`;
    return;
  }
  if (!snaps.length) {
    btn.className = 'status';
    txt.textContent = `${enabledServers.length} 台待采探针`;
    return;
  }
  if (alertsCount > 0) {
    btn.className = onlineCount === 0 ? 'status danger' : 'status warn';
    txt.textContent = `${onlineCount}/${enabledServers.length} 在线 · ${alertsCount} 预警`;
  } else {
    btn.className = 'status';
    txt.textContent = `${onlineCount}/${enabledServers.length} 在线`;
  }
}

function updateMetrics() {
  $('#nav-count').textContent = servers.length;

  const enabledServers = servers.filter(s => !s.disabled);
  const disabledCount = servers.length - enabledServers.length;
  const snaps = enabledServers.map(s => snapshots.get(s.id)).filter(Boolean);
  const expiringAlerts = enabledServers.filter(s => { const e = getExpiryInfo(s.expiresAt); return e && e.days <= 7; }).length;
  const disabledSub = disabledCount > 0 ? ` · 已禁用 ${disabledCount} 台` : '';
  if (snaps.length === 0) {
    $('#metric-online').textContent = enabledServers.length === 0 && servers.length > 0 ? '0 / 0' : '—';
    $('#metric-online').className = '';
    $('#metric-online-sub').innerHTML = enabledServers.length === 0 && servers.length > 0
      ? `共 <span id="metric-total">${servers.length}</span> 台 · 全部已禁用`
      : `共 <span id="metric-total">${servers.length}</span> 台${disabledSub} · 点击刷新采集`;
    $('#metric-capacity').textContent = '—';
    $('#metric-capacity-sub').textContent = '采集后统计总核数与总内存';
    $('#metric-net').textContent = '—';
    $('#metric-alerts').textContent = String(expiringAlerts);
    $('#metric-alerts').className = expiringAlerts > 0 ? 'danger' : 'ok';
    updateHeaderClusterStatus([], 0, expiringAlerts);
  } else {
    const onlineSnaps = snaps.filter(x => x.online);
    const online = onlineSnaps.length;
    $('#metric-online').textContent = `${online} / ${enabledServers.length}`;
    $('#metric-online').className = online === enabledServers.length ? 'ok' : (online === 0 ? 'danger' : 'warn');
    $('#metric-online-sub').innerHTML = `共 <span id="metric-total">${servers.length}</span> 台${disabledSub} · 已采集 ${snaps.length} 台`;

    const totalCores = onlineSnaps.reduce((a, x) => a + (x.cpuCores || 0), 0);
    const totalMemMb = onlineSnaps.reduce((a, x) => a + (x.memTotalMb || 0), 0);
    const totalDiskMb = onlineSnaps.reduce((a, x) => a + (x.diskTotalMb || (x.diskTotalGb ? x.diskTotalGb * 1024 : 0)), 0);
    $('#metric-capacity').textContent = `${totalCores}核 · ${fmtMemMb(totalMemMb)}`;
    $('#metric-capacity-sub').textContent = `根分区合计 ${fmtDiskSize(totalDiskMb, null)}`;

    const rxRate = onlineSnaps.reduce((a, x) => a + (x.netRxBytesPerSec || 0), 0);
    const txRate = onlineSnaps.reduce((a, x) => a + (x.netTxBytesPerSec || 0), 0);
    $('#metric-net').innerHTML = `<span class="down">↓ ${fmtRate(rxRate)}</span><span class="up">↑ ${fmtRate(txRate)}</span>`;

    const resAlerts = snaps.filter(x => !x.online || (x.memPercent ?? 0) >= 85 || (x.diskPercent ?? 0) >= 85).length;
    const alerts = resAlerts + expiringAlerts;
    $('#metric-alerts').textContent = String(alerts);
    $('#metric-alerts').className = alerts > 0 ? 'danger' : 'ok';
    updateHeaderClusterStatus(snaps, online, alerts);
  }

  const activeTokens = tokens.filter(t => !t.revoked && (!t.expiresAt || new Date(t.expiresAt) > new Date())).length;
  $('#metric-tokens').textContent = activeTokens;
}

async function loadServers() {
  try {
    servers = await api('/api/servers');
    scheduleServerRender();
  } catch (e) { toast(e.message); }
}

async function loadCachedSnapshots() {
  try {
    const list = await api('/api/servers/snapshots');
    snapshots.clear();
    list.forEach(s => snapshots.set(s.serverId, s));
    scheduleServerRender();
  } catch {}
}

function fmtMemMb(mb) {
  if (mb == null) return '—';
  if (mb < 1024) return `${mb}M`;
  const gb = mb / 1024;
  return `${(gb >= 100 ? Math.round(gb) : gb.toFixed(1).replace(/\.0$/, ''))}G`;
}

function fmtDiskSize(mb, gbFallback) {
  if (mb != null) {
    if (mb >= 1048576) return `${(mb / 1048576).toFixed(1).replace(/\.0$/, '')}T`;
    return fmtMemMb(mb);
  }
  return gbFallback != null ? `${gbFallback}G` : '—';
}

function renderResBars(snap, serverId, isDisabled = false) {
  if (isDisabled) return '<span class="badge" style="color:var(--muted)">已禁用 · 不扫描 · MCP 已隐藏</span>';
  const isCollecting = collectingSnapshots.has(serverId);
  if (!snap) {
    return isCollecting
      ? '<span class="badge blue">采集中…</span>'
      : '<span class="server-sub">未采集</span>';
  }
  if (!snap.online) {
    return isCollecting
      ? '<span class="badge blue">采集中…</span>'
      : `<div style="display:flex;flex-direction:column;gap:4px"><span class="badge danger" style="align-self:flex-start">离线</span>${snap.error ? `<span class="server-sub" style="color:var(--danger);word-break:break-word">${escapeHtml(snap.error)}</span>` : ''}</div>`;
  }
  const row = (label, pct, spec) => {
    const v = pct == null ? '—' : `${Math.round(pct)}%`;
    const w = pct == null ? 0 : Math.min(100, Math.max(0, pct));
    return `<div class="res-row"><span>${label}</span><div class="res-track"><div class="res-fill ${barClass(pct)}" style="width:${w}%"></div></div><span class="res-val">${v}</span><span class="res-spec">${escapeHtml(spec)}</span></div>`;
  };
  const cpuSpec = snap.cpuCores != null ? `${snap.cpuCores}核` : '—';
  const memSpec = snap.memTotalMb ? `${fmtMemMb(snap.memUsedMb)} / ${fmtMemMb(snap.memTotalMb)}` : '—';
  const swapSpec = snap.swapTotalMb == null
    ? '—'
    : (snap.swapTotalMb === 0 ? '未启用' : `${fmtMemMb(snap.swapUsedMb)} / ${fmtMemMb(snap.swapTotalMb)}`);
  const swapPct = snap.swapTotalMb === 0 ? 0 : snap.swapPercent;
  const diskSpec = (snap.diskTotalMb || snap.diskTotalGb)
    ? `${fmtDiskSize(snap.diskUsedMb, snap.diskUsedGb)} / ${fmtDiskSize(snap.diskTotalMb, snap.diskTotalGb)}`
    : '—';
  const extraMounts = (snap.disks || []).filter(d => d.mountPoint !== '/');
  const mountChipsHtml = extraMounts.length
    ? `<div class="mount-chips">${extraMounts.map(d => `<span class="mount-chip" title="${escapeHtml(d.filesystem)} · 可用 ${fmtDiskSize(d.availMb, null)}">${escapeHtml(d.mountPoint)}: ${Math.round(d.percent)}% (${fmtDiskSize(d.usedMb, null)}/${fmtDiskSize(d.totalMb, null)})</span>`).join('')}</div>`
    : '';
  const tip = `负载: ${snap.loadAverage || '—'} · 运行: ${snap.uptime || '—'} · 采集于 ${fmtDate(snap.checkedAt)}`;
  return `<div class="res-bars${isCollecting ? ' refreshing' : ''}" title="${escapeHtml(tip)}">${row('CPU', snap.cpuPercent, cpuSpec)}${row('内存', snap.memPercent, memSpec)}${row('Swap', swapPct, swapSpec)}${row('磁盘', snap.diskPercent, diskSpec)}${mountChipsHtml}</div>`;
}

function renderNetStrip(s, snap) {
  if (!snap || !snap.online) return '';
  if (snap.netRxBytesPerSec == null && snap.netRxTotalBytes == null) return '';
  const rateHtml = snap.netRxBytesPerSec != null
    ? `<div class="probe-net-rate"><span class="down">↓ ${fmtRate(snap.netRxBytesPerSec)}</span><span class="up">↑ ${fmtRate(snap.netTxBytesPerSec)}</span></div>`
    : '<div class="probe-net-rate">实时网速 —</div>';
  const totalBytes = (snap.netRxTotalBytes || 0) + (snap.netTxTotalBytes || 0);
  const quotaText = s.trafficLimitGb ? ` · 限额 ${s.trafficLimitGb}G${s.trafficResetDay ? `(${s.trafficResetDay}日重置)` : ''}` : '';
  const totalHtml = snap.netRxTotalBytes != null
    ? `<div class="probe-net-total" title="自最近一次系统开机以来的网卡累计流量 (合计 ${fmtCompactBytes(totalBytes)})">开机累计 ↓${fmtCompactBytes(snap.netRxTotalBytes)} ↑${fmtCompactBytes(snap.netTxTotalBytes)}${escapeHtml(quotaText)}</div>`
    : (s.trafficLimitGb ? `<div class="probe-net-total">月限额 ${s.trafficLimitGb}G</div>` : '');
  return `<div class="probe-net">${rateHtml}${totalHtml}</div>`;
}

function renderAssetBadges(s) {
  const items = [];
  if (s.provider || s.region) {
    const label = [s.provider, s.region].filter(Boolean).join(' · ');
    items.push(`<span class="badge blue">${escapeHtml(label)}</span>`);
  }
  const exp = getExpiryInfo(s.expiresAt);
  if (exp) items.push(`<span class="badge ${exp.cls}" title="到期日: ${escapeHtml(s.expiresAt)}">${escapeHtml(exp.text)}</span>`);
  const cycle = fmtBillingCycle(s.billingCycle);
  if (s.renewalPrice || cycle) {
    const priceLabel = [s.renewalPrice, cycle].filter(Boolean).join(' · ');
    items.push(`<span class="badge">${escapeHtml(priceLabel)}</span>`);
  }
  return items.join('');
}

function stopProbeTimer() {
  if (probeTimer) { clearInterval(probeTimer); probeTimer = null; }
}

function applyProbeInterval() {
  stopProbeTimer();
  const sec = Number($('#probe-interval')?.value || 0);
  if (sec > 0) {
    probeTimer = setInterval(() => {
      if (document.visibilityState === 'visible' && currentView === 'servers' && servers.length && collectingSnapshots.size === 0) {
        const enabledIds = servers.filter(s => !s.disabled && !s.tierLocked && !s.isCanary).map(s => s.id);
        if (enabledIds.length) collectSnapshots(enabledIds, { silent: true, lite: true });
      }
    }, sec * 1000);
  }
}

function applyViewMode(mode) {
  serverViewMode = mode === 'table' ? 'table' : 'cards';

  $('#view-mode-cards')?.classList.toggle('active', serverViewMode === 'cards');
  $('#view-mode-table')?.classList.toggle('active', serverViewMode === 'table');
  $('#server-cards')?.classList.toggle('hidden', serverViewMode !== 'cards');
  $('#server-table-wrap')?.classList.toggle('hidden', serverViewMode !== 'table');
}

async function collectSnapshots(ids, { silent = false, lite = false } = {}) {
  const enabledSet = new Set(servers.filter(s => !s.disabled && !s.tierLocked && !s.isCanary).map(s => s.id));
  const queue = [...new Set(ids)].filter(id => id && enabledSet.has(id) && !collectingSnapshots.has(id));
  if (!queue.length) return;
  queue.forEach(id => collectingSnapshots.add(id));
  scheduleServerRender();
  let done = 0;
  const worker = async () => {
    while (queue.length) {
      const id = queue.shift();
      try {
        const s = await api(`/api/servers/${id}/snapshot${lite ? '?lite=true' : ''}`, { method: 'POST' });
        snapshots.set(s.serverId, s);
        done++;
      } catch {
      } finally {
        collectingSnapshots.delete(id);
        scheduleServerRender();
        if (selected?.id === id && !$('#tab-snapshot').classList.contains('hidden')) renderSnapshotTab();
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(4, Math.max(1, queue.length)) }, worker));
  if (!silent) toast(`已刷新 ${done} 台主机状态`);
}

function collectMissingSnapshots() {
  const missing = servers.filter(s => !s.disabled && !s.tierLocked && !s.isCanary && !snapshots.has(s.id)).map(s => s.id);
  if (missing.length) collectSnapshots(missing, { silent: true });
}

function isServerAlert(s, snap) {
  if (s.disabled) return false;
  const exp = getExpiryInfo(s.expiresAt);
  if (exp && exp.days <= 7) return true;
  if (!snap) return false;
  return !snap.online || (snap.memPercent ?? 0) >= 85 || (snap.diskPercent ?? 0) >= 85 || (snap.failedServices || 0) > 0;
}

function renderServerFilters() {
  let onlineCnt = 0, offlineCnt = 0, alertCnt = 0, disabledCnt = 0;
  const tagMap = new Map();
  for (const s of servers) {
    if (s.disabled) {
      disabledCnt++;
    } else {
      const snap = snapshots.get(s.id);
      if (snap?.online) onlineCnt++;
      else if (snap && !snap.online) offlineCnt++;
      if (isServerAlert(s, snap)) alertCnt++;
    }
    for (const raw of (s.tags || '').split(',')) {
      const t = raw.trim();
      if (t) tagMap.set(t, (tagMap.get(t) || 0) + 1);
    }
  }
  $('#cnt-status-all').textContent = servers.length;
  $('#cnt-status-online').textContent = onlineCnt;
  $('#cnt-status-offline').textContent = offlineCnt;
  $('#cnt-status-alert').textContent = alertCnt;
  const disCntEl = $('#cnt-status-disabled');
  if (disCntEl) disCntEl.textContent = disabledCnt;
  $$('[data-srv-status]').forEach(b => b.classList.toggle('active', b.dataset.srvStatus === serverStatusFilter));

  const tags = [...tagMap.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (serverTagFilter && !tagMap.has(serverTagFilter)) serverTagFilter = '';
  $('#server-tag-sep').classList.toggle('hidden', tags.length === 0);
  $('#server-tag-pills').classList.toggle('hidden', tags.length === 0);
  $('#server-tag-pills').innerHTML = tags.map(([tag, cnt]) =>
    `<button type="button" class="filter-pill${serverTagFilter === tag ? ' active' : ''}" data-srv-tag="${escapeHtml(tag)}"># ${escapeHtml(tag)} <b>${cnt}</b></button>`
  ).join('');
}

let serverRenderFrame = 0;
function scheduleServerRender() {
  if (serverRenderFrame) return;
  serverRenderFrame = requestAnimationFrame(() => {
    serverRenderFrame = 0;
    renderServers();
    updateMetrics();
  });
}

function renderServers() {
  hideRowActionMenu();
  const q = $('#search').value.trim().toLowerCase();
  const byId = new Map(servers.map(s => [s.id, s.name]));
  const keyById = new Map(sharedKeys.map(k => [k.id, k.name]));
  renderServerFilters();

  const filtered = servers.filter(s => {
    const snap = snapshots.get(s.id);
    if (serverStatusFilter === 'online' && (s.disabled || !snap?.online)) return false;
    if (serverStatusFilter === 'offline' && (s.disabled || !(snap && !snap.online))) return false;
    if (serverStatusFilter === 'alert' && !isServerAlert(s, snap)) return false;
    if (serverStatusFilter === 'disabled' && !s.disabled) return false;
    if (serverTagFilter) {
      const tagList = (s.tags || '').split(',').map(x => x.trim().toLowerCase());
      if (!tagList.includes(serverTagFilter.toLowerCase())) return false;
    }
    if (!q) return true;
    return [s.name, s.host, s.tags, s.notes, s.provider, s.region].some(v => (v || '').toLowerCase().includes(q));
  });

  $('#empty-servers').classList.toggle('hidden', servers.length > 0);
  $('#server-filter-strip')?.classList.toggle('hidden', servers.length === 0);
  applyViewMode(serverViewMode);

  if (servers.length > 0 && filtered.length === 0) {
    $('#server-cards').innerHTML = '<div class="empty" style="grid-column:1/-1;padding:34px 20px"><strong>没有匹配当前筛选条件的主机</strong><p style="margin:6px 0 0">尝试清空搜索关键词，或切换回“全部”状态查看。</p></div>';
    $('#server-rows').innerHTML = '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:28px">没有匹配当前筛选条件的主机</td></tr>';
    return;
  }

  if (serverViewMode === 'cards') $('#server-cards').innerHTML = filtered.map(s => {
    const isDisabled = !!s.disabled;
    const isTierLocked = !!s.tierLocked;
    const isCanary = !!s.isCanary;
    const snap = (isDisabled || isTierLocked) ? null : snapshots.get(s.id);
    const isCollecting = !isDisabled && !isTierLocked && !isCanary && collectingSnapshots.has(s.id);
    const jumpName = s.jumpServerId ? byId.get(s.jumpServerId) : null;
    const sharedKeyName = s.sharedKeyId ? keyById.get(s.sharedKeyId) : null;
    const state = isDisabled ? 'disabled' : isTierLocked ? 'locked' : snap && !snap.online ? 'offline'
      : isServerAlert(s, snap) ? 'alert' : snap?.online ? 'online' : 'pending';
    const label = { disabled: '已停用', locked: '已锁定', offline: '离线', alert: '预警', online: '在线', pending: '未采集' }[state];
    const stateLabel = isCollecting && !snap?.online ? '采集中' : label;
    const osLine = snap?.online ? snap.osName : '';
    const uptime = snap?.online ? (snap.uptime || '').replace(/^up\s+/i, '') : '';

    const isAgent = s.transport === 'agent';
    const metaParts = [];
    const authLabel = isAgent
      ? 'Windows · Agent TLS'
      : (s.authType === 'sshCert'
        ? 'SSH CA 证书'
        : (sharedKeyName ? `密钥: ${sharedKeyName}` : (s.authType === 'password' ? '密码认证' : '独立私钥')));
    metaParts.push(authLabel);
    if (s.securityTier === 'production') metaParts.push('生产域');
    if (s.securityTier === 'core') metaParts.push('核心域 · 禁止 MCP');
    if (s.isCanary) metaParts.push('诱饵主机');
    if (jumpName) metaParts.push('跳板：' + jumpName);
    if (s.provider || s.region) metaParts.push([s.provider, s.region].filter(Boolean).join(' · '));
    const cycle = fmtBillingCycle(s.billingCycle);
    if (s.renewalPrice || cycle) metaParts.push([s.renewalPrice, cycle].filter(Boolean).join('/'));
    if (s.useServiceKey) metaParts.push('服务端密钥');
    if (s.proxy) metaParts.push('代理');
    const assetLineHtml = metaParts.map(x => `<span class="probe-asset-pill">${escapeHtml(x)}</span>`).join('');

    // Semantic badges: expiry alerts, service failures, and custom tags only
    const exp = getExpiryInfo(s.expiresAt);
    const expBadge = exp ? `<span class="badge ${exp.cls}" title="到期日: ${escapeHtml(s.expiresAt)}">${escapeHtml(exp.text)}</span>` : '';
    const tagsHtml = (s.tags || '').split(',').filter(Boolean).map(t => `<span class="probe-tag">${escapeHtml(t.trim())}</span>`).join('');
    const failMeta = snap?.online && snap.failedServices > 0
      ? `<button type="button" class="badge danger" data-action="failed-services" data-id="${s.id}" title="点击查看异常服务列表与日志">异常服务 ${snap.failedServices} ▾</button>`
      : '';
    const dockerMeta = snap?.online && snap.dockerTotal != null ? `<span>Docker ${snap.dockerRunning}/${snap.dockerTotal}</span>` : '';
    const rightAction = (isDisabled || isTierLocked || isCanary)
      ? ''
      : `<button type="button" class="link-button probe-refresh" data-action="snapshot" data-id="${s.id}" ${isCollecting ? 'disabled' : ''} aria-label="刷新主机状态" title="刷新主机状态">${lineIcon('refresh')}</button>`;
    const footActions = isDisabled
      ? `<button class="link-button pill-primary" data-action="enable" data-id="${s.id}" title="重新启用此服务器">启用</button>
         <button class="link-button" data-action="edit" data-id="${s.id}">编辑</button>
         <button class="link-button secondary-action" data-row-more="${s.id}" title="更多操作（测试 / 启用 / 删除）">···</button>`
      : (isTierLocked
        ? `<button class="link-button pill-primary" data-action="unlock-tier" data-id="${s.id}" title="临时解锁此安全域后查看与操作">解锁</button>
           <button class="link-button" data-action="toggle-disable" data-id="${s.id}" title="暂时禁用：从 MCP 隐藏并停止扫描">禁用</button>
           <button class="link-button secondary-action" data-row-more="${s.id}" title="更多操作（解锁 / 禁用 / 删除）">···</button>`
        : `<button class="link-button pill-primary" data-action="terminal" data-id="${s.id}" title="打开终端与文件工作台">${lineIcon('terminal')} 工作台</button>
           <button class="link-button" data-action="toggle-disable" data-id="${s.id}" title="暂时禁用：从 MCP 隐藏并停止扫描">禁用</button>
           ${allowDirectConnect && !isAgent ? `<button class="link-button secondary-action" data-action="direct" data-id="${s.id}" title="高风险：需经弹窗强确认后下发一次性直连凭证">直连</button>` : ''}
           <button class="link-button secondary-action" data-row-more="${s.id}" title="更多操作（工作台 / 测试 / 编辑 / 禁用 / 删除）">···</button>`);

    const net = renderNetStrip(s, snap);
    return `<article class="probe-card" data-host-state="${state}">
      <div class="probe-head">
        <h3 class="server-name">${escapeHtml(s.name)}</h3>
        <div class="probe-head-right">
          <span class="probe-status">${stateLabel}</span>
          ${snap?.online && snap.latencyMs != null ? '<span class="probe-latency" title="网络延迟">' + snap.latencyMs + ' ms</span>' : ''}
          ${rightAction}
        </div>
        <div class="probe-host mono">${isAgent ? 'agent://' + escapeHtml(s.host) + ':' + s.port : escapeHtml(s.username) + '@' + escapeHtml(s.host) + ':' + s.port}</div>
      </div>
      <div class="probe-metrics${net ? '' : ' no-network'}">${snap?.online ? renderResBars(snap, s.id) : `<span class="probe-unavailable${state === 'offline' ? ' probe-error' : ''}">${lineIcon(isTierLocked ? 'shield' : 'server')}${escapeHtml(
        state === 'locked' ? '解锁安全域后可采集'
          : isDisabled ? '不采集状态，不对 MCP 开放'
          : isCollecting ? '正在读取主机资源…'
          : state === 'offline' ? (snap?.error || '无法连接主机')
          : '刷新后查看主机资源'
      )}</span>`}</div>
      ${net}
      <div class="probe-details">
        ${(expBadge || failMeta || tagsHtml) ? '<div class="probe-badges">' + expBadge + failMeta + tagsHtml + '</div>' : ''}
        ${osLine ? '<div class="probe-os">' + escapeHtml(osLine) + '</div>' : ''}
        ${uptime ? '<div class="probe-uptime">运行 ' + escapeHtml(uptime) + '</div>' : ''}
        <div class="probe-asset-line">${assetLineHtml}</div>
        ${s.notes ? '<div class="probe-notes">' + escapeHtml(s.notes) + '</div>' : ''}
      </div>
      <div class="probe-foot">
        <div class="probe-meta-line">${dockerMeta}</div>
        <div class="row-actions">${footActions}</div>
      </div>
    </article>`;
  }).join('');

  if (serverViewMode === 'table') $('#server-rows').innerHTML = filtered.map(s => {
    const isAgent = s.transport === 'agent';
    const isDisabled = !!s.disabled;
    const isTierLocked = !!s.tierLocked;
    const snap = (isDisabled || isTierLocked) ? null : snapshots.get(s.id);
    const dotCls = isDisabled ? 'disabled' : (snap ? (snap.online ? 'online' : 'offline') : '');
    const jumpName = s.jumpServerId ? byId.get(s.jumpServerId) : null;
    const sharedKeyName = s.sharedKeyId ? keyById.get(s.sharedKeyId) : null;
    const latency = isDisabled
      ? '<span class="badge">已禁用</span>'
      : (isTierLocked
        ? '<span class="badge warn">🔒 已锁定</span>'
        : (snap?.online ? `<span class="badge blue" title="网络延迟 (TCP RTT)">${snap.latencyMs}ms</span>` : ''));
    const tierBadge = s.securityTier === 'production'
      ? `<span class="badge ${isTierLocked ? 'warn' : 'ok'}">${isTierLocked ? '生产域 🔒' : '生产域 🔓'}</span>`
      : (s.securityTier === 'core'
        ? `<span class="badge ${isTierLocked ? 'danger' : 'warn'}">${isTierLocked ? '核心域 🔒禁MCP' : '核心域 🔓禁MCP'}</span>`
        : '');
    const canaryBadge = s.isCanary ? '<span class="badge warn">🪤 诱饵</span>' : '';
    const tableFail = !isDisabled && !isTierLocked && snap?.online && snap.failedServices > 0
      ? `<button type="button" class="badge danger" data-action="failed-services" data-id="${s.id}" title="点击查看异常服务列表与日志">异常服务 ${snap.failedServices} ▾</button>`
      : '';
    const netText = snap?.online && snap.netRxBytesPerSec != null
      ? `<div class="server-sub mono">↓${fmtRate(snap.netRxBytesPerSec)} · ↑${fmtRate(snap.netTxBytesPerSec)}</div>`
      : '';
    const rowActions = isDisabled
      ? `<button class="link-button pill-primary" data-action="enable" data-id="${s.id}" title="重新启用此服务器">启用</button>
         <button class="link-button" data-action="edit" data-id="${s.id}">编辑</button>
         <button class="link-button secondary-action" data-row-more="${s.id}" title="更多操作">···</button>`
      : (isTierLocked
        ? `<button class="link-button pill-primary" data-action="unlock-tier" data-id="${s.id}" title="临时解锁此安全域后查看与操作">解锁</button>
           <button class="link-button" data-action="toggle-disable" data-id="${s.id}" title="暂时禁用：从 MCP 隐藏并停止扫描">禁用</button>
           <button class="link-button secondary-action" data-row-more="${s.id}" title="更多操作">···</button>`
        : `<button class="link-button pill-primary" data-action="terminal" data-id="${s.id}" title="打开终端与文件工作台">工作台</button>
           <button class="link-button" data-action="toggle-disable" data-id="${s.id}" title="暂时禁用：从 MCP 隐藏并停止扫描">禁用</button>
           ${allowDirectConnect && !isAgent ? `<button class="link-button secondary-action" data-action="direct" data-id="${s.id}" title="高风险：需经弹窗强确认后下发一次性直连凭证">直连</button>` : ''}
           <button class="link-button secondary-action" data-row-more="${s.id}" title="更多操作">···</button>`);
    return `<tr class="${isDisabled ? 'row-disabled' : ''}">
      <td>
        <div class="server-cell">
          <div class="server-icon">${lineIcon('server')}<span class="status-dot ${dotCls}"></span></div>
          <div>
            <div class="server-name">${escapeHtml(s.name)}${jumpName ? `<span class="badge blue">跳板: ${escapeHtml(jumpName)}</span>` : ''}</div>
            <div class="server-sub">${escapeHtml(s.notes || (snap?.osName || (isDisabled ? '已禁用' : (isTierLocked ? '安全域已锁定' : (isAgent ? 'Windows Agent 主机' : 'SSH 主机')))))}</div>
          </div>
        </div>
      </td>
      <td>
        <div class="mono" style="font-size:12.5px">${isAgent ? 'agent://' + escapeHtml(s.host) + ':' + s.port : escapeHtml(s.username) + '@' + escapeHtml(s.host) + ':' + s.port}</div>
        <div class="server-sub">
          ${isAgent
            ? '<span class="badge blue">Windows · Agent TLS</span>'
            : (s.authType === 'sshCert'
              ? '<span class="badge ok">🎫 SSH CA 短期证书</span>'
              : (sharedKeyName ? `<span class="badge blue">密钥: ${escapeHtml(sharedKeyName)}</span>` : `<span class="badge key">${s.authType === 'password' ? '密码' : '独立私钥'}</span>`))}
          ${tierBadge}
          ${canaryBadge}
          ${s.useServiceKey ? '<span class="badge">服务端密钥</span>' : ''}
          ${s.proxy ? '<span class="badge">代理</span>' : ''}
          ${latency}
          ${tableFail}
          ${renderAssetBadges(s)}
        </div>
      </td>
      <td>${renderResBars(snap, s.id, isDisabled)}</td>
      <td>${(s.tags || '').split(',').filter(Boolean).map(t => `<span class="badge">${escapeHtml(t.trim())}</span>`).join('') || '<span class="server-sub">—</span>'}${netText}</td>
      <td>
        <div class="row-actions">${rowActions}</div>
      </td>
    </tr>`;
  }).join('');
}

$('#server-status-pills').onclick = e => {
  const b = e.target.closest('[data-srv-status]');
  if (!b) return;
  serverStatusFilter = b.dataset.srvStatus;
  renderServers();
};
$('#server-tag-pills').onclick = e => {
  const b = e.target.closest('[data-srv-tag]');
  if (!b) return;
  const tag = b.dataset.srvTag;
  serverTagFilter = serverTagFilter === tag ? '' : tag;
  renderServers();
};

$('#search').oninput = scheduleServerRender;
for (const mode of ['cards', 'table']) {
  $('#view-mode-' + mode).onclick = () => {
    applyViewMode(mode);
    try { localStorage.setItem('sp_view_mode', mode); } catch {}
    renderServers();
  };
}
$('#probe-interval').onchange = applyProbeInterval;
$('#refresh-servers').onclick = async () => {
  await Promise.all([loadServers(), loadCachedSnapshots()]);
  collectMissingSnapshots();
};
$('#refresh-all-snapshots').onclick = async e => {
  const targetIds = servers.filter(s => !s.disabled).map(s => s.id);
  if (!targetIds.length) return toast('暂无已启用的可采集服务器');
  const b = e.target;
  b.disabled = true;
  toast('正在并发采集已启用主机状态…');
  try {
    await collectSnapshots(targetIds);
  } finally { b.disabled = false; }
};

// --- Add / Edit Server Modal & Standalone SSH Key Management ---
function authFields() {
  const f = $('#server-form').elements;
  const transport = f.namedItem('transport')?.value || 'ssh';
  const isAgent = transport === 'agent';
  const auth = f.namedItem('authType').value;
  const isKey = !isAgent && auth === 'privateKey';
  const isPass = !isAgent && auth === 'password';
  const isCert = !isAgent && auth === 'sshCert';

  $('#ssh-username-wrap')?.classList.toggle('hidden', isAgent);
  $('#ssh-auth-wrap')?.classList.toggle('hidden', isAgent);
  $('#ssh-extra-checks')?.classList.toggle('hidden', isAgent);
  $('#agent-token-fields')?.classList.toggle('hidden', !isAgent);
  $('#key-fields').classList.toggle('hidden', !isKey);
  $('#password-fields').classList.toggle('hidden', !isPass);
  $('#sshca-fields')?.classList.toggle('hidden', !isCert);
  const usingShared = isKey && !!$('#shared-key-select').value;
  $('#manual-key-fields').classList.toggle('hidden', usingShared);

  const userInput = f.namedItem('username');
  if (userInput) userInput.required = !isAgent;
  if ($('#port-label-text')) $('#port-label-text').textContent = isAgent ? 'Agent TLS 端口' : 'SSH 端口';
  if ($('#fp-label-text')) $('#fp-label-text').textContent = isAgent ? 'Agent TLS 证书 SHA256 指纹' : 'SSH 主机 SHA256 指纹';
  if ($('#fp-hint-text')) $('#fp-hint-text').textContent = isAgent
    ? '点击下方获取候选 TLS 指纹，并与 Windows 上 ServerPilot.Agent --info 输出核对。'
    : '点击下方获取候选指纹，通过可信渠道核对无误后填入。';
  const allowedEl = f.namedItem('allowedRemotePaths');
  if (allowedEl) allowedEl.placeholder = isAgent ? 'C:\\App\nD:\\Logs' : '/var/www\n/home/deploy';
}
$('#server-form').elements.namedItem('transport')?.addEventListener('change', () => {
  const f = $('#server-form').elements;
  const isNew = !f.namedItem('id').value;
  if (isNew) {
    const isAgent = f.namedItem('transport').value === 'agent';
    const curPort = Number(f.namedItem('port').value);
    if (isAgent && curPort === 22) f.namedItem('port').value = 9527;
    else if (!isAgent && curPort === 9527) f.namedItem('port').value = 22;
  }
  authFields();
});
$('#server-form').elements.namedItem('authType').onchange = authFields;
$('#shared-key-select').onchange = authFields;
$('#goto-keys-page').onclick = () => {
  $('#server-dialog').close();
  navigateTo('keys');
};

async function loadSharedKeys(selectedId = null) {
  try {
    const [keysRes, histRes, backupRes] = await Promise.all([
      api('/api/keys'),
      api('/api/keys/history').catch(() => []),
      api('/api/keys/backup-status').catch(() => null)
    ]);
    sharedKeys = keysRes || [];
    sharedKeyHistory = histRes || [];
    const activeSet = new Set(sharedKeys.map(k => k.id));
    for (const id of [...selectedKeyIds]) {
      if (!activeSet.has(id)) selectedKeyIds.delete(id);
    }

    $('#nav-keys-count').textContent = sharedKeys.length;
    $('#metric-keys-total').textContent = sharedKeys.length;
    const boundCount = sharedKeys.reduce((acc, k) => acc + (k.serverNames?.length || 0), 0);
    $('#metric-keys-bound').textContent = boundCount;
    if (backupRes) {
      $('#metric-keys-backup').textContent = `${backupRes.autoBackupCount} 份`;
      $('#metric-keys-backup-sub').textContent = backupRes.latestBackupAt
        ? `最近加密备份：${fmtDate(backupRes.latestBackupAt)}（${backupRes.directoryHint}）`
        : `变更即自动写入 ${backupRes.directoryHint} 加密快照`;
    }

    const select = $('#shared-key-select');
    const prevVal = selectedId !== null ? selectedId : select.value;
    select.innerHTML = '<option value="">不使用密钥库（手动填写本机专用私钥）</option>' +
      sharedKeys.map(k => `<option value="${escapeHtml(k.id)}">${escapeHtml(k.name)} [${escapeHtml(k.algorithm || 'KEY')}]</option>`).join('');
    select.value = prevVal || '';
    authFields();
    renderSharedKeys();
    renderSharedKeyHistory();
    if (servers.length) scheduleServerRender();
  } catch (err) { toast(err.message); }
}

function updateKeySelectionHint(filteredKeys) {
  const hint = $('#key-selected-hint');
  if (hint) {
    hint.textContent = `已选 ${selectedKeyIds.size} 把`;
    hint.classList.toggle('hidden', selectedKeyIds.size === 0);
  }
  const allChk = $('#key-check-all');
  if (allChk) {
    const list = filteredKeys || sharedKeys;
    allChk.checked = list.length > 0 && list.every(k => selectedKeyIds.has(k.id));
    allChk.indeterminate = !allChk.checked && list.some(k => selectedKeyIds.has(k.id));
  }
}

function getFilteredSharedKeys() {
  const q = ($('#key-search')?.value || '').trim().toLowerCase();
  return sharedKeys.filter(k => [k.name, k.algorithm, k.fingerprint, k.notes, ...(k.serverNames || [])].some(v => (v || '').toLowerCase().includes(q)));
}

function renderSharedKeys() {
  const filtered = getFilteredSharedKeys();
  $('#empty-keys').classList.toggle('hidden', sharedKeys.length > 0);
  $('#key-rows').innerHTML = filtered.map(k => {
    const names = k.serverNames || [];
    const boundHtml = names.length
      ? names.slice(0, 3).map(n => `<span class="badge blue">${escapeHtml(n)}</span>`).join('') + (names.length > 3 ? `<span class="badge">+${names.length - 3}</span>` : '')
      : '<span class="server-sub">暂未绑定</span>';
    return `<tr>
      <td style="width:36px"><input type="checkbox" data-key-chk="${k.id}" ${selectedKeyIds.has(k.id) ? 'checked' : ''} aria-label="选择密钥"></td>
      <td>
        <div class="server-name">${escapeHtml(k.name)}${k.hasPassphrase ? '<span class="badge warn">带口令</span>' : ''}</div>
        <div class="server-sub">${escapeHtml(k.notes || '无备注')}</div>
      </td>
      <td>
        <div><span class="badge blue">${escapeHtml(k.algorithm || 'SSH')}</span></div>
        <div class="mono server-sub" title="${escapeHtml(k.fingerprint)}">${escapeHtml(k.fingerprint || '—')}</div>
      </td>
      <td>${boundHtml}</td>
      <td style="font-size:12px;white-space:nowrap">${fmtDate(k.updatedAt || k.createdAt)}</td>
      <td>
        <div class="row-actions">
          <button type="button" class="link-button pill-primary" data-key-copy="${k.id}">复制公钥</button>
          <button type="button" class="link-button" data-key-dl="${k.id}">下载</button>
          <button type="button" class="link-button" data-key-deploy="${k.id}">下发公钥</button>
          <button type="button" class="link-button secondary-action" data-key-edit="${k.id}">编辑 / 轮换</button>
          <button type="button" class="link-button danger" data-key-del="${k.id}">删除</button>
        </div>
      </td>
    </tr>`;
  }).join('');
  updateKeySelectionHint(filtered);
}

function renderSharedKeyHistory() {
  const cnt = $('#key-history-count');
  if (cnt) cnt.textContent = `${sharedKeyHistory.length} 条历史`;
  $('#empty-key-history')?.classList.toggle('hidden', sharedKeyHistory.length > 0);
  const reasonMap = {
    rotated: { text: '轮换归档', cls: 'blue' },
    deleted: { text: '删除归档', cls: 'warn' },
    replaced_by_import: { text: '导入覆盖归档', cls: 'blue' }
  };
  $('#key-history-rows').innerHTML = sharedKeyHistory.map(h => {
    const r = reasonMap[h.reason] || { text: h.reason || '历史归档', cls: '' };
    return `<tr>
      <td>
        <div class="server-name">${escapeHtml(h.name)}${h.hasPassphrase ? '<span class="badge warn">带口令</span>' : ''}</div>
        <div class="server-sub">${escapeHtml(h.notes || '无备注')}</div>
      </td>
      <td>
        <div><span class="badge blue">${escapeHtml(h.algorithm || 'SSH')}</span></div>
        <div class="mono server-sub" title="${escapeHtml(h.fingerprint)}">${escapeHtml(h.fingerprint || '—')}</div>
      </td>
      <td><span class="badge ${r.cls}">${escapeHtml(r.text)}</span></td>
      <td style="font-size:12px;white-space:nowrap">${fmtDate(h.archivedAt)}</td>
      <td>
        <div class="row-actions">
          <button type="button" class="link-button" data-kh-copy="${h.id}">复制公钥</button>
          <button type="button" class="link-button" data-kh-dl="${h.id}">下载</button>
          <button type="button" class="link-button pill-primary" data-kh-restore="${h.id}">恢复到密钥库</button>
          <button type="button" class="link-button danger" data-kh-del="${h.id}">永久清理</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

$('#key-search').oninput = renderSharedKeys;
$('#refresh-keys').onclick = () => loadSharedKeys();
$('#key-check-all').onchange = e => {
  const filtered = getFilteredSharedKeys();
  if (e.target.checked) filtered.forEach(k => selectedKeyIds.add(k.id));
  else filtered.forEach(k => selectedKeyIds.delete(k.id));
  renderSharedKeys();
};
$('#key-rows').onchange = e => {
  const chk = e.target.closest('[data-key-chk]');
  if (!chk) return;
  if (chk.checked) selectedKeyIds.add(chk.dataset.keyChk);
  else selectedKeyIds.delete(chk.dataset.keyChk);
  updateKeySelectionHint(getFilteredSharedKeys());
};

$('#key-history-rows').onclick = async e => {
  const copyBtn = e.target.closest('[data-kh-copy]');
  if (copyBtn) {
    const h = sharedKeyHistory.find(x => x.id === copyBtn.dataset.khCopy);
    if (h?.publicKey) copyText(h.publicKey, `已复制历史密钥「${h.name}」的公钥`);
    return;
  }
  const dlBtn = e.target.closest('[data-kh-dl]');
  if (dlBtn) {
    const h = sharedKeyHistory.find(x => x.id === dlBtn.dataset.khDl);
    if (h) openDownloadKeyDialog(h, true);
    return;
  }
  const resBtn = e.target.closest('[data-kh-restore]');
  if (resBtn) {
    const h = sharedKeyHistory.find(x => x.id === resBtn.dataset.khRestore);
    if (!h) return;
    if (!confirm(`确认将历史密钥「${h.name}」(${h.fingerprint}) 恢复到活跃密钥库？`)) return;
    resBtn.disabled = true;
    try {
      const restored = await api(`/api/keys/history/${encodeURIComponent(h.id)}/restore`, { method: 'POST', body: {} });
      await loadSharedKeys();
      toast(`已恢复为密钥「${restored.name}」`);
    } catch (err) { toast(err.message); }
    finally { resBtn.disabled = false; }
    return;
  }
  const delBtn = e.target.closest('[data-kh-del]');
  if (delBtn) {
    const h = sharedKeyHistory.find(x => x.id === delBtn.dataset.khDel);
    if (!h) return;
    if (!confirm(`确认永久清理历史密钥「${h.name}」？清理后无法再从本系统找回，建议先执行加密 ZIP 导出备份。`)) return;
    try {
      await api(`/api/keys/history/${encodeURIComponent(h.id)}`, { method: 'DELETE' });
      await loadSharedKeys();
      toast('历史密钥记录已永久清理');
    } catch (err) { toast(err.message); }
  }
};

function triggerBlobDownload(blob, fallbackName, contentDisposition = '') {
  const m = (contentDisposition || '').match(/filename\*?=(?:UTF-8''|")?([^";]+)/i);
  const filename = m ? decodeURIComponent(m[1].replace(/"/g, '')) : fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
  return filename;
}

function updateExportZipModeDesc() {
  const mode = $('#export-zip-mode')?.value || 'zip_aes256';
  const desc = $('#export-zip-mode-desc');
  if (!desc) return;
  desc.innerHTML = mode === 'zip_aes256'
    ? '使用标准 <strong>WinZip AES-256</strong> 对压缩包内的 <code>.key</code> 私钥加密（7-Zip / WinRAR / Bandizip / macOS 输入密码解压后即可直接导入本地 SSH 工具），同时内置 <code>vault.spkeys.enc</code> 供本系统一键恢复。'
    : 'ZIP 外层无解压密码（兼容 Windows 自带解压），包内每把私钥独立采用标准 OpenSSL AES-256-CBC（<code>.key.enc</code>）加密，附带 <code>vault.spkeys.enc</code> 与 <code>openssl</code> 解密命令说明。';
}
$('#export-zip-mode')?.addEventListener('change', updateExportZipModeDesc);

$('#open-export-keys-zip').onclick = () => {
  if (!sharedKeys.length && !sharedKeyHistory.length) return toast('当前没有可导出的 SSH 密钥');
  $('#key-export-zip-form').reset();
  if ($('#export-zip-mode')) $('#export-zip-mode').value = 'zip_aes256';
  updateExportZipModeDesc();
  $('#export-zip-include-history').checked = true;
  $('#export-zip-error').textContent = '';
  $('#export-zip-scope-text').textContent = selectedKeyIds.size > 0
    ? `已勾选 ${selectedKeyIds.size} 把活跃密钥（仅导出所选密钥）`
    : `未单独勾选，将导出全部 ${sharedKeys.length} 把活跃密钥`;
  $('#key-export-zip-dialog').showModal();
};

$('#key-export-zip-form').onsubmit = async e => {
  e.preventDefault();
  const b = e.submitter;
  const pass = $('#export-zip-pass').value;
  const pass2 = $('#export-zip-pass2').value;
  const includeHistory = $('#export-zip-include-history').checked;
  const mode = $('#export-zip-mode')?.value || 'zip_aes256';
  $('#export-zip-error').textContent = '';
  if (pass.length < 8) { $('#export-zip-error').textContent = '加密口令长度至少需要 8 位。'; return; }
  if (pass !== pass2) { $('#export-zip-error').textContent = '两次输入的加密口令不一致。'; return; }
  b.disabled = true;
  try {
    const keyIds = selectedKeyIds.size > 0 ? [...selectedKeyIds] : null;
    const res = await fetch('/api/keys/export-zip', {
      method: 'POST',
      headers: { 'X-ServerPilot': '1', 'Content-Type': 'application/json' },
      body: JSON.stringify({ passphrase: pass, keyIds, includeHistory, mode })
    });
    if (!res.ok) {
      let msg = `导出失败 (${res.status})`;
      try { const j = await res.json(); if (j?.error) msg = j.error; } catch {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const filename = triggerBlobDownload(blob, `serverpilot-ssh-keys-${Date.now()}.zip`, res.headers.get('content-disposition'));
    $('#key-export-zip-dialog').close();
    $('#key-export-zip-form').reset();
    toast(`已导出加密压缩包：${filename}`);
  } catch (err) {
    $('#export-zip-error').textContent = err.message;
  } finally { b.disabled = false; }
};

function updateDownloadKeyFields() {
  const fmt = $('#dl-key-format')?.value || 'key';
  const needAuth = fmt !== 'pub';
  $('#dl-key-auth-box')?.classList.toggle('hidden', !needAuth);
  if ($('#dl-key-admin-pass')) $('#dl-key-admin-pass').required = needAuth;
  $('#dl-key-zip-pass-box')?.classList.toggle('hidden', fmt !== 'zip');
}
$('#dl-key-format')?.addEventListener('change', updateDownloadKeyFields);

function openDownloadKeyDialog(item, fromHistory = false) {
  $('#key-download-form').reset();
  $('#dl-key-id').value = item.id;
  $('#dl-key-from-history').value = fromHistory ? '1' : '';
  $('#dl-key-subtitle').textContent = `${fromHistory ? '[历史归档] ' : ''}${item.name} (${item.algorithm || 'SSH'} · ${item.fingerprint || '—'})`;
  $('#dl-key-passphrase-warn').classList.toggle('hidden', !item.hasPassphrase);
  $('#dl-key-error').textContent = '';
  $('#dl-key-format').value = 'key';
  updateDownloadKeyFields();
  $('#key-download-dialog').showModal();
  setTimeout(() => $('#dl-key-admin-pass')?.focus(), 50);
}

$('#key-download-form').onsubmit = async e => {
  e.preventDefault();
  const b = e.submitter;
  const id = $('#dl-key-id').value;
  const fromHistory = $('#dl-key-from-history').value === '1';
  const format = $('#dl-key-format').value || 'key';
  const adminPassword = $('#dl-key-admin-pass').value || '';
  const zipPassphrase = $('#dl-key-zip-pass').value || '';
  $('#dl-key-error').textContent = '';
  if (format !== 'pub' && !adminPassword) {
    $('#dl-key-error').textContent = '请输入当前管理员密码以确认下载私钥。';
    return;
  }
  if (format === 'zip' && zipPassphrase && zipPassphrase.length < 8) {
    $('#dl-key-error').textContent = 'ZIP 解压密码至少需要 8 位（或留空不设密码）。';
    return;
  }
  b.disabled = true;
  try {
    const res = await fetch(`/api/keys/${encodeURIComponent(id)}/download`, {
      method: 'POST',
      headers: { 'X-ServerPilot': '1', 'Content-Type': 'application/json' },
      body: JSON.stringify({ adminPassword, format, fromHistory, zipPassphrase: format === 'zip' ? (zipPassphrase || null) : null })
    });
    if (!res.ok) {
      let msg = `下载失败 (${res.status})`;
      try { const j = await res.json(); if (j?.error) msg = j.error; } catch {}
      throw new Error(msg);
    }
    const blob = await res.blob();
    const filename = triggerBlobDownload(blob, `ssh-key.${format}`, res.headers.get('content-disposition'));
    $('#key-download-dialog').close();
    $('#key-download-form').reset();
    toast(`已下载：${filename}`);
  } catch (err) {
    $('#dl-key-error').textContent = err.message;
  } finally { b.disabled = false; }
};

$('#open-import-keys-zip').onclick = () => {
  $('#key-import-zip-form').reset();
  $('#import-zip-error').textContent = '';
  $('#key-import-zip-dialog').showModal();
};

$('#key-import-zip-form').onsubmit = async e => {
  e.preventDefault();
  const b = e.submitter;
  const file = $('#import-zip-file').files?.[0];
  const passphrase = $('#import-zip-pass').value || '';
  const overwrite = $('#import-zip-overwrite').checked;
  $('#import-zip-error').textContent = '';
  if (!file) { $('#import-zip-error').textContent = '请选择加密备份文件。'; return; }
  b.disabled = true;
  try {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('passphrase', passphrase);
    fd.append('overwrite', overwrite ? 'true' : 'false');
    const res = await fetch('/api/keys/import-zip', {
      method: 'POST',
      headers: { 'X-ServerPilot': '1' },
      body: fd
    });
    const text = await res.text();
    const data = text ? JSON.parse(text) : {};
    if (!res.ok) throw new Error(data.error || `恢复失败 (${res.status})`);
    $('#key-import-zip-dialog').close();
    await loadSharedKeys();
    toast(`密钥恢复完成：恢复活跃 ${data.keysImported} 把，历史 ${data.historyImported} 条${data.keysSkipped ? `（跳过 ${data.keysSkipped} 把同名）` : ''}`);
  } catch (err) {
    $('#import-zip-error').textContent = err.message;
  } finally { b.disabled = false; }
};

function showNewKeyBanner(k) {
  lastCreatedKey = k;
  $('#new-key-banner-title').textContent = `密钥「${k.name}」已保存（${k.algorithm} · ${k.fingerprint}${k.hasPassphrase ? ' · 含口令保护' : ''}）`;
  $('#new-key-pub').textContent = k.publicKey || '';
  $('#new-key-banner').classList.remove('hidden');
}

$('#copy-new-key-pub').onclick = () => { if (lastCreatedKey?.publicKey) copyText(lastCreatedKey.publicKey, '公钥已复制'); };
$('#download-new-key-btn')?.addEventListener('click', () => { if (lastCreatedKey) openDownloadKeyDialog(lastCreatedKey, false); });
$('#deploy-new-key-btn').onclick = () => { if (lastCreatedKey) openDeployKeyDialog(lastCreatedKey); };

function syncGenKeyPassVisibility() {
  const show = !!$('#key-gen-show-pass')?.checked;
  const type = show ? 'text' : 'password';
  if ($('#key-gen-passphrase')) $('#key-gen-passphrase').type = type;
  if ($('#key-gen-passphrase-confirm')) $('#key-gen-passphrase-confirm').type = type;
}

function openGenerateKeyDialog() {
  $('#key-generate-form').reset();
  if ($('#key-gen-show-pass')) $('#key-gen-show-pass').checked = false;
  syncGenKeyPassVisibility();
  $('#key-gen-error').textContent = '';
  $('#key-generate-dialog').showModal();
}
$('#open-generate-key').onclick = openGenerateKeyDialog;
$('#empty-gen-key').onclick = openGenerateKeyDialog;
$('#key-gen-show-pass')?.addEventListener('change', syncGenKeyPassVisibility);
$('#key-gen-random-pass')?.addEventListener('click', () => {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*_-+=';
  const bytes = new Uint8Array(20);
  crypto.getRandomValues(bytes);
  let pass = '';
  for (let i = 0; i < bytes.length; i++) pass += alphabet[bytes[i] % alphabet.length];
  if ($('#key-gen-passphrase')) $('#key-gen-passphrase').value = pass;
  if ($('#key-gen-passphrase-confirm')) $('#key-gen-passphrase-confirm').value = pass;
  if ($('#key-gen-show-pass')) $('#key-gen-show-pass').checked = true;
  syncGenKeyPassVisibility();
  copyText(pass, '已生成并复制 20 位随机私钥保护口令');
});

$('#key-generate-form').onsubmit = async e => {
  e.preventDefault();
  const f = e.target, b = e.submitter;
  b.disabled = true;
  $('#key-gen-error').textContent = '';
  try {
    const raw = Object.fromEntries(new FormData(f));
    const passphrase = raw.passphrase || '';
    const confirmPassphrase = raw.confirmPassphrase || '';
    if (passphrase !== confirmPassphrase) {
      $('#key-gen-error').textContent = '两次输入的私钥保护口令不一致。';
      return;
    }
    if (passphrase.length > 0 && passphrase.length < 4) {
      $('#key-gen-error').textContent = '私钥保护口令至少需要 4 个字符（留空则生成无口令密钥）。';
      return;
    }
    const body = { name: raw.name, algorithm: raw.algorithm, notes: raw.notes, passphrase: passphrase || null };
    const created = await api('/api/keys/generate', { method: 'POST', body });
    $('#key-generate-dialog').close();
    showNewKeyBanner(created);
    await loadSharedKeys();
    toast(created.hasPassphrase ? '含口令保护的密钥对已生成并加密保存' : '密钥对已生成并加密保存');
  } catch (err) { $('#key-gen-error').textContent = err.message; }
  finally { b.disabled = false; }
};

function openEditKeyDialog(k = null) {
  const f = $('#key-edit-form');
  f.reset();
  $('#key-edit-error').textContent = '';
  f.elements.namedItem('id').value = k?.id || '';
  f.elements.namedItem('name').value = k?.name || '';
  f.elements.namedItem('notes').value = k?.notes || '';
  $('#key-edit-title').textContent = k ? `编辑 / 轮换密钥：${k.name}` : '导入已有私钥';
  $('#key-edit-desc').textContent = k
    ? '可修改名称和备注；如填写新私钥将立即轮换，所有已绑定服务器自动生效。'
    : '上传私钥文件或粘贴私钥内容，服务端将自动提取算法、公钥与 SHA-256 指纹。';
  $('#key-edit-req').classList.toggle('hidden', !!k);
  f.elements.namedItem('privateKey').placeholder = k ? '留空表示保留当前私钥；填写新私钥将轮换覆盖' : '粘贴 -----BEGIN OPENSSH PRIVATE KEY----- 或 PEM 私钥内容';
  $('#key-edit-dialog').showModal();
}
$('#open-import-key').onclick = () => openEditKeyDialog();
$('#empty-imp-key').onclick = () => openEditKeyDialog();

$('#key-edit-file').onchange = async e => {
  const file = e.target.files[0];
  if (!file) return;
  if (file.size > 65536) { toast('私钥文件不能超过 64 KiB'); e.target.value = ''; return; }
  $('#key-edit-form').elements.namedItem('privateKey').value = await file.text();
  if (!$('#key-edit-form').elements.namedItem('name').value.trim()) {
    $('#key-edit-form').elements.namedItem('name').value = file.name.replace(/\.[^.]+$/, '');
  }
};

$('#key-edit-form').onsubmit = async e => {
  e.preventDefault();
  const f = e.target, id = f.elements.namedItem('id').value, b = e.submitter;
  b.disabled = true;
  $('#key-edit-error').textContent = '';
  try {
    const data = Object.fromEntries(new FormData(f));
    delete data.id;
    const saved = await api('/api/keys' + (id ? '/' + encodeURIComponent(id) : ''), { method: id ? 'PUT' : 'POST', body: data });
    $('#key-edit-dialog').close();
    if (!id || data.privateKey?.trim()) showNewKeyBanner(saved);
    await loadSharedKeys();
    toast(id ? (data.privateKey?.trim() ? '密钥已轮换，已绑定服务器自动生效' : '密钥信息已更新') : '私钥已导入并加密保存');
  } catch (err) { $('#key-edit-error').textContent = err.message; }
  finally { b.disabled = false; }
};

function openDeployKeyDialog(k) {
  $('#deploy-key-id').value = k.id;
  $('#key-deploy-subtitle').textContent = `密钥「${k.name}」(${k.algorithm} · ${k.fingerprint})`;
  $('#deploy-key-pub').textContent = k.publicKey || '';
  $('#deploy-bind-after').checked = false;
  if ($('#deploy-restrict-from')) $('#deploy-restrict-from').value = '';
  if ($('#deploy-disable-forwarding')) $('#deploy-disable-forwarding').checked = false;
  $('#deploy-results').innerHTML = '';
  $('#deploy-targets').innerHTML = servers.length
    ? servers.map(s => `<label class="target-chip${s.disabled ? ' is-disabled' : ''}"><input type="checkbox" name="deployServer" value="${s.id}" ${s.disabled ? 'disabled' : ''}>${escapeHtml(s.name)} <small style="display:inline;margin:0;color:var(--muted)">(${s.disabled ? '已禁用' : `${escapeHtml(s.username)}@${escapeHtml(s.host)}`})</small></label>`).join('')
    : '<span class="footnote">暂无可用服务器，请先添加服务器。</span>';
  $('#key-deploy-dialog').showModal();
}

$('#copy-deploy-pub').onclick = () => copyText($('#deploy-key-pub').textContent, '公钥已复制');
$('#deploy-select-all').onclick = () => $$('input[name="deployServer"]:not(:disabled)').forEach(c => c.checked = true);
$('#deploy-select-none').onclick = () => $$('input[name="deployServer"]').forEach(c => c.checked = false);

$('#key-deploy-form').onsubmit = async e => {
  e.preventDefault();
  const keyId = $('#deploy-key-id').value;
  const serverIds = $$('input[name="deployServer"]:checked').map(c => c.value);
  if (!serverIds.length) return toast('请至少选择一台目标服务器');
  const bindAfterDeploy = $('#deploy-bind-after').checked;
  const restrictFromIp = ($('#deploy-restrict-from')?.value || '').trim() || null;
  const disableForwarding = !!$('#deploy-disable-forwarding')?.checked;
  const b = e.submitter;
  b.disabled = true;
  $('#deploy-results').innerHTML = '<p class="footnote">正在向所选主机写入公钥并用新私钥实测 SSH 登录…</p>';
  try {
    const r = await api(`/api/keys/${encodeURIComponent(keyId)}/deploy`, { method: 'POST', body: { serverIds, bindAfterDeploy, restrictFromIp, disableForwarding } });
    $('#deploy-results').innerHTML = r.results.map(item => {
      const statusBadge = item.success
        ? `<span class="badge ok">${item.verified ? '实测登录通过' : (item.alreadyInstalled ? '已存在' : '下发成功')}</span>${item.bound ? ' <span class="badge blue">已绑定</span>' : ''}`
        : (item.verified
          ? `<span class="badge warn">实测已通过 · 绑定异常</span>`
          : `<span class="badge danger">${item.alreadyInstalled ? '实测失败 · 已中止' : '下发/验证失败 · 已中止'}</span>`);
      return `<div class="batch-card">
      <div class="batch-card-head">
        <strong>${escapeHtml(item.serverName)}</strong>
        <div>${statusBadge}</div>
      </div>
      <div style="padding:10px 14px;font-size:12.5px;color:var(--ink-secondary)">${escapeHtml(item.message)}</div>
    </div>`;
    }).join('');
    if (bindAfterDeploy && r.results.some(x => x.bound || x.success)) await Promise.all([loadServers(), loadSharedKeys()]);
    toast(r.failed > 0 ? `完成：通过 ${r.succeeded} / ${r.total}，异常 ${r.failed} 台请查看下方详情` : `公钥下发并实测登录通过：${r.succeeded} / ${r.total}`);
  } catch (err) {
    $('#deploy-results').innerHTML = `<p class="error">${escapeHtml(err.message)}</p>`;
  } finally { b.disabled = false; }
};

$('#key-rows').onclick = async e => {
  const copyBtn = e.target.closest('[data-key-copy]');
  if (copyBtn) {
    const k = sharedKeys.find(x => x.id === copyBtn.dataset.keyCopy);
    if (k?.publicKey) copyText(k.publicKey, `已复制「${k.name}」的公钥`);
    return;
  }
  const dlBtn = e.target.closest('[data-key-dl]');
  if (dlBtn) {
    const k = sharedKeys.find(x => x.id === dlBtn.dataset.keyDl);
    if (k) openDownloadKeyDialog(k, false);
    return;
  }
  const depBtn = e.target.closest('[data-key-deploy]');
  if (depBtn) {
    const k = sharedKeys.find(x => x.id === depBtn.dataset.keyDeploy);
    if (k) openDeployKeyDialog(k);
    return;
  }
  const editBtn = e.target.closest('[data-key-edit]');
  if (editBtn) {
    const k = sharedKeys.find(x => x.id === editBtn.dataset.keyEdit);
    if (k) openEditKeyDialog(k);
    return;
  }
  const delBtn = e.target.closest('[data-key-del]');
  if (delBtn) {
    const k = sharedKeys.find(x => x.id === delBtn.dataset.keyDel);
    if (!k) return;
    if (!confirm(`确认删除共享密钥「${k.name}」？（删除后旧私钥会自动加密保留在“历史归档密钥”中，可随时恢复）`)) return;
    try {
      await api('/api/keys/' + encodeURIComponent(k.id), { method: 'DELETE' });
      await loadSharedKeys();
      toast('共享密钥已删除，旧版本已归档至历史密钥');
    } catch (err) { toast(err.message); }
  }
};

$('#probe-host').onclick = async e => {
  const x = $('#server-form').elements;
  e.target.disabled = true;
  lastProbeFp = '';
  $('#apply-probe-fp').classList.add('hidden');
  $('#probe-result').textContent = '正在获取候选指纹…';
  try {
    const transport = x.namedItem('transport')?.value || 'ssh';
    const r = await api('/api/servers/probe', { method: 'POST', body: { host: x.namedItem('host').value, port: Number(x.namedItem('port').value), transport } });
    lastProbeFp = r.fingerprint;
    $('#probe-result').textContent = `${r.algorithm}  ${r.fingerprint}。请通过可信渠道核对无误后再使用。`;
    $('#apply-probe-fp').classList.remove('hidden');
  } catch (err) {
    $('#probe-result').textContent = err.message;
  } finally { e.target.disabled = false; }
};

$('#apply-probe-fp').onclick = () => {
  if (lastProbeFp) $('#server-form').elements.namedItem('hostFingerprint').value = lastProbeFp;
};

function populateJumpSelect(currentServerId = '', selectedJumpId = '') {
  const sel = $('#jump-server-select');
  sel.innerHTML = '<option value="">直连（不使用跳板机）</option>' +
    servers.filter(s => s.id !== currentServerId && s.transport !== 'agent')
      .map(s => `<option value="${escapeHtml(s.id)}">${escapeHtml(s.name)} (${escapeHtml(s.host)}:${s.port})</option>`).join('');
  sel.value = selectedJumpId || '';
}

async function loadServerCredentialHistory(serverId) {
  const box = $('#server-cred-history-box');
  const listEl = $('#server-cred-history-list');
  const sumEl = $('#server-cred-history-summary');
  if (!box || !listEl) return;
  if (!serverId) {
    box.classList.add('hidden');
    listEl.innerHTML = '';
    return;
  }
  box.classList.remove('hidden');
  listEl.innerHTML = '<p class="footnote">正在加载历史凭证…</p>';
  try {
    const items = await api(`/api/servers/${encodeURIComponent(serverId)}/credential-history`);
    if (sumEl) sumEl.textContent = `05 · 历史登录凭证归档（${items.length} 条可回滚）`;
    if (!items.length) {
      listEl.innerHTML = '<p class="footnote">暂无历史凭证记录（修改密码、更换私钥或绑定共享密钥时会自动保存上一份凭证）。</p>';
      return;
    }
    const reasonLabel = {
      bind_key: '绑定共享密钥前',
      before_bind_key: '绑定共享密钥前',
      update: '修改认证前',
      before_update: '修改认证前',
      before_restore: '回滚凭证前'
    };
    listEl.innerHTML = items.map(h => `<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;margin-bottom:6px;background:var(--surface)">
      <div style="min-width:0">
        <div style="font-size:12.5px;font-weight:600;color:var(--ink)">${escapeHtml(h.summary)}</div>
        <div class="footnote" style="margin:2px 0 0">${escapeHtml(reasonLabel[h.reason] || h.reason)} · ${fmtDate(h.archivedAt)}</div>
      </div>
      <button type="button" class="button secondary sm" data-restore-cred-id="${escapeHtml(h.id)}">回滚到此凭证</button>
    </div>`).join('');
  } catch (err) {
    listEl.innerHTML = `<p class="error">${escapeHtml(err.message)}</p>`;
  }
}

$('#server-cred-history-list')?.addEventListener('click', async e => {
  const btn = e.target.closest('[data-restore-cred-id]');
  if (!btn || !currentEditingServerId) return;
  if (!confirm('确认将此服务器的认证方式回滚到该历史凭证？（当前凭证也会自动归档，随时可切回）')) return;
  btn.disabled = true;
  try {
    const updated = await api(`/api/servers/${encodeURIComponent(currentEditingServerId)}/credential-history/${encodeURIComponent(btn.dataset.restoreCredId)}/restore`, { method: 'POST', body: {} });
    await Promise.all([loadServers(), loadSharedKeys(updated.sharedKeyId || '')]);
    const x = $('#server-form').elements;
    x.namedItem('authType').value = updated.authType || 'privateKey';
    $('#shared-key-select').value = updated.sharedKeyId || '';
    x.namedItem('tryKeyboard').checked = !!updated.tryKeyboard;
    x.namedItem('useServiceKey').checked = !!updated.useServiceKey;
    authFields();
    await loadServerCredentialHistory(currentEditingServerId);
    toast('已回滚到历史登录凭证，建议点击“测试连接”确认');
  } catch (err) {
    toast(err.message);
  } finally { btn.disabled = false; }
});

function editServer(s, prefill = null) {
  const f = $('#server-form'), x = f.elements;
  f.reset();
  currentEditingServerId = s?.id || '';
  lastProbeFp = '';
  $('#apply-probe-fp').classList.add('hidden');
  $('#probe-result').textContent = '';
  const src = s || prefill || {};
  const initTransport = src.transport || 'ssh';
  for (const [name, value] of Object.entries({
    id: s?.id || '',
    transport: initTransport,
    name: src.name || '',
    host: src.host || '',
    port: src.port || (initTransport === 'agent' ? 9527 : 22),
    username: src.username || '',
    authType: (src.authType && src.authType !== 'agentToken') ? src.authType : 'privateKey',
    hostFingerprint: src.hostFingerprint || '',
    tags: src.tags || '',
    notes: src.notes || '',
    proxy: src.proxy || '',
    allowedRemotePaths: src.allowedRemotePaths || '',
    provider: src.provider || '',
    region: src.region || '',
    expiresAt: src.expiresAt || '',
    billingCycle: src.billingCycle || '',
    renewalPrice: src.renewalPrice || '',
    trafficLimitGb: src.trafficLimitGb ?? '',
    trafficResetDay: src.trafficResetDay ?? ''
  })) {
    const el = x.namedItem(name);
    if (el) el.value = value;
  }
  $('#asset-details').open = !!(src.provider || src.region || src.expiresAt || src.billingCycle || src.renewalPrice || src.trafficLimitGb || src.trafficResetDay);
  x.namedItem('tryKeyboard').checked = !!s?.tryKeyboard;
  x.namedItem('useServiceKey').checked = !!s?.useServiceKey;
  x.namedItem('disabled').checked = !!s?.disabled;
  if (x.namedItem('securityTier')) x.namedItem('securityTier').value = s?.securityTier || 'standard';
  if (x.namedItem('isCanary')) x.namedItem('isCanary').checked = !!s?.isCanary;
  const isSshServer = initTransport !== 'agent';
  $('#server-rotate-unique-wrap')?.classList.toggle('hidden', !s || !!s.tierLocked || !isSshServer);
  $('#server-enable-sshca-btn')?.classList.toggle('hidden', !s || !!s.tierLocked || !isSshServer || s.authType === 'sshCert');
  $('#server-dialog-title').textContent = s ? '编辑服务器' : '添加服务器';
  $('#server-error').textContent = '';
  x.namedItem('privateKey').placeholder = s ? '留空以保留原私钥' : '粘贴私钥内容，仅在服务器端加密保存';
  x.namedItem('password').placeholder = s ? '留空以保留原密码' : '仅在服务器端加密保存';
  if (x.namedItem('agentToken')) x.namedItem('agentToken').placeholder = s ? '留空以保留原 Agent 密钥' : '粘贴 spag_... 独立密钥（仅服务器端加密保存）';
  populateJumpSelect(s?.id || '', src.jumpServerId || '');
  loadSharedKeys(s?.sharedKeyId || '').then(() => authFields()).catch(err => toast(err.message));
  $('#server-cred-history-box').open = false;
  loadServerCredentialHistory(s?.id || '');
  authFields();
  $('#server-dialog').showModal();
}

$('#add-server').onclick = () => editServer();
$('#empty-add').onclick = () => editServer();

// --- One-Click Windows Agent Enrollment (pwsh download + install + auto-register) ---
let activeWinEnrollId = '';
let winEnrollPollTimer = null;
let winEnrollSeenIds = new Set();

function stopWinEnrollPoll() {
  if (winEnrollPollTimer) { clearInterval(winEnrollPollTimer); winEnrollPollTimer = null; }
}

function renderWinEnrollBinaryInfo(info) {
  const el = $('#win-enroll-bin-info');
  if (!el) return;
  if (!info?.available) {
    el.innerHTML = '<strong style="color:var(--danger,#dc2626)">尚未托管 ServerPilot.Agent.exe</strong><div class="footnote" style="margin:2px 0 0">请点击右侧上传编译好的 <code>ServerPilot.Agent.exe</code>，或在服务端目录运行 <code>dotnet publish Agent/ServerPilot.Agent.csproj -c Release -r win-x64 -o Agent/publish/win-x64</code>。</div>';
    return;
  }
  el.innerHTML = `<div><span class="badge ok">已就绪</span> <strong>ServerPilot.Agent.exe</strong> <span class="mono">v${escapeHtml(info.version)}</span> · ${fmtBytes(info.sizeBytes)}</div>
    <div class="footnote mono" style="margin:3px 0 0">SHA-256: ${escapeHtml((info.sha256 || '').slice(0, 24))}… · 来源: ${escapeHtml(info.source || '')}</div>`;
}

async function loadWinEnrollBinaryInfo() {
  try {
    const info = await api('/api/agent/binary');
    renderWinEnrollBinaryInfo(info);
    return info;
  } catch (err) {
    $('#win-enroll-bin-info').textContent = '检查失败：' + err.message;
    return null;
  }
}

async function pollWinEnrollStatus() {
  if (!activeWinEnrollId || !$('#win-enroll-dialog')?.open) {
    stopWinEnrollPoll();
    return;
  }
  try {
    const st = await api(`/api/agent/enroll/${encodeURIComponent(activeWinEnrollId)}`);
    const cd = $('#win-enroll-countdown');
    const live = $('#win-enroll-live');
    if (cd) {
      if (st.revoked) cd.textContent = '已作废';
      else if (st.expired) cd.textContent = '已过期';
      else if (!st.active) cd.textContent = `已完成（${st.uses}/${st.maxUses} 台）`;
      else cd.textContent = `有效中 · 剩余 ${st.remainingSeconds} 秒 · 已接入 ${st.uses}/${st.maxUses} 台`;
    }
    const list = st.registered || [];
    let hasNew = false;
    for (const item of list) {
      const key = `${item.serverId}@${item.enrolledAt}`;
      if (!winEnrollSeenIds.has(key)) {
        winEnrollSeenIds.add(key);
        hasNew = true;
      }
    }
    if (hasNew) {
      await Promise.all([loadServers(), loadWinEnrollHistory()]);
      const newest = list[list.length - 1];
      toast(`Windows 主机「${newest.serverName}」(${newest.host}:${newest.port}) 已通过双向认证自动接入！`);
      setTimeout(() => collectSnapshots([newest.serverId], { silent: true }), 1000);
    }
    if (live) {
      if (list.length > 0) {
        live.innerHTML = `<strong style="color:var(--ok,#16a34a)">已自动接入 ${list.length} 台主机：</strong>` +
          list.map(x => `<div class="mono" style="margin-top:4px">✓ ${escapeHtml(x.serverName)} — ${escapeHtml(x.host)}:${x.port} ${x.updated ? '（已更新凭证）' : '（新增）'}</div>`).join('');
      } else if (!st.active) {
        live.textContent = st.revoked ? '此接入命令已手动作废。' : '接入命令已过期，请重新生成。';
      } else {
        live.textContent = '等待目标 Windows 执行命令并自动回传…（每 2.5 秒自动检测）';
      }
    }
    if (!st.active) stopWinEnrollPoll();
  } catch {
    stopWinEnrollPoll();
  }
}

async function loadWinEnrollHistory() {
  const listEl = $('#win-enroll-history-list');
  const sumEl = $('#win-enroll-history-summary');
  if (!listEl) return;
  try {
    const items = await api('/api/agent/enroll');
    const activeCnt = (items || []).filter(x => x.active).length;
    if (sumEl) sumEl.textContent = `近期 / 待认领的接入票据（${activeCnt} 条待认领 · 共 ${(items || []).length} 条）`;
    if (!items?.length) {
      listEl.innerHTML = '<p class="footnote">暂无接入票据记录。</p>';
      return;
    }
    listEl.innerHTML = items.map(t => {
      const badge = t.active
        ? `<span class="badge ok">待认领 · 剩 ${Math.ceil(t.remainingSeconds / 60)}m</span>`
        : (t.revoked ? '<span class="badge">已作废</span>' : (t.uses >= t.maxUses ? '<span class="badge blue">已完成</span>' : '<span class="badge">已过期</span>'));
      const names = (t.registered || []).map(r => `${r.serverName}(${r.host})`).join(', ');
      return `<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;border:1px solid var(--line);border-radius:8px;margin-bottom:6px;background:var(--surface)">
        <div style="min-width:0;font-size:12.5px">
          <div><span class="mono">#${escapeHtml(t.id)}</span> ${badge} <span class="footnote" style="margin-left:6px">${t.uses}/${t.maxUses} 台 · 端口 ${t.defaultPort}${t.defaultName ? ' · ' + escapeHtml(t.defaultName) : ''}</span></div>
          ${names ? `<div class="footnote mono" style="margin:2px 0 0">已接入：${escapeHtml(names)}</div>` : `<div class="footnote" style="margin:2px 0 0">创建于 ${fmtDate(t.createdAt)}</div>`}
        </div>
        ${t.active ? `<button type="button" class="button danger-btn sm" data-revoke-enroll="${escapeHtml(t.id)}">作废</button>` : ''}
      </div>`;
    }).join('');
  } catch (err) {
    listEl.innerHTML = `<p class="error">${escapeHtml(err.message)}</p>`;
  }
}

$('#win-enroll-history-list')?.addEventListener('click', async e => {
  const btn = e.target.closest('[data-revoke-enroll]');
  if (!btn) return;
  btn.disabled = true;
  try {
    await api(`/api/agent/enroll/${encodeURIComponent(btn.dataset.revokeEnroll)}`, { method: 'DELETE' });
    toast('票据已作废');
    await loadWinEnrollHistory();
    if (activeWinEnrollId === btn.dataset.revokeEnroll) await pollWinEnrollStatus();
  } catch (err) { toast(err.message); }
  finally { btn.disabled = false; }
});

async function openWinEnrollDialog() {
  stopWinEnrollPoll();
  activeWinEnrollId = '';
  winEnrollSeenIds = new Set();
  $('#win-enroll-error').textContent = '';
  $('#win-enroll-result').classList.add('hidden');
  const urlInput = $('#win-enroll-base-url');
  if (urlInput && !urlInput.value) urlInput.value = location.origin;
  $('#win-enroll-dialog').showModal();
  await Promise.all([loadWinEnrollBinaryInfo(), loadWinEnrollHistory()]);
}

$('#open-win-enroll')?.addEventListener('click', openWinEnrollDialog);
$('#switch-to-win-enroll')?.addEventListener('click', () => {
  $('#server-dialog').close();
  openWinEnrollDialog();
});
$('#win-enroll-dialog')?.addEventListener('close', stopWinEnrollPoll);

$('#win-enroll-bin-upload')?.addEventListener('change', async e => {
  const file = e.target.files?.[0];
  e.target.value = '';
  if (!file) return;
  const form = new FormData();
  form.append('file', file);
  $('#win-enroll-bin-info').textContent = `正在上传 ${file.name} (${fmtBytes(file.size)})…`;
  try {
    const info = await api('/api/agent/binary', { method: 'POST', body: form });
    renderWinEnrollBinaryInfo(info);
    toast(`已更新托管 Windows Agent v${info.version}`);
  } catch (err) {
    $('#win-enroll-error').textContent = err.message;
    await loadWinEnrollBinaryInfo();
  }
});

$('#win-enroll-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const f = e.target;
  const btn = $('#win-enroll-gen-btn');
  btn.disabled = true;
  $('#win-enroll-error').textContent = '';
  try {
    const raw = Object.fromEntries(new FormData(f));
    const res = await api('/api/agent/enroll', {
      method: 'POST',
      body: {
        baseUrl: raw.baseUrl,
        port: Number(raw.port || 9527),
        name: raw.name || '',
        tags: raw.tags || '',
        ttlSeconds: Number(raw.ttlSeconds || 600),
        maxUses: Number(raw.maxUses || 1),
        allowOverwrite: raw.allowOverwrite === 'on',
        insecureHub: raw.insecureHub === 'on'
      }
    });
    activeWinEnrollId = res.id;
    winEnrollSeenIds = new Set();
    $('#win-enroll-cmd').textContent = res.command;
    $('#win-enroll-result').classList.remove('hidden');
    $('#win-enroll-live').textContent = '等待目标 Windows 执行命令并自动回传…（每 2.5 秒自动检测）';
    renderWinEnrollBinaryInfo(res.binary);
    stopWinEnrollPoll();
    pollWinEnrollStatus();
    loadWinEnrollHistory();
    winEnrollPollTimer = setInterval(pollWinEnrollStatus, 2500);
    toast('已生成双向认证一键接入命令，请复制到目标 Windows 管理员 PowerShell 执行');
  } catch (err) {
    $('#win-enroll-error').textContent = err.message;
  } finally {
    btn.disabled = false;
  }
});

$('#win-enroll-copy-btn')?.addEventListener('click', () => {
  const cmd = $('#win-enroll-cmd')?.textContent || '';
  if (cmd) copyText(cmd, 'PowerShell 一键接入命令已复制');
});

$('#win-enroll-revoke-btn')?.addEventListener('click', async () => {
  if (!activeWinEnrollId) return;
  try {
    await api(`/api/agent/enroll/${encodeURIComponent(activeWinEnrollId)}`, { method: 'DELETE' });
    toast('接入命令已立即作废');
    await pollWinEnrollStatus();
  } catch (err) {
    toast(err.message);
  }
});

$('#server-form').onsubmit = async e => {
  e.preventDefault();
  const f = e.target, id = f.elements.namedItem('id').value, b = e.submitter;
  b.disabled = true;
  $('#server-error').textContent = '';
  try {
    const data = Object.fromEntries(new FormData(f));
    data.transport = data.transport || 'ssh';
    data.osType = data.transport === 'agent' ? 'windows' : 'linux';
    if (data.transport === 'agent') {
      data.authType = 'agentToken';
      data.username = data.username || 'agent';
      data.password = data.agentToken || '';
      data.privateKey = '';
      data.passphrase = '';
      data.sharedKeyId = '';
    }
    delete data.agentToken;
    data.port = Number(data.port);
    data.tryKeyboard = data.tryKeyboard === 'on';
    data.useServiceKey = data.useServiceKey === 'on';
    data.disabled = data.disabled === 'on';
    data.isCanary = data.isCanary === 'on';
    data.securityTier = data.securityTier || 'standard';
    data.trafficLimitGb = data.trafficLimitGb === '' ? null : Number(data.trafficLimitGb);
    data.trafficResetDay = data.trafficResetDay === '' ? null : Number(data.trafficResetDay);
    delete data.id;
    const saved = await api('/api/servers' + (id ? '/' + id : ''), { method: id ? 'PUT' : 'POST', body: data });
    f.reset();
    $('#server-dialog').close();
    if (saved?.id && saved.disabled) snapshots.delete(saved.id);
    await Promise.all([loadServers(), loadSharedKeys()]);
    toast(saved?.disabled ? '服务器已保存（已禁用）' : '服务器已保存');
    if (saved?.id && !saved.disabled) collectSnapshots([saved.id], { silent: true });
  } catch (err) {
    $('#server-error').textContent = err.message;
  } finally { b.disabled = false; }
};

// --- Import ~/.ssh/config ---
$('#open-import-ssh').onclick = () => {
  $('#ssh-config-file').value = '';
  $('#ssh-config-text').value = '';
  $('#import-preview').classList.add('hidden');
  $('#import-rows').innerHTML = '';
  $('#import-dialog').showModal();
};

$('#ssh-config-file').onchange = async e => {
  const file = e.target.files[0];
  if (!file) return;
  $('#ssh-config-text').value = await file.text();
};

$('#parse-ssh-config').onclick = async e => {
  const configText = $('#ssh-config-text').value;
  if (!configText.trim()) return toast('请先粘贴或选择 SSH 配置文件');
  e.target.disabled = true;
  try {
    const res = await api('/api/servers/import-ssh-config', { method: 'POST', body: { configText } });
    parsedImportHosts = res.hosts || [];
    if (!parsedImportHosts.length) return toast('未解析到有效 Host 条目');
    $('#import-preview').classList.remove('hidden');
    $('#import-rows').innerHTML = parsedImportHosts.map((h, i) => `<tr>
      <td><strong>${escapeHtml(h.name)}</strong>${h.alreadyExists ? ' <span class="badge warn">已存在</span>' : ''}</td>
      <td class="mono">${escapeHtml(h.host)}:${h.port}</td>
      <td>${escapeHtml(h.username)}</td>
      <td>${escapeHtml(h.proxyJump || '—')}</td>
      <td><button type="button" class="link-button" data-import-idx="${i}">填入表单</button></td>
    </tr>`).join('');
  } catch (err) { toast(err.message); }
  finally { e.target.disabled = false; }
};

$('#import-rows').onclick = e => {
  const btn = e.target.closest('button[data-import-idx]');
  if (!btn) return;
  const h = parsedImportHosts[Number(btn.dataset.importIdx)];
  if (!h) return;
  const jumpMatch = h.proxyJump ? servers.find(s => s.name.toLowerCase() === h.proxyJump.toLowerCase()) : null;
  $('#import-dialog').close();
  editServer(null, {
    name: h.name,
    host: h.host,
    port: h.port,
    username: h.username,
    jumpServerId: jumpMatch?.id || '',
    notes: h.identityFile ? `IdentityFile: ${h.identityFile}` : ''
  });
};

// --- Server Row Actions & Workspace Modal ---
const isWinHost = s => !!(s && (s.transport === 'agent' || s.osType === 'windows'));
let activeWinSubTab = 'services';

function openWorkspace(s, initialTab = 'terminal') {
  selected = s;
  const isWin = isWinHost(s);
  $('#operation-form').reset();
  $('#operation-dialog').classList.remove('fullscreen');
  $('#toggle-workspace-fullscreen').textContent = '全屏';
  $('#operation-title').textContent = s.name;
  $('#operation-subtitle').textContent = isWin ? `Windows Agent · ${s.host}:${s.port}` : `${s.username}@${s.host}:${s.port}`;
  $('#workspace-direct-btn')?.classList.toggle('hidden', isWin || !allowDirectConnect);
  $('#op-tab-windows-btn')?.classList.toggle('hidden', !isWin);
  $('#op-tab-jobs-btn')?.classList.toggle('hidden', isWin);
  $('#command-shell')?.classList.toggle('hidden', !isWin);
  $('#command-input').placeholder = isWin ? '例如：ipconfig /all 或 Get-Service（切换上方 CMD / PowerShell）' : '例如：uname -a && df -h';
  $('#sftp-path').placeholder = isWin ? '留空列出盘符，或输入 C:\\App' : '/etc/nginx';
  $('#command-result').textContent = '执行结果将显示在这里。';
  $('#transfer-result').textContent = '';
  $('#job-result').textContent = '';
  $('#job-output').textContent = '选中任务的状态和输出将显示在这里。';
  $('#sftp-editor').classList.add('hidden');
  currentSftpPath = (s.allowedRemotePaths || '').split('\n').filter(Boolean)[0] || (isWin ? '' : '/');
  populateSnippetDropdowns();
  loadStagingDatalist();
  $('#operation-dialog').showModal();
  switchWorkspaceTab(initialTab);
}

function switchWorkspaceTab(tab) {
  hideTermContextMenu();
  hideTermPasteBox();
  if (tab !== 'jobs') stopJobPoll();
  $$('[data-tab]').forEach(x => x.classList.toggle('active', x.dataset.tab === tab));
  ['terminal', 'sftp', 'command', 'windows', 'jobs', 'snapshot', 'transfer'].forEach(t =>
    $('#tab-' + t)?.classList.toggle('hidden', t !== tab));

  if (tab === 'terminal') {
    if (!termWs || termWs.readyState > 1) connectTerminal();
    else fitTerminal();
  }
  if (tab === 'sftp') loadSftpDir(currentSftpPath ?? (isWinHost(selected) ? '' : '/'));
  if (tab === 'windows') loadWindowsOpsSub(activeWinSubTab);
  if (tab === 'jobs') loadJobs();
  if (tab === 'snapshot') renderSnapshotTab();
}

$$('[data-tab]').forEach(b => b.onclick = () => switchWorkspaceTab(b.dataset.tab));

$('#toggle-workspace-fullscreen').onclick = e => {
  const dlg = $('#operation-dialog');
  const full = dlg.classList.toggle('fullscreen');
  e.target.textContent = full ? '退出全屏' : '全屏';
  setTimeout(fitTerminal, 80);
};

function hideRowActionMenu() {
  activeRowMenuServerId = null;
  $('#row-action-menu')?.classList.add('hidden');
}

function showRowActionMenu(btn, serverId) {
  const menu = $('#row-action-menu');
  if (activeRowMenuServerId === serverId && !menu.classList.contains('hidden')) {
    hideRowActionMenu();
    return;
  }
  activeRowMenuServerId = serverId;
  const s = servers.find(x => x.id === serverId);
  const toggleBtn = menu.querySelector('[data-row-menu="toggle-disable"]');
  if (toggleBtn) toggleBtn.textContent = s?.disabled ? '启用此服务器' : '禁用此服务器';
  menu.classList.remove('hidden');
  const bRect = btn.getBoundingClientRect();
  const mRect = menu.getBoundingClientRect();
  const left = Math.max(8, Math.min(bRect.right - mRect.width, window.innerWidth - mRect.width - 8));
  const fitsBelow = bRect.bottom + 6 + mRect.height <= window.innerHeight - 8;
  const top = fitsBelow ? bRect.bottom + 6 : Math.max(8, bRect.top - mRect.height - 6);
  menu.style.left = left + 'px';
  menu.style.top = top + 'px';
}

async function runServerAction(s, action, btn = null) {
  if (!s || !action) return;
  try {
    if (action === 'unlock-tier' || (s.tierLocked && ['snapshot', 'edit', 'terminal', 'sftp', 'operate', 'test', 'direct', 'failed-services'].includes(action))) {
      openTierUnlockDialog(s.securityTier);
      return;
    }
    if (action === 'snapshot') await collectSnapshots([s.id]);
    if (action === 'failed-services') openFailedServicesDialog(s);
    if (action === 'direct') openDirectDialog(s);
    if (action === 'edit') editServer(s);
    if (action === 'terminal') {
      if (window.SPWorkspace) window.SPWorkspace.openServer(s, { mode: 'terminal' });
      else openWorkspace(s, 'terminal');
    }
    if (action === 'sftp') {
      const defPath = (s.allowedRemotePaths || '').split('\n').filter(Boolean)[0] || (isWinHost(s) ? '' : '/');
      if (window.SPWorkspace) window.SPWorkspace.openServer(s, { mode: 'sftp', path: defPath });
      else { currentSftpPath = defPath; openWorkspace(s, 'sftp'); }
    }
    if (action === 'operate') openWorkspace(s, 'command');
    if (action === 'test') {
      if (btn) btn.disabled = true;
      const r = await api(`/api/servers/${s.id}/test`, { method: 'POST' });
      toast(`连接成功，延迟 ${r.latencyMs}ms，主机指纹匹配`);
    }
    if (action === 'enable' || action === 'toggle-disable') {
      const nextDisabled = action === 'enable' ? false : !s.disabled;
      if (btn) btn.disabled = true;
      const updated = await api(`/api/servers/${s.id}/disabled`, { method: 'POST', body: { disabled: nextDisabled } });
      if (nextDisabled) snapshots.delete(s.id);
      await loadServers();
      if (!nextDisabled && updated?.id && !updated.tierLocked && !updated.isCanary) collectSnapshots([updated.id], { silent: true });
      toast(nextDisabled ? `已禁用「${s.name}」，MCP 已隐藏且不再扫描` : `已启用「${s.name}」，恢复 MCP 访问与探针扫描`);
    }
    if (action === 'delete' && confirm(`确认删除服务器「${s.name}」？此操作不会影响远端主机。`)) {
      await api(`/api/servers/${s.id}`, { method: 'DELETE' });
      snapshots.delete(s.id);
      await Promise.all([loadServers(), loadSharedKeys()]);
      toast('服务器已删除');
    }
  } catch (err) { toast(err.message); }
  finally { if (btn) btn.disabled = false; }
}

function handleServerAction(e) {
  const moreBtn = e.target.closest('button[data-row-more]');
  if (moreBtn) {
    e.stopPropagation();
    showRowActionMenu(moreBtn, moreBtn.dataset.rowMore);
    return;
  }
  const b = e.target.closest('button[data-action]');
  if (!b) return;
  const s = servers.find(x => x.id === b.dataset.id);
  runServerAction(s, b.dataset.action, b);
}

$('#server-rows').onclick = handleServerAction;
$('#server-cards').onclick = handleServerAction;
$('#row-action-menu').onclick = e => {
  const btn = e.target.closest('[data-row-menu]');
  if (!btn) return;
  const s = servers.find(x => x.id === activeRowMenuServerId);
  const action = btn.dataset.rowMenu;
  hideRowActionMenu();
  runServerAction(s, action);
};
document.addEventListener('pointerdown', e => {
  const menu = $('#row-action-menu');
  if (menu && !menu.classList.contains('hidden') && !menu.contains(e.target) && !e.target.closest('[data-row-more]')) {
    hideRowActionMenu();
  }
});
window.addEventListener('resize', hideRowActionMenu);
window.addEventListener('scroll', hideRowActionMenu, true);
$('#header-cluster-status').onclick = () => navigateTo('servers');

// --- Quick Jump Palette (Ctrl+K) ---
function renderQuickJumpList(query = '') {
  const q = query.trim().toLowerCase();
  const list = servers.filter(s => !q || [s.name, s.host, s.tags, s.provider, s.region].some(v => (v || '').toLowerCase().includes(q)));
  if (!list.length) {
    $('#quick-jump-list').innerHTML = '<div style="padding:20px;text-align:center;color:var(--muted);font-size:13px">未匹配到任何主机</div>';
    return;
  }
  $('#quick-jump-list').innerHTML = list.map((s, idx) => {
    const snap = s.disabled ? null : snapshots.get(s.id);
    const statusDot = s.disabled
      ? '<span class="badge">已禁用</span>'
      : (snap ? (snap.online ? '<span class="badge ok">在线</span>' : '<span class="badge danger">离线</span>') : '');
    const isAgent = s.transport === 'agent';
    return `<div class="quick-jump-item${idx === 0 ? ' active' : ''}" data-qj-id="${s.id}">
      <div style="min-width:0">
        <div class="server-name">${escapeHtml(s.name)} ${statusDot}</div>
        <div class="server-sub mono">${isAgent ? 'agent://' + escapeHtml(s.host) + ':' + s.port : escapeHtml(s.username) + '@' + escapeHtml(s.host) + ':' + s.port}${s.region ? ' · ' + escapeHtml(s.region) : ''}</div>
      </div>
      <div class="quick-jump-actions">
        ${s.disabled
          ? `<button type="button" class="button primary sm" data-qj-act="enable" data-qj-id="${s.id}">启用</button>
             <button type="button" class="button secondary sm" data-qj-act="edit" data-qj-id="${s.id}">编辑</button>`
          : `<button type="button" class="button primary sm" data-qj-act="terminal" data-qj-id="${s.id}">工作台</button>
             <button type="button" class="button secondary sm" data-qj-act="toggle-disable" data-qj-id="${s.id}">禁用</button>
             ${allowDirectConnect && !isAgent ? `<button type="button" class="button secondary sm" data-qj-act="direct" data-qj-id="${s.id}">直连</button>` : ''}`}
      </div>
    </div>`;
  }).join('');
}

function openQuickJump() {
  if ($('#app').classList.contains('hidden')) return;
  const dlg = $('#quick-jump-dialog');
  $('#quick-jump-input').value = '';
  renderQuickJumpList('');
  dlg.showModal();
  $('#quick-jump-input').focus();
}

$('#quick-jump-btn').onclick = openQuickJump;
$('#quick-jump-input').oninput = e => renderQuickJumpList(e.target.value);
$('#quick-jump-input').addEventListener('keydown', e => {
  const items = $$('#quick-jump-list .quick-jump-item');
  if (!items.length) return;
  let curIdx = items.findIndex(el => el.classList.contains('active'));
  if (curIdx < 0) curIdx = 0;

  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    e.preventDefault();
    items[curIdx]?.classList.remove('active');
    const nextIdx = e.key === 'ArrowDown' ? (curIdx + 1) % items.length : (curIdx - 1 + items.length) % items.length;
    items[nextIdx].classList.add('active');
    items[nextIdx].scrollIntoView({ block: 'nearest' });
    return;
  }
  if (e.key === 'Enter') {
    e.preventDefault();
    const target = items[curIdx] || items[0];
    if (target) {
      const s = servers.find(x => x.id === target.dataset.qjId);
      $('#quick-jump-dialog').close();
      runServerAction(s, s?.disabled ? 'enable' : 'terminal');
    }
  }
});
$('#quick-jump-list').onclick = e => {
  const btn = e.target.closest('[data-qj-act]');
  const row = e.target.closest('.quick-jump-item');
  const id = btn?.dataset.qjId || row?.dataset.qjId;
  const action = btn?.dataset.qjAct || 'terminal';
  if (!id) return;
  const s = servers.find(x => x.id === id);
  $('#quick-jump-dialog').close();
  runServerAction(s, action);
};
document.addEventListener('keydown', e => {
  if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key || '').toLowerCase() === 'k') {
    if ($('#app').classList.contains('hidden')) return;
    const openDlgs = document.querySelectorAll('dialog[open]');
    if (openDlgs.length && openDlgs[0].id !== 'quick-jump-dialog') return;
    e.preventDefault();
    if ($('#quick-jump-dialog').open) $('#quick-jump-dialog').close();
    else openQuickJump();
  }
});

// --- WebSSH Terminal (xterm.js + WebSocket) ---
let termFontSize = Math.min(20, Math.max(11, Number(localStorage.getItem('sp_term_font_size')) || 14));
if ($('#term-font-label')) $('#term-font-label').textContent = termFontSize + 'px';

function setTermStatus(text, cls = '') {
  const el = $('#term-status');
  if (!el) return;
  el.innerHTML = `<i></i>${escapeHtml(text)}`;
  el.className = 'term-pill' + (cls ? ' ' + cls : '');
}

function sendTermResize() {
  if (!termWs || termWs.readyState !== WebSocket.OPEN || !xterm) return;
  termWs.send(JSON.stringify({ type: 'resize', cols: xterm.cols, rows: xterm.rows }));
}

function fitTerminal() {
  if (!fitAddon || !xterm || $('#tab-terminal').classList.contains('hidden')) return;
  requestAnimationFrame(() => {
    try {
      fitAddon.fit();
      sendTermResize();
    } catch {}
  });
}

function hideTermContextMenu() {
  $('#term-context-menu')?.classList.add('hidden');
}

function hideTermPasteBox() {
  const box = $('#term-paste-box');
  if (box && !box.classList.contains('hidden')) {
    box.classList.add('hidden');
    $('#term-paste-input').value = '';
    xterm?.focus();
  }
}

function openTermPasteBox() {
  hideTermContextMenu();
  const box = $('#term-paste-box');
  const ta = $('#term-paste-input');
  box.classList.remove('hidden');
  ta.value = '';
  ta.focus();
}

function pasteTextToTerminal(text) {
  if (!text) return;
  if (!xterm || !termWs || termWs.readyState !== WebSocket.OPEN) {
    toast('终端尚未连接');
    return;
  }
  xterm.paste(text);
  xterm.focus();
}

async function copyTerminalSelection() {
  if (!xterm || !xterm.hasSelection()) {
    toast('请先用鼠标在终端内划选要复制的文本');
    return;
  }
  const sel = xterm.getSelection();
  await copyText(sel, '已复制选中内容');
  xterm.clearSelection();
  xterm.focus();
}

async function pasteToTerminalFromUi() {
  if (!termWs || termWs.readyState !== WebSocket.OPEN) return toast('终端尚未连接');
  if (navigator.clipboard?.readText && window.isSecureContext) {
    try {
      const text = await navigator.clipboard.readText();
      if (text) {
        pasteTextToTerminal(text);
        return;
      }
      toast('剪贴板为空');
      xterm?.focus();
      return;
    } catch {}
  }
  // Over plain HTTP (non-localhost LAN IP) browsers block programmatic clipboard readText();
  // open an inline focused textarea where native right-click Paste or Ctrl+V always works.
  openTermPasteBox();
}

let terminalLoadGeneration = 0;
function closeTerminal() {
  terminalLoadGeneration++;
  hideTermContextMenu();
  hideTermPasteBox();
  if (termResizeObserver) { termResizeObserver.disconnect(); termResizeObserver = null; }
  if (termWs) { try { termWs.close(); } catch {} termWs = null; }
  if (xterm) { try { xterm.dispose(); } catch {} xterm = null; fitAddon = null; }
  setTermStatus('未连接', '');
}

async function connectTerminal() {
  if (!selected) return;
  closeTerminal();
  const generation = terminalLoadGeneration;
  const container = $('#xterm-container');
  container.textContent = '正在加载终端…';
  try { await window.SPAssets.terminal(); }
  catch {
    if (generation === terminalLoadGeneration) container.textContent = '终端组件加载失败，请切换标签后重试。';
    return;
  }
  if (generation !== terminalLoadGeneration || !$('#operation-dialog').open || $('#tab-terminal').classList.contains('hidden')) return;
  container.textContent = '';

  xterm = new Terminal({
    cursorBlink: true,
    cursorStyle: 'bar',
    fontSize: termFontSize,
    lineHeight: 1.28,
    scrollback: 5000,
    fontFamily: '"Cascadia Code", Consolas, "JetBrains Mono", ui-monospace, monospace',
    theme: {
      background: '#0f172a',
      foreground: '#e2ecfb',
      cursor: '#60a5fa',
      cursorAccent: '#0f172a',
      selectionBackground: 'rgba(59, 130, 246, 0.35)',
      black: '#1e293b', red: '#f87171', green: '#34d399', yellow: '#fbbf24',
      blue: '#60a5fa', magenta: '#c084fc', cyan: '#22d3ee', white: '#e2e8f0',
      brightBlack: '#475569', brightRed: '#fca5a5', brightGreen: '#6ee7b7', brightYellow: '#fde68a',
      brightBlue: '#93c5fd', brightMagenta: '#d8b4fe', brightCyan: '#67e8f9', brightWhite: '#f8fafc'
    }
  });
  fitAddon = new FitAddon.FitAddon();
  xterm.loadAddon(fitAddon);
  xterm.open(container);
  try { fitAddon.fit(); } catch {}

  xterm.attachCustomKeyEventHandler(ev => {
    const key = (ev.key || '').toLowerCase();
    const isCtrl = ev.ctrlKey && !ev.altKey && !ev.metaKey;
    const isCmd = ev.metaKey && !ev.ctrlKey && !ev.altKey;

    if ((isCtrl && ev.shiftKey && key === 'c') || (isCmd && key === 'c') || (isCtrl && !ev.shiftKey && key === 'c' && xterm?.hasSelection())) {
      if (ev.type === 'keydown') {
        ev.preventDefault();
        copyTerminalSelection();
      }
      return false;
    }

    if ((isCtrl || isCmd) && key === 'v') {
      // Returning false stops xterm from emitting ^V and lets the browser fire its native paste event.
      return false;
    }
    return true;
  });

  const cols = xterm.cols || 120;
  const rows = xterm.rows || 32;
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  const url = `${proto}//${location.host}/api/servers/${encodeURIComponent(selected.id)}/terminal?cols=${cols}&rows=${rows}`;
  setTermStatus('连接中…', 'blue');

  const ws = new WebSocket(url);
  ws.binaryType = 'arraybuffer';
  termWs = ws;

  ws.onopen = () => {
    setTermStatus('已连接', 'ok');
    fitTerminal();
    setTimeout(fitTerminal, 150);
    xterm.focus();
  };
  ws.onmessage = ev => {
    if (ev.data instanceof ArrayBuffer) {
      xterm?.write(new Uint8Array(ev.data));
      return;
    }
    if (typeof ev.data === 'string') {
      try {
        const ctrl = JSON.parse(ev.data);
        if (ctrl && (ctrl.type === 'session' || ctrl.type === 'replay_end')) return;
      } catch {}
      xterm?.write(ev.data);
    }
  };
  ws.onerror = () => setTermStatus('连接异常', 'danger');
  ws.onclose = () => {
    if (termWs === ws) setTermStatus('已断开', 'warn');
  };

  xterm.onData(data => {
    if (ws.readyState === WebSocket.OPEN) ws.send(textEncoder.encode(data));
  });
  xterm.onResize(() => sendTermResize());

  termResizeObserver = new ResizeObserver(() => fitTerminal());
  termResizeObserver.observe(container);
  setTimeout(fitTerminal, 80);
}

$('#xterm-container').parentElement.addEventListener('mousedown', e => {
  if (e.target === e.currentTarget) xterm?.focus();
});

$('#xterm-container').addEventListener('contextmenu', e => {
  if (!xterm) return;
  e.preventDefault();
  e.stopPropagation();
  const menu = $('#term-context-menu');
  const stage = $('#xterm-container').parentElement;
  const copyBtn = menu.querySelector('[data-term-menu="copy"]');
  const sigintBtn = menu.querySelector('[data-term-menu="sigint"]');
  copyBtn.disabled = !xterm.hasSelection();
  sigintBtn.disabled = !termWs || termWs.readyState !== WebSocket.OPEN;
  menu.classList.remove('hidden');
  const sRect = stage.getBoundingClientRect();
  const mRect = menu.getBoundingClientRect();
  const x = Math.min(e.clientX - sRect.left, sRect.width - mRect.width - 8);
  const y = Math.min(e.clientY - sRect.top, sRect.height - mRect.height - 8);
  menu.style.left = Math.max(8, x) + 'px';
  menu.style.top = Math.max(8, y) + 'px';
}, true);

$('#operation-dialog').addEventListener('cancel', e => {
  const menuOpen = !$('#term-context-menu').classList.contains('hidden');
  const pasteOpen = !$('#term-paste-box').classList.contains('hidden');
  if (menuOpen || pasteOpen) {
    e.preventDefault();
    hideTermContextMenu();
    hideTermPasteBox();
  }
});

document.addEventListener('pointerdown', e => {
  const menu = $('#term-context-menu');
  if (menu && !menu.classList.contains('hidden') && !menu.contains(e.target)) {
    hideTermContextMenu();
  }
});

$('#term-context-menu').onclick = async e => {
  const btn = e.target.closest('[data-term-menu]');
  if (!btn || btn.disabled) return;
  const action = btn.dataset.termMenu;
  hideTermContextMenu();
  if (action === 'copy') await copyTerminalSelection();
  else if (action === 'paste') await pasteToTerminalFromUi();
  else if (action === 'select-all') { xterm?.selectAll(); xterm?.focus(); }
  else if (action === 'sigint') {
    if (termWs && termWs.readyState === WebSocket.OPEN) termWs.send(textEncoder.encode('\x03'));
    xterm?.focus();
  } else if (action === 'clear') { xterm?.clear(); xterm?.focus(); }
};

$('#term-copy').onclick = copyTerminalSelection;
$('#term-paste').onclick = pasteToTerminalFromUi;
$('#term-paste-close').onclick = hideTermPasteBox;
$('#term-paste-cancel').onclick = hideTermPasteBox;
$('#term-paste-confirm').onclick = () => {
  const text = $('#term-paste-input').value;
  hideTermPasteBox();
  if (text) pasteTextToTerminal(text);
};
$('#term-paste-input').addEventListener('keydown', e => {
  if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); hideTermPasteBox(); }
  else if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    $('#term-paste-confirm').click();
  }
});

$('#term-reconnect').onclick = connectTerminal;
$('#term-clear').onclick = () => xterm?.clear();
$('#term-font-dec').onclick = () => {
  termFontSize = Math.max(11, termFontSize - 1);
  localStorage.setItem('sp_term_font_size', String(termFontSize));
  $('#term-font-label').textContent = termFontSize + 'px';
  if (xterm) { xterm.options.fontSize = termFontSize; fitTerminal(); }
};
$('#term-font-inc').onclick = () => {
  termFontSize = Math.min(20, termFontSize + 1);
  localStorage.setItem('sp_term_font_size', String(termFontSize));
  $('#term-font-label').textContent = termFontSize + 'px';
  if (xterm) { xterm.options.fontSize = termFontSize; fitTerminal(); }
};
$('#term-help-btn').onclick = () => {
  toast('复制：划选后按 Ctrl+C / 右键；粘贴：Ctrl+V 或点“粘贴”；中断：未选中按 Ctrl+C');
  xterm?.focus();
};
$('#term-send-snippet').onclick = () => {
  const cmd = $('#term-snippet-select').value;
  if (!cmd) return toast('请先选择命令片段');
  if (!termWs || termWs.readyState !== WebSocket.OPEN) return toast('终端尚未连接');
  termWs.send(textEncoder.encode(cmd + '\n'));
  xterm?.focus();
};

// --- Visual SFTP / Windows File Browser ---
function joinRemotePath(base, name, isWin) {
  if (isWin) {
    if (!base) return name;
    return base.endsWith('\\') ? base + name : base + '\\' + name;
  }
  return base === '/' ? '/' + name : base.replace(/\/+$/, '') + '/' + name;
}

function renderBreadcrumbs(path) {
  if (isWinHost(selected)) {
    let html = `<button type="button" data-crumb="">此电脑 (盘符)</button>`;
    if (path) {
      const parts = path.replace(/\//g, '\\').split('\\').filter(Boolean);
      let acc = '';
      for (let i = 0; i < parts.length; i++) {
        acc = i === 0 ? parts[0] + '\\' : (acc.endsWith('\\') ? acc + parts[i] : acc + '\\' + parts[i]);
        html += `<span>\\</span><button type="button" data-crumb="${escapeHtml(acc)}">${escapeHtml(parts[i])}</button>`;
      }
    }
    $('#sftp-breadcrumbs').innerHTML = html;
    return;
  }
  const parts = path.split('/').filter(Boolean);
  let html = `<button type="button" data-crumb="/">/</button>`;
  let acc = '';
  for (const p of parts) {
    acc += '/' + p;
    html += `<span>/</span><button type="button" data-crumb="${escapeHtml(acc)}">${escapeHtml(p)}</button>`;
  }
  $('#sftp-breadcrumbs').innerHTML = html;
}

async function loadSftpDir(path) {
  if (!selected) return;
  const isWin = isWinHost(selected);
  const target = isWin ? (path ?? '').trim() : ((path || '/').trim() || '/');
  $('#sftp-status').textContent = '加载目录中…';
  try {
    const r = await api(`/api/servers/${selected.id}/sftp/list`, { method: 'POST', body: { remotePath: target } });
    currentSftpPath = r.path ?? '';
    $('#sftp-path').value = currentSftpPath;
    $('#sftp-up').disabled = r.parentPath == null;
    $('#sftp-up').dataset.parent = r.parentPath ?? '';
    renderBreadcrumbs(currentSftpPath);
    $('#sftp-rows').innerHTML = r.entries.length
      ? r.entries.map(e => `<tr>
          <td>
            <button type="button" class="link-button" style="display:inline-flex;align-items:center;gap:7px;padding:2px 4px" data-sftp-open="${escapeHtml(e.fullPath)}" data-is-dir="${e.isDirectory}">
              ${lineIcon(e.isDirectory ? 'folder' : 'file')}
              <span>${escapeHtml(e.name)}${e.isSymlink ? ' →' : ''}</span>
            </button>
          </td>
          <td>${e.isDirectory ? '—' : fmtBytes(e.size)}</td>
          <td class="mono" style="font-size:12px">${escapeHtml(e.permissions)}</td>
          <td style="font-size:12px">${fmtDate(e.modifiedAt)}</td>
          <td>
            <div class="row-actions">
              ${!e.isDirectory ? `<button type="button" class="link-button" data-sftp-edit="${escapeHtml(e.fullPath)}">编辑</button><a class="link-button secondary-action" href="/api/servers/${selected.id}/sftp/download?path=${encodeURIComponent(e.fullPath)}">下载</a>` : ''}
              <button type="button" class="link-button secondary-action" data-sftp-rename="${escapeHtml(e.fullPath)}" data-name="${escapeHtml(e.name)}">重命名</button>
              <button type="button" class="link-button danger" data-sftp-del="${escapeHtml(e.fullPath)}" data-is-dir="${e.isDirectory}">删除</button>
            </div>
          </td>
        </tr>`).join('')
      : '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:26px">目录为空</td></tr>';
    $('#sftp-status').textContent = `共 ${r.entries.length} 项。支持拖拽文件到此区域直接上传。`;
  } catch (err) {
    $('#sftp-status').textContent = err.message;
    toast(err.message);
  }
}

$('#sftp-go').onclick = () => loadSftpDir($('#sftp-path').value);
$('#sftp-path').addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); loadSftpDir($('#sftp-path').value); } });
$('#sftp-refresh').onclick = () => loadSftpDir(currentSftpPath);
$('#sftp-up').onclick = () => { if (!$('#sftp-up').disabled) loadSftpDir($('#sftp-up').dataset.parent); };
$('#sftp-breadcrumbs').onclick = e => {
  const b = e.target.closest('button[data-crumb]');
  if (b) loadSftpDir(b.dataset.crumb);
};

$('#sftp-mkdir').onclick = async () => {
  if (!selected) return;
  const isWin = isWinHost(selected);
  if (isWin && !currentSftpPath) return toast('请先进入某个盘符目录后再新建文件夹');
  const name = prompt('输入新文件夹名称：');
  if (!name || !name.trim()) return;
  const full = joinRemotePath(currentSftpPath, name.trim(), isWin);
  try {
    await api(`/api/servers/${selected.id}/sftp/mkdir`, { method: 'POST', body: { remotePath: full } });
    toast('目录已创建');
    await loadSftpDir(currentSftpPath);
  } catch (err) { toast(err.message); }
};

async function directUploadFile(file) {
  if (!selected || !file) return;
  const form = new FormData();
  form.append('file', file);
  form.append('directory', currentSftpPath);
  form.append('overwrite', 'true');
  $('#sftp-status').textContent = `正在上传 ${file.name}…`;
  try {
    const r = await api(`/api/servers/${selected.id}/sftp/upload`, { method: 'POST', body: form });
    toast(`已上传 ${file.name} (${fmtBytes(r.bytes)})`);
    await loadSftpDir(currentSftpPath);
  } catch (err) {
    $('#sftp-status').textContent = err.message;
    toast(err.message);
  }
}

$('#sftp-direct-file').onchange = async e => {
  const f = e.target.files[0];
  e.target.value = '';
  if (f) await directUploadFile(f);
};

const dropzone = $('#sftp-dropzone');
dropzone.addEventListener('dragover', e => { e.preventDefault(); dropzone.classList.add('dragover'); });
dropzone.addEventListener('dragleave', () => dropzone.classList.remove('dragover'));
dropzone.addEventListener('drop', async e => {
  e.preventDefault();
  dropzone.classList.remove('dragover');
  for (const f of [...(e.dataTransfer?.files || [])]) await directUploadFile(f);
});

async function openInlineEditor(remotePath) {
  if (!selected) return;
  editorPath = remotePath;
  textIncomplete = true;
  $('#editor-file-path').textContent = remotePath;
  $('#editor-meta').textContent = '读取中…';
  $('#text-result').textContent = '';
  $('#text-append').checked = false;
  $('#sftp-editor').classList.remove('hidden');
  try {
    const r = await api(`/api/servers/${selected.id}/read-file`, { method: 'POST', body: { remotePath, offset: 0, length: 524288 } });
    textIncomplete = r.isBinary || r.nextOffset != null;
    if (r.isBinary) {
      $('#text-content').value = '';
      $('#editor-meta').textContent = '二进制文件，请直接下载。';
    } else {
      $('#text-content').value = r.content;
      $('#editor-meta').textContent = `${fmtBytes(r.size)}${textIncomplete ? '（未完整读取，仅支持追加写入）' : ''}`;
    }
  } catch (err) {
    $('#editor-meta').textContent = err.message;
  }
}

$('#close-editor').onclick = () => $('#sftp-editor').classList.add('hidden');
$('#write-text').onclick = async e => {
  if (!selected || !editorPath) return;
  const append = $('#text-append').checked;
  if (textIncomplete && !append) return toast('文件未完整读取，不能覆盖写入');
  if (!confirm(`确认${append ? '追加到' : '覆盖保存'} ${editorPath}？`)) return;
  e.target.disabled = true;
  try {
    const r = await api(`/api/servers/${selected.id}/write-file`, { method: 'POST', body: { remotePath: editorPath, content: $('#text-content').value, append } });
    $('#text-result').textContent = `已写入 ${fmtBytes(r.bytes)}${r.appended ? '（追加）' : ''}。`;
    toast('文件已保存');
    await loadSftpDir(currentSftpPath);
  } catch (err) {
    $('#text-result').textContent = err.message;
  } finally { e.target.disabled = false; }
};

$('#sftp-rows').onclick = async e => {
  const openBtn = e.target.closest('[data-sftp-open]');
  if (openBtn) {
    const path = openBtn.dataset.sftpOpen;
    if (openBtn.dataset.isDir === 'true') await loadSftpDir(path);
    else await openInlineEditor(path);
    return;
  }
  const editBtn = e.target.closest('[data-sftp-edit]');
  if (editBtn) { await openInlineEditor(editBtn.dataset.sftpEdit); return; }

  const renBtn = e.target.closest('[data-sftp-rename]');
  if (renBtn) {
    const oldPath = renBtn.dataset.sftpRename;
    const nextName = prompt('输入新名称：', renBtn.dataset.name);
    if (!nextName || !nextName.trim() || nextName.trim() === renBtn.dataset.name) return;
    const isWin = isWinHost(selected);
    const sep = isWin ? '\\' : '/';
    const lastSep = oldPath.lastIndexOf(sep);
    const parent = lastSep >= 0 ? oldPath.slice(0, lastSep) : (isWin ? '' : '/');
    const newPath = joinRemotePath(isWin && /^[A-Za-z]:$/.test(parent) ? parent + '\\' : (parent || '/'), nextName.trim(), isWin);
    try {
      await api(`/api/servers/${selected.id}/sftp/rename`, { method: 'POST', body: { oldPath, newPath } });
      toast('已重命名');
      await loadSftpDir(currentSftpPath);
    } catch (err) { toast(err.message); }
    return;
  }

  const delBtn = e.target.closest('[data-sftp-del]');
  if (delBtn) {
    const path = delBtn.dataset.sftpDel;
    const kind = delBtn.dataset.isDir === 'true' ? '空目录' : '文件';
    if (!confirm(`确认删除远端${kind}「${path}」？`)) return;
    try {
      await api(`/api/servers/${selected.id}/sftp/delete`, { method: 'POST', body: { remotePath: path } });
      toast('已删除');
      await loadSftpDir(currentSftpPath);
    } catch (err) { toast(err.message); }
  }
};

// --- Command Execution ---
$('#cmd-snippet-select').onchange = e => {
  if (e.target.value) $('#command-input').value = e.target.value;
};

$('#copy-command-result').onclick = () => copyText($('#command-result').textContent, '输出已复制');

$('#run-command').onclick = async e => {
  if (!selected) return;
  const command = $('#command-input').value;
  if (!command.trim()) return toast('请输入命令');
  e.target.disabled = true;
  $('#command-result').textContent = '正在执行，请稍候…';
  const shell = isWinHost(selected) ? ($('#command-shell')?.value || 'cmd') : null;
  try {
    const r = await runWithGuard(
      confirmDangerous => api(`/api/servers/${selected.id}/execute`, {
        method: 'POST',
        body: { command, timeoutSeconds: Number($('#command-timeout').value), confirmDangerous, shell }
      }),
      command,
      `${selected.name} (${selected.host})`
    );
    $('#command-result').textContent = `退出码: ${r.exitCode ?? '未知'}${r.exitSignal ? '  信号: ' + r.exitSignal : ''}${r.outputTruncated ? '  [输出已截断]' : ''}\n\n${r.stdout}${r.stderr ? '\n[stderr]\n' + r.stderr : ''}`;
  } catch (err) {
    $('#command-result').textContent = err.message;
  } finally { e.target.disabled = false; }
};

// --- Windows Native Operations Tab (Services, Processes, Ports, Events, Tasks) ---
async function loadWindowsOpsSub(sub) {
  if (!selected || !isWinHost(selected)) return;
  activeWinSubTab = sub;
  $$('[data-win-sub]').forEach(b => b.classList.toggle('active', b.dataset.winSub === sub));
  const isEv = sub === 'events';
  $('#win-event-log')?.classList.toggle('hidden', !isEv);
  $('#win-event-level')?.classList.toggle('hidden', !isEv);
  const filter = ($('#win-ops-filter')?.value || '').trim();
  const statusEl = $('#win-ops-status');
  const headEl = $('#win-ops-head');
  const rowsEl = $('#win-ops-rows');
  statusEl.textContent = '加载中…';
  rowsEl.innerHTML = '';

  try {
    if (sub === 'services') {
      headEl.innerHTML = '<tr><th>服务名</th><th>显示名称</th><th>状态</th><th>启动类型</th><th>操作</th></tr>';
      const qs = filter ? `?unit=${encodeURIComponent(filter)}` : '';
      const r = await api(`/api/servers/${selected.id}/services${qs}`);
      const units = r.units || [];
      statusEl.textContent = `共 ${units.length} 个 Windows 服务`;
      rowsEl.innerHTML = units.slice(0, 300).map(u => `<tr>
        <td class="mono" style="font-size:12px">${escapeHtml(u.unit)}</td>
        <td>${escapeHtml(u.description)}</td>
        <td><span class="badge ${u.active === 'active' ? 'ok' : ''}">${escapeHtml(u.sub)}</span></td>
        <td style="font-size:12px">${escapeHtml(u.load)}</td>
        <td><div class="row-actions">
          ${u.active !== 'active' ? `<button type="button" class="link-button" data-win-svc="${escapeHtml(u.unit)}" data-act="start">启动</button>` : `<button type="button" class="link-button" data-win-svc="${escapeHtml(u.unit)}" data-act="restart">重启</button><button type="button" class="link-button danger" data-win-svc="${escapeHtml(u.unit)}" data-act="stop">停止</button>`}
        </div></td>
      </tr>`).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:20px">无匹配服务</td></tr>';
    } else if (sub === 'processes') {
      headEl.innerHTML = '<tr><th>PID</th><th>进程名</th><th>内存 (MB)</th><th>CPU (s)</th><th>路径</th><th>操作</th></tr>';
      const qs = new URLSearchParams({ limit: '100' });
      if (filter) qs.set('filter', filter);
      const r = await api(`/api/servers/${selected.id}/processes?${qs}`);
      const list = r.processes || [];
      statusEl.textContent = `共 ${list.length} 个进程（按内存降序）`;
      rowsEl.innerHTML = list.map(p => `<tr>
        <td class="mono">${p.pid}</td>
        <td><strong>${escapeHtml(p.name)}</strong>${p.windowTitle ? `<div class="footnote" style="margin:0">${escapeHtml(p.windowTitle)}</div>` : ''}</td>
        <td class="mono">${p.memoryMb}</td>
        <td class="mono">${p.cpuSeconds}</td>
        <td class="mono" style="font-size:11.5px;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(p.path || '')}">${escapeHtml(p.path || '—')}</td>
        <td><button type="button" class="link-button danger" data-win-kill="${p.pid}" data-name="${escapeHtml(p.name)}">结束</button></td>
      </tr>`).join('') || '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px">无匹配进程</td></tr>';
    } else if (sub === 'ports') {
      headEl.innerHTML = '<tr><th>协议</th><th>本地地址</th><th>远端地址</th><th>状态</th><th>PID / 进程</th></tr>';
      const qs = filter ? `?filter=${encodeURIComponent(filter)}` : '';
      const r = await api(`/api/servers/${selected.id}/ports${qs}`);
      const list = r.ports || [];
      statusEl.textContent = `共 ${list.length} 条 TCP/UDP 端口记录`;
      rowsEl.innerHTML = list.slice(0, 400).map(p => `<tr>
        <td><span class="badge">${escapeHtml(p.protocol)}</span></td>
        <td class="mono" style="font-size:12px">${escapeHtml(p.localAddress)}:${p.localPort}</td>
        <td class="mono" style="font-size:12px">${escapeHtml(p.remoteAddress)}:${p.remotePort}</td>
        <td><span class="badge ${p.state === 'Listen' ? 'ok' : ''}">${escapeHtml(p.state)}</span></td>
        <td style="font-size:12px" title="${escapeHtml(p.executablePath || '')}"><span class="mono">${p.pid}</span> · ${escapeHtml(p.processName)}</td>
      </tr>`).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:20px">无匹配端口</td></tr>';
    } else if (sub === 'events') {
      headEl.innerHTML = '<tr><th>时间</th><th>级别</th><th>来源 / ID</th><th>详情</th></tr>';
      const qs = new URLSearchParams({ logName: $('#win-event-log')?.value || 'System', maxCount: '60' });
      const lv = $('#win-event-level')?.value;
      if (lv) qs.set('level', lv);
      if (filter) qs.set('provider', filter);
      const r = await api(`/api/servers/${selected.id}/event-logs?${qs}`);
      const list = r.events || [];
      statusEl.textContent = `${r.logName} 日志最近 ${list.length} 条`;
      rowsEl.innerHTML = list.map(ev => `<tr>
        <td class="mono" style="font-size:11.5px;white-space:nowrap">${escapeHtml(ev.timeCreated)}</td>
        <td><span class="badge ${/error|critical|错误|严重/i.test(ev.level) ? 'danger' : (/warn|警告/i.test(ev.level) ? 'warn' : '')}">${escapeHtml(ev.level)}</span></td>
        <td style="font-size:12px">${escapeHtml(ev.provider)} <span class="mono">#${ev.eventId}</span></td>
        <td style="font-size:12px;max-width:420px;word-break:break-word">${escapeHtml(ev.message)}</td>
      </tr>`).join('') || '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:20px">无匹配事件日志</td></tr>';
    } else if (sub === 'tasks') {
      headEl.innerHTML = '<tr><th>任务名</th><th>状态</th><th>下次运行</th><th>上次结果</th><th>操作</th></tr>';
      const qs = filter ? `?filter=${encodeURIComponent(filter)}` : '';
      const r = await api(`/api/servers/${selected.id}/tasks${qs}`);
      const list = r.tasks || [];
      statusEl.textContent = `共 ${list.length} 个计划任务`;
      rowsEl.innerHTML = list.map(t => `<tr>
        <td class="mono" style="font-size:12px" title="${escapeHtml(t.taskToRun)}">${escapeHtml(t.name)}</td>
        <td><span class="badge">${escapeHtml(t.status)}</span></td>
        <td style="font-size:12px">${escapeHtml(t.nextRunTime)}</td>
        <td class="mono" style="font-size:12px">${escapeHtml(t.lastResult)}</td>
        <td><div class="row-actions">
          <button type="button" class="link-button" data-win-task="${escapeHtml(t.name)}" data-act="run">运行</button>
          <button type="button" class="link-button" data-win-task="${escapeHtml(t.name)}" data-act="enable">启用</button>
          <button type="button" class="link-button danger" data-win-task="${escapeHtml(t.name)}" data-act="disable">禁用</button>
        </div></td>
      </tr>`).join('') || '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:20px">无匹配计划任务</td></tr>';
    }
  } catch (err) {
    statusEl.textContent = err.message;
    toast(err.message);
  }
}

$$('[data-win-sub]').forEach(b => b.onclick = () => loadWindowsOpsSub(b.dataset.winSub));
$('#win-ops-refresh')?.addEventListener('click', () => loadWindowsOpsSub(activeWinSubTab));
$('#win-event-log')?.addEventListener('change', () => loadWindowsOpsSub('events'));
$('#win-event-level')?.addEventListener('change', () => loadWindowsOpsSub('events'));
$('#win-ops-filter')?.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); loadWindowsOpsSub(activeWinSubTab); } });
$('#win-ops-rows')?.addEventListener('click', async e => {
  if (!selected) return;
  const svcBtn = e.target.closest('[data-win-svc]');
  if (svcBtn) {
    const serviceName = svcBtn.dataset.winSvc, action = svcBtn.dataset.act;
    if (!confirm(`确认对服务「${serviceName}」执行 ${action}？`)) return;
    try {
      const r = await api(`/api/servers/${selected.id}/services/control`, { method: 'POST', body: { serviceName, action, confirmDangerous: true } });
      toast(r.message || '操作成功');
      await loadWindowsOpsSub('services');
    } catch (err) { toast(err.message); }
    return;
  }
  const killBtn = e.target.closest('[data-win-kill]');
  if (killBtn) {
    const pid = Number(killBtn.dataset.winKill), name = killBtn.dataset.name;
    if (!confirm(`确认强制结束进程「${name}」(PID ${pid})？`)) return;
    try {
      const r = await api(`/api/servers/${selected.id}/processes/kill`, { method: 'POST', body: { pid, confirmDangerous: true } });
      toast(r.message || '进程已终止');
      await loadWindowsOpsSub('processes');
    } catch (err) { toast(err.message); }
    return;
  }
  const taskBtn = e.target.closest('[data-win-task]');
  if (taskBtn) {
    const taskName = taskBtn.dataset.winTask, action = taskBtn.dataset.act;
    if (!confirm(`确认对计划任务「${taskName}」执行 ${action}？`)) return;
    try {
      const r = await api(`/api/servers/${selected.id}/tasks/control`, { method: 'POST', body: { taskName, action, confirmDangerous: true } });
      toast(r.message || '操作成功');
      await loadWindowsOpsSub('tasks');
    } catch (err) { toast(err.message); }
  }
});

// --- Background Jobs (Kill + Auto Poll + Cleanup) ---
function stopJobPoll() {
  if (jobPollTimer) { clearInterval(jobPollTimer); jobPollTimer = null; }
  $('#job-auto-poll').checked = false;
}

async function fetchJobStatus(incremental = false) {
  if (!selected) return;
  const jobId = $('#job-id').value.trim();
  if (!jobId) return;
  try {
    const qs = incremental && jobPollOffset != null ? `?offset=${jobPollOffset}` : '';
    const r = await api(`/api/servers/${selected.id}/jobs/${encodeURIComponent(jobId)}${qs}`);
    if (!incremental || jobPollOffset == null) {
      jobBufferText = r.output || '';
    } else if (r.output) {
      jobBufferText += r.output;
    }
    jobPollOffset = r.offset + new TextEncoder().encode(r.output || '').length;
    $('#job-output').textContent = `状态: ${r.status}   退出码: ${r.exitCode ?? '—'}   开始: ${r.startedAt ?? '—'}   总字节: ${r.totalBytes}\n\n${jobBufferText}`;
    $('#job-output').scrollTop = $('#job-output').scrollHeight;
    if (r.status !== 'running' && jobPollTimer) {
      stopJobPoll();
      await loadJobs();
    }
  } catch (err) {
    $('#job-output').textContent = err.message;
    stopJobPoll();
  }
}

$('#show-job').onclick = () => {
  jobPollOffset = null;
  jobBufferText = '';
  fetchJobStatus(false);
};

$('#job-auto-poll').onchange = e => {
  if (e.target.checked) {
    if (!$('#job-id').value.trim()) { e.target.checked = false; return toast('请先选择或输入任务 ID'); }
    jobPollOffset = null;
    fetchJobStatus(false);
    jobPollTimer = setInterval(() => fetchJobStatus(true), 2000);
  } else {
    stopJobPoll();
  }
};

$('#start-job').onclick = async e => {
  if (!selected) return;
  const command = $('#job-command').value;
  if (!command.trim()) return toast('请输入后台命令');
  e.target.disabled = true;
  $('#job-result').textContent = '正在启动…';
  try {
    const r = await runWithGuard(
      confirmDangerous => api(`/api/servers/${selected.id}/jobs`, {
        method: 'POST',
        body: { command, timeoutSeconds: Number($('#job-timeout').value), confirmDangerous }
      }),
      command,
      `${selected.name} (${selected.host})`
    );
    $('#job-id').value = r.jobId;
    $('#job-result').textContent = `已启动 jobId=${r.jobId}`;
    toast('后台任务已启动');
    await loadJobs();
    $('#job-auto-poll').checked = true;
    $('#job-auto-poll').dispatchEvent(new Event('change'));
  } catch (err) { $('#job-result').textContent = err.message; }
  finally { e.target.disabled = false; }
};

$('#kill-job').onclick = async e => {
  if (!selected) return;
  const jobId = $('#job-id').value.trim();
  if (!jobId) return toast('请先选择任务 ID');
  if (!confirm(`确认终止后台任务 ${jobId}？`)) return;
  e.target.disabled = true;
  try {
    const r = await api(`/api/servers/${selected.id}/jobs/${encodeURIComponent(jobId)}/kill`, { method: 'POST' });
    $('#job-result').textContent = r.message;
    toast(r.message);
    await loadJobs();
    await fetchJobStatus(false);
  } catch (err) { toast(err.message); }
  finally { e.target.disabled = false; }
};

$('#cleanup-jobs').onclick = async e => {
  if (!selected) return;
  if (!confirm('清理该主机上所有已结束的后台任务日志目录？')) return;
  e.target.disabled = true;
  try {
    const r = await api(`/api/servers/${selected.id}/jobs/cleanup`, { method: 'POST', body: { olderThanHours: 0 } });
    toast(r.message);
    await loadJobs();
  } catch (err) { toast(err.message); }
  finally { e.target.disabled = false; }
};

$('#refresh-jobs').onclick = loadJobs;

async function loadJobs() {
  if (!selected) return;
  try {
    const r = await api(`/api/servers/${selected.id}/jobs`);
    $('#job-table-rows').innerHTML = r.jobs.length
      ? r.jobs.map(j => {
          const cls = j.state === 'running' ? 'blue' : (j.state === 'killed' ? 'warn' : (j.exitCode === 0 ? 'ok' : 'danger'));
          return `<tr>
            <td class="mono" style="font-size:11.5px">${escapeHtml(j.jobId.slice(0, 12))}…</td>
            <td><span class="badge ${cls}">${escapeHtml(j.state)}</span></td>
            <td>${j.exitCode ?? '—'}</td>
            <td class="audit-detail-cell" title="${escapeHtml(j.command)}">${escapeHtml(j.command)}</td>
            <td>
              <div class="row-actions">
                <button type="button" class="link-button" data-job-pick="${j.jobId}">查看</button>
                ${j.state !== 'running' ? `<button type="button" class="link-button danger" data-job-del="${j.jobId}">删除</button>` : ''}
              </div>
            </td>
          </tr>`;
        }).join('')
      : '<tr><td colspan="5" style="text-align:center;color:var(--muted);padding:18px">暂无后台任务</td></tr>';
  } catch (err) {
    $('#job-table-rows').innerHTML = `<tr><td colspan="5" class="error">${escapeHtml(err.message)}</td></tr>`;
  }
}

$('#job-table-rows').onclick = async e => {
  const pick = e.target.closest('[data-job-pick]');
  if (pick) {
    $('#job-id').value = pick.dataset.jobPick;
    jobPollOffset = null;
    await fetchJobStatus(false);
    return;
  }
  const del = e.target.closest('[data-job-del]');
  if (del) {
    try {
      await api(`/api/servers/${selected.id}/jobs/${encodeURIComponent(del.dataset.jobDel)}`, { method: 'DELETE' });
      toast('已删除任务记录');
      await loadJobs();
    } catch (err) { toast(err.message); }
  }
};

// --- Server Snapshot Tab ---
function renderSnapshotTab() {
  if (!selected) return;
  const s = snapshots.get(selected.id);
  if (!s) {
    $('#snap-checked-at').textContent = '尚未采集该主机状态';
    $('#snap-content').innerHTML = '<div class="empty"><p>点击右上角“立即采集状态”获取 CPU、内存、磁盘、监听端口与服务信息。</p></div>';
    return;
  }
  $('#snap-checked-at').textContent = `采集时间：${fmtDate(s.checkedAt)} · 网络延迟 ${s.latencyMs}ms`;
  if (!s.online) {
    $('#snap-content').innerHTML = `<div class="empty"><strong style="color:var(--danger)">主机离线或连接失败</strong><p>${escapeHtml(s.error || '')}</p></div>`;
    return;
  }
  const gauge = (title, pct, sub) => {
    const w = pct == null ? 0 : Math.min(100, Math.max(0, pct));
    return `<div class="snap-card">
      <small>${title}</small>
      <strong>${pct == null ? '—' : pct.toFixed(1) + '%'}</strong>
      <div class="res-track" style="height:7px;margin-bottom:8px"><div class="res-fill ${barClass(pct)}" style="width:${w}%"></div></div>
      <div class="footnote" style="margin:0">${escapeHtml(sub)}</div>
    </div>`;
  };
  const swapCardPct = s.swapTotalMb === 0 ? 0 : s.swapPercent;
  const swapCardSub = s.swapTotalMb == null
    ? '—'
    : (s.swapTotalMb === 0 ? '未启用 Swap' : `${fmtMemMb(s.swapUsedMb)} / ${fmtMemMb(s.swapTotalMb)} (${s.swapUsedMb} / ${s.swapTotalMb} MB)`);
  const netCard = s.netRxBytesPerSec != null || s.netRxTotalBytes != null
    ? `<div class="snap-card">
        <small>实时网速 &amp; 开机累计流量</small>
        <strong style="font-size:17px">↓ ${fmtRate(s.netRxBytesPerSec)} · ↑ ${fmtRate(s.netTxBytesPerSec)}</strong>
        <div class="footnote" style="margin:0">累计入站 ${fmtBytes(s.netRxTotalBytes)} · 出站 ${fmtBytes(s.netTxTotalBytes)}</div>
      </div>`
    : '';
  const mountsHtml = (s.disks && s.disks.length)
    ? `<div class="field-title">磁盘挂载点 (${s.disks.length})</div><div class="mount-grid">${s.disks.map(d => {
        const w = Math.min(100, Math.max(0, d.percent || 0));
        return `<div class="mount-card">
          <div class="mount-card-head"><span class="mono">${escapeHtml(d.mountPoint)}</span><span>${d.percent.toFixed(1)}%</span></div>
          <div class="res-track" style="width:100%;height:6px;margin-bottom:6px"><div class="res-fill ${barClass(d.percent)}" style="width:${w}%"></div></div>
          <div class="footnote" style="margin:0">${fmtDiskSize(d.usedMb, null)} / ${fmtDiskSize(d.totalMb, null)} · 可用 ${fmtDiskSize(d.availMb, null)} (${escapeHtml(d.filesystem)})</div>
        </div>`;
      }).join('')}</div>`
    : '';
  const expInfo = getExpiryInfo(selected.expiresAt);
  const assetText = [
    selected.provider,
    selected.region,
    selected.expiresAt ? `到期 ${selected.expiresAt}${expInfo ? ` (${expInfo.text})` : ''}` : '',
    [selected.renewalPrice, fmtBillingCycle(selected.billingCycle)].filter(Boolean).join(' '),
    selected.trafficLimitGb ? `月限额 ${selected.trafficLimitGb}G${selected.trafficResetDay ? ` (每月${selected.trafficResetDay}日重置)` : ''}` : ''
  ].filter(Boolean).join(' · ');
  $('#snap-content').innerHTML = `
    <div class="snap-grid">
      ${gauge('CPU 使用率', s.cpuPercent, `${s.cpuCores ?? '?'} 核心 · 负载 ${s.loadAverage || '—'}`)}
      ${gauge('内存使用率', s.memPercent, s.memTotalMb ? `${fmtMemMb(s.memUsedMb)} / ${fmtMemMb(s.memTotalMb)} (${s.memUsedMb} / ${s.memTotalMb} MB)` : '—')}
      ${gauge('Swap 交换分区', swapCardPct, swapCardSub)}
      ${gauge('根分区磁盘', s.diskPercent, (s.diskTotalMb || s.diskTotalGb) ? `${fmtDiskSize(s.diskUsedMb, s.diskUsedGb)} / ${fmtDiskSize(s.diskTotalMb, s.diskTotalGb)}` : '—')}
      ${netCard}
    </div>
    ${mountsHtml}
    <div class="snap-meta">
      <div><span>主机名</span><strong>${escapeHtml(s.hostname || '—')}</strong></div>
      <div><span>系统</span><strong>${escapeHtml(s.osName || '—')} (${escapeHtml(s.kernel || '—')})</strong></div>
      <div><span>运行时间</span><strong>${escapeHtml(s.uptime || '—')}</strong></div>
      <div><span>Docker 容器</span><strong>${s.dockerTotal != null ? `运行中 ${s.dockerRunning} / 共 ${s.dockerTotal}` : '未安装或无权限'}</strong></div>
      <div><span>失败 Systemd 服务</span><strong>${s.failedServices > 0 ? `<button type="button" class="badge danger" id="snap-failed-services-btn">${s.failedServices} · 点击查看</button>` : (s.failedServices != null ? s.failedServices : '—')}</strong></div>
      <div><span>TCP 监听端口 (${s.listeningPortsCount ?? 0})</span><strong class="mono">${escapeHtml(s.listeningPorts || '—')}</strong></div>
      ${assetText ? `<div style="grid-column:1 / -1"><span>VPS 资产</span><strong>${escapeHtml(assetText)}</strong></div>` : ''}
    </div>`;
  $('#snap-failed-services-btn')?.addEventListener('click', () => { if (selected) openFailedServicesDialog(selected); });
}

$('#refresh-one-snapshot').onclick = async e => {
  if (!selected) return;
  e.target.disabled = true;
  try {
    const s = await api(`/api/servers/${selected.id}/snapshot`, { method: 'POST' });
    snapshots.set(s.serverId, s);
    renderSnapshotTab();
    renderServers();
    updateMetrics();
    toast('状态采集完成');
  } catch (err) { toast(err.message); }
  finally { e.target.disabled = false; }
};

// --- Staging Transfer Tab ---
async function loadStagingDatalist() {
  try {
    const rows = await api('/api/files');
    $('#staging-datalist').innerHTML = rows.map(f => `<option value="${escapeHtml(f.name)}"></option>`).join('');
  } catch {}
}

async function transfer(direction, b) {
  if (!selected) return;
  const stagingFile = $('#transfer-file').value, remotePath = $('#transfer-path').value;
  b.disabled = true;
  $('#transfer-result').textContent = '传输中…';
  try {
    await api(`/api/servers/${selected.id}/${direction}`, { method: 'POST', body: { stagingFile, remotePath } });
    $('#transfer-result').textContent = '传输完成。';
    toast('文件传输完成');
  } catch (e) { $('#transfer-result').textContent = e.message; }
  finally { b.disabled = false; }
}
$('#transfer-upload').onclick = e => transfer('upload', e.target);
$('#transfer-download').onclick = e => transfer('download', e.target);

// --- Snippets & Batch Execution ---
async function loadSnippets() {
  try {
    snippets = await api('/api/snippets');
    renderSnippets();
    populateSnippetDropdowns();
  } catch (err) { toast(err.message); }
}

function populateSnippetDropdowns() {
  const opts = '<option value="">选择命令片段…</option>' +
    snippets.map(s => `<option value="${escapeHtml(s.command)}">[${escapeHtml(s.category)}] ${escapeHtml(s.name)}</option>`).join('');
  $('#cmd-snippet-select').innerHTML = opts;
  $('#term-snippet-select').innerHTML = opts;
}

function renderSnippets() {
  const q = ($('#snippet-search').value || '').trim().toLowerCase();
  const filtered = snippets.filter(s => [s.name, s.category, s.command, s.description].some(v => (v || '').toLowerCase().includes(q)));
  $('#empty-snippets').classList.toggle('hidden', filtered.length > 0);
  $('#snippet-list').innerHTML = filtered.map(s => `<div class="snippet-item">
    <div class="snippet-item-head">
      <div><strong>${escapeHtml(s.name)}</strong> <span class="badge blue">${escapeHtml(s.category)}</span></div>
      <div class="row-actions">
        <button type="button" class="link-button" data-snip-use="${s.id}">填入批量</button>
        <button type="button" class="link-button secondary-action" data-snip-edit="${s.id}">编辑</button>
        <button type="button" class="link-button danger" data-snip-del="${s.id}">删除</button>
      </div>
    </div>
    <code>${escapeHtml(s.command)}</code>
    ${s.description ? `<div class="footnote" style="margin:0">${escapeHtml(s.description)}</div>` : ''}
  </div>`).join('');
}

$('#snippet-search').oninput = renderSnippets;

function editSnippet(s = null) {
  const f = $('#snippet-form');
  f.reset();
  $('#snippet-error').textContent = '';
  $('#snippet-dialog-title').textContent = s ? '编辑命令片段' : '新建命令片段';
  f.elements.namedItem('id').value = s?.id || '';
  f.elements.namedItem('name').value = s?.name || '';
  f.elements.namedItem('category').value = s?.category || '通用';
  f.elements.namedItem('command').value = s?.command || '';
  f.elements.namedItem('description').value = s?.description || '';
  $('#snippet-dialog').showModal();
}

$('#add-snippet').onclick = () => editSnippet();

$('#snippet-form').onsubmit = async e => {
  e.preventDefault();
  const f = e.target, id = f.elements.namedItem('id').value, b = e.submitter;
  b.disabled = true;
  $('#snippet-error').textContent = '';
  try {
    const data = Object.fromEntries(new FormData(f));
    delete data.id;
    await api('/api/snippets' + (id ? '/' + id : ''), { method: id ? 'PUT' : 'POST', body: data });
    $('#snippet-dialog').close();
    await loadSnippets();
    toast('命令片段已保存');
  } catch (err) { $('#snippet-error').textContent = err.message; }
  finally { b.disabled = false; }
};

$('#snippet-list').onclick = async e => {
  const useBtn = e.target.closest('[data-snip-use]');
  if (useBtn) {
    const s = snippets.find(x => x.id === useBtn.dataset.snipUse);
    if (s) { $('#batch-command').value = s.command; toast(`已填入「${s.name}」`); }
    return;
  }
  const editBtn = e.target.closest('[data-snip-edit]');
  if (editBtn) {
    const s = snippets.find(x => x.id === editBtn.dataset.snipEdit);
    if (s) editSnippet(s);
    return;
  }
  const delBtn = e.target.closest('[data-snip-del]');
  if (delBtn && confirm('确认删除该命令片段？')) {
    try {
      await api('/api/snippets/' + encodeURIComponent(delBtn.dataset.snipDel), { method: 'DELETE' });
      await loadSnippets();
      toast('已删除');
    } catch (err) { toast(err.message); }
  }
};

function renderBatchTargets() {
  const tags = [...new Set(servers.flatMap(s => (s.tags || '').split(',').map(t => t.trim()).filter(Boolean)))];
  $('#batch-tag-buttons').innerHTML = tags.map(t => `<button type="button" class="button secondary sm" data-pick-tag="${escapeHtml(t)}">标签: ${escapeHtml(t)}</button>`).join('');
  $('#batch-targets').innerHTML = servers.length
    ? servers.map(s => `<label class="target-chip${s.disabled ? ' is-disabled' : ''}"><input type="checkbox" name="batchServer" value="${s.id}" data-tags="${escapeHtml(s.tags || '')}" ${s.disabled ? 'disabled' : ''}>${escapeHtml(s.name)}${s.disabled ? ' <small style="display:inline;margin:0;color:var(--muted)">(已禁用)</small>' : ''}</label>`).join('')
    : '<span class="footnote">暂无可选服务器</span>';
}

$('#batch-select-all').onclick = () => $$('input[name="batchServer"]:not(:disabled)').forEach(c => c.checked = true);
$('#batch-select-none').onclick = () => $$('input[name="batchServer"]').forEach(c => c.checked = false);
$('#batch-tag-buttons').onclick = e => {
  const b = e.target.closest('[data-pick-tag]');
  if (!b) return;
  const tag = b.dataset.pickTag.toLowerCase();
  $$('input[name="batchServer"]:not(:disabled)').forEach(c => {
    const st = (c.dataset.tags || '').split(',').map(x => x.trim().toLowerCase());
    c.checked = st.includes(tag);
  });
};

$('#run-batch').onclick = async e => {
  const ids = $$('input[name="batchServer"]:checked').map(c => c.value);
  const command = $('#batch-command').value;
  if (!ids.length) return toast('请至少选择一台服务器');
  if (!command.trim()) return toast('请输入要执行的命令');
  e.target.disabled = true;
  $('#batch-summary').textContent = `正在 ${ids.length} 台服务器上并行执行…`;
  $('#batch-results').innerHTML = '';
  const targetNames = (servers || []).filter(s => ids.includes(s.id)).map(s => s.name);
  const targetLabel = targetNames.length ? `${targetNames.join('、')}（共 ${ids.length} 台）` : `${ids.length} 台服务器`;
  try {
    const r = await runWithGuard(
      confirmDangerous => api('/api/servers/batch-execute', {
        method: 'POST',
        body: { serverIds: ids, command, timeoutSeconds: Number($('#batch-timeout').value), confirmDangerous }
      }),
      command,
      targetLabel
    );
    $('#batch-summary').textContent = `完成：共 ${r.total} 台，成功 ${r.succeeded} 台，失败 ${r.failed} 台。`;
    $('#batch-results').innerHTML = r.results.map(item => `<div class="batch-card">
      <div class="batch-card-head">
        <strong>${escapeHtml(item.serverName)}</strong>
        <div>
          <span class="badge ${item.success ? 'ok' : 'danger'}">${item.success ? '成功' : '失败'}${item.exitCode != null ? ' · 退出码 ' + item.exitCode : ''}</span>
          <span class="badge">${item.durationMs}ms</span>
        </div>
      </div>
      <pre class="terminal" style="margin:0;border-radius:0;max-height:220px">${escapeHtml(item.error ? '[错误] ' + item.error : (item.stdout || '') + (item.stderr ? '\n[stderr]\n' + item.stderr : '')) || '(无输出)'}</pre>
    </div>`).join('');
  } catch (err) {
    $('#batch-summary').textContent = err.message;
  } finally { e.target.disabled = false; }
};

// --- Staging Files ---
function formatRetentionText(hours) {
  const h = Math.max(1, Math.min(168, Number(hours) || 24));
  return h % 24 === 0 ? `${h} 小时（${h / 24} 天）` : `${h} 小时`;
}

async function loadFiles() {
  try {
    const [rows, settings] = await Promise.all([
      api('/api/files'),
      api('/api/settings').catch(() => null)
    ]);
    if (settings && Number.isFinite(settings.stagingRetentionHours)) {
      stagingRetentionHours = settings.stagingRetentionHours;
    }
    const retentionEl = $('#files-retention-label');
    if (retentionEl) retentionEl.textContent = `自动清理：${formatRetentionText(stagingRetentionHours)}后过期（上限 7 天）`;
    $('#empty-files').classList.toggle('hidden', rows.length > 0);
    $('#file-rows').innerHTML = rows.map(f => `<tr>
      <td><strong>${escapeHtml(f.name)}</strong></td>
      <td>${fmtBytes(f.size)}</td>
      <td>${fmtDate(f.updatedAt)}</td>
      <td>${f.expiresAt ? fmtDate(f.expiresAt) : '-'}</td>
      <td><div class="row-actions"><a class="link-button" href="/api/files/${encodeURIComponent(f.name)}">下载</a><button class="link-button" data-file-link="${escapeHtml(f.name)}">临时链接</button><button class="link-button danger" data-file="${escapeHtml(f.name)}">删除</button></div></td>
    </tr>`).join('');
  } catch (e) { toast(e.message); }
}

$('#stage-file').onchange = async e => {
  const file = e.target.files[0];
  if (!file) return;
  try {
    const form = new FormData();
    form.append('file', file);
    await api('/api/files', { method: 'POST', body: form });
    await loadFiles();
    toast('文件已上传到暂存区');
  } catch (err) { toast(err.message); }
  finally { e.target.value = ''; }
};

$('#file-rows').onclick = async e => {
  const linkBtn = e.target.closest('[data-file-link]');
  if (linkBtn) {
    const file = linkBtn.dataset.fileLink;
    linkBtn.disabled = true;
    try {
      const res = await api(`/api/files/${encodeURIComponent(file)}/download-link`, {
        method: 'POST',
        body: { ttlSeconds: 300, singleUse: true }
      });
      let copied = false;
      if (navigator.clipboard?.writeText) {
        try { await navigator.clipboard.writeText(res.downloadUrl); copied = true; } catch {}
      }
      if (copied) {
        toast('已生成并复制单次临时下载链接（5 分钟内有效，用后即焚）');
      } else {
        window.prompt('单次临时下载链接（5 分钟内有效，下载 1 次后自动失效）：', res.downloadUrl);
      }
    } catch (err) { toast(err.message); }
    finally { linkBtn.disabled = false; }
    return;
  }
  const name = e.target.dataset.file;
  if (name && confirm(`删除暂存文件「${name}」？`)) {
    try { await api('/api/files/' + encodeURIComponent(name), { method: 'DELETE' }); await loadFiles(); }
    catch (err) { toast(err.message); }
  }
};

$('#cleanup-expired-files')?.addEventListener('click', async () => {
  try {
    const r = await api('/api/files/cleanup', { method: 'POST' });
    toast(r.removed > 0 ? `已清理 ${r.removed} 个过期文件，释放 ${fmtBytes(r.freedBytes)}` : `暂无超过 ${r.retentionHours} 小时的过期暂存文件`);
    await loadFiles();
  } catch (err) { toast(err.message); }
});

$('#clear-all-files')?.addEventListener('click', async () => {
  if (!confirm('确认立即清空暂存区中的全部文件？此操作不可恢复。')) return;
  try {
    const r = await api('/api/files/cleanup?all=true', { method: 'POST' });
    toast(r.removed > 0 ? `已清空 ${r.removed} 个暂存文件，释放 ${fmtBytes(r.freedBytes)}` : '暂存区当前为空');
    await loadFiles();
  } catch (err) { toast(err.message); }
});

const MCP_TOOLS_CATALOG = [
  { name: 'list_servers', cat: 'probe', readOnly: true, desc: '列出当前令牌权限范围内可见的全部服务器（名称、地址、标签、资产元数据，绝不返回密码或私钥）。', params: '无' },
  { name: 'test_connection', cat: 'probe', readOnly: true, desc: '测试指定服务器的 SSH 连通性、网络延迟和 SHA-256 主机指纹校验是否通过。', params: 'server' },
  { name: 'server_snapshot', cat: 'probe', readOnly: true, desc: '一键采集服务器健康快照：系统版本、内核、运行时长、CPU 核数与使用率、内存、Swap、多挂载点磁盘、实时网速、监听端口、Docker 及异常服务统计。', params: 'server' },
  { name: 'tail_log', cat: 'inspect', readOnly: true, desc: '通过 SFTP 从末尾安全追踪文本日志最后 N 行（如 Nginx/应用日志，受远端允许路径限制，拒绝二进制文件）。', params: 'server, remotePath, lines(1-2000)' },
  { name: 'docker_status', cat: 'inspect', readOnly: true, desc: '结构化查询 Docker 容器列表（ID、名称、镜像、运行状态与端口映射），无 Docker 时友好提示。', params: 'server, includeStopped, filterName?' },
  { name: 'docker_logs', cat: 'inspect', readOnly: true, desc: '安全读取指定 Docker 容器末尾日志，支持按相对时间过滤（如 10m、2h），不走任意 shell 拼接。', params: 'server, container, lines, since?' },
  { name: 'service_status', cat: 'inspect', readOnly: true, desc: '结构化列出 systemd 服务单元状态（可只查 failed 异常服务，或指定某个单元如 nginx）。', params: 'server, failedOnly, unit?' },
  { name: 'service_logs', cat: 'inspect', readOnly: true, desc: '读取指定 systemd 服务单元的最近 journalctl 系统日志（支持如 30m、2h 等时间范围）。', params: 'server, unit, lines, since?' },
  { name: 'execute_command', cat: 'exec', readOnly: false, desc: '在单台服务器上执行非交互式 SSH 命令，返回退出码、stdout 与 stderr（最长超时 1800 秒）。', params: 'server, command, timeoutSeconds?' },
  { name: 'batch_execute', cat: 'exec', readOnly: false, desc: '按标签或指定的服务器清单，并发在多台主机上同时执行同一条非交互式命令并汇总结果。', params: 'command, tag?, servers?, timeoutSeconds?' },
  { name: 'start_job', cat: 'job', readOnly: false, desc: '在远端后台启动长耗时任务（状态与输出保存在 ~/.serverpilot-jobs），断线或重启服务不丢失。', params: 'server, command, timeoutSeconds?' },
  { name: 'job_status', cat: 'job', readOnly: true, desc: '查询后台任务运行状态（running/exited/killed）、退出码，支持增量偏移或读取末尾输出。', params: 'server, jobId, offset?, tailBytes?' },
  { name: 'job_kill', cat: 'job', readOnly: false, desc: '安全终止运行中的后台任务进程组（终止前会校对进程启动时间以防 PID 复用误杀）。', params: 'server, jobId' },
  { name: 'job_list', cat: 'job', readOnly: true, desc: '列出目标服务器 ~/.serverpilot-jobs 中最近的后台任务记录。', params: 'server, limit?' },
  { name: 'job_cleanup', cat: 'job', readOnly: false, desc: '清理远端指定小时数之前已结束的历史后台任务目录以释放磁盘空间。', params: 'server, olderThanHours?' },
  { name: 'list_directory', cat: 'file', readOnly: true, desc: '通过 SFTP 浏览远端目录的文件、子目录、大小、权限和修改时间（遵循允许路径设置）。', params: 'server, remotePath' },
  { name: 'read_file', cat: 'file', readOnly: true, desc: '分页读取远端 UTF-8 文本文件（单次最大 1 MiB，整文件读完时自动附带 sha256 校验值）。', params: 'server, remotePath, offset?, length?' },
  { name: 'write_file', cat: 'file', readOnly: false, desc: '直接通过 SFTP 写入或追加 UTF-8 文本到远端文件（单次最大 2 MiB，无需 shell 引号转义）。', params: 'server, remotePath, content, append?, mode?' },
  { name: 'patch_file', cat: 'file', readOnly: false, desc: '精确替换远端文本文件中的局部片段（支持传入 read_file 返回的 expectedSha256 进行乐观锁防覆盖）。', params: 'server, remotePath, oldText, newText, replaceAll?, expectedSha256?' },
  { name: 'list_staged_files', cat: 'file', readOnly: true, desc: '列出 ServerPilot 服务端暂存区（staging）中的文件（注意：位于管理机，而非 AI 客户端本机）。', params: '无' },
  { name: 'upload_file', cat: 'file', readOnly: false, desc: '将管理机暂存区文件上传到目标服务器绝对路径（最大 512 MiB，默认禁止静默覆盖）。', params: 'server, stagingFile, remotePath, overwrite?' },
  { name: 'download_file', cat: 'file', readOnly: false, desc: '将目标服务器文件下载到管理机暂存区（最大 512 MiB，永不覆盖暂存区已有同名文件）。', params: 'server, remotePath, stagingFile' },
  { name: 'create_staged_download_link', cat: 'file', readOnly: true, desc: '为暂存区单个文件签发短时 HTTP 下载链接（默认 5 分钟、单次有效），供 AI 客户端直接 curl 拉取到本机，无需网页登录或暴露 MCP 令牌。', params: 'stagingFile, ttlSeconds?, singleUse?' }
];
let currentMcpToolCat = 'all';

function renderMcpTools(cat = currentMcpToolCat) {
  currentMcpToolCat = cat;
  $$('#mcp-tool-filters button').forEach(btn => {
    const active = btn.dataset.toolCat === cat;
    btn.classList.toggle('primary', active);
    btn.classList.toggle('secondary', !active);
  });
  const rows = cat === 'all' ? MCP_TOOLS_CATALOG : MCP_TOOLS_CATALOG.filter(t => t.cat === cat);
  const tbody = $('#mcp-tools-rows');
  if (!tbody) return;
  tbody.innerHTML = rows.map(t => `<tr>
    <td class="mono" style="white-space:nowrap;font-weight:600;color:var(--ink)">${escapeHtml(t.name)}</td>
    <td><span class="badge ${t.readOnly ? 'blue' : 'ok'}">${t.readOnly ? '只读可用' : '需读写'}</span></td>
    <td style="font-size:12.5px;line-height:1.55">${escapeHtml(t.desc)}</td>
    <td class="mono" style="font-size:11.5px;color:var(--muted)">${escapeHtml(t.params)}</td>
  </tr>`).join('');
}

$('#mcp-tool-filters').onclick = e => {
  const b = e.target.closest('[data-tool-cat]');
  if (b) renderMcpTools(b.dataset.toolCat);
};

// --- MCP Access & Tokens ---
function renderMcpSnippets(sampleToken = '<你的独立MCP令牌>') {
  const url = location.origin + '/mcp';
  $('#mcp-url').textContent = url;
  $('#mcp-snippet-codex').textContent = `[mcp_servers.serverpilot]\nurl = "${url}"\nbearer_token_env_var = "SERVERPILOT_MCP_TOKEN"\n\n# 启动 Codex 前设置环境变量：\n# export SERVERPILOT_MCP_TOKEN="${sampleToken}"`;
  $('#mcp-snippet-claude').textContent = `claude mcp add --transport http serverpilot ${url} \\\n  --header "Authorization: Bearer ${sampleToken}"`;
  $('#mcp-ai-guide').textContent = `使用 ServerPilot MCP 管理服务器时请遵守：\n1. 先调用 list_servers 获取可见服务器，优先用 server_snapshot / tail_log / docker_status / docker_logs / service_status / service_logs 只读排查；\n2. 修改配置文件前先 read_file 获取 sha256，再用 patch_file 传入 expectedSha256，避免并发覆盖；\n3. 编译/备份等耗时超过 60 秒的操作请用 start_job + job_status；\n4. list_staged_files / upload_file / download_file 操作的是管理机暂存区，非本地电脑磁盘。`;
  renderMcpTools();
}

$('#copy-mcp-prompt').onclick = () => copyText($('#mcp-ai-guide').textContent, 'AI 协作规范已复制');

$$('[data-mcp-tab]').forEach(b => b.onclick = () => {
  $$('[data-mcp-tab]').forEach(x => x.classList.toggle('active', x === b));
  $('#mcp-snippet-codex').classList.toggle('hidden', b.dataset.mcpTab !== 'codex');
  $('#mcp-snippet-claude').classList.toggle('hidden', b.dataset.mcpTab !== 'claude');
});

$('#copy-url').onclick = () => copyText($('#mcp-url').textContent, 'MCP 地址已复制');
$('#copy-new-token').onclick = () => copyText($('#new-token-value').textContent, 'MCP 令牌已复制');

async function loadTokens() {
  try {
    tokens = await api('/api/tokens');
    updateMetrics();
    $('#empty-tokens').classList.toggle('hidden', tokens.length > 0);
    $('#token-rows').innerHTML = tokens.map(t => {
      const expired = t.expiresAt && new Date(t.expiresAt) < new Date();
      const statusBadge = t.revoked ? '<span class="badge danger">已吊销</span>' : expired ? '<span class="badge warn">已过期</span>' : '<span class="badge ok">有效</span>';
      const scope = t.allowedTags ? `标签: ${escapeHtml(t.allowedTags)}` : '全部服务器';
      return `<tr>
        <td><strong>${escapeHtml(t.name)}</strong></td>
        <td class="mono">${escapeHtml(t.prefix)}</td>
        <td><span class="badge ${t.readOnly ? 'blue' : 'ok'}">${t.readOnly ? '只读' : '读写'}</span></td>
        <td>${scope}</td>
        <td style="font-size:12px"><div>过期：${t.expiresAt ? fmtDate(t.expiresAt) : '永不过期'}</div><div class="server-sub">最后使用：${t.lastUsedAt ? fmtDate(t.lastUsedAt) : '从未使用'}</div></td>
        <td>${statusBadge}</td>
        <td>
          <div class="row-actions">
            ${!t.revoked ? `<button type="button" class="link-button secondary-action" data-tok-revoke="${t.id}">吊销</button>` : ''}
            <button type="button" class="link-button danger" data-tok-del="${t.id}">删除</button>
          </div>
        </td>
      </tr>`;
    }).join('');
  } catch (err) { toast(err.message); }
}

$('#open-create-token').onclick = () => {
  $('#token-form').reset();
  $('#token-error').textContent = '';
  $('#token-dialog').showModal();
};

$('#token-form').onsubmit = async e => {
  e.preventDefault();
  const f = e.target, b = e.submitter;
  b.disabled = true;
  $('#token-error').textContent = '';
  try {
    const fd = new FormData(f);
    const days = fd.get('expiresInDays');
    const res = await api('/api/tokens', {
      method: 'POST',
      body: {
        name: fd.get('name'),
        allowedTags: fd.get('allowedTags') || '',
        readOnly: fd.get('readOnly') === 'on',
        expiresInDays: days ? Number(days) : null
      }
    });
    $('#token-dialog').close();
    $('#new-token-value').textContent = res.plainToken;
    $('#new-token-banner').classList.remove('hidden');
    renderMcpSnippets(res.plainToken);
    await loadTokens();
    toast('独立 MCP 令牌已创建');
  } catch (err) { $('#token-error').textContent = err.message; }
  finally { b.disabled = false; }
};

$('#token-rows').onclick = async e => {
  const rev = e.target.closest('[data-tok-revoke]');
  if (rev && confirm('吊销该 MCP 令牌？使用它的 AI 客户端将立即失效。')) {
    try { await api(`/api/tokens/${rev.dataset.tokRevoke}/revoke`, { method: 'POST' }); await Promise.all([loadTokens(), loadMcpClients()]); toast('令牌已吊销'); }
    catch (err) { toast(err.message); }
    return;
  }
  const del = e.target.closest('[data-tok-del]');
  if (del && confirm('永久删除该 MCP 令牌记录？')) {
    try { await api(`/api/tokens/${del.dataset.tokDel}`, { method: 'DELETE' }); await Promise.all([loadTokens(), loadMcpClients()]); toast('令牌已删除'); }
    catch (err) { toast(err.message); }
  }
};

// --- MCP Section Tabs & Client Discovery / Attribution ---
const MCP_SECTION_TABS = ['tokens', 'clients', 'tools'];
function switchMcpSection(tab) {
  const target = MCP_SECTION_TABS.includes(tab) ? tab : 'tokens';
  $$('.mcp-tab').forEach(btn => {
    const active = btn.dataset.mcpSection === target;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
  });
  $$('.mcp-tab-pane').forEach(pane => {
    pane.classList.toggle('hidden', pane.dataset.mcpPane !== target);
  });
  try { sessionStorage.setItem('sp_mcp_tab', target); } catch {}
}
$$('.mcp-tab').forEach(btn => {
  btn.addEventListener('click', () => {
    switchMcpSection(btn.dataset.mcpSection);
    if (btn.dataset.mcpSection === 'clients') loadMcpClients();
  });
});
try {
  const savedMcpTab = sessionStorage.getItem('sp_mcp_tab');
  if (savedMcpTab && MCP_SECTION_TABS.includes(savedMcpTab)) switchMcpSection(savedMcpTab);
} catch {}

async function loadMcpClients() {
  try {
    mcpClients = await api('/api/mcp-clients');
    renderMcpClients();
  } catch (err) { toast(err.message); }
}

function renderMcpClients() {
  const filter = $('#mcp-client-filter')?.value || 'all';
  const sumEl = $('#mcp-clients-summary');
  const authed = mcpClients.filter(c => c.authKind !== 'auth_failed');
  const activeCnt = authed.filter(c => c.toolCount > 0).length;
  const warnCnt = authed.filter(c => c.authKind === 'admin_password' || c.multiIpWarning || c.multiClientWarning).length;
  const failCnt = mcpClients.filter(c => c.authKind === 'auth_failed').length;
  const tabBadge = $('#mcp-tab-badge-clients');
  if (tabBadge) {
    tabBadge.textContent = String(mcpClients.length);
    tabBadge.className = `settings-tab-pill${failCnt > 0 ? ' danger' : (warnCnt > 0 ? ' warn' : (mcpClients.length > 0 ? ' ok' : ''))}`;
  }
  if (sumEl) {
    sumEl.classList.toggle('hidden', mcpClients.length === 0);
    sumEl.innerHTML = `
      <span class="badge blue">已识别客户端 ${authed.length}</span>
      <span class="badge ok">已调用工具 ${activeCnt}</span>
      ${warnCnt > 0 ? `<span class="badge warn">共用/密码提醒 ${warnCnt}</span>` : ''}
      ${failCnt > 0 ? `<span class="badge danger">401 鉴权拦截 ${failCnt}</span>` : ''}`;
  }

  const filtered = mcpClients.filter(c => {
    if (filter === 'active') return c.authKind !== 'auth_failed' && c.toolCount > 0;
    if (filter === 'handshake') return c.authKind !== 'auth_failed' && c.toolCount === 0;
    if (filter === 'warn') return c.authKind === 'admin_password' || c.multiIpWarning || c.multiClientWarning;
    if (filter === 'failed') return c.authKind === 'auth_failed';
    return true;
  });

  $('#empty-mcp-clients')?.classList.toggle('hidden', filtered.length > 0);
  $('#mcp-client-rows').innerHTML = filtered.map(c => {
    const isFail = c.authKind === 'auth_failed';
    const isAdmin = c.authKind === 'admin_password';
    const flags = [];
    if (isAdmin) flags.push('<span class="badge warn" title="建议改签独立令牌，便于按客户端单独吊销">共用管理员密码</span>');
    if (c.multiIpWarning) flags.push('<span class="badge warn" title="同一令牌出现在多个不同来源 IP，请注意排查是否串用或泄露">多 IP 共用</span>');
    if (c.multiClientWarning) flags.push('<span class="badge warn" title="同一令牌被多个不同 AI 工具共用">多工具共用</span>');
    if (c.tokenRevoked) flags.push('<span class="badge danger">令牌已吊销</span>');

    const authCell = isFail
      ? `<div><span class="badge danger">鉴权失败 (401)</span></div><div class="server-sub">${escapeHtml(c.tokenName || '无效凭证')}${c.tokenPrefix ? ' · ' + escapeHtml(c.tokenPrefix) : ''}</div>`
      : isAdmin
        ? `<div><span class="badge warn">管理员密码</span></div><div class="server-sub mono">mcp:admin</div>`
        : `<div><strong>${escapeHtml(c.tokenName || '独立令牌')}</strong></div><div class="server-sub mono">${escapeHtml(c.tokenPrefix || '')}</div>`;

    const depthBadge = isFail
      ? `<span class="badge danger">拦截 ${c.failCount} 次</span>`
      : c.toolCount > 0
        ? `<span class="badge ok">活跃调用中</span>`
        : `<span class="badge blue">已握手待命</span>`;

    const statsLine = isFail
      ? escapeHtml(c.lastMethod || '401')
      : `握手 ${c.initCount} · 清单 ${c.listCount} · 调用 ${c.toolCount}${c.lastTool ? ' · 最近 ' + escapeHtml(c.lastTool) : ''}`;

    const auditQuery = c.clientName && c.clientName !== '未声明客户端' ? c.clientName : (c.clientIp || (isAdmin ? 'mcp:admin' : c.tokenName));
    const canRevoke = c.authKind === 'token' && c.tokenId && !c.tokenRevoked;

    return `<tr>
      <td>
        <div class="mcp-client-name"><strong>${escapeHtml(c.clientName || '未声明客户端')}</strong>${c.clientVersion ? `<span class="mcp-client-ver mono">v${escapeHtml(c.clientVersion.replace(/^v/i, ''))}</span>` : ''}</div>
        ${c.userAgent ? `<div class="server-sub mono mcp-client-ua" title="${escapeHtml(c.userAgent)}">${escapeHtml(c.userAgent)}</div>` : ''}
        ${flags.length ? `<div class="mcp-client-flags">${flags.join('')}</div>` : ''}
      </td>
      <td>${authCell}</td>
      <td class="mono" style="white-space:nowrap;font-size:12px">${escapeHtml(c.clientIp || '—')}</td>
      <td>
        <div>${depthBadge}</div>
        <div class="server-sub mono" style="margin-top:3px">${statsLine}</div>
      </td>
      <td style="font-size:12px;white-space:nowrap">
        <div>最后：${fmtDate(c.lastSeenAt)}</div>
        <div class="server-sub">首次：${fmtDate(c.firstSeenAt)}</div>
      </td>
      <td>
        <div class="row-actions">
          <button type="button" class="link-button secondary-action" data-mc-audit="${escapeHtml(auditQuery)}">查审计</button>
          ${canRevoke ? `<button type="button" class="link-button danger" data-mc-revoke="${escapeHtml(c.tokenId)}">吊销令牌</button>` : ''}
          <button type="button" class="link-button" data-mc-del="${escapeHtml(c.id)}">移除</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

$('#mcp-client-filter').onchange = renderMcpClients;
$('#refresh-mcp-clients').onclick = loadMcpClients;
$('#clear-mcp-clients').onclick = async () => {
  if (!confirm('清空所有已发现的 AI 客户端溯源记录？（不影响已签发的 MCP 令牌和历史操作记录）')) return;
  try { await api('/api/mcp-clients', { method: 'DELETE' }); await loadMcpClients(); toast('已清空客户端记录'); }
  catch (err) { toast(err.message); }
};
$('#mcp-client-rows').onclick = async e => {
  const aud = e.target.closest('[data-mc-audit]');
  if (aud) {
    $('#audit-q').value = aud.dataset.mcAudit || '';
    if ($('#audit-category')) $('#audit-category').value = '';
    $('#audit-result').value = '';
    await activateView('audit', { push: true });
    return;
  }
  const rev = e.target.closest('[data-mc-revoke]');
  if (rev && confirm('吊销该客户端使用的 MCP 令牌？所有持有该令牌的 AI 工具将立即失效。')) {
    try { await api(`/api/tokens/${rev.dataset.mcRevoke}/revoke`, { method: 'POST' }); await Promise.all([loadTokens(), loadMcpClients()]); toast('令牌已吊销'); }
    catch (err) { toast(err.message); }
    return;
  }
  const del = e.target.closest('[data-mc-del]');
  if (del) {
    try { await api(`/api/mcp-clients/${del.dataset.mcDel}`, { method: 'DELETE' }); await loadMcpClients(); toast('已移除记录'); }
    catch (err) { toast(err.message); }
  }
};

// --- Enhanced Audit Log ---
function auditFilterParams() {
  const params = new URLSearchParams();
  const q = $('#audit-q').value.trim();
  const category = $('#audit-category')?.value || '';
  const result = $('#audit-result').value;
  if (q) params.set('q', q);
  if (category) params.set('category', category);
  if (result) params.set('result', result);
  return params;
}

async function loadAudit(page = auditPage) {
  try {
    const params = auditFilterParams();
    params.set('page', String(page));
    params.set('pageSize', '50');
    const expParams = auditFilterParams().toString();
    $('#export-audit-csv').href = '/api/audit/export?format=csv' + (expParams ? '&' + expParams : '');
    $('#export-audit-json').href = '/api/audit/export?format=json' + (expParams ? '&' + expParams : '');

    const res = await api('/api/audit?' + params.toString());
    auditPage = res.page;
    auditPages = res.totalPages;
    lastAuditItems = res.items || [];
    $('#empty-audit').classList.toggle('hidden', res.total > 0);
    $('#audit-rows').innerHTML = lastAuditItems.map((r, idx) => {
      const badgeCls = r.result === 'success' ? 'ok' : (r.result === 'blocked' ? 'warn' : 'danger');
      const badgeText = r.result === 'success' ? '成功' : (r.result === 'blocked' ? '已拦截' : '失败');
      const subParts = [r.clientName, r.clientIp].filter(Boolean);
      return `<tr>
      <td style="white-space:nowrap;font-size:12px">${fmtDate(r.at)}</td>
      <td>
        <div><span class="badge ${r.actor.startsWith('mcp') ? 'blue' : ''}">${escapeHtml(r.actor)}</span></div>
        ${subParts.length ? `<div class="server-sub mono" style="max-width:210px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(subParts.join(' · '))}">${escapeHtml(subParts.join(' · '))}</div>` : ''}
      </td>
      <td>${escapeHtml(r.server)}</td>
      <td class="mono" style="font-size:12px">${escapeHtml(r.action)}</td>
      <td style="white-space:nowrap;font-size:12px">${r.durationMs != null ? r.durationMs + 'ms' : '—'}${r.exitCode != null ? ' · rc=' + r.exitCode : ''}</td>
      <td><button type="button" class="audit-detail-btn" data-audit-idx="${idx}" title="点击查看完整记录详情"><span>${escapeHtml(r.detail || '—')}</span></button></td>
      <td><span class="badge ${badgeCls}">${badgeText}</span></td>
    </tr>`;
    }).join('');
    $('#audit-page-info').textContent = `共 ${res.total} 条 · 第 ${auditPage} / ${auditPages} 页`;
    $('#audit-prev').disabled = auditPage <= 1;
    $('#audit-next').disabled = auditPage >= auditPages;
  } catch (e) { toast(e.message); }
}

$('#audit-rows').onclick = e => {
  const btn = e.target.closest('[data-audit-idx]');
  if (!btn) return;
  const r = lastAuditItems[Number(btn.dataset.auditIdx)];
  if (!r) return;
  const resText = r.result === 'success' ? '成功' : (r.result === 'blocked' ? '已拦截' : '失败');
  $('#audit-detail-meta').innerHTML = `
    <div class="audit-meta-item"><small>时间</small><strong>${escapeHtml(fmtDate(r.at))}</strong></div>
    <div class="audit-meta-item"><small>来源账号</small><strong>${escapeHtml(r.actor)}</strong></div>
    <div class="audit-meta-item"><small>识别客户端</small><strong>${escapeHtml(r.clientName || '—')}</strong></div>
    <div class="audit-meta-item"><small>来源 IP</small><strong class="mono">${escapeHtml(r.clientIp || '—')}</strong></div>
    <div class="audit-meta-item"><small>服务器与操作</small><strong class="mono">${escapeHtml(r.server)} · ${escapeHtml(r.action)}</strong></div>
    <div class="audit-meta-item"><small>执行结果 / 耗时</small><strong>${resText}${r.durationMs != null ? ' · ' + r.durationMs + 'ms' : ''}${r.exitCode != null ? ' · rc=' + r.exitCode : ''}</strong></div>`;
  const rawDetail = r.detail || '';
  const formattedDetail = rawDetail
    ? rawDetail.replace(/\s*·\s*(影响：|风险：)/g, '\n$1').replace(/\s*\|\s*(命令：)/g, '\n$1')
    : '（无详细命令或路径记录；可在“安全与设置”中开启详情记录）';
  $('#audit-detail-text').textContent = formattedDetail;
  $('#audit-detail-dialog').showModal();
};
$('#copy-audit-detail').onclick = () => copyText($('#audit-detail-text').textContent, '已复制详情');

$('#audit-prev').onclick = () => loadAudit(auditPage - 1);
$('#audit-next').onclick = () => loadAudit(auditPage + 1);
$('#refresh-audit').onclick = () => loadAudit(auditPage);
$('#audit-filter-btn').onclick = () => loadAudit(1);
$('#audit-category').onchange = () => loadAudit(1);
$('#audit-result').onchange = () => loadAudit(1);
$('#audit-q').addEventListener('keydown', e => { if (e.key === 'Enter') loadAudit(1); });

// --- Security, Settings, Notifications & Backup ---
$('#password-form').onsubmit = async e => {
  e.preventDefault();
  const b = e.submitter;
  b.disabled = true;
  $('#password-result').textContent = '';
  try {
    const data = Object.fromEntries(new FormData(e.target));
    await api('/api/password', { method: 'POST', body: data });
    $('#vault-lock')?.classList.add('hidden');
    showLogin();
    $('#login-error').textContent = '密码已修改，请使用新密码登录。';
  } catch (err) { $('#password-result').textContent = err.message; }
  finally { b.disabled = false; }
};

const SETTINGS_TABS = ['policy', 'zerogate', 'notifications', 'account'];
let currentSettingsTab = 'policy';
let lastBlockedIpCount = 0;

function normalizeSettingsTab(tab) {
  const t = String(tab || '').toLowerCase();
  if (t === 'vault' || t === 'mfa') return 'zerogate';
  return SETTINGS_TABS.includes(t) ? t : 'policy';
}

function resolveInitialSettingsTab() {
  const hash = (location.hash || '').replace(/^#/, '').toLowerCase();
  if (hash) return normalizeSettingsTab(hash);
  try {
    const saved = sessionStorage.getItem('sp_settings_tab');
    if (saved) return normalizeSettingsTab(saved);
  } catch {}
  return 'policy';
}

function activateSettingsTab(tab, { updateHash = true } = {}) {
  const target = normalizeSettingsTab(tab);
  currentSettingsTab = target;
  try { sessionStorage.setItem('sp_settings_tab', target); } catch {}
  $$('#settings-tabs [data-settings-tab]').forEach(btn => {
    const active = btn.dataset.settingsTab === target;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
    btn.tabIndex = active ? 0 : -1;
  });
  $$('#view-security [data-settings-pane]').forEach(pane => {
    pane.classList.toggle('hidden', pane.dataset.settingsPane !== target);
  });
  if (updateHash && currentView === 'security' && (location.pathname === '/settings' || location.pathname === '/security')) {
    const nextUrl = `/settings#${target}`;
    if (`${location.pathname}${location.hash}` !== nextUrl) {
      history.replaceState({ view: 'security', tab: target }, '', nextUrl);
    }
  }
}

$('#settings-tabs')?.addEventListener('click', e => {
  const b = e.target.closest('[data-settings-tab]');
  if (b) activateSettingsTab(b.dataset.settingsTab);
});
$('#settings-tabs').addEventListener('keydown', e => {
  const index = SETTINGS_TABS.indexOf(e.target.dataset.settingsTab);
  if (index < 0) return;
  const last = SETTINGS_TABS.length - 1;
  const next = { ArrowLeft: index === 0 ? last : index - 1, ArrowRight: index === last ? 0 : index + 1, Home: 0, End: last }[e.key];
  if (next === undefined) return;
  e.preventDefault();
  const tab = SETTINGS_TABS[next];
  activateSettingsTab(tab);
  document.getElementById('settings-tab-' + tab).focus();
});
window.addEventListener('hashchange', () => {
  if (currentView === 'security') {
    const hash = (location.hash || '').replace(/^#/, '').toLowerCase();
    if (hash) activateSettingsTab(hash, { updateHash: false });
  }
});

function updateMfaTabBadge() {
  const pill = $('#stab-badge-zerogate');
  if (!pill) return;
  if (lastBlockedIpCount > 0) {
    pill.className = 'settings-tab-pill danger';
    pill.textContent = `封禁 ${lastBlockedIpCount}`;
    return;
  }
  const zt = currentZeroTrust;
  const kmsOn = !!currentZeroGateKmsStatus?.localKmsEnabled;
  const zgOn = !!(currentSessionMeta?.externalAuthEnabled || zt?.externalAuthEnabled);
  if (zgOn && kmsOn) {
    pill.className = 'settings-tab-pill ok';
    pill.textContent = zt ? `${zt.score}分` : 'KMS 已护';
    return;
  }
  if (zgOn) {
    pill.className = 'settings-tab-pill ok';
    pill.textContent = 'ZeroGate';
    return;
  }
  if (zt) {
    pill.className = `settings-tab-pill ${zt.level === 'high' ? 'ok' : (zt.level === 'medium' ? 'warn' : 'danger')}`;
    pill.textContent = `${zt.score}分`;
  }
}

function syncNotifyChannelFields() {
  const ch = $('#set-notify-channel').value;
  const isTg = ch === 'telegram';
  const isGotify = ch === 'gotify';
  $('#notify-url-wrap').classList.toggle('hidden', isTg || isGotify);
  $('#notify-tg-wrap').classList.toggle('hidden', !isTg);
  $('#notify-gotify-wrap')?.classList.toggle('hidden', !isGotify);
}
$('#set-notify-channel').onchange = syncNotifyChannelFields;

async function loadSettings(settings = null) {
  try {
    const s = settings ?? await api('/api/settings');
    $('#set-audit-details').checked = s.auditRecordDetails;
    $('#set-admin-mcp').checked = s.allowAdminPasswordForMcp;
    allowDirectConnect = s.allowDirectConnect ?? false;
    if ($('#set-allow-direct')) $('#set-allow-direct').checked = allowDirectConnect;
    syncDirectUiState();
    stagingRetentionHours = s.stagingRetentionHours ?? 24;
    if ($('#set-staging-hours')) $('#set-staging-hours').value = stagingRetentionHours;
    $('#set-guard-enabled').checked = s.commandGuardEnabled ?? true;
    $('#set-guard-mcp-block').checked = s.commandGuardBlockMcpHighRisk ?? true;
    $('#set-guard-custom').value = s.commandGuardCustomRules || '';
    if ($('#set-anomaly-autoseal')) $('#set-anomaly-autoseal').checked = s.anomalyAutoSealTiers ?? true;
    if ($('#set-anomaly-threshold')) $('#set-anomaly-threshold').value = s.anomalyThresholdPerMin ?? 15;
    if ($('#set-canary-autoseal')) $('#set-canary-autoseal').checked = s.canaryAutoSealTiers ?? true;
    if ($('#set-push-approve-channel')) $('#set-push-approve-channel').value = s.pushApproveChannel || 'auto';
    if ($('#set-push-approve-baseurl')) $('#set-push-approve-baseurl').value = s.pushApproveBaseUrl || '';
    if ($('#set-trusted-device-days')) $('#set-trusted-device-days').value = s.trustedDeviceDays ?? 7;
    const n = s.notifications;
    const capBadges = $('#push-cap-badges');
    if (capBadges) {
      capBadges.innerHTML = `
        <span class="badge ${n.hasTelegramToken && n.telegramChatId ? 'ok' : ''}">Telegram ${n.hasTelegramToken && n.telegramChatId ? '已配置' : '未配置'}</span>
        <span class="badge ${n.gotifyUrl && n.hasGotifyToken ? 'ok' : ''}">Gotify ${n.gotifyUrl && n.hasGotifyToken ? '已配置' : '未配置'}</span>`;
    }
    try {
      const sess = await api('/api/session');
      if (sess) {
        currentSessionMeta = {
          externalAuthEnabled: !!sess.externalAuthEnabled,
          externalAuthName: sess.externalAuthName || '',
          externalAuthApprovals: !!sess.externalAuthApprovals
        };
      }
      const tdBadge = $('#trusted-device-status-badge');
      if (tdBadge) {
        tdBadge.className = `badge ${sess?.deviceTrusted ? 'ok' : ''}`;
        tdBadge.textContent = sess?.deviceTrusted ? `当前浏览器已信任（最长 ${sess.trustedDeviceDays} 天）` : '当前浏览器未信任（下次登录需二次验证）';
      }
      $('#revoke-trusted-device-btn')?.classList.toggle('hidden', !sess?.deviceTrusted);
    } catch {}
    await Promise.all([loadExternalAuthConfig(), loadAutoBackupStatus()]);
    $('#set-notify-enabled').checked = n.enabled;
    const notifyPill = $('#stab-badge-notify');
    if (notifyPill) {
      notifyPill.className = `settings-tab-pill ${n.enabled ? 'ok' : ''}`;
      notifyPill.textContent = n.enabled ? '已启' : '未启';
    }
    $('#set-notify-channel').value = n.channel || 'generic';
    $('#set-notify-url').value = n.webhookUrlMasked || '';
    $('#set-tg-token').value = '';
    $('#set-tg-token').placeholder = n.hasTelegramToken ? '已保存（留空保留原 Token）' : '输入 Telegram Bot Token';
    $('#set-tg-chatid').value = n.telegramChatId || '';
    if ($('#set-gotify-url')) $('#set-gotify-url').value = n.gotifyUrl || '';
    if ($('#set-gotify-token')) {
      $('#set-gotify-token').value = '';
      $('#set-gotify-token').placeholder = n.hasGotifyToken ? '已保存（留空保留原 Token）' : '输入 Gotify Application Token';
    }
    if ($('#set-gotify-priority')) $('#set-gotify-priority').value = n.gotifyPriority ?? 5;
    $('#set-notify-login').checked = n.notifyOnLogin;
    $('#set-notify-pwd').checked = n.notifyOnPasswordChange;
    $('#set-notify-alert').checked = n.notifyOnServerAlert;
    if ($('#set-notify-security')) $('#set-notify-security').checked = n.notifyOnSecurity ?? true;
    if ($('#set-notify-resource')) $('#set-notify-resource').checked = n.notifyOnResourceAlert ?? false;
    $('#set-notify-job').checked = n.notifyOnJobEvent;
    syncNotifyChannelFields();
    loadVaultStatus();
    loadZeroTrustStatus();
    loadSecurityStatus();
  } catch (err) { toast(err.message); }
}

async function loadSecurityStatus() {
  const badgesEl = $('#sec-summary-badges');
  const blockedEl = $('#sec-blocked-list');
  const knownEl = $('#sec-known-ips');
  if (!badgesEl || !blockedEl || !knownEl) return;
  try {
    const st = await api('/api/security/status');
    const blocked = st.blockedIps || [];
    const known = st.knownLoginIps || [];
    lastBlockedIpCount = blocked.length;
    updateMfaTabBadge();
    badgesEl.innerHTML = `
      <span class="badge ${blocked.length ? 'danger' : 'ok'}">当前封禁 IP：${blocked.length}</span>
      <span class="badge ${st.recentFailures10m >= st.warnThreshold ? 'warn' : 'blue'}">近 10 分钟鉴权失败：${st.recentFailures10m} 次</span>
      <span class="badge blue">已知信任登录 IP：${known.length} 个</span>
      <span class="badge">策略：${st.warnThreshold} 次告警 · ${st.lockThreshold} 次封禁 ${st.lockMinutes} 分钟</span>`;
    const scopeLabel = s => s === 'mcp' ? 'MCP 接口' : (s === 'staging-dl' ? '暂存下载' : 'Web 登录');
    blockedEl.innerHTML = blocked.length
      ? blocked.map(b => `<div style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;border:1px solid rgba(220,38,38,.25);border-radius:8px;margin-bottom:6px;background:var(--danger-bg,#fef2f2)">
          <div style="min-width:0">
            <div class="mono" style="font-size:12.5px;font-weight:600;color:var(--danger)">${escapeHtml(b.ip)} <span class="badge warn" style="margin-left:4px">${scopeLabel(b.scope)}</span> <span class="badge danger" style="margin-left:4px">剩余 ${Math.ceil(b.remainingSeconds / 60)} 分钟</span></div>
            <div class="footnote" style="margin:2px 0 0">来源：${escapeHtml(b.lastSource || '-')} · 失败 ${b.failCount} 次${b.lockStrikes > 1 ? ` · 第 ${b.lockStrikes} 次封禁` : ''}</div>
          </div>
          <button type="button" class="button secondary sm" data-unblock-ip="${escapeHtml(b.ip)}" data-unblock-scope="${escapeHtml(b.scope || 'web')}">解封</button>
        </div>`).join('')
      : '<p class="footnote">当前无被封禁的来源 IP，面板访问状态正常。</p>';
    knownEl.innerHTML = known.length
      ? `<div class="toolbar" style="flex-wrap:wrap;gap:6px">${known.map(ip => `<span class="badge mono">${escapeHtml(ip)}</span>`).join('')}</div>`
      : '<p class="footnote">暂无历史登录 IP 记录。</p>';
  } catch (err) {
    blockedEl.innerHTML = `<p class="error">${escapeHtml(err.message)}</p>`;
  }
}

$('#refresh-security-status')?.addEventListener('click', loadSecurityStatus);
$('#sec-blocked-list')?.addEventListener('click', async e => {
  const btn = e.target.closest('[data-unblock-ip]');
  if (!btn) return;
  const ip = btn.dataset.unblockIp;
  const scope = btn.dataset.unblockScope || '';
  const scopeHint = scope === 'mcp' ? '（MCP 接口）' : (scope === 'staging-dl' ? '（暂存下载）' : (scope ? '（Web 登录）' : ''));
  if (!confirm(`确认解封来源 IP「${ip}」${scopeHint}？`)) return;
  btn.disabled = true;
  try {
    await api('/api/security/unblock-ip', { method: 'POST', body: scope ? { ip, scope } : { ip } });
    toast(`已解封 IP：${ip}${scopeHint}`);
    await loadSecurityStatus();
  } catch (err) { toast(err.message); btn.disabled = false; }
});
$('#revoke-all-sessions-btn')?.addEventListener('click', async () => {
  if (!confirm('确认强制所有浏览器与设备的面板会话立即下线？（您当前页面也将退出，需要重新输入管理员密码登录）')) return;
  try {
    await api('/api/security/revoke-sessions', { method: 'POST', body: {} });
    toast('已强制下线全部会话');
    $('#vault-lock')?.classList.add('hidden');
    showLogin();
  } catch (err) { toast(err.message); }
});

// --- Vault Encryption & Anti-Exfiltration Seal ---
let currentVaultStatus = null;
let currentZeroGateKmsStatus = null;
let currentSshCaStatus = null;
let lastRecoveryKeyShown = '';
let kmsUnsealPollAbort = null;

function stopKmsUnsealPoll() {
  if (kmsUnsealPollAbort) { kmsUnsealPollAbort.aborted = true; kmsUnsealPollAbort = null; }
}

async function showVaultLock(initialErr = '') {
  stopKmsUnsealPoll();
  setNavigationOpen(false, false);
  $('#login')?.classList.add('hidden');
  $('#app')?.classList.add('hidden');
  $('#vault-lock')?.classList.remove('hidden');
  if ($('#vault-unseal-error')) $('#vault-unseal-error').textContent = initialErr || '';
  if ($('#vault-kms-unseal-error')) $('#vault-kms-unseal-error').textContent = '';
  $('#vault-kms-unseal-status')?.classList.add('hidden');
  if ($('#vault-kms-unseal-btn')) {
    $('#vault-kms-unseal-btn').disabled = false;
    $('#vault-kms-unseal-btn').textContent = '🛡️ 向 ZeroGate 申请远程解封';
  }
  if ($('#vault-unseal-secret')) {
    $('#vault-unseal-secret').value = '';
    setTimeout(() => $('#vault-unseal-secret')?.focus(), 30);
  }
  try {
    const sess = await api('/api/session');
    const isKms = sess?.keyMode === 'zerogate_kms';
    $('#vault-kms-unseal-box')?.classList.toggle('hidden', !isKms);
    $('#vault-local-fallback-divider')?.classList.toggle('hidden', !isKms);
    if (isKms && $('#vault-unseal-label-text') && !$('#vault-unseal-use-recovery')?.checked) {
      $('#vault-unseal-label-text').textContent = '断网应急解封口令';
      if ($('#vault-unseal-secret')) $('#vault-unseal-secret').placeholder = '输入断网应急解封口令（与管理员登录密码独立）';
    }
    if (isKms) {
      try {
        const ks = await api('/api/vault/zerogate-kms/status');
        const lb = $('#vault-kms-lock-badge');
        if (lb) {
          lb.className = `badge ${ks.remoteFrozen ? 'danger' : 'blue'}`;
          lb.textContent = ks.remoteFrozen ? 'ZeroGate 已冻结' : (ks.remoteRequireApproval ? '需手机审批' : '远端托管');
        }
      } catch {}
    }
  } catch {}
}

$('#vault-kms-unseal-cancel')?.addEventListener('click', () => {
  stopKmsUnsealPoll();
  $('#vault-kms-unseal-status')?.classList.add('hidden');
  if ($('#vault-kms-unseal-btn')) {
    $('#vault-kms-unseal-btn').disabled = false;
    $('#vault-kms-unseal-btn').textContent = '🛡️ 向 ZeroGate 申请远程解封';
  }
});

$('#vault-kms-unseal-btn')?.addEventListener('click', async e => {
  stopKmsUnsealPoll();
  const btn = e.currentTarget;
  btn.disabled = true;
  btn.textContent = '⏳ 正在联系 ZeroGate KMS…';
  if ($('#vault-kms-unseal-error')) $('#vault-kms-unseal-error').textContent = '';
  const statusBox = $('#vault-kms-unseal-status');
  const msgEl = $('#vault-kms-unseal-msg');
  const linkEl = $('#vault-kms-approve-link');
  const token = { aborted: false };
  kmsUnsealPollAbort = token;
  try {
    const start = await api('/api/vault/zerogate-kms/unseal/start', { method: 'POST', body: {} });
    if (start.status === 'unsealed') {
      $('#vault-lock')?.classList.add('hidden');
      toast(start.message || '已通过 ZeroGate KMS 解封保险库');
      await showApp();
      return;
    }
    if (start.status === 'pending_approval' && start.ticketId) {
      statusBox?.classList.remove('hidden');
      const codeHtml = start.challengeCode ? ` · 安全核对码 <strong class="mono" style="font-size:15px">${escapeHtml(start.challengeCode)}</strong>` : '';
      const chHtml = (start.channelsSent || []).length ? `（已推送：${escapeHtml(start.channelsSent.join(' / '))}）` : '';
      if (msgEl) msgEl.innerHTML = `⏳ 等待 ZeroGate 手机端批准解封${codeHtml}${chHtml}…`;
      if (linkEl) {
        if (start.approvePageUrl) { linkEl.href = start.approvePageUrl; linkEl.classList.remove('hidden'); }
        else linkEl.classList.add('hidden');
      }
      btn.textContent = '⏳ 等待手机审批中…';
      while (!token.aborted) {
        await new Promise(r => setTimeout(r, 1800));
        if (token.aborted) return;
        const st = await api('/api/vault/zerogate-kms/unseal/complete', { method: 'POST', body: { ticketId: start.ticketId } });
        if (st.status === 'unsealed') {
          stopKmsUnsealPoll();
          statusBox?.classList.add('hidden');
          $('#vault-lock')?.classList.add('hidden');
          toast(st.message || 'ZeroGate 审批通过，保险库已解封');
          await showApp();
          return;
        }
        if (st.status === 'pending_approval') {
          if (msgEl && st.expiresIn) msgEl.innerHTML = `⏳ 等待 ZeroGate 手机端批准解封${codeHtml}${chHtml} · 剩余 ${st.expiresIn}s…`;
          continue;
        }
        throw new Error(st.message || 'ZeroGate 审批未通过或已过期');
      }
    } else {
      throw new Error(start.message || 'ZeroGate 远程解封失败');
    }
  } catch (err) {
    statusBox?.classList.add('hidden');
    if ($('#vault-kms-unseal-error')) $('#vault-kms-unseal-error').textContent = err.message;
  } finally {
    if (!token.aborted) {
      btn.disabled = false;
      btn.textContent = '🛡️ 向 ZeroGate 申请远程解封';
    }
  }
});

$('#vault-unseal-use-recovery')?.addEventListener('change', e => {
  const rec = !!e.target.checked;
  if ($('#vault-unseal-label-text')) $('#vault-unseal-label-text').textContent = rec ? '一次性离线恢复密钥（SPVR-...）' : 'Vault 主口令';
  if ($('#vault-unseal-secret')) {
    $('#vault-unseal-secret').type = rec ? 'text' : 'password';
    $('#vault-unseal-secret').placeholder = rec ? 'SPVR-XXXX-XXXX-...' : '输入 Vault 主口令（与管理员登录密码独立）';
    $('#vault-unseal-secret').value = '';
    $('#vault-unseal-secret').focus();
  }
});

$('#vault-lock-logout')?.addEventListener('click', async () => {
  try { await api('/api/logout', { method: 'POST' }); } catch {}
  $('#vault-lock')?.classList.add('hidden');
  showLogin();
});

$('#vault-unseal-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const btn = e.submitter;
  if (btn) btn.disabled = true;
  if ($('#vault-unseal-error')) $('#vault-unseal-error').textContent = '';
  try {
    const secret = $('#vault-unseal-secret')?.value || '';
    const useRecoveryKey = !!$('#vault-unseal-use-recovery')?.checked;
    await api('/api/vault/unseal', { method: 'POST', body: { secret, useRecoveryKey } });
    if ($('#vault-unseal-secret')) $('#vault-unseal-secret').value = '';
    $('#vault-lock')?.classList.add('hidden');
    toast('保险库已解封');
    await showApp();
  } catch (err) {
    if ($('#vault-unseal-error')) $('#vault-unseal-error').textContent = err.message;
  } finally {
    if (btn) btn.disabled = false;
  }
});

let lastRecoveryKeyMeta = {
  title: '🗝️ 请立即离线保存 Vault 恢复密钥',
  desc: '此恢复密钥仅在本次显示一次，ServerPilot 不会以明文保存在任何位置。若遗忘 Vault 主口令，这是解封数据库的唯一备用凭证。',
  filePrefix: 'serverpilot-vault-recovery',
  headerLabel: 'ServerPilot Vault 一次性离线恢复密钥'
};

function showRecoveryKeyModal(recoveryKey, meta = null) {
  lastRecoveryKeyShown = recoveryKey || '';
  lastRecoveryKeyMeta = {
    title: meta?.title || '🗝️ 请立即离线保存 Vault 恢复密钥',
    desc: meta?.desc || '此恢复密钥仅在本次显示一次，ServerPilot 不会以明文保存在任何位置。若遗忘 Vault 主口令，这是解封数据库的唯一备用凭证。',
    filePrefix: meta?.filePrefix || 'serverpilot-vault-recovery',
    headerLabel: meta?.headerLabel || 'ServerPilot Vault 一次性离线恢复密钥'
  };
  if ($('#vault-recovery-title')) $('#vault-recovery-title').textContent = lastRecoveryKeyMeta.title;
  if ($('#vault-recovery-desc')) $('#vault-recovery-desc').textContent = lastRecoveryKeyMeta.desc;
  if ($('#vault-recovery-key-text')) $('#vault-recovery-key-text').textContent = lastRecoveryKeyShown;
  if ($('#vault-recovery-ack')) $('#vault-recovery-ack').checked = false;
  if ($('#vault-recovery-done')) $('#vault-recovery-done').disabled = true;
  $('#vault-recovery-dialog')?.showModal();
}

$('#vault-recovery-ack')?.addEventListener('change', e => {
  if ($('#vault-recovery-done')) $('#vault-recovery-done').disabled = !e.target.checked;
});
$('#vault-recovery-copy')?.addEventListener('click', () => copyText(lastRecoveryKeyShown, '已复制恢复密钥，请立即保存至离线安全位置'));
$('#vault-recovery-download')?.addEventListener('click', () => {
  const content = `${lastRecoveryKeyMeta.headerLabel}\n签发时间：${new Date().toISOString()}\n恢复密钥：${lastRecoveryKeyShown}\n\n警告：请将该文件保存到离线加密盘或密码管理器，不要存放在与 ServerPilot 同一台服务器的数据目录内。\n`;
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `${lastRecoveryKeyMeta.filePrefix}-${new Date().toISOString().slice(0, 10)}.txt`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
});
$('#vault-recovery-done')?.addEventListener('click', () => $('#vault-recovery-dialog')?.close());

async function loadVaultStatus() {
  const badgeEl = $('#vault-risk-badge');
  const sumEl = $('#vault-risk-summary');
  const metricsEl = $('#vault-summary-badges');
  if (!badgeEl || !sumEl || !metricsEl) return;
  try {
    const v = await api('/api/vault/status');
    currentVaultStatus = v;
    const riskCls = v.riskLevel === 'high' ? 'danger' : (v.riskLevel === 'medium' ? 'warn' : 'ok');
    const riskText = v.riskLevel === 'high' ? '高风险（密钥与数据库同目录）' : (v.riskLevel === 'medium' ? '已保护（外部环境注入）' : '已加固保护');
    badgeEl.className = `badge ${riskCls}`;
    badgeEl.textContent = riskText;

    sumEl.style.background = v.riskLevel === 'high' ? 'var(--danger-bg, #fef2f2)' : 'var(--bg-soft, #f8fafc)';
    sumEl.style.borderColor = v.riskLevel === 'high' ? 'rgba(220,38,38,.28)' : 'var(--line)';
    sumEl.textContent = v.riskSummary || '';

    metricsEl.innerHTML = `
      <span class="badge blue">模式：${escapeHtml(v.keyModeLabel)}</span>
      <span class="badge mono">DEK ID：${escapeHtml(v.keyId || '—')}</span>
      ${v.kdfIterations ? `<span class="badge ok">KDF：PBKDF2-SHA256 (${Number(v.kdfIterations).toLocaleString()} 次)</span>` : ''}
      <span class="badge">SQLite：secure_delete=ON</span>
      <span class="badge">加密凭据/私钥：${v.encryptedCredentialCount} 条</span>
      <span class="badge">加密备注：${v.encryptedNotesCount} 条</span>
      <span class="badge">加密快照：${v.encryptedSnapshotCount} 条</span>
      ${v.legacyPlaintextCount > 0 ? `<span class="badge warn">待升级存量记录：${v.legacyPlaintextCount} 条</span>` : '<span class="badge ok">全库已为 v2-AAD 密文</span>'}
      ${v.lastAutoBackupAt ? `<span class="badge">最近密钥自动快照：${escapeHtml(fmtDate(v.lastAutoBackupAt))}</span>` : ''}`;

    $('#vault-seal-now-btn')?.classList.toggle('hidden', !v.sealEnabled || v.isSealed);
    $('#vault-enable-seal-box')?.classList.toggle('hidden', v.sealEnabled || v.externalKeyConfigured);
    $('#vault-sealed-controls')?.classList.toggle('hidden', !v.sealEnabled);
    $('#vault-open-rekey')?.classList.toggle('hidden', !!v.zeroGateKmsEnabled);
    if ($('#vault-open-change-pass')) {
      $('#vault-open-change-pass').textContent = v.zeroGateKmsEnabled ? '🔑 修改断网应急口令' : '🔑 修改 Vault 主口令';
    }
    if ($('#vault-sealed-controls-hint')) {
      $('#vault-sealed-controls-hint').textContent = v.zeroGateKmsEnabled
        ? '提示：修改断网应急口令仅重新封装本地应急槽（ZeroGate 远端密文与 SPVR 离线恢复密钥保持不变）。'
        : '提示：修改主口令会重新封装主口令槽（离线恢复密钥保持不变）；轮换 DEK 将生成全新 256-bit 主密钥并重加密全库，同时签发新的离线恢复密钥。';
    }
    $('#vault-external-controls')?.classList.toggle('hidden', !v.externalKeyConfigured);
    if (v.externalKeyConfigured && $('#vault-external-desc')) {
      $('#vault-external-desc').textContent = v.keyMode === 'external_key_file'
        ? '当前正通过独立密钥文件 (SERVERPILOT_ENCRYPTION_KEY_FILE) 启动运行，主密钥未保存在 data 目录。如需切换为 Vault 主口令密封，请移除外部密钥文件配置并重启后再启用。'
        : '当前正通过环境变量 SERVERPILOT_ENCRYPTION_KEY 注入主密钥。您可直接通过下方「ZeroGate 远程 KMS 托管」升级防整盘拖库保护，或执行全库 v2-AAD 密文升级。';
      $('#vault-external-rekey-btn')?.classList.toggle('hidden', v.keyMode !== 'external_key_file');
    }
    const upBox = $('#vault-upgrade-legacy-box');
    if (upBox) {
      upBox.classList.toggle('hidden', !(v.legacyPlaintextCount > 0 || v.keyMode === 'external_env'));
      if ($('#vault-legacy-note')) {
        $('#vault-legacy-note').textContent = v.legacyPlaintextCount > 0
          ? `检测到 ${v.legacyPlaintextCount} 条旧版 v1 密文或历史明文备注/快照，点击右侧按钮立即在事务内升级为 v2-AAD 强加密。`
          : '全部记录当前可保持当前 DEK 原地重加密刷新随机 Nonce 与 AAD。';
      }
    }
    loadZeroGateKmsStatus();
  } catch (err) {
    badgeEl.className = 'badge danger';
    badgeEl.textContent = '状态加载失败';
    sumEl.textContent = err.message;
  }
}

async function loadZeroGateKmsStatus() {
  const badge = $('#vault-zg-kms-badge');
  const metaEl = $('#vault-zg-kms-meta');
  const warnEl = $('#vault-zg-kms-env-warn');
  const needExtEl = $('#vault-zg-kms-need-ext');
  const formEl = $('#vault-zg-kms-form');
  if (!badge || !metaEl) return;
  try {
    const k = await api('/api/vault/zerogate-kms/status');
    currentZeroGateKmsStatus = k;
    const localEnabled = !!k.localKmsEnabled;
    if (localEnabled) {
      badge.className = `badge ${k.remoteFrozen ? 'danger' : (k.envKeyStillPresent ? 'warn' : 'ok')}`;
      badge.textContent = k.remoteFrozen ? 'ZeroGate 已远程冻结' : (k.envKeyStillPresent ? '已托管（待删旧环境变量）' : '已启用 KMS 托管');
    } else if (!k.zeroGateConfigured) {
      badge.className = 'badge warn';
      badge.textContent = '待接入 ZeroGate';
    } else {
      badge.className = 'badge blue';
      badge.textContent = '可立即启用 KMS';
    }
    updateMfaTabBadge();
    warnEl?.classList.toggle('hidden', !(localEnabled && k.envKeyStillPresent));
    const pills = [];
    if (k.kmsKeyId) pills.push(`<span class="badge mono">KMS KeyID：${escapeHtml(k.kmsKeyId)}</span>`);
    if (k.leaseId) pills.push(`<span class="badge ok mono">租约心跳在线：${escapeHtml(k.leaseId.slice(0, 12))}…</span>`);
    if (localEnabled) pills.push(`<span class="badge ${k.remoteRequireApproval ? 'ok' : 'blue'}">${k.remoteRequireApproval ? '重启需手机审批' : '重启自动解封'}</span>`);
    if (k.remoteFrozen) pills.push('<span class="badge danger">🚨 远端已冻结：下次心跳将立即自锁</span>');
    if (k.lastUnsealAt) pills.push(`<span class="badge">最近解封：${escapeHtml(fmtDate(k.lastUnsealAt))}${k.lastUnsealIp ? ` (${escapeHtml(k.lastUnsealIp)})` : ''}</span>`);
    if (k.remoteError) pills.push(`<span class="badge warn" title="${escapeHtml(k.remoteError)}">ZeroGate 暂不可达：${escapeHtml(k.remoteError)}</span>`);
    metaEl.innerHTML = pills.join('');
    needExtEl?.classList.toggle('hidden', k.zeroGateConfigured || localEnabled);
    formEl?.classList.toggle('hidden', !k.zeroGateConfigured || localEnabled);
  } catch (err) {
    badge.className = 'badge warn';
    badge.textContent = '状态检测失败';
    metaEl.innerHTML = `<span class="footnote">${escapeHtml(err.message)}</span>`;
  }
}
$('#vault-kms-goto-ext-btn')?.addEventListener('click', () => {
  $('#external-auth-form')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  setTimeout(() => $('#ext-auth-issuer')?.focus(), 250);
});

$('#vault-cleanup-env-btn')?.addEventListener('click', async e => {
  const b = e.currentTarget;
  b.disabled = true;
  const orig = b.textContent;
  b.textContent = '⏳ 正在加密备份并清理…';
  try {
    const r = await api('/api/vault/cleanup-legacy-env', { method: 'POST', body: {} });
    toast(r.message || '旧环境变量已加密备份并清理');
    await Promise.all([loadVaultStatus(), loadZeroGateKmsStatus(), loadZeroTrustStatus()]);
  } catch (err) {
    toast(err.message);
  } finally {
    b.disabled = false;
    b.textContent = orig;
  }
});

$('#vault-zg-kms-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = $('#vault-kms-submit-btn') || e.submitter;
  if (b) { b.disabled = true; b.textContent = '⏳ 正在向 ZeroGate 封装主密钥…'; }
  if ($('#vault-kms-error')) $('#vault-kms-error').textContent = '';
  try {
    const res = await api('/api/vault/zerogate-kms/enable', {
      method: 'POST',
      body: {
        emergencyPassphrase: $('#vault-kms-pass')?.value || '',
        confirmPassphrase: $('#vault-kms-confirm')?.value || '',
        requireApproval: !!$('#vault-kms-req-approval')?.checked
      }
    });
    e.target.reset();
    if ($('#vault-kms-req-approval')) $('#vault-kms-req-approval').checked = true;
    toast('已启用 ZeroGate 远程 KMS 托管解封！');
    showRecoveryKeyModal(res.recoveryKey, {
      title: '🗝️ 请立即离线保存 ZeroGate KMS 应急恢复密钥',
      desc: '此恢复密钥仅在本次显示一次。若 ZeroGate 公网不可达或您主动冻结了远程 KMS，可使用此离线恢复密钥或您刚设置的应急口令在本机破窗解封 ServerPilot，绝不会失联。',
      filePrefix: 'serverpilot-zerogate-kms-recovery',
      headerLabel: 'ServerPilot ZeroGate KMS 离线破窗恢复密钥'
    });
    await Promise.all([loadVaultStatus(), loadZeroTrustStatus()]);
  } catch (err) {
    if ($('#vault-kms-error')) $('#vault-kms-error').textContent = err.message;
  } finally {
    if (b) { b.disabled = false; b.textContent = '🛡️ 启用 ZeroGate 远程 KMS 托管'; }
  }
});

$('#refresh-vault-status')?.addEventListener('click', loadVaultStatus);

$('#vault-seal-now-btn')?.addEventListener('click', async () => {
  if (!confirm('确认立即锁定保险库并从内存彻底擦除主加密密钥？所有活跃 WebSSH 终端与 MCP 请求将立即中断，恢复运行需重新输入 Vault 主口令。')) return;
  try {
    await api('/api/vault/seal', { method: 'POST', body: {} });
    toast('保险库已锁定，内存 DEK 已清零擦除');
    showVaultLock();
  } catch (err) { toast(err.message); }
});

$('#vault-enable-seal-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  if ($('#vault-enable-error')) $('#vault-enable-error').textContent = '';
  try {
    const masterPassphrase = $('#vault-enable-pass')?.value || '';
    const confirmPassphrase = $('#vault-enable-confirm')?.value || '';
    const res = await api('/api/vault/enable-seal', { method: 'POST', body: { masterPassphrase, confirmPassphrase } });
    e.target.reset();
    toast('已启用 Vault 主口令密封，本地明文密钥已彻底删除');
    showRecoveryKeyModal(res.recoveryKey);
    await loadVaultStatus();
  } catch (err) {
    if ($('#vault-enable-error')) $('#vault-enable-error').textContent = err.message;
  } finally {
    if (b) b.disabled = false;
  }
});

$('#vault-open-change-pass')?.addEventListener('click', () => {
  $('#vault-change-pass-form')?.reset();
  if ($('#vault-cp-error')) $('#vault-cp-error').textContent = '';
  $('#vault-change-pass-dialog')?.showModal();
});
$('#vault-change-pass-close')?.addEventListener('click', () => $('#vault-change-pass-dialog')?.close());
$('#vault-cp-cancel')?.addEventListener('click', () => $('#vault-change-pass-dialog')?.close());
$('#vault-change-pass-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  if ($('#vault-cp-error')) $('#vault-cp-error').textContent = '';
  try {
    await api('/api/vault/change-passphrase', {
      method: 'POST',
      body: {
        currentPassphrase: $('#vault-cp-cur')?.value || '',
        newPassphrase: $('#vault-cp-new')?.value || '',
        confirmPassphrase: $('#vault-cp-confirm')?.value || ''
      }
    });
    $('#vault-change-pass-dialog')?.close();
    toast('Vault 主口令已更新');
    await loadVaultStatus();
  } catch (err) {
    if ($('#vault-cp-error')) $('#vault-cp-error').textContent = err.message;
  } finally {
    if (b) b.disabled = false;
  }
});

function openRekeyDialog() {
  $('#vault-rekey-form')?.reset();
  if ($('#vault-rekey-error')) $('#vault-rekey-error').textContent = '';
  const needPass = !!currentVaultStatus?.sealEnabled;
  $('#vault-rekey-pass-wrap')?.classList.toggle('hidden', !needPass);
  if ($('#vault-rekey-pass')) $('#vault-rekey-pass').required = needPass;
  $('#vault-rekey-dialog')?.showModal();
}
$('#vault-open-rekey')?.addEventListener('click', openRekeyDialog);
$('#vault-external-rekey-btn')?.addEventListener('click', openRekeyDialog);
$('#vault-rekey-close')?.addEventListener('click', () => $('#vault-rekey-dialog')?.close());
$('#vault-rekey-cancel')?.addEventListener('click', () => $('#vault-rekey-dialog')?.close());
$('#vault-rekey-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  if ($('#vault-rekey-error')) $('#vault-rekey-error').textContent = '';
  try {
    const masterPassphrase = currentVaultStatus?.sealEnabled ? ($('#vault-rekey-pass')?.value || '') : null;
    const res = await api('/api/vault/rekey?rotateDek=true', { method: 'POST', body: { masterPassphrase } });
    $('#vault-rekey-dialog')?.close();
    toast(`已完成 DEK 轮换，事务重加密 ${res.upgradedOrRekeyedRows} 条记录`);
    if (res.newRecoveryKey) showRecoveryKeyModal(res.newRecoveryKey);
    await loadVaultStatus();
  } catch (err) {
    if ($('#vault-rekey-error')) $('#vault-rekey-error').textContent = err.message;
  } finally {
    if (b) b.disabled = false;
  }
});

$('#vault-upgrade-cipher-btn')?.addEventListener('click', async e => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    const res = await api('/api/vault/rekey?rotateDek=false', { method: 'POST', body: {} });
    toast(`已完成全库 v2-AAD 密文升级，处理 ${res.upgradedOrRekeyedRows} 条记录`);
    await loadVaultStatus();
  } catch (err) {
    toast(err.message);
  } finally {
    btn.disabled = false;
  }
});

$('#vault-open-disable-seal')?.addEventListener('click', () => {
  $('#vault-disable-seal-form')?.reset();
  if ($('#vault-disable-error')) $('#vault-disable-error').textContent = '';
  $('#vault-disable-seal-dialog')?.showModal();
});
$('#vault-disable-seal-close')?.addEventListener('click', () => $('#vault-disable-seal-dialog')?.close());
$('#vault-disable-cancel')?.addEventListener('click', () => $('#vault-disable-seal-dialog')?.close());
$('#vault-disable-seal-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  if ($('#vault-disable-error')) $('#vault-disable-error').textContent = '';
  try {
    const masterPassphrase = $('#vault-disable-pass')?.value || '';
    await api('/api/vault/disable-seal', { method: 'POST', body: { masterPassphrase } });
    $('#vault-disable-seal-dialog')?.close();
    toast('已关闭 Vault 密封，恢复为本地密钥文件模式');
    await loadVaultStatus();
  } catch (err) {
    if ($('#vault-disable-error')) $('#vault-disable-error').textContent = err.message;
  } finally {
    if (b) b.disabled = false;
  }
});

// --- Zero-Trust Multi-Tier Vault, MFA (Passkey + TOTP) & Anti-Lockout Unique Key Rotation ---
let currentZeroTrust = null;
let ztCountdownTimer = null;

function b64UrlToBytes(str) {
  const pad = str.replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(pad + '='.repeat((4 - (pad.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function bytesToB64Url(buf) {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

async function performWebAuthnGet(opts) {
  if (!window.isSecureContext || !navigator.credentials?.get)
    throw new Error('当前页面非 HTTPS/localhost，浏览器已禁用 Passkey 指纹确认。');
  const assertion = await navigator.credentials.get({
    publicKey: {
      challenge: b64UrlToBytes(opts.challenge),
      rpId: opts.rpId,
      allowCredentials: (opts.allowCredentialIds || []).map(id => ({ type: 'public-key', id: b64UrlToBytes(id) })),
      userVerification: 'preferred',
      timeout: 60000
    }
  });
  return {
    challengeId: opts.challengeId,
    credentialId: bytesToB64Url(assertion.rawId),
    clientDataJson: bytesToB64Url(assertion.response.clientDataJSON),
    authenticatorData: bytesToB64Url(assertion.response.authenticatorData),
    signature: bytesToB64Url(assertion.response.signature)
  };
}

async function requestStepUpTokenIfNeeded(actionLabel = '执行高安全操作') {
  let mfa = currentZeroTrust?.mfa;
  if (!mfa) {
    try { mfa = await api('/api/mfa/status'); } catch { mfa = null; }
  }
  if (!mfa || !mfa.mfaEnabled) return null;
  let pushCap = null;
  try { pushCap = await api('/api/push-approve/capability'); } catch { pushCap = null; }
  let extSession = currentSessionMeta;
  try {
    const sess = await api('/api/session');
    if (sess) {
      extSession = {
        externalAuthEnabled: !!sess.externalAuthEnabled,
        externalAuthName: sess.externalAuthName || '',
        externalAuthApprovals: !!sess.externalAuthApprovals
      };
      currentSessionMeta = extSession;
    }
  } catch {}
  return new Promise((resolve, reject) => {
    const dlg = $('#mfa-stepup-dialog');
    if (!dlg) return reject(new Error('缺少 MFA 确认弹窗'));
    $('#mfa-stepup-desc').textContent = `「${actionLabel}」需要完成二次确认。`;
    $('#mfa-stepup-error').textContent = '';
    const extStEl = $('#mfa-stepup-ext-status');
    if (extStEl) { extStEl.textContent = ''; extStEl.classList.add('hidden'); }
    const canExt = !!extSession?.externalAuthApprovals;
    $('#mfa-stepup-ext-wrap')?.classList.toggle('hidden', !canExt);
    const extBtn = $('#mfa-stepup-ext-btn');
    if (canExt && extBtn) {
      extBtn.textContent = `🛡️ 通过 ${extSession.externalAuthName || 'ZeroGate 中心'} 一键审批`;
      extBtn.disabled = false;
    }
    const pushStEl = $('#mfa-stepup-push-status');
    if (pushStEl) { pushStEl.textContent = ''; pushStEl.classList.add('hidden'); }
    const canPush = !!pushCap?.enabled;
    $('#mfa-stepup-push-wrap')?.classList.toggle('hidden', !canPush);
    const pushBtn = $('#mfa-stepup-push-btn');
    if (canPush && pushBtn) {
      const chNames = (pushCap.activeChannels || []).map(c => c === 'telegram' ? 'Telegram' : 'Gotify').join(' + ');
      pushBtn.textContent = `📲 一键推送审批（${chNames || 'Telegram / Gotify'}）`;
      pushBtn.disabled = false;
    }
    const canPasskey = !!(mfa.passkeys?.length > 0 && window.isSecureContext && navigator.credentials?.get);
    $('#mfa-stepup-passkey-btn')?.classList.toggle('hidden', !canPasskey);
    $('#mfa-stepup-totp-form')?.classList.toggle('hidden', !mfa.totpEnabled);
    if ($('#mfa-stepup-code')) $('#mfa-stepup-code').value = '';

    let settled = false;
    const pollState = { aborted: false };
    const finish = (ok, val) => {
      if (settled) return;
      settled = true;
      pollState.aborted = true;
      dlg.close();
      if (ok) resolve(val); else reject(val);
    };
    const cancelBtn = $('#mfa-stepup-cancel-x');
    if (cancelBtn) cancelBtn.onclick = () => finish(false, new Error('已取消二次确认'));
    dlg.oncancel = () => finish(false, new Error('已取消二次确认'));

    if (extBtn) extBtn.onclick = async () => {
      extBtn.disabled = true;
      $('#mfa-stepup-error').textContent = '';
      try {
        const start = await api('/api/external-auth/step-up/start', {
          method: 'POST',
          body: { actionTitle: actionLabel }
        });
        const chText = (start.channelsSent || []).length ? start.channelsSent.join(' / ') : 'ZeroGate 审批队列';
        if (extStEl) {
          extStEl.textContent = `已推送至 ${chText}，等待您的审批（剩余 ${start.expiresInSeconds}s）…`;
          extStEl.classList.remove('hidden');
        }
        while (!pollState.aborted && !settled) {
          await new Promise(r => setTimeout(r, 1200));
          if (pollState.aborted || settled) return;
          const st = await api(`/api/external-auth/step-up/${encodeURIComponent(start.ticketId)}/status`);
          if (st.status === 'approved' && st.stepUpToken) {
            finish(true, st.stepUpToken);
            return;
          }
          if (st.status === 'rejected') {
            $('#mfa-stepup-error').textContent = '外置 ZeroGate 审批单已被拒绝。';
            break;
          }
          if (st.status === 'expired' || st.status === 'canceled' || st.remainingSeconds <= 0) {
            $('#mfa-stepup-error').textContent = '外置审批已超时，请重试或改用本机动态码。';
            break;
          }
          if (extStEl) extStEl.textContent = `已推送至 ${chText}，等待审批（剩余 ${st.remainingSeconds}s）…`;
        }
      } catch (err) {
        $('#mfa-stepup-error').textContent = err.message;
      } finally {
        if (extStEl && $('#mfa-stepup-error').textContent) extStEl.classList.add('hidden');
        extBtn.disabled = false;
      }
    };

    if (pushBtn) pushBtn.onclick = async () => {
      pushBtn.disabled = true;
      $('#mfa-stepup-error').textContent = '';
      try {
        const start = await api('/api/push-approve/step-up/start', {
          method: 'POST',
          body: { actionTitle: actionLabel }
        });
        const chNames = (start.sentChannels || []).map(c => c === 'telegram' ? 'Telegram' : 'Gotify').join(' / ');
        if (pushStEl) {
          pushStEl.textContent = `已推送至 ${chNames}，请点击批准（剩余 ${start.expiresInSeconds}s）…`;
          pushStEl.classList.remove('hidden');
        }
        while (!pollState.aborted && !settled) {
          await new Promise(r => setTimeout(r, 1200));
          if (pollState.aborted || settled) return;
          const st = await api(`/api/push-approve/step-up/${encodeURIComponent(start.ticketId)}/status`);
          if (st.status === 'approved' && st.stepUpToken) {
            finish(true, st.stepUpToken);
            return;
          }
          if (st.status === 'rejected') {
            $('#mfa-stepup-error').textContent = '推送审批已被拒绝。';
            break;
          }
          if (st.status === 'expired' || st.remainingSeconds <= 0) {
            $('#mfa-stepup-error').textContent = '推送审批已超时，请重试或改用 6 位动态码。';
            break;
          }
          if (pushStEl) pushStEl.textContent = `已推送至 ${chNames}，等待您点击批准（剩余 ${st.remainingSeconds}s）…`;
        }
      } catch (err) {
        $('#mfa-stepup-error').textContent = err.message;
      } finally {
        if (pushStEl && $('#mfa-stepup-error').textContent) pushStEl.classList.add('hidden');
        pushBtn.disabled = false;
      }
    };

    const pkBtn = $('#mfa-stepup-passkey-btn');
    if (pkBtn) pkBtn.onclick = async () => {
      pkBtn.disabled = true;
      $('#mfa-stepup-error').textContent = '';
      try {
        const opts = await api('/api/mfa/step-up/webauthn/options', { method: 'POST', body: {} });
        const assertion = await performWebAuthnGet(opts);
        const res = await api('/api/mfa/step-up/webauthn/verify', { method: 'POST', body: assertion });
        finish(true, res.stepUpToken);
      } catch (err) {
        $('#mfa-stepup-error').textContent = err.message || 'Passkey 确认失败';
      } finally { pkBtn.disabled = false; }
    };

    const form = $('#mfa-stepup-totp-form');
    if (form) form.onsubmit = async ev => {
      ev.preventDefault();
      $('#mfa-stepup-error').textContent = '';
      try {
        const res = await api('/api/mfa/step-up/totp', { method: 'POST', body: { code: $('#mfa-stepup-code')?.value || '' } });
        finish(true, res.stepUpToken);
      } catch (err) {
        $('#mfa-stepup-error').textContent = err.message;
      }
    };
    dlg.showModal();
  });
}

function fmtRemain(sec) {
  const s = Math.max(0, Math.floor(sec));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return `${m} 分 ${String(r).padStart(2, '0')} 秒`;
}

function renderZeroTrustCards() {
  if (!currentZeroTrust) return;
  const zt = currentZeroTrust;
  const badge = $('#zt-score-badge');
  if (badge) {
    badge.className = `badge ${zt.level === 'high' ? 'ok' : (zt.level === 'medium' ? 'warn' : 'danger')}`;
    badge.textContent = `零信任评分：${zt.score} / 100`;
  }
  const batchUkBtn = $('#zt-batch-unique-btn');
  if (batchUkBtn) {
    batchUkBtn.classList.toggle('hidden', !(zt.sharedKeyServerCount > 0));
    batchUkBtn.textContent = `🔑 一键批量转为一机一密（${zt.sharedKeyServerCount} 台）`;
  }
  const isolatedCount = (zt.productionServerCount || 0) + (zt.coreServerCount || 0);
  const metrics = $('#zt-metrics-row');
  if (metrics) {
    metrics.innerHTML = `
      <span class="badge blue">总主机：${zt.totalServers} 台</span>
      ${zt.sshCertServerCount > 0 ? `<span class="badge ok">🎫 SSH CA 短期证书：${zt.sshCertServerCount}</span>` : ''}
      <span class="badge ok">一机一密/独立私钥：${zt.uniqueKeyServerCount}</span>
      <span class="badge ${zt.sharedKeyServerCount > 0 ? 'warn' : 'ok'}">共享密钥主机：${zt.sharedKeyServerCount}</span>
      ${zt.passwordServerCount > 0 ? `<span class="badge warn">密码认证主机：${zt.passwordServerCount}</span>` : ''}
      ${zt.externalAuthEnabled ? `<span class="badge ok">🛡️ ${zt.externalApprovalsEnabled ? 'ZeroGate 统一认证 + 审批' : 'ZeroGate 统一登录'}</span>` : ''}
      ${isolatedCount > 0 ? `<span class="badge blue">分域隔离：Tier 1 (${zt.productionServerCount}) / Tier 2 (${zt.coreServerCount})</span>` : ''}
      ${zt.canaryServerCount ? `<span class="badge warn">🪤 诱饵主机：${zt.canaryServerCount}</span>` : ''}`;
  }
  const tierFold = $('#zt-tier-fold');
  const tierFoldBadge = $('#zt-tier-fold-badge');
  if (tierFoldBadge) {
    tierFoldBadge.className = `badge ${isolatedCount > 0 ? 'blue' : ''}`;
    tierFoldBadge.textContent = isolatedCount > 0
      ? `已隔离 ${isolatedCount} 台主机（Tier 1: ${zt.productionServerCount} · Tier 2: ${zt.coreServerCount}）`
      : '当前 0 台隔离主机 · 默认折叠';
  }
  if (tierFold && !tierFold.dataset.userToggled) {
    tierFold.open = isolatedCount > 0;
  }
  const wrap = $('#zt-tier-cards');
  if (wrap) {
    wrap.innerHTML = (zt.tiers || []).map(t => {
      const isCore = t.tier === 'core';
      const statusCls = !t.initialized ? '' : (t.isLocked ? 'ok' : 'warn');
      const statusText = !t.initialized ? '未启用' : (t.isLocked ? '🔒 已密封锁定' : `🔓 已临时解锁 · 剩余 ${fmtRemain(t.remainingSeconds)}`);
      const actions = !t.initialized
        ? `<button type="button" class="button primary sm" data-tier-init="${t.tier}">初始化 ${isCore ? 'Tier 2' : 'Tier 1'} 安全域</button>`
        : (t.isLocked
          ? `<button type="button" class="button primary sm" data-tier-unlock="${t.tier}">🔓 临时解锁 ${t.defaultTtlMinutes} 分钟</button>`
          : `<button type="button" class="button secondary sm" data-tier-extend="${t.tier}">⏱ 续期 ${t.defaultTtlMinutes} 分钟</button>
             <button type="button" class="button danger-btn sm" data-tier-seal="${t.tier}">🔒 立即锁定</button>`)
          + `<button type="button" class="button secondary sm" data-tier-change-pass="${t.tier}">🔑 改口令</button>`;
      const mcpToggle = (!isCore && t.initialized)
        ? `<label class="check-line" style="margin:8px 0 0;font-size:12px"><input type="checkbox" data-tier-mcp-toggle="${t.tier}" ${t.allowMcpWhenUnlocked ? 'checked' : ''}> 解锁窗口内允许 AI (MCP) 访问</label>`
        : (isCore ? '<div class="footnote" style="margin:8px 0 0">策略硬限制：核心域 (Tier 2) 永久禁止任何 MCP 访问。</div>' : '');
      return `<div style="padding:12px 14px;border:1px solid var(--line);border-radius:10px;background:var(--bg-soft,#f8fafc)">
        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px">
          <strong style="font-size:13.5px">${escapeHtml(t.label)}</strong>
          <span class="badge ${statusCls}" data-tier-status="${t.tier}">${statusText}</span>
        </div>
        <div class="footnote" style="margin:0 0 8px">隔离主机：${t.serverCount} 台${t.keyId ? ` · DEK ID：<span class="mono">${escapeHtml(t.keyId)}</span>` : ''} · 默认 ${t.defaultTtlMinutes} 分钟自动重锁</div>
        <div class="toolbar" style="gap:6px;flex-wrap:wrap">${actions}</div>
        ${mcpToggle}
      </div>`;
    }).join('');
  }
  const recs = $('#zt-recommendations');
  if (recs) {
    recs.innerHTML = (zt.recommendations || []).length
      ? `<strong>加固建议：</strong><br>${zt.recommendations.map(r => `• ${escapeHtml(r)}`).join('<br>')}`
      : '<span style="color:var(--ok,#16a34a)">🎉 零信任关键防线已全部就绪！</span>';
  }
  renderMfaPanel(zt.mfa);
}

function renderMfaPanel(mfa) {
  if (!mfa) return;
  const badge = $('#mfa-status-badge');
  if (badge) {
    badge.className = `badge ${mfa.mfaEnabled ? 'ok' : 'warn'}`;
    badge.textContent = mfa.mfaEnabled
      ? `已启用（Passkey ${mfa.passkeys?.length || 0} 个${mfa.totpEnabled ? ' · TOTP 已开' : ''}）`
      : '未启用（建议开启）';
  }
  const hint = $('#mfa-webauthn-hint');
  if (hint) {
    hint.textContent = window.isSecureContext
      ? '当前环境支持 Passkey：点击「绑定指纹 / Passkey」即可接入手机/Windows Hello/Mac TouchID/YubiKey。'
      : '提示：当前通过非 HTTPS 局域网地址访问，浏览器安全策略会拦截 Passkey 接口。请改用 HTTPS 或 localhost 绑定指纹；局域网 HTTP 下可直接使用右侧 TOTP 动态口令。';
  }
  const pkList = $('#mfa-passkey-list');
  if (pkList) {
    const pks = mfa.passkeys || [];
    pkList.innerHTML = pks.length
      ? pks.map(p => `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;padding:7px 10px;border:1px solid var(--line);border-radius:8px;margin-bottom:6px">
          <div><strong style="font-size:12.5px">${escapeHtml(p.name)}</strong><div class="footnote" style="margin:2px 0 0">${p.algorithm === -7 ? 'ES256' : 'RS256'} · 添加于 ${escapeHtml(fmtDate(p.createdAt))}${p.lastUsedAt ? ` · 最近使用 ${escapeHtml(fmtDate(p.lastUsedAt))}` : ''}</div></div>
          <button type="button" class="button secondary sm" data-remove-passkey="${escapeHtml(p.id)}">移除</button>
        </div>`).join('')
      : '<p class="footnote">尚未绑定 Passkey 设备。</p>';
  }
  $('#mfa-totp-disabled-box')?.classList.toggle('hidden', !!mfa.totpEnabled);
  $('#mfa-totp-enabled-box')?.classList.toggle('hidden', !mfa.totpEnabled);
  if (mfa.totpEnabled && $('#mfa-totp-meta')) {
    $('#mfa-totp-meta').textContent = `已启用 TOTP 动态口令（启用时间：${fmtDate(mfa.totpEnabledAt)} · 剩余一次性恢复码：${mfa.recoveryCodesRemaining} 个）。`;
  }
  updateMfaTabBadge();
}

async function loadZeroTrustStatus() {
  if (!$('#zero-trust-panel')) return;
  try {
    currentZeroTrust = await api('/api/vault/zero-trust');
    renderZeroTrustCards();
    loadSshCaStatus();
    if (ztCountdownTimer) clearInterval(ztCountdownTimer);
    ztCountdownTimer = setInterval(() => {
      if (!currentZeroTrust) return;
      let changed = false;
      for (const t of currentZeroTrust.tiers || []) {
        if (!t.isLocked && t.remainingSeconds > 0) {
          t.remainingSeconds -= 1;
          changed = true;
          const el = document.querySelector(`[data-tier-status="${t.tier}"]`);
          if (el) el.textContent = `🔓 已临时解锁 · 剩余 ${fmtRemain(t.remainingSeconds)}`;
          if (t.remainingSeconds === 0) { loadZeroTrustStatus(); loadServers(); }
        }
      }
      if (!changed && ztCountdownTimer) { clearInterval(ztCountdownTimer); ztCountdownTimer = null; }
    }, 1000);
  } catch (err) {
    if ($('#zt-score-badge')) {
      $('#zt-score-badge').className = 'badge danger';
      $('#zt-score-badge').textContent = '加载失败';
    }
  }
}

$('#refresh-zt-status')?.addEventListener('click', loadZeroTrustStatus);

async function loadSshCaStatus() {
  const badge = $('#zt-sshca-badge');
  const metaEl = $('#zt-sshca-meta');
  const batchBtn = $('#zt-sshca-batch-btn');
  if (!badge || !metaEl) return;
  try {
    const ca = await api('/api/ssh-ca/status');
    currentSshCaStatus = ca;
    if (!ca.zeroGateConfigured) {
      badge.className = 'badge warn';
      badge.textContent = '待接入 ZeroGate';
      batchBtn?.classList.add('hidden');
      metaEl.textContent = '请先在上方「1. ZeroGate 零信任中心接入」保存连接，再开启 OpenSSH 短期证书（零静态私钥）。';
      return;
    }
    if (ca.error) {
      badge.className = 'badge warn';
      badge.textContent = 'CA 暂不可达';
      batchBtn?.classList.add('hidden');
      metaEl.textContent = ca.error;
      return;
    }
    if (!ca.appEnabled) {
      badge.className = 'badge warn';
      badge.textContent = '未在 ZeroGate 授权';
      batchBtn?.classList.add('hidden');
      metaEl.innerHTML = `ZeroGate CA 指纹：<code class="mono">${escapeHtml(ca.fingerprint || '—')}</code>。请前往 ZeroGate 控制台「<strong>KMS 与 SSH 证书 → OpenSSH 短期证书 CA</strong>」为当前应用开启签发权限并配置允许的用户名（如 <code>root</code>），然后点击右侧刷新。`;
      return;
    }
    const eligible = (servers || []).filter(s => !s.disabled && !s.isCanary && !s.tierLocked && s.authType !== 'sshCert');
    badge.className = 'badge ok';
    badge.textContent = `CA 已授权 · ${ca.sshCertServerCount || 0} 台使用中`;
    if (batchBtn) {
      batchBtn.classList.toggle('hidden', eligible.length === 0);
      batchBtn.textContent = `🎫 一键下发 CA 并切换短期证书（${eligible.length} 台）`;
    }
    const principalsText = (ca.allowedPrincipals || []).length ? ca.allowedPrincipals.join(', ') : '未配置（请在 ZeroGate 添加如 root）';
    metaEl.innerHTML = `CA 指纹：<code class="mono">${escapeHtml(ca.fingerprint || '—')}</code> · 允许登录用户：<code>${escapeHtml(principalsText)}</code> · 最大有效期：${Math.round((ca.maxTtlSeconds || 1800) / 60)} 分钟${ca.requireApproval ? ' · <span style="color:#b45309">已开启按次审批（建议关闭以支持自动续签）</span>' : ''}`;
  } catch (err) {
    badge.className = 'badge warn';
    badge.textContent = '查询失败';
    metaEl.textContent = err.message;
  }
}

$('#zt-sshca-refresh-btn')?.addEventListener('click', loadSshCaStatus);

$('#zt-sshca-batch-btn')?.addEventListener('click', () => {
  const eligible = (servers || []).filter(s => !s.disabled && !s.isCanary && !s.tierLocked && s.authType !== 'sshCert');
  const listEl = $('#batch-sshca-server-list');
  if (listEl) {
    listEl.innerHTML = eligible.length
      ? eligible.map(s => `<label class="check-line" style="margin:0;padding:5px 2px;align-items:center;gap:8px"><input type="checkbox" class="batch-sshca-chk" value="${escapeHtml(s.id)}"> <span style="font-weight:600">${escapeHtml(s.name)}</span> <span class="footnote mono" style="margin:0">(${escapeHtml(s.username)}@${escapeHtml(s.host)}:${s.port})</span></label>`).join('')
      : '<p class="footnote" style="margin:0">所有在线主机均已切换为 SSH CA 短期证书。</p>';
  }
  if ($('#batch-sshca-ca-fp')) {
    $('#batch-sshca-ca-fp').textContent = currentSshCaStatus?.fingerprint
      ? `ZeroGate User CA 指纹：${currentSshCaStatus.fingerprint} · 允许用户：${(currentSshCaStatus.allowedPrincipals || []).join(', ') || '-'}`
      : '';
  }
  $('#batch-sshca-config-box')?.classList.remove('hidden');
  if ($('#batch-sshca-clear-hist')) $('#batch-sshca-clear-hist').checked = false;
  if ($('#batch-sshca-progress')) { $('#batch-sshca-progress').textContent = ''; $('#batch-sshca-progress').classList.add('hidden'); }
  if ($('#batch-sshca-results')) { $('#batch-sshca-results').innerHTML = ''; $('#batch-sshca-results').classList.add('hidden'); }
  if ($('#batch-sshca-error')) $('#batch-sshca-error').textContent = '';
  const submitBtn = $('#batch-sshca-submit-btn');
  if (submitBtn) {
    submitBtn.classList.toggle('hidden', eligible.length === 0);
    submitBtn.disabled = false;
    submitBtn.textContent = '🎫 开始安全下发并实测切换';
  }
  if ($('#batch-sshca-close-btn')) {
    $('#batch-sshca-close-btn').className = 'button secondary';
    $('#batch-sshca-close-btn').textContent = '关闭';
  }
  $('#batch-sshca-dialog')?.showModal();
});

$('#batch-sshca-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const submitBtn = $('#batch-sshca-submit-btn') || e.submitter;
  const progEl = $('#batch-sshca-progress');
  const out = $('#batch-sshca-results');
  const ids = [...document.querySelectorAll('.batch-sshca-chk:checked')].map(el => el.value);
  if (!ids.length) { $('#batch-sshca-error').textContent = '请至少选择 1 台主机。'; return; }
  if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = '⏳ 正在逐台下发 CA 并实测短期证书…'; }
  $('#batch-sshca-error').textContent = '';
  if (progEl) {
    progEl.textContent = `⏳ 正在为 ${ids.length} 台主机写入 CA 公钥、校验 sshd 配置并签发短期证书实测 SSH 登录，请稍候…`;
    progEl.classList.remove('hidden');
  }
  try {
    const stepUpToken = await requestStepUpTokenIfNeeded(`批量将 ${ids.length} 台主机切换为 ZeroGate SSH CA 短期证书`);
    const res = await api('/api/servers/batch-enable-ssh-ca', {
      method: 'POST',
      body: {
        serverIds: ids,
        clearOldCredentialHistory: !!$('#batch-sshca-clear-hist')?.checked,
        stepUpToken
      }
    });
    if (progEl) progEl.classList.add('hidden');
    $('#batch-sshca-config-box')?.classList.add('hidden');
    const allOk = res.failed === 0 && res.succeeded > 0;
    const summaryBanner = `<div style="padding:10px 12px;border-radius:10px;margin-bottom:10px;font-size:13.5px;font-weight:600;border:1px solid ${allOk ? 'rgba(22,163,74,.3)' : 'rgba(217,119,6,.35)'};background:${allOk ? 'rgba(22,163,74,.08)' : 'rgba(217,119,6,.08)'};color:${allOk ? '#15803d' : '#b45309'}">${allOk ? `🎉 全部 ${res.succeeded} 台主机已成功切换为 ZeroGate SSH CA 短期证书（数据库零静态私钥）！` : `批量切换完成：成功 ${res.succeeded} 台，失败 ${res.failed} 台（失败主机已自动回滚，未失联）`}</div>`;
    if (out) {
      out.classList.remove('hidden');
      out.innerHTML = summaryBanner + (res.results || []).map(r => `
        <div style="padding:9px 12px;border:1px solid var(--line);border-radius:8px;margin-bottom:6px;background:var(--bg-soft,#f8fafc)">
          <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
            <strong>${escapeHtml(r.serverName)}</strong>
            <span class="badge ${r.success ? 'ok' : 'danger'}" style="white-space:nowrap">${r.success ? '✅ 短期证书已生效' : '❌ 已回滚/失败'}</span>
          </div>
          <div class="footnote" style="margin:4px 0 0;line-height:1.5">${escapeHtml(r.message)}</div>
        </div>`).join('');
    }
    if (submitBtn) submitBtn.classList.add('hidden');
    if ($('#batch-sshca-close-btn')) {
      $('#batch-sshca-close-btn').className = 'button primary';
      $('#batch-sshca-close-btn').textContent = '完成并关闭';
    }
    toast(`SSH CA 切换完成：成功 ${res.succeeded} 台${res.failed ? `，失败 ${res.failed} 台` : ''}`);
    await Promise.all([loadZeroTrustStatus(), loadServers(), loadSharedKeys()]);
  } catch (err) {
    if (progEl) progEl.classList.add('hidden');
    $('#batch-sshca-error').textContent = err.message;
  } finally {
    if (submitBtn && !submitBtn.classList.contains('hidden')) {
      submitBtn.disabled = false;
      submitBtn.textContent = '🎫 开始安全下发并实测切换';
    }
  }
});

function openTierUnlockDialog(tier, initialErr = '') {
  const dlg = $('#tier-unlock-dialog');
  if (!dlg) return;
  const label = tier === 'core' ? '核心资产域 (Tier 2)' : '生产安全域 (Tier 1)';
  $('#tier-unlock-tier').value = tier;
  $('#tier-unlock-title').textContent = `🔓 临时解锁 ${label}`;
  $('#tier-unlock-secret').value = '';
  $('#tier-unlock-secret').type = 'password';
  $('#tier-unlock-use-recovery').checked = false;
  $('#tier-unlock-secret-label').textContent = '安全域解锁口令';
  $('#tier-unlock-error').textContent = initialErr || '';
  dlg.showModal();
  setTimeout(() => $('#tier-unlock-secret')?.focus(), 40);
}

$('#tier-unlock-use-recovery')?.addEventListener('change', e => {
  const rec = !!e.target.checked;
  $('#tier-unlock-secret-label').textContent = rec ? '安全域恢复密钥（SPVT-...）' : '安全域解锁口令';
  $('#tier-unlock-secret').type = rec ? 'text' : 'password';
  $('#tier-unlock-secret').placeholder = rec ? 'SPVT-XXXX-XXXX-...' : '输入安全域独立口令';
});

$('#zt-tier-cards')?.addEventListener('click', async e => {
  const initBtn = e.target.closest('[data-tier-init]');
  if (initBtn) {
    const tier = initBtn.dataset.tierInit;
    $('#tier-init-form').reset();
    $('#tier-init-tier').value = tier;
    $('#tier-init-title').textContent = `初始化 ${tier === 'core' ? '核心资产域 (Tier 2)' : '生产安全域 (Tier 1)'}`;
    $('#tier-init-mcp-wrap')?.classList.toggle('hidden', tier === 'core');
    $('#tier-init-error').textContent = '';
    $('#tier-init-dialog')?.showModal();
    return;
  }
  const unlockBtn = e.target.closest('[data-tier-unlock]');
  if (unlockBtn) { openTierUnlockDialog(unlockBtn.dataset.tierUnlock); return; }
  const extendBtn = e.target.closest('[data-tier-extend]');
  if (extendBtn) {
    const tier = extendBtn.dataset.tierExtend;
    try {
      const stepUpToken = await requestStepUpTokenIfNeeded('续期解锁安全域');
      await api(`/api/vault/tiers/${tier}/extend`, { method: 'POST', body: { stepUpToken } });
      toast('已续期临时解锁窗口');
      await loadZeroTrustStatus();
    } catch (err) { toast(err.message); }
    return;
  }
  const sealBtn = e.target.closest('[data-tier-seal]');
  if (sealBtn) {
    const tier = sealBtn.dataset.tierSeal;
    try {
      await api(`/api/vault/tiers/${tier}/seal`, { method: 'POST', body: {} });
      toast('已锁定安全域并擦除内存 DEK（不影响日常域 MCP）');
      await Promise.all([loadZeroTrustStatus(), loadServers()]);
    } catch (err) { toast(err.message); }
    return;
  }
  const cpBtn = e.target.closest('[data-tier-change-pass]');
  if (cpBtn) {
    const tier = cpBtn.dataset.tierChangePass;
    $('#tier-change-pass-form')?.reset();
    if ($('#tier-cp-tier')) $('#tier-cp-tier').value = tier;
    if ($('#tier-cp-title')) $('#tier-cp-title').textContent = `🔑 修改 ${tier === 'core' ? '核心资产域 (Tier 2)' : '生产安全域 (Tier 1)'} 解锁口令`;
    if ($('#tier-cp-error')) $('#tier-cp-error').textContent = '';
    $('#tier-change-pass-dialog')?.showModal();
  }
});

$('#zt-tier-cards')?.addEventListener('change', async e => {
  const chk = e.target.closest('[data-tier-mcp-toggle]');
  if (!chk) return;
  const tier = chk.dataset.tierMcpToggle;
  const t = currentZeroTrust?.tiers?.find(x => x.tier === tier);
  try {
    const stepUpToken = await requestStepUpTokenIfNeeded('修改安全域 MCP 访问策略');
    await api(`/api/vault/tiers/${tier}/settings`, {
      method: 'PUT',
      body: { defaultTtlMinutes: t?.defaultTtlMinutes || 60, allowMcpWhenUnlocked: chk.checked, stepUpToken }
    });
    toast(chk.checked ? '已允许在解锁窗口内通过 MCP 访问 Tier 1' : '已禁止 MCP 访问 Tier 1');
    await loadZeroTrustStatus();
  } catch (err) {
    chk.checked = !chk.checked;
    toast(err.message);
  }
});

$('#tier-init-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  $('#tier-init-error').textContent = '';
  try {
    const tier = $('#tier-init-tier').value;
    const stepUpToken = await requestStepUpTokenIfNeeded('初始化隔离安全域');
    const res = await api(`/api/vault/tiers/${tier}/init`, {
      method: 'POST',
      body: {
        passphrase: $('#tier-init-pass').value,
        confirmPassphrase: $('#tier-init-confirm').value,
        defaultTtlMinutes: Number($('#tier-init-ttl').value || 60),
        allowMcpWhenUnlocked: tier === 'core' ? false : !!$('#tier-init-allow-mcp')?.checked,
        stepUpToken
      }
    });
    $('#tier-init-dialog')?.close();
    const tierLabel = tier === 'core' ? '核心资产域 (Tier 2)' : '生产安全域 (Tier 1)';
    showRecoveryKeyModal(res.recoveryKey, {
      title: `🗝️ 请立即离线保存 ${tierLabel} 恢复密钥`,
      desc: `此恢复密钥仅在本次显示一次（前缀 SPVT-），用于紧急解锁「${tierLabel}」，与主 Vault 恢复密钥（SPVR-）相互独立，请务必分开命名保存。`,
      filePrefix: `serverpilot-tier-${tier}-recovery`,
      headerLabel: `ServerPilot ${tierLabel} 一次性离线恢复密钥`
    });
    await Promise.all([loadZeroTrustStatus(), loadServers()]);
  } catch (err) {
    $('#tier-init-error').textContent = err.message;
  } finally { if (b) b.disabled = false; }
});

$('#tier-unlock-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  $('#tier-unlock-error').textContent = '';
  try {
    const tier = $('#tier-unlock-tier').value;
    const stepUpToken = await requestStepUpTokenIfNeeded('临时解锁安全域');
    await api(`/api/vault/tiers/${tier}/unlock`, {
      method: 'POST',
      body: {
        secret: $('#tier-unlock-secret').value,
        useRecoveryKey: !!$('#tier-unlock-use-recovery').checked,
        ttlMinutes: Number($('#tier-unlock-ttl').value || 60),
        stepUpToken
      }
    });
    $('#tier-unlock-dialog')?.close();
    toast('安全域已临时解锁');
    await Promise.all([loadZeroTrustStatus(), loadServers(), loadCachedSnapshots()]);
  } catch (err) {
    $('#tier-unlock-error').textContent = err.message;
  } finally { if (b) b.disabled = false; }
});

$('#tier-change-pass-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  if ($('#tier-cp-error')) $('#tier-cp-error').textContent = '';
  try {
    const tier = $('#tier-cp-tier').value;
    const stepUpToken = await requestStepUpTokenIfNeeded('修改安全域解锁口令');
    await api(`/api/vault/tiers/${tier}/change-passphrase`, {
      method: 'POST',
      body: {
        currentPassphrase: $('#tier-cp-cur').value,
        newPassphrase: $('#tier-cp-new').value,
        confirmPassphrase: $('#tier-cp-confirm').value,
        stepUpToken
      }
    });
    $('#tier-change-pass-dialog')?.close();
    toast('安全域解锁口令已更新（原 SPVT 恢复密钥继续有效）');
    await loadZeroTrustStatus();
  } catch (err) {
    if ($('#tier-cp-error')) $('#tier-cp-error').textContent = err.message;
  } finally { if (b) b.disabled = false; }
});

// --- MFA Panel Handlers ---
$('#mfa-totp-start-btn')?.addEventListener('click', async () => {
  try {
    const res = await api('/api/mfa/totp/setup', { method: 'POST', body: {} });
    $('#mfa-totp-secret').textContent = res.secretBase32;
    $('#mfa-totp-setup-box')?.classList.remove('hidden');
    $('#mfa-totp-error').textContent = '';
  } catch (err) { toast(err.message); }
});
$('#mfa-copy-totp-secret')?.addEventListener('click', () => copyText($('#mfa-totp-secret')?.textContent || '', '已复制 TOTP 密钥'));
$('#mfa-totp-confirm-btn')?.addEventListener('click', async () => {
  $('#mfa-totp-error').textContent = '';
  try {
    const res = await api('/api/mfa/totp/enable', {
      method: 'POST',
      body: { code: $('#mfa-totp-verify-code').value, adminPassword: $('#mfa-totp-admin-pwd').value }
    });
    $('#mfa-totp-setup-box')?.classList.add('hidden');
    $('#mfa-totp-verify-code').value = '';
    $('#mfa-totp-admin-pwd').value = '';
    $('#mfa-recovery-codes-text').textContent = (res.recoveryCodes || []).join('\n');
    $('#mfa-recovery-dialog')?.showModal();
    await loadZeroTrustStatus();
  } catch (err) { $('#mfa-totp-error').textContent = err.message; }
});
$('#mfa-copy-recovery')?.addEventListener('click', () => copyText($('#mfa-recovery-codes-text')?.textContent || '', '已复制应急恢复码'));
$('#mfa-totp-disable-btn')?.addEventListener('click', async () => {
  $('#mfa-totp-disable-error').textContent = '';
  try {
    await api('/api/mfa/totp/disable', {
      method: 'POST',
      body: { adminPassword: $('#mfa-totp-disable-pwd').value, code: $('#mfa-totp-disable-code').value }
    });
    $('#mfa-totp-disable-pwd').value = '';
    $('#mfa-totp-disable-code').value = '';
    toast('已关闭 TOTP 动态口令');
    await loadZeroTrustStatus();
  } catch (err) { $('#mfa-totp-disable-error').textContent = err.message; }
});

$('#mfa-add-passkey-btn')?.addEventListener('click', async e => {
  const btn = e.currentTarget;
  $('#mfa-passkey-error').textContent = '';
  if (!window.isSecureContext || !navigator.credentials?.create) {
    $('#mfa-passkey-error').textContent = '当前环境非 HTTPS/localhost，浏览器禁止创建 Passkey。';
    return;
  }
  const adminPassword = $('#mfa-passkey-admin-pwd')?.value || '';
  if (!adminPassword) { $('#mfa-passkey-error').textContent = '请先输入当前管理员密码。'; return; }
  btn.disabled = true;
  try {
    const opts = await api('/api/mfa/webauthn/register/options', { method: 'POST', body: {} });
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: b64UrlToBytes(opts.challenge),
        rp: { id: opts.rpId, name: opts.rpName || 'ServerPilot' },
        user: { id: new Uint8Array([1, 2, 3, 4]), name: 'admin', displayName: 'ServerPilot Admin' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        excludeCredentials: (opts.allowCredentialIds || []).map(id => ({ type: 'public-key', id: b64UrlToBytes(id) })),
        authenticatorSelection: { userVerification: 'preferred' },
        timeout: 60000
      }
    });
    const name = ($('#mfa-passkey-name')?.value || '').trim() || 'Passkey 设备';
    await api('/api/mfa/webauthn/register/verify', {
      method: 'POST',
      body: {
        challengeId: opts.challengeId,
        name,
        clientDataJson: bytesToB64Url(cred.response.clientDataJSON),
        attestationObject: bytesToB64Url(cred.response.attestationObject),
        adminPassword
      }
    });
    $('#mfa-passkey-name').value = '';
    $('#mfa-passkey-admin-pwd').value = '';
    toast(`已绑定 Passkey：${name}`);
    await loadZeroTrustStatus();
  } catch (err) {
    $('#mfa-passkey-error').textContent = err.message || '绑定 Passkey 已取消或失败';
  } finally { btn.disabled = false; }
});

$('#mfa-passkey-list')?.addEventListener('click', async e => {
  const btn = e.target.closest('[data-remove-passkey]');
  if (!btn) return;
  if (!confirm('确认移除此 Passkey 设备？')) return;
  try {
    const stepUpToken = await requestStepUpTokenIfNeeded('移除 Passkey 设备');
    const qs = stepUpToken ? `?stepUpToken=${encodeURIComponent(stepUpToken)}` : '';
    await api(`/api/mfa/webauthn/${encodeURIComponent(btn.dataset.removePasskey)}${qs}`, { method: 'DELETE' });
    toast('已移除 Passkey 设备');
    await loadZeroTrustStatus();
  } catch (err) { toast(err.message); }
});

// --- Per-Server Unique Key Rotation & SSH CA Switch ---
$('#server-enable-sshca-btn')?.addEventListener('click', async e => {
  const id = $('#server-form').elements.namedItem('id').value;
  if (!id) return;
  const s = servers.find(x => x.id === id);
  if (!confirm(`确认将服务器「${s?.name || id}」切换为 ZeroGate SSH CA 短期证书？\n\n系统会先下发 CA 公钥、通过 sshd -t 校验并用真实 15 分钟短期证书实测登录，通过后才清空数据库静态凭据；失败将自动回滚且保留原有 authorized_keys。`)) return;
  const btn = e.currentTarget;
  btn.disabled = true;
  const oldText = btn.textContent;
  btn.textContent = '⏳ 正在下发 CA 并实测登录…';
  $('#server-error').textContent = '';
  try {
    const stepUpToken = await requestStepUpTokenIfNeeded(`将 ${s?.name || id} 切换为 SSH CA 短期证书`);
    const res = await api(`/api/servers/${encodeURIComponent(id)}/enable-ssh-ca`, {
      method: 'POST',
      body: { clearOldCredentialHistory: false, stepUpToken }
    });
    $('#server-dialog')?.close();
    toast(res.message || '已成功切换为 ZeroGate SSH CA 短期证书');
    await Promise.all([loadServers(), loadSharedKeys(), loadZeroTrustStatus()]);
  } catch (err) {
    $('#server-error').textContent = err.message;
  } finally {
    btn.disabled = false;
    btn.textContent = oldText;
  }
});

$('#server-open-rotate-unique')?.addEventListener('click', () => {
  const id = $('#server-form').elements.namedItem('id').value;
  if (!id) return;
  const s = servers.find(x => x.id === id);
  $('#unique-key-rotate-form')?.reset();
  $('#uk-rotate-server-id').value = id;
  $('#uk-rotate-subtitle').textContent = `服务器「${s?.name || id}」：将生成专属 Ed25519 私钥，实测通过后才切换数据库。`;
  $('#uk-auto-pass').checked = true;
  $('#uk-manual-pass-wrap')?.classList.add('hidden');
  $('#uk-disable-fwd').checked = true;
  $('#uk-remove-old').checked = false;
  $('#uk-rotate-error').textContent = '';
  $('#unique-key-rotate-dialog')?.showModal();
});
$('#uk-auto-pass')?.addEventListener('change', e => {
  $('#uk-manual-pass-wrap')?.classList.toggle('hidden', !!e.target.checked);
});
$('#unique-key-rotate-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  $('#uk-rotate-error').textContent = '';
  try {
    const serverId = $('#uk-rotate-server-id').value;
    const stepUpToken = await requestStepUpTokenIfNeeded('转为一机一密');
    const res = await api(`/api/servers/${encodeURIComponent(serverId)}/rotate-unique-key`, {
      method: 'POST',
      body: {
        autoGeneratePassphrase: !!$('#uk-auto-pass').checked,
        passphrase: $('#uk-auto-pass').checked ? null : ($('#uk-manual-pass').value || null),
        restrictFromIp: ($('#uk-restrict-from').value || '').trim() || null,
        disableForwarding: !!$('#uk-disable-fwd').checked,
        removePreviousKey: !!$('#uk-remove-old').checked,
        stepUpToken
      }
    });
    $('#unique-key-rotate-dialog')?.close();
    $('#server-dialog')?.close();
    toast(res.message);
    await Promise.all([loadServers(), loadSharedKeys()]);
  } catch (err) {
    $('#uk-rotate-error').textContent = err.message;
  } finally { if (b) b.disabled = false; }
});

document.querySelectorAll('.staging-preset-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const input = $('#set-staging-hours');
    if (input) input.value = btn.dataset.stagingHours || '24';
  });
});

async function saveSystemSettings(e) {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  try {
    const retentionRaw = Number($('#set-staging-hours')?.value ?? 24);
    if (!Number.isInteger(retentionRaw) || retentionRaw < 1 || retentionRaw > 168) {
      toast('暂存区保留时长必须为 1 至 168 之间的整数小时（最长 7 天）');
      return;
    }
    const gPrioRaw = Number($('#set-gotify-priority')?.value ?? 5);
    await api('/api/settings', {
      method: 'PUT',
      body: {
        auditRecordDetails: $('#set-audit-details').checked,
        allowAdminPasswordForMcp: $('#set-admin-mcp').checked,
        allowDirectConnect: $('#set-allow-direct')?.checked ?? false,
        stagingRetentionHours: retentionRaw,
        commandGuardEnabled: $('#set-guard-enabled').checked,
        commandGuardBlockMcpHighRisk: $('#set-guard-mcp-block').checked,
        commandGuardCustomRules: $('#set-guard-custom').value,
        anomalyAutoSealTiers: $('#set-anomaly-autoseal')?.checked ?? true,
        anomalyThresholdPerMin: Number($('#set-anomaly-threshold')?.value ?? 15),
        canaryAutoSealTiers: $('#set-canary-autoseal')?.checked ?? true,
        pushApproveChannel: $('#set-push-approve-channel')?.value ?? 'auto',
        pushApproveBaseUrl: ($('#set-push-approve-baseurl')?.value ?? '').trim(),
        trustedDeviceDays: Number($('#set-trusted-device-days')?.value ?? 7),
        notifications: {
          enabled: $('#set-notify-enabled').checked,
          channel: $('#set-notify-channel').value,
          webhookUrl: $('#set-notify-url').value,
          telegramBotToken: $('#set-tg-token').value || null,
          telegramChatId: $('#set-tg-chatid').value,
          gotifyUrl: $('#set-gotify-url')?.value ?? null,
          gotifyToken: $('#set-gotify-token')?.value || null,
          gotifyPriority: Number.isFinite(gPrioRaw) ? gPrioRaw : 5,
          notifyOnLogin: $('#set-notify-login').checked,
          notifyOnPasswordChange: $('#set-notify-pwd').checked,
          notifyOnServerAlert: $('#set-notify-alert').checked,
          notifyOnSecurity: $('#set-notify-security')?.checked ?? true,
          notifyOnResourceAlert: $('#set-notify-resource')?.checked ?? false,
          notifyOnJobEvent: $('#set-notify-job').checked
        }
      }
    });
    await loadSettings();
    toast('系统设置已保存');
  } catch (err) { toast(err.message); }
  finally { if (b) b.disabled = false; }
}
$('#settings-form').onsubmit = saveSystemSettings;
if ($('#settings-notify-form')) $('#settings-notify-form').onsubmit = saveSystemSettings;
if ($('#settings-push-form')) $('#settings-push-form').onsubmit = saveSystemSettings;

$('#push-goto-notify-btn')?.addEventListener('click', () => activateSettingsTab('notifications'));
$('#revoke-trusted-device-btn')?.addEventListener('click', async () => {
  try {
    await api('/api/mfa/trusted-device/revoke', { method: 'POST', body: {} });
    toast('已取消当前浏览器设备信任，下次登录将重新要求二次验证');
    await loadSettings();
  } catch (err) { toast(err.message); }
});

$('#zt-batch-unique-btn')?.addEventListener('click', () => {
  const sharedServers = (servers || []).filter(s => !s.disabled && !s.isCanary && !s.tierLocked && s.sharedKeyId);
  const listEl = $('#batch-uk-server-list');
  if (listEl) {
    listEl.innerHTML = sharedServers.length
      ? sharedServers.map(s => `<label class="check-line" style="margin:0;padding:5px 2px;align-items:center;gap:8px"><input type="checkbox" class="batch-uk-chk" value="${escapeHtml(s.id)}" checked> <span style="font-weight:600">${escapeHtml(s.name)}</span> <span class="footnote mono" style="margin:0">(${escapeHtml(s.username)}@${escapeHtml(s.host)}:${s.port})</span></label>`).join('')
      : '<p class="footnote" style="margin:0">当前没有在线的共享密钥主机可转换。</p>';
  }
  $('#batch-uk-config-box')?.classList.remove('hidden');
  if ($('#batch-uk-progress')) { $('#batch-uk-progress').textContent = ''; $('#batch-uk-progress').classList.add('hidden'); }
  if ($('#batch-uk-results')) { $('#batch-uk-results').innerHTML = ''; $('#batch-uk-results').classList.add('hidden'); }
  if ($('#batch-uk-error')) $('#batch-uk-error').textContent = '';
  const submitBtn = $('#batch-uk-submit-btn');
  if (submitBtn) {
    submitBtn.classList.toggle('hidden', sharedServers.length === 0);
    submitBtn.disabled = false;
    submitBtn.textContent = '🔑 开始批量安全转换';
  }
  if ($('#batch-uk-close-btn')) {
    $('#batch-uk-close-btn').className = 'button secondary';
    $('#batch-uk-close-btn').textContent = '关闭';
  }
  $('#batch-unique-key-dialog')?.showModal();
});

$('#batch-unique-key-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const submitBtn = $('#batch-uk-submit-btn') || e.submitter;
  const progEl = $('#batch-uk-progress');
  const out = $('#batch-uk-results');
  const ids = [...document.querySelectorAll('.batch-uk-chk:checked')].map(el => el.value);
  if (!ids.length) { $('#batch-uk-error').textContent = '请至少选择 1 台主机。'; return; }
  if (submitBtn) {
    submitBtn.disabled = true;
    submitBtn.textContent = '⏳ 正在逐台转换并实测…';
  }
  $('#batch-uk-error').textContent = '';
  if (progEl) {
    progEl.textContent = `⏳ 正在为 ${ids.length} 台主机逐台生成专属 Ed25519 密钥并实测 SSH 登录（约需 ${ids.length * 2}–${ids.length * 4} 秒），请稍候…`;
    progEl.classList.remove('hidden');
  }
  try {
    const stepUpToken = await requestStepUpTokenIfNeeded(`批量将 ${ids.length} 台主机转为一机一密`);
    const res = await api('/api/servers/batch-rotate-unique-key', {
      method: 'POST',
      body: {
        serverIds: ids,
        autoGeneratePassphrase: !!$('#batch-uk-auto-pass')?.checked,
        restrictFromIp: ($('#batch-uk-restrict-from')?.value || '').trim() || null,
        disableForwarding: !!$('#batch-uk-disable-fwd')?.checked,
        removePreviousKey: !!$('#batch-uk-remove-old')?.checked,
        stepUpToken
      }
    });
    if (progEl) progEl.classList.add('hidden');
    $('#batch-uk-config-box')?.classList.add('hidden');
    const allOk = res.failed === 0 && res.succeeded > 0;
    const summaryBanner = `<div style="padding:10px 12px;border-radius:10px;margin-bottom:10px;font-size:13.5px;font-weight:600;border:1px solid ${allOk ? 'rgba(22,163,74,.3)' : 'rgba(217,119,6,.35)'};background:${allOk ? 'rgba(22,163,74,.08)' : 'rgba(217,119,6,.08)'};color:${allOk ? '#15803d' : '#b45309'}">${allOk ? `🎉 全部 ${res.succeeded} 台主机已成功转为「一机一密」并实测 SSH 登录通过！` : `批量转换完成：成功 ${res.succeeded} 台，失败 ${res.failed} 台（失败主机已自动回滚，未失联）`}</div>`;
    if (out) {
      out.classList.remove('hidden');
      out.innerHTML = summaryBanner + (res.results || []).map(r => `
        <div style="padding:9px 12px;border:1px solid var(--line);border-radius:8px;margin-bottom:6px;background:var(--bg-soft,#f8fafc)">
          <div style="display:flex;justify-content:space-between;gap:8px;align-items:center">
            <strong>${escapeHtml(r.serverName)}</strong>
            <span class="badge ${r.success ? 'ok' : 'danger'}" style="white-space:nowrap">${r.success ? '✅ 实测已切换' : '❌ 已回滚/失败'}</span>
          </div>
          <div class="footnote" style="margin:4px 0 0;line-height:1.5">${escapeHtml(r.message)}</div>
        </div>`).join('');
    }
    if (submitBtn) submitBtn.classList.add('hidden');
    if ($('#batch-uk-close-btn')) {
      $('#batch-uk-close-btn').className = 'button primary';
      $('#batch-uk-close-btn').textContent = '完成并关闭';
    }
    toast(`批量转换完成：成功 ${res.succeeded} 台${res.failed ? `，失败 ${res.failed} 台` : ''}`);
    await Promise.all([loadZeroTrustStatus(), loadServers(), loadSharedKeys()]);
  } catch (err) {
    if (progEl) progEl.classList.add('hidden');
    $('#batch-uk-error').textContent = err.message;
  } finally {
    if (submitBtn && !submitBtn.classList.contains('hidden')) {
      submitBtn.disabled = false;
      submitBtn.textContent = '🔑 开始批量安全转换';
    }
  }
});

$('#test-notify-btn').onclick = async e => {
  e.target.disabled = true;
  try {
    const r = await api('/api/notifications/test', { method: 'POST' });
    toast(r.message);
  } catch (err) { toast(err.message); }
  finally { e.target.disabled = false; }
};

async function loadExternalAuthConfig() {
  if (!$('#external-auth-form')) return;
  const cbEl = $('#ext-auth-callback-uri');
  if (cbEl) cbEl.textContent = `${location.origin}/api/auth/oidc/callback`;
  try {
    const c = await api('/api/external-auth/config');
    if ($('#ext-auth-enabled')) $('#ext-auth-enabled').checked = !!c.enabled;
    if ($('#ext-auth-approvals')) $('#ext-auth-approvals').checked = !!c.useForApprovals;
    if ($('#ext-auth-name')) $('#ext-auth-name').value = c.displayName || 'ZeroGate 零信任中心';
    if ($('#ext-auth-issuer')) $('#ext-auth-issuer').value = c.issuerUrl || '';
    if ($('#ext-auth-client-id')) $('#ext-auth-client-id').value = c.clientId || '';
    if ($('#ext-auth-client-secret')) {
      $('#ext-auth-client-secret').value = '';
      $('#ext-auth-client-secret').placeholder = c.hasClientSecret ? '已加密保存（留空保留原 Secret）' : '输入 ZeroGate 生成的 Client Secret';
    }
    if ($('#ext-auth-allowed-subjects')) $('#ext-auth-allowed-subjects').value = c.allowedSubjects || '';
    const hasCreds = !!(c.issuerUrl && c.clientId && c.hasClientSecret);
    const activeAny = !!(c.enabled || (hasCreds && c.useForApprovals));
    const badge = $('#ext-auth-status-badge');
    if (badge) {
      if (c.enabled && c.useForApprovals) {
        badge.className = 'badge ok';
        badge.textContent = '已启用（OIDC + 统一审批）';
      } else if (c.enabled) {
        badge.className = 'badge ok';
        badge.textContent = '已启用（仅 OIDC 登录）';
      } else if (hasCreds && c.useForApprovals) {
        badge.className = 'badge ok';
        badge.textContent = '已接入（统一审批 / KMS / CA）';
      } else if (hasCreds) {
        badge.className = 'badge blue';
        badge.textContent = '已接入凭据（KMS / CA 可用）';
      } else {
        badge.className = 'badge warn';
        badge.textContent = '未接入';
      }
    }
    const banner = $('#ext-auth-active-banner');
    if (banner) banner.classList.toggle('hidden', !activeAny);
    const localFold = $('#mfa-local-fallback-fold');
    const localFoldPill = $('#local-mfa-fold-pill');
    const localFoldTitle = $('#local-mfa-fold-title');
    if (localFoldTitle) {
      localFoldTitle.textContent = c.enabled
        ? '🧰 4. 本地应急兜底与防入侵（TOTP 动态口令 · Telegram/Gotify 推送审批 · IP 封禁）'
        : '🧰 4. 本地应急认证与防入侵（TOTP 动态口令 · Telegram/Gotify 推送审批 · IP 封禁）';
    }
    if (localFoldPill) {
      localFoldPill.className = `badge ${c.enabled ? 'blue' : 'ok'}`;
      localFoldPill.textContent = c.enabled ? '已由 ZeroGate 托管 · 本地兜底' : '本地兜底可用';
    }
    if (localFold && !localFold.dataset.userToggled) {
      localFold.open = !c.enabled;
    }
    updateMfaTabBadge();
  } catch {}
}
$('#mfa-local-fallback-fold > summary')?.addEventListener('click', () => { const el = $('#mfa-local-fallback-fold'); if (el) el.dataset.userToggled = '1'; });

$('#ext-auth-copy-cb')?.addEventListener('click', () => {
  copyText($('#ext-auth-callback-uri')?.textContent || `${location.origin}/api/auth/oidc/callback`, '已复制 OIDC 回调地址');
});

$('#external-auth-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  if ($('#ext-auth-test-result')) $('#ext-auth-test-result').textContent = '';
  try {
    await api('/api/external-auth/config', {
      method: 'PUT',
      body: {
        enabled: !!$('#ext-auth-enabled')?.checked,
        displayName: ($('#ext-auth-name')?.value || '').trim(),
        issuerUrl: ($('#ext-auth-issuer')?.value || '').trim(),
        clientId: ($('#ext-auth-client-id')?.value || '').trim(),
        clientSecret: ($('#ext-auth-client-secret')?.value || '').trim() || null,
        allowedSubjects: ($('#ext-auth-allowed-subjects')?.value || '').trim(),
        useForApprovals: !!$('#ext-auth-approvals')?.checked
      }
    });
    const localFold = $('#mfa-local-fallback-fold');
    if (localFold) delete localFold.dataset.userToggled;
    await Promise.all([loadExternalAuthConfig(), loadZeroTrustStatus(), loadZeroGateKmsStatus(), loadSshCaStatus()]);
    try {
      const sess = await api('/api/session');
      if (sess) {
        currentSessionMeta = {
          externalAuthEnabled: !!sess.externalAuthEnabled,
          externalAuthName: sess.externalAuthName || '',
          externalAuthApprovals: !!sess.externalAuthApprovals
        };
      }
      updateMfaTabBadge();
    } catch {}
    toast('外置零信任认证与审批设置已保存');
  } catch (err) { toast(err.message); }
  finally { if (b) b.disabled = false; }
});

$('#ext-auth-test-btn')?.addEventListener('click', async e => {
  const b = e.currentTarget;
  b.disabled = true;
  const out = $('#ext-auth-test-result');
  if (out) { out.style.color = 'var(--muted)'; out.textContent = '正在探测 OIDC 发现文档与 JWKS 公钥…'; }
  try {
    const r = await api('/api/external-auth/test', { method: 'POST', body: {} });
    if (out) {
      out.style.color = r.ok ? 'var(--ok, #16a34a)' : 'var(--danger, #dc2626)';
      out.textContent = r.message;
    }
    toast(r.ok ? '外置零信任中心连通测试通过' : r.message);
  } catch (err) {
    if (out) { out.style.color = 'var(--danger, #dc2626)'; out.textContent = err.message; }
    toast(err.message);
  } finally { b.disabled = false; }
});

async function loadAutoBackupStatus() {
  if (!$('#auto-backup-form')) return;
  try {
    const st = await api('/api/backups/auto');
    renderAutoBackupStatus(st);
  } catch {}
}

function renderAutoBackupStatus(st) {
  if (!st) return;
  if ($('#ab-enabled')) $('#ab-enabled').checked = !!st.enabled;
  if ($('#ab-interval')) {
    const sel = $('#ab-interval');
    const val = String(st.intervalHours || 24);
    if (![...sel.options].some(o => o.value === val)) {
      const opt = document.createElement('option');
      opt.value = val;
      opt.textContent = `每 ${val} 小时`;
      sel.appendChild(opt);
    }
    sel.value = val;
  }
  if ($('#ab-retention')) $('#ab-retention').value = st.maxRetention || 14;
  if ($('#ab-send-tg')) $('#ab-send-tg').checked = !!st.sendToTelegram;
  if ($('#ab-extra-dir')) $('#ab-extra-dir').value = st.extraDirectory || '';
  $('#ab-arm-box')?.classList.toggle('hidden', !!st.armed);

  const badges = $('#ab-status-badges');
  if (badges) {
    badges.innerHTML = `
      <span class="badge ${st.enabled ? 'ok' : ''}">${st.enabled ? '定时备份已启用' : '定时备份已暂停'}</span>
      <span class="badge ${st.armed ? 'ok' : 'warn'}">${st.armed ? '登录密码公钥已就绪' : '待激活（重新登录或下方激活）'}</span>
      <span class="badge blue">本地保留：${st.backupCount || 0} / ${st.maxRetention || 14} 份</span>
      <span class="badge ${st.sendToTelegram && st.telegramReady ? 'ok' : ''}">Telegram 异地：${st.sendToTelegram ? (st.telegramReady ? '已就绪' : '需先配置 Telegram') : '未开启'}</span>
      ${st.nextRunAt ? `<span class="badge">下次计划：${escapeHtml(fmtDate(st.nextRunAt))}</span>` : ''}`;
  }
  if ($('#ab-last-result')) {
    $('#ab-last-result').textContent = st.lastRunAt
      ? `最近备份：${fmtDate(st.lastRunAt)} · ${st.lastResult || '成功'}`
      : '尚未执行过自动备份。';
  }
  const listEl = $('#ab-file-list');
  if (listEl) {
    const files = st.files || [];
    listEl.innerHTML = files.length
      ? `<div class="table-wrap" style="max-height:220px;overflow-y:auto;border:1px solid var(--line);border-radius:10px">
          <table>
            <thead><tr><th>备份文件名</th><th style="width:90px">大小</th><th style="width:170px">生成时间</th><th style="width:165px;text-align:right">操作</th></tr></thead>
            <tbody>${files.map(f => `<tr>
              <td class="mono" style="font-size:12px">${escapeHtml(f.fileName)}</td>
              <td class="mono" style="font-size:12px;white-space:nowrap">${fmtBytes(f.size)}</td>
              <td style="font-size:12px;white-space:nowrap">${escapeHtml(fmtDate(f.createdAt))}</td>
              <td style="text-align:right;white-space:nowrap">
                <a class="link-button" href="/api/backups/auto/${encodeURIComponent(f.fileName)}/download" style="margin-right:8px">下载</a>
                <button type="button" class="link-button" data-ab-restore="${escapeHtml(f.fileName)}" style="margin-right:8px">恢复</button>
                <button type="button" class="link-button danger" data-ab-delete="${escapeHtml(f.fileName)}">删除</button>
              </td>
            </tr>`).join('')}</tbody>
          </table>
        </div>`
      : '<p class="footnote">暂无本地自动备份记录，点击右上角「立即备份一次」即可生成首份加密备份。</p>';
  }
}

$('#auto-backup-form')?.addEventListener('submit', async e => {
  e.preventDefault();
  const b = e.submitter;
  if (b) b.disabled = true;
  try {
    const st = await api('/api/backups/auto/config', {
      method: 'PUT',
      body: {
        enabled: !!$('#ab-enabled')?.checked,
        intervalHours: Number($('#ab-interval')?.value || 24),
        maxRetention: Number($('#ab-retention')?.value || 14),
        sendToTelegram: !!$('#ab-send-tg')?.checked,
        extraDirectory: ($('#ab-extra-dir')?.value || '').trim()
      }
    });
    renderAutoBackupStatus(st);
    toast('自动定时加密备份策略已保存');
  } catch (err) { toast(err.message); }
  finally { if (b) b.disabled = false; }
});

$('#ab-arm-btn')?.addEventListener('click', async e => {
  const b = e.currentTarget;
  const pwd = $('#ab-arm-password')?.value || '';
  if (!pwd) return toast('请输入当前管理员登录密码');
  b.disabled = true;
  try {
    const st = await api('/api/backups/auto/arm', { method: 'POST', body: { password: pwd } });
    if ($('#ab-arm-password')) $('#ab-arm-password').value = '';
    renderAutoBackupStatus(st);
    toast('已绑定登录密码公钥，自动加密备份已激活！');
  } catch (err) { toast(err.message); }
  finally { b.disabled = false; }
});

$('#ab-run-now-btn')?.addEventListener('click', async e => {
  const b = e.currentTarget;
  b.disabled = true;
  b.textContent = '⏳ 正在加密备份…';
  try {
    const res = await api('/api/backups/auto/run', { method: 'POST', body: {} });
    renderAutoBackupStatus(res.status);
    toast(`已生成加密备份：${res.fileName}${res.telegramSent ? '（已同步发至 Telegram）' : ''}`);
  } catch (err) { toast(err.message); }
  finally {
    b.disabled = false;
    b.textContent = '💾 立即备份一次';
  }
});

$('#ab-file-list')?.addEventListener('click', async e => {
  const delBtn = e.target.closest('[data-ab-delete]');
  if (delBtn) {
    const fn = delBtn.dataset.abDelete;
    if (!confirm(`确认删除本地备份文件「${fn}」？`)) return;
    try {
      const st = await api(`/api/backups/auto/${encodeURIComponent(fn)}`, { method: 'DELETE' });
      renderAutoBackupStatus(st);
      toast(`已删除备份：${fn}`);
    } catch (err) { toast(err.message); }
    return;
  }
  const restBtn = e.target.closest('[data-ab-restore]');
  if (restBtn) {
    const fn = restBtn.dataset.abRestore;
    const pwd = prompt(`输入生成备份「${fn}」时的管理员登录密码以解密恢复：`);
    if (!pwd) return;
    const overwrite = confirm('是否覆盖同名的现有服务器、密钥与片段？（点「取消」仅补齐缺失项）');
    try {
      const r = await api(`/api/backups/auto/${encodeURIComponent(fn)}/restore`, {
        method: 'POST',
        body: { passphrase: pwd, overwriteExisting: overwrite }
      });
      await Promise.all([loadSharedKeys(), loadServers(), loadSnippets(), loadSettings()]);
      toast(`恢复完成：服务器 ${r.serversImported} 台（跳过 ${r.serversSkipped} 台）、共享密钥 ${r.sharedKeysImported} 个`);
    } catch (err) { toast(err.message); }
  }
});

$('#backup-export-form').onsubmit = async e => {
  e.preventDefault();
  const b = e.submitter;
  b.disabled = true;
  try {
    const env = await api('/api/backup/export', { method: 'POST', body: { passphrase: $('#backup-export-pass').value } });
    const blob = new Blob([JSON.stringify(env, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `serverpilot-backup-${new Date().toISOString().slice(0, 10)}.spbak.json`;
    a.click();
    URL.revokeObjectURL(url);
    $('#backup-export-pass').value = '';
    toast('加密备份已导出');
  } catch (err) { toast(err.message); }
  finally { b.disabled = false; }
};

$('#backup-import-form').onsubmit = async e => {
  e.preventDefault();
  const file = $('#backup-import-file').files[0];
  if (!file) return toast('请选择备份文件');
  const b = e.submitter;
  b.disabled = true;
  $('#backup-import-result').textContent = '正在解密并恢复…';
  try {
    const payload = await file.text();
    const r = await api('/api/backup/import', {
      method: 'POST',
      body: { passphrase: $('#backup-import-pass').value, payload, overwriteExisting: $('#backup-import-overwrite').checked }
    });
    $('#backup-import-result').textContent = `导入完成：服务器 ${r.serversImported} 台（跳过 ${r.serversSkipped} 台）、共享私钥 ${r.sharedKeysImported} 个、命令片段 ${r.snippetsImported} 条。`;
    $('#backup-import-form').reset();
    await Promise.all([loadSharedKeys(), loadServers(), loadSnippets(), loadSettings()]);
    toast('备份已恢复');
  } catch (err) {
    $('#backup-import-result').textContent = err.message;
    toast(err.message);
  } finally { b.disabled = false; }
};

// --- Failed / Systemd Services Diagnostic Dialog ---
let servicesDlgServer = null;
let servicesDlgFailedOnly = true;

async function loadFailedServicesList() {
  const s = servicesDlgServer;
  if (!s) return;
  const rowsEl = $('#svc-dlg-rows');
  const sumEl = $('#svc-dlg-summary');
  const errEl = $('#svc-dlg-error');
  errEl.textContent = '';
  rowsEl.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:18px">正在查询 systemd 服务状态…</td></tr>';
  $('#svc-tab-failed').classList.toggle('active', servicesDlgFailedOnly);
  $('#svc-tab-all').classList.toggle('active', !servicesDlgFailedOnly);
  try {
    const r = await api(`/api/servers/${encodeURIComponent(s.id)}/services?failedOnly=${servicesDlgFailedOnly ? 'true' : 'false'}`);
    if (!r.available) {
      sumEl.textContent = r.message || '远端主机未安装或未启用 systemd';
      rowsEl.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--muted);padding:18px">${escapeHtml(sumEl.textContent)}</td></tr>`;
      return;
    }
    const units = r.units || [];
    if (servicesDlgFailedOnly) {
      const snap = snapshots.get(s.id);
      if (snap && snap.failedServices !== r.failedCount) {
        snap.failedServices = r.failedCount;
        renderServers();
        updateMetrics();
      }
      sumEl.textContent = r.failedCount > 0
        ? `共检测到 ${r.failedCount} 个处于 failed 状态的异常单元，点击右侧「查看日志」可查看 journalctl 报错原因。`
        : '当前没有处于 failed 状态的异常服务。';
    } else {
      sumEl.textContent = `共列出 ${units.length} 个 systemd 服务（其中异常 ${r.failedCount} 个）。`;
    }
    if (!units.length) {
      rowsEl.innerHTML = `<tr><td colspan="4" style="text-align:center;color:var(--ok,#15803d);padding:20px">${servicesDlgFailedOnly ? '✅ 当前没有异常服务' : '暂无服务单元'}</td></tr>`;
      return;
    }
    rowsEl.innerHTML = units.map(u => {
      const isBad = (u.active || '').toLowerCase() === 'failed' || (u.sub || '').toLowerCase() === 'failed';
      const cls = isBad ? 'danger' : ((u.active || '').toLowerCase() === 'active' ? 'ok' : '');
      return `<tr>
        <td class="mono" style="font-size:12px;font-weight:600;word-break:break-all">${escapeHtml(u.unit)}</td>
        <td style="white-space:nowrap"><span class="badge ${cls}">${escapeHtml(u.active)} / ${escapeHtml(u.sub)}</span> <span class="footnote" style="margin:0 0 0 4px">${escapeHtml(u.load)}</span></td>
        <td style="font-size:12.5px;color:var(--ink-secondary);line-height:1.45">${escapeHtml(u.description || '—')}</td>
        <td style="text-align:right;white-space:nowrap"><button type="button" class="link-button" style="white-space:nowrap" data-svc-log="${escapeHtml(u.unit)}">查看日志</button></td>
      </tr>`;
    }).join('');
  } catch (err) {
    errEl.textContent = err.message;
    rowsEl.innerHTML = '<tr><td colspan="4" style="text-align:center;color:var(--danger);padding:18px">加载失败</td></tr>';
  }
}

async function openFailedServicesDialog(s) {
  if (!s) return;
  servicesDlgServer = s;
  servicesDlgFailedOnly = true;
  $('#svc-dlg-title').textContent = `异常服务列表 · ${s.name}`;
  $('#svc-dlg-subtitle').textContent = `${s.username}@${s.host}:${s.port}`;
  $('#svc-dlg-summary').textContent = '';
  $('#svc-dlg-error').textContent = '';
  $('#svc-logs-box').classList.add('hidden');
  $('#svc-logs-text').textContent = '';
  $('#failed-services-dialog').showModal();
  await loadFailedServicesList();
}

$('#svc-tab-failed')?.addEventListener('click', () => { servicesDlgFailedOnly = true; loadFailedServicesList(); });
$('#svc-tab-all')?.addEventListener('click', () => { servicesDlgFailedOnly = false; loadFailedServicesList(); });
$('#svc-refresh-btn')?.addEventListener('click', () => loadFailedServicesList());
$('#svc-open-ws-btn')?.addEventListener('click', () => {
  const s = servicesDlgServer;
  $('#failed-services-dialog').close();
  if (s) runServerAction(s, 'terminal');
});
$('#svc-copy-logs')?.addEventListener('click', () => copyText($('#svc-logs-text').textContent, '服务日志已复制'));
$('#svc-dlg-rows')?.addEventListener('click', async e => {
  const btn = e.target.closest('[data-svc-log]');
  if (!btn || !servicesDlgServer) return;
  const unit = btn.dataset.svcLog;
  btn.disabled = true;
  $('#svc-dlg-error').textContent = '';
  $('#svc-logs-box').classList.remove('hidden');
  $('#svc-logs-title').textContent = `journalctl 最近日志 · ${unit}`;
  $('#svc-logs-text').textContent = '正在读取日志…';
  try {
    const r = await api(`/api/servers/${encodeURIComponent(servicesDlgServer.id)}/services/logs?unit=${encodeURIComponent(unit)}&lines=120`);
    $('#svc-logs-text').textContent = r.output || '（无输出日志）';
  } catch (err) {
    $('#svc-logs-text').textContent = '';
    $('#svc-dlg-error').textContent = err.message;
  } finally { btn.disabled = false; }
});

// --- Ephemeral One-Time Direct Connection ---
let directServer = null;
let currentDirectLease = null;
let directCountdownTimer = null;

function stopDirectCountdown() {
  if (directCountdownTimer) { clearInterval(directCountdownTimer); directCountdownTimer = null; }
}

function syncDirectUiState() {
  $('#ws-direct-btn')?.classList.toggle('hidden', !allowDirectConnect);
  $('#workspace-direct-btn')?.classList.toggle('hidden', !allowDirectConnect);
  if (!allowDirectConnect) {
    directRiskConfirmedServerId = '';
    if ($('#direct-confirm-dialog')?.open) $('#direct-confirm-dialog').close();
    if ($('#direct-dialog')?.open) $('#direct-dialog').close();
  }
  renderServers();
  if ($('#quick-jump-dialog')?.open) renderQuickJumpList($('#quick-jump-input')?.value || '');
}

$('#direct-dialog').addEventListener('close', () => {
  stopDirectCountdown();
  currentDirectLease = null;
  directRiskConfirmedServerId = '';
  $('#direct-manual-key').textContent = '';
  $('#direct-ps-scp').textContent = '';
  $('#direct-ps-ssh').textContent = '';
  $('#direct-bash-scp').textContent = '';
  $('#direct-bash-ssh').textContent = '';
});

$('#direct-confirm-dialog')?.addEventListener('close', () => {
  const ack = $('#direct-risk-ack');
  if (ack) ack.checked = false;
  if ($('#direct-confirm-proceed')) $('#direct-confirm-proceed').disabled = true;
});

$('#direct-risk-ack')?.addEventListener('change', e => {
  if ($('#direct-confirm-proceed')) $('#direct-confirm-proceed').disabled = !e.target.checked;
});

$('#direct-goto-settings-btn')?.addEventListener('click', () => {
  directRiskConfirmedServerId = '';
  $('#direct-confirm-dialog')?.close();
  navigateTo('security');
  activateSettingsTab('policy');
  setTimeout(() => $('#set-allow-direct')?.focus(), 80);
});

$('#direct-confirm-proceed')?.addEventListener('click', async () => {
  if (!directServer || !$('#direct-risk-ack')?.checked) return;
  if (!allowDirectConnect) {
    $('#direct-confirm-dialog')?.close();
    return toast('系统设置已关闭「本机直连」功能');
  }
  directRiskConfirmedServerId = directServer.id;
  $('#direct-confirm-dialog')?.close();
  const s = directServer;
  $('#direct-server-title').textContent = `本机一次性短时直连 · ${s.name}`;
  $('#direct-server-subtitle').textContent = `${s.username}@${s.host}:${s.port}`;
  $('#direct-jump-warn').classList.toggle('hidden', !(s.jumpServerId || s.proxy));
  $('#direct-error').textContent = '';
  $('#direct-note').value = '';
  $('#direct-active-panel').classList.add('hidden');
  $('#direct-dialog').showModal();
  await loadDirectLeases();
});

$('#workspace-direct-btn').onclick = () => { if (selected) openDirectDialog(selected); };

$$('[data-direct-tab]').forEach(b => b.onclick = () => {
  $$('[data-direct-tab]').forEach(x => x.classList.toggle('active', x === b));
  const t = b.dataset.directTab;
  $('#direct-pane-ps').classList.toggle('hidden', t !== 'ps');
  $('#direct-pane-bash').classList.toggle('hidden', t !== 'bash');
  $('#direct-pane-manual').classList.toggle('hidden', t !== 'manual');
});

async function openDirectDialog(s) {
  if (!s) return;
  if (!allowDirectConnect) {
    toast('系统设置已关闭「本机直连」功能，请先前往「安全与设置」开启');
    return;
  }
  if (s.disabled) {
    toast('该服务器已被禁用，请先启用后再操作');
    return;
  }
  directServer = s;
  currentDirectLease = null;
  directRiskConfirmedServerId = '';
  stopDirectCountdown();
  $('#direct-confirm-server').textContent = `${s.name} (${s.username}@${s.host}:${s.port})`;
  if ($('#direct-risk-ack')) $('#direct-risk-ack').checked = false;
  if ($('#direct-confirm-proceed')) $('#direct-confirm-proceed').disabled = true;
  $('#direct-confirm-dialog').showModal();
}

function leaseStatusBadge(st) {
  return {
    active: '<span class="badge ok">有效中</span>',
    consumed: '<span class="badge blue">已连上焚毁</span>',
    revoked: '<span class="badge">已吊销</span>',
    expired: '<span class="badge warn">已过期清理</span>',
    cleanup_pending: '<span class="badge warn">待清理</span>'
  }[st] || `<span class="badge">${escapeHtml(st)}</span>`;
}

async function loadDirectLeases() {
  if (!directServer) return;
  try {
    const list = await api('/api/direct-leases?serverId=' + encodeURIComponent(directServer.id));
    $('#direct-leases-rows').innerHTML = list.length ? list.map(l => `<tr>
      <td class="mono" style="font-size:11.5px">${escapeHtml(l.commentTag)}</td>
      <td>${leaseStatusBadge(l.status)}</td>
      <td style="font-size:11.5px">${fmtDate(l.createdAt)}</td>
      <td style="font-size:11.5px">${fmtDate(l.expiresAt)}</td>
      <td style="font-size:11.5px">${escapeHtml(l.note || '—')}</td>
      <td>${(l.status === 'active' || l.status === 'cleanup_pending')
        ? `<div class="row-actions"><button type="button" class="link-button" data-lease-consume="${l.id}">焚毁</button><button type="button" class="link-button danger" data-lease-revoke="${l.id}">吊销</button></div>`
        : ''}</td>
    </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted)">暂无直连租约记录</td></tr>';

    if (currentDirectLease) {
      const updated = list.find(x => x.id === currentDirectLease.id);
      if (updated && updated.status !== currentDirectLease.status) {
        currentDirectLease.status = updated.status;
        updateDirectCountdownUI();
      }
    }
  } catch (err) { toast(err.message); }
}

function updateDirectCountdownUI() {
  const l = currentDirectLease;
  if (!l) return;
  const badge = $('#direct-status-badge');
  const cd = $('#direct-countdown');
  const rem = Math.max(0, Math.ceil((new Date(l.expiresAt).getTime() - Date.now()) / 1000));
  if (l.status === 'active' && rem > 0) {
    badge.className = 'badge ok';
    badge.textContent = '有效中';
    cd.textContent = `剩余 ${rem}s`;
  } else if (l.status === 'consumed') {
    badge.className = 'badge blue';
    badge.textContent = '已连上焚毁';
    cd.textContent = '公钥已从目标机移除（已建连接保持不断）';
    stopDirectCountdown();
  } else if (l.status === 'revoked') {
    badge.className = 'badge';
    badge.textContent = '已吊销';
    cd.textContent = '公钥已撤销';
    stopDirectCountdown();
  } else {
    badge.className = 'badge warn';
    badge.textContent = '已过期';
    cd.textContent = '有效窗口已结束';
    stopDirectCountdown();
    loadDirectLeases();
  }
  const active = l.status === 'active' && rem > 0;
  $('#direct-consume-btn').disabled = !active;
  $('#direct-revoke-btn').disabled = !active && l.status !== 'cleanup_pending';
}

function renderDirectSnippets() {
  const l = currentDirectLease;
  if (!l) return;
  const localPath = ($('#direct-local-path').value || 'D:\\path\\to\\file.tar.gz').trim();
  const remotePath = ($('#direct-remote-path').value || '/tmp/').trim();
  const consumeUrl = `${location.origin}/direct-leases/${l.id}/consume`;
  const scpHost = l.host.includes(':') && !l.host.startsWith('[') ? `[${l.host}]` : l.host;
  const keyText = l.privateKey.trimEnd();
  const psKeyEsc = keyText;
  const psLocal = localPath.replace(/'/g, "''");
  const psRemoteTarget = `${l.username}@${scpHost}:${remotePath}`.replace(/'/g, "''");

  $('#direct-ps-scp').textContent =
`$k = "$env:TEMP\\sp_${l.id}.key"
@'
${psKeyEsc}
'@ | Set-Content -Encoding ascii $k
icacls $k /inheritance:r /grant:r "$(whoami):F" | Out-Null
$j = Start-Job { param($u,$t) Start-Sleep 12; try { Invoke-RestMethod -Method Post -Uri $u -Headers @{ Authorization = "Bearer $t" } | Out-Null } catch {} } -ArgumentList '${consumeUrl}','${l.consumeToken}'
try {
  scp -i $k -P ${l.port} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new '${psLocal}' '${psRemoteTarget}'
} finally {
  Remove-Item $k -Force -ErrorAction SilentlyContinue
  try { Invoke-RestMethod -Method Post -Uri '${consumeUrl}' -Headers @{ Authorization = 'Bearer ${l.consumeToken}' } | Out-Null } catch {}
  Remove-Job $j -Force -ErrorAction SilentlyContinue
}`;

  $('#direct-ps-ssh').textContent =
`$k = "$env:TEMP\\sp_${l.id}.key"
@'
${psKeyEsc}
'@ | Set-Content -Encoding ascii $k
icacls $k /inheritance:r /grant:r "$(whoami):F" | Out-Null
$j = Start-Job { param($u,$t) Start-Sleep 12; try { Invoke-RestMethod -Method Post -Uri $u -Headers @{ Authorization = "Bearer $t" } | Out-Null } catch {} } -ArgumentList '${consumeUrl}','${l.consumeToken}'
try {
  ssh -i $k -p ${l.port} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 ${l.username}@${l.host}
} finally {
  Remove-Item $k -Force -ErrorAction SilentlyContinue
  try { Invoke-RestMethod -Method Post -Uri '${consumeUrl}' -Headers @{ Authorization = 'Bearer ${l.consumeToken}' } | Out-Null } catch {}
  Remove-Job $j -Force -ErrorAction SilentlyContinue
}`;

  const bashLocal = localPath.replace(/'/g, "'\\''");
  const bashRemote = remotePath.replace(/'/g, "'\\''");
  $('#direct-bash-scp').textContent =
`k=$(mktemp /tmp/sp_${l.id}.XXXXXX)
cat > "$k" <<'EOF'
${keyText}
EOF
chmod 600 "$k"
(sleep 12 && curl -sf -X POST -H "Authorization: Bearer ${l.consumeToken}" "${consumeUrl}" >/dev/null 2>&1 || true) &
BG=$!; trap 'kill $BG 2>/dev/null || true; rm -f "$k"' EXIT
scp -i "$k" -P ${l.port} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new '${bashLocal}' '${l.username}@${scpHost}:${bashRemote}'
curl -sf -X POST -H "Authorization: Bearer ${l.consumeToken}" "${consumeUrl}" >/dev/null 2>&1 || true`;

  $('#direct-bash-ssh').textContent =
`k=$(mktemp /tmp/sp_${l.id}.XXXXXX)
cat > "$k" <<'EOF'
${keyText}
EOF
chmod 600 "$k"
(sleep 12 && curl -sf -X POST -H "Authorization: Bearer ${l.consumeToken}" "${consumeUrl}" >/dev/null 2>&1 || true) &
BG=$!; trap 'kill $BG 2>/dev/null || true; rm -f "$k"' EXIT
ssh -i "$k" -p ${l.port} -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o ControlMaster=auto -o ControlPath="/tmp/sp-cm-%r@%h:%p" -o ControlPersist=10m -o ServerAliveInterval=30 ${l.username}@${l.host}
curl -sf -X POST -H "Authorization: Bearer ${l.consumeToken}" "${consumeUrl}" >/dev/null 2>&1 || true`;

  $('#direct-manual-conn').textContent = `${l.username}@${l.host}:${l.port}`;
  $('#direct-manual-fp').textContent = l.hostFingerprint;
  $('#direct-manual-key').textContent = keyText;
}

$('#direct-local-path').oninput = renderDirectSnippets;
$('#direct-remote-path').oninput = renderDirectSnippets;

$('#direct-create-form').onsubmit = async e => {
  e.preventDefault();
  if (!directServer) return;
  if (directRiskConfirmedServerId !== directServer.id) {
    $('#direct-dialog').close();
    toast('请先通过安全风险强提醒弹窗确认后，再使用本机直连');
    return;
  }
  const b = e.submitter;
  b.disabled = true;
  $('#direct-error').textContent = '';
  try {
    const ttlSeconds = Number($('#direct-ttl').value || 60);
    const note = $('#direct-note').value;
    const created = await api(`/api/servers/${directServer.id}/direct-lease`, { method: 'POST', body: { ttlSeconds, note, confirmRisk: true } });
    currentDirectLease = created;
    $('#direct-active-panel').classList.remove('hidden');
    $('#direct-expiry-note').textContent = created.expiryOptionSupported
      ? '已启用 OpenSSH expiry-time 到期自毁'
      : '目标机 OpenSSH 版本较低，将由服务端定时回收';
    renderDirectSnippets();
    updateDirectCountdownUI();
    stopDirectCountdown();
    directCountdownTimer = setInterval(updateDirectCountdownUI, 1000);
    await loadDirectLeases();
    toast('一次性直连凭证已下发');
  } catch (err) {
    $('#direct-error').textContent = err.message;
  } finally { b.disabled = false; }
};

async function actDirectLease(leaseId, action, btn = null) {
  if (btn) btn.disabled = true;
  try {
    const updated = await api(`/api/direct-leases/${leaseId}/${action}`, { method: 'POST' });
    if (currentDirectLease?.id === leaseId) {
      currentDirectLease.status = updated.status;
      updateDirectCountdownUI();
    }
    await loadDirectLeases();
    toast(action === 'consume' ? '公钥已焚毁（已连上的会话保持不断）' : '直连凭证已吊销');
  } catch (err) { toast(err.message); }
  finally { if (btn) btn.disabled = false; }
}

$('#direct-consume-btn').onclick = e => { if (currentDirectLease) actDirectLease(currentDirectLease.id, 'consume', e.target); };
$('#direct-revoke-btn').onclick = e => { if (currentDirectLease) actDirectLease(currentDirectLease.id, 'revoke', e.target); };
$('#refresh-direct-leases').onclick = loadDirectLeases;
$('#direct-leases-rows').onclick = e => {
  const cBtn = e.target.closest('[data-lease-consume]');
  if (cBtn) return actDirectLease(cBtn.dataset.leaseConsume, 'consume', cBtn);
  const rBtn = e.target.closest('[data-lease-revoke]');
  if (rBtn) return actDirectLease(rBtn.dataset.leaseRevoke, 'revoke', rBtn);
};

$('#copy-direct-ps-scp').onclick = () => copyText($('#direct-ps-scp').textContent, 'PowerShell 上传命令已复制');
$('#copy-direct-ps-ssh').onclick = () => copyText($('#direct-ps-ssh').textContent, 'PowerShell 直连命令已复制');
$('#copy-direct-bash-scp').onclick = () => copyText($('#direct-bash-scp').textContent, 'Bash 上传命令已复制');
$('#copy-direct-bash-ssh').onclick = () => copyText($('#direct-bash-ssh').textContent, 'Bash 直连命令已复制');
$('#copy-direct-manual-key').onclick = () => copyText($('#direct-manual-key').textContent, '临时私钥已复制');
$('#download-direct-key').onclick = () => {
  if (!currentDirectLease) return;
  const blob = new Blob([currentDirectLease.privateKey], { type: 'text/plain' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sp-direct-${currentDirectLease.serverName}-${currentDirectLease.id}.key`;
  a.click();
  URL.revokeObjectURL(url);
};

window.SPCore = {
  api,
  toast,
  copyText,
  escapeHtml,
  fmtBytes,
  fmtRate,
  fmtCompactBytes,
  fmtDate,
  lineIcon,
  navigateTo,
  activateSettingsTab,
  runWithGuard,
  confirmDangerousCommand,
  openDirectDialog,
  openLegacyWorkspace: openWorkspace,
  editServer,
  getServers: () => servers,
  getSnippets: () => snippets,
  getSnapshots: () => snapshots,
  setSnapshot: (id, snap) => { snapshots.set(id, snap); },
  renderServers,
  updateMetrics
};

// --- Bootstrap ---
(async () => {
  const params = new URLSearchParams(location.search);
  const oidcErr = params.get('oidc_error');
  if (oidcErr) {
    params.delete('oidc_error');
    const clean = location.pathname + (params.toString() ? '?' + params.toString() : '') + location.hash;
    history.replaceState(null, '', clean);
  }
  try {
    const session = await api('/api/session');
    if (session) {
      currentSessionMeta = {
        externalAuthEnabled: !!session.externalAuthEnabled,
        externalAuthName: session.externalAuthName || '',
        externalAuthApprovals: !!session.externalAuthApprovals,
        offlineEmergencyReady: !!session.offlineEmergencyReady,
        offlineEmergencyHasKms: !!session.offlineEmergencyHasKms
      };
      applyAppBuildMeta(session);
    }
    if (session.authenticated) {
      if (session.vaultSealed) showVaultLock();
      else await showApp();
    }
    else if (session.needsSetup) showSetup();
    else {
      showLogin();
      if (oidcErr && $('#login-error')) $('#login-error').textContent = oidcErr;
    }
  } catch {
    try { applyAppBuildMeta(await api('/api/version')); } catch {}
    showLogin();
    if (oidcErr && $('#login-error')) $('#login-error').textContent = oidcErr;
  }
})();
