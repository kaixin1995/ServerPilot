(function () {
  'use strict';

  const C = () => window.SPCore;
  const $ = s => document.querySelector(s);
  const $$ = s => [...document.querySelectorAll(s)];

  const PREFS_KEY = 'sp_ws_prefs_v1';
  const LAYOUT_KEY = 'sp_ws_layout_v1';
  const STATE_KEY = 'sp_ws_state_v1';
  const HISTORY_KEY = 'sp_ws_cmd_history_v1';
  const MAX_HISTORY = 50;
  const MAX_SPARK_POINTS = 60;
  const MAX_EDITOR_TABS = 8;

  const TERM_THEMES = {
    slate: {
      background: '#0f172a', foreground: '#e2e8f0', cursor: '#60a5fa',
      selectionBackground: 'rgba(59, 130, 246, 0.36)',
      black: '#1e293b', red: '#f87171', green: '#34d399', yellow: '#fbbf24',
      blue: '#60a5fa', magenta: '#c084fc', cyan: '#22d3ee', white: '#e2e8f0',
      brightBlack: '#475569', brightRed: '#fca5a5', brightGreen: '#6ee7b7', brightYellow: '#fde68a',
      brightBlue: '#93c5fd', brightMagenta: '#d8b4fe', brightCyan: '#67e8f9', brightWhite: '#f8fafc'
    },
    nord: {
      background: '#2e3440', foreground: '#d8dee9', cursor: '#88c0d0',
      selectionBackground: 'rgba(136, 192, 208, 0.3)',
      black: '#3b4252', red: '#bf616a', green: '#a3be8c', yellow: '#ebcb8b',
      blue: '#81a1c1', magenta: '#b48ead', cyan: '#88c0d0', white: '#e5e9f0',
      brightBlack: '#4c566a', brightRed: '#d08770', brightGreen: '#a3be8c', brightYellow: '#ebcb8b',
      brightBlue: '#81a1c1', brightMagenta: '#b48ead', brightCyan: '#8fbcbb', brightWhite: '#eceff4'
    },
    solarized: {
      background: '#002b36', foreground: '#93a1a1', cursor: '#268bd2',
      selectionBackground: 'rgba(38, 139, 210, 0.35)',
      black: '#073642', red: '#dc322f', green: '#859900', yellow: '#b58900',
      blue: '#268bd2', magenta: '#d33682', cyan: '#2aa198', white: '#eee8d5',
      brightBlack: '#586e75', brightRed: '#cb4b16', brightGreen: '#586e75', brightYellow: '#657b83',
      brightBlue: '#839496', brightMagenta: '#6c71c4', brightCyan: '#93a1a1', brightWhite: '#fdf6e3'
    },
    dracula: {
      background: '#1e1f29', foreground: '#f8f8f2', cursor: '#ff79c6',
      selectionBackground: 'rgba(189, 147, 249, 0.35)',
      black: '#21222c', red: '#ff5555', green: '#50fa7b', yellow: '#f1fa8c',
      blue: '#bd93f9', magenta: '#ff79c6', cyan: '#8be9fd', white: '#f8f8f2',
      brightBlack: '#6272a4', brightRed: '#ff6e6e', brightGreen: '#69ff94', brightYellow: '#ffffa5',
      brightBlue: '#d6acff', brightMagenta: '#ff92df', brightCyan: '#a4ffff', brightWhite: '#ffffff'
    },
    light: {
      background: '#f8fafc', foreground: '#0f172a', cursor: '#2563eb',
      selectionBackground: 'rgba(37, 99, 235, 0.22)',
      black: '#334155', red: '#dc2626', green: '#059669', yellow: '#d97706',
      blue: '#2563eb', magenta: '#7c3aed', cyan: '#0891b2', white: '#cbd5e1',
      brightBlack: '#64748b', brightRed: '#ef4444', brightGreen: '#10b981', brightYellow: '#f59e0b',
      brightBlue: '#3b82f6', brightMagenta: '#8b5cf6', brightCyan: '#06b6d4', brightWhite: '#ffffff'
    }
  };

  function loadJson(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? { ...fallback, ...JSON.parse(raw) } : { ...fallback };
    } catch { return { ...fallback }; }
  }

  function loadArray(key) {
    try {
      const parsed = JSON.parse(localStorage.getItem(key) || '[]');
      return Array.isArray(parsed) ? parsed : [];
    } catch { return []; }
  }

  let prefs = loadJson(PREFS_KEY, {
    theme: 'slate', fontSize: 14, lineHeight: 1.25, scrollback: 5000,
    highlight: true, rightClick: 'menu', autoCopy: false
  });
  let layout = loadJson(LAYOUT_KEY, {
    preset: 'term-sftp', sideTab: 'files', sideRatio: 42, editorRatio: 48,
    dark: false, navCollapsed: true
  });
  let cmdHistory = loadArray(HISTORY_KEY);

  let tabs = [];
  let activeTabId = null;
  let broadcastTargets = null; // null => focused active pane; Set<string> => 'tabId:a'
  let vkeyMods = { ctrl: false, alt: false };
  let searchState = { caseSensitive: false, regex: false };
  let ctxTarget = { tabId: null, paneSlot: 'a', sftpEntry: null };
  let cmInstance = null;
  let suppressCmChange = false;
  let monTimer = null;
  let dockerLogsCtx = null;
  let suggestIdx = -1;
  let lastSuggestItems = [];
  let suspendedSessions = [];
  const textEncoder = new TextEncoder();

  const ANSI_SPLIT_RX = /(\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])/g;
  const OSC7_RX = /^\x1b\]7;file:\/\/[^/]*(\/[^\x07\x1b]*)/;

  // --- Persistence Helpers ---
  function savePrefs() { try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch {} }
  function saveLayout() { try { localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout)); } catch {} }
  function saveHistory() { try { localStorage.setItem(HISTORY_KEY, JSON.stringify(cmdHistory.slice(0, MAX_HISTORY))); } catch {} }

  function saveTabsState() {
    try {
      const payload = {
        activeTabId,
        tabs: tabs.map(t => ({
          id: t.id,
          serverId: t.serverId,
          title: t.title,
          cwd: t.cwd,
          syncCwd: t.syncCwd,
          sftpPath: t.sftpPath,
          sideTab: t.sideTab,
          splitMode: t.splitMode,
          splitRatio: t.splitRatio,
          sessionIdA: t.panes.a.sessionId || null,
          sessionIdB: t.panes.b.sessionId || null
        }))
      };
      localStorage.setItem(STATE_KEY, JSON.stringify(payload));
    } catch {}
  }

  function updateCounts() {
    const navCnt = $('#nav-ws-count');
    if (navCnt) navCnt.textContent = tabs.length;
    const susCnt = $('#ws-suspended-count');
    if (susCnt) susCnt.textContent = suspendedSessions.length;
  }

  function getActiveTab() {
    return tabs.find(t => t.id === activeTabId) || null;
  }

  function getActivePane(tab = getActiveTab()) {
    if (!tab) return null;
    if (tab.splitMode === 'none') return tab.panes.a;
    return tab.panes[tab.activePane] || tab.panes.a;
  }

  function shellQuote(s) {
    return `'${String(s ?? '').replace(/'/g, "'\\''")}'`;
  }

  function uid() {
    return Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
  }

  function normalizePath(p) {
    if (!p) return '/';
    const cleaned = p.replace(/\/{2,}/g, '/');
    return cleaned.length > 1 && cleaned.endsWith('/') ? cleaned.slice(0, -1) : cleaned;
  }

  function parentPath(p) {
    const n = normalizePath(p);
    if (n === '/') return '/';
    const ix = n.lastIndexOf('/');
    return ix <= 0 ? '/' : n.slice(0, ix);
  }

  // --- Reusable Modal Prompt ---
  function openPrompt({ title, desc = '', fields }) {
    const dlg = $('#ws-prompt-dialog');
    $('#ws-prompt-title').textContent = title;
    $('#ws-prompt-desc').textContent = desc;
    const host = $('#ws-prompt-fields');
    host.innerHTML = fields.map((f, idx) => `
      <label style="margin-bottom:10px">${C().escapeHtml(f.label)}
        ${f.multiline
          ? `<textarea data-prompt-idx="${idx}" rows="4" placeholder="${C().escapeHtml(f.placeholder ?? '')}" ${f.required === false ? '' : 'required'}>${C().escapeHtml(f.value ?? '')}</textarea>`
          : `<input data-prompt-idx="${idx}" value="${C().escapeHtml(f.value ?? '')}" placeholder="${C().escapeHtml(f.placeholder ?? '')}" ${f.required === false ? '' : 'required'}>`}
      </label>`).join('');

    return new Promise(resolve => {
      let settled = false;
      const done = val => {
        if (settled) return;
        settled = true;
        dlg.onclose = null;
        $('#ws-prompt-form').onsubmit = null;
        $('#ws-prompt-cancel').onclick = null;
        $('#ws-prompt-close').onclick = null;
        if (dlg.open) dlg.close();
        resolve(val);
      };
      dlg.onclose = () => done(null);
      $('#ws-prompt-cancel').onclick = () => done(null);
      $('#ws-prompt-close').onclick = () => done(null);
      $('#ws-prompt-form').onsubmit = e => {
        e.preventDefault();
        const vals = fields.map((_, i) => host.querySelector(`[data-prompt-idx="${i}"]`)?.value ?? '');
        done(vals);
      };
      dlg.showModal();
      setTimeout(() => host.querySelector('input, textarea')?.focus(), 20);
    });
  }

  // --- Theme & Layout Application ---
  function applyThemeAndNav() {
    const page = $('#view-workspace');
    if (page) page.classList.toggle('ws-dark', !!layout.dark);
    const appEl = $('#app');
    const inWs = !page?.classList.contains('hidden');
    if (appEl) {
      appEl.classList.toggle('ws-immersive-dark', inWs && !!layout.dark);
      appEl.classList.toggle('nav-collapsed', inWs && !!layout.navCollapsed);
    }
    const darkBtn = $('#ws-dark-btn');
    if (darkBtn) {
      darkBtn.classList.toggle('active', !!layout.dark);
      darkBtn.textContent = layout.dark ? '☀ 蓝白主题' : '🌙 全暗主题';
    }
    const colBtn = $('#ws-collapse-nav-btn');
    if (colBtn) colBtn.classList.toggle('active', !!layout.navCollapsed);
    if (cmInstance) cmInstance.setDark(!!layout.dark);

    const effectiveTheme = (layout.dark && prefs.theme === 'light') ? 'slate' : prefs.theme;
    const tObj = TERM_THEMES[effectiveTheme] || TERM_THEMES.slate;
    for (const t of tabs) {
      for (const slot of ['a', 'b']) {
        const p = t.panes[slot];
        if (p.term) {
          p.term.options.theme = tObj;
          p.term.options.fontSize = prefs.fontSize;
          p.term.options.lineHeight = prefs.lineHeight;
          p.term.options.scrollback = prefs.scrollback;
          p.term.options.rightClickSelectsWord = prefs.rightClick === 'menu';
        }
      }
    }
    if (page) page.style.setProperty('--ws-term-bg', tObj.background);
    refitActiveTab();
  }

  function syncSideVisibility(tab) {
    $$('#ws-preset-group button').forEach(b => b.classList.toggle('active', b.dataset.preset === layout.preset));
    const splitBody = $('#ws-split-body');
    const sideCol = $('#ws-side-col');
    if (!splitBody || !sideCol) return;

    const showSide = layout.preset === 'term-sftp' || layout.preset === 'full';
    splitBody.classList.toggle('hide-side', !showSide);
    if (showSide) {
      sideCol.style.width = `${layout.sideRatio}%`;
      sideCol.style.flexBasis = `${layout.sideRatio}%`;
      const activeSide = tab ? tab.sideTab : layout.sideTab;
      $$('#ws-side-tabs button').forEach(b => b.classList.toggle('active', b.dataset.side === activeSide));
      $('#ws-side-files')?.classList.toggle('hidden', activeSide !== 'files');
      $('#ws-side-monitor')?.classList.toggle('hidden', activeSide !== 'monitor');
    }
  }

  function applyLayoutPreset(preset) {
    layout.preset = preset;
    saveLayout();
    const tab = getActiveTab();
    if (preset === 'term') {
      if (tab && tab.splitMode !== 'none') setTabSplit(tab, 'none');
    } else if (preset === 'dual-term') {
      if (tab && tab.splitMode === 'none') setTabSplit(tab, 'vertical');
    } else if (preset === 'term-sftp') {
      if (tab) { tab.sideTab = 'files'; layout.sideTab = 'files'; saveLayout(); }
    } else if (preset === 'full') {
      if (tab) { tab.sideTab = 'monitor'; layout.sideTab = 'monitor'; saveLayout(); }
    }
    syncSideVisibility(tab);
    if (tab && preset === 'term-sftp' && !tab.sftpLoaded) loadSftpDir(tab, tab.sftpPath);
    if (tab && preset === 'full') { renderMonitor(tab); refreshMonitorOnce(tab, false); }
    refitActiveTab();
  }

  // --- Safe UTF-8 + ANSI + OSC 7 + TrueColor Highlighter ---
  function colorPlainSegment(text) {
    if (!text || text.indexOf('\r') >= 0) return text;
    let out = text.replace(/\b(ERROR|FATAL|CRITICAL|PANIC|FAILED|Exception|Traceback)\b/g, '\x1b[38;2;248;113;113m$1\x1b[39m');
    out = out.replace(/\b(WARN|WARNING|DEPRECATED|TIMEOUT|RETRY)\b/g, '\x1b[38;2;251;191;36m$1\x1b[39m');
    out = out.replace(/\b(SUCCESS|SUCCEEDED|PASSED|ONLINE|READY)\b/g, '\x1b[38;2;52;211;153m$1\x1b[39m');
    out = out.replace(/\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, '\x1b[38;2;56;189;248m$&\x1b[39m');
    out = out.replace(/(?:\/var\/log\/[A-Za-z0-9_.\-/]+|\b[A-Za-z0-9_.@-]+\.service\b)/g, '\x1b[38;2;167;139;250m$&\x1b[39m');
    return out;
  }

  function processTerminalText(tab, pane, rawText) {
    if (!rawText) return '';
    // Keep partial trailing ESC sequences across WS chunks intact
    let input = (pane.escCarry || '') + rawText;
    pane.escCarry = '';
    const lastEsc = input.lastIndexOf('\x1b');
    if (lastEsc >= 0 && lastEsc > input.length - 64) {
      const tail = input.slice(lastEsc);
      const isComplete = /^(?:\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_])$/.test(tail);
      if (!isComplete) {
        pane.escCarry = tail;
        input = input.slice(0, lastEsc);
      }
    }
    if (!input) return '';

    const parts = input.split(ANSI_SPLIT_RX);
    let out = '';
    let allowHighlight = prefs.highlight && !pane.inReplay;

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!part) continue;
      if (part[0] === '\x1b') {
        const oscMatch = OSC7_RX.exec(part);
        if (oscMatch) handleOsc7Path(tab, pane, oscMatch[1]);
        if (part.includes('\x1b[?1049h') || part.includes('\x1b[?47h')) pane.altScreen = true;
        else if (part.includes('\x1b[?1049l') || part.includes('\x1b[?47l')) pane.altScreen = false;
        out += part;
      } else {
        const inAlt = pane.altScreen || pane.term?.buffer?.active?.type === 'alternate';
        out += (allowHighlight && !inAlt) ? colorPlainSegment(part) : part;
      }
    }
    return out;
  }

  function handleOsc7Path(tab, pane, rawPath) {
    let decoded = rawPath;
    try { decoded = decodeURIComponent(rawPath); } catch {}
    if (!decoded || !decoded.startsWith('/')) return;
    const norm = normalizePath(decoded);
    pane.cwd = norm;
    if (tab.panes[tab.activePane] === pane) {
      tab.cwd = norm;
      if (tab.id === activeTabId) renderPaneStatusBar(tab);
    }
    if (tab.id === activeTabId && tab.syncCwd && tab.sideTab === 'files' && layout.preset !== 'term' && layout.preset !== 'dual-term') {
      if (tab.sftpPath !== norm) {
        clearTimeout(tab.cwdSyncTimer);
        tab.cwdSyncTimer = setTimeout(() => {
          if (tab.id === activeTabId && tab.syncCwd && tab.sftpPath !== norm) {
            loadSftpDir(tab, norm, { silent: true });
          }
        }, 280);
      }
    }
  }

  // --- Pane Creation, Zero-Width Guard & WebSocket Lifecycle ---
  function createPaneState(tab, slot) {
    const box = document.createElement('div');
    box.className = 'ws-xterm-instance hidden';
    box.style.cssText = 'width:100%;height:100%;';
    const host = $(`#ws-xterm-${slot}`);
    if (host) host.appendChild(box);

    const pane = {
      slot,
      box,
      term: null,
      fitAddon: null,
      searchAddon: null,
      opened: false,
      hasRealSize: false,
      pendingWrites: [],
      decoder: new TextDecoder('utf-8', { fatal: false }),
      ws: null,
      sessionId: null,
      connectWanted: false,
      inReplay: false,
      altScreen: false,
      hadOutput: false,
      escCarry: '',
      cwd: '',
      status: 'idle', // idle | connecting | live | detached | error | closed
      statusText: '未连接',
      autoCopyTimer: null,
      resizeObserver: null
    };

    const ro = new ResizeObserver(() => {
      if (tab.id !== activeTabId) return;
      checkAndFitPane(tab, pane);
    });
    ro.observe(box);
    pane.resizeObserver = ro;

    box.addEventListener('dragover', e => {
      if (e.dataTransfer?.types?.includes('text/sp-remote-path')) {
        e.preventDefault();
        e.dataTransfer.dropEffect = 'copy';
      }
    });
    box.addEventListener('drop', e => {
      const remotePath = e.dataTransfer?.getData('text/sp-remote-path');
      if (remotePath) {
        e.preventDefault();
        focusPane(tab, slot);
        sendRawToPane(pane, shellQuote(remotePath) + ' ');
        pane.term?.focus();
      }
    });

    return pane;
  }

  function checkAndFitPane(tab, pane) {
    if (!pane || pane.box.classList.contains('hidden')) return;
    const w = pane.box.clientWidth;
    const h = pane.box.clientHeight;
    const zeroEl = $(`#ws-zero-${pane.slot}`);

    if (w < 60 || h < 40) {
      if (!pane.opened && zeroEl && tab.id === activeTabId) zeroEl.classList.remove('hidden');
      return;
    }

    if (zeroEl) zeroEl.classList.add('hidden');
    pane.hasRealSize = true;

    if (!pane.opened) {
      if (typeof window.Terminal !== 'function') return;
      const effectiveTheme = (layout.dark && prefs.theme === 'light') ? 'slate' : prefs.theme;
      const term = new window.Terminal({
        allowProposedApi: true,
        cursorBlink: true,
        fontFamily: '"Cascadia Code", Consolas, "JetBrains Mono", ui-monospace, monospace',
        fontSize: prefs.fontSize,
        lineHeight: prefs.lineHeight,
        scrollback: prefs.scrollback,
        theme: TERM_THEMES[effectiveTheme] || TERM_THEMES.slate,
        macOptionIsMeta: true,
        rightClickSelectsWord: prefs.rightClick === 'menu'
      });

      const fitAddon = window.FitAddon ? new window.FitAddon.FitAddon() : null;
      const searchAddon = window.SearchAddon ? new window.SearchAddon.SearchAddon() : null;
      const unicodeAddon = window.Unicode11Addon ? new window.Unicode11Addon.Unicode11Addon() : null;
      const webLinksAddon = window.WebLinksAddon
        ? new window.WebLinksAddon.WebLinksAddon((e, uri) => {
            if (!uri) return;
            window.open(uri, '_blank', 'noopener,noreferrer');
          })
        : null;

      if (fitAddon) term.loadAddon(fitAddon);
      if (searchAddon) term.loadAddon(searchAddon);
      if (unicodeAddon) {
        term.loadAddon(unicodeAddon);
        try { term.unicode.activeVersion = '11'; } catch {}
      }
      if (webLinksAddon) term.loadAddon(webLinksAddon);

      term.open(pane.box);
      pane.term = term;
      pane.fitAddon = fitAddon;
      pane.searchAddon = searchAddon;
      pane.opened = true;

      if (searchAddon) {
        searchAddon.onDidChangeResults(e => {
          if (tab.id !== activeTabId || tab.activePane !== pane.slot) return;
          const cntEl = $('#ws-search-count');
          if (cntEl) cntEl.textContent = e && e.resultCount > 0 ? `${e.resultIndex + 1}/${e.resultCount}` : '0 匹配';
        });
      }

      term.onData(data => {
        const out = applyVKeyMods(data);
        sendRawToPane(pane, out);
      });

      term.onSelectionChange(() => {
        if (!prefs.autoCopy || !term.hasSelection()) return;
        clearTimeout(pane.autoCopyTimer);
        pane.autoCopyTimer = setTimeout(() => {
          const sel = term.getSelection();
          if (sel) C().copyText(sel, '已自动复制');
        }, 120);
      });

      term.attachCustomKeyEventHandler(ev => {
        if (ev.type !== 'keydown') return true;
        const k = (ev.key || '').toLowerCase();
        if ((ev.ctrlKey || ev.metaKey) && k === 'f') {
          ev.preventDefault();
          openTermSearch();
          return false;
        }
        if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && k === 'c') {
          const sel = term.getSelection();
          if (sel) C().copyText(sel, '已复制选中文本');
          return false;
        }
        if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && k === 'c' && term.hasSelection()) {
          C().copyText(term.getSelection(), '已复制选中文本');
          return false;
        }
        if ((ev.ctrlKey || ev.metaKey) && ev.shiftKey && k === 'v') {
          ev.preventDefault();
          pasteClipboardToPane(pane);
          return false;
        }
        if ((ev.ctrlKey || ev.metaKey) && !ev.shiftKey && k === 'v') {
          // Stop xterm from emitting ^V while allowing native browser paste event (works over plain HTTP too)
          return false;
        }
        return true;
      });

      term.element?.addEventListener('contextmenu', e => {
        e.preventDefault();
        focusPane(tab, pane.slot);
        if (prefs.rightClick === 'putty') {
          const sel = term.getSelection();
          if (sel) {
            C().copyText(sel, '已复制选中文本');
            term.clearSelection();
          } else {
            pasteClipboardToPane(pane);
          }
        } else {
          ctxTarget.tabId = tab.id;
          ctxTarget.paneSlot = pane.slot;
          showContextMenu('#ws-term-ctx', e.clientX, e.clientY);
        }
      });

      pane.box.addEventListener('pointerdown', () => focusPane(tab, pane.slot));

      try { fitAddon?.fit(); } catch {}
      if (pane.pendingWrites.length) {
        const queued = pane.pendingWrites.splice(0);
        for (const chunk of queued) term.write(chunk);
      }
      if (pane.connectWanted && !pane.ws) {
        openPaneWebSocket(tab, pane);
      }
      return;
    }

    try {
      pane.fitAddon?.fit();
      if (pane.ws?.readyState === WebSocket.OPEN && pane.term) {
        pane.ws.send(JSON.stringify({ type: 'resize', cols: pane.term.cols, rows: pane.term.rows }));
      }
    } catch {}
  }

  function writeToPane(pane, text) {
    if (!text) return;
    pane.hadOutput = true;
    if (pane.opened && pane.term) {
      pane.term.write(text);
    } else {
      pane.pendingWrites.push(text);
      if (pane.pendingWrites.length > 400) pane.pendingWrites.shift();
    }
  }

  function sendRawToPane(pane, str) {
    if (!pane || !str || pane.ws?.readyState !== WebSocket.OPEN) return;
    pane.ws.send(textEncoder.encode(str));
  }

  function pasteToPane(pane, txt) {
    if (!pane || !txt || pane.ws?.readyState !== WebSocket.OPEN) return C().toast('终端尚未连接');
    if (pane.term?.paste) pane.term.paste(txt);
    else sendRawToPane(pane, txt);
    pane.term?.focus();
  }

  async function pasteClipboardToPane(pane) {
    if (!pane || pane.ws?.readyState !== WebSocket.OPEN) return C().toast('终端尚未连接');
    try {
      if (navigator.clipboard?.readText && window.isSecureContext) {
        const txt = await navigator.clipboard.readText();
        if (txt) pasteToPane(pane, txt);
        else C().toast('剪贴板为空');
        pane.term?.focus();
        return;
      }
    } catch {}
    const vals = await openPrompt({
      title: '粘贴文本到终端',
      desc: '当前浏览环境不支持静默读取剪贴板，请按 Ctrl+V 或右键粘贴到下方确认发送：',
      fields: [{ label: '待发送内容', value: '', placeholder: '在此粘贴文本或命令…', multiline: true }]
    });
    if (vals?.[0]) pasteToPane(pane, vals[0]);
    else pane.term?.focus();
  }

  function applyVKeyMods(data) {
    if (!vkeyMods.ctrl && !vkeyMods.alt) return data;
    let out = data;
    if (vkeyMods.ctrl && out.length === 1) {
      const code = out.toUpperCase().charCodeAt(0);
      if (code >= 64 && code <= 95) out = String.fromCharCode(code - 64);
    }
    if (vkeyMods.alt) out = '\x1b' + out;
    vkeyMods.ctrl = false;
    vkeyMods.alt = false;
    $('#ws-vkey-ctrl')?.classList.remove('active');
    $('#ws-vkey-alt')?.classList.remove('active');
    return out;
  }

  function openPaneWebSocket(tab, pane, resumeId = null) {
    pane.connectWanted = true;
    if (resumeId !== null) pane.sessionId = resumeId;
    if (!pane.hasRealSize) {
      checkAndFitPane(tab, pane);
      if (!pane.hasRealSize) return; // ResizeObserver will trigger connect when visible
    }

    if (pane.ws) {
      try { pane.ws.onclose = null; pane.ws.close(); } catch {}
      pane.ws = null;
    }

    const srv = C().getServers().find(s => s.id === tab.serverId);
    if (!srv) {
      setPaneStatus(tab, pane, 'error', '主机已被删除');
      return;
    }

    pane.decoder = new TextDecoder('utf-8', { fatal: false });
    pane.escCarry = '';
    pane.altScreen = false;
    pane.inReplay = false;
    setPaneStatus(tab, pane, 'busy', pane.sessionId ? '恢复会话中…' : '连接 SSH 中…');
    hidePaneOverlay(tab, pane);

    const cols = pane.term?.cols || 120;
    const rows = pane.term?.rows || 32;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const q = new URLSearchParams({ cols: String(cols), rows: String(rows) });
    if (pane.sessionId) q.set('sessionId', pane.sessionId);

    const ws = new WebSocket(`${proto}//${location.host}/api/servers/${srv.id}/terminal?${q}`);
    ws.binaryType = 'arraybuffer';
    pane.ws = ws;

    ws.onopen = () => {
      if (pane.ws !== ws) return;
      setPaneStatus(tab, pane, 'live', `已连接 ${srv.username}@${srv.host}`);
      if (pane.term) {
        ws.send(JSON.stringify({ type: 'resize', cols: pane.term.cols, rows: pane.term.rows }));
        if (tab.id === activeTabId && tab.activePane === pane.slot) pane.term.focus();
      }
    };

    ws.onmessage = ev => {
      if (pane.ws !== ws) return;
      if (typeof ev.data === 'string') {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'session') {
            if (msg.sessionId) pane.sessionId = msg.sessionId;
            if (msg.resumed) {
              pane.inReplay = true;
              pane.term?.reset();
            } else if (pane.hadOutput) {
              writeToPane(pane, '\r\n\x1b[2m─── 原后台会话已结束，已建立新 Shell ───\x1b[0m\r\n');
            }
            saveTabsState();
            refreshSuspendedSessions(true);
          } else if (msg.type === 'replay_end') {
            pane.inReplay = false;
            writeToPane(pane, `\r\n\x1b[2m─── 已从后台恢复会话并重放缓冲 (${pane.sessionId.slice(0, 8)}) ───\x1b[0m\r\n`);
          }
        } catch {}
        return;
      }
      const chunk = new Uint8Array(ev.data);
      const rawText = pane.decoder.decode(chunk, { stream: true });
      const processed = processTerminalText(tab, pane, rawText);
      writeToPane(pane, processed);
    };

    ws.onclose = ev => {
      if (pane.ws !== ws) return;
      pane.ws = null;
      const tail = pane.decoder.decode();
      if (tail) writeToPane(pane, processTerminalText(tab, pane, tail));

      const reason = ev.reason || '';
      if (reason === 'Session closed' || reason === 'Connect failed') {
        pane.sessionId = null;
        setPaneStatus(tab, pane, reason === 'Connect failed' ? 'error' : 'closed', reason === 'Connect failed' ? '连接失败' : '会话已关闭');
        showPaneOverlay(tab, pane, reason === 'Connect failed' ? 'SSH 连接失败或认证拒绝' : '远端终端会话已结束');
        saveTabsState();
      } else if (reason === 'Reattached elsewhere') {
        setPaneStatus(tab, pane, 'detached', '已被其他窗口接管');
        showPaneOverlay(tab, pane, '此会话已在其他标签或浏览器窗口接管');
      } else {
        setPaneStatus(tab, pane, 'error', '连接已断开（后台保持运行）');
        showPaneOverlay(tab, pane, '网络连接已断开，后端仍挂起保持会话，可一键恢复');
        refreshSuspendedSessions(true);
      }
      renderTabBar();
    };
  }

  function setPaneStatus(tab, pane, status, text) {
    pane.status = status;
    pane.statusText = text;
    if (tab.id === activeTabId) renderPaneStatusBar(tab);
    renderTabBar();
  }

  function showPaneOverlay(tab, pane, msg) {
    if (tab.id !== activeTabId) return;
    const ov = $(`#ws-overlay-${pane.slot}`);
    const mEl = $(`#ws-overlay-msg-${pane.slot}`);
    if (mEl) mEl.textContent = msg;
    if (ov) ov.classList.remove('hidden');
  }

  function hidePaneOverlay(tab, pane) {
    if (tab.id !== activeTabId) return;
    $(`#ws-overlay-${pane.slot}`)?.classList.add('hidden');
  }

  // --- Tabs Management ---
  function closePaneConnection(pane, suspend = false) {
    if (!pane) return;
    if (pane.ws && pane.ws.readyState === WebSocket.OPEN) {
      try {
        pane.ws.onclose = null;
        pane.ws.send(JSON.stringify({ type: suspend ? 'suspend' : 'close' }));
        pane.ws.close(1000, suspend ? 'Suspended' : 'Closed');
      } catch {}
    } else if (!suspend && pane.sessionId) {
      C().api(`/api/terminal-sessions/${pane.sessionId}`, { method: 'DELETE' }).catch(() => {});
    }
    pane.ws = null;
    if (!suspend) {
      pane.sessionId = null;
      pane.connectWanted = false;
      pane.status = 'idle';
      pane.statusText = '未连接';
    }
  }

  function createTab(server, { initialCwd = null, mode = 'terminal', sessionIdA = null, sessionIdB = null, splitMode = null, title = null, activate = true } = {}) {
    const startPath = initialCwd || (server.allowedRemotePaths || '').split('\n').filter(Boolean)[0] || '/';
    const resolvedSplit = splitMode || (sessionIdB ? 'vertical' : 'none');
    const tab = {
      id: uid(),
      serverId: server.id,
      title: title || server.name,
      cwd: startPath,
      syncCwd: true,
      sftpPath: startPath,
      sftpEntries: [],
      sftpSelected: new Set(),
      sftpLoaded: false,
      sftpLoadingPath: null,
      sideTab: mode === 'sftp' ? 'files' : (mode === 'monitor' ? 'monitor' : layout.sideTab),
      splitMode: resolvedSplit,
      splitRatio: 50,
      activePane: 'a',
      panes: {},
      editorTabs: [],
      activeEditorPath: null,
      monHistory: { cpu: [], mem: [], rx: [], tx: [] },
      lastSnap: null,
      monBusy: false,
      dockerData: null,
      serviceData: null,
      cwdSyncTimer: null
    };
    tab.panes.a = createPaneState(tab, 'a');
    tab.panes.b = createPaneState(tab, 'b');
    tab.panes.a.sessionId = sessionIdA || null;
    tab.panes.b.sessionId = sessionIdB || null;
    tabs.push(tab);

    if (mode === 'sftp' && (layout.preset === 'term' || layout.preset === 'dual-term')) {
      layout.preset = 'term-sftp';
      saveLayout();
    }

    if (activate) activateTab(tab.id);
    openPaneWebSocket(tab, tab.panes.a, tab.panes.a.sessionId);
    if (resolvedSplit !== 'none') openPaneWebSocket(tab, tab.panes.b, tab.panes.b.sessionId);
    updateCounts();
    saveTabsState();
    return tab;
  }

  function activateTab(tabId) {
    activeTabId = tabId;
    const tab = getActiveTab();
    $('#ws-empty')?.classList.toggle('hidden', !!tab);
    $('#ws-split-body')?.classList.toggle('hidden', !tab);

    for (const t of tabs) {
      const show = t === tab;
      t.panes.a.box.classList.toggle('hidden', !show);
      t.panes.b.box.classList.toggle('hidden', !show || t.splitMode === 'none');
    }

    renderTabBar();
    updateBroadcastPopover();

    if (!tab) {
      updateCounts();
      saveTabsState();
      return;
    }

    $('#ws-term-grid')?.setAttribute('data-split', tab.splitMode);
    $('#ws-pane-splitter')?.classList.toggle('hidden', tab.splitMode === 'none');
    $('#ws-pane-b')?.classList.toggle('hidden', tab.splitMode === 'none');
    $('#ws-unsplit-btn')?.classList.toggle('hidden', tab.splitMode === 'none');
    $('#ws-sync-cwd-btn')?.classList.toggle('active', !!tab.syncCwd);
    $('#ws-hl-btn')?.classList.toggle('active', !!prefs.highlight);
    applySplitRatio(tab);
    focusPane(tab, tab.activePane, { skipTermFocus: true });
    renderPaneStatusBar(tab);
    syncSideVisibility(tab);

    for (const slot of ['a', 'b']) {
      const p = tab.panes[slot];
      const dead = p.status === 'error' || p.status === 'closed' || p.status === 'detached';
      if (dead && (slot === 'a' || tab.splitMode !== 'none')) showPaneOverlay(tab, p, p.statusText);
      else hidePaneOverlay(tab, p);
    }

    const sideVisible = layout.preset === 'term-sftp' || layout.preset === 'full';
    if (sideVisible && tab.sideTab === 'files') {
      if (!tab.sftpLoaded) loadSftpDir(tab, tab.sftpPath);
      else renderSftpTable(tab);
    } else if (sideVisible && tab.sideTab === 'monitor') {
      renderMonitor(tab);
      refreshMonitorOnce(tab, false);
    }

    renderEditorTabs(tab);
    syncEditorHostToTab(tab);
    requestAnimationFrame(() => refitTab(tab));
    saveTabsState();
  }

  function setTabSplit(tab, mode) {
    tab.splitMode = mode;
    if (tab.id === activeTabId) {
      $('#ws-term-grid')?.setAttribute('data-split', mode);
      $('#ws-pane-splitter')?.classList.toggle('hidden', mode === 'none');
      $('#ws-pane-b')?.classList.toggle('hidden', mode === 'none');
      $('#ws-unsplit-btn')?.classList.toggle('hidden', mode === 'none');
      tab.panes.b.box.classList.toggle('hidden', mode === 'none');
      applySplitRatio(tab);
    }
    if (mode !== 'none' && !tab.panes.b.ws && !tab.panes.b.connectWanted) {
      openPaneWebSocket(tab, tab.panes.b, tab.panes.b.sessionId);
    }
    if (mode === 'none') {
      closePaneConnection(tab.panes.b, false);
      hidePaneOverlay(tab, tab.panes.b);
      tab.activePane = 'a';
      focusPane(tab, 'a');
    }
    requestAnimationFrame(() => refitTab(tab));
    updateBroadcastPopover();
    saveTabsState();
  }

  function applySplitRatio(tab) {
    const aEl = $('#ws-pane-a');
    const bEl = $('#ws-pane-b');
    if (!aEl || !bEl) return;
    if (tab.splitMode === 'none') {
      aEl.style.flex = '1 1 100%';
    } else {
      aEl.style.flex = `1 1 ${tab.splitRatio}%`;
      bEl.style.flex = `1 1 ${100 - tab.splitRatio}%`;
    }
  }

  function focusPane(tab, slot, { skipTermFocus = false } = {}) {
    tab.activePane = slot;
    const p = tab.panes[slot];
    if (p?.cwd) tab.cwd = p.cwd;
    if (tab.id === activeTabId) {
      $('#ws-pane-a')?.classList.toggle('active-pane', slot === 'a');
      $('#ws-pane-b')?.classList.toggle('active-pane', slot === 'b');
      renderPaneStatusBar(tab);
      if (p?.cwd && tab.syncCwd && tab.sideTab === 'files' && layout.preset !== 'term' && layout.preset !== 'dual-term' && tab.sftpPath !== p.cwd) {
        loadSftpDir(tab, p.cwd, { silent: true });
      }
      if (!skipTermFocus) p?.term?.focus();
    }
  }

  function refitTab(tab) {
    if (!tab || tab.id !== activeTabId) return;
    checkAndFitPane(tab, tab.panes.a);
    if (tab.splitMode !== 'none') checkAndFitPane(tab, tab.panes.b);
  }

  function refitActiveTab() {
    const t = getActiveTab();
    if (t) requestAnimationFrame(() => refitTab(t));
  }

  async function closeTab(tabId, { suspend = false } = {}) {
    const ix = tabs.findIndex(t => t.id === tabId);
    if (ix < 0) return;
    const tab = tabs[ix];
    const dirtyEditors = tab.editorTabs.filter(e => e.dirty);
    if (dirtyEditors.length && !confirm(`标签「${tab.title}」有 ${dirtyEditors.length} 个未保存文件，确定关闭吗？`)) {
      return;
    }

    clearTimeout(tab.cwdSyncTimer);
    for (const slot of ['a', 'b']) {
      const p = tab.panes[slot];
      closePaneConnection(p, suspend);
      p.resizeObserver?.disconnect();
      p.term?.dispose();
      p.box.remove();
    }

    tabs.splice(ix, 1);
    if (activeTabId === tabId) {
      const next = tabs[Math.min(ix, tabs.length - 1)] || null;
      activateTab(next ? next.id : null);
    } else {
      renderTabBar();
      updateBroadcastPopover();
      saveTabsState();
    }
    updateCounts();
    refreshSuspendedSessions(true);
    C().toast(suspend ? `已将「${tab.title}」挂起至后台运行` : `已关闭「${tab.title}」`);
  }

  function renderTabBar() {
    const bar = $('#ws-tab-bar');
    if (!bar) return;
    bar.innerHTML = tabs.map(t => {
      const p = t.panes[t.activePane] || t.panes.a;
      const dotCls = p.status === 'live' ? 'live' : (p.status === 'busy' ? 'busy' : (p.status === 'error' ? 'err' : ''));
      const active = t.id === activeTabId ? ' active' : '';
      const splitBadge = t.splitMode !== 'none' ? ' <span style="opacity:.65;font-size:10px">[分屏]</span>' : '';
      return `<div class="ws-tab${active}" data-ws-tab="${t.id}" role="tab" aria-selected="${t.id === activeTabId}">
        <span class="ws-tab-dot ${dotCls}"></span>
        <span class="ws-tab-title" title="${C().escapeHtml(t.title)}">${C().escapeHtml(t.title)}${splitBadge}</span>
        <button type="button" class="ws-tab-close" data-ws-tab-close="${t.id}" title="关闭会话标签">×</button>
      </div>`;
    }).join('');
  }

  function renderPaneStatusBar(tab) {
    const p = getActivePane(tab);
    if (!p) return;
    const dot = $('#ws-conn-dot');
    const txt = $('#ws-conn-text');
    const cwdEl = $('#ws-cwd-badge');
    if (dot) dot.className = 'ws-dot ' + (p.status === 'live' ? 'live' : (p.status === 'busy' ? 'busy' : (p.status === 'error' ? 'err' : '')));
    if (txt) {
      const splitTag = tab.splitMode !== 'none' ? ` [窗格 ${tab.activePane === 'a' ? '1' : '2'}]` : '';
      txt.textContent = p.statusText + splitTag;
    }
    if (cwdEl) {
      const dir = p.cwd || tab.cwd;
      cwdEl.textContent = dir || '';
      cwdEl.classList.toggle('hidden', !dir);
    }
  }

  // --- Terminal Search ---
  function openTermSearch() {
    const bar = $('#ws-term-search');
    if (!bar) return;
    bar.classList.remove('hidden');
    const inp = $('#ws-search-input');
    inp?.focus();
    inp?.select();
    runTermSearch(true);
  }

  function runTermSearch(forward = true) {
    const tab = getActiveTab();
    const pane = getActivePane(tab);
    const termVal = $('#ws-search-input')?.value || '';
    if (!pane?.searchAddon || !termVal) {
      if ($('#ws-search-count')) $('#ws-search-count').textContent = '';
      pane?.searchAddon?.clearDecorations();
      return;
    }
    const opts = {
      caseSensitive: searchState.caseSensitive,
      regex: searchState.regex,
      incremental: forward,
      decorations: {
        matchOverviewRuler: '#60a5fa',
        activeMatchColorOverviewRuler: '#f59e0b',
        matchBackground: 'rgba(96, 165, 250, 0.35)',
        activeMatchBackground: 'rgba(245, 158, 11, 0.55)'
      }
    };
    const found = forward ? pane.searchAddon.findNext(termVal, opts) : pane.searchAddon.findPrevious(termVal, opts);
    if (!found && $('#ws-search-count')) $('#ws-search-count').textContent = '0 匹配';
  }

  // --- Troubleshoot Context Copy ---
  function copyTroubleshootContext(tab, pane) {
    const srv = C().getServers().find(s => s.id === tab.serverId);
    const buf = pane.term?.buffer?.active;
    const tailLines = [];
    if (buf) {
      let i = buf.length - 1;
      while (i >= 0 && !(buf.getLine(i)?.translateToString(true) || '').trim()) i--;
      for (; i >= 0 && tailLines.length < 40; i--) {
        const line = buf.getLine(i)?.translateToString(true);
        if (line !== undefined) tailLines.push(line);
      }
      tailLines.reverse();
    }
    const md = [
      `### 主机排错上下文`,
      `- 主机：${srv ? `${srv.name} (${srv.username}@${srv.host}:${srv.port})` : tab.title}`,
      `- 当前目录：\`${pane.cwd || tab.cwd || '~'}\``,
      `- 连接状态：${pane.statusText}`,
      ``,
      '```text',
      tailLines.join('\n') || '(当前缓冲区为空)',
      '```'
    ].join('\n');
    C().copyText(md, '已复制主机/目录与最近 40 行排错上下文');
  }

  // --- Side Panel & SFTP ---
  function switchSideTab(tab, side) {
    tab.sideTab = side;
    layout.sideTab = side;
    layout.preset = side === 'monitor' ? 'full' : 'term-sftp';
    saveLayout();
    syncSideVisibility(tab);
    if (side === 'files') {
      if (!tab.sftpLoaded) loadSftpDir(tab, tab.sftpPath);
      else renderSftpTable(tab);
      syncEditorHostToTab(tab);
    } else {
      renderMonitor(tab);
      refreshMonitorOnce(tab, false);
    }
  }

  async function loadSftpDir(tab, path, { silent = false } = {}) {
    const targetPath = normalizePath(path || tab.sftpPath || '/');
    if (tab.sftpLoadingPath === targetPath) return;
    tab.sftpLoadingPath = targetPath;
    try {
      const res = await C().api(`/api/servers/${tab.serverId}/sftp/list`, {
        method: 'POST',
        body: { remotePath: targetPath }
      });
      tab.sftpPath = res.path || targetPath;
      tab.sftpEntries = res.entries || [];
      tab.sftpSelected.clear();
      tab.sftpLoaded = true;
      if (tab.id === activeTabId) renderSftpTable(tab);
      saveTabsState();
    } catch (err) {
      if (!silent) C().toast(err.message);
    } finally {
      if (tab.sftpLoadingPath === targetPath) tab.sftpLoadingPath = null;
    }
  }

  function renderSftpCrumbs(tab) {
    const el = $('#ws-sftp-crumbs');
    if (!el) return;
    const parts = tab.sftpPath.split('/').filter(Boolean);
    let html = `<button type="button" data-crumb="/">/</button>`;
    let acc = '';
    for (const part of parts) {
      acc += '/' + part;
      html += `<span>/</span><button type="button" data-crumb="${C().escapeHtml(acc)}">${C().escapeHtml(part)}</button>`;
    }
    el.innerHTML = html;
  }

  function renderSftpTable(tab) {
    if ($('#ws-sftp-path')) $('#ws-sftp-path').value = tab.sftpPath;
    renderSftpCrumbs(tab);
    const selCount = tab.sftpSelected.size;
    $('#ws-sftp-sel-cnt').textContent = selCount;
    $('#ws-sftp-batch-bar')?.classList.toggle('hidden', selCount === 0);
    $('#ws-sftp-check-all').checked = tab.sftpEntries.length > 0 && selCount === tab.sftpEntries.length;

    const rows = tab.sftpEntries.map((entry, idx) => {
      const checked = tab.sftpSelected.has(entry.fullPath) ? ' checked' : '';
      const icon = entry.isDirectory ? C().lineIcon('folder') : C().lineIcon('file');
      return `<tr data-sftp-idx="${idx}" draggable="true">
        <td><input type="checkbox" data-sftp-chk="${idx}"${checked}></td>
        <td><div class="ws-sftp-name" data-sftp-open="${idx}">${icon}<span>${C().escapeHtml(entry.name)}</span></div></td>
        <td style="font-size:11.5px;white-space:nowrap">${entry.isDirectory ? '目录' : C().fmtBytes(entry.size)}</td>
        <td class="mono" style="font-size:11px;white-space:nowrap">${C().escapeHtml(entry.permissions || '—')}</td>
      </tr>`;
    }).join('');
    $('#ws-sftp-rows').innerHTML = rows || '<tr><td colspan="4" style="text-align:center;color:var(--ws-muted);padding:20px">目录为空</td></tr>';
  }

  async function sftpUploadFiles(tab, fileList) {
    if (!fileList || !fileList.length) return;
    for (const f of fileList) {
      try {
        const fd = new FormData();
        fd.append('file', f);
        fd.append('directory', tab.sftpPath);
        fd.append('overwrite', 'true');
        await C().api(`/api/servers/${tab.serverId}/sftp/upload`, { method: 'POST', body: fd });
        C().toast(`已上传 ${f.name}`);
      } catch (err) {
        C().toast(`上传 ${f.name} 失败: ${err.message}`);
      }
    }
    await loadSftpDir(tab, tab.sftpPath);
  }

  async function sftpOpenFileInEditor(tab, entry) {
    const existing = tab.editorTabs.find(e => e.path === entry.fullPath);
    if (existing) {
      tab.activeEditorPath = existing.path;
      renderEditorTabs(tab);
      syncEditorHostToTab(tab);
      return;
    }
    if (entry.size > 1024 * 1024) {
      C().toast('文件大于 1 MiB，请下载或使用终端查看');
      return;
    }
    try {
      const res = await C().api(`/api/servers/${tab.serverId}/read-file`, {
        method: 'POST',
        body: { remotePath: entry.fullPath, offset: 0, length: 524288 }
      });
      if (res.isBinary) {
        C().toast('检测到二进制文件，请直接下载查看');
        return;
      }
      if (tab.editorTabs.length >= MAX_EDITOR_TABS) {
        const idx = tab.editorTabs.findIndex(e => !e.dirty);
        if (idx >= 0) tab.editorTabs.splice(idx, 1);
        else return C().toast(`最多同时打开 ${MAX_EDITOR_TABS} 个编辑器标签，请先保存或关闭部分文件`);
      }
      tab.editorTabs.push({
        path: entry.fullPath,
        name: entry.name,
        content: res.content || '',
        originalContent: res.content || '',
        sha256: res.sha256 || null,
        dirty: false,
        wrap: false,
        partial: res.nextOffset != null
      });
      tab.activeEditorPath = entry.fullPath;
      renderEditorTabs(tab);
      syncEditorHostToTab(tab);
    } catch (err) {
      C().toast(err.message);
    }
  }

  function renderEditorTabs(tab) {
    const panel = $('#ws-editor-panel');
    const spl = $('#ws-h-splitter');
    const has = tab && tab.editorTabs.length > 0;
    panel?.classList.toggle('hidden', !has);
    spl?.classList.toggle('hidden', !has);
    if (!has) return;
    panel.style.height = `${layout.editorRatio}%`;

    $('#ws-cm-tabs').innerHTML = tab.editorTabs.map((e, idx) => {
      const act = e.path === tab.activeEditorPath ? ' active' : '';
      const d = e.dirty ? ' dirty' : '';
      return `<button type="button" class="ws-cm-tab${act}${d}" data-cm-idx="${idx}" title="${C().escapeHtml(e.path)}">${C().escapeHtml(e.name)}</button>`;
    }).join('');
  }

  function syncEditorHostToTab(tab) {
    if (!tab || !tab.activeEditorPath) return;
    const f = tab.editorTabs.find(e => e.path === tab.activeEditorPath);
    if (!f) return;

    const host = $('#ws-cm-host');
    if (!cmInstance && host && window.CodeMirrorLite) {
      cmInstance = window.CodeMirrorLite.createEditor(host, {
        value: f.content,
        filename: f.name,
        dark: !!layout.dark,
        onChange: val => {
          if (suppressCmChange) return;
          const t = getActiveTab();
          const cur = t?.editorTabs.find(x => x.path === t.activeEditorPath);
          if (!cur) return;
          cur.content = val;
          const wasDirty = cur.dirty;
          cur.dirty = val !== cur.originalContent;
          if (wasDirty !== cur.dirty) renderEditorTabs(t);
          updateEditorStatus(cur);
        },
        onSave: () => saveActiveEditorFile()
      });
    } else if (cmInstance) {
      suppressCmChange = true;
      cmInstance.setFilename(f.name);
      cmInstance.setWrap(!!f.wrap);
      cmInstance.setValue(f.content);
      suppressCmChange = false;
    }

    $('#ws-cm-wrap')?.classList.toggle('active', !!f.wrap);
    updateEditorStatus(f);
  }

  function updateEditorStatus(f) {
    const el = $('#ws-cm-status');
    if (!el || !f) return;
    const shaNote = f.sha256 ? ` · SHA256:${f.sha256.slice(0, 8)}` : '';
    const partNote = f.partial ? ' · 只读预览前512KB' : '';
    el.textContent = `${f.path}${f.dirty ? ' [未保存]' : ' [已同步]'}${shaNote}${partNote}`;
  }

  async function saveActiveEditorFile() {
    const tab = getActiveTab();
    if (!tab || !tab.activeEditorPath) return;
    const f = tab.editorTabs.find(e => e.path === tab.activeEditorPath);
    if (!f) return;
    if (f.partial) return C().toast('大文件仅预览前 512KB，拒绝覆盖保存以免截断文件');
    const saveBtn = $('#ws-cm-save');
    if (saveBtn) saveBtn.disabled = true;
    try {
      if (!f.originalContent) {
        await C().api(`/api/servers/${tab.serverId}/write-file`, {
          method: 'POST',
          body: { remotePath: f.path, content: f.content, append: false }
        });
      } else {
        await C().api(`/api/servers/${tab.serverId}/patch-file`, {
          method: 'POST',
          body: {
            remotePath: f.path,
            oldText: f.originalContent,
            newText: f.content,
            replaceAll: false,
            expectedSha256: f.sha256
          }
        });
      }
      const reRead = await C().api(`/api/servers/${tab.serverId}/read-file`, {
        method: 'POST',
        body: { remotePath: f.path, offset: 0, length: 524288 }
      });
      f.originalContent = f.content;
      f.sha256 = reRead.sha256 || null;
      f.dirty = false;
      renderEditorTabs(tab);
      updateEditorStatus(f);
      loadSftpDir(tab, tab.sftpPath, { silent: true });
      C().toast(`已保存 ${f.name}`);
    } catch (err) {
      C().toast(err.message);
    } finally {
      if (saveBtn) saveBtn.disabled = false;
    }
  }

  // --- Micro-Monitor & Docker Quick Panel ---
  function renderSparklineSvg(svgEl, seriesA, colorA, maxVal, seriesB = null, colorB = null) {
    if (!svgEl) return;
    const w = 240, h = 48;
    const buildPath = (arr, mx) => {
      if (!arr.length) return '';
      const pts = arr.slice(-MAX_SPARK_POINTS);
      const step = pts.length > 1 ? w / (MAX_SPARK_POINTS - 1) : w;
      const offsetX = w - (pts.length - 1) * step;
      return pts.map((v, i) => {
        const x = Math.max(0, Math.min(w, offsetX + i * step)).toFixed(1);
        const norm = mx > 0 ? Math.min(1, Math.max(0, v / mx)) : 0;
        const y = (h - 4 - norm * (h - 8)).toFixed(1);
        return `${x},${y}`;
      }).join(' ');
    };
    const ceiling = Math.max(maxVal || 100, ...(seriesA || [0]), ...(seriesB || [0]), 1);
    const ptsA = buildPath(seriesA, ceiling);
    let html = `<line x1="0" y1="24" x2="240" y2="24" stroke="rgba(148,163,184,0.2)" stroke-dasharray="3,3"/>`;
    if (ptsA) html += `<polyline fill="none" stroke="${colorA}" stroke-width="2" stroke-linejoin="round" points="${ptsA}"/>`;
    if (seriesB) {
      const ptsB = buildPath(seriesB, ceiling);
      if (ptsB) html += `<polyline fill="none" stroke="${colorB}" stroke-width="2" stroke-linejoin="round" points="${ptsB}"/>`;
    }
    svgEl.innerHTML = html;
  }

  function renderMonitor(tab) {
    const snap = tab.lastSnap;
    $('#ws-mon-cpu-val').textContent = snap?.cpuPercent != null ? `${snap.cpuPercent.toFixed(1)}%` : '—';
    $('#ws-mon-mem-val').textContent = snap?.memPercent != null ? `${snap.memUsedMb}/${snap.memTotalMb} MB (${snap.memPercent.toFixed(0)}%)` : '—';
    $('#ws-mon-net-val').textContent = snap?.netRxBytesPerSec != null ? `↓${C().fmtRate(snap.netRxBytesPerSec)} · ↑${C().fmtRate(snap.netTxBytesPerSec)}` : '—';
    $('#ws-mon-updated').textContent = snap ? `最后采样: ${new Date().toLocaleTimeString()}` : '等待采样…';

    renderSparklineSvg($('#ws-spark-cpu'), tab.monHistory.cpu, '#3b82f6', 100);
    renderSparklineSvg($('#ws-spark-mem'), tab.monHistory.mem, '#10b981', 100);
    const netMax = Math.max(1024, ...tab.monHistory.rx, ...tab.monHistory.tx);
    renderSparklineSvg($('#ws-spark-net'), tab.monHistory.rx, '#3b82f6', netMax, tab.monHistory.tx, '#10b981');

    $('#ws-mon-meta').innerHTML = snap?.online ? `
      <div class="ws-mon-meta-item"><small>Load / Uptime</small><strong>${C().escapeHtml(snap.loadAverage || '—')} · ${C().escapeHtml(snap.uptime || '—')}</strong></div>
      <div class="ws-mon-meta-item"><small>根磁盘 / 监听端口</small><strong>${snap.diskPercent != null ? snap.diskPercent.toFixed(0) + '%' : '—'} · ${snap.listeningPortsCount ?? 0} 端口</strong></div>
    ` : '<div class="ws-mon-meta-item" style="grid-column:1/-1"><small>状态</small><span>暂未获取实时快照</span></div>';

    renderDockerPanel(tab);
  }

  function renderDockerPanel(tab) {
    const listEl = $('#ws-docker-list');
    const svcEl = $('#ws-services-summary');
    const d = tab.dockerData;
    if (!d) {
      listEl.innerHTML = '<div style="color:var(--ws-muted);font-size:12px">点击“刷新”或切换到监控面板加载容器状态</div>';
    } else if (!d.available) {
      listEl.innerHTML = `<div style="color:var(--ws-muted);font-size:12px">${C().escapeHtml(d.message || '远端未安装 Docker')}</div>`;
    } else if (!d.containers?.length) {
      listEl.innerHTML = '<div style="color:var(--ws-muted);font-size:12px">暂无容器</div>';
    } else {
      listEl.innerHTML = d.containers.map(c => {
        const running = (c.state || '').toLowerCase() === 'running';
        const badgeCls = running ? 'ok' : '';
        return `<div class="ws-docker-item" data-cname="${C().escapeHtml(c.name)}">
          <div class="ws-docker-top">
            <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${C().escapeHtml(c.name)}</strong>
            <span class="badge ${badgeCls}">${C().escapeHtml(c.state)}</span>
          </div>
          <div style="font-size:11px;color:var(--ws-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${C().escapeHtml(c.image)}">${C().escapeHtml(c.image)} · ${C().escapeHtml(c.status)}</div>
          <div class="ws-docker-actions">
            ${running
              ? `<button type="button" class="ws-mini-btn" data-dact="restart">重启</button><button type="button" class="ws-mini-btn danger" data-dact="stop">停止</button><button type="button" class="ws-mini-btn primary" data-dact="shell">进终端</button>`
              : `<button type="button" class="ws-mini-btn primary" data-dact="start">启动</button>`}
            <button type="button" class="ws-mini-btn" data-dact="logs">日志</button>
          </div>
        </div>`;
      }).join('');
    }
    const sv = tab.serviceData;
    if (svcEl && sv) {
      svcEl.textContent = sv.available
        ? (sv.failedCount > 0 ? `⚠ systemd 异常服务: ${sv.failedCount} 个 (${sv.units.map(u => u.unit).slice(0, 3).join(', ')})` : 'systemd: 全部服务运行正常')
        : '';
    }
  }

  async function refreshMonitorOnce(tab, liteOnly = true) {
    if (!tab || tab.monBusy) return;
    tab.monBusy = true;
    try {
      const snap = await C().api(`/api/servers/${tab.serverId}/snapshot?lite=${liteOnly ? 'true' : 'false'}`, { method: 'POST' });
      tab.lastSnap = snap;
      C().setSnapshot(tab.serverId, snap);
      if (snap.online) {
        if (snap.cpuPercent != null) tab.monHistory.cpu.push(snap.cpuPercent);
        if (snap.memPercent != null) tab.monHistory.mem.push(snap.memPercent);
        if (snap.netRxBytesPerSec != null) tab.monHistory.rx.push(snap.netRxBytesPerSec);
        if (snap.netTxBytesPerSec != null) tab.monHistory.tx.push(snap.netTxBytesPerSec);
        for (const k of ['cpu', 'mem', 'rx', 'tx']) {
          if (tab.monHistory[k].length > MAX_SPARK_POINTS) tab.monHistory[k].shift();
        }
      }
      if (!liteOnly) {
        await Promise.all([
          loadDockerContainers(tab),
          C().api(`/api/servers/${tab.serverId}/services?failedOnly=true`).then(s => { tab.serviceData = s; }).catch(() => {})
        ]);
      }
      if (tab.id === activeTabId && tab.sideTab === 'monitor') renderMonitor(tab);
    } catch {}
    finally { tab.monBusy = false; }
  }

  async function loadDockerContainers(tab) {
    const includeStopped = $('#ws-docker-all')?.checked ?? true;
    try {
      tab.dockerData = await C().api(`/api/servers/${tab.serverId}/docker?includeStopped=${includeStopped}`);
      if (tab.id === activeTabId && tab.sideTab === 'monitor') renderDockerPanel(tab);
    } catch (err) { C().toast(err.message); }
  }

  function startMonitorLoop() {
    if (monTimer) return;
    monTimer = setInterval(() => {
      if (document.hidden || $('#view-workspace')?.classList.contains('hidden')) return;
      if (!$('#ws-mon-live-btn')?.classList.contains('active')) return;
      const tab = getActiveTab();
      if (!tab || tab.sideTab !== 'monitor' || layout.preset === 'term' || layout.preset === 'dual-term') return;
      refreshMonitorOnce(tab, true);
    }, 3000);
  }

  // --- Command Assist & Multi-Terminal Broadcast ---
  function getCommandTargetList() {
    if (!broadcastTargets || broadcastTargets.size === 0) {
      const tab = getActiveTab();
      const pane = getActivePane(tab);
      return pane ? [{ tab, pane, key: `${tab.id}:${pane.slot}` }] : [];
    }
    const list = [];
    for (const key of broadcastTargets) {
      const [tid, slot] = key.split(':');
      const tab = tabs.find(t => t.id === tid);
      const pane = tab?.panes[slot];
      if (tab && pane && pane.ws?.readyState === WebSocket.OPEN) list.push({ tab, pane, key });
    }
    return list;
  }

  function updateBroadcastPopover() {
    const btn = $('#ws-cmd-target-btn');
    const pop = $('#ws-cmd-targets-pop');
    if (!btn || !pop) return;
    const count = broadcastTargets ? [...broadcastTargets].filter(k => {
      const [tid, slot] = k.split(':');
      return tabs.some(t => t.id === tid && (slot === 'a' || t.splitMode !== 'none'));
    }).length : 0;
    btn.textContent = count > 0 ? `广播到 ${count} 个终端` : '目标: 当前终端';
    btn.classList.toggle('active', count > 0);

    let html = `<label><input type="radio" name="ws_bmode" value="current" ${count === 0 ? 'checked' : ''}> 仅发送至当前聚焦终端</label><div class="menu-sep"></div>`;
    for (const t of tabs) {
      const slots = t.splitMode === 'none' ? ['a'] : ['a', 'b'];
      for (const s of slots) {
        const key = `${t.id}:${s}`;
        const checked = broadcastTargets?.has(key) ? ' checked' : '';
        const lbl = t.splitMode === 'none' ? t.title : `${t.title} [窗格 ${s === 'a' ? '1' : '2'}]`;
        html += `<label><input type="checkbox" data-bcast-key="${key}"${checked}> ${C().escapeHtml(lbl)}</label>`;
      }
    }
    pop.innerHTML = html;
  }

  function renderSnippetSuggestions(query) {
    const box = $('#ws-snippet-suggest');
    if (!box) return;
    const q = (query || '').trim().toLowerCase().replace(/^\/+/, '');
    const allSnips = C().getSnippets().map(s => ({ title: s.name, cmd: s.command, kind: s.category || '片段' }));
    const histItems = cmdHistory.map(c => ({ title: '历史命令', cmd: c, kind: '历史' }));
    const combined = [...allSnips, ...histItems];
    const filtered = q
      ? combined.filter(i => i.title.toLowerCase().includes(q) || i.cmd.toLowerCase().includes(q)).slice(0, 12)
      : combined.slice(0, 10);

    lastSuggestItems = filtered;
    suggestIdx = -1;
    if (!filtered.length) {
      box.classList.add('hidden');
      return;
    }
    box.innerHTML = filtered.map((item, idx) => `<button type="button" class="ws-suggest-item" data-sug-idx="${idx}">
      <span><strong>${C().escapeHtml(item.title)}</strong> <small style="color:var(--ws-muted)">${C().escapeHtml(item.kind)}</small></span>
      <code>${C().escapeHtml(item.cmd)}</code>
    </button>`).join('');
    box.classList.remove('hidden');
  }

  async function applyTemplateVariables(cmdText) {
    const vars = [...new Set([...cmdText.matchAll(/\{\{\s*([a-zA-Z0-9_.-]+)\s*\}\}/g)].map(m => m[1]))];
    if (!vars.length) return cmdText;
    const vals = await openPrompt({
      title: '填写命令模板变量',
      desc: '此命令片段包含动态参数，请确认替换值：',
      fields: vars.map(v => ({ label: `参数 ${v}`, value: '', placeholder: v }))
    });
    if (!vals) return null;
    let resolved = cmdText;
    vars.forEach((v, i) => {
      resolved = resolved.replace(new RegExp(`\\{\\{\\s*${v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\}\\}`, 'g'), vals[i] ?? '');
    });
    return resolved;
  }

  async function sendComposerCommand(rawText) {
    let text = rawText;
    if (!text) return;
    const resolved = await applyTemplateVariables(text);
    if (resolved === null) return;
    text = resolved;

    const targets = getCommandTargetList();
    if (!targets.length) return C().toast('没有处于连接状态的终端目标');

    // Guard check before sending via command bar (especially when broadcasting)
    try {
      const check = await C().api('/api/command-guard/check', { method: 'POST', body: { command: text } });
      if (check?.blocked) return C().toast(`安全策略已拦截 [${check.rule}]: ${check.reason}`);
      if (check?.requiresConfirmation) {
        const label = targets.map(t => t.tab.title).join(', ');
        const ok = await C().confirmDangerousCommand({
          rule: check.rule, message: check.reason, command: text, targetLabel: label
        });
        if (!ok) return C().toast('已取消发送');
      }
    } catch (err) {
      return C().toast(err.message);
    }

    const addEnter = $('#ws-cmd-exec')?.checked ?? true;
    const payload = addEnter && !text.endsWith('\n') && !text.endsWith('\r') ? text + '\r' : text;
    let sentCount = 0;
    for (const { pane } of targets) {
      if (pane.ws?.readyState === WebSocket.OPEN) {
        sendRawToPane(pane, payload);
        sentCount++;
      }
    }
    if (sentCount > 0) {
      cmdHistory = [text, ...cmdHistory.filter(c => c !== text)].slice(0, MAX_HISTORY);
      saveHistory();
      if ($('#ws-cmd-input')) $('#ws-cmd-input').value = '';
      if ($('#ws-cmd-textarea')) $('#ws-cmd-textarea').value = '';
      $('#ws-snippet-suggest')?.classList.add('hidden');
      getActivePane()?.term?.focus();
      if (sentCount > 1) C().toast(`已广播到 ${sentCount} 个终端`);
    }
  }

  // --- Context Menus & Suspended Dialog ---
  function showContextMenu(selector, x, y) {
    hideAllMenus();
    const menu = $(selector);
    if (!menu) return;
    menu.classList.toggle('ws-dark', !!layout.dark);
    menu.classList.remove('hidden');
    const r = menu.getBoundingClientRect();
    menu.style.left = Math.max(8, Math.min(x, window.innerWidth - r.width - 8)) + 'px';
    menu.style.top = Math.max(8, Math.min(y, window.innerHeight - r.height - 8)) + 'px';
  }

  function hideAllMenus() {
    $('#ws-tab-ctx')?.classList.add('hidden');
    $('#ws-term-ctx')?.classList.add('hidden');
    $('#ws-sftp-ctx')?.classList.add('hidden');
    $('#ws-new-menu')?.classList.add('hidden');
    $('#ws-cmd-targets-pop')?.classList.add('hidden');
    $('#ws-snippet-suggest')?.classList.add('hidden');
  }

  async function refreshSuspendedSessions(quiet = false) {
    try {
      suspendedSessions = (await C().api('/api/terminal-sessions')) || [];
      updateCounts();
      if ($('#ws-suspended-dialog')?.open) renderSuspendedDialog();
    } catch (err) {
      if (!quiet) C().toast(err.message);
    }
  }

  function renderSuspendedDialog() {
    const list = $('#ws-suspended-list');
    if (!list) return;
    if (!suspendedSessions.length) {
      list.innerHTML = '<div style="padding:28px;text-align:center;color:var(--muted)">当前没有后台持久化的终端会话</div>';
      return;
    }
    list.innerHTML = suspendedSessions.map(s => `
      <div class="ws-suspended-item" data-sid="${C().escapeHtml(s.sessionId)}">
        <div>
          <div><strong>${C().escapeHtml(s.title || s.serverName)}</strong> <span class="badge ${s.isAttached ? 'ok' : 'warn'}">${s.isAttached ? '已附着前端' : '后台挂起运行中'}</span></div>
          <div style="font-size:12px;color:var(--muted);margin-top:3px">${C().escapeHtml(s.username)}@${C().escapeHtml(s.host)}:${s.port} · 缓冲 ${C().fmtBytes(s.bufferBytes)} · 最后活跃 ${C().fmtDate(s.lastActiveAt)}</div>
        </div>
        <div class="toolbar">
          <button type="button" class="button primary sm" data-sact="attach">恢复连接</button>
          <a class="button secondary sm" href="/api/terminal-sessions/${C().escapeHtml(s.sessionId)}/log">下载日志</a>
          <button type="button" class="button danger-btn sm" data-sact="kill">彻底销毁</button>
        </div>
      </div>`).join('');
  }

  // --- Wire Up UI Events ---
  function bindEvents() {
    // Tab Switching & Context Menu
    $('#ws-tab-bar').addEventListener('click', e => {
      const clsBtn = e.target.closest('[data-ws-tab-close]');
      if (clsBtn) {
        e.stopPropagation();
        closeTab(clsBtn.dataset.wsTabClose, { suspend: false });
        return;
      }
      const tabEl = e.target.closest('[data-ws-tab]');
      if (tabEl) activateTab(tabEl.dataset.wsTab);
    });
    $('#ws-tab-bar').addEventListener('contextmenu', e => {
      const tabEl = e.target.closest('[data-ws-tab]');
      if (!tabEl) return;
      e.preventDefault();
      ctxTarget.tabId = tabEl.dataset.wsTab;
      showContextMenu('#ws-tab-ctx', e.clientX, e.clientY);
    });

    $('#ws-tab-ctx').onclick = async e => {
      const btn = e.target.closest('[data-ws-tab-act]');
      if (!btn) return;
      const act = btn.dataset.wsTabAct;
      const tid = ctxTarget.tabId;
      hideAllMenus();
      const idx = tabs.findIndex(t => t.id === tid);
      const tab = tabs[idx];
      if (!tab) return;

      if (act === 'rename') {
        const res = await openPrompt({ title: '重命名标签', fields: [{ label: '标签名称', value: tab.title }] });
        if (res?.[0]) {
          tab.title = res[0].trim();
          const p = getActivePane(tab);
          if (p.sessionId) C().api(`/api/terminal-sessions/${p.sessionId}`, { method: 'PUT', body: { title: tab.title } }).catch(() => {});
          renderTabBar();
          saveTabsState();
        }
      } else if (act === 'duplicate') {
        const srv = C().getServers().find(s => s.id === tab.serverId);
        if (srv) createTab(srv, { initialCwd: tab.cwd });
      } else if (act === 'suspend') {
        await closeTab(tid, { suspend: true });
      } else if (act === 'troubleshoot') {
        copyTroubleshootContext(tab, getActivePane(tab));
      } else if (act === 'reconnect') {
        const p = getActivePane(tab);
        openPaneWebSocket(tab, p, p.sessionId);
      } else if (act === 'close') {
        await closeTab(tid);
      } else if (act === 'close-others') {
        for (const t of tabs.filter(x => x.id !== tid)) await closeTab(t.id);
      } else if (act === 'close-left') {
        for (const t of tabs.slice(0, idx)) await closeTab(t.id);
      } else if (act === 'close-right') {
        for (const t of tabs.slice(idx + 1)) await closeTab(t.id);
      }
    };

    // New Session Menu
    const openNewMenu = (anchorEl) => {
      hideAllMenus();
      const menu = $('#ws-new-menu');
      if (!menu) return;
      const r = anchorEl.getBoundingClientRect();
      menu.style.left = Math.min(r.left, window.innerWidth - 310) + 'px';
      menu.style.top = (r.bottom + 6) + 'px';
      $('#ws-new-search').value = '';
      renderNewHostList('');
      menu.classList.remove('hidden');
      $('#ws-new-search').focus();
    };
    const renderNewHostList = q => {
      const k = (q || '').trim().toLowerCase();
      const srvs = C().getServers().filter(s => !k || `${s.name} ${s.host} ${s.tags}`.toLowerCase().includes(k));
      $('#ws-new-list').innerHTML = srvs.length
        ? srvs.map(s => `<button type="button" class="ws-new-item" data-new-srv="${s.id}"><div><strong>${C().escapeHtml(s.name)}</strong><small>${C().escapeHtml(s.username)}@${C().escapeHtml(s.host)}:${s.port}</small></div><span class="badge blue">打开</span></button>`).join('')
        : '<div style="padding:14px;text-align:center;color:var(--ws-muted);font-size:12px">未匹配到服务器</div>';
    };
    $('#ws-new-btn').onclick = e => { e.stopPropagation(); openNewMenu(e.currentTarget); };
    $('#ws-empty-pick-btn').onclick = e => { e.stopPropagation(); openNewMenu(e.currentTarget); };
    $('#ws-new-search').oninput = e => renderNewHostList(e.target.value);
    $('#ws-new-list').onclick = e => {
      const b = e.target.closest('[data-new-srv]');
      if (!b) return;
      const srv = C().getServers().find(s => s.id === b.dataset.newSrv);
      hideAllMenus();
      if (srv) createTab(srv);
    };
    $('#ws-empty-hosts').onclick = e => {
      const b = e.target.closest('[data-quick-srv]');
      if (!b) return;
      const srv = C().getServers().find(s => s.id === b.dataset.quickSrv);
      if (srv) createTab(srv);
    };

    // Layout Presets & Top Controls
    $('#ws-preset-group').onclick = e => {
      const b = e.target.closest('[data-preset]');
      if (b) applyLayoutPreset(b.dataset.preset);
    };
    $('#ws-split-v-btn').onclick = () => { const t = getActiveTab(); if (t) setTabSplit(t, 'vertical'); };
    $('#ws-split-h-btn').onclick = () => { const t = getActiveTab(); if (t) setTabSplit(t, 'horizontal'); };
    $('#ws-unsplit-btn').onclick = () => { const t = getActiveTab(); if (t) setTabSplit(t, 'none'); };
    $('#ws-pane-b-close').onclick = () => { const t = getActiveTab(); if (t) setTabSplit(t, 'none'); };
    $('#ws-close-side-btn').onclick = () => applyLayoutPreset('term');

    $('#ws-dark-btn').onclick = () => {
      layout.dark = !layout.dark;
      saveLayout();
      applyThemeAndNav();
    };
    $('#ws-collapse-nav-btn').onclick = () => {
      layout.navCollapsed = !layout.navCollapsed;
      saveLayout();
      applyThemeAndNav();
    };
    $('#ws-fullscreen-btn').onclick = () => {
      const el = $('#view-workspace');
      if (!document.fullscreenElement) el?.requestFullscreen?.().catch(() => {});
      else document.exitFullscreen?.().catch(() => {});
    };
    document.addEventListener('fullscreenchange', refitActiveTab);

    // Suspended Sessions Dialog
    const openSuspended = async () => {
      await refreshSuspendedSessions();
      renderSuspendedDialog();
      $('#ws-suspended-dialog').showModal();
    };
    $('#ws-suspended-btn').onclick = openSuspended;
    $('#ws-empty-resume-btn').onclick = openSuspended;
    $('#ws-suspended-refresh').onclick = () => refreshSuspendedSessions();
    $('#ws-suspended-list').onclick = async e => {
      const b = e.target.closest('[data-sact]');
      if (!b) return;
      const sid = b.closest('[data-sid]')?.dataset.sid;
      const rec = suspendedSessions.find(x => x.sessionId === sid);
      if (!sid || !rec) return;
      if (b.dataset.sact === 'kill') {
        try {
          await C().api(`/api/terminal-sessions/${sid}`, { method: 'DELETE' });
          for (const t of tabs) {
            if (t.panes.a.sessionId === sid) { t.panes.a.sessionId = null; t.panes.a.connectWanted = false; }
            if (t.panes.b.sessionId === sid) { t.panes.b.sessionId = null; t.panes.b.connectWanted = false; }
          }
          saveTabsState();
          await refreshSuspendedSessions();
          C().toast('已彻底销毁后台会话');
        } catch (err) { C().toast(err.message); }
      } else if (b.dataset.sact === 'attach') {
        const srv = C().getServers().find(s => s.id === rec.serverId);
        if (!srv) return C().toast('对应服务器记录已不存在');
        $('#ws-suspended-dialog').close();
        const existingTab = tabs.find(t => t.panes.a.sessionId === sid || t.panes.b.sessionId === sid);
        if (existingTab) {
          activateTab(existingTab.id);
          const slot = existingTab.panes.b.sessionId === sid ? 'b' : 'a';
          openPaneWebSocket(existingTab, existingTab.panes[slot], sid);
        } else {
          createTab(srv, { sessionIdA: sid, title: rec.title || srv.name });
        }
      }
    };

    // Terminal Toolbar & Overlays
    $('#ws-term-find-btn').onclick = openTermSearch;
    $('#ws-hl-btn').onclick = () => {
      prefs.highlight = !prefs.highlight;
      savePrefs();
      $('#ws-hl-btn')?.classList.toggle('active', !!prefs.highlight);
      C().toast(prefs.highlight ? '已开启流式语义着色' : '已暂停流式着色');
    };
    $('#ws-suspend-btn').onclick = () => { const t = getActiveTab(); if (t) closeTab(t.id, { suspend: true }); };
    $('#ws-export-log-btn').onclick = () => {
      const t = getActiveTab();
      const p = getActivePane(t);
      if (!p?.sessionId) return C().toast('当前终端尚未建立持久化会话');
      window.open(`/api/terminal-sessions/${p.sessionId}/log`, '_blank');
    };
    $('#ws-direct-btn').onclick = () => {
      const t = getActiveTab();
      const srv = t && C().getServers().find(s => s.id === t.serverId);
      if (srv) C().openDirectDialog(srv);
    };
    $('#ws-clear-btn').onclick = () => { getActivePane()?.term?.clear(); getActivePane()?.term?.focus(); };
    $('#ws-reconnect-btn').onclick = () => {
      const t = getActiveTab();
      const p = getActivePane(t);
      if (t && p) openPaneWebSocket(t, p, p.sessionId);
    };
    $$('[data-pane-reconnect]').forEach(b => b.onclick = () => {
      const t = getActiveTab();
      const p = t?.panes[b.dataset.paneReconnect];
      if (t && p) openPaneWebSocket(t, p, p.sessionId);
    });

    // Terminal Search Bar
    $('#ws-search-input').oninput = () => runTermSearch(true);
    $('#ws-search-input').addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); runTermSearch(!e.shiftKey); }
      if (e.key === 'Escape') { $('#ws-term-search').classList.add('hidden'); getActivePane()?.searchAddon?.clearDecorations(); getActivePane()?.term?.focus(); }
    });
    $('#ws-search-next').onclick = () => runTermSearch(true);
    $('#ws-search-prev').onclick = () => runTermSearch(false);
    $('#ws-search-case').onclick = e => { searchState.caseSensitive = !searchState.caseSensitive; e.target.classList.toggle('active', searchState.caseSensitive); runTermSearch(true); };
    $('#ws-search-regex').onclick = e => { searchState.regex = !searchState.regex; e.target.classList.toggle('active', searchState.regex); runTermSearch(true); };
    $('#ws-search-close').onclick = () => { $('#ws-term-search').classList.add('hidden'); getActivePane()?.searchAddon?.clearDecorations(); getActivePane()?.term?.focus(); };

    // Terminal Right-Click Menu Actions
    $('#ws-term-ctx').onclick = e => {
      const b = e.target.closest('[data-ws-term-act]');
      if (!b) return;
      const act = b.dataset.wsTermAct;
      const tab = tabs.find(t => t.id === ctxTarget.tabId) || getActiveTab();
      const pane = tab?.panes[ctxTarget.paneSlot] || getActivePane(tab);
      hideAllMenus();
      if (!tab || !pane) return;
      if (act === 'copy') {
        const sel = pane.term?.getSelection();
        if (sel) C().copyText(sel, '已复制选中内容'); else C().toast('未选中任何文本');
      } else if (act === 'paste') pasteClipboardToPane(pane);
      else if (act === 'troubleshoot') copyTroubleshootContext(tab, pane);
      else if (act === 'find') openTermSearch();
      else if (act === 'export' && pane.sessionId) window.open(`/api/terminal-sessions/${pane.sessionId}/log`, '_blank');
      else if (act === 'clear') pane.term?.clear();
      pane.term?.focus();
    };

    // Terminal Preferences Dialog
    $('#ws-prefs-btn').onclick = () => {
      $('#ws-pref-theme').value = prefs.theme;
      $('#ws-pref-fontsize').value = prefs.fontSize;
      $('#ws-pref-lineheight').value = prefs.lineHeight;
      $('#ws-pref-scrollback').value = prefs.scrollback;
      $('#ws-pref-rclick').value = prefs.rightClick;
      $('#ws-pref-autocopy').checked = !!prefs.autoCopy;
      $('#ws-pref-highlight').checked = !!prefs.highlight;
      $('#ws-prefs-dialog').showModal();
    };
    $('#ws-prefs-form').onsubmit = e => {
      e.preventDefault();
      prefs.theme = $('#ws-pref-theme').value;
      prefs.fontSize = Math.min(24, Math.max(11, Number($('#ws-pref-fontsize').value) || 14));
      prefs.lineHeight = Math.min(1.8, Math.max(1.0, Number($('#ws-pref-lineheight').value) || 1.25));
      prefs.scrollback = Math.min(20000, Math.max(500, Number($('#ws-pref-scrollback').value) || 5000));
      prefs.rightClick = $('#ws-pref-rclick').value;
      prefs.autoCopy = $('#ws-pref-autocopy').checked;
      prefs.highlight = $('#ws-pref-highlight').checked;
      savePrefs();
      applyThemeAndNav();
      $('#ws-prefs-dialog').close();
      C().toast('终端设置已应用');
    };

    // Mobile Virtual Keys
    const VKEY_SEQ = {
      esc: '\x1b', tab: '\t', up: '\x1b[A', down: '\x1b[B', right: '\x1b[C', left: '\x1b[D',
      home: '\x1b[H', end: '\x1b[F'
    };
    $('#ws-mobile-keys').onclick = e => {
      const pane = getActivePane();
      if (!pane) return;
      const modBtn = e.target.closest('[data-vmod]');
      if (modBtn) {
        const m = modBtn.dataset.vmod;
        vkeyMods[m] = !vkeyMods[m];
        modBtn.classList.toggle('active', vkeyMods[m]);
        pane.term?.focus();
        return;
      }
      const keyBtn = e.target.closest('[data-vkey]');
      if (keyBtn) {
        if (keyBtn.dataset.vkey === 'paste') pasteClipboardToPane(pane);
        else sendRawToPane(pane, VKEY_SEQ[keyBtn.dataset.vkey] || '');
        pane.term?.focus();
        return;
      }
      const chBtn = e.target.closest('[data-vchar]');
      if (chBtn) {
        sendRawToPane(pane, applyVKeyMods(chBtn.dataset.vchar));
        pane.term?.focus();
      }
    };

    // Side Tabs & SFTP Browser
    $('#ws-side-tabs').onclick = e => {
      const b = e.target.closest('[data-side]');
      const t = getActiveTab();
      if (b && t) switchSideTab(t, b.dataset.side);
    };
    $('#ws-sftp-go').onclick = () => { const t = getActiveTab(); if (t) loadSftpDir(t, $('#ws-sftp-path').value); };
    $('#ws-sftp-path').addEventListener('keydown', e => { if (e.key === 'Enter') { const t = getActiveTab(); if (t) loadSftpDir(t, $('#ws-sftp-path').value); } });
    $('#ws-sftp-up').onclick = () => { const t = getActiveTab(); if (t) loadSftpDir(t, parentPath(t.sftpPath)); };
    $('#ws-sftp-refresh').onclick = () => { const t = getActiveTab(); if (t) loadSftpDir(t, t.sftpPath); };
    $('#ws-sync-cwd-btn').onclick = () => {
      const t = getActiveTab();
      if (!t) return;
      t.syncCwd = !t.syncCwd;
      $('#ws-sync-cwd-btn').classList.toggle('active', t.syncCwd);
      saveTabsState();
    };
    $('#ws-sftp-cd-btn').onclick = () => {
      const t = getActiveTab();
      const p = getActivePane(t);
      if (t && p) {
        sendRawToPane(p, `cd ${shellQuote(t.sftpPath)}\r`);
        p.term?.focus();
      }
    };
    $('#ws-sftp-upload-btn').onclick = () => $('#ws-sftp-file-input')?.click();
    $('#ws-sftp-file-input').onchange = e => {
      const t = getActiveTab();
      if (t && e.target.files?.length) sftpUploadFiles(t, e.target.files);
      e.target.value = '';
    };

    $('#ws-sftp-mkdir-btn').onclick = async () => {
      const t = getActiveTab();
      if (!t) return;
      const res = await openPrompt({ title: '新建远程目录', fields: [{ label: '目录名称', placeholder: '例如 logs' }] });
      if (!res?.[0]) return;
      const name = res[0].trim();
      const full = t.sftpPath === '/' ? '/' + name : t.sftpPath + '/' + name;
      try {
        await C().api(`/api/servers/${t.serverId}/sftp/mkdir`, { method: 'POST', body: { remotePath: full } });
        loadSftpDir(t, t.sftpPath);
      } catch (err) { C().toast(err.message); }
    };

    $('#ws-sftp-touch-btn').onclick = async () => {
      const t = getActiveTab();
      if (!t) return;
      const res = await openPrompt({ title: '新建空白文件', fields: [{ label: '文件名称', placeholder: '例如 .env' }] });
      if (!res?.[0]) return;
      const name = res[0].trim();
      const full = t.sftpPath === '/' ? '/' + name : t.sftpPath + '/' + name;
      try {
        await C().api(`/api/servers/${t.serverId}/sftp/touch`, { method: 'POST', body: { remotePath: full } });
        await loadSftpDir(t, t.sftpPath);
        const entry = t.sftpEntries.find(x => x.fullPath === full);
        if (entry) sftpOpenFileInEditor(t, entry);
      } catch (err) { C().toast(err.message); }
    };

    $('#ws-sftp-crumbs').onclick = e => {
      const b = e.target.closest('[data-crumb]');
      const t = getActiveTab();
      if (b && t) loadSftpDir(t, b.dataset.crumb);
    };

    // Drag OS files into SFTP list to upload + Drag SFTP row onto terminal
    const dropWrap = $('#ws-sftp-list-wrap');
    dropWrap.addEventListener('dragover', e => {
      if (e.dataTransfer?.types?.includes('Files')) { e.preventDefault(); dropWrap.classList.add('dragover'); }
    });
    dropWrap.addEventListener('dragleave', () => dropWrap.classList.remove('dragover'));
    dropWrap.addEventListener('drop', e => {
      dropWrap.classList.remove('dragover');
      const t = getActiveTab();
      if (t && e.dataTransfer?.files?.length) { e.preventDefault(); sftpUploadFiles(t, e.dataTransfer.files); }
    });

    $('#ws-sftp-rows').addEventListener('dragstart', e => {
      const tr = e.target.closest('tr[data-sftp-idx]');
      const t = getActiveTab();
      if (!tr || !t) return;
      const entry = t.sftpEntries[Number(tr.dataset.sftpIdx)];
      if (entry) e.dataTransfer.setData('text/sp-remote-path', entry.fullPath);
    });

    $('#ws-sftp-check-all').onchange = e => {
      const t = getActiveTab();
      if (!t) return;
      t.sftpSelected.clear();
      if (e.target.checked) t.sftpEntries.forEach(x => t.sftpSelected.add(x.fullPath));
      renderSftpTable(t);
    };

    $('#ws-sftp-rows').onclick = e => {
      const t = getActiveTab();
      if (!t) return;
      const chk = e.target.closest('[data-sftp-chk]');
      if (chk) {
        const entry = t.sftpEntries[Number(chk.dataset.sftpChk)];
        if (entry) {
          if (chk.checked) t.sftpSelected.add(entry.fullPath); else t.sftpSelected.delete(entry.fullPath);
          renderSftpTable(t);
        }
        return;
      }
      const openBtn = e.target.closest('[data-sftp-open]');
      if (openBtn) {
        const entry = t.sftpEntries[Number(openBtn.dataset.sftpOpen)];
        if (!entry) return;
        if (entry.isDirectory) loadSftpDir(t, entry.fullPath);
        else sftpOpenFileInEditor(t, entry);
      }
    };

    $('#ws-sftp-rows').addEventListener('contextmenu', e => {
      const tr = e.target.closest('tr[data-sftp-idx]');
      const t = getActiveTab();
      if (!tr || !t) return;
      e.preventDefault();
      ctxTarget.tabId = t.id;
      ctxTarget.sftpEntry = t.sftpEntries[Number(tr.dataset.sftpIdx)];
      showContextMenu('#ws-sftp-ctx', e.clientX, e.clientY);
    });

    const permsToOctal = p => {
      if (/^\d{3,4}$/.test(p || '')) return p.padStart(4, '0');
      const s = (p || '').replace(/^[-dl]/, '');
      if (s.length !== 9) return '0644';
      const bits = [256, 128, 64, 32, 16, 8, 4, 2, 1];
      let sum = 0;
      for (let i = 0; i < 9; i++) if (s[i] !== '-') sum |= bits[i];
      return sum.toString(8).padStart(4, '0');
    };

    // Batch SFTP Archive/Delete
    const runArchive = async (tab, paths, format) => {
      const ext = format === 'zip' ? '.zip' : '.tar.gz';
      const base = paths.length === 1 ? (paths[0].split('/').pop() || 'archive') : 'bundle';
      const outDefault = `${tab.sftpPath === '/' ? '' : tab.sftpPath}/${base}${ext}`;
      const res = await openPrompt({ title: `打包为 ${ext}`, fields: [{ label: '输出压缩包路径', value: outDefault }] });
      if (!res?.[0]) return;
      try {
        await C().api(`/api/servers/${tab.serverId}/sftp/archive`, {
          method: 'POST', body: { outputPath: res[0].trim(), paths, format }
        });
        C().toast('打包压缩完成');
        loadSftpDir(tab, tab.sftpPath);
      } catch (err) { C().toast(err.message); }
    };
    $('#ws-batch-tar-btn').onclick = () => { const t = getActiveTab(); if (t && t.sftpSelected.size) runArchive(t, [...t.sftpSelected], 'tar.gz'); };
    $('#ws-batch-zip-btn').onclick = () => { const t = getActiveTab(); if (t && t.sftpSelected.size) runArchive(t, [...t.sftpSelected], 'zip'); };
    $('#ws-batch-clear-btn').onclick = () => { const t = getActiveTab(); if (t) { t.sftpSelected.clear(); renderSftpTable(t); } };
    $('#ws-batch-del-btn').onclick = async () => {
      const t = getActiveTab();
      if (!t || !t.sftpSelected.size) return;
      if (!confirm(`确定删除已选中的 ${t.sftpSelected.size} 个远程条目？此操作不可撤销。`)) return;
      for (const remotePath of [...t.sftpSelected]) {
        try { await C().api(`/api/servers/${t.serverId}/sftp/delete`, { method: 'POST', body: { remotePath } }); }
        catch (err) { C().toast(`${remotePath}: ${err.message}`); }
      }
      loadSftpDir(t, t.sftpPath);
    };

    // SFTP Context Menu
    $('#ws-sftp-ctx').onclick = async e => {
      const b = e.target.closest('[data-ws-sftp-act]');
      if (!b) return;
      const act = b.dataset.wsSftpAct;
      const t = tabs.find(x => x.id === ctxTarget.tabId) || getActiveTab();
      const entry = ctxTarget.sftpEntry;
      hideAllMenus();
      if (!t || !entry) return;

      if (act === 'open') {
        if (entry.isDirectory) loadSftpDir(t, entry.fullPath);
        else sftpOpenFileInEditor(t, entry);
      } else if (act === 'download') {
        if (entry.isDirectory) return C().toast('暂不支持直接下载目录，请先打包后再下载');
        window.open(`/api/servers/${t.serverId}/sftp/download?path=${encodeURIComponent(entry.fullPath)}`, '_blank');
      } else if (act === 'cd') {
        const p = getActivePane(t);
        const dir = entry.isDirectory ? entry.fullPath : parentPath(entry.fullPath);
        if (p) { sendRawToPane(p, `cd ${shellQuote(dir)}\r`); p.term?.focus(); }
      } else if (act === 'copypath') {
        C().copyText(entry.fullPath, '已复制路径');
      } else if (act === 'chmod') {
        $('#ws-chmod-path').textContent = entry.fullPath;
        const oct = permsToOctal(entry.permissions);
        $('#ws-chmod-octal').value = oct;
        syncChmodCheckboxes(oct);
        $('#ws-chmod-dialog').showModal();
      } else if (act === 'rename') {
        const res = await openPrompt({ title: '重命名 / 移动', fields: [{ label: '目标路径', value: entry.fullPath }] });
        if (res?.[0] && res[0].trim() !== entry.fullPath) {
          try {
            await C().api(`/api/servers/${t.serverId}/sftp/rename`, { method: 'POST', body: { oldPath: entry.fullPath, newPath: res[0].trim() } });
            loadSftpDir(t, t.sftpPath);
          } catch (err) { C().toast(err.message); }
        }
      } else if (act === 'tar') await runArchive(t, [entry.fullPath], 'tar.gz');
      else if (act === 'zip') await runArchive(t, [entry.fullPath], 'zip');
      else if (act === 'extract') {
        const res = await openPrompt({ title: '解压压缩包', fields: [{ label: '解压到目录', value: t.sftpPath }] });
        if (res?.[0]) {
          try {
            await C().api(`/api/servers/${t.serverId}/sftp/extract`, { method: 'POST', body: { archivePath: entry.fullPath, targetDirectory: res[0].trim() } });
            C().toast('解压完成');
            loadSftpDir(t, t.sftpPath);
          } catch (err) { C().toast(err.message); }
        }
      } else if (act === 'delete') {
        if (confirm(`确定删除「${entry.name}」？`)) {
          try {
            await C().api(`/api/servers/${t.serverId}/sftp/delete`, { method: 'POST', body: { remotePath: entry.fullPath } });
            loadSftpDir(t, t.sftpPath);
          } catch (err) { C().toast(err.message); }
        }
      }
    };

    // Chmod Modal Sync
    const syncChmodCheckboxes = octStr => {
      const val = parseInt(octStr || '0', 8) || 0;
      $$('#ws-chmod-dialog [data-bit]').forEach(cb => {
        cb.checked = (val & Number(cb.dataset.bit)) !== 0;
      });
    };
    $$('#ws-chmod-dialog [data-bit]').forEach(cb => cb.onchange = () => {
      let sum = 0;
      $$('#ws-chmod-dialog [data-bit]').forEach(x => { if (x.checked) sum |= Number(x.dataset.bit); });
      $('#ws-chmod-octal').value = sum.toString(8).padStart(4, '0');
    });
    $('#ws-chmod-octal').oninput = e => {
      if (/^[0-7]{3,4}$/.test(e.target.value)) syncChmodCheckboxes(e.target.value);
    };
    $('#ws-chmod-form').onsubmit = async e => {
      e.preventDefault();
      const t = tabs.find(x => x.id === ctxTarget.tabId) || getActiveTab();
      const remotePath = $('#ws-chmod-path').textContent;
      const mode = $('#ws-chmod-octal').value.trim();
      const subBtn = e.submitter;
      if (subBtn) subBtn.disabled = true;
      try {
        await C().api(`/api/servers/${t.serverId}/sftp/chmod`, { method: 'POST', body: { remotePath, mode } });
        $('#ws-chmod-dialog').close();
        C().toast(`权限已更新为 ${mode}`);
        loadSftpDir(t, t.sftpPath);
      } catch (err) { C().toast(err.message); }
      finally { if (subBtn) subBtn.disabled = false; }
    };

    // CodeMirror Editor Controls
    $('#ws-cm-tabs').onclick = e => {
      const btn = e.target.closest('[data-cm-idx]');
      const t = getActiveTab();
      if (!btn || !t) return;
      const entry = t.editorTabs[Number(btn.dataset.cmIdx)];
      if (entry) {
        t.activeEditorPath = entry.path;
        renderEditorTabs(t);
        syncEditorHostToTab(t);
      }
    };
    $('#ws-cm-save').onclick = saveActiveEditorFile;
    $('#ws-cm-find').onclick = () => cmInstance?.openSearch?.();
    $('#ws-cm-wrap').onclick = () => {
      const t = getActiveTab();
      const f = t?.editorTabs.find(x => x.path === t.activeEditorPath);
      if (!f) return;
      f.wrap = !f.wrap;
      cmInstance?.setWrap(f.wrap);
      $('#ws-cm-wrap').classList.toggle('active', f.wrap);
    };
    $('#ws-cm-close').onclick = () => {
      const t = getActiveTab();
      if (!t || !t.activeEditorPath) return;
      const ix = t.editorTabs.findIndex(x => x.path === t.activeEditorPath);
      if (ix < 0) return;
      if (t.editorTabs[ix].dirty && !confirm(`文件「${t.editorTabs[ix].name}」有未保存修改，确定丢弃吗？`)) return;
      t.editorTabs.splice(ix, 1);
      t.activeEditorPath = t.editorTabs[Math.min(ix, t.editorTabs.length - 1)]?.path || null;
      renderEditorTabs(t);
      syncEditorHostToTab(t);
    };

    // Monitor & Docker
    $('#ws-mon-live-btn').onclick = e => e.target.classList.toggle('active');
    $('#ws-mon-refresh-btn').onclick = () => { const t = getActiveTab(); if (t) refreshMonitorOnce(t, false); };
    $('#ws-docker-refresh-btn').onclick = () => { const t = getActiveTab(); if (t) loadDockerContainers(t); };
    $('#ws-docker-all').onchange = () => { const t = getActiveTab(); if (t) loadDockerContainers(t); };
    $('#ws-docker-list').onclick = async e => {
      const b = e.target.closest('[data-dact]');
      const card = e.target.closest('[data-cname]');
      const t = getActiveTab();
      if (!b || !card || !t) return;
      const container = card.dataset.cname;
      const act = b.dataset.dact;
      if (act === 'shell') {
        const p = getActivePane(t);
        if (!p) return;
        const cmd = `docker exec -it ${shellQuote(container)} /bin/sh -c 'command -v bash >/dev/null 2>&1 && exec bash || (command -v ash >/dev/null 2>&1 && exec ash || exec sh)'\r`;
        sendRawToPane(p, cmd);
        p.term?.focus();
        return;
      }
      if (act === 'logs') {
        dockerLogsCtx = { serverId: t.serverId, container };
        $('#ws-dlogs-title').textContent = `容器日志 · ${container}`;
        $('#ws-docker-logs-dialog').showModal();
        loadDockerLogs();
        return;
      }
      b.disabled = true;
      try {
        const res = await C().api(`/api/servers/${t.serverId}/docker/${encodeURIComponent(container)}/action`, { method: 'POST', body: { action: act } });
        C().toast(res.message);
        await loadDockerContainers(t);
      } catch (err) { C().toast(err.message); }
      finally { b.disabled = false; }
    };
    const loadDockerLogs = async () => {
      if (!dockerLogsCtx) return;
      const lines = Number($('#ws-dlogs-lines').value || 200);
      $('#ws-dlogs-pre').textContent = '加载日志中…';
      try {
        const r = await C().api(`/api/servers/${dockerLogsCtx.serverId}/docker/${encodeURIComponent(dockerLogsCtx.container)}/logs?lines=${lines}`);
        $('#ws-dlogs-pre').textContent = r.output || '（无输出）';
      } catch (err) { $('#ws-dlogs-pre').textContent = err.message; }
    };
    $('#ws-dlogs-lines').onchange = loadDockerLogs;
    $('#ws-dlogs-refresh').onclick = loadDockerLogs;
    $('#ws-dlogs-copy').onclick = () => C().copyText($('#ws-dlogs-pre').textContent, '已复制容器日志');

    // Bottom Command Assist & Broadcast Bar
    $('#ws-cmd-target-btn').onclick = e => {
      e.stopPropagation();
      updateBroadcastPopover();
      $('#ws-cmd-targets-pop').classList.toggle('hidden');
    };
    $('#ws-cmd-targets-pop').onchange = e => {
      const radio = e.target.closest('input[name="ws_bmode"]');
      if (radio) { broadcastTargets = null; updateBroadcastPopover(); return; }
      const chk = e.target.closest('[data-bcast-key]');
      if (!chk) return;
      if (!broadcastTargets) broadcastTargets = new Set();
      if (chk.checked) broadcastTargets.add(chk.dataset.bcastKey); else broadcastTargets.delete(chk.dataset.bcastKey);
      if (broadcastTargets.size === 0) broadcastTargets = null;
      updateBroadcastPopover();
    };
    $('#ws-cmd-multiline-btn').onclick = () => {
      const isMulti = $('#ws-cmd-textarea').classList.contains('hidden');
      $('#ws-cmd-input').classList.toggle('hidden', isMulti);
      $('#ws-cmd-textarea').classList.toggle('hidden', !isMulti);
      $('#ws-cmd-multiline-btn').classList.toggle('active', isMulti);
      if (isMulti) {
        $('#ws-cmd-textarea').value = $('#ws-cmd-input').value;
        $('#ws-cmd-textarea').focus();
      } else {
        $('#ws-cmd-input').value = $('#ws-cmd-textarea').value.replace(/\r?\n/g, ' ');
        $('#ws-cmd-input').focus();
      }
    };
    $('#ws-cmd-input').onfocus = () => renderSnippetSuggestions($('#ws-cmd-input').value);
    $('#ws-cmd-input').oninput = e => renderSnippetSuggestions(e.target.value);
    $('#ws-cmd-input').addEventListener('keydown', e => {
      const box = $('#ws-snippet-suggest');
      const items = $$('#ws-snippet-suggest .ws-suggest-item');
      if (!box.classList.contains('hidden') && items.length && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
        e.preventDefault();
        suggestIdx = e.key === 'ArrowDown' ? (suggestIdx + 1) % items.length : (suggestIdx - 1 + items.length) % items.length;
        items.forEach((el, i) => el.classList.toggle('active', i === suggestIdx));
        return;
      }
      if (e.key === 'Escape') { box.classList.add('hidden'); return; }
      if (e.key === 'Enter' && suggestIdx >= 0 && lastSuggestItems[suggestIdx]) {
        e.preventDefault();
        $('#ws-cmd-input').value = lastSuggestItems[suggestIdx].cmd;
        box.classList.add('hidden');
        suggestIdx = -1;
      }
    });
    $('#ws-cmd-textarea').addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
        e.preventDefault();
        sendComposerCommand($('#ws-cmd-textarea').value);
      }
    });
    $('#ws-snippet-suggest').onclick = e => {
      const itemEl = e.target.closest('[data-sug-idx]');
      if (!itemEl) return;
      const item = lastSuggestItems[Number(itemEl.dataset.sugIdx)];
      if (!item) return;
      if ($('#ws-cmd-textarea').classList.contains('hidden')) {
        $('#ws-cmd-input').value = item.cmd;
        $('#ws-cmd-input').focus();
      } else {
        $('#ws-cmd-textarea').value = item.cmd;
        $('#ws-cmd-textarea').focus();
      }
      $('#ws-snippet-suggest').classList.add('hidden');
    };
    $('#ws-cmd-bar').onsubmit = e => {
      e.preventDefault();
      const val = $('#ws-cmd-textarea').classList.contains('hidden') ? $('#ws-cmd-input').value : $('#ws-cmd-textarea').value;
      sendComposerCommand(val);
    };

    // Resizable Splitters (Main Vertical, Pane Inner, Side Horizontal)
    bindSplitter('#ws-v-splitter', 'x', dx => {
      const stage = $('#ws-split-body');
      const side = $('#ws-side-col');
      if (!stage || !side) return;
      const totalW = stage.clientWidth;
      if (totalW < 300) return;
      const startW = side.clientWidth;
      return totalDx => {
        const pct = Math.min(70, Math.max(22, ((startW - totalDx) / totalW) * 100));
        layout.sideRatio = Math.round(pct);
        side.style.width = `${layout.sideRatio}%`;
        side.style.flexBasis = `${layout.sideRatio}%`;
        refitActiveTab();
      };
    }, () => saveLayout());

    bindSplitter('#ws-h-splitter', 'y', dy => {
      const col = $('#ws-side-files');
      const ed = $('#ws-editor-panel');
      if (!col || !ed) return;
      const totalH = col.clientHeight;
      const startH = ed.clientHeight;
      return totalDy => {
        const pct = Math.min(78, Math.max(20, ((startH - totalDy) / totalH) * 100));
        layout.editorRatio = Math.round(pct);
        ed.style.height = `${layout.editorRatio}%`;
      };
    }, () => saveLayout());

    bindSplitter('#ws-pane-splitter', 'both', () => {
      const t = getActiveTab();
      const grid = $('#ws-term-grid');
      if (!t || !grid || t.splitMode === 'none') return null;
      const isHoriz = t.splitMode === 'horizontal';
      const total = isHoriz ? grid.clientHeight : grid.clientWidth;
      const startPct = t.splitRatio;
      return (dx, dy) => {
        const delta = isHoriz ? dy : dx;
        t.splitRatio = Math.min(80, Math.max(20, Math.round(startPct + (delta / total) * 100)));
        applySplitRatio(t);
        refitActiveTab();
      };
    }, () => saveTabsState());

    document.addEventListener('pointerdown', e => {
      if (!e.target.closest('.row-action-menu, .ws-new-menu, #ws-new-btn, #ws-empty-pick-btn, .ws-popover, #ws-cmd-target-btn, .ws-snippet-suggest, #ws-cmd-input')) {
        hideAllMenus();
      }
    });

    window.addEventListener('beforeunload', e => {
      if (tabs.some(t => t.editorTabs.some(x => x.dirty))) {
        e.preventDefault();
        e.returnValue = '';
      }
    });
  }

  function bindSplitter(selector, axis, onStart, onDone) {
    const el = $(selector);
    if (!el) return;
    el.addEventListener('pointerdown', e => {
      e.preventDefault();
      const startX = e.clientX, startY = e.clientY;
      const updater = onStart(startX, startY);
      if (!updater) return;
      const onMove = ev => {
        if (axis === 'x') updater(ev.clientX - startX);
        else if (axis === 'y') updater(ev.clientY - startY);
        else updater(ev.clientX - startX, ev.clientY - startY);
      };
      const onUp = () => {
        window.removeEventListener('pointermove', onMove);
        window.removeEventListener('pointerup', onUp);
        onDone?.();
      };
      window.addEventListener('pointermove', onMove);
      window.addEventListener('pointerup', onUp);
    });
  }

  function renderEmptyHosts() {
    const host = $('#ws-empty-hosts');
    if (!host) return;
    const srvs = C().getServers();
    host.innerHTML = srvs.slice(0, 8).map(s => `
      <button type="button" class="ws-empty-host-btn" data-quick-srv="${s.id}">
        <strong>${C().escapeHtml(s.name)}</strong>
        <small>${C().escapeHtml(s.username)}@${C().escapeHtml(s.host)}:${s.port}</small>
      </button>`).join('');
  }

  // --- Public API Exposed to app.js ---
  let eventsBound = false;

  window.SPWorkspace = {
    isNavCollapsed: () => !!layout.navCollapsed,
    isDarkMode: () => !!layout.dark,

    async bootstrap() {
      if (!eventsBound) {
        bindEvents();
        startMonitorLoop();
        eventsBound = true;
      }
      renderEmptyHosts();
      await refreshSuspendedSessions(true);

      if (tabs.length === 0) {
        let saved = null;
        try { saved = JSON.parse(localStorage.getItem(STATE_KEY) || 'null'); } catch {}
        if (saved?.tabs?.length) {
          const srvMap = new Map(C().getServers().map(s => [s.id, s]));
          const liveIds = new Set(suspendedSessions.map(x => x.sessionId));
          for (const st of saved.tabs) {
            const srv = srvMap.get(st.serverId);
            if (!srv) continue;
            const created = createTab(srv, {
              initialCwd: st.cwd,
              title: st.title,
              sessionIdA: st.sessionIdA && liveIds.has(st.sessionIdA) ? st.sessionIdA : null,
              sessionIdB: st.sessionIdB && liveIds.has(st.sessionIdB) ? st.sessionIdB : null,
              splitMode: st.splitMode && st.splitMode !== 'none' ? st.splitMode : 'none',
              activate: false
            });
            created.syncCwd = st.syncCwd !== false;
            if (st.sideTab) created.sideTab = st.sideTab;
            if (st.splitRatio) created.splitRatio = st.splitRatio;
          }
          if (tabs.length) {
            const matchActive = tabs.find(t => t.id === saved.activeTabId) || tabs[0];
            activateTab(matchActive.id);
          }
        }
      }
      applyThemeAndNav();
      updateCounts();
    },

    onEnter() {
      renderEmptyHosts();
      applyThemeAndNav();
      syncSideVisibility(getActiveTab());
      refitActiveTab();
      refreshSuspendedSessions(true);
    },

    openServer(server, { mode = 'terminal', path = null } = {}) {
      if (!server) return;
      C().navigateTo('workspace');
      const existing = tabs.find(t => t.serverId === server.id);
      if (existing) {
        activateTab(existing.id);
        if (mode === 'sftp') {
          if (layout.preset === 'term' || layout.preset === 'dual-term') applyLayoutPreset('term-sftp');
          switchSideTab(existing, 'files');
          if (path) loadSftpDir(existing, path);
        } else {
          getActivePane(existing)?.term?.focus();
        }
        return;
      }
      createTab(server, { initialCwd: path, mode, activate: true });
    },

    resetAll() {
      for (const t of [...tabs]) {
        for (const slot of ['a', 'b']) {
          const p = t.panes[slot];
          if (p.ws) { try { p.ws.onclose = null; p.ws.close(); } catch {} p.ws = null; }
          p.resizeObserver?.disconnect();
          p.term?.dispose();
          p.box.remove();
        }
      }
      cmInstance?.destroy?.();
      cmInstance = null;
      tabs = [];
      activeTabId = null;
      suspendedSessions = [];
      if (monTimer) { clearInterval(monTimer); monTimer = null; }
      updateCounts();
    }
  };
})();
