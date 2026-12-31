(function () {
  'use strict';

  const C = () => window.SPCore;
  const $ = s => document.querySelector(s);
  const $$ = s => [...document.querySelectorAll(s)];

  const PREFS_KEY = 'sp_ws_prefs_v1';
  const LAYOUT_KEY = 'sp_ws_layout_v2';
  const STATE_KEY = 'sp_ws_state_v2';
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
    leftWidth: 268, filesRatio: 44, showLeft: true, showFiles: true,
    leftTab: 'status', dark: false, navCollapsed: true
  });
  let cmdHistory = loadArray(HISTORY_KEY);

  let tabs = [];
  let activeTabId = null;
  const compactWorkspace = matchMedia('(max-width: 820px)');
  let mobileStatusOpen = false;
  const isStatusVisible = () => compactWorkspace.matches ? mobileStatusOpen : layout.showLeft;
  let broadcastTargets = null; // null => active tab terminal; Set<tabId>
  let vkeyMods = { ctrl: false, alt: false };
  let searchState = { caseSensitive: false, regex: false };
  let ctxTarget = { tabId: null, sftpEntry: null };
  let cmInstance = null;
  let workspaceBoot = null;
  let workspaceGeneration = 0;
  let terminalAssetsReady = false;
  let terminalAssetsLoading = false;
  let suppressCmChange = false;
  let monTimer = null;
  let dockerLogsCtx = null;
  let suggestIdx = -1;
  let lastSuggestItems = [];
  let suspendedSessions = [];
  const textEncoder = new TextEncoder();

  const MAX_ESC_CARRY = 16384;
  const ANSI_SPLIT_RX = /(\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[\]PX^_][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()*+\-./#%][ -~]|\x1b[@-~])/g;
  const OSC7_RX = /^\x1b\]7;file:\/\/[^/]*(\/[^\x07\x1b]*)/;
  const HIGHLIGHT_RX = /(\b(?:ERROR|FATAL|CRITICAL|PANIC|FAILED|Exception|Traceback)\b|\b(?:WARN|WARNING|DEPRECATED|TIMEOUT|RETRY)\b|\b(?:SUCCESS|SUCCEEDED|PASSED|ONLINE|READY)\b|\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b|(?:\/var\/log\/[A-Za-z0-9_.\-/]+|\b[A-Za-z0-9_.@-]+\.service\b))/g;

  const savePrefs = () => { try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch {} };
  const saveLayout = () => { try { localStorage.setItem(LAYOUT_KEY, JSON.stringify(layout)); } catch {} };
  const saveHistory = () => { try { localStorage.setItem(HISTORY_KEY, JSON.stringify(cmdHistory.slice(0, MAX_HISTORY))); } catch {} };

  function saveTabsState() {
    try {
      localStorage.setItem(STATE_KEY, JSON.stringify({
        activeTabId,
        tabs: tabs.map(t => ({
          id: t.id, serverId: t.serverId, title: t.title, cwd: t.cwd,
          syncCwd: t.syncCwd, sftpPath: t.sftpPath, sessionId: t.term.sessionId || null
        }))
      }));
    } catch {}
  }

  function updateCounts() {
    const navCnt = $('#nav-ws-count');
    if (navCnt) navCnt.textContent = tabs.length;
    const susCnt = $('#ws-suspended-count');
    if (susCnt) susCnt.textContent = suspendedSessions.length;
  }

  const getActiveTab = () => tabs.find(t => t.id === activeTabId) || null;
  const shellQuote = s => `'${String(s ?? '').replace(/'/g, "'\\''")}'`;
  const uid = () => Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
  const isWinTab = tab => {
    const srv = tab && C().getServers().find(s => s.id === tab.serverId);
    return !!(srv && (srv.transport === 'agent' || srv.osType === 'windows'));
  };
  const normalizePath = (p, isWin = false) => {
    if (isWin) {
      const raw = String(p ?? '').trim();
      if (!raw || raw === '/' || raw === '\\') return '';
      const clean = raw.replace(/\//g, '\\').replace(/\\{2,}/g, '\\');
      return clean.length > 3 && clean.endsWith('\\') ? clean.slice(0, -1) : clean;
    }
    if (!p) return '/';
    const cleaned = p.replace(/\/{2,}/g, '/');
    return cleaned.length > 1 && cleaned.endsWith('/') ? cleaned.slice(0, -1) : cleaned;
  };
  const parentPath = (p, isWin = false) => {
    if (isWin) {
      const n = normalizePath(p, true);
      if (!n) return '';
      if (/^[A-Za-z]:\\?$/.test(n)) return '';
      const ix = n.lastIndexOf('\\');
      if (ix <= 2) return n.slice(0, 2) + '\\';
      return n.slice(0, ix);
    }
    const n = normalizePath(p, false);
    if (n === '/') return '/';
    const ix = n.lastIndexOf('/');
    return ix <= 0 ? '/' : n.slice(0, ix);
  };
  const joinPath = (base, name, isWin = false) => {
    if (isWin) return !base ? name : (base.endsWith('\\') ? base + name : base + '\\' + name);
    return base === '/' ? '/' + name : base.replace(/\/+$/, '') + '/' + name;
  };

  function permsToOctal(p) {
    if (/^\d{3,4}$/.test(p || '')) return p.padStart(4, '0');
    const s = (p || '').replace(/^[-dl]/, '');
    if (s.length !== 9) return '0644';
    const bits = [256, 128, 64, 32, 16, 8, 4, 2, 1];
    let sum = 0;
    for (let i = 0; i < 9; i++) if (s[i] !== '-') sum |= bits[i];
    return sum.toString(8).padStart(4, '0');
  }

  function barCls(pct) {
    if (pct == null) return '';
    return pct >= 85 ? 'danger' : (pct >= 70 ? 'warn' : '');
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
        done(fields.map((_, i) => host.querySelector(`[data-prompt-idx="${i}"]`)?.value ?? ''));
      };
      dlg.showModal();
      setTimeout(() => host.querySelector('input, textarea')?.focus(), 20);
    });
  }

  // --- Theme & Panel Layout Sync ---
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
    $('#ws-collapse-nav-btn')?.classList.toggle('active', !!layout.navCollapsed);
    if (cmInstance) cmInstance.setDark(!!layout.dark);

    const effectiveTheme = (layout.dark && prefs.theme === 'light') ? 'slate' : prefs.theme;
    const tObj = TERM_THEMES[effectiveTheme] || TERM_THEMES.slate;
    for (const t of tabs) {
      const p = t.term;
      if (p.term) {
        p.term.options.theme = tObj;
        p.term.options.fontSize = prefs.fontSize;
        p.term.options.lineHeight = prefs.lineHeight;
        p.term.options.scrollback = prefs.scrollback;
        p.term.options.rightClickSelectsWord = prefs.rightClick === 'menu';
      }
    }
    if (page) page.style.setProperty('--ws-term-bg', tObj.background);
    refitActiveTab();
  }

  function applyPanelLayout() {
    const wb = $('#ws-workbench');
    const leftCol = $('#ws-left-col');
    const filesSec = $('#ws-files-section');
    if (wb) {
      wb.classList.toggle('hide-left', !layout.showLeft);
      wb.classList.toggle('ws-mobile-status-open', compactWorkspace.matches && mobileStatusOpen);
      wb.classList.toggle('hide-files', !layout.showFiles);
    }
    if (leftCol) leftCol.style.width = `${layout.leftWidth}px`;
    if (filesSec) filesSec.style.height = `${layout.filesRatio}%`;

    const statusButton = $('#ws-toggle-left-btn');
    statusButton?.classList.toggle('active', isStatusVisible());
    statusButton?.setAttribute('aria-expanded', String(isStatusVisible()));
    $('#ws-toggle-files-btn')?.classList.toggle('active', !!layout.showFiles);
    $$('#ws-left-tabs button').forEach(b => b.classList.toggle('active', b.dataset.left === layout.leftTab));
    $('#ws-left-status')?.classList.toggle('hidden', layout.leftTab !== 'status');
    $('#ws-left-docker')?.classList.toggle('hidden', layout.leftTab !== 'docker');
    refitActiveTab();
  }

  // --- Safe UTF-8 + ANSI + OSC 7 + TrueColor Highlighter ---
  function findIncompleteEscapeStart(text) {
    let i = text.indexOf('\x1b');
    while (i >= 0) {
      const next = text[i + 1];
      if (next === undefined) return i;

      if (next === '[') {
        let p = i + 2;
        while (p < text.length && text.charCodeAt(p) >= 0x30 && text.charCodeAt(p) <= 0x3f) p++;
        while (p < text.length && text.charCodeAt(p) >= 0x20 && text.charCodeAt(p) <= 0x2f) p++;
        if (p >= text.length) return i;
        const c = text.charCodeAt(p);
        if (c < 0x40 || c > 0x7e) {
          i = text.indexOf('\x1b', i + 2);
          continue;
        }
        i = text.indexOf('\x1b', p + 1);
        continue;
      }

      if (next === ']' || next === 'P' || next === 'X' || next === '^' || next === '_') {
        let p = i + 2;
        let end = -1;
        while (p < text.length) {
          const ch = text[p];
          if (ch === '\x07') { end = p + 1; break; }
          if (ch === '\x1b') {
            if (p + 1 >= text.length) return i;
            if (text[p + 1] === '\\') { end = p + 2; break; }
            break;
          }
          p++;
        }
        if (p >= text.length && end < 0) return i;
        i = end >= 0 ? text.indexOf('\x1b', end) : p;
        continue;
      }

      if ('()*+-./#%'.includes(next)) {
        if (i + 2 >= text.length) return i;
        i = text.indexOf('\x1b', i + 3);
        continue;
      }

      i = text.indexOf('\x1b', i + 2);
    }
    return -1;
  }

  function updateSgrFg(p, seq) {
    if (seq === '\x1bc' || seq === '\x1b[!p') { p.sgrFg = false; return; }
    if (!seq.startsWith('\x1b[') || !seq.endsWith('m')) return;
    const body = seq.slice(2, -1);
    if (!body) { p.sgrFg = false; return; }
    const params = body.split(';').map(x => (x === '' ? 0 : parseInt(x, 10)));
    for (let i = 0; i < params.length; i++) {
      const v = params[i];
      if (v === 0 || v === 39) p.sgrFg = false;
      else if ((v >= 30 && v <= 37) || (v >= 90 && v <= 97)) p.sgrFg = true;
      else if (v === 38) {
        p.sgrFg = true;
        if (params[i + 1] === 5) i += 2;
        else if (params[i + 1] === 2) i += 4;
      }
    }
  }

  function colorPlainSegment(text) {
    if (!text || text.length < 4 || /\r(?!\n)|\x08/.test(text)) return text;
    return text.replace(HIGHLIGHT_RX, m => {
      if (/^(?:ERROR|FATAL|CRITICAL|PANIC|FAILED|Exception|Traceback)$/.test(m)) return `\x1b[38;2;248;113;113m${m}\x1b[39m`;
      if (/^(?:WARN|WARNING|DEPRECATED|TIMEOUT|RETRY)$/.test(m)) return `\x1b[38;2;251;191;36m${m}\x1b[39m`;
      if (/^(?:SUCCESS|SUCCEEDED|PASSED|ONLINE|READY)$/.test(m)) return `\x1b[38;2;52;211;153m${m}\x1b[39m`;
      if (/^\d/.test(m)) return `\x1b[38;2;56;189;248m${m}\x1b[39m`;
      return `\x1b[38;2;167;139;250m${m}\x1b[39m`;
    });
  }

  function processTerminalText(tab, rawText) {
    const p = tab.term;
    if (!rawText) return '';
    let input = (p.escCarry || '') + rawText;
    p.escCarry = '';
    const cut = findIncompleteEscapeStart(input);
    let rawOverflow = '';
    if (cut >= 0) {
      const tail = input.slice(cut);
      input = input.slice(0, cut);
      if (tail.length > MAX_ESC_CARRY) rawOverflow = tail;
      else p.escCarry = tail;
    }
    if (!input && !rawOverflow) return '';

    const parts = input ? input.split(ANSI_SPLIT_RX) : [];
    let out = '';
    const allowHighlight = prefs.highlight && !p.inReplay;

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (!part) continue;
      if (part[0] === '\x1b') {
        const oscMatch = OSC7_RX.exec(part);
        if (oscMatch) handleOsc7Path(tab, oscMatch[1]);
        if (part.includes('\x1b[?1049h') || part.includes('\x1b[?1047h') || part.includes('\x1b[?47h')) p.altScreen = true;
        else if (part.includes('\x1b[?1049l') || part.includes('\x1b[?1047l') || part.includes('\x1b[?47l')) p.altScreen = false;
        updateSgrFg(p, part);
        out += part;
      } else {
        const inAlt = p.altScreen || p.term?.buffer?.active?.type === 'alternate';
        out += (allowHighlight && !inAlt && !p.sgrFg) ? colorPlainSegment(part) : part;
      }
    }
    return out + rawOverflow;
  }

  function handleOsc7Path(tab, rawPath) {
    let decoded = rawPath;
    try { decoded = decodeURIComponent(rawPath); } catch {}
    if (!decoded || !decoded.startsWith('/')) return;
    const norm = normalizePath(decoded);
    tab.cwd = norm;
    if (tab.id === activeTabId) renderStatusBar(tab);
    if (tab.id === activeTabId && tab.syncCwd && layout.showFiles && tab.sftpPath !== norm) {
      clearTimeout(tab.cwdSyncTimer);
      tab.cwdSyncTimer = setTimeout(() => {
        if (tab.id === activeTabId && tab.syncCwd && tab.sftpPath !== norm) {
          loadSftpDir(tab, norm, { silent: true });
        }
      }, 280);
    }
  }

  // --- Terminal Lifecycle, Zero-Width Guard, Focus & Safe Copy/Paste ---
  function createTermState(tab) {
    const box = document.createElement('div');
    box.className = 'ws-xterm-instance hidden';
    box.style.cssText = 'width:100%;height:100%;';
    $('#ws-xterm-host')?.appendChild(box);

    const p = {
      box,
      term: null,
      fitAddon: null,
      searchAddon: null,
      opened: false,
      pendingWrites: [],
      decoder: new TextDecoder('utf-8', { fatal: false }),
      ws: null,
      sessionId: null,
      connectWanted: false,
      inReplay: false,
      altScreen: false,
      sgrFg: false,
      lastSentCols: 0,
      lastSentRows: 0,
      hadOutput: false,
      escCarry: '',
      status: 'idle',
      statusText: '未连接',
      autoCopyTimer: null,
      resizeObserver: null
    };

    const ro = new ResizeObserver(() => {
      if (tab.id !== activeTabId) return;
      checkAndFitTab(tab);
    });
    ro.observe(box);
    p.resizeObserver = ro;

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
        sendRaw(p, shellQuote(remotePath) + ' ');
        p.term?.focus();
      }
    });

    return p;
  }

  function checkAndFitTab(tab) {
    if (!tab) return;
    const p = tab.term;
    if (!p || p.box.classList.contains('hidden')) return;
    const w = p.box.clientWidth;
    const h = p.box.clientHeight;
    const zeroEl = $('#ws-zero-overlay');

    if (w < 60 || h < 40) {
      if (!p.opened && zeroEl && tab.id === activeTabId) zeroEl.classList.remove('hidden');
      return;
    }

    zeroEl?.classList.add('hidden');
    if (!p.opened) {
      if (!terminalAssetsReady) {
        if (!terminalAssetsLoading) {
          terminalAssetsLoading = true;
          window.SPAssets.terminal().then(() => {
            terminalAssetsReady = true;
            refitActiveTab();
          }, () => {
            const active = getActiveTab();
            if (active && active.term.connectWanted) {
              setTabStatus(active, 'error', '终端组件加载失败，请重试');
              showTermOverlay(active.term.statusText);
            }
          }).finally(() => { terminalAssetsLoading = false; });
        }
        return;
      }
      const effectiveTheme = (layout.dark && prefs.theme === 'light') ? 'slate' : prefs.theme;
      const term = new window.Terminal({
        allowProposedApi: true,
        cursorBlink: true,
        cursorStyle: 'block',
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
        ? new window.WebLinksAddon.WebLinksAddon((e, uri) => { if (uri) window.open(uri, '_blank', 'noopener,noreferrer'); })
        : null;

      if (fitAddon) term.loadAddon(fitAddon);
      if (searchAddon) term.loadAddon(searchAddon);
      if (unicodeAddon) {
        term.loadAddon(unicodeAddon);
        try { term.unicode.activeVersion = '11'; } catch {}
      }
      if (webLinksAddon) term.loadAddon(webLinksAddon);

      term.open(p.box);
      p.term = term;
      p.fitAddon = fitAddon;
      p.searchAddon = searchAddon;
      p.opened = true;

      if (searchAddon?.onDidChangeResults) {
        searchAddon.onDidChangeResults(e => {
          if (tab.id !== activeTabId) return;
          const cntEl = $('#ws-search-count');
          if (cntEl) cntEl.textContent = e && e.resultCount > 0 ? `${e.resultIndex + 1}/${e.resultCount}` : '0 匹配';
        });
      }

      term.onData(data => {
        sendRaw(p, applyVKeyMods(data));
      });

      term.onResize(({ cols, rows }) => {
        sendTabResize(p, cols, rows);
      });

      term.onSelectionChange(() => {
        if (!prefs.autoCopy || !term.hasSelection()) return;
        clearTimeout(p.autoCopyTimer);
        p.autoCopyTimer = setTimeout(() => {
          const sel = term.getSelection();
          if (sel) C().copyText(sel, '已自动复制');
        }, 120);
      });

      term.attachCustomKeyEventHandler(ev => {
        const k = (ev.key || '').toLowerCase();
        const isCtrl = ev.ctrlKey && !ev.altKey && !ev.metaKey;
        const isCmd = ev.metaKey && !ev.ctrlKey && !ev.altKey;

        if (ev.type === 'keydown' && (isCtrl || isCmd) && k === 'f') {
          ev.preventDefault();
          openTermSearch();
          return false;
        }
        if ((isCtrl && ev.shiftKey && k === 'c') || (isCmd && !ev.shiftKey && k === 'c') || (isCtrl && !ev.shiftKey && k === 'c' && term.hasSelection())) {
          if (ev.type === 'keydown') {
            ev.preventDefault();
            copyTermSelection(p);
          }
          return false;
        }
        if ((isCtrl || isCmd) && ev.shiftKey && k === 'v') {
          if (window.isSecureContext && navigator.clipboard?.readText) {
            if (ev.type === 'keydown') {
              ev.preventDefault();
              pasteClipboardToTerm(p);
            }
            return false;
          }
          return false;
        }
        if ((isCtrl || isCmd) && !ev.shiftKey && k === 'v') {
          // Returning false lets browser fire native paste event into xterm even on non-HTTPS LAN IPs
          return false;
        }
        return true;
      });

      term.element?.addEventListener('contextmenu', e => {
        e.preventDefault();
        if (prefs.rightClick === 'putty') {
          const sel = term.getSelection();
          if (sel) { C().copyText(sel, '已复制选中内容'); term.clearSelection(); term.focus(); }
          else pasteClipboardToTerm(p);
        } else {
          ctxTarget.tabId = tab.id;
          showContextMenu('#ws-term-ctx', e.clientX, e.clientY);
        }
      });

      try { fitAddon?.fit(); } catch {}
      if (p.pendingWrites.length) {
        for (const chunk of p.pendingWrites.splice(0)) term.write(chunk);
      }
      if (p.connectWanted && !p.ws && !p.openingWs) openTabWebSocket(tab);
      if (tab.id === activeTabId) term.focus();
      return;
    }

    try {
      p.fitAddon?.fit();
      if (p.term) sendTabResize(p, p.term.cols, p.term.rows);
    } catch {}
  }

  function sendTabResize(p, cols, rows, force = false) {
    if (!p || p.ws?.readyState !== WebSocket.OPEN || !cols || !rows) return;
    if (!force && p.lastSentCols === cols && p.lastSentRows === rows) return;
    p.lastSentCols = cols;
    p.lastSentRows = rows;
    p.ws.send(JSON.stringify({ type: 'resize', cols, rows }));
  }

  function writeToTabTerm(tab, text) {
    if (!text) return;
    const p = tab.term;
    p.hadOutput = true;
    if (p.opened && p.term) {
      p.term.write(text);
    } else {
      p.pendingWrites.push(text);
      if (p.pendingWrites.length > 400) p.pendingWrites.shift();
    }
  }

  function sendRaw(p, str) {
    if (!p || !str || p.ws?.readyState !== WebSocket.OPEN) return;
    p.ws.send(textEncoder.encode(str));
  }

  async function copyTermSelection(p) {
    if (!p?.term || !p.term.hasSelection()) {
      C().toast('请先在终端内划选文本');
      p?.term?.focus();
      return;
    }
    const sel = p.term.getSelection();
    await C().copyText(sel, '已复制选中内容');
    p.term.focus();
  }

  function pasteTextToTerm(p, txt) {
    if (!p || !txt || p.ws?.readyState !== WebSocket.OPEN) return C().toast('终端尚未连接');
    if (p.term?.paste) p.term.paste(txt);
    else sendRaw(p, txt);
    p.term?.focus();
  }

  function openPasteBox() {
    hideAllMenus();
    const box = $('#ws-term-paste-box');
    const ta = $('#ws-term-paste-input');
    if (!box || !ta) return;
    box.classList.remove('hidden');
    ta.value = '';
    ta.focus();
  }

  function closePasteBox() {
    const box = $('#ws-term-paste-box');
    if (box && !box.classList.contains('hidden')) {
      box.classList.add('hidden');
      $('#ws-term-paste-input').value = '';
      getActiveTab()?.term?.term?.focus();
    }
  }

  async function pasteClipboardToTerm(p) {
    if (!p || p.ws?.readyState !== WebSocket.OPEN) return C().toast('终端尚未连接');
    if (navigator.clipboard?.readText && window.isSecureContext) {
      try {
        const txt = await navigator.clipboard.readText();
        if (txt) { pasteTextToTerm(p, txt); return; }
        C().toast('剪贴板为空');
        p.term?.focus();
        return;
      } catch {}
    }
    openPasteBox();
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

  function openTabWebSocket(tab, resumeId = null) {
    const p = tab.term;
    if (p.openingWs) return;
    p.connectWanted = true;
    if (resumeId !== null) p.sessionId = resumeId;
    if (!p.opened) {
      p.openingWs = true;
      try { checkAndFitTab(tab); } finally { p.openingWs = false; }
      if (!p.opened) return;
    }

    if (p.ws) {
      try { p.ws.onclose = null; p.ws.close(); } catch {}
      p.ws = null;
    }

    const srv = C().getServers().find(s => s.id === tab.serverId);
    if (!srv) {
      setTabStatus(tab, 'error', '主机已被删除');
      return;
    }

    p.decoder = new TextDecoder('utf-8', { fatal: false });
    p.escCarry = '';
    p.altScreen = false;
    p.sgrFg = false;
    p.inReplay = false;
    p.lastSentCols = 0;
    p.lastSentRows = 0;
    const isWin = srv.transport === 'agent' || srv.osType === 'windows';
    setTabStatus(tab, 'busy', p.sessionId ? '恢复会话中…' : (isWin ? '连接 Windows ConPTY 中…' : '连接 SSH 中…'));
    if (tab.id === activeTabId) $('#ws-term-overlay')?.classList.add('hidden');

    const cols = p.term?.cols || 120;
    const rows = p.term?.rows || 32;
    p.lastSentCols = cols;
    p.lastSentRows = rows;
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const q = new URLSearchParams({ cols: String(cols), rows: String(rows) });
    if (p.sessionId) q.set('sessionId', p.sessionId);

    const ws = new WebSocket(`${proto}//${location.host}/api/servers/${srv.id}/terminal?${q}`);
    ws.binaryType = 'arraybuffer';
    p.ws = ws;

    ws.onopen = () => {
      if (p.ws !== ws) return;
      setTabStatus(tab, 'live', isWin ? `已连接 Windows ${srv.host}:${srv.port}` : `已连接 ${srv.username}@${srv.host}`);
      if (p.term) {
        try { p.fitAddon?.fit(); } catch {}
        sendTabResize(p, p.term.cols, p.term.rows);
        if (tab.id === activeTabId) p.term.focus();
      }
    };

    ws.onmessage = ev => {
      if (p.ws !== ws) return;
      if (typeof ev.data === 'string') {
        try {
          const msg = JSON.parse(ev.data);
          if (msg.type === 'session') {
            if (msg.sessionId) p.sessionId = msg.sessionId;
            if (msg.resumed) {
              p.inReplay = true;
              p.escCarry = '';
              p.altScreen = false;
              p.sgrFg = false;
              p.term?.reset();
            } else if (p.hadOutput) {
              writeToTabTerm(tab, '\r\n\x1b[2m─── 原后台会话已结束，已建立新 Shell ───\x1b[0m\r\n');
            }
            saveTabsState();
            refreshSuspendedSessions(true);
          } else if (msg.type === 'replay_end') {
            p.inReplay = false;
            C().toast(`已从后台恢复会话 (${p.sessionId.slice(0, 8)})`);
          }
        } catch {}
        return;
      }
      const chunk = new Uint8Array(ev.data);
      const rawText = p.decoder.decode(chunk, { stream: true });
      writeToTabTerm(tab, processTerminalText(tab, rawText));
    };

    ws.onclose = ev => {
      if (p.ws !== ws) return;
      p.ws = null;
      const tail = p.decoder.decode();
      if (tail) writeToTabTerm(tab, processTerminalText(tab, tail));

      const reason = ev.reason || '';
      if (reason === 'Session closed' || reason === 'Connect failed') {
        p.sessionId = null;
        setTabStatus(tab, reason === 'Connect failed' ? 'error' : 'closed', reason === 'Connect failed' ? '连接失败' : '会话已关闭');
        if (tab.id === activeTabId) showTermOverlay(reason === 'Connect failed' ? 'SSH 连接失败或认证拒绝' : '远端终端会话已结束');
        saveTabsState();
      } else if (reason === 'Reattached elsewhere') {
        setTabStatus(tab, 'detached', '已被其他窗口接管');
        if (tab.id === activeTabId) showTermOverlay('此会话已在其他标签或浏览器窗口接管');
      } else {
        setTabStatus(tab, 'error', '连接已断开（后台保持运行）');
        if (tab.id === activeTabId) showTermOverlay('网络连接已断开，后端仍挂起保持会话，可点击重连恢复');
        refreshSuspendedSessions(true);
      }
      renderTabBar();
    };
  }

  function showTermOverlay(msg) {
    const mEl = $('#ws-overlay-msg');
    if (mEl) mEl.textContent = msg;
    $('#ws-term-overlay')?.classList.remove('hidden');
  }

  function setTabStatus(tab, status, text) {
    tab.term.status = status;
    tab.term.statusText = text;
    if (tab.id === activeTabId) renderStatusBar(tab);
    renderTabBar();
  }

  function closeTabConnection(p, suspend = false) {
    if (!p) return;
    if (p.ws && p.ws.readyState === WebSocket.OPEN) {
      try {
        p.ws.onclose = null;
        p.ws.send(JSON.stringify({ type: suspend ? 'suspend' : 'close' }));
        p.ws.close(1000, suspend ? 'Suspended' : 'Closed');
      } catch {}
    } else if (!suspend && p.sessionId) {
      C().api(`/api/terminal-sessions/${p.sessionId}`, { method: 'DELETE' }).catch(() => {});
    }
    p.ws = null;
  }

  // --- Tabs Management ---
  function createTab(server, { initialCwd = null, mode = 'terminal', sessionId = null, title = null, activate = true } = {}) {
    const isWin = server.transport === 'agent' || server.osType === 'windows';
    const startPath = initialCwd ?? ((server.allowedRemotePaths || '').split('\n').filter(Boolean)[0] || (isWin ? '' : '/'));
    const tab = {
      id: uid(),
      serverId: server.id,
      title: title || server.name,
      cwd: startPath,
      syncCwd: true,
      sftpPath: startPath,
      sftpEntries: [],
      sftpFilter: '',
      sftpSelected: new Set(),
      sftpLoaded: false,
      sftpLoadingPath: null,
      filesTab: 'list', // 'list' | editor remote path
      editorTabs: [],
      term: null,
      monHistory: { cpu: [], rx: [], tx: [] },
      lastSnap: C().getSnapshots().get(server.id) || null,
      monBusy: false,
      dockerData: null,
      serviceData: null,
      cwdSyncTimer: null
    };
    tab.term = createTermState(tab);
    tab.term.sessionId = sessionId || null;
    tabs.push(tab);

    if (mode === 'sftp' && !layout.showFiles) {
      layout.showFiles = true;
      saveLayout();
    }

    if (activate) activateTab(tab.id);
    tab.term.connectWanted = true;
    if (activate) openTabWebSocket(tab, tab.term.sessionId);
    updateCounts();
    saveTabsState();
    return tab;
  }

  function activateTab(tabId) {
    activeTabId = tabId;
    const tab = getActiveTab();
    $('#ws-empty')?.classList.toggle('hidden', !!tab);
    $('#ws-workbench')?.classList.toggle('hidden', !tab);

    for (const t of tabs) t.term.box.classList.toggle('hidden', t !== tab);
    closePasteBox();
    renderTabBar();
    updateBroadcastPopover();

    if (!tab) {
      updateCounts();
      saveTabsState();
      return;
    }

    applyPanelLayout();
    renderStatusBar(tab);
    $('#ws-sync-cwd-btn')?.classList.toggle('active', !!tab.syncCwd);
    $('#ws-hl-btn')?.classList.toggle('active', !!prefs.highlight);
    $('#ws-sftp-filter').value = tab.sftpFilter || '';

    const st = tab.term.status;
    if (st === 'error' || st === 'closed' || st === 'detached') showTermOverlay(tab.term.statusText);
    else $('#ws-term-overlay')?.classList.add('hidden');

    renderMonitor(tab);
    renderLeftHistory();
    refreshMonitorOnce(tab, false);

    if (layout.showFiles) {
      if (!tab.sftpLoaded) loadSftpDir(tab, tab.sftpPath);
      else renderSftpTable(tab);
    }
    switchFilesAreaTab(tab, tab.filesTab);

    requestAnimationFrame(() => {
      checkAndFitTab(tab);
      tab.term.term?.focus();
    });
    saveTabsState();
  }

  function refitActiveTab() {
    const t = getActiveTab();
    if (t) requestAnimationFrame(() => checkAndFitTab(t));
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
    closeTabConnection(tab.term, suspend);
    tab.term.resizeObserver?.disconnect();
    tab.term.term?.dispose();
    tab.term.box.remove();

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
      const st = t.term.status;
      const dotCls = st === 'live' ? 'live' : (st === 'busy' ? 'busy' : (st === 'error' ? 'err' : ''));
      return `<div class="ws-tab${t.id === activeTabId ? ' active' : ''}" data-ws-tab="${t.id}" role="tab" aria-selected="${t.id === activeTabId}">
        <span class="ws-tab-dot ${dotCls}"></span>
        <span class="ws-tab-title" title="${C().escapeHtml(t.title)}">${C().escapeHtml(t.title)}</span>
        <button type="button" class="ws-tab-close" data-ws-tab-close="${t.id}" title="关闭标签">×</button>
      </div>`;
    }).join('');
  }

  function renderStatusBar(tab) {
    const p = tab.term;
    const dot = $('#ws-conn-dot');
    const txt = $('#ws-conn-text');
    const cwdEl = $('#ws-cwd-badge');
    if (dot) dot.className = 'ws-dot ' + (p.status === 'live' ? 'live' : (p.status === 'busy' ? 'busy' : (p.status === 'error' ? 'err' : '')));
    if (txt) txt.textContent = p.statusText;
    if (cwdEl) {
      cwdEl.textContent = tab.cwd || '';
      cwdEl.classList.toggle('hidden', !tab.cwd);
    }
  }

  // --- Terminal Search & Troubleshoot Context ---
  function openTermSearch() {
    $('#ws-term-search')?.classList.remove('hidden');
    const inp = $('#ws-search-input');
    inp?.focus();
    inp?.select();
    runTermSearch(true);
  }

  function runTermSearch(forward = true) {
    const tab = getActiveTab();
    const sa = tab?.term?.searchAddon;
    const val = $('#ws-search-input')?.value || '';
    if (!sa || !val) {
      if ($('#ws-search-count')) $('#ws-search-count').textContent = '';
      sa?.clearDecorations();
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
    const found = forward ? sa.findNext(val, opts) : sa.findPrevious(val, opts);
    if (!found && $('#ws-search-count')) $('#ws-search-count').textContent = '0 匹配';
  }

  function copyTroubleshootContext(tab) {
    const srv = C().getServers().find(s => s.id === tab.serverId);
    const buf = tab.term.term?.buffer?.active;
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
      `- 当前目录：\`${tab.cwd || '~'}\``,
      `- 连接状态：${tab.term.statusText}`,
      ``,
      '```text',
      tailLines.join('\n') || '(当前缓冲区为空)',
      '```'
    ].join('\n');
    C().copyText(md, '已复制主机/目录与最近 40 行排错上下文');
  }

  // --- Left Resource Monitor, Docker & Command History ---
  function renderSparklineSvg(svgEl, seriesA, colorA, maxVal, seriesB = null, colorB = null) {
    if (!svgEl) return;
    const w = 240, h = 42;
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
    let html = `<line x1="0" y1="21" x2="240" y2="21" stroke="rgba(148,163,184,0.22)" stroke-dasharray="3,3"/>`;
    if (ptsA) html += `<polyline fill="none" stroke="${colorA}" stroke-width="2" stroke-linejoin="round" points="${ptsA}"/>`;
    if (seriesB) {
      const ptsB = buildPath(seriesB, ceiling);
      if (ptsB) html += `<polyline fill="none" stroke="${colorB}" stroke-width="2" stroke-linejoin="round" points="${ptsB}"/>`;
    }
    svgEl.innerHTML = html;
  }

  function renderMonitor(tab) {
    const srv = C().getServers().find(s => s.id === tab.serverId);
    const snap = tab.lastSnap;
    $('#ws-mon-hostname').textContent = snap?.hostname || srv?.name || tab.title;
    $('#ws-mon-updated').textContent = snap ? (snap.online ? new Date().toLocaleTimeString() : '离线') : '采集中';
    $('#ws-mon-hostmeta').textContent = snap?.online
      ? [snap.osName || 'Linux', snap.cpuCores ? `${snap.cpuCores} vCPU` : '', snap.uptime ? `运行 ${snap.uptime}` : ''].filter(Boolean).join(' · ')
      : (snap && !snap.online ? `离线: ${snap.error || '连接失败'}` : (srv ? `${srv.username}@${srv.host}:${srv.port}` : '—'));

    const cpuPct = snap?.cpuPercent;
    const memPct = snap?.memPercent;
    const swapPct = snap?.swapPercent;
    const diskPct = snap?.diskPercent;

    $('#ws-kpi-cpu').textContent = cpuPct != null ? `${cpuPct.toFixed(1)}%` : '—';
    $('#ws-bar-cpu').style.width = `${Math.min(100, cpuPct || 0)}%`;
    $('#ws-bar-cpu').className = barCls(cpuPct);
    $('#ws-kpi-load').textContent = `Load: ${snap?.loadAverage || '—'}`;

    $('#ws-kpi-mem').textContent = memPct != null ? `${memPct.toFixed(0)}%` : '—';
    $('#ws-bar-mem').style.width = `${Math.min(100, memPct || 0)}%`;
    $('#ws-bar-mem').className = barCls(memPct);
    $('#ws-kpi-mem-sub').textContent = snap?.memTotalMb ? `${snap.memUsedMb}/${snap.memTotalMb} MB` : '—';

    $('#ws-kpi-swap').textContent = snap?.swapTotalMb > 0 && swapPct != null ? `${swapPct.toFixed(0)}%` : (snap?.online ? '未开启' : '—');
    $('#ws-bar-swap').style.width = `${Math.min(100, swapPct || 0)}%`;
    $('#ws-bar-swap').className = barCls(swapPct);
    $('#ws-kpi-swap-sub').textContent = snap?.swapTotalMb > 0 ? `${snap.swapUsedMb}/${snap.swapTotalMb} MB` : 'Swap 不可用';

    $('#ws-kpi-disk').textContent = diskPct != null ? `${diskPct.toFixed(0)}%` : '—';
    $('#ws-bar-disk').style.width = `${Math.min(100, diskPct || 0)}%`;
    $('#ws-bar-disk').className = barCls(diskPct);
    $('#ws-kpi-disk-sub').textContent = snap?.diskTotalGb != null ? `${snap.diskUsedGb}/${snap.diskTotalGb} GB` : '—';

    $('#ws-kpi-rx').textContent = snap?.netRxBytesPerSec != null ? `↓ ${C().fmtRate(snap.netRxBytesPerSec)}` : '↓ —';
    $('#ws-kpi-tx').textContent = snap?.netTxBytesPerSec != null ? `↑ ${C().fmtRate(snap.netTxBytesPerSec)}` : '↑ —';
    $('#ws-kpi-ports').textContent = `${snap?.listeningPortsCount ?? 0} 监听端口`;

    $('#ws-mon-cpu-val').textContent = cpuPct != null ? `${cpuPct.toFixed(1)}%` : '—';
    $('#ws-mon-net-val').textContent = snap?.netRxBytesPerSec != null ? `${C().fmtRate(snap.netRxBytesPerSec)} / ${C().fmtRate(snap.netTxBytesPerSec)}` : '—';

    renderSparklineSvg($('#ws-spark-cpu'), tab.monHistory.cpu, '#3b82f6', 100);
    const netMax = Math.max(1024, ...tab.monHistory.rx, ...tab.monHistory.tx);
    renderSparklineSvg($('#ws-spark-net'), tab.monHistory.rx, '#10b981', netMax, tab.monHistory.tx, '#3b82f6');

    const svcEl = $('#ws-services-summary');
    const sv = tab.serviceData;
    if (svcEl) {
      svcEl.textContent = sv?.available
        ? (sv.failedCount > 0 ? `⚠ systemd 异常服务: ${sv.failedCount} (${sv.units.map(u => u.unit).slice(0, 3).join(', ')})` : '✓ systemd 全部服务正常')
        : '';
    }
    renderDockerPanel(tab);
  }

  function renderDockerPanel(tab) {
    const badge = $('#ws-docker-badge');
    const d = tab.dockerData;
    if (badge) badge.textContent = d?.available ? `${d.running}/${d.total}` : '';
    const listEl = $('#ws-docker-list');
    if (!listEl) return;
    if (!d) {
      listEl.innerHTML = '<div style="color:var(--ws-muted);font-size:12px">点击刷新或等待采样加载容器</div>';
      return;
    }
    if (!d.available) {
      listEl.innerHTML = `<div style="color:var(--ws-muted);font-size:12px">${C().escapeHtml(d.message || '远端未安装 Docker')}</div>`;
      return;
    }
    if (!d.containers?.length) {
      listEl.innerHTML = '<div style="color:var(--ws-muted);font-size:12px">暂无容器</div>';
      return;
    }
    listEl.innerHTML = d.containers.map(c => {
      const running = (c.state || '').toLowerCase() === 'running';
      return `<div class="ws-docker-item" data-cname="${C().escapeHtml(c.name)}">
        <div class="ws-docker-top">
          <strong style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${C().escapeHtml(c.name)}</strong>
          <span class="badge ${running ? 'ok' : ''}">${C().escapeHtml(c.state)}</span>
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

  function renderLeftHistory() {
    const listEl = $('#ws-left-hist-list');
    if (!listEl) return;
    const q = ($('#ws-left-hist-search')?.value || '').trim().toLowerCase();
    const snips = C().getSnippets().map(s => ({ title: s.name, cmd: s.command }));
    const hist = cmdHistory.map(c => ({ title: c, cmd: c }));
    const merged = [...hist, ...snips.filter(s => !cmdHistory.includes(s.cmd))];
    const items = (q ? merged.filter(x => x.title.toLowerCase().includes(q) || x.cmd.toLowerCase().includes(q)) : merged).slice(0, 24);
    listEl.innerHTML = items.length ? items.map((it, idx) => `
      <button type="button" class="ws-hist-item" data-lhist-idx="${idx}" title="点击填入命令栏，双击立即执行">
        <strong>${C().escapeHtml(it.title)}</strong>
        <code>${C().escapeHtml(it.cmd)}</code>
      </button>`).join('') : '<div style="font-size:11.5px;color:var(--ws-muted);padding:8px 2px">暂无历史或匹配片段</div>';
    listEl._items = items;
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
        if (snap.netRxBytesPerSec != null) tab.monHistory.rx.push(snap.netRxBytesPerSec);
        if (snap.netTxBytesPerSec != null) tab.monHistory.tx.push(snap.netTxBytesPerSec);
        for (const k of ['cpu', 'rx', 'tx']) if (tab.monHistory[k].length > MAX_SPARK_POINTS) tab.monHistory[k].shift();
      }
      if (!liteOnly) {
        const tasks = [
          C().api(`/api/servers/${tab.serverId}/services?failedOnly=true`).then(s => { tab.serviceData = s; }).catch(() => {})
        ];
        if (!isWinTab(tab)) tasks.push(loadDockerContainers(tab));
        await Promise.all(tasks);
      }
      if (tab.id === activeTabId) renderMonitor(tab);
    } catch {}
    finally { tab.monBusy = false; }
  }

  async function loadDockerContainers(tab) {
    const includeStopped = $('#ws-docker-all')?.checked ?? true;
    try {
      tab.dockerData = await C().api(`/api/servers/${tab.serverId}/docker?includeStopped=${includeStopped}`);
      if (tab.id === activeTabId) renderDockerPanel(tab);
    } catch (err) { C().toast(err.message); }
  }

  function startMonitorLoop() {
    if (monTimer) return;
    monTimer = setInterval(() => {
      if (document.hidden || $('#view-workspace')?.classList.contains('hidden')) return;
      if (!isStatusVisible() || !$('#ws-left-col').getClientRects().length || !$('#ws-mon-live-btn')?.classList.contains('active')) return;
      const tab = getActiveTab();
      if (tab) refreshMonitorOnce(tab, true);
    }, 3000);
  }

  // --- Bottom SFTP File Manager & Tabbed CodeMirror 6 Editor ---
  function switchFilesAreaTab(tab, targetTab) {
    tab.filesTab = targetTab;
    const isList = targetTab === 'list' || !tab.editorTabs.some(e => e.path === targetTab);
    if (isList) tab.filesTab = 'list';

    $('#ws-ftab-list')?.classList.toggle('active', isList);
    $('#ws-files-list-tools')?.classList.toggle('hidden', !isList);
    $('#ws-cm-tools')?.classList.toggle('hidden', isList);
    $('#ws-files-list-pane')?.classList.toggle('hidden', !isList);
    $('#ws-files-editor-pane')?.classList.toggle('hidden', isList);
    renderEditorTabs(tab);
    if (!isList) syncEditorHostToTab(tab);
  }

  function formatShortTime(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return iso;
    const p = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}/${p(d.getMonth() + 1)}/${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }

  async function loadSftpDir(tab, path, { silent = false } = {}) {
    const isWin = isWinTab(tab);
    const targetPath = normalizePath(path ?? tab.sftpPath ?? (isWin ? '' : '/'), isWin);
    if (tab.sftpLoadingPath === targetPath) return;
    const request = (tab.sftpRequest ?? 0) + 1;
    tab.sftpRequest = request;
    tab.sftpLoadingPath = targetPath;
    try {
      const res = await C().api(`/api/servers/${tab.serverId}/sftp/list`, {
        method: 'POST', body: { remotePath: targetPath }
      });
      if (tab.sftpRequest !== request || !tabs.includes(tab)) return;
      tab.sftpPath = res.path ?? targetPath;
      tab.sftpEntries = res.entries || [];
      tab.sftpSelected.clear();
      tab.sftpLoaded = true;
      if (tab.id === activeTabId) renderSftpTable(tab);
      saveTabsState();
    } catch (err) {
      if (!silent && tab.sftpRequest === request && tabs.includes(tab)) C().toast(err.message);
    } finally {
      if (tab.sftpRequest === request) tab.sftpLoadingPath = null;
    }
  }

  function renderSftpCrumbs(tab) {
    const el = $('#ws-sftp-crumbs');
    if (!el) return;
    if (isWinTab(tab)) {
      let html = `<button type="button" data-crumb="">此电脑</button>`;
      if (tab.sftpPath) {
        const parts = tab.sftpPath.replace(/\//g, '\\').split('\\').filter(Boolean);
        let acc = '';
        for (let i = 0; i < parts.length; i++) {
          acc = i === 0 ? parts[0] + '\\' : (acc.endsWith('\\') ? acc + parts[i] : acc + '\\' + parts[i]);
          html += `<span>›</span><button type="button" data-crumb="${C().escapeHtml(acc)}">${C().escapeHtml(parts[i])}</button>`;
        }
      }
      el.innerHTML = html;
      return;
    }
    const parts = tab.sftpPath.split('/').filter(Boolean);
    let html = `<button type="button" data-crumb="/">/</button>`;
    let acc = '';
    for (const part of parts) {
      acc += '/' + part;
      html += `<span>›</span><button type="button" data-crumb="${C().escapeHtml(acc)}">${C().escapeHtml(part)}</button>`;
    }
    el.innerHTML = html;
  }

  function renderSftpTable(tab) {
    if ($('#ws-sftp-path')) $('#ws-sftp-path').value = tab.sftpPath;
    renderSftpCrumbs(tab);
    const filterQ = (tab.sftpFilter || '').trim().toLowerCase();
    const visible = tab.sftpEntries.map((entry, idx) => ({ entry, idx }))
      .filter(({ entry }) => !filterQ || entry.name.toLowerCase().includes(filterQ));

    const selCount = tab.sftpSelected.size;
    $('#ws-sftp-sel-cnt').textContent = selCount;
    $('#ws-sftp-batch-bar')?.classList.toggle('hidden', selCount === 0);
    $('#ws-sftp-check-all').checked = visible.length > 0 && visible.every(({ entry }) => tab.sftpSelected.has(entry.fullPath));

    $('#ws-sftp-rows').innerHTML = visible.length ? visible.map(({ entry, idx }) => {
      const checked = tab.sftpSelected.has(entry.fullPath) ? ' checked' : '';
      const icon = entry.isDirectory
        ? `<span class="ws-sftp-icon-dir">${C().lineIcon('folder')}</span>`
        : `<span class="ws-sftp-icon-file">${C().lineIcon('file')}</span>`;
      const acts = entry.isDirectory
        ? `<button type="button" class="ws-mini-btn" data-sftp-open="${idx}">打开</button>`
        : `<button type="button" class="ws-mini-btn" data-sftp-open="${idx}">编辑</button><button type="button" class="ws-mini-btn" data-sftp-dl="${idx}">下载</button>`;
      return `<tr data-sftp-idx="${idx}" draggable="true">
        <td style="text-align:center"><input type="checkbox" data-sftp-chk="${idx}"${checked}></td>
        <td><div class="ws-sftp-name" data-sftp-open="${idx}">${icon}<span>${C().escapeHtml(entry.name)}</span></div></td>
        <td style="text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap">${entry.isDirectory ? '—' : C().fmtBytes(entry.size)}</td>
        <td class="mono" style="font-size:11.5px;white-space:nowrap">${C().escapeHtml(entry.permissions || '—')}</td>
        <td style="font-size:11.5px;color:var(--ws-muted);white-space:nowrap;font-variant-numeric:tabular-nums">${C().escapeHtml(formatShortTime(entry.modifiedAt))}</td>
        <td style="text-align:right"><div class="ws-sftp-row-acts">${acts}<button type="button" class="ws-mini-btn" data-sftp-more="${idx}">···</button></div></td>
      </tr>`;
    }).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--ws-muted);padding:22px">目录为空或无匹配条目</td></tr>';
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
      } catch (err) { C().toast(`上传 ${f.name} 失败: ${err.message}`); }
    }
    await loadSftpDir(tab, tab.sftpPath);
  }

  async function sftpOpenFileInEditor(tab, entry) {
    if (!layout.showFiles) { layout.showFiles = true; saveLayout(); applyPanelLayout(); }
    const existing = tab.editorTabs.find(e => e.path === entry.fullPath);
    if (existing) {
      switchFilesAreaTab(tab, existing.path);
      return;
    }
    if (entry.size > 1024 * 1024) return C().toast('文件大于 1 MiB，请直接下载查看');
    try {
      const [res] = await Promise.all([
        C().api(`/api/servers/${tab.serverId}/read-file`, {
          method: 'POST', body: { remotePath: entry.fullPath, offset: 0, length: 524288 }
        }),
        window.SPAssets.editor()
      ]);
      if (!tabs.includes(tab) || tab.editorTabs.some(e => e.path === entry.fullPath)) return;
      if (res.isBinary) return C().toast('检测到二进制文件，请直接下载查看');
      if (tab.editorTabs.length >= MAX_EDITOR_TABS) {
        const idx = tab.editorTabs.findIndex(e => !e.dirty);
        if (idx >= 0) tab.editorTabs.splice(idx, 1);
        else return C().toast(`最多同时打开 ${MAX_EDITOR_TABS} 个编辑器标签，请先保存或关闭部分文件`);
      }
      tab.editorTabs.push({
        path: entry.fullPath, name: entry.name,
        content: res.content || '', originalContent: res.content || '',
        sha256: res.sha256 || null, dirty: false, wrap: false, partial: res.nextOffset != null
      });
      if (tab === getActiveTab()) switchFilesAreaTab(tab, entry.fullPath);
      else tab.filesTab = entry.fullPath;
    } catch (err) { C().toast(err.message); }
  }

  function renderEditorTabs(tab) {
    $('#ws-cm-tabs').innerHTML = tab.editorTabs.map((e, idx) => {
      const act = tab.filesTab === e.path ? ' active' : '';
      const d = e.dirty ? ' dirty' : '';
      return `<button type="button" class="ws-cm-tab${act}${d}" data-cm-idx="${idx}" title="${C().escapeHtml(e.path)}">${C().escapeHtml(e.name)}</button>`;
    }).join('');
  }

  function syncEditorHostToTab(tab) {
    const f = tab.editorTabs.find(e => e.path === tab.filesTab);
    if (!f) return;
    const host = $('#ws-cm-host');
    if (!cmInstance && host && window.CodeMirrorLite) {
      cmInstance = window.CodeMirrorLite.createEditor(host, {
        value: f.content, filename: f.name, dark: !!layout.dark,
        onChange: val => {
          if (suppressCmChange) return;
          const t = getActiveTab();
          const cur = t?.editorTabs.find(x => x.path === t.filesTab);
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
    const f = tab?.editorTabs.find(e => e.path === tab.filesTab);
    if (!tab || !f) return;
    if (f.partial) return C().toast('大文件仅预览前 512KB，拒绝覆盖保存以免截断文件');
    const saveBtn = $('#ws-cm-save');
    if (saveBtn) saveBtn.disabled = true;
    try {
      if (!f.originalContent) {
        await C().api(`/api/servers/${tab.serverId}/write-file`, { method: 'POST', body: { remotePath: f.path, content: f.content, append: false } });
      } else {
        await C().api(`/api/servers/${tab.serverId}/patch-file`, {
          method: 'POST', body: { remotePath: f.path, oldText: f.originalContent, newText: f.content, replaceAll: false, expectedSha256: f.sha256 }
        });
      }
      const reRead = await C().api(`/api/servers/${tab.serverId}/read-file`, { method: 'POST', body: { remotePath: f.path, offset: 0, length: 524288 } });
      f.originalContent = f.content;
      f.sha256 = reRead.sha256 || null;
      f.dirty = false;
      renderEditorTabs(tab);
      updateEditorStatus(f);
      loadSftpDir(tab, tab.sftpPath, { silent: true });
      C().toast(`已保存 ${f.name}`);
    } catch (err) { C().toast(err.message); }
    finally { if (saveBtn) saveBtn.disabled = false; }
  }

  // --- Bottom Command Assist & Multi-Tab Broadcast ---
  function getCommandTargets() {
    if (!broadcastTargets || broadcastTargets.size === 0) {
      const tab = getActiveTab();
      return tab ? [tab] : [];
    }
    return tabs.filter(t => broadcastTargets.has(t.id) && t.term.ws?.readyState === WebSocket.OPEN);
  }

  function updateBroadcastPopover() {
    const btn = $('#ws-cmd-target-btn');
    const pop = $('#ws-cmd-targets-pop');
    if (!btn || !pop) return;
    const count = broadcastTargets ? [...broadcastTargets].filter(id => tabs.some(t => t.id === id)).length : 0;
    btn.textContent = count > 0 ? `广播 (${count})` : '当前终端';
    btn.classList.toggle('active', count > 0);
    let html = `<label><input type="radio" name="ws_bmode" value="current" ${count === 0 ? 'checked' : ''}> 仅发送至当前标签终端</label><div class="menu-sep"></div>`;
    for (const t of tabs) {
      html += `<label><input type="checkbox" data-bcast-id="${t.id}"${broadcastTargets?.has(t.id) ? ' checked' : ''}> ${C().escapeHtml(t.title)}</label>`;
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
    const filtered = (q ? combined.filter(i => i.title.toLowerCase().includes(q) || i.cmd.toLowerCase().includes(q)) : combined).slice(0, 10);

    lastSuggestItems = filtered;
    suggestIdx = -1;
    if (!filtered.length) { box.classList.add('hidden'); return; }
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
      title: '填写命令模板变量', desc: '此命令片段包含动态参数，请填写：',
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
    if (!rawText) return;
    const text = await applyTemplateVariables(rawText);
    if (text === null) return;

    const targets = getCommandTargets().filter(t => t.term.ws?.readyState === WebSocket.OPEN);
    if (!targets.length) return C().toast('没有处于连接状态的终端目标');

    try {
      const check = await C().api('/api/command-guard/check', { method: 'POST', body: { command: text } });
      if (check?.blocked) return C().toast(`安全策略已拦截 [${check.rule}]: ${check.reason}`);
      if (check?.requiresConfirmation) {
        const ok = await C().confirmDangerousCommand({
          rule: check.rule, summary: check.summary, impact: check.impact, message: check.reason, command: text, targetLabel: targets.map(t => t.title).join(', ')
        });
        if (!ok) return C().toast('已取消发送');
      }
    } catch (err) { return C().toast(err.message); }

    const addEnter = $('#ws-cmd-exec')?.checked ?? true;
    const payload = addEnter && !text.endsWith('\n') && !text.endsWith('\r') ? text + '\r' : text;
    for (const t of targets) sendRaw(t.term, payload);
    cmdHistory = [text, ...cmdHistory.filter(c => c !== text)].slice(0, MAX_HISTORY);
    saveHistory();
    renderLeftHistory();
    if ($('#ws-cmd-input')) $('#ws-cmd-input').value = '';
    if ($('#ws-cmd-textarea')) $('#ws-cmd-textarea').value = '';
    $('#ws-snippet-suggest')?.classList.add('hidden');
    getActiveTab()?.term?.term?.focus();
    if (targets.length > 1) C().toast(`已广播到 ${targets.length} 个终端`);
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
    const generation = workspaceGeneration;
    try {
      const sessions = await C().api('/api/terminal-sessions');
      if (generation !== workspaceGeneration) return;
      suspendedSessions = sessions || [];
      updateCounts();
      if ($('#ws-suspended-dialog')?.open) renderSuspendedDialog();
    } catch (err) { if (!quiet) C().toast(err.message); }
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

  // --- Wire Events ---
  function bindEvents() {
    // Keep terminal focused on any click inside terminal stage unless interacting with overlay/pastebox
    $('#ws-term-stage').addEventListener('mousedown', e => {
      if (e.target.closest('button, input, textarea, .ws-term-overlay, .ws-term-paste-box')) return;
      requestAnimationFrame(() => getActiveTab()?.term?.term?.focus());
    });

    // Tabs Bar
    $('#ws-tab-bar').addEventListener('click', e => {
      const cls = e.target.closest('[data-ws-tab-close]');
      if (cls) { e.stopPropagation(); closeTab(cls.dataset.wsTabClose); return; }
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
          if (tab.term.sessionId) C().api(`/api/terminal-sessions/${tab.term.sessionId}`, { method: 'PUT', body: { title: tab.title } }).catch(() => {});
          renderTabBar();
          saveTabsState();
        }
      } else if (act === 'duplicate') {
        const srv = C().getServers().find(s => s.id === tab.serverId);
        if (srv) createTab(srv, { initialCwd: tab.cwd });
      } else if (act === 'suspend') await closeTab(tid, { suspend: true });
      else if (act === 'troubleshoot') copyTroubleshootContext(tab);
      else if (act === 'reconnect') openTabWebSocket(tab, tab.term.sessionId);
      else if (act === 'close') await closeTab(tid);
      else if (act === 'close-others') { for (const t of tabs.filter(x => x.id !== tid)) await closeTab(t.id); }
      else if (act === 'close-left') { for (const t of tabs.slice(0, idx)) await closeTab(t.id); }
      else if (act === 'close-right') { for (const t of tabs.slice(idx + 1)) await closeTab(t.id); }
    };

    // New Session Menu
    const renderNewHostList = q => {
      const k = (q || '').trim().toLowerCase();
      const srvs = C().getServers().filter(s => !k || `${s.name} ${s.host} ${s.tags}`.toLowerCase().includes(k));
      $('#ws-new-list').innerHTML = srvs.length
        ? srvs.map(s => `<button type="button" class="ws-new-item" data-new-srv="${s.id}"><div><strong>${C().escapeHtml(s.name)}</strong><small>${C().escapeHtml(s.username)}@${C().escapeHtml(s.host)}:${s.port}</small></div><span class="badge blue">打开</span></button>`).join('')
        : '<div style="padding:14px;text-align:center;color:var(--ws-muted);font-size:12px">未匹配到服务器</div>';
    };
    const openNewMenu = anchorEl => {
      hideAllMenus();
      const menu = $('#ws-new-menu');
      const r = anchorEl.getBoundingClientRect();
      const menuWidth = Math.min(300, document.documentElement.clientWidth - 16);
      const spaceBelow = window.innerHeight - r.bottom - 14;
      const spaceAbove = r.top - 14;
      const placeAbove = spaceBelow < 230 && spaceAbove > spaceBelow;
      menu.style.left = Math.max(8, Math.min(r.left, document.documentElement.clientWidth - menuWidth - 8)) + 'px';
      menu.style.top = placeAbove ? 'auto' : r.bottom + 6 + 'px';
      menu.style.bottom = placeAbove ? window.innerHeight - r.top + 6 + 'px' : 'auto';
      menu.style.maxHeight = Math.min(380, Math.max(58, placeAbove ? spaceAbove : spaceBelow)) + 'px';
      $('#ws-new-search').value = '';
      renderNewHostList('');
      menu.classList.remove('hidden');
      $('#ws-new-search').focus();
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

    // Topbar Panel & Theme Controls
    $('#ws-toggle-left-btn').onclick = () => {
      if (compactWorkspace.matches) mobileStatusOpen = !mobileStatusOpen;
      else { layout.showLeft = !layout.showLeft; saveLayout(); }
      applyPanelLayout();
      if (isStatusVisible()) refreshMonitorOnce(getActiveTab());
    };
    compactWorkspace.addEventListener('change', () => {
      mobileStatusOpen = false;
      applyPanelLayout();
    });
    $('#ws-toggle-files-btn').onclick = () => {
      layout.showFiles = !layout.showFiles;
      saveLayout();
      applyPanelLayout();
      const t = getActiveTab();
      if (layout.showFiles && t && !t.sftpLoaded) loadSftpDir(t, t.sftpPath);
    };
    $('#ws-dark-btn').onclick = () => { layout.dark = !layout.dark; saveLayout(); applyThemeAndNav(); };
    $('#ws-collapse-nav-btn').onclick = () => { layout.navCollapsed = !layout.navCollapsed; saveLayout(); applyThemeAndNav(); };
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
          for (const t of tabs) if (t.term.sessionId === sid) { t.term.sessionId = null; t.term.connectWanted = false; }
          saveTabsState();
          await refreshSuspendedSessions();
          C().toast('已彻底销毁后台会话');
        } catch (err) { C().toast(err.message); }
      } else if (b.dataset.sact === 'attach') {
        const srv = C().getServers().find(s => s.id === rec.serverId);
        if (!srv) return C().toast('对应服务器记录已不存在');
        $('#ws-suspended-dialog').close();
        const existingTab = tabs.find(t => t.term.sessionId === sid);
        if (existingTab) { activateTab(existingTab.id); openTabWebSocket(existingTab, sid); }
        else createTab(srv, { sessionId: sid, title: rec.title || srv.name });
      }
    };

    // Terminal Actions & Inline Paste Box
    $('#ws-term-copy-btn').onclick = () => { const t = getActiveTab(); if (t) copyTermSelection(t.term); };
    $('#ws-term-paste-btn').onclick = () => { const t = getActiveTab(); if (t) pasteClipboardToTerm(t.term); };
    $('#ws-term-paste-close').onclick = closePasteBox;
    $('#ws-term-paste-cancel').onclick = closePasteBox;
    $('#ws-term-paste-send').onclick = () => {
      const t = getActiveTab();
      const txt = $('#ws-term-paste-input').value;
      closePasteBox();
      if (t && txt) pasteTextToTerm(t.term, txt);
    };
    $('#ws-term-paste-input').addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); $('#ws-term-paste-send').click(); }
      if (e.key === 'Escape') closePasteBox();
    });

    $('#ws-term-find-btn').onclick = openTermSearch;
    $('#ws-hl-btn').onclick = () => {
      prefs.highlight = !prefs.highlight;
      savePrefs();
      $('#ws-hl-btn')?.classList.toggle('active', !!prefs.highlight);
      C().toast(prefs.highlight ? '已开启关键字高亮' : '已暂停关键字高亮');
      getActiveTab()?.term?.term?.focus();
    };
    $('#ws-suspend-btn').onclick = () => { const t = getActiveTab(); if (t) closeTab(t.id, { suspend: true }); };
    $('#ws-export-log-btn').onclick = () => {
      const t = getActiveTab();
      if (!t?.term?.sessionId) return C().toast('当前终端尚未建立持久化会话');
      window.open(`/api/terminal-sessions/${t.term.sessionId}/log`, '_blank');
      t.term.term?.focus();
    };
    $('#ws-direct-btn').onclick = () => {
      const t = getActiveTab();
      const srv = t && C().getServers().find(s => s.id === t.serverId);
      if (srv) C().openDirectDialog(srv);
    };
    $('#ws-clear-btn').onclick = () => { const t = getActiveTab(); t?.term?.term?.clear(); t?.term?.term?.focus(); };
    $('#ws-reconnect-btn').onclick = () => { const t = getActiveTab(); if (t) openTabWebSocket(t, t.term.sessionId); };
    $('#ws-overlay-reconnect').onclick = () => { const t = getActiveTab(); if (t) openTabWebSocket(t, t.term.sessionId); };

    // Terminal Search Bar
    $('#ws-search-input').oninput = () => runTermSearch(true);
    $('#ws-search-input').addEventListener('keydown', e => {
      if (e.key === 'Enter') { e.preventDefault(); runTermSearch(!e.shiftKey); }
      if (e.key === 'Escape') { $('#ws-term-search').classList.add('hidden'); getActiveTab()?.term?.searchAddon?.clearDecorations(); getActiveTab()?.term?.term?.focus(); }
    });
    $('#ws-search-next').onclick = () => runTermSearch(true);
    $('#ws-search-prev').onclick = () => runTermSearch(false);
    $('#ws-search-case').onclick = e => { searchState.caseSensitive = !searchState.caseSensitive; e.target.classList.toggle('active', searchState.caseSensitive); runTermSearch(true); };
    $('#ws-search-regex').onclick = e => { searchState.regex = !searchState.regex; e.target.classList.toggle('active', searchState.regex); runTermSearch(true); };
    $('#ws-search-close').onclick = () => { $('#ws-term-search').classList.add('hidden'); getActiveTab()?.term?.searchAddon?.clearDecorations(); getActiveTab()?.term?.term?.focus(); };

    // Terminal Context Menu
    $('#ws-term-ctx').onclick = e => {
      const b = e.target.closest('[data-ws-term-act]');
      if (!b) return;
      const act = b.dataset.wsTermAct;
      const tab = tabs.find(t => t.id === ctxTarget.tabId) || getActiveTab();
      hideAllMenus();
      if (!tab) return;
      const p = tab.term;
      if (act === 'copy') copyTermSelection(p);
      else if (act === 'paste') pasteClipboardToTerm(p);
      else if (act === 'select-all') { p.term?.selectAll(); p.term?.focus(); }
      else if (act === 'sigint') { sendRaw(p, '\x03'); p.term?.focus(); }
      else if (act === 'troubleshoot') copyTroubleshootContext(tab);
      else if (act === 'find') openTermSearch();
      else if (act === 'export' && p.sessionId) window.open(`/api/terminal-sessions/${p.sessionId}/log`, '_blank');
      else if (act === 'clear') { p.term?.clear(); p.term?.focus(); }
    };

    // Terminal Preferences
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
    const VKEY_SEQ = { esc: '\x1b', tab: '\t', up: '\x1b[A', down: '\x1b[B', right: '\x1b[C', left: '\x1b[D', home: '\x1b[H', end: '\x1b[F' };
    $('#ws-mobile-keys').onclick = e => {
      const p = getActiveTab()?.term;
      if (!p) return;
      const mod = e.target.closest('[data-vmod]');
      if (mod) { vkeyMods[mod.dataset.vmod] = !vkeyMods[mod.dataset.vmod]; mod.classList.toggle('active', vkeyMods[mod.dataset.vmod]); p.term?.focus(); return; }
      const kb = e.target.closest('[data-vkey]');
      if (kb) { if (kb.dataset.vkey === 'paste') pasteClipboardToTerm(p); else sendRaw(p, VKEY_SEQ[kb.dataset.vkey] || ''); p.term?.focus(); return; }
      const ch = e.target.closest('[data-vchar]');
      if (ch) { sendRaw(p, applyVKeyMods(ch.dataset.vchar)); p.term?.focus(); }
    };

    // Left Column (Monitor / Docker / History)
    $('#ws-left-tabs').onclick = e => {
      const b = e.target.closest('[data-left]');
      if (!b) return;
      layout.leftTab = b.dataset.left;
      saveLayout();
      applyPanelLayout();
      const t = getActiveTab();
      if (t && layout.leftTab === 'docker' && !t.dockerData) loadDockerContainers(t);
    };
    $('#ws-mon-live-btn').onclick = e => e.target.classList.toggle('active');
    $('#ws-mon-refresh-btn').onclick = () => { const t = getActiveTab(); if (t) refreshMonitorOnce(t, false); };
    $('#ws-left-hist-search').oninput = renderLeftHistory;
    $('#ws-hist-clear-btn').onclick = () => { cmdHistory = []; saveHistory(); renderLeftHistory(); C().toast('已清空命令历史'); };
    $('#ws-left-hist-list').onclick = e => {
      const itemEl = e.target.closest('[data-lhist-idx]');
      const items = $('#ws-left-hist-list')._items || [];
      const it = itemEl && items[Number(itemEl.dataset.lhistIdx)];
      if (!it) return;
      $('#ws-cmd-input').value = it.cmd;
      $('#ws-cmd-input').focus();
    };
    $('#ws-left-hist-list').ondblclick = e => {
      const itemEl = e.target.closest('[data-lhist-idx]');
      const items = $('#ws-left-hist-list')._items || [];
      const it = itemEl && items[Number(itemEl.dataset.lhistIdx)];
      if (it) sendComposerCommand(it.cmd);
    };

    // Docker Actions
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
        sendRaw(t.term, `docker exec -it ${shellQuote(container)} /bin/sh -c 'command -v bash >/dev/null 2>&1 && exec bash || (command -v ash >/dev/null 2>&1 && exec ash || exec sh)'\r`);
        t.term.term?.focus();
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

    // Bottom SFTP File Manager & Tabbed Editor
    $('#ws-ftab-list').onclick = () => { const t = getActiveTab(); if (t) switchFilesAreaTab(t, 'list'); };
    $('#ws-cm-tabs').onclick = e => {
      const btn = e.target.closest('[data-cm-idx]');
      const t = getActiveTab();
      const entry = btn && t && t.editorTabs[Number(btn.dataset.cmIdx)];
      if (entry) switchFilesAreaTab(t, entry.path);
    };
    $('#ws-sftp-filter').oninput = e => {
      const t = getActiveTab();
      if (!t) return;
      t.sftpFilter = e.target.value;
      renderSftpTable(t);
    };
    $('#ws-sftp-go').onclick = () => { const t = getActiveTab(); if (t) loadSftpDir(t, $('#ws-sftp-path').value); };
    $('#ws-sftp-path').addEventListener('keydown', e => { if (e.key === 'Enter') { const t = getActiveTab(); if (t) loadSftpDir(t, $('#ws-sftp-path').value); } });
    $('#ws-sftp-up').onclick = () => { const t = getActiveTab(); if (t) loadSftpDir(t, parentPath(t.sftpPath, isWinTab(t))); };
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
      if (t) {
        const cmd = isWinTab(t) ? `cd "${String(t.sftpPath || '').replace(/"/g, '""')}"\r` : `cd ${shellQuote(t.sftpPath)}\r`;
        sendRaw(t.term, cmd);
        t.term.term?.focus();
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
      const isWin = isWinTab(t);
      if (isWin && !t.sftpPath) return C().toast('请先进入某个盘符目录后再新建目录');
      const res = await openPrompt({ title: '新建远程目录', fields: [{ label: '目录名称', placeholder: '例如 logs' }] });
      if (!res?.[0]) return;
      const name = res[0].trim();
      const full = joinPath(t.sftpPath, name, isWin);
      try {
        await C().api(`/api/servers/${t.serverId}/sftp/mkdir`, { method: 'POST', body: { remotePath: full } });
        loadSftpDir(t, t.sftpPath);
      } catch (err) { C().toast(err.message); }
    };
    $('#ws-sftp-touch-btn').onclick = async () => {
      const t = getActiveTab();
      if (!t) return;
      const isWin = isWinTab(t);
      if (isWin && !t.sftpPath) return C().toast('请先进入某个盘符目录后再新建文件');
      const res = await openPrompt({ title: '新建空白文件', fields: [{ label: '文件名称', placeholder: '例如 .env' }] });
      if (!res?.[0]) return;
      const name = res[0].trim();
      const full = joinPath(t.sftpPath, name, isWin);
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
      const entry = tr && t && t.sftpEntries[Number(tr.dataset.sftpIdx)];
      if (entry) e.dataTransfer.setData('text/sp-remote-path', entry.fullPath);
    });
    $('#ws-sftp-check-all').onchange = e => {
      const t = getActiveTab();
      if (!t) return;
      t.sftpSelected.clear();
      const filterQ = (t.sftpFilter || '').trim().toLowerCase();
      if (e.target.checked) t.sftpEntries.filter(x => !filterQ || x.name.toLowerCase().includes(filterQ)).forEach(x => t.sftpSelected.add(x.fullPath));
      renderSftpTable(t);
    };
    $('#ws-sftp-rows').onclick = e => {
      const t = getActiveTab();
      if (!t) return;
      const chk = e.target.closest('[data-sftp-chk]');
      if (chk) {
        const entry = t.sftpEntries[Number(chk.dataset.sftpChk)];
        if (entry) { if (chk.checked) t.sftpSelected.add(entry.fullPath); else t.sftpSelected.delete(entry.fullPath); renderSftpTable(t); }
        return;
      }
      const openBtn = e.target.closest('[data-sftp-open]');
      if (openBtn) {
        const entry = t.sftpEntries[Number(openBtn.dataset.sftpOpen)];
        if (!entry) return;
        if (entry.isDirectory) loadSftpDir(t, entry.fullPath); else sftpOpenFileInEditor(t, entry);
        return;
      }
      const dlBtn = e.target.closest('[data-sftp-dl]');
      if (dlBtn) {
        const entry = t.sftpEntries[Number(dlBtn.dataset.sftpDl)];
        if (entry && !entry.isDirectory) window.open(`/api/servers/${t.serverId}/sftp/download?path=${encodeURIComponent(entry.fullPath)}`, '_blank');
        return;
      }
      const moreBtn = e.target.closest('[data-sftp-more]');
      if (moreBtn) {
        e.stopPropagation();
        const entry = t.sftpEntries[Number(moreBtn.dataset.sftpMore)];
        if (entry) {
          ctxTarget.tabId = t.id;
          ctxTarget.sftpEntry = entry;
          const r = moreBtn.getBoundingClientRect();
          showContextMenu('#ws-sftp-ctx', r.right - 160, r.bottom + 4);
        }
      }
    };
    $('#ws-sftp-rows').addEventListener('dblclick', e => {
      if (e.target.closest('button, input, [data-sftp-open]')) return;
      const tr = e.target.closest('tr[data-sftp-idx]');
      const t = getActiveTab();
      const entry = tr && t && t.sftpEntries[Number(tr.dataset.sftpIdx)];
      if (entry) { if (entry.isDirectory) loadSftpDir(t, entry.fullPath); else sftpOpenFileInEditor(t, entry); }
    });
    $('#ws-sftp-rows').addEventListener('contextmenu', e => {
      const tr = e.target.closest('tr[data-sftp-idx]');
      const t = getActiveTab();
      if (!tr || !t) return;
      e.preventDefault();
      ctxTarget.tabId = t.id;
      ctxTarget.sftpEntry = t.sftpEntries[Number(tr.dataset.sftpIdx)];
      showContextMenu('#ws-sftp-ctx', e.clientX, e.clientY);
    });

    const runArchive = async (tab, paths, format) => {
      const ext = format === 'zip' ? '.zip' : '.tar.gz';
      const base = paths.length === 1 ? (paths[0].split('/').pop() || 'archive') : 'bundle';
      const outDefault = `${tab.sftpPath === '/' ? '' : tab.sftpPath}/${base}${ext}`;
      const res = await openPrompt({ title: `打包为 ${ext}`, fields: [{ label: '输出压缩包路径', value: outDefault }] });
      if (!res?.[0]) return;
      try {
        await C().api(`/api/servers/${tab.serverId}/sftp/archive`, { method: 'POST', body: { outputPath: res[0].trim(), paths, format } });
        C().toast('打包压缩完成');
        loadSftpDir(tab, tab.sftpPath);
      } catch (err) { C().toast(err.message); }
    };
    $('#ws-batch-tar-btn').onclick = () => { const t = getActiveTab(); if (t?.sftpSelected.size) runArchive(t, [...t.sftpSelected], 'tar.gz'); };
    $('#ws-batch-zip-btn').onclick = () => { const t = getActiveTab(); if (t?.sftpSelected.size) runArchive(t, [...t.sftpSelected], 'zip'); };
    $('#ws-batch-clear-btn').onclick = () => { const t = getActiveTab(); if (t) { t.sftpSelected.clear(); renderSftpTable(t); } };
    $('#ws-batch-del-btn').onclick = async () => {
      const t = getActiveTab();
      if (!t?.sftpSelected.size) return;
      if (!confirm(`确定删除已选中的 ${t.sftpSelected.size} 个远程条目？此操作不可撤销。`)) return;
      for (const remotePath of [...t.sftpSelected]) {
        try { await C().api(`/api/servers/${t.serverId}/sftp/delete`, { method: 'POST', body: { remotePath } }); }
        catch (err) { C().toast(`${remotePath}: ${err.message}`); }
      }
      loadSftpDir(t, t.sftpPath);
    };

    $('#ws-sftp-ctx').onclick = async e => {
      const b = e.target.closest('[data-ws-sftp-act]');
      if (!b) return;
      const act = b.dataset.wsSftpAct;
      const t = tabs.find(x => x.id === ctxTarget.tabId) || getActiveTab();
      const entry = ctxTarget.sftpEntry;
      hideAllMenus();
      if (!t || !entry) return;

      if (act === 'open') {
        if (entry.isDirectory) loadSftpDir(t, entry.fullPath); else sftpOpenFileInEditor(t, entry);
      } else if (act === 'download') {
        if (entry.isDirectory) return C().toast('暂不支持直接下载目录，请先打包后再下载');
        window.open(`/api/servers/${t.serverId}/sftp/download?path=${encodeURIComponent(entry.fullPath)}`, '_blank');
      } else if (act === 'cd') {
        const isWin = isWinTab(t);
        const dir = entry.isDirectory ? entry.fullPath : parentPath(entry.fullPath, isWin);
        sendRaw(t.term, isWin ? `cd "${String(dir || '').replace(/"/g, '""')}"\r` : `cd ${shellQuote(dir)}\r`);
        t.term.term?.focus();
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

    const syncChmodCheckboxes = octStr => {
      const val = parseInt(octStr || '0', 8) || 0;
      $$('#ws-chmod-dialog [data-bit]').forEach(cb => { cb.checked = (val & Number(cb.dataset.bit)) !== 0; });
    };
    $$('#ws-chmod-dialog [data-bit]').forEach(cb => cb.onchange = () => {
      let sum = 0;
      $$('#ws-chmod-dialog [data-bit]').forEach(x => { if (x.checked) sum |= Number(x.dataset.bit); });
      $('#ws-chmod-octal').value = sum.toString(8).padStart(4, '0');
    });
    $('#ws-chmod-octal').oninput = e => { if (/^[0-7]{3,4}$/.test(e.target.value)) syncChmodCheckboxes(e.target.value); };
    $('#ws-chmod-form').onsubmit = async e => {
      e.preventDefault();
      const t = tabs.find(x => x.id === ctxTarget.tabId) || getActiveTab();
      const remotePath = $('#ws-chmod-path').textContent;
      const mode = $('#ws-chmod-octal').value.trim();
      const sub = e.submitter;
      if (sub) sub.disabled = true;
      try {
        await C().api(`/api/servers/${t.serverId}/sftp/chmod`, { method: 'POST', body: { remotePath, mode } });
        $('#ws-chmod-dialog').close();
        C().toast(`权限已更新为 ${mode}`);
        loadSftpDir(t, t.sftpPath);
      } catch (err) { C().toast(err.message); }
      finally { if (sub) sub.disabled = false; }
    };

    // CodeMirror Controls
    $('#ws-cm-save').onclick = saveActiveEditorFile;
    $('#ws-cm-find').onclick = () => cmInstance?.openSearch?.();
    $('#ws-cm-wrap').onclick = () => {
      const t = getActiveTab();
      const f = t?.editorTabs.find(x => x.path === t.filesTab);
      if (!f) return;
      f.wrap = !f.wrap;
      cmInstance?.setWrap(f.wrap);
      $('#ws-cm-wrap').classList.toggle('active', f.wrap);
    };
    $('#ws-cm-close').onclick = () => {
      const t = getActiveTab();
      const ix = t ? t.editorTabs.findIndex(x => x.path === t.filesTab) : -1;
      if (ix < 0) return;
      if (t.editorTabs[ix].dirty && !confirm(`文件「${t.editorTabs[ix].name}」有未保存修改，确定丢弃吗？`)) return;
      t.editorTabs.splice(ix, 1);
      const next = t.editorTabs[Math.min(ix, t.editorTabs.length - 1)]?.path || 'list';
      switchFilesAreaTab(t, next);
    };

    // Command Assist & Broadcast Bar
    $('#ws-cmd-target-btn').onclick = e => {
      e.stopPropagation();
      updateBroadcastPopover();
      $('#ws-cmd-targets-pop').classList.toggle('hidden');
    };
    $('#ws-cmd-targets-pop').onchange = e => {
      const radio = e.target.closest('input[name="ws_bmode"]');
      if (radio) { broadcastTargets = null; updateBroadcastPopover(); return; }
      const chk = e.target.closest('[data-bcast-id]');
      if (!chk) return;
      if (!broadcastTargets) broadcastTargets = new Set();
      if (chk.checked) broadcastTargets.add(chk.dataset.bcastId); else broadcastTargets.delete(chk.dataset.bcastId);
      if (broadcastTargets.size === 0) broadcastTargets = null;
      updateBroadcastPopover();
    };
    $('#ws-cmd-multiline-btn').onclick = () => {
      const isMulti = $('#ws-cmd-textarea').classList.contains('hidden');
      $('#ws-cmd-input').classList.toggle('hidden', isMulti);
      $('#ws-cmd-textarea').classList.toggle('hidden', !isMulti);
      $('#ws-cmd-multiline-btn').classList.toggle('active', isMulti);
      if (isMulti) { $('#ws-cmd-textarea').value = $('#ws-cmd-input').value; $('#ws-cmd-textarea').focus(); }
      else { $('#ws-cmd-input').value = $('#ws-cmd-textarea').value.replace(/\r?\n/g, ' '); $('#ws-cmd-input').focus(); }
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
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') { e.preventDefault(); sendComposerCommand($('#ws-cmd-textarea').value); }
    });
    $('#ws-snippet-suggest').onclick = e => {
      const itemEl = e.target.closest('[data-sug-idx]');
      const item = itemEl && lastSuggestItems[Number(itemEl.dataset.sugIdx)];
      if (!item) return;
      const targetInp = $('#ws-cmd-textarea').classList.contains('hidden') ? $('#ws-cmd-input') : $('#ws-cmd-textarea');
      targetInp.value = item.cmd;
      targetInp.focus();
      $('#ws-snippet-suggest').classList.add('hidden');
    };
    $('#ws-cmd-bar').onsubmit = e => {
      e.preventDefault();
      const val = $('#ws-cmd-textarea').classList.contains('hidden') ? $('#ws-cmd-input').value : $('#ws-cmd-textarea').value;
      sendComposerCommand(val);
    };

    // Splitters (Left Vertical & Center-Right Horizontal)
    bindSplitter('#ws-v-splitter', 'x', () => {
      const left = $('#ws-left-col');
      if (!left) return null;
      const startW = left.clientWidth;
      return dx => {
        layout.leftWidth = Math.min(420, Math.max(215, Math.round(startW + dx)));
        left.style.width = `${layout.leftWidth}px`;
        refitActiveTab();
      };
    }, () => saveLayout());

    bindSplitter('#ws-h-splitter', 'y', () => {
      const center = $('#ws-center-col');
      const files = $('#ws-files-section');
      if (!center || !files) return null;
      const totalH = center.clientHeight;
      const startH = files.clientHeight;
      return dy => {
        if (totalH < 300) return;
        layout.filesRatio = Math.min(72, Math.max(20, Math.round(((startH - dy) / totalH) * 100)));
        files.style.height = `${layout.filesRatio}%`;
        refitActiveTab();
      };
    }, () => saveLayout());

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
      const updater = onStart();
      if (!updater) return;
      const onMove = ev => updater(axis === 'x' ? ev.clientX - startX : ev.clientY - startY);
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
    host.innerHTML = C().getServers().slice(0, 8).map(s => `
      <button type="button" class="ws-empty-host-btn" data-quick-srv="${s.id}">
        <strong>${C().escapeHtml(s.name)}</strong>
        <small>${C().escapeHtml(s.username)}@${C().escapeHtml(s.host)}:${s.port}</small>
      </button>`).join('');
  }

  let eventsBound = false;
  window.SPWorkspace = {
    isNavCollapsed: () => !!layout.navCollapsed,
    isDarkMode: () => !!layout.dark,

    async bootstrap() {
      const generation = workspaceGeneration;
      if (!eventsBound) {
        bindEvents();
        eventsBound = true;
      }
      startMonitorLoop();
      renderEmptyHosts();
      await refreshSuspendedSessions(true);
      if (generation !== workspaceGeneration) return;

      if (tabs.length === 0) {
        let saved = null;
        try { saved = JSON.parse(localStorage.getItem(STATE_KEY) || 'null'); } catch {}
        if (saved?.tabs?.length) {
          const srvMap = new Map(C().getServers().map(s => [s.id, s]));
          const liveIds = new Set(suspendedSessions.map(x => x.sessionId));
          let restoredActiveId = null;
          for (const st of saved.tabs) {
            const srv = srvMap.get(st.serverId);
            if (!srv) continue;
            const created = createTab(srv, {
              initialCwd: st.cwd, title: st.title,
              sessionId: st.sessionId && liveIds.has(st.sessionId) ? st.sessionId : null,
              activate: false
            });
            created.syncCwd = st.syncCwd !== false;
            if (typeof st.sftpPath === 'string') created.sftpPath = st.sftpPath;
            if (st.id === saved.activeTabId) restoredActiveId = created.id;
          }
          if (tabs.length) activateTab(restoredActiveId || tabs[0].id);
        }
      }
      applyThemeAndNav();
      applyPanelLayout();
      updateCounts();
    },

    async onEnter() {
      const generation = workspaceGeneration;
      if (!workspaceBoot) {
        workspaceBoot = this.bootstrap().catch(err => {
          if (generation !== workspaceGeneration) return;
          workspaceBoot = null;
          C().toast(err.message);
        });
        await workspaceBoot;
        return;
      }
      await workspaceBoot;
      if (generation !== workspaceGeneration || $('#view-workspace').classList.contains('hidden')) return;
      renderEmptyHosts();
      applyThemeAndNav();
      applyPanelLayout();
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
          if (!layout.showFiles) { layout.showFiles = true; saveLayout(); applyPanelLayout(); }
          switchFilesAreaTab(existing, 'list');
          if (path) loadSftpDir(existing, path);
        } else {
          existing.term.term?.focus();
        }
        return;
      }
      createTab(server, { initialCwd: path, mode, activate: true });
    },

    resetAll() {
      workspaceGeneration++;
      mobileStatusOpen = false;
      for (const t of [...tabs]) {
        const p = t.term;
        if (p.ws) { try { p.ws.onclose = null; p.ws.close(); } catch {} p.ws = null; }
        p.resizeObserver?.disconnect();
        p.term?.dispose();
        p.box.remove();
      }
      cmInstance?.destroy?.();
      cmInstance = null;
      tabs = [];
      activeTabId = null;
      suspendedSessions = [];
      workspaceBoot = null;
      if (monTimer) { clearInterval(monTimer); monTimer = null; }
      updateCounts();
    }
  };
})();
