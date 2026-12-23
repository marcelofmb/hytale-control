'use strict';

(() => {
  const MAX_CONSOLE_LINES = 1000;
  const CSRF_HEADERS = { 'X-Requested-With': 'HytaleControl' };

  const state = {
    authenticated: false,
    sessionEpoch: 0,
    mockMode: false,
    activeTab: 'console',
    serverStatus: 'Stopped',
    lifecycleBusy: false,
    ws: null,
    wsReconnectTimer: null,
    wsHeartbeatTimer: null,
    wsBackoffMs: 1000,
    metricsTimer: null,
    cmdHistory: [],
    cmdHistoryIndex: -1,
    currentDir: '',
    activeFilePath: null,
    activeFileReadonly: false,
    savedContent: '',
    dirty: false,
    fetchFileSeq: 0,
    whitelistEnabled: false,
    aclTemplate: '',
    confirmCallback: null,
    lastFocusedEl: null,
  };

  const el = {
    loadingScreen: document.getElementById('loading-screen'),
    loginView: document.getElementById('login-view'),
    appView: document.getElementById('app-view'),
    loginForm: document.getElementById('login-form'),
    loginPassword: document.getElementById('login-password'),
    togglePasswordBtn: document.getElementById('toggle-password-btn'),
    loginError: document.getElementById('login-error'),
    loginSubmitBtn: document.getElementById('login-submit-btn'),

    mockModeBadge: document.getElementById('mock-mode-badge'),
    logoutBtn: document.getElementById('logout-btn'),
    navButtons: Array.from(document.querySelectorAll('.nav-item[data-tab]')),
    tabPanels: {
      console: document.getElementById('tab-console'),
      players: document.getElementById('tab-players'),
      files: document.getElementById('tab-files'),
      backups: document.getElementById('tab-backups'),
      network: document.getElementById('tab-network'),
      settings: document.getElementById('tab-settings'),
    },
    pageTitle: document.getElementById('page-title'),

    statusDot: document.getElementById('server-status-dot'),
    statusText: document.getElementById('server-status-text'),
    pidText: document.getElementById('server-pid-text'),
    btnStart: document.getElementById('btn-start'),
    btnStop: document.getElementById('btn-stop'),
    btnRestart: document.getElementById('btn-restart'),
    btnKill: document.getElementById('btn-kill'),

    metricCpuValue: document.getElementById('metric-cpu-value'),
    metricCpuBar: document.getElementById('metric-cpu-bar'),
    metricCpuSub: document.getElementById('metric-cpu-sub'),
    metricRamValue: document.getElementById('metric-ram-value'),
    metricRamBar: document.getElementById('metric-ram-bar'),
    metricRamSub: document.getElementById('metric-ram-sub'),
    metricUptimeValue: document.getElementById('metric-uptime-value'),
    metricDiskBar: document.getElementById('metric-disk-bar'),
    metricDiskSub: document.getElementById('metric-disk-sub'),

    wsStatusBadge: document.getElementById('ws-status-badge'),
    autoscrollToggle: document.getElementById('autoscroll-toggle'),
    clearConsoleBtn: document.getElementById('clear-console-btn'),
    consoleOutput: document.getElementById('console-output'),
    consoleForm: document.getElementById('console-form'),
    consoleInput: document.getElementById('console-input'),
    consoleSendBtn: document.getElementById('console-send-btn'),

    // Players
    playersOnlineBadge: document.getElementById('players-online-badge'),
    refreshPlayersBtn: document.getElementById('refresh-players-btn'),
    onlinePlayersTableWrap: document.getElementById('online-players-table-wrap'),
    onlinePlayersTbody: document.getElementById('online-players-tbody'),
    onlinePlayersEmpty: document.getElementById('online-players-empty'),
    whitelistStateBadge: document.getElementById('whitelist-state-badge'),
    whitelistToggleBtn: document.getElementById('whitelist-toggle-btn'),
    whitelistAddForm: document.getElementById('whitelist-add-form'),
    whitelistPlayerInput: document.getElementById('whitelist-player-input'),
    whitelistList: document.getElementById('whitelist-list'),
    whitelistEmpty: document.getElementById('whitelist-empty'),
    opsCountBadge: document.getElementById('ops-count-badge'),
    opsAddForm: document.getElementById('ops-add-form'),
    opsPlayerInput: document.getElementById('ops-player-input'),
    opsList: document.getElementById('ops-list'),
    opsEmpty: document.getElementById('ops-empty'),
    bansCountBadge: document.getElementById('bans-count-badge'),
    banAddForm: document.getElementById('ban-add-form'),
    banPlayerInput: document.getElementById('ban-player-input'),
    banReasonInput: document.getElementById('ban-reason-input'),
    bansList: document.getElementById('bans-list'),
    bansEmpty: document.getElementById('bans-empty'),

    // File Manager
    configRunningWarning: document.getElementById('config-running-warning'),
    fileSectionPills: document.getElementById('file-section-pills'),
    fileBreadcrumbs: document.getElementById('file-breadcrumbs'),
    refreshFilesBtn: document.getElementById('refresh-files-btn'),
    newFolderBtn: document.getElementById('new-folder-btn'),
    fileUploadLabel: document.getElementById('file-upload-label'),
    fileUploadText: document.getElementById('file-upload-text'),
    fileUploadInput: document.getElementById('file-upload-input'),
    filesTableWrap: document.getElementById('files-table-wrap'),
    filesTbody: document.getElementById('files-tbody'),
    filesEmpty: document.getElementById('files-empty'),
    editorPanel: document.getElementById('editor-panel'),
    editorFilename: document.getElementById('editor-filename'),
    editorReadonlyBadge: document.getElementById('editor-readonly-badge'),
    editorDirtyIndicator: document.getElementById('editor-dirty-indicator'),
    editorMeta: document.getElementById('editor-meta'),
    formatJsonBtn: document.getElementById('format-json-btn'),
    closeEditorBtn: document.getElementById('close-editor-btn'),
    saveFileBtn: document.getElementById('save-file-btn'),
    editorTextarea: document.getElementById('editor-textarea'),

    // Backups
    backupWorldLabel: document.getElementById('backup-world-label'),
    refreshBackupsBtn: document.getElementById('refresh-backups-btn'),
    createBackupBtn: document.getElementById('create-backup-btn'),
    backupsTableWrap: document.getElementById('backups-table-wrap'),
    backupsTbody: document.getElementById('backups-tbody'),
    backupsEmpty: document.getElementById('backups-empty'),

    // Plugins & Network
    pluginsCountBadge: document.getElementById('plugins-count-badge'),
    refreshPluginsBtn: document.getElementById('refresh-plugins-btn'),
    pluginUploadLabel: document.getElementById('plugin-upload-label'),
    pluginUploadText: document.getElementById('plugin-upload-text'),
    pluginUploadInput: document.getElementById('plugin-upload-input'),
    pluginsTableWrap: document.getElementById('plugins-table-wrap'),
    pluginsTbody: document.getElementById('plugins-tbody'),
    pluginsEmpty: document.getElementById('plugins-empty'),
    tsStatusBadge: document.getElementById('ts-status-badge'),
    refreshTsBtn: document.getElementById('refresh-ts-btn'),
    tsBackendState: document.getElementById('ts-backend-state'),
    tsHostname: document.getElementById('ts-hostname'),
    tsDnsName: document.getElementById('ts-dns-name'),
    tsIps: document.getElementById('ts-ips'),
    tsGamePort: document.getElementById('ts-game-port'),
    tsPeersSummary: document.getElementById('ts-peers-summary'),
    tsNote: document.getElementById('ts-note'),
    tsPeersList: document.getElementById('ts-peers-list'),
    tsConnectHint: document.getElementById('ts-connect-hint'),
    copyAclBtn: document.getElementById('copy-acl-btn'),
    tsAclCode: document.getElementById('ts-acl-code'),

    // Settings
    settingsForm: document.getElementById('settings-form'),
    settingsOverrideBadge: document.getElementById('settings-override-badge'),
    settingStartCommand: document.getElementById('setting-start-command'),
    settingStopCommand: document.getElementById('setting-stop-command'),
    settingStopTimeout: document.getElementById('setting-stop-timeout'),
    settingWorldDir: document.getElementById('setting-world-dir'),
    saveSettingsBtn: document.getElementById('save-settings-btn'),
    resetSettingsBtn: document.getElementById('reset-settings-btn'),
    infoDataDir: document.getElementById('info-data-dir'),
    infoHeapDefaults: document.getElementById('info-heap-defaults'),
    infoGamePort: document.getElementById('info-game-port'),
    infoAllowedExecs: document.getElementById('info-allowed-execs'),
    infoExecMode: document.getElementById('info-exec-mode'),

    // Modals & Toasts
    confirmModal: document.getElementById('confirm-modal'),
    confirmTitle: document.getElementById('confirm-title'),
    confirmMessage: document.getElementById('confirm-message'),
    confirmCancelBtn: document.getElementById('confirm-cancel-btn'),
    confirmOkBtn: document.getElementById('confirm-ok-btn'),
    folderModal: document.getElementById('folder-modal'),
    folderForm: document.getElementById('folder-form'),
    folderNameInput: document.getElementById('folder-name-input'),
    folderCancelBtn: document.getElementById('folder-cancel-btn'),
    folderSubmitBtn: document.getElementById('folder-submit-btn'),
    toastContainer: document.getElementById('toast-container'),
  };

  function showToast(message, variant = 'info') {
    const toast = document.createElement('div');
    toast.className = 'toast';
    if (variant === 'success') toast.classList.add('toast-success');
    if (variant === 'error') toast.classList.add('toast-error');
    toast.textContent = message;
    el.toastContainer.appendChild(toast);
    window.setTimeout(() => toast.remove(), 3800);
  }

  function openConfirm(title, message, onConfirm, { confirmLabel = 'Confirm', danger = true } = {}) {
    state.lastFocusedEl = document.activeElement;
    el.confirmTitle.textContent = title;
    el.confirmMessage.textContent = message;
    el.confirmOkBtn.textContent = confirmLabel;
    el.confirmOkBtn.className = danger ? 'btn btn-danger' : 'btn btn-primary';
    state.confirmCallback = onConfirm;
    el.confirmModal.hidden = false;
    el.confirmCancelBtn.focus();
  }

  function closeConfirm() {
    el.confirmModal.hidden = true;
    state.confirmCallback = null;
    if (state.lastFocusedEl && typeof state.lastFocusedEl.focus === 'function') {
      state.lastFocusedEl.focus();
      state.lastFocusedEl = null;
    }
  }

  function closeFolderModal() {
    el.folderModal.hidden = true;
    el.folderSubmitBtn.disabled = false;
    if (state.lastFocusedEl && typeof state.lastFocusedEl.focus === 'function') {
      state.lastFocusedEl.focus();
      state.lastFocusedEl = null;
    }
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    let idx = 0;
    let value = bytes;
    while (value >= 1024 && idx < units.length - 1) {
      value /= 1024;
      idx += 1;
    }
    return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(value >= 100 ? 0 : 1)} ${units[idx]}`;
  }

  function formatMemoryMb(mb) {
    if (!Number.isFinite(mb) || mb <= 0) return '0 MB';
    if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
    return `${Math.round(mb)} MB`;
  }

  function formatUptime(totalSeconds) {
    const secs = Math.max(0, Math.floor(Number(totalSeconds) || 0));
    const days = Math.floor(secs / 86400);
    const hours = Math.floor((secs % 86400) / 3600);
    const mins = Math.floor((secs % 3600) / 60);
    const rem = secs % 60;
    const pad = (n) => String(n).padStart(2, '0');
    return days > 0 ? `${days}d ${pad(hours)}:${pad(mins)}:${pad(rem)}` : `${pad(hours)}:${pad(mins)}:${pad(rem)}`;
  }

  function formatTimestamp(isoString) {
    if (!isoString) return '-';
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) return isoString;
    return d.toISOString().replace('T', ' ').slice(0, 19);
  }

  function formatErrorDetail(data, statusCode) {
    if (!data || data.detail === undefined || data.detail === null) {
      return `Request failed (${statusCode}).`;
    }
    if (typeof data.detail === 'string') return data.detail;
    if (Array.isArray(data.detail)) {
      const msgs = data.detail.map((item) => {
        if (typeof item === 'string') return item;
        if (item && typeof item.msg === 'string') return item.msg;
        return null;
      }).filter(Boolean);
      if (msgs.length > 0) return msgs.join('; ');
    }
    return `Request failed (${statusCode}).`;
  }

  async function apiRequest(url, options = {}) {
    const epoch = state.sessionEpoch;
    const headers = {
      ...CSRF_HEADERS,
      ...(options.headers || {}),
    };
    const response = await fetch(url, {
      credentials: 'same-origin',
      ...options,
      headers,
    });

    if (response.status === 401 && url !== '/api/auth/login') {
      if (epoch === state.sessionEpoch && state.authenticated) {
        enterLoggedOutState();
      }
      throw new Error('Session expired. Please sign in again.');
    }

    let data = null;
    const contentType = response.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      data = await response.json();
    }

    if (!response.ok) {
      throw new Error(formatErrorDetail(data, response.status));
    }

    return data;
  }

  function updateLifecycleButtons() {
    const status = state.serverStatus;
    const isStopped = status === 'Stopped';
    const isTransitional = status === 'Starting' || status === 'Stopping';
    const lock = state.lifecycleBusy;
    el.btnStart.disabled = lock || !isStopped;
    el.btnStop.disabled = lock || isStopped || status === 'Stopping';
    el.btnRestart.disabled = lock || isStopped || isTransitional;
    el.btnKill.disabled = isStopped; // Always allow Force Kill even while Stop waits
    el.consoleInput.disabled = isStopped || status === 'Stopping';
    el.consoleSendBtn.disabled = isStopped || status === 'Stopping';
    el.configRunningWarning.hidden = isStopped;
  }

  function setStatusUI(serverState) {
    const status = serverState.status || 'Stopped';
    state.serverStatus = status;
    el.statusText.textContent = status;

    el.statusDot.className = 'status-dot';
    if (status === 'Running') el.statusDot.classList.add('status-running');
    else if (status === 'Starting') el.statusDot.classList.add('status-starting');
    else if (status === 'Stopping') el.statusDot.classList.add('status-stopping');
    else el.statusDot.classList.add('status-stopped');

    if (serverState.pid) {
      el.pidText.textContent = `PID ${serverState.pid}`;
      el.pidText.hidden = false;
    } else {
      el.pidText.hidden = true;
    }
    updateLifecycleButtons();
  }

  function setMetricsUI(m) {
    const cpu = Math.min(100, Math.max(0, Number(m.cpu_percent) || 0));
    el.metricCpuValue.textContent = `${cpu.toFixed(1)}%`;
    el.metricCpuBar.style.width = `${cpu}%`;
    el.metricCpuSub.textContent = `Server process: ${(Number(m.server_cpu_percent) || 0).toFixed(1)}%`;

    const ramPct = Math.min(100, Math.max(0, Number(m.memory_percent) || 0));
    el.metricRamValue.textContent = formatMemoryMb(m.memory_used_mb);
    el.metricRamBar.style.width = `${ramPct}%`;
    el.metricRamSub.textContent = `${formatMemoryMb(m.memory_used_mb)} / ${formatMemoryMb(m.memory_limit_mb)} (${ramPct.toFixed(1)}%)`;

    el.metricUptimeValue.textContent = formatUptime(m.uptime_seconds);
    const diskUsed = Number(m.disk_used_gb) || 0;
    const diskTotal = Number(m.disk_total_gb) || 0;
    const diskPct = diskTotal > 0 ? Math.min(100, (diskUsed / diskTotal) * 100) : 0;
    el.metricDiskBar.style.width = `${diskPct}%`;
    el.metricDiskSub.textContent = `Disk: ${diskUsed.toFixed(1)} GB / ${diskTotal.toFixed(1)} GB`;

    if (m.status && m.status !== state.serverStatus) {
      setStatusUI({ status: m.status, pid: state.serverStatus === 'Stopped' ? null : el.pidText.textContent.replace('PID ', '') });
    }
  }

  function createLogLineEl(entry) {
    const lineEl = document.createElement('div');
    lineEl.className = 'log-line';
    if (entry.stream === 'stderr') lineEl.classList.add('log-stderr');
    else if (entry.stream === 'system') lineEl.classList.add('log-system');
    else if (entry.stream === 'input') lineEl.classList.add('log-input');
    lineEl.textContent = entry.line || '';
    return lineEl;
  }

  function appendConsoleLine(entry) {
    el.consoleOutput.appendChild(createLogLineEl(entry));
    while (el.consoleOutput.childElementCount > MAX_CONSOLE_LINES) {
      el.consoleOutput.removeChild(el.consoleOutput.firstChild);
    }
    if (el.autoscrollToggle.checked) {
      el.consoleOutput.scrollTop = el.consoleOutput.scrollHeight;
    }
  }

  function setWsBadge(text, cls) {
    el.wsStatusBadge.textContent = text;
    el.wsStatusBadge.className = `badge ${cls}`;
  }

  function disconnectWebSocket() {
    if (state.wsReconnectTimer) {
      window.clearTimeout(state.wsReconnectTimer);
      state.wsReconnectTimer = null;
    }
    if (state.wsHeartbeatTimer) {
      window.clearInterval(state.wsHeartbeatTimer);
      state.wsHeartbeatTimer = null;
    }
    if (state.ws) {
      state.ws.onclose = null;
      state.ws.onerror = null;
      state.ws.close();
      state.ws = null;
    }
  }

  function connectWebSocket() {
    if (!state.authenticated) return;
    disconnectWebSocket();

    const scheme = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${scheme}//${window.location.host}/ws/console`;
    setWsBadge('Connecting...', 'badge-muted');

    const socket = new WebSocket(wsUrl);
    state.ws = socket;

    socket.onopen = () => {
      state.wsBackoffMs = 1000;
      setWsBadge('Connected', 'badge-emerald');
      state.wsHeartbeatTimer = window.setInterval(() => {
        if (socket.readyState === WebSocket.OPEN) {
          socket.send(JSON.stringify({ type: 'ping' }));
        }
      }, 25000);
    };

    socket.onerror = () => {
      if (state.authenticated) {
        setWsBadge('Reconnecting...', 'badge-amber');
      }
    };

    socket.onmessage = (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      if (!msg || typeof msg !== 'object') return;

      if (msg.type === 'status') {
        setStatusUI(msg);
      } else if (msg.type === 'players' && Array.isArray(msg.online)) {
        renderOnlinePlayers(msg.online);
      } else if (msg.type === 'history' && Array.isArray(msg.lines)) {
        const frag = document.createDocumentFragment();
        const slice = msg.lines.slice(-MAX_CONSOLE_LINES);
        for (const item of slice) {
          frag.appendChild(createLogLineEl(item));
        }
        el.consoleOutput.replaceChildren(frag);
        if (el.autoscrollToggle.checked) {
          el.consoleOutput.scrollTop = el.consoleOutput.scrollHeight;
        }
      } else if (msg.type === 'log') {
        appendConsoleLine(msg);
      } else if (msg.type === 'error' && msg.message) {
        appendConsoleLine({ stream: 'stderr', line: `[ERROR] ${msg.message}` });
      }
    };

    socket.onclose = (event) => {
      if (state.wsHeartbeatTimer) {
        window.clearInterval(state.wsHeartbeatTimer);
        state.wsHeartbeatTimer = null;
      }
      if (event.code === 1008) {
        enterLoggedOutState();
        return;
      }
      if (!state.authenticated) return;
      setWsBadge('Reconnecting...', 'badge-amber');
      const delay = state.wsBackoffMs;
      state.wsBackoffMs = Math.min(10000, state.wsBackoffMs * 1.8);
      state.wsReconnectTimer = window.setTimeout(connectWebSocket, delay);
    };
  }

  function stopMetricsPolling() {
    if (state.metricsTimer) {
      window.clearInterval(state.metricsTimer);
      state.metricsTimer = null;
    }
  }

  async function pollMetrics() {
    if (!state.authenticated || document.visibilityState === 'hidden') return;
    try {
      const data = await apiRequest('/api/metrics');
      setMetricsUI(data);
    } catch {
      // Transient failures handled by next poll or 401 redirect.
    }
  }

  function startMetricsPolling() {
    stopMetricsPolling();
    pollMetrics();
    state.metricsTimer = window.setInterval(pollMetrics, 2000);
  }

  function switchTab(tabName) {
    if (!el.tabPanels[tabName]) return;
    state.activeTab = tabName;

    const titles = {
      console: 'Console',
      players: 'Players',
      files: 'File Manager',
      backups: 'Backups',
      network: 'Plugins & Network',
      settings: 'Settings',
    };
    el.pageTitle.textContent = titles[tabName] || 'Console';

    for (const btn of el.navButtons) {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
      if (active) btn.setAttribute('aria-current', 'page');
      else btn.removeAttribute('aria-current');
    }
    for (const [name, panel] of Object.entries(el.tabPanels)) {
      const active = name === tabName;
      panel.hidden = !active;
      panel.classList.toggle('active', active);
    }

    if (tabName === 'console' && el.autoscrollToggle.checked) {
      el.consoleOutput.scrollTop = el.consoleOutput.scrollHeight;
    }
    if (tabName === 'players') loadPlayers();
    if (tabName === 'files') browseDirectory(state.currentDir);
    if (tabName === 'backups') loadBackups();
    if (tabName === 'network') {
      loadPlugins();
      loadTailscaleStatus();
    }
    if (tabName === 'settings') loadSettings();
  }

  // --- Players ---
  function renderOnlinePlayers(onlineList) {
    const list = Array.isArray(onlineList) ? onlineList : [];
    el.playersOnlineBadge.textContent = `${list.length} online`;
    el.playersOnlineBadge.className = list.length > 0 ? 'badge badge-emerald' : 'badge badge-muted';
    el.onlinePlayersTbody.replaceChildren();

    const empty = list.length === 0;
    el.onlinePlayersEmpty.hidden = !empty;
    el.onlinePlayersTableWrap.hidden = empty;
    if (empty) return;

    for (const p of list) {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      tdName.className = 'mono-cell';
      tdName.textContent = p.name;

      const tdJoined = document.createElement('td');
      tdJoined.textContent = formatTimestamp(p.joined_at);

      const tdAct = document.createElement('td');
      tdAct.className = 'col-actions-wide';
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';

      const makeBtn = (label, cls, action, confirmMsg = null) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = `btn btn-xs ${cls}`;
        b.textContent = label;
        b.addEventListener('click', () => {
          if (confirmMsg) {
            openConfirm(`${label} Player`, confirmMsg, () => {
              closeConfirm();
              runPlayerAction(action, p.name);
            }, { confirmLabel: label, danger: action === 'ban' });
          } else {
            runPlayerAction(action, p.name);
          }
        });
        return b;
      };

      wrap.appendChild(makeBtn('Whitelist', 'btn-secondary', 'whitelist_add'));
      wrap.appendChild(makeBtn('Op', 'btn-secondary', 'op'));
      wrap.appendChild(makeBtn('Kick', 'btn-warning', 'kick', `Kick "${p.name}" from the server?`));
      wrap.appendChild(makeBtn('Ban', 'btn-danger', 'ban', `Ban "${p.name}" and disconnect them?`));
      tdAct.appendChild(wrap);

      tr.appendChild(tdName);
      tr.appendChild(tdJoined);
      tr.appendChild(tdAct);
      el.onlinePlayersTbody.appendChild(tr);
    }
  }

  function renderPlayersSnapshot(data) {
    renderOnlinePlayers(data.online || []);

    const wl = data.whitelist || { enabled: false, players: [] };
    state.whitelistEnabled = Boolean(wl.enabled);
    el.whitelistStateBadge.textContent = state.whitelistEnabled ? 'Enabled' : 'Disabled';
    el.whitelistStateBadge.className = state.whitelistEnabled ? 'badge badge-emerald' : 'badge badge-muted';
    el.whitelistToggleBtn.textContent = state.whitelistEnabled ? 'Disable' : 'Enable';

    el.whitelistList.replaceChildren();
    const wlPlayers = Array.isArray(wl.players) ? wl.players : [];
    el.whitelistEmpty.hidden = wlPlayers.length > 0;
    for (const name of wlPlayers) {
      const li = document.createElement('li');
      li.className = 'chip-row';
      const span = document.createElement('span');
      span.className = 'chip-row-name';
      span.textContent = name;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-xs btn-secondary';
      btn.textContent = 'Remove';
      btn.addEventListener('click', () => runPlayerAction('whitelist_remove', name));
      li.appendChild(span);
      li.appendChild(btn);
      el.whitelistList.appendChild(li);
    }

    const ops = Array.isArray(data.operators) ? data.operators : [];
    el.opsCountBadge.textContent = String(ops.length);
    el.opsList.replaceChildren();
    el.opsEmpty.hidden = ops.length > 0;
    for (const name of ops) {
      const li = document.createElement('li');
      li.className = 'chip-row';
      const span = document.createElement('span');
      span.className = 'chip-row-name';
      span.textContent = name;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-xs btn-secondary';
      btn.textContent = 'De-op';
      btn.addEventListener('click', () => runPlayerAction('deop', name));
      li.appendChild(span);
      li.appendChild(btn);
      el.opsList.appendChild(li);
    }

    const banned = Array.isArray(data.banned) ? data.banned : [];
    el.bansCountBadge.textContent = String(banned.length);
    el.bansList.replaceChildren();
    el.bansEmpty.hidden = banned.length > 0;
    for (const item of banned) {
      const li = document.createElement('li');
      li.className = 'chip-row';
      const meta = document.createElement('div');
      meta.className = 'chip-row-meta';
      const nameSpan = document.createElement('span');
      nameSpan.className = 'chip-row-name';
      nameSpan.textContent = item.name;
      meta.appendChild(nameSpan);
      if (item.reason) {
        const sub = document.createElement('span');
        sub.className = 'chip-row-sub';
        sub.textContent = item.reason;
        meta.appendChild(sub);
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-xs btn-secondary';
      btn.textContent = 'Unban';
      btn.addEventListener('click', () => runPlayerAction('unban', item.name));
      li.appendChild(meta);
      li.appendChild(btn);
      el.bansList.appendChild(li);
    }
  }

  async function loadPlayers() {
    try {
      const data = await apiRequest('/api/players');
      renderPlayersSnapshot(data);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function runPlayerAction(action, player, reason = '') {
    try {
      const res = await apiRequest('/api/players/action', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ action, player, reason }),
      });
      if (res && res.players) renderPlayersSnapshot(res.players);
      const label = res && res.command_sent ? `Sent: ${res.command_sent}` : `Updated (${action})`;
      showToast(label, 'success');
      return true;
    } catch (err) {
      showToast(err.message, 'error');
      return false;
    }
  }

  // --- Organized File Manager ---
  function setEditorDirty(dirty) {
    state.dirty = !state.activeFileReadonly && Boolean(state.activeFilePath) && dirty;
    el.editorDirtyIndicator.hidden = !state.dirty;
    el.saveFileBtn.disabled = !state.dirty;
  }

  function renderFileManager(data) {
    state.currentDir = data.current_path || '';

    el.fileSectionPills.replaceChildren();
    const rootPill = document.createElement('button');
    rootPill.type = 'button';
    rootPill.className = 'section-pill';
    if (state.currentDir === '') rootPill.classList.add('active');
    rootPill.textContent = 'Root';
    rootPill.addEventListener('click', () => browseDirectory(''));
    el.fileSectionPills.appendChild(rootPill);

    const activeTop = state.currentDir.split('/')[0];
    for (const sec of data.sections || []) {
      const pill = document.createElement('button');
      pill.type = 'button';
      pill.className = 'section-pill';
      if (activeTop === sec.path) pill.classList.add('active');
      const label = document.createElement('span');
      label.textContent = sec.label;
      const count = document.createElement('span');
      count.className = 'pill-count';
      count.textContent = String(sec.count);
      pill.appendChild(label);
      pill.appendChild(count);
      pill.addEventListener('click', () => browseDirectory(sec.path));
      el.fileSectionPills.appendChild(pill);
    }

    el.fileBreadcrumbs.replaceChildren();
    const crumbs = data.breadcrumbs || [];
    crumbs.forEach((crumb, idx) => {
      if (idx > 0) {
        const sep = document.createElement('span');
        sep.className = 'crumb-sep';
        sep.textContent = '/';
        el.fileBreadcrumbs.appendChild(sep);
      }
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'crumb-btn';
      btn.textContent = crumb.name;
      btn.addEventListener('click', () => browseDirectory(crumb.path));
      el.fileBreadcrumbs.appendChild(btn);
    });

    const entries = data.entries || [];
    el.filesTbody.replaceChildren();
    const empty = entries.length === 0;
    el.filesEmpty.hidden = !empty;
    el.filesTableWrap.hidden = empty;

    for (const item of entries) {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');

      if (item.is_dir || item.editable) {
        const link = document.createElement('button');
        link.type = 'button';
        link.className = item.is_dir ? 'entry-link entry-dir' : 'entry-link';
        link.textContent = item.is_dir ? `${item.name}/` : item.name;
        if (item.is_dir) {
          link.addEventListener('click', () => browseDirectory(item.path));
        } else {
          link.addEventListener('click', () => openConfigFile(item.path));
        }
        tdName.appendChild(link);
      } else {
        const staticSpan = document.createElement('span');
        staticSpan.className = 'entry-static';
        staticSpan.textContent = item.name;
        tdName.appendChild(staticSpan);
      }

      const tdSize = document.createElement('td');
      tdSize.className = 'mono-cell';
      tdSize.textContent = item.is_dir ? '-' : formatBytes(item.size);

      const tdMod = document.createElement('td');
      tdMod.textContent = formatTimestamp(item.modified);

      const tdAct = document.createElement('td');
      tdAct.className = 'col-actions-wide';
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';

      if (item.is_dir) {
        const openBtn = document.createElement('button');
        openBtn.type = 'button';
        openBtn.className = 'btn btn-xs btn-secondary';
        openBtn.textContent = 'Open';
        openBtn.addEventListener('click', () => browseDirectory(item.path));
        wrap.appendChild(openBtn);
      } else {
        if (item.editable) {
          const editBtn = document.createElement('button');
          editBtn.type = 'button';
          editBtn.className = 'btn btn-xs btn-secondary';
          editBtn.textContent = item.extension === '.log' || item.path.startsWith('logs/') ? 'View' : 'Edit';
          editBtn.addEventListener('click', () => openConfigFile(item.path));
          wrap.appendChild(editBtn);
        }
        const dl = document.createElement('a');
        dl.className = 'btn btn-xs btn-secondary';
        dl.textContent = 'Download';
        dl.href = `/api/files/download?path=${encodeURIComponent(item.path)}`;
        dl.setAttribute('download', item.name);
        wrap.appendChild(dl);
      }

      const isProtected =
        ['worlds', 'plugins', 'configs', 'backups', 'logs'].includes(item.path) ||
        ['logs/panel.log', 'logs/server.log'].includes(item.path);
      if (!isProtected) {
        const delBtn = document.createElement('button');
        delBtn.type = 'button';
        delBtn.className = 'btn btn-xs btn-danger';
        delBtn.textContent = 'Delete';
        delBtn.addEventListener('click', () => {
          openConfirm(
            'Delete Entry',
            `Delete "${item.path}"? Directories must be empty before deletion.`,
            async () => {
              closeConfirm();
              try {
                await apiRequest(`/api/files?path=${encodeURIComponent(item.path)}`, {
                  method: 'DELETE',
                });
                if (state.activeFilePath === item.path) closeEditor();
                showToast(`Deleted ${item.name}`, 'success');
                browseDirectory(state.currentDir);
              } catch (err) {
                showToast(err.message, 'error');
              }
            },
            { confirmLabel: 'Delete', danger: true }
          );
        });
        wrap.appendChild(delBtn);
      }

      tdAct.appendChild(wrap);
      tr.appendChild(tdName);
      tr.appendChild(tdSize);
      tr.appendChild(tdMod);
      tr.appendChild(tdAct);
      el.filesTbody.appendChild(tr);
    }
  }

  async function browseDirectory(relDir = '') {
    try {
      const data = await apiRequest(`/api/files/browse?path=${encodeURIComponent(relDir)}`);
      renderFileManager(data);
    } catch (err) {
      el.filesTbody.replaceChildren();
      el.filesTableWrap.hidden = true;
      el.filesEmpty.hidden = false;
      showToast(err.message, 'error');
    }
  }

  function closeEditor() {
    state.activeFilePath = null;
    state.activeFileReadonly = false;
    state.savedContent = '';
    el.editorTextarea.value = '';
    el.editorPanel.hidden = true;
    setEditorDirty(false);
  }

  async function openConfigFile(relPath) {
    if (state.dirty && relPath !== state.activeFilePath) {
      openConfirm(
        'Discard Unsaved Changes?',
        `You have unsaved changes in ${state.activeFilePath}. Open ${relPath} anyway?`,
        () => {
          closeConfirm();
          fetchAndLoadFile(relPath);
        },
        { confirmLabel: 'Discard & Open', danger: false }
      );
      return;
    }
    await fetchAndLoadFile(relPath);
  }

  async function fetchAndLoadFile(relPath) {
    const seq = ++state.fetchFileSeq;
    try {
      const data = await apiRequest(`/api/files/content?path=${encodeURIComponent(relPath)}`);
      if (seq !== state.fetchFileSeq) return; // Ignore stale response
      state.activeFilePath = data.path;
      state.activeFileReadonly = Boolean(data.readonly);
      state.savedContent = data.content;
      el.editorFilename.textContent = data.path;
      el.editorReadonlyBadge.hidden = !state.activeFileReadonly;
      el.editorMeta.textContent = `Modified ${formatTimestamp(data.modified)} UTC`;
      el.editorTextarea.value = data.content;
      el.editorTextarea.readOnly = state.activeFileReadonly;
      el.formatJsonBtn.hidden = state.activeFileReadonly || !data.path.toLowerCase().endsWith('.json');
      el.editorPanel.hidden = false;
      setEditorDirty(false);
      el.editorPanel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (err) {
      if (seq === state.fetchFileSeq) showToast(err.message, 'error');
    }
  }

  async function saveActiveFile() {
    if (!state.activeFilePath || state.activeFileReadonly) return;
    const sentPath = state.activeFilePath;
    const sentContent = el.editorTextarea.value;
    el.saveFileBtn.disabled = true;
    try {
      const data = await apiRequest('/api/files/content', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ path: sentPath, content: sentContent }),
      });
      if (state.activeFilePath === sentPath) {
        state.savedContent = sentContent;
        el.editorMeta.textContent = `Saved ${formatTimestamp(data.modified)} UTC`;
        setEditorDirty(el.editorTextarea.value !== state.savedContent);
      }
      showToast(`Saved ${data.path}`, 'success');
      browseDirectory(state.currentDir);
    } catch (err) {
      setEditorDirty(el.editorTextarea.value !== state.savedContent);
      showToast(err.message, 'error');
    }
  }

  // --- Backups ---
  function renderBackupsTable(backups) {
    el.backupsTbody.replaceChildren();
    const empty = !backups || backups.length === 0;
    el.backupsEmpty.hidden = !empty;
    el.backupsTableWrap.hidden = empty;
    if (empty) return;

    for (const item of backups) {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      tdName.className = 'mono-cell';
      tdName.textContent = item.filename;

      const tdDate = document.createElement('td');
      tdDate.textContent = formatTimestamp(item.created_at);

      const tdSize = document.createElement('td');
      tdSize.className = 'mono-cell';
      tdSize.textContent = formatBytes(item.size_bytes);

      const tdActions = document.createElement('td');
      tdActions.className = 'col-actions';
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';

      const dlBtn = document.createElement('a');
      dlBtn.className = 'btn btn-xs btn-secondary';
      dlBtn.textContent = 'Download';
      dlBtn.href = `/api/backups/${encodeURIComponent(item.filename)}/download`;
      dlBtn.setAttribute('download', item.filename);

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-xs btn-danger';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', () => {
        openConfirm(
          'Delete Backup',
          `Permanently delete ${item.filename}? This cannot be undone.`,
          async () => {
            closeConfirm();
            try {
              await apiRequest(`/api/backups/${encodeURIComponent(item.filename)}`, {
                method: 'DELETE',
              });
              showToast(`Deleted ${item.filename}`, 'success');
              loadBackups();
            } catch (err) {
              showToast(err.message, 'error');
            }
          },
          { confirmLabel: 'Delete', danger: true }
        );
      });

      wrap.appendChild(dlBtn);
      wrap.appendChild(delBtn);
      tdActions.appendChild(wrap);
      tr.appendChild(tdName);
      tr.appendChild(tdDate);
      tr.appendChild(tdSize);
      tr.appendChild(tdActions);
      el.backupsTbody.appendChild(tr);
    }
  }

  async function loadBackups() {
    try {
      const data = await apiRequest('/api/backups');
      el.backupWorldLabel.textContent = `Target: ${data.world_dir}`;
      renderBackupsTable(data.backups);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  async function createBackup() {
    el.createBackupBtn.disabled = true;
    const originalText = el.createBackupBtn.textContent;
    el.createBackupBtn.textContent = 'Backing up...';
    try {
      const created = await apiRequest('/api/backups', { method: 'POST' });
      showToast(`Created ${created.filename} (${formatBytes(created.size_bytes)})`, 'success');
      await loadBackups();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      el.createBackupBtn.disabled = false;
      el.createBackupBtn.textContent = originalText;
    }
  }

  // --- Plugins & Tailscale ---
  function renderPluginsTable(plugins) {
    const list = Array.isArray(plugins) ? plugins : [];
    el.pluginsCountBadge.textContent = String(list.length);
    el.pluginsTbody.replaceChildren();
    const empty = list.length === 0;
    el.pluginsEmpty.hidden = !empty;
    el.pluginsTableWrap.hidden = empty;
    if (empty) return;

    for (const item of list) {
      const tr = document.createElement('tr');
      const tdName = document.createElement('td');
      tdName.className = 'mono-cell';
      tdName.textContent = item.name;

      const tdStatus = document.createElement('td');
      const badge = document.createElement('span');
      badge.className = item.enabled ? 'badge badge-emerald' : 'badge badge-muted';
      badge.textContent = item.enabled ? 'Enabled' : 'Disabled';
      tdStatus.appendChild(badge);

      const tdSize = document.createElement('td');
      tdSize.className = 'mono-cell';
      tdSize.textContent = formatBytes(item.size_bytes);

      const tdAct = document.createElement('td');
      tdAct.className = 'col-actions';
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';

      const toggleBtn = document.createElement('button');
      toggleBtn.type = 'button';
      toggleBtn.className = item.enabled ? 'btn btn-xs btn-warning' : 'btn btn-xs btn-success';
      toggleBtn.textContent = item.enabled ? 'Disable' : 'Enable';
      toggleBtn.addEventListener('click', async () => {
        toggleBtn.disabled = true;
        try {
          await apiRequest(`/api/plugins/${encodeURIComponent(item.filename)}/toggle`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: !item.enabled }),
          });
          showToast(`${item.enabled ? 'Disabled' : 'Enabled'} ${item.name}`, 'success');
          await loadPlugins();
        } catch (err) {
          toggleBtn.disabled = false;
          showToast(err.message, 'error');
        }
      });

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn btn-xs btn-danger';
      delBtn.textContent = 'Delete';
      delBtn.addEventListener('click', () => {
        openConfirm(
          'Delete Plugin',
          `Delete ${item.name}? Restart the server afterward to unload it.`,
          async () => {
            closeConfirm();
            try {
              await apiRequest(`/api/plugins/${encodeURIComponent(item.filename)}`, {
                method: 'DELETE',
              });
              showToast(`Deleted ${item.name}`, 'success');
              loadPlugins();
            } catch (err) {
              showToast(err.message, 'error');
            }
          },
          { confirmLabel: 'Delete', danger: true }
        );
      });

      wrap.appendChild(toggleBtn);
      wrap.appendChild(delBtn);
      tdAct.appendChild(wrap);
      tr.appendChild(tdName);
      tr.appendChild(tdStatus);
      tr.appendChild(tdSize);
      tr.appendChild(tdAct);
      el.pluginsTbody.appendChild(tr);
    }
  }

  async function loadPlugins() {
    try {
      const data = await apiRequest('/api/plugins');
      renderPluginsTable(data.plugins);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function renderTailscaleStatus(data) {
    const gamePort = data.game_port || 5520;
    el.tsStatusBadge.textContent = data.connected ? 'Connected' : (data.socket_available ? data.backend_state : 'Not Detected');
    el.tsStatusBadge.className = data.connected ? 'badge badge-emerald' : (data.socket_available ? 'badge badge-amber' : 'badge badge-muted');
    el.tsBackendState.textContent = data.backend_state || 'Unknown';
    el.tsHostname.textContent = data.hostname || '-';
    el.tsDnsName.textContent = data.dns_name || '-';
    el.tsIps.textContent = Array.isArray(data.tailscale_ips) && data.tailscale_ips.length > 0
      ? data.tailscale_ips.join(', ')
      : '-';
    el.tsGamePort.textContent = `${gamePort} (UDP / QUIC)`;
    el.tsConnectHint.textContent = `${data.hostname || '<TAILSCALE_HOSTNAME>'}:${gamePort}`;
    el.tsPeersSummary.textContent = `${data.online_peers || 0} / ${data.total_peers || 0}`;
    el.tsNote.textContent = data.note || '';
    state.aclTemplate = data.acl_template || '';
    el.tsAclCode.textContent = state.aclTemplate;

    el.tsPeersList.replaceChildren();
    for (const peer of data.peers || []) {
      const li = document.createElement('li');
      li.className = 'chip-row';
      const meta = document.createElement('div');
      meta.className = 'chip-row-meta';
      const name = document.createElement('span');
      name.className = 'chip-row-name';
      name.textContent = peer.hostname;
      const sub = document.createElement('span');
      sub.className = 'chip-row-sub';
      sub.textContent = `${peer.os || 'device'}${peer.shared ? ' · shared' : ''}`;
      meta.appendChild(name);
      meta.appendChild(sub);

      const dot = document.createElement('span');
      dot.className = peer.online ? 'badge badge-emerald' : 'badge badge-muted';
      dot.textContent = peer.online ? 'Online' : 'Offline';
      li.appendChild(meta);
      li.appendChild(dot);
      el.tsPeersList.appendChild(li);
    }
  }

  async function loadTailscaleStatus() {
    try {
      const data = await apiRequest('/api/network/tailscale');
      renderTailscaleStatus(data);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  // --- Settings ---
  function applySettingsUI(data) {
    el.settingStartCommand.value = data.start_command || '';
    el.settingStopCommand.value = data.stop_command || '';
    el.settingStopTimeout.value = String(data.graceful_stop_timeout || 30);
    el.settingWorldDir.value = data.world_dir || 'worlds';
    el.settingsOverrideBadge.hidden = !data.has_overrides;
    el.infoDataDir.textContent = data.server_data_dir || '/server-data';
    el.infoHeapDefaults.textContent = `${data.memory_min || '4G'} / ${data.memory_max || '4G'}`;
    el.infoGamePort.textContent = `${data.game_port || 5520} (UDP / QUIC)`;
    el.infoAllowedExecs.textContent = (data.allowed_executables || ['java']).join(', ');
    el.infoExecMode.textContent = data.mock_mode ? 'Mock Server (MOCK_SERVER=true)' : 'Dedicated Server';
  }

  async function loadSettings() {
    try {
      const data = await apiRequest('/api/settings');
      applySettingsUI(data);
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function clearSessionDOM() {
    el.confirmModal.hidden = true;
    el.folderModal.hidden = true;
    state.confirmCallback = null;
    state.lastFocusedEl = null;
    state.lifecycleBusy = false;
    state.cmdHistory = [];
    state.cmdHistoryIndex = -1;
    state.currentDir = '';
    state.aclTemplate = '';
    state.fetchFileSeq += 1;

    closeEditor();
    el.consoleOutput.replaceChildren();
    el.onlinePlayersTbody.replaceChildren();
    el.whitelistList.replaceChildren();
    el.opsList.replaceChildren();
    el.bansList.replaceChildren();
    el.filesTbody.replaceChildren();
    el.fileSectionPills.replaceChildren();
    el.fileBreadcrumbs.replaceChildren();
    el.backupsTbody.replaceChildren();
    el.pluginsTbody.replaceChildren();
    el.tsPeersList.replaceChildren();
    el.tsIps.textContent = '-';
    el.tsDnsName.textContent = '-';
    el.tsHostname.textContent = '-';
    el.tsAclCode.textContent = '';
    el.loginError.hidden = true;
    el.loginError.textContent = '';
  }

  // --- Auth State Transitions ---
  function enterLoggedOutState() {
    state.sessionEpoch += 1;
    state.authenticated = false;
    disconnectWebSocket();
    stopMetricsPolling();
    clearSessionDOM();
    el.loadingScreen.hidden = true;
    el.appView.hidden = true;
    el.loginView.hidden = false;
    el.loginPassword.value = '';
    el.loginPassword.focus();
  }

  async function enterAuthenticatedState(mockMode) {
    state.sessionEpoch += 1;
    state.authenticated = true;
    state.mockMode = Boolean(mockMode);
    el.mockModeBadge.hidden = !state.mockMode;
    el.loadingScreen.hidden = true;
    el.loginView.hidden = true;
    el.appView.hidden = false;

    try {
      const serverState = await apiRequest('/api/server/status');
      setStatusUI(serverState);
    } catch {
      // Handled by apiRequest if 401.
    }

    connectWebSocket();
    startMetricsPolling();
    switchTab(state.activeTab);
  }

  async function bootstrap() {
    try {
      const status = await apiRequest('/api/auth/status');
      if (status && status.authenticated) {
        await enterAuthenticatedState(status.mock_mode);
      } else {
        enterLoggedOutState();
      }
    } catch {
      enterLoggedOutState();
    }
  }

  async function runLifecycleAction(url, successMsg) {
    state.lifecycleBusy = true;
    updateLifecycleButtons();
    try {
      setStatusUI(await apiRequest(url, { method: 'POST' }));
      showToast(successMsg, 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      state.lifecycleBusy = false;
      updateLifecycleButtons();
    }
  }

  // --- Event Wiring ---
  el.togglePasswordBtn.addEventListener('click', () => {
    const showing = el.loginPassword.type === 'text';
    el.loginPassword.type = showing ? 'password' : 'text';
    el.togglePasswordBtn.textContent = showing ? 'Show' : 'Hide';
    el.togglePasswordBtn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
    el.togglePasswordBtn.setAttribute('aria-pressed', String(!showing));
  });

  el.loginForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    el.loginError.hidden = true;
    el.loginSubmitBtn.disabled = true;

    try {
      const data = await apiRequest('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ password: el.loginPassword.value }),
      });
      await enterAuthenticatedState(data.mock_mode);
    } catch (err) {
      el.loginError.textContent = err.message;
      el.loginError.hidden = false;
    } finally {
      el.loginSubmitBtn.disabled = false;
    }
  });

  el.logoutBtn.addEventListener('click', async () => {
    try {
      await apiRequest('/api/auth/logout', { method: 'POST' });
    } catch {
      // Clear local UI state regardless.
    }
    enterLoggedOutState();
  });

  for (const btn of el.navButtons) {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  }

  el.btnStart.addEventListener('click', () => runLifecycleAction('/api/server/start', 'Server starting...'));
  el.btnStop.addEventListener('click', () => runLifecycleAction('/api/server/stop', 'Server stopped.'));
  el.btnRestart.addEventListener('click', () => runLifecycleAction('/api/server/restart', 'Server restarting...'));

  el.btnKill.addEventListener('click', () => {
    openConfirm(
      'Force Kill Server?',
      'This immediately terminates the server process with SIGKILL and may cause unsaved world data loss. Use Stop first whenever possible.',
      async () => {
        closeConfirm();
        try {
          setStatusUI(await apiRequest('/api/server/kill', { method: 'POST' }));
          showToast('Server process force-killed.', 'success');
        } catch (err) {
          showToast(err.message, 'error');
        } finally {
          state.lifecycleBusy = false;
          updateLifecycleButtons();
        }
      },
      { confirmLabel: 'Force Kill', danger: true }
    );
  });

  el.clearConsoleBtn.addEventListener('click', () => el.consoleOutput.replaceChildren());
  el.autoscrollToggle.addEventListener('change', () => {
    if (el.autoscrollToggle.checked) {
      el.consoleOutput.scrollTop = el.consoleOutput.scrollHeight;
    }
  });
  el.consoleOutput.addEventListener('scroll', () => {
    const distance = el.consoleOutput.scrollHeight - el.consoleOutput.scrollTop - el.consoleOutput.clientHeight;
    if (distance > 48 && el.autoscrollToggle.checked) {
      el.autoscrollToggle.checked = false;
    }
  });

  el.consoleForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    const cmd = el.consoleInput.value.trim();
    if (!cmd || state.serverStatus === 'Stopped' || state.serverStatus === 'Stopping') return;

    state.cmdHistory.push(cmd);
    if (state.cmdHistory.length > 50) state.cmdHistory.shift();
    state.cmdHistoryIndex = state.cmdHistory.length;

    try {
      if (state.ws && state.ws.readyState === WebSocket.OPEN) {
        state.ws.send(JSON.stringify({ type: 'command', command: cmd }));
      } else {
        await apiRequest('/api/server/command', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ command: cmd }),
        });
      }
      el.consoleInput.value = '';
    } catch (err) {
      showToast(err.message, 'error');
    }
  });

  el.consoleInput.addEventListener('keydown', (event) => {
    if (event.key === 'ArrowUp' && state.cmdHistory.length > 0) {
      event.preventDefault();
      state.cmdHistoryIndex = Math.max(0, state.cmdHistoryIndex - 1);
      el.consoleInput.value = state.cmdHistory[state.cmdHistoryIndex] || '';
    } else if (event.key === 'ArrowDown' && state.cmdHistory.length > 0) {
      event.preventDefault();
      state.cmdHistoryIndex = Math.min(state.cmdHistory.length, state.cmdHistoryIndex + 1);
      el.consoleInput.value = state.cmdHistory[state.cmdHistoryIndex] || '';
    }
  });

  // Players Events
  el.refreshPlayersBtn.addEventListener('click', loadPlayers);
  el.whitelistToggleBtn.addEventListener('click', () => {
    runPlayerAction(state.whitelistEnabled ? 'whitelist_disable' : 'whitelist_enable', '');
  });
  el.whitelistAddForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = el.whitelistPlayerInput.value.trim();
    if (!name) return;
    if (await runPlayerAction('whitelist_add', name)) {
      el.whitelistPlayerInput.value = '';
    }
  });
  el.opsAddForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = el.opsPlayerInput.value.trim();
    if (!name) return;
    if (await runPlayerAction('op', name)) {
      el.opsPlayerInput.value = '';
    }
  });
  el.banAddForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = el.banPlayerInput.value.trim();
    if (!name) return;
    const reason = el.banReasonInput.value.trim();
    if (await runPlayerAction('ban', name, reason)) {
      el.banPlayerInput.value = '';
      el.banReasonInput.value = '';
    }
  });

  // File Manager Events
  el.refreshFilesBtn.addEventListener('click', () => browseDirectory(state.currentDir));
  el.newFolderBtn.addEventListener('click', () => {
    state.lastFocusedEl = document.activeElement;
    el.folderNameInput.value = '';
    el.folderSubmitBtn.disabled = false;
    el.folderModal.hidden = false;
    el.folderNameInput.focus();
  });
  el.folderCancelBtn.addEventListener('click', closeFolderModal);
  el.folderForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = el.folderNameInput.value.trim();
    if (!name) return;
    el.folderSubmitBtn.disabled = true;
    try {
      await apiRequest('/api/files/folder', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ parent: state.currentDir, name }),
      });
      closeFolderModal();
      showToast(`Created folder ${name}`, 'success');
      browseDirectory(state.currentDir);
    } catch (err) {
      el.folderSubmitBtn.disabled = false;
      showToast(err.message, 'error');
    }
  });
  el.fileUploadInput.addEventListener('change', async () => {
    const file = el.fileUploadInput.files && el.fileUploadInput.files[0];
    if (!file) return;
    const formData = new FormData();
    formData.append('path', state.currentDir);
    formData.append('file', file);
    el.fileUploadInput.value = '';
    el.fileUploadInput.disabled = true;
    el.fileUploadLabel.classList.add('is-busy');
    el.fileUploadText.textContent = 'Uploading...';
    try {
      const res = await apiRequest('/api/files/upload', { method: 'POST', body: formData });
      showToast(`Uploaded ${res.name}`, 'success');
      browseDirectory(state.currentDir);
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      el.fileUploadInput.disabled = false;
      el.fileUploadLabel.classList.remove('is-busy');
      el.fileUploadText.textContent = 'Upload File';
    }
  });

  el.editorTextarea.addEventListener('input', () => {
    if (!state.activeFileReadonly) {
      setEditorDirty(el.editorTextarea.value !== state.savedContent);
    }
  });
  el.formatJsonBtn.addEventListener('click', () => {
    try {
      const parsed = JSON.parse(el.editorTextarea.value);
      el.editorTextarea.value = JSON.stringify(parsed, null, 2) + '\n';
      setEditorDirty(el.editorTextarea.value !== state.savedContent);
    } catch (err) {
      showToast(`Cannot format JSON: ${err.message}`, 'error');
    }
  });
  el.closeEditorBtn.addEventListener('click', () => {
    if (state.dirty) {
      openConfirm(
        'Discard Unsaved Changes?',
        `Close ${state.activeFilePath} without saving?`,
        () => {
          closeConfirm();
          closeEditor();
        },
        { confirmLabel: 'Discard & Close', danger: false }
      );
    } else {
      closeEditor();
    }
  });
  el.saveFileBtn.addEventListener('click', saveActiveFile);

  // Backups Events
  el.refreshBackupsBtn.addEventListener('click', loadBackups);
  el.createBackupBtn.addEventListener('click', createBackup);

  // Plugins & Network Events
  el.refreshPluginsBtn.addEventListener('click', loadPlugins);
  el.pluginUploadInput.addEventListener('change', async () => {
    const file = el.pluginUploadInput.files && el.pluginUploadInput.files[0];
    if (!file) return;
    const formData = new FormData();
    formData.append('file', file);
    el.pluginUploadInput.value = '';
    el.pluginUploadInput.disabled = true;
    el.pluginUploadLabel.classList.add('is-busy');
    el.pluginUploadText.textContent = 'Uploading...';
    try {
      const res = await apiRequest('/api/plugins/upload', { method: 'POST', body: formData });
      showToast(`Uploaded plugin ${res.name}`, 'success');
      loadPlugins();
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      el.pluginUploadInput.disabled = false;
      el.pluginUploadLabel.classList.remove('is-busy');
      el.pluginUploadText.textContent = 'Upload Plugin (.jar/.zip)';
    }
  });
  el.refreshTsBtn.addEventListener('click', loadTailscaleStatus);
  el.copyAclBtn.addEventListener('click', async () => {
    if (!state.aclTemplate) return;
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(state.aclTemplate);
      } else {
        const tmp = document.createElement('textarea');
        tmp.value = state.aclTemplate;
        tmp.className = 'sr-only';
        document.body.appendChild(tmp);
        tmp.select();
        const ok = document.execCommand('copy');
        tmp.remove();
        if (!ok) throw new Error('Copy unsupported');
      }
      showToast('ACL policy copied to clipboard.', 'success');
    } catch {
      showToast('Could not copy automatically — select the policy block manually.', 'error');
    }
  });

  // Settings Events
  el.settingsForm.addEventListener('submit', async (event) => {
    event.preventDefault();
    el.saveSettingsBtn.disabled = true;
    try {
      const timeoutVal = parseInt(el.settingStopTimeout.value, 10);
      const data = await apiRequest('/api/settings', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          start_command: el.settingStartCommand.value.trim(),
          stop_command: el.settingStopCommand.value.trim(),
          world_dir: el.settingWorldDir.value.trim(),
          graceful_stop_timeout: Number.isNaN(timeoutVal) ? 30 : timeoutVal,
        }),
      });
      applySettingsUI(data);
      showToast('Settings saved.', 'success');
    } catch (err) {
      showToast(err.message, 'error');
    } finally {
      el.saveSettingsBtn.disabled = false;
    }
  });

  el.resetSettingsBtn.addEventListener('click', () => {
    openConfirm(
      'Reset Settings?',
      'Remove saved UI overrides and revert to the container environment defaults?',
      async () => {
        closeConfirm();
        try {
          applySettingsUI(await apiRequest('/api/settings/reset', { method: 'POST' }));
          showToast('Settings reverted to environment defaults.', 'success');
        } catch (err) {
          showToast(err.message, 'error');
        }
      },
      { confirmLabel: 'Reset Defaults', danger: false }
    );
  });

  // Modal & Lifecycle Events
  el.confirmCancelBtn.addEventListener('click', closeConfirm);
  el.confirmOkBtn.addEventListener('click', () => {
    if (typeof state.confirmCallback === 'function') state.confirmCallback();
    else closeConfirm();
  });
  el.confirmModal.addEventListener('click', (e) => {
    if (e.target === el.confirmModal) closeConfirm();
  });
  el.folderModal.addEventListener('click', (e) => {
    if (e.target === el.folderModal) closeFolderModal();
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (!el.confirmModal.hidden) closeConfirm();
      if (!el.folderModal.hidden) closeFolderModal();
    }
  });
  window.addEventListener('beforeunload', (e) => {
    if (state.dirty) {
      e.preventDefault();
      e.returnValue = '';
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.authenticated) {
      pollMetrics();
    }
  });

  bootstrap();
})();
