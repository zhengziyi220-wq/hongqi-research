/* T-Box control client (vanilla JS, no external dependencies). */
'use strict';

const $ = (id) => document.getElementById(id);
const API_KEY_STORAGE = 'tbox_control_api_key';

const state = {
  apiKey: sessionStorage.getItem(API_KEY_STORAGE) || '',
  busy: false,
  refreshing: false,
  toastTimer: null,
};

const STATE_LABELS = {
  init: '初始化',
  connected: '已连接，待鉴权',
  akeydown: '等待 CTUp',
  csdown: '等待 RSUp',
  skeydown: '等待 AuthReadyUp',
  authenticated: '已认证',
  disconnected: '已断开',
  stopped: '已停止',
};

function setText(id, text) {
  const el = $(id);
  if (el) el.textContent = text == null || text === '' ? '—' : String(text);
}

function setBadge(text, cls) {
  const el = $('connBadge');
  if (!el) return;
  el.textContent = text;
  el.className = 'badge ' + (cls || 'badge-unknown');
}

function toast(message, cls = '') {
  const el = $('toast');
  if (!el) return;
  el.textContent = message;
  el.className = 'toast show ' + cls;
  clearTimeout(state.toastTimer);
  state.toastTimer = setTimeout(() => {
    el.className = 'toast';
  }, 2400);
}

function log(message, cls = 'info') {
  const list = $('logList');
  if (!list) return;
  const li = document.createElement('li');
  li.className = cls;
  const t = document.createElement('span');
  t.className = 't';
  t.textContent = new Date().toLocaleTimeString('zh-CN', { hour12: false });
  const text = document.createElement('span');
  text.textContent = message;
  li.appendChild(t);
  li.appendChild(text);
  list.prepend(li);
  while (list.children.length > 80) list.removeChild(list.lastChild);
}

async function api(path, opts = {}) {
  const headers = Object.assign({}, opts.headers || {});
  if (state.apiKey) headers['X-API-Key'] = state.apiKey;
  let body = opts.body;
  if (body != null && typeof body !== 'string') {
    body = JSON.stringify(body);
    headers['Content-Type'] = 'application/json';
  } else if (typeof body === 'string') {
    headers['Content-Type'] = 'application/json';
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body,
      cache: 'no-store',
      signal: controller.signal,
    });
    const text = await res.text();
    let data = null;
    if (text) {
      try { data = JSON.parse(text); } catch (e) { data = text; }
    }
    return { res, data };
  } finally {
    clearTimeout(timer);
  }
}

function fmtUptime(sec) {
  if (typeof sec !== 'number' || !isFinite(sec)) return '—';
  const s = Math.max(0, Math.floor(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  if (h > 0) return `${h}h ${m}m ${r}s`;
  if (m > 0) return `${m}m ${r}s`;
  return `${r}s`;
}

function fmtNotify(n) {
  if (!n) return '—';
  const parts = [];
  if (n.source !== undefined) parts.push(`source=${n.source}`);
  if (n.error !== undefined) parts.push(`error=${n.error}`);
  if (n.dataHex !== undefined) parts.push(`data=${n.dataHex || '(empty)'}`);
  if (n.timestampHex) parts.push(`ts=${n.timestampHex}`);
  return parts.join(' · ') || '—';
}

function renderStatus(st) {
  if (!st || typeof st !== 'object') return;
  const label = STATE_LABELS[st.state] || st.state || '未知';
  setText('stateText', label);
  setText('authText', st.authenticated ? '是' : '否');
  setText('certText', st.certState || '—');
  setText('pkiText', st.pkiMode || '—');
  setText('heartbeatText', st.lastHeartbeat && st.lastHeartbeat.timestampHex ? st.lastHeartbeat.timestampHex : '—');
  setText('uptimeText', fmtUptime(st.uptimeSeconds));

  const v = st.vehicle;
  setText('vehicleVin', v && v.vin);
  setText('vehicleImei', v && v.imei);
  setText('vehicleIccid', v && v.iccid);
  setText('vehicleIvi', v && v.iviSn);
  setText('vehicleTbox', v && v.tboxSn);

  setText('lastNotify', fmtNotify(st.lastNotify));
  setText('lastCond', fmtNotify(st.lastCond));
  setText('lastRtSet', fmtNotify(st.lastRtSet));
  setText('lastLocation', fmtNotify(st.lastLocation));
  setText('lastDiag', fmtNotify(st.lastDiag));

  if (st.authenticated) {
    setBadge('已连接 · 已认证', 'badge-ok');
  } else if (st.state === 'connected' || ['akeydown', 'csdown', 'skeydown'].includes(st.state)) {
    setBadge('已连接 · 待认证', 'badge-warn');
  } else if (st.state === 'disconnected' || st.state === 'stopped') {
    setBadge(label, 'badge-warn');
  } else {
    setBadge(label, 'badge-unknown');
  }
}

function openSettings() {
  const details = $('settings');
  if (details) details.open = true;
  if ($('apiKeyInput')) $('apiKeyInput').focus();
}

function updateKeyHint(required) {
  const hint = $('keyHint');
  if (!hint) return;
  if (state.apiKey) hint.textContent = 'API Key 已配置';
  else if (required) hint.textContent = '需要 API Key';
  else hint.textContent = '未配置 API Key';
}

async function refreshStatus(showToast = false) {
  if (state.refreshing) return false;
  state.refreshing = true;
  try {
    const { res, data } = await api('/status');
    if (res.status === 401) {
      setBadge('需要 API Key', 'badge-warn');
      updateKeyHint(true);
      openSettings();
      if (showToast) toast('需要 API Key，请在右侧“访问设置”填写', 'err');
      return false;
    }
    if (!res.ok) {
      setBadge(`HTTP ${res.status}`, 'badge-error');
      if (showToast) toast(`状态请求失败：HTTP ${res.status}`, 'err');
      return false;
    }
    renderStatus(data);
    updateKeyHint(false);
    return true;
  } catch (e) {
    setBadge('服务不可达', 'badge-error');
    if (showToast) toast('无法连接服务端：' + e.message, 'err');
    return false;
  } finally {
    state.refreshing = false;
  }
}

async function sendControl(body, confirmText) {
  if (confirmText && !window.confirm(confirmText)) return;
  if (state.busy) return;
  state.busy = true;
  try {
    const { res, data } = await api('/control', { method: 'POST', body });
    if (res.status === 401) {
      openSettings();
      updateKeyHint(true);
      toast('需要 API Key', 'err');
      log('发送失败：需要 API Key', 'err');
      return;
    }
    if (!res.ok) {
      const msg = data && data.error ? data.error : `HTTP ${res.status}`;
      toast('发送失败：' + msg, 'err');
      log('发送失败 ' + JSON.stringify(body) + ' → ' + msg, 'err');
      return;
    }
    toast('已发送', 'ok');
    log('已发送 ' + JSON.stringify(body), 'ok');
    setTimeout(() => refreshStatus(false), 250);
  } catch (e) {
    toast('发送失败：' + e.message, 'err');
    log('发送异常：' + e.message, 'err');
  } finally {
    state.busy = false;
  }
}

function parsePairs(text) {
  const tokens = String(text || '').trim().split(/[\s;]+/).filter(Boolean);
  if (!tokens.length) throw new Error('请输入 type,value 对');
  return tokens.map((tok) => {
    const parts = tok.split(/[,:]/).filter((x) => x !== '');
    if (parts.length !== 2) throw new Error(`格式错误：${tok}（应为 type,value）`);
    const t = Number(parts[0]);
    const v = Number(parts[1]);
    if (!Number.isInteger(t) || !Number.isInteger(v) || t < 0 || t > 255 || v < 0 || v > 255) {
      throw new Error(`数值超范围：${tok}（0–255）`);
    }
    return [t, v];
  });
}

function parseHex(text) {
  const s = String(text || '').replace(/0x/gi, '').replace(/[\s:_-]/g, '');
  if (!s) throw new Error('请输入 hex');
  if (!/^[0-9a-fA-F]+$/.test(s) || s.length % 2 !== 0) throw new Error('hex 格式错误（偶数长度）');
  return s.toLowerCase();
}

function bindClick(id, fn) {
  const el = $(id);
  if (el) el.addEventListener('click', fn);
}

function bindEnter(id, fn) {
  const el = $(id);
  if (el) el.addEventListener('keydown', (e) => { if (e.key === 'Enter') fn(); });
}

function init() {
  $('apiKeyInput').value = state.apiKey;
  updateKeyHint(false);

  document.querySelectorAll('[data-command]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const command = btn.dataset.command;
      const value = btn.dataset.value !== undefined ? Number(btn.dataset.value) : 1;
      sendControl({ command, value }, btn.dataset.confirm || '');
    });
  });

  document.querySelectorAll('[data-seat]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const seat = btn.dataset.seat;
      const sel = seat === 'driver' ? $('seatDriverVal') : $('seatPassengerVal');
      const value = Number(sel ? sel.value : 0);
      sendControl({ command: 'seat_' + seat, value }, btn.dataset.confirm || '');
    });
  });

  bindClick('acTempBtn', () => {
    const value = Number($('acTemp').value);
    if (!Number.isInteger(value) || value < 0 || value > 255) {
      toast('温度值需为 0–255 的整数', 'err');
      return;
    }
    sendControl({ command: 'ac_temp', value });
  });

  bindClick('condBaseBtn', () => sendControl({ cond: 'base' }));
  bindClick('locationBaseBtn', () => sendControl({ location: 'base' }));

  bindClick('condHexBtn', () => {
    try { sendControl({ cond: parseHex($('condHex').value) }); }
    catch (e) { toast(e.message, 'err'); log(e.message, 'err'); }
  });
  bindClick('locationHexBtn', () => {
    try { sendControl({ location: parseHex($('locationHex').value) }); }
    catch (e) { toast(e.message, 'err'); log(e.message, 'err'); }
  });
  bindClick('rawTlvBtn', () => {
    try { sendControl({ tlv: parsePairs($('rawTlv').value) }); }
    catch (e) { toast(e.message, 'err'); log(e.message, 'err'); }
  });
  bindClick('rtSetBtn', () => {
    try { sendControl({ rtset: parsePairs($('rtSetInput').value) }); }
    catch (e) { toast(e.message, 'err'); log(e.message, 'err'); }
  });
  bindClick('diagHexBtn', () => {
    try { sendControl({ diag: parseHex($('diagHex').value) }); }
    catch (e) { toast(e.message, 'err'); log(e.message, 'err'); }
  });

  bindEnter('condHex', () => $('condHexBtn').click());
  bindEnter('locationHex', () => $('locationHexBtn').click());
  bindEnter('rawTlv', () => $('rawTlvBtn').click());
  bindEnter('rtSetInput', () => $('rtSetBtn').click());
  bindEnter('diagHex', () => $('diagHexBtn').click());
  bindEnter('apiKeyInput', () => $('saveKeyBtn').click());

  bindClick('saveKeyBtn', async () => {
    state.apiKey = $('apiKeyInput').value.trim();
    if (state.apiKey) {
      sessionStorage.setItem(API_KEY_STORAGE, state.apiKey);
      log('API Key 已保存到本会话', 'info');
    } else {
      sessionStorage.removeItem(API_KEY_STORAGE);
      log('API Key 已清空', 'info');
    }
    updateKeyHint(false);
    toast(state.apiKey ? 'API Key 已保存' : 'API Key 已清空', 'ok');
    await refreshStatus(true);
  });

  bindClick('clearKeyBtn', async () => {
    state.apiKey = '';
    $('apiKeyInput').value = '';
    sessionStorage.removeItem(API_KEY_STORAGE);
    updateKeyHint(false);
    log('API Key 已清除', 'info');
    toast('API Key 已清除', 'ok');
    await refreshStatus(false);
  });

  bindClick('refreshBtn', () => refreshStatus(true));
  bindClick('clearLogBtn', () => { $('logList').innerHTML = ''; log('日志已清空', 'info'); });

  $('autoRefresh').addEventListener('change', (e) => {
    if (e.target.checked) refreshStatus(false);
  });

  document.addEventListener('visibilitychange', () => {
    if (!document.hidden && $('autoRefresh').checked) refreshStatus(false);
  });

  log('控制台已加载；仅限自有车辆/实验台架', 'info');
  if (state.apiKey) log('已从本会话恢复 API Key', 'info');
  refreshStatus(true);
  setInterval(() => {
    if ($('autoRefresh').checked && !document.hidden) refreshStatus(false);
  }, 2000);
}

document.addEventListener('DOMContentLoaded', init);
