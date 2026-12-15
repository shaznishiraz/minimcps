// MiniMCPs dashboard. No framework, no external requests. All text goes in
// via textContent, never innerHTML, so agent-supplied data cannot inject markup.
'use strict';

const $ = (sel) => document.querySelector(sel);
const plugDot = { pg: 'pg', gql: 'gql', ado: 'ado' };
const modeLabel = { trust_reads: 'Reads trusted', writes_wait: 'Writes need approval', strict: 'Every call needs approval' };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function dotFor(tool) {
  const p = (tool || '').split('_')[0];
  return plugDot[p] || '';
}

function ago(iso) {
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  return s < 60 ? s + 's ago' : Math.round(s / 60) + 'm ago';
}

function prettyArgs(raw) {
  try {
    const v = JSON.parse(raw);
    if (v && typeof v.sql === 'string') {
      return v.sql + (Array.isArray(v.params) && v.params.length ? '\n-- params: ' + JSON.stringify(v.params) : '');
    }
    return JSON.stringify(v, null, 2);
  } catch { return raw; }
}

async function decide(id, action, reason) {
  const res = await fetch('/api/approvals/' + encodeURIComponent(id) + '/' + action, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-MiniMCPs': '1' },
    body: JSON.stringify({ reason }),
  });
  if (!res.ok && res.status !== 404) alert('Could not record decision: ' + (await res.text()));
  refresh();
}

function renderPlugins(list) {
  const box = $('#plugins'), nav = $('#nav-plugins');
  box.replaceChildren(); nav.replaceChildren();
  if (!list.length) {
    box.append(el('div', 'card empty', 'No plugins enabled. Add one to minimcps.json, then run: minimcps test'));
    return;
  }
  for (const p of list) {
    const c = $('#tpl-plugin').content.cloneNode(true);
    if (p.enabled && plugDot[p.id]) c.querySelector('.dot').classList.add(plugDot[p.id]);
    c.querySelector('.name').textContent = p.name;
    c.querySelector('.state').textContent = p.enabled ? 'Enabled' : 'Disabled';
    c.querySelector('.target').textContent = p.target;
    box.append(c);
    const n = el('div', 'plug');
    n.append(el('span', 'dot ' + (plugDot[p.id] || '')), document.createTextNode(p.name));
    nav.append(n);
  }
}

function renderQueue(list) {
  const box = $('#queue');
  $('#pending-count').textContent = String(list.length);
  // Keep a reason the user is typing across refreshes.
  const typing = {};
  box.querySelectorAll('.approval').forEach((n) => { typing[n.dataset.id] = n.querySelector('.reason').value; });
  box.replaceChildren();
  if (!list.length) {
    box.append(el('div', 'card empty', 'Nothing waiting.'));
    return;
  }
  for (const r of list) {
    const c = $('#tpl-approval').content.cloneNode(true);
    const root = c.querySelector('.approval');
    root.dataset.id = r.id;
    const d = dotFor(r.tool);
    if (d) c.querySelector('.dot').classList.add(d);
    c.querySelector('.agent').textContent = r.agent;
    c.querySelector('.tool').textContent = r.tool;
    c.querySelector('.age').textContent = ago(r.created);
    c.querySelector('.args').textContent = prettyArgs(r.args);
    c.querySelector('.preview').textContent = r.preview || '';
    const reason = c.querySelector('.reason');
    reason.value = typing[r.id] || '';
    c.querySelector('.approve').addEventListener('click', () => decide(r.id, 'approve', reason.value));
    c.querySelector('.deny').addEventListener('click', () => decide(r.id, 'deny', reason.value));
    box.append(c);
  }
}

function renderAudit(list) {
  const body = $('#audit-rows');
  body.replaceChildren();
  if (!list.length) {
    const tr = el('tr'); const td = el('td', 'mute', 'No calls yet.'); td.colSpan = 6; tr.append(td); body.append(tr);
    return;
  }
  for (const e of list) {
    const tr = el('tr');
    const t = new Date(e.time);
    tr.append(el('td', 'm mute', t.toLocaleTimeString([], { hour12: false })));
    tr.append(el('td', '', e.agent));
    const tool = el('td', 'm nowrap');
    const d = dotFor(e.tool);
    if (d) { tool.append(el('span', 'dot inline ' + d)); }
    tool.append(document.createTextNode(e.tool));
    tr.append(tool);
    const args = el('td', 'm args', e.args || '');
    args.title = e.args || '';
    tr.append(args);
    tr.append(el('td', e.decision === 'auto' ? 'mute' : '', e.decision));
    const cls = e.outcome === 'ok' ? 'mute' : (e.outcome === 'denied' || e.outcome === 'error' || e.outcome === 'blocked' || e.outcome === 'timeout') ? 'err-t' : '';
    const label = e.outcome === 'ok' ? 'ok · ' + e.durationMs + ' ms' : e.outcome;
    const res = el('td', cls, label);
    if (e.error) res.title = e.error;
    tr.append(res);
    body.append(tr);
  }
}

async function refresh() {
  try {
    const res = await fetch('/api/state', { cache: 'no-store' });
    if (!res.ok) throw new Error(await res.text());
    const s = await res.json();
    $('#project').textContent = s.project || s.dir;
    $('#mode').textContent = modeLabel[s.mode] || s.mode;
    const on = s.plugins.filter((p) => p.enabled).length;
    $('#summary').textContent = on + ' plugin' + (on === 1 ? '' : 's') + ' · ' + s.pending.length + ' waiting';
    renderPlugins(s.plugins);
    renderQueue(s.pending);
    renderAudit(s.audit);
  } catch (err) {
    $('#summary').textContent = 'Lost connection to minimcps ui: ' + err.message;
  }
}

function initTheme() {
  const saved = localStorage.getItem('minimcps-theme');
  const light = saved ? saved === 'light' : matchMedia('(prefers-color-scheme: light)').matches;
  if (light) document.documentElement.dataset.theme = 'light';
  $('#theme').addEventListener('click', () => {
    const isLight = document.documentElement.dataset.theme === 'light';
    if (isLight) delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = 'light';
    localStorage.setItem('minimcps-theme', isLight ? 'dark' : 'light');
  });
}

initTheme();
refresh();
setInterval(refresh, 1500);
