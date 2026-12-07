/* =========================================================================
   AEGIS Main Dashboard Controller (ES Module)
   Wires KPI cards, Fleet Nodes, Live Feed + Ticker, Security Posture,
   Attack Tempo Matrix, Threat Actors, Chart.js Velocity Timeline,
   Currently Banned Ledger, SSE Stream, Auth, and WebGL Map Controls.
   ========================================================================= */
import {
  $, esc, FLAG, NCLS, THEMES, T, nq, state,
  pctCls, pctTxt, toast, copyText, fmtUptime, fmtBytes, fmtAsn, playSonar, J, postJson
} from './state.js';
import {
  initMap, renderMap, renderNodesOnMap, filteredMapPoints,
  attackFromEvent, replayArcs, clearArcs, clearFocus, clearMapSelection,
  selectActorOnMap, selectNodeOnMap, pingIpOnMap, locateIp,
  closeMapPopovers, toggleMapPopover, setCountryFilter, fitMapToThreats,
  flyToRegion, toggleGlobe, setBasemapMode, setClusterMode, rebuildStyle,
  resizeMap, toggleScrubber
} from './map.js';
import { openDrawer } from './drawer.js';

$('themeSel').value = state.theme;

/* ======================== ACTIVE RESPONSE ACTIONS ======================== */
async function loadActiveConfig() {
  try {
    state.activeResp = await J('/api/actions/config');
  } catch (_) {}
}

async function loadOpsData() {
  try {
    const [al, wl, cm, au] = await Promise.all([
      J('/api/alerts?limit=60'),
      J('/api/whitelist'),
      J('/api/commands?limit=50'),
      J('/api/audit?limit=80'),
    ]);
    state.alerts = al.alerts || [];
    state.alerts24h = al.alerts_24h || 0;
    state.alertConfig = al.config || {};
    state.whitelist = wl.whitelist || [];
    state.commands = cm.commands || [];
    state.auditLog = au.audit || [];
    updateAlertBadge();
    if ($('opsDrawer').classList.contains('on')) renderOpsDrawer();
  } catch (_) {}
}

async function runBanAction(ip, node, jail = 'sshd', reason = 'Manual SOC ban') {
  const res = await postJson('/api/actions/ban', { ip, node, jail, reason });
  if (!res.ok) {
    toast(res.data.detail || 'Ban failed');
    return false;
  }
  const st = (res.data.commands || []).map(c => `${c.node}:${c.status}`).join(', ');
  toast(`Ban dispatched for ${ip} (${st})`);
  await Promise.all([loadAll(), loadOpsData()]);
  if ($('drawer').classList.contains('on') && state.currentDrawerIp === ip) openThreatDrawer(ip);
  return true;
}

async function runUnbanAction(ip, node = 'all', reason = 'Manual SOC unban') {
  const res = await postJson('/api/actions/unban', { ip, node, reason });
  if (!res.ok) {
    toast(res.data.detail || 'Unban failed');
    return false;
  }
  const st = (res.data.commands || []).map(c => `${c.node}:${c.status}`).join(', ');
  toast(`Unban dispatched for ${ip} (${st})`);
  await Promise.all([loadAll(), loadOpsData()]);
  if ($('drawer').classList.contains('on') && state.currentDrawerIp === ip) openThreatDrawer(ip);
  return true;
}

async function runWhitelistAdd(cidr, note = 'Added from SOC console') {
  const res = await postJson('/api/whitelist', { cidr, note });
  if (!res.ok) {
    toast(res.data.detail || 'Whitelist failed');
    return false;
  }
  toast(`Whitelisted ${res.data.cidr} across fleet`);
  await Promise.all([loadAll(), loadOpsData()]);
  return true;
}

async function runWhitelistRemove(cidr) {
  const res = await postJson('/api/whitelist/remove', { cidr });
  if (!res.ok) {
    toast(res.data.detail || 'Remove failed');
    return false;
  }
  toast(`Removed ${cidr} from whitelist`);
  await loadOpsData();
  return true;
}

/* Helper to open drawer wired to map, feed & active response */
function openThreatDrawer(ip) {
  openDrawer(ip, {
    onLocate: targetIp => locateIp(targetIp, false),
    onFilterFeed: targetIp => {
      $('feedSearch').value = targetIp;
      state.feedQuery = targetIp;
      renderFeedList();
    },
    onBan: (targetIp, nd, jl) => runBanAction(targetIp, nd, jl),
    onUnban: (targetIp, nd) => runUnbanAction(targetIp, nd),
    onWhitelist: targetIp => runWhitelistAdd(targetIp, 'Whitelisted from Threat Intel Drawer'),
  });
}

/* ======================== FEED + TICKER ======================== */
function rowHtml(e) {
  const loc = esc(e.country || e.cc || 'unknown');
  const nd = e.node ? `<span class="ndot ${NCLS(e.node)}">${esc(e.node)}</span>` : '';
  const grp = (e.group_name && e.group_name !== 'auth') ? `<span class="ngrp ${esc(e.group_name)}">${esc(e.group_name)}</span>` : '';
  const jl = e.jail ? `<span class="jchip">${esc(e.jail)}</span>` : '';
  const asnTag = e.asn ? `<span class="asn-chip mono" title="${esc(fmtAsn(e.asn, e.org))}">AS${esc(e.asn)}</span>` : '';
  return `<div class="l1">
      <span class="tag ${esc(e.action)}">${esc(e.action)}</span>
      <span class="ip mono">${esc(e.ip)}</span>
      ${nd}${grp}
      <span class="tm mono">${esc((e.ts || '').slice(5, 19))}</span>
    </div>
    <div class="l2">
      <span><span class="fl">${FLAG(e.cc)}</span>${loc}${e.city ? ' · ' + esc(e.city) : ''}</span>
      ${jl}${asnTag}
    </div>`;
}

function nodeOk(e) { return state.node === 'all' || e.node === state.node; }

function feedMatches(e) {
  if (state.feedAction !== 'all' && e.action !== state.feedAction) return false;
  const q = (state.feedQuery || state.globalQuery).trim().toLowerCase();
  if (q) {
    const hay = `${e.ip || ''} ${e.country || ''} ${e.cc || ''} ${e.city || ''} ${e.jail || ''} ${e.node || ''} ${e.action || ''} ${e.asn ? 'AS' + e.asn : ''} ${e.org || ''}`.toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

function makeFeedEl(e) {
  const d = document.createElement('div');
  d.className = `ev is-${e.action || 'Ban'}`;
  d.innerHTML = rowHtml(e);
  d.onmouseenter = () => pingIpOnMap(e.ip);
  d.onmouseleave = () => { if (!state.selectedIp && !state.selectedNode) clearFocus(); };
  d.onclick = () => locateIp(e.ip, true);
  return d;
}

function renderFeedList() {
  const f = $('feed');
  f.innerHTML = '';
  const shown = state.lastEvents.filter(feedMatches);
  if (!shown.length) {
    f.innerHTML = '<div class="empty">no matching events</div>';
  } else {
    const frag = document.createDocumentFragment();
    shown.slice(0, 220).forEach(e => frag.appendChild(makeFeedEl(e)));
    f.appendChild(frag);
  }
  $('feedInfo').textContent = `${shown.length} / ${state.lastEvents.length}`;
}

function pushFeed(e) {
  state.lastEvents.unshift(e);
  if (state.lastEvents.length > 300) state.lastEvents.pop();
  if (feedMatches(e)) {
    const f = $('feed');
    if (f.firstElementChild && f.firstElementChild.classList.contains('empty')) f.innerHTML = '';
    f.prepend(makeFeedEl(e));
    while (f.children.length > 220) f.lastChild.remove();
  }
  $('feedInfo').textContent = `${state.lastEvents.filter(feedMatches).length} / ${state.lastEvents.length}`;
  buildTicker();
}

function buildTicker() {
  const items = state.lastEvents.slice(0, 36);
  if (!items.length) {
    $('track').innerHTML = '<span class="tk">no events yet — watching fleet…</span>';
    return;
  }
  const html = items.map(e => `<span class="tk" data-ip="${esc(e.ip)}"><span class="tag ${esc(e.action)}">${esc(e.action)}</span>
    <span class="ip mono">${esc(e.ip)}</span><span><span class="fl">${FLAG(e.cc)}</span>${esc(e.country || e.cc || 'unknown')}</span>
    ${e.node ? `<span class="ndot ${NCLS(e.node)}">${esc(e.node)}</span>` : ''}
    <span style="color:var(--dimmer)" class="mono">${esc((e.ts || '').slice(11, 19))}</span></span>`).join('');
  $('track').innerHTML = html + html;
  $('track').querySelectorAll('.tk[data-ip]').forEach(el => {
    el.onclick = () => locateIp(el.dataset.ip, true);
  });
}

/* ======================== KPI CARDS & SPARKLINES ======================== */
function animNum(el, to) {
  const from = parseFloat(el.dataset.v || '0');
  if (from === to) { el.textContent = Math.round(to).toLocaleString('id-ID'); return; }
  el.dataset.v = to;
  const t0 = performance.now(), dur = 580;
  (function step(t) {
    const k = Math.min(1, (t - t0) / dur), e = 1 - Math.pow(1 - k, 3);
    el.textContent = Math.round(from + (to - from) * e).toLocaleString('id-ID');
    if (k < 1) requestAnimationFrame(step);
  })(t0);
}

const CARD_ICONS = [
  '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><path d="M8.5 14.5A2.5 2.5 0 0 0 11 12c0-1.38-.5-2-1-3-1.072-2.143-.224-4.054 2-6 .5 2.5 2 4.9 4 6.5 2 1.6 3 3.5 3 5.5a7 7 0 1 1-14 0c0-1.153.433-2.294 1-3a2.5 2.5 0 0 0 2.5 2.5z"/></svg>',
  '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
  '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>',
  '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/></svg>',
];

const CARDS = [
  { k: 'CURRENTLY BANNED', get: s => s.currently_banned, c: 'var(--crit)', s: 'active firewall blocks' },
  { k: 'BANNED IN WINDOW', get: s => s.ban_window, c: 'var(--acc)', s: 'in selected window' },
  { k: 'TOTAL FOUND',      get: s => s.total_found, c: 'var(--warn)', s: 'auth / probe attempts' },
  { k: 'UNIQUE ACTORS',    get: s => s.unique_ips, c: 'var(--txt2)', s: 'distinct hostile IPs' },
  { k: 'ORIGIN COUNTRIES', get: s => (s.top_countries || []).length, c: 'var(--ok)', s: 'geo-located sources' },
];

function renderCards(s, td) {
  const host = $('cards');
  if (host.children.length !== CARDS.length) {
    host.innerHTML = CARDS.map((c, i) => `<div class="card" style="--card-c:${c.c}">
      <div class="card-head"><div class="k">${c.k}</div><div class="ico">${CARD_ICONS[i]}</div></div>
      <div class="card-valrow"><div class="v mono">0</div><span class="delta card-delta"></span></div>
      <div class="s"></div><canvas class="spark"></canvas></div>`).join('');
  }
  CARDS.forEach((c, i) => {
    const el = host.children[i];
    animNum(el.querySelector('.v'), c.get(s) ?? 0);
    el.querySelector('.v').style.color = i === 0 ? 'var(--crit-txt)' : i === 1 ? 'var(--acc-hi)' : 'var(--txt)';
    el.querySelector('.s').textContent = i === 1 ? `last ${state.win}h · total ${(s.total_ban || 0).toLocaleString('id-ID')}` : c.s;
    const dl = el.querySelector('.card-delta');
    if (i === 1 && td != null) { dl.className = 'delta card-delta ' + pctCls(td); dl.textContent = pctTxt(td); }
    else dl.textContent = '';
  });
}

function drawSparks() {
  const host = $('cards');
  const h = state.sparkHistory;
  const cols = [T().crit, T().acc, T().warn, T().neutral, T().ok];
  [...host.children].forEach((el, i) => {
    const c = el.querySelector('.spark');
    if (!c) return;
    const w = c.clientWidth || 200, ht = 28;
    c.width = w * devicePixelRatio;
    c.height = ht * devicePixelRatio;
    const x = c.getContext('2d');
    x.scale(devicePixelRatio, devicePixelRatio);
    x.clearRect(0, 0, w, ht);
    if (h.length < 2) return;
    const col = cols[i] || T().acc;
    const mx = Math.max(...h, 1), step = w / (h.length - 1);
    x.beginPath();
    h.forEach((v, j) => {
      const px = j * step, py = ht - (v / mx) * (ht - 5) - 2;
      j ? x.lineTo(px, py) : x.moveTo(px, py);
    });
    x.strokeStyle = col; x.globalAlpha = 0.65; x.lineWidth = 1.5; x.stroke();
    x.lineTo(w, ht); x.lineTo(0, ht); x.closePath();
    x.fillStyle = col; x.globalAlpha = 0.10; x.fill();
    x.globalAlpha = 1;
  });
}

function updateThreatLevel(stats, rate) {
  const active = stats.currently_banned || 0;
  const perHour = (stats.ban_window || 0) / Math.max(state.win, 1);
  let lv = 'LOW';
  if (rate >= 40 || perHour >= 30 || active >= 100) lv = 'CRITICAL';
  else if (rate >= 18 || perHour >= 12 || active >= 40) lv = 'HIGH';
  else if (rate >= 5 || perHour >= 3 || active >= 10) lv = 'ELEVATED';
  $('defcon').className = 'defcon ' + lv;
  $('defconTxt').textContent = lv;
}

/* ======================== CHART ======================== */
let chart = null;
function renderChart(series) {
  state.lastSeries = series || [];
  const t = T();
  const ctx = $('chart').getContext('2d');
  const mk = (label, data, c1, c2) => ({
    label, data, borderColor: c1, borderWidth: 2, tension: 0.32, fill: true,
    backgroundColor: g => {
      const { ctx: c, chartArea } = g.chart;
      if (!chartArea) return c2;
      const gr = c.createLinearGradient(0, chartArea.top, 0, chartArea.bottom);
      gr.addColorStop(0, c2);
      gr.addColorStop(1, 'rgba(0,0,0,0)');
      return gr;
    },
    pointRadius: 0, pointHoverRadius: 4, pointHoverBackgroundColor: c1,
  });
  const d = {
    labels: state.lastSeries.map(s => s.t.slice(5)),
    datasets: [
      mk('Found', state.lastSeries.map(s => s.Found), t.chartFound, t.chartFoundFill),
      mk('Banned', state.lastSeries.map(s => s.Ban), t.chartBan, t.chartBanFill),
    ],
  };
  if (chart) chart.destroy();
  chart = new Chart(ctx, {
    type: 'line',
    data: d,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 360 },
      interaction: { mode: 'index', intersect: false },
      plugins: {
        legend: { labels: { color: t.chartTick, boxWidth: 9, boxHeight: 9, usePointStyle: true, pointStyle: 'circle', font: { size: 10, family: 'Inter' } } },
        tooltip: { backgroundColor: t.tipBg, borderColor: t.tipBorder, borderWidth: 1, padding: 9, titleColor: t.tipTitle, bodyColor: t.tipBody },
      },
      scales: {
        x: { ticks: { color: t.chartTick, maxTicksLimit: 10, font: { size: 9.5, family: 'JetBrains Mono' } }, grid: { color: t.chartGrid }, border: { display: false } },
        y: { ticks: { color: t.chartTick, precision: 0, font: { size: 9.5, family: 'JetBrains Mono' } }, grid: { color: t.chartGrid }, border: { display: false }, beginAtZero: true },
      },
    },
  });
}

/* ======================== FLEET NODES ======================== */
function renderNodes(nodes) {
  state.nodes = nodes || [];
  const strip = $('nodestrip');
  strip.innerHTML = state.nodes.map(n => {
    const ban = (n.payload && n.payload.jails || []).reduce((a, j) => a + (j.currently_banned || 0), 0);
    const jl = (n.jail_list || '').split(',').filter(Boolean);
    const sel = (state.node === n.node) ? ' sel' : '';
    return `<div class="ncard${sel}" data-node="${esc(n.node)}">
      <div class="nh">
        <span class="ndot ${NCLS(n.node)}">${esc(n.node)}</span>
        <span class="host">${esc(n.host || '')}</span>
        <em class="${n.online ? 'up' : 'down'}">${n.online ? 'ONLINE' : 'OFFLINE'}</em>
        ${n.lat != null && n.lon != null ? `<button class="nloc" data-loc="${esc(n.node)}" title="Focus node on map">◎</button>` : ''}
      </div>
      <div class="nk">${jl.length ? jl.map(j => `<span class="jchip">${esc(j)}</span>`).join('') : '<span class="jchip">no active jails</span>'}</div>
      <div class="nv">
        <span class="mono">${(n.events || 0).toLocaleString('id-ID')}<small>EVENTS</small></span>
        <span class="mono" style="color:var(--crit-txt)">${n.active_bans || 0}<small>BANNED</small></span>
        <span class="mono" style="color:var(--acc-hi)">${ban}<small>LIVE F2B</small></span>
      </div></div>`;
  }).join('') || '<div class="empty">no nodes registered yet</div>';

  strip.querySelectorAll('.ncard').forEach(el => {
    el.onclick = () => {
      const v = el.dataset.node;
      state.node = (state.node === v) ? 'all' : v;
      $('nodeSel').value = state.node;
      loadAll();
    };
  });
  strip.querySelectorAll('.nloc').forEach(btn => {
    btn.onclick = e => {
      e.stopPropagation();
      const target = state.nodes.find(x => x.node === btn.dataset.loc);
      if (target) selectNodeOnMap(target, true);
    };
  });

  renderNodesOnMap();

  const sel = $('nodeSel'), cur = state.node;
  sel.innerHTML = '<option value="all">ALL NODES</option>' +
    state.nodes.map(n => `<option value="${esc(n.node)}">${esc(n.node)}${n.online ? '' : ' (offline)'}</option>`).join('');
  sel.value = cur;
}

/* ======================== ANALYTICS PANELS ======================== */
function renderPosture(p) {
  const box = $('posture'), lv = { A: 'var(--ok)', B: 'var(--warn)', C: 'var(--acc)', D: 'var(--crit)' };
  $('postGrade').innerHTML = `<span style="color:${lv[p.grade] || 'var(--dim)'};font-weight:800">${esc(p.grade)} · ${p.overall}/100</span>`;
  box.innerHTML = (p.posture || []).map(n => `
    <div class="prow" data-node="${esc(n.node)}">
      <div class="ring" style="--p:${n.score};background:conic-gradient(${n.online ? (lv[n.grade] || 'var(--acc)') : 'var(--dimmer)'} calc(${n.score}*1%),var(--ring-track) 0)">
        <b class="mono">${n.score}</b></div>
      <div>
        <div class="pn">${esc(n.node)} ${n.online ? '' : '<span class="badge-mini">OFFLINE</span>'}</div>
        <div class="pm">${n.bans} bans · ${n.unique} IPs · ${n.active_bans} active
          <span class="delta ${pctCls(n.delta_pct)}">${pctTxt(n.delta_pct)}</span></div>
      </div>
      <div class="grade ${esc(n.grade)}">${esc(n.grade)}</div>
    </div>`).join('') || '<div class="empty">no posture data</div>';
  box.querySelectorAll('.prow').forEach(el => {
    el.onclick = () => {
      const nd = el.dataset.node;
      state.node = (state.node === nd) ? 'all' : nd;
      $('nodeSel').value = state.node;
      loadAll();
    };
  });
}

function renderHeatmap(h) {
  state.lastHm = h;
  if (!h) return;
  const pc = h.peak || 1, box = $('heatmap'), ramp = T().hmRamp;
  const shade = v => {
    if (!v) return T().hmZero;
    const t = Math.min(1, v / pc);
    const idx = Math.min(ramp.length - 1, Math.floor(t * ramp.length));
    return ramp[idx];
  };
  let html = '<div class="hmrow hmhead"><span class="hl"></span>';
  for (let i = 0; i < 24; i++) html += `<span class="hmcell mono">${i % 6 === 0 ? String(i).padStart(2, '0') : ''}</span>`;
  html += '</div>';
  (h.days || []).forEach((d, i) => {
    html += `<div class="hmrow"><span class="hl mono">${esc(d.slice(5))}</span>`;
    (h.cells[i] || []).forEach((v, hh) => {
      html += `<span class="hmcell" style="background:${shade(v)}" title="${esc(d)} ${String(hh).padStart(2, '0')}:00 — ${v} ban"></span>`;
    });
    html += '</div>';
  });
  box.innerHTML = html || '<div class="empty">no data</div>';
  const pk = h.peak_cell;
  $('hmInfo').textContent = `${h.total} bans · 7d` + (pk ? ` · peak ${pk.count} @ ${pk.day.slice(5)} ${String(pk.hour).padStart(2, '0')}:00` : '');
  $('hmLegend').innerHTML = '<span>low</span>' + ramp.map(bg => `<i style="background:${bg}"></i>`).join('') + '<span>critical</span>';
}

function renderAttackers(a) {
  const box = $('attackers');
  box.innerHTML = (a.attackers || []).map(x => {
    const g = x.geo || {};
    return `<div class="atk" data-ip="${esc(x.ip)}">
      <div class="a1">
        <span class="fl">${FLAG(g.cc)}</span>
        <span class="aip mono">${esc(x.ip)}</span>
        ${x.active ? '<span class="badge-mini">ACTIVE</span>' : ''}
        <span class="tbar"><i style="width:${x.threat}%"></i></span>
        <span class="mono" style="font-size:10px;font-weight:800;color:${x.threat >= 70 ? 'var(--crit-txt)' : 'var(--warn-txt)'}">${x.threat}</span>
      </div>
      <div class="a2">
        <span><b style="color:var(--crit-txt)">${x.bans}</b> bans</span>
        <span>${x.active_days}d active</span>
        <span>${x.node_spread} node</span>
        <span>${x.jail_spread} jail</span>
        <span>${esc(g.country || '?')}</span>
        ${g.asn ? `<span class="mono" style="color:var(--txt2)">AS${esc(g.asn)}</span>` : ''}
      </div></div>`;
  }).join('') || '<div class="empty">no threat actors yet</div>';
  $('atkInfo').textContent = `${(a.attackers || []).length} profiles · ${a.window_hours}h`;
  box.querySelectorAll('.atk').forEach(el => {
    el.onmouseenter = () => pingIpOnMap(el.dataset.ip);
    el.onmouseleave = () => { if (!state.selectedIp && !state.selectedNode) clearFocus(); };
    el.onclick = () => locateIp(el.dataset.ip, true);
  });
}

function renderBannedTable() {
  const q = (state.banQuery || state.globalQuery).trim().toLowerCase();
  const list = (state.bannedList || []).filter(b => {
    if (!q) return true;
    return `${b.ip} ${b.node || ''} ${b.country || ''} ${b.cc || ''} ${b.city || ''} ${b.asn ? 'AS' + b.asn : ''} ${b.org || ''}`.toLowerCase().includes(q);
  });
  const canAct = !!(state.activeResp && state.activeResp.enabled);
  $('banned').innerHTML = list.map(b => {
    const asnTxt = fmtAsn(b.asn, b.org);
    return `<tr class="clickrow" data-ip="${esc(b.ip)}">
    <td class="ip mono" style="color:var(--crit-txt)">${esc(b.ip)}</td>
    <td><span class="ndot ${NCLS(b.node)}">${esc(b.node || '—')}</span></td>
    <td><span class="fl">${FLAG(b.cc)}</span>${esc(b.country || b.cc || '?')}</td>
    <td>${asnTxt ? `<span class="asn-chip mono" title="${esc(asnTxt)}">${esc(asnTxt)}</span>` : '<span class="geo">—</span>'}</td>
    <td class="geo">${esc(b.city || '—')}</td>
    <td class="geo mono">${esc((b.since || '').slice(5, 16))}</td>
    <td>${canAct ? `<button class="row-act" data-unban-ip="${esc(b.ip)}" data-unban-node="${esc(b.node || 'all')}" title="Unban IP">UNBAN</button>` : '<span class="geo">—</span>'}</td></tr>`;
  }).join('')
    || '<tr><td colspan="7" class="empty">no active bans matching filter</td></tr>';
  $('banInfo').textContent = `${list.length} active`;
  $('banned').querySelectorAll('tr[data-ip]').forEach(tr => {
    tr.onclick = () => locateIp(tr.dataset.ip, true);
  });
  $('banned').querySelectorAll('[data-unban-ip]').forEach(btn => {
    btn.onclick = e => {
      e.stopPropagation();
      runUnbanAction(btn.dataset.unbanIp, btn.dataset.unbanNode);
    };
  });
}

/* ======================== ORIGIN INTELLIGENCE (COUNTRIES / ASNs) ======================== */
let _lastTrendMap = {};
function renderOriginPanel() {
  const host = $('cc');
  if (state.originTab === 'asns') {
    const asns = state.topAsns || [];
    const mx = Math.max(1, ...asns.map(a => a.count));
    host.innerHTML = asns.map(a => {
      const label = fmtAsn(a.asn, a.org);
      const qVal = `AS${a.asn}`;
      const isAct = state.globalQuery.trim().toUpperCase() === qVal;
      return `<div class="ccrow${isAct ? ' active-cc' : ''}" data-asn="${esc(qVal)}" title="Click to hunt ${esc(label)}">
        <span class="mono" style="font-size:9px;color:var(--acc);font-weight:700">ASN</span>
        <span style="min-width:0"><span style="color:var(--txt);display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(label)}</span>
        <span style="font-size:9px;color:var(--dim)">${a.ips} IP${a.ips > 1 ? 's' : ''}</span>
        <span class="bar"><i style="width:${Math.max(4, a.count / mx * 100)}%"></i></span></span>
        <b class="mono">${a.count}</b></div>`;
    }).join('') || '<div class="empty">no ASN data (install F2B_ASN_MMDB)</div>';
    host.querySelectorAll('.ccrow[data-asn]').forEach(el => {
      el.onclick = () => {
        const val = el.dataset.asn;
        const next = state.globalQuery.trim().toUpperCase() === val ? '' : val;
        $('globalSearch').value = next;
        state.globalQuery = next;
        $('gsearchBox').classList.toggle('has-val', !!next);
        renderMap();
        renderFeedList();
        renderBannedTable();
        renderOriginPanel();
        toast(next ? `Filtering fleet by ${next}` : 'ASN filter cleared');
      };
    });
    return;
  }

  const cc = state.topCountries || [];
  const mx = Math.max(1, ...cc.map(c => c.count));
  host.innerHTML = cc.map(c => {
    const dl = _lastTrendMap[c.cc];
    const activeCls = state.mapCountry === (c.cc || '').toUpperCase() ? ' active-cc' : '';
    return `<div class="ccrow${activeCls}" data-cc="${esc((c.cc || '').toUpperCase())}" data-name="${esc(c.country || c.cc || '?')}">
      <span>${FLAG(c.cc)}</span>
      <span><span style="color:var(--txt)">${esc(c.country || c.cc || '?')}</span>
      <span class="delta ${pctCls(dl)}" style="font-size:9px">${dl == null ? '' : pctTxt(dl)}</span>
      <span class="bar"><i style="width:${Math.max(4, c.count / mx * 100)}%"></i></span></span>
      <b class="mono">${c.count}</b></div>`;
  }).join('') || '<div class="empty">no geo data</div>';
  host.querySelectorAll('.ccrow[data-cc]').forEach(el => {
    el.onclick = () => setCountryFilter(el.dataset.cc, el.dataset.name);
  });
}

/* ======================== SOC OPERATIONS DRAWER (ALERTS & EXPORTS) ======================== */
let _feedFmt = 'plain';
let _feedActiveOnly = true;

function updateAlertBadge() {
  const b = $('alertBadge');
  if (!b) return;
  const n = state.alerts24h || 0;
  b.textContent = n > 99 ? '99+' : String(n);
  b.classList.toggle('on', n > 0);
}

async function loadAlerts() {
  try {
    const d = await J('/api/alerts?limit=60');
    state.alerts = d.alerts || [];
    state.alerts24h = d.alerts_24h || 0;
    state.alertConfig = d.config || {};
    updateAlertBadge();
    if ($('opsDrawer').classList.contains('on') && state.opsTab === 'alerts') {
      renderOpsDrawer();
    }
  } catch (_) {}
}

function buildExportUrl(kind, extra = {}) {
  const params = new URLSearchParams();
  params.set('hours', String(state.win));
  if (state.node !== 'all') params.set('node', state.node);
  Object.entries(extra).forEach(([k, v]) => params.set(k, String(v)));
  return `/api/export/${kind}?${params.toString()}`;
}

function renderOpsDrawer() {
  const body = $('opsBody');
  $('opsTabs').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.opstab === state.opsTab));
  const ar = state.activeResp || {};

  if (state.opsTab === 'response') {
    const nodeOpts = [
      `<option value="all">ALL NODES (${(state.nodes || []).length || 1})</option>`,
      ...(state.nodes || []).map(n => `<option value="${esc(n.node)}">${esc(n.node)}${n.online ? '' : ' (offline)'}</option>`),
    ].join('');
    body.innerHTML = `
      <div class="ops-ch-row">
        <span class="ch-pill ${ar.enabled ? 'on' : ''}"><i></i>ACTIVE RESPONSE: ${ar.enabled ? (ar.dry_run ? 'DRY-RUN' : 'ENABLED') : 'READ-ONLY'}</span>
        ${ar.client_ip ? `<span class="mono" style="font-size:9.5px;color:var(--dim);margin-left:auto">Operator IP: ${esc(ar.client_ip)}</span>` : ''}
      </div>
      ${!ar.enabled ? `<div style="font-size:11px;color:var(--warn-txt);background:var(--warn-soft);border:1px solid var(--warn-line);border-radius:5px;padding:8px 10px">${esc(ar.reason || 'Disabled')}</div>` : ''}
      <div class="ops-form">
        <div class="d-sec-title" style="margin-bottom:2px">Manual Ban / Unban Dispatch</div>
        <div class="ops-field">
          <label for="actIp">Target IP Address</label>
          <input class="ops-input mono" id="actIp" type="text" placeholder="e.g. 203.0.113.42" autocomplete="off" spellcheck="false">
        </div>
        <div class="ops-grid2">
          <div class="ops-field">
            <label for="actNode">Node Scope</label>
            <select class="ops-input" id="actNode">${nodeOpts}</select>
          </div>
          <div class="ops-field">
            <label for="actJail">Fail2ban Jail</label>
            <input class="ops-input mono" id="actJail" type="text" value="sshd" placeholder="sshd">
          </div>
        </div>
        <div class="ops-field">
          <label for="actReason">Audit Reason</label>
          <input class="ops-input" id="actReason" type="text" placeholder="Incident ticket / reason (recorded in audit log)">
        </div>
        <div class="d-actions">
          <button class="insp-btn danger" id="btnExecBan" ${ar.enabled ? '' : 'disabled'}>BAN IP</button>
          <button class="insp-btn okbtn" id="btnExecUnban" ${ar.enabled ? '' : 'disabled'}>UNBAN IP</button>
        </div>
      </div>
      <div>
        <div class="d-sec-title">Command Queue (${(state.commands || []).length})</div>
        <div class="d-tl" style="max-height:calc(100vh - 410px)">
          ${(state.commands || []).map(cm => `
            <div class="al-card sev-${cm.status === 'done' ? 'info' : cm.status === 'failed' ? 'critical' : 'medium'}">
              <div class="al-top">
                <span class="mono" style="font-size:9.5px;color:var(--dim)">#${cm.id}</span>
                <span class="tag ${cm.action === 'ban' ? 'Ban' : cm.action === 'unban' ? 'Unban' : 'Found'}">${esc(cm.action)}</span>
                <span class="al-title mono">${esc(cm.target)}</span>
                <span class="st-chip ${esc(cm.status)}" style="margin-left:auto">${esc(cm.status)}</span>
              </div>
              <div class="al-detail mono" style="font-size:10px">${esc(cm.result || '—')}</div>
              <div class="al-meta">
                <span class="ndot ${NCLS(cm.node)}">${esc(cm.node)}</span>
                <span class="jchip">${esc(cm.jail)}</span>
                <span>by ${esc(cm.actor || 'operator')}</span>
                <span class="mono" style="margin-left:auto">${esc(cm.ts || '')}</span>
              </div>
            </div>`).join('') || '<div class="empty">no active-response commands queued yet</div>'}
        </div>
      </div>`;
    if (ar.enabled) {
      $('btnExecBan').onclick = async () => {
        const ip = $('actIp').value.trim();
        if (!ip) { toast('Enter target IP address'); return; }
        const ok = await runBanAction(ip, $('actNode').value, $('actJail').value.trim() || 'sshd', $('actReason').value.trim() || 'Manual SOC ban');
        if (ok) $('actIp').value = '';
      };
      $('btnExecUnban').onclick = async () => {
        const ip = $('actIp').value.trim();
        if (!ip) { toast('Enter target IP address'); return; }
        const ok = await runUnbanAction(ip, $('actNode').value, $('actReason').value.trim() || 'Manual SOC unban');
        if (ok) $('actIp').value = '';
      };
    }
    return;
  }

  if (state.opsTab === 'whitelist') {
    body.innerHTML = `
      <div class="ops-form">
        <div class="d-sec-title" style="margin-bottom:2px">Add Protected IP / CIDR to Fleet Whitelist</div>
        <div class="ops-grid2">
          <div class="ops-field">
            <label for="wlCidr">IP or CIDR</label>
            <input class="ops-input mono" id="wlCidr" type="text" placeholder="10.0.0.0/8 or 1.2.3.4" autocomplete="off">
          </div>
          <div class="ops-field">
            <label for="wlNote">Label / Note</label>
            <input class="ops-input" id="wlNote" type="text" placeholder="Office VPN / Monitor">
          </div>
        </div>
        <button class="insp-btn primary" id="btnAddWl" ${ar.enabled ? '' : 'disabled'}>+ ADD TO FLEET WHITELIST</button>
      </div>
      <div>
        <div class="d-sec-title">Protected Entries (${(state.whitelist || []).length})</div>
        <div class="d-tl" style="max-height:calc(100vh - 300px)">
          ${(state.whitelist || []).map(w => `
            <div class="al-card sev-info">
              <div class="al-top">
                <span class="al-title mono">${esc(w.cidr)}</span>
                ${ar.enabled ? `<button class="row-act del" data-wl-del="${esc(w.cidr)}" style="margin-left:auto">REMOVE</button>` : ''}
              </div>
              <div class="al-detail">${esc(w.note || 'Trusted address')}</div>
              <div class="al-meta">
                <span>added by ${esc(w.added_by || 'operator')}</span>
                <span class="mono" style="margin-left:auto">${esc(w.ts || '')} UTC</span>
              </div>
            </div>`).join('') || '<div class="empty">no whitelist entries configured</div>'}
        </div>
      </div>`;
    if (ar.enabled) {
      $('btnAddWl').onclick = async () => {
        const cidr = $('wlCidr').value.trim();
        if (!cidr) { toast('Enter IP or CIDR'); return; }
        const ok = await runWhitelistAdd(cidr, $('wlNote').value.trim() || 'Trusted address');
        if (ok) { $('wlCidr').value = ''; $('wlNote').value = ''; }
      };
      body.querySelectorAll('[data-wl-del]').forEach(btn => {
        btn.onclick = () => runWhitelistRemove(btn.dataset.wlDel);
      });
    }
    return;
  }

  if (state.opsTab === 'audit') {
    body.innerHTML = `
      <div>
        <div class="d-sec-title">Immutable SOC Audit Trail (${(state.auditLog || []).length})</div>
        <div class="d-tl" style="max-height:calc(100vh - 170px)">
          ${(state.auditLog || []).map(a => `
            <div class="al-card sev-${a.status === 'done' ? 'info' : a.status === 'failed' ? 'critical' : 'medium'}">
              <div class="al-top">
                <span class="jchip mono">${esc(a.actor || 'operator')}</span>
                <span class="tag ${a.action === 'ban' ? 'Ban' : a.action === 'unban' ? 'Unban' : 'Found'}">${esc(a.action)}</span>
                <span class="al-title mono">${esc(a.target)}</span>
                <span class="st-chip ${esc(a.status)}" style="margin-left:auto">${esc(a.status)}</span>
              </div>
              <div class="al-detail">${esc(a.reason || '')}${a.detail ? ' · ' + esc(a.detail) : ''}</div>
              <div class="al-meta">
                <span class="ndot ${NCLS(a.node)}">${esc(a.node)}</span>
                <span class="jchip">${esc(a.jail || 'all')}</span>
                <span class="mono" style="margin-left:auto">${esc(a.ts || '')} UTC</span>
              </div>
            </div>`).join('') || '<div class="empty">no operator actions recorded yet</div>'}
        </div>
      </div>`;
    return;
  }

  if (state.opsTab === 'feeds') {
    const blkRel = buildExportUrl('blocklist.txt', { active_only: _feedActiveOnly ? 1 : 0, format: _feedFmt });
    const blkFull = `${location.origin}${blkRel}`;
    const csvRel = buildExportUrl('iocs.csv', { active_only: _feedActiveOnly ? 1 : 0 });
    const jsonRel = buildExportUrl('iocs.json', { active_only: _feedActiveOnly ? 1 : 0, download: 1 });
    body.innerHTML = `
      <div>
        <div class="d-sec-title">Export Scope</div>
        <div class="pop-grid2">
          <button class="chip ${_feedActiveOnly ? 'on' : ''}" id="opsScopeAct">ACTIVE BANS ONLY</button>
          <button class="chip ${!_feedActiveOnly ? 'on' : ''}" id="opsScopeWin">ALL IN WINDOW (${state.win}H)</button>
        </div>
      </div>
      <div>
        <div class="d-sec-title">IOC Intelligence Bundles</div>
        <div class="d-actions">
          <a class="insp-btn primary" href="${esc(csvRel)}" download>⬇ DOWNLOAD CSV</a>
          <a class="insp-btn" href="${esc(jsonRel)}" download>⬇ DOWNLOAD JSON</a>
        </div>
      </div>
      <div>
        <div class="d-sec-title">Firewall Blocklist Format</div>
        <div class="pop-grid2">
          <button class="chip ${_feedFmt === 'plain' ? 'on' : ''}" data-ffmt="plain">PLAIN IP (pfSense / CrowdSec)</button>
          <button class="chip ${_feedFmt === 'mikrotik' ? 'on' : ''}" data-ffmt="mikrotik">MIKROTIK ROUTEROS</button>
          <button class="chip ${_feedFmt === 'nginx' ? 'on' : ''}" data-ffmt="nginx">NGINX DENY</button>
          <button class="chip ${_feedFmt === 'nft' ? 'on' : ''}" data-ffmt="nft">NFTABLES SET</button>
        </div>
      </div>
      <div>
        <div class="d-sec-title">Headless Poll URL (Cron / Firewall Sync)</div>
        <div class="feed-url-box mono" id="opsFeedUrl">${esc(blkFull)}</div>
        <div class="d-actions" style="margin-top:8px">
          <button class="insp-btn primary" id="opsCopyUrl">COPY FEED URL</button>
          <a class="insp-btn" href="${esc(blkRel)}" target="_blank" rel="noopener noreferrer">PREVIEW RAW ↗</a>
        </div>
        <div style="font-size:10px;color:var(--dim);margin-top:8px;line-height:1.5">
          Set <code class="mono">F2B_FEED_TOKEN</code> in <code class="mono">.env</code> so MikroTik, pfSense, or NGINX can poll this URL with <code class="mono">Authorization: Bearer &lt;token&gt;</code> even when dashboard login is enabled.
        </div>
      </div>`;
    $('opsScopeAct').onclick = () => { _feedActiveOnly = true; renderOpsDrawer(); };
    $('opsScopeWin').onclick = () => { _feedActiveOnly = false; renderOpsDrawer(); };
    body.querySelectorAll('[data-ffmt]').forEach(b => {
      b.onclick = () => { _feedFmt = b.dataset.ffmt; renderOpsDrawer(); };
    });
    $('opsCopyUrl').onclick = () => copyText(blkFull);
    return;
  }

  const cfg = state.alertConfig || {};
  body.innerHTML = `
    <div>
      <div class="d-sec-title">Configured Notification Channels</div>
      <div class="ops-ch-row">
        <span class="ch-pill ${cfg.telegram ? 'on' : ''}"><i></i>TELEGRAM</span>
        <span class="ch-pill ${cfg.discord ? 'on' : ''}"><i></i>DISCORD</span>
        <span class="ch-pill ${cfg.webhook ? 'on' : ''}"><i></i>WEBHOOK</span>
        <button class="insp-btn primary" id="btnTestAlert" style="flex:0 0 auto;margin-left:auto;padding:4px 10px">SEND TEST ALERT</button>
      </div>
      <div class="mono" style="font-size:9.5px;color:var(--dim);margin-top:7px">
        Spike ≥${cfg.spike_threshold ?? 15}/5m · Repeat ≥${cfg.repeat_threshold ?? 5}/24h · Offline &gt;${cfg.offline_sec ?? 300}s · Cooldown ${cfg.cooldown_sec ?? 300}s
      </div>
    </div>
    <div>
      <div class="d-sec-title">Alert History (${(state.alerts || []).length} recorded · ${state.alerts24h || 0} in 24h)</div>
      <div class="d-tl" style="max-height:calc(100vh - 250px)">
        ${(state.alerts || []).map(a => `
          <div class="al-card sev-${esc(a.severity || 'info')}">
            <div class="al-top">
              <span class="tag ${a.severity === 'critical' ? 'Ban' : a.severity === 'info' ? 'Unban' : 'Found'}">${esc((a.severity || 'info').toUpperCase())}</span>
              <span class="jchip">${esc((a.kind || 'alert').toUpperCase())}</span>
              <span class="al-title">${esc(a.title)}</span>
            </div>
            <div class="al-detail">${esc(a.detail)}</div>
            <div class="al-meta">
              <span class="mono">${esc(a.ts || '')} UTC</span>
              ${a.node ? `<span class="ndot ${NCLS(a.node)}">${esc(a.node)}</span>` : ''}
              ${a.ip ? `<button class="exp-btn mono" data-alip="${esc(a.ip)}">${esc(a.ip)} ◎</button>` : ''}
              <span class="mono" style="margin-left:auto">${esc(a.channels || 'local')} · ${esc(a.status || 'logged')}</span>
            </div>
          </div>`).join('') || '<div class="empty">no alerts triggered yet — monitoring fleet thresholds</div>'}
      </div>
    </div>`;

  const tb = $('btnTestAlert');
  if (tb) {
    tb.onclick = async () => {
      tb.disabled = true;
      tb.textContent = 'SENDING…';
      try {
        const r = await fetch('/api/alerts/test', { method: 'POST' });
        const d = await r.json().catch(() => ({}));
        if (r.ok && d.alert) {
          toast(`Test alert ${d.alert.status} (${d.alert.channels})`);
          await loadAlerts();
        } else {
          toast(d.detail || 'Test alert rate-limited');
        }
      } catch (_) {
        toast('Failed to dispatch test alert');
      } finally {
        tb.disabled = false;
        tb.textContent = 'SEND TEST ALERT';
      }
    };
  }
  body.querySelectorAll('[data-alip]').forEach(btn => {
    btn.onclick = () => {
      $('opsDrawer').classList.remove('on');
      locateIp(btn.dataset.alip, true);
    };
  });
}

function openOpsDrawer(tab = 'alerts') {
  state.opsTab = tab;
  $('opsDrawer').classList.add('on');
  renderOpsDrawer();
  loadOpsData();
}

/* ======================== MAIN DATA LOADER ======================== */
function feedUrl() {
  const base = state.feedAction === 'Found' ? '/api/feed?limit=150&action=Found' : '/api/feed?limit=150';
  return nq(base);
}

async function loadFeed() {
  try {
    const feed = await J(feedUrl());
    state.lastEvents = (feed.events || []).slice().reverse();
    renderFeedList();
    if (state.feedAction !== 'Found') buildTicker();
  } catch (_) {}
}

let initialReplayed = false;
async function loadAll() {
  const h = state.win;
  let stats, mapd, maptl, feed, hist, banned, topip, nd, post, hm, atk, trn;
  try {
    [stats, mapd, maptl, feed, hist, banned, topip, nd, post, hm, atk, trn] = await Promise.all([
      J(nq(`/api/stats?hours=${h}`)),
      J(nq(`/api/map?hours=${h}`)),
      J(nq(`/api/map/timeline?hours=${h}&limit=600`)),
      J(feedUrl()),
      J(nq(`/api/history?hours=${h}&bucket_min=${h <= 6 ? 15 : h <= 24 ? 60 : 240}`)),
      J(nq('/api/banned')),
      J(nq(`/api/top-ips?limit=15&hours=${h}`)),
      J('/api/nodes'),
      J('/api/posture?hours=' + h),
      J('/api/heatmap?days=7' + (state.node === 'all' ? '' : '&node=' + encodeURIComponent(state.node))),
      J(nq('/api/attackers?limit=12&hours=720')),
      J(nq(`/api/trend?hours=${h}`)),
    ]);
  } catch (_) { return; }

  state.mapPts = mapd.points || [];
  state.mapTimeline = (maptl && maptl.events) || [];
  state.timelineMin = (maptl && maptl.min_epoch) || 0;
  state.timelineMax = (maptl && maptl.max_epoch) || 0;
  state.bannedList = banned.banned || [];

  renderNodes(nd.nodes);
  renderPosture(post);
  renderHeatmap(hm);
  renderAttackers(atk);

  $('host').textContent = state.node === 'all'
    ? `${state.nodes.length} NODES · ${stats.host}`
    : `NODE: ${state.node.toUpperCase()}`;
  renderCards(stats, trn.total_delta_pct);
  renderMap();

  if (!initialReplayed && state.mapPts.length) {
    initialReplayed = true;
    replayArcs(state.mapPts, 10, false);
  }
  renderChart(hist.series || []);

  let tb = 0;
  const jails = [];
  Object.entries(stats.f2b_live || {}).forEach(([ndn, arr]) => {
    (arr || []).forEach(j => { tb += (j.total_banned || 0); if (j.present) jails.push(`${ndn}:${j.jail}`); });
  });
  $('fver').textContent = `v2 · ${tb.toLocaleString('id-ID')} total bans`;
  $('jail').textContent = jails.length ? jails.join(' · ') : '—';

  state.lastEvents = (feed.events || []).slice().reverse();
  renderFeedList();
  buildTicker();
  renderBannedTable();

  $('topip').innerHTML = (topip.ips || []).map(i => {
    const g = i.geo || {};
    return `<tr class="clickrow" data-ip="${esc(i.ip)}">
      <td class="ip mono">${esc(i.ip)}${i.banned ? ' <span class="tag Ban">BAN</span>' : ''}</td>
      <td class="mono" style="font-weight:700">${i.n}</td>
      <td class="geo"><span class="fl">${FLAG(g.cc)}</span>${esc(g.country || g.cc || '?')}</td></tr>`;
  }).join('') || '<tr><td colspan="3" class="empty">no data</td></tr>';
  $('topip').querySelectorAll('tr[data-ip]').forEach(tr => {
    tr.onmouseenter = () => pingIpOnMap(tr.dataset.ip);
    tr.onmouseleave = () => { if (!state.selectedIp && !state.selectedNode) clearFocus(); };
    tr.onclick = () => locateIp(tr.dataset.ip, true);
  });

  const trMap = {};
  (trn.countries || []).forEach(c => { trMap[c.cc] = c.delta_pct; });
  _lastTrendMap = trMap;
  state.topCountries = stats.top_countries || [];
  state.topAsns = stats.top_asns || [];
  renderOriginPanel();

  const dbm = stats.db || {};
  state.alerts24h = dbm.alerts_24h ?? state.alerts24h;
  updateAlertBadge();
  const retTxt = dbm.retention_days ? `${dbm.retention_days}d` : '∞';
  $('dbInfo').textContent = `DB: ${fmtBytes(dbm.db_size_bytes)} · RET: ${retTxt} · ASN: ${stats.asn_ok ? 'OK' : 'OFF'}`;

  const bm = hist.bucket_min || 15;
  const last = (hist.series || []).slice(-1).reduce((a, s) => a + s.Found + s.Ban, 0);
  $('rateLbl').textContent = bm >= 60 ? `${last}/${Math.round(bm / 60)}H` : `${last}/${bm}M`;
  updateThreatLevel(stats, last);
  const td = trn.total_delta_pct;
  $('tlInfo').innerHTML = `found vs banned · <span class="delta ${pctCls(td)}">${pctTxt(td)}</span> vs prev window`;
  state.sparkHistory.push(last);
  if (state.sparkHistory.length > 40) state.sparkHistory.shift();
  drawSparks();

  $('uptime').textContent = `${stats.host} · window ${state.win}h · uptime ${fmtUptime(stats.uptime_s)}`;
}

/* ======================== THEME SWITCHER ======================== */
function applyTheme(name) {
  if (!THEMES[name]) return;
  state.theme = name;
  localStorage.setItem('aegis_theme', name);
  document.documentElement.setAttribute('data-theme', name);
  rebuildStyle();
  if (state.lastSeries.length) renderChart(state.lastSeries);
  if (state.lastHm) renderHeatmap(state.lastHm);
  drawSparks();
  toast('Theme: ' + name.toUpperCase());
}
$('themeSel').onchange = e => applyTheme(e.target.value);

/* ======================== SSE REALTIME STREAM ======================== */
let _refreshTimer = null;
function connect() {
  const es = new EventSource('/api/stream');
  es.onopen = () => {
    $('dot').className = 'pulse';
    $('liveWrap').classList.remove('off');
    $('lbl').textContent = 'LIVE';
  };
  es.onerror = () => {
    $('dot').className = 'pulse off';
    $('liveWrap').classList.add('off');
    $('lbl').textContent = 'RECONNECTING';
    fetch('/api/auth/me').then(r => r.json()).then(a => {
      if (a.auth_enabled && !a.authenticated) { es.close(); location.replace('/login'); }
    }).catch(() => {});
  };
  es.onmessage = ev => {
    if (state.paused) return;
    let m;
    try { m = JSON.parse(ev.data); } catch (_) { return; }
    if (m.type === 'event') {
      if (!nodeOk(m.data)) return;
      pushFeed(m.data);
      if (String(m.data.action).toUpperCase() === 'BAN') {
        attackFromEvent(m.data);
        playSonar();
        const c = $('cards').children[0];
        if (c) { c.classList.remove('flash'); void c.offsetWidth; c.classList.add('flash'); }
      }
      clearTimeout(_refreshTimer);
      _refreshTimer = setTimeout(loadAll, 4000);
    } else if (m.type === 'alert' && m.data) {
      state.alerts.unshift(m.data);
      if (state.alerts.length > 60) state.alerts.pop();
      state.alerts24h = (state.alerts24h || 0) + 1;
      updateAlertBadge();
      toast(`ALERT: ${m.data.title}`);
      if ($('opsDrawer').classList.contains('on') && state.opsTab === 'alerts') {
        renderOpsDrawer();
      }
    } else if (m.type === 'command' && m.data) {
      loadOpsData();
      clearTimeout(_refreshTimer);
      _refreshTimer = setTimeout(loadAll, 800);
    }
  };
}

/* ======================== CONTROLS & INTERACTIONS ======================== */
$('winSeg').querySelectorAll('button').forEach(b => {
  b.onclick = () => {
    state.win = +b.dataset.h;
    $('winSeg').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    loadAll();
  };
});
$('nodeSel').onchange = e => { state.node = e.target.value; loadAll(); };

$('globalSearch').oninput = e => {
  state.globalQuery = e.target.value;
  $('gsearchBox').classList.toggle('has-val', !!state.globalQuery);
  renderMap();
  renderFeedList();
  renderBannedTable();
};
$('globalSearch').onkeydown = e => {
  if (e.key === 'Enter' && state.globalQuery.trim()) {
    const q = state.globalQuery.trim();
    const hit = state.mapPts.find(p => p.ip === q) || filteredMapPoints()[0];
    if (hit) { selectActorOnMap(hit, true); }
    else if (/^[\da-fA-F.:]+$/.test(q)) { openThreatDrawer(q); }
  }
};
$('gsearchClr').onclick = () => {
  $('globalSearch').value = '';
  state.globalQuery = '';
  $('gsearchBox').classList.remove('has-val');
  renderMap();
  renderFeedList();
  renderBannedTable();
};

document.querySelectorAll('[data-mstate]').forEach(b => {
  b.onclick = () => {
    state.mapState = b.dataset.mstate;
    document.querySelectorAll('[data-mstate]').forEach(x => x.classList.toggle('on', x === b));
    renderMap();
  };
});
document.querySelectorAll('[data-mvec]').forEach(b => {
  b.onclick = () => {
    state.mapVec = b.dataset.mvec;
    document.querySelectorAll('[data-mvec]').forEach(x => x.classList.toggle('on', x === b));
    renderMap();
  };
});
document.querySelectorAll('[data-leg]').forEach(sp => {
  sp.onclick = () => {
    const st = sp.dataset.leg;
    state.mapState = (state.mapState === st && st !== 'all') ? 'all' : st;
    document.querySelectorAll('[data-mstate]').forEach(x => x.classList.toggle('on', x.dataset.mstate === state.mapState));
    renderMap();
  };
});
let _nodeCycleIdx = 0;
$('legNode').onclick = () => {
  const geoNodes = (state.nodes || []).filter(n => n.lat != null && n.lon != null);
  if (!geoNodes.length) return;
  const target = geoNodes[_nodeCycleIdx % geoNodes.length];
  _nodeCycleIdx++;
  selectNodeOnMap(target, true);
};

$('btnFilterPop').onclick = e => { e.stopPropagation(); toggleMapPopover('filter'); };
$('btnLayersPop').onclick = e => { e.stopPropagation(); toggleMapPopover('layers'); };
document.querySelectorAll('[data-closepop]').forEach(b => { b.onclick = () => closeMapPopovers(); });
$('btnResetFilters').onclick = () => {
  state.mapState = 'all';
  state.mapVec = 'all';
  state.mapCountry = '';
  state.mapCountryName = '';
  document.querySelectorAll('[data-mstate]').forEach(x => x.classList.toggle('on', x.dataset.mstate === 'all'));
  document.querySelectorAll('[data-mvec]').forEach(x => x.classList.toggle('on', x.dataset.mvec === 'all'));
  document.querySelectorAll('.ccrow').forEach(el => el.classList.remove('active-cc'));
  renderMap();
};
$('btnHudToggle').onclick = () => {
  const hidden = $('mapStage').classList.toggle('hud-hidden');
  $('btnHudToggle').classList.toggle('on', !hidden);
  toast(hidden ? 'Map HUD hidden' : 'Map HUD visible');
};

$('btnCorridors').onclick = () => {
  state.corridorsOn = !state.corridorsOn;
  $('btnCorridors').classList.toggle('on', state.corridorsOn);
  renderMap();
};
$('btnArcs').onclick = () => {
  state.arcOn = !state.arcOn;
  $('btnArcs').classList.toggle('on', state.arcOn);
  if (!state.arcOn) clearArcs();
};
$('btnHeat').onclick = () => {
  state.heatOn = !state.heatOn;
  $('btnHeat').classList.toggle('on', state.heatOn);
  renderMap();
};
$('btnCluster').onclick = () => setClusterMode(!state.clusterOn);
$('btnChoro').onclick = () => {
  state.choroplethOn = !state.choroplethOn;
  $('btnChoro').classList.toggle('on', state.choroplethOn);
  renderMap();
};
$('btnAutoFit').onclick = () => {
  state.autoFitOn = !state.autoFitOn;
  $('btnAutoFit').classList.toggle('on', state.autoFitOn);
  if (state.autoFitOn) fitMapToThreats();
};

document.querySelectorAll('[data-region]').forEach(b => {
  b.onclick = () => flyToRegion(b.dataset.region);
});
document.querySelectorAll('[data-base]').forEach(b => {
  b.onclick = () => setBasemapMode(b.dataset.base);
});

$('btnGlobe').onclick = () => toggleGlobe();
$('btnScrub').onclick = () => toggleScrubber();
$('btnReplay').onclick = () => {
  const pts = filteredMapPoints();
  if (!pts.length) { toast('No geo-located attacks to replay'); return; }
  replayArcs(pts, 14, true);
  toast(`Replaying ${Math.min(14, pts.length)} threat trajectories`);
};
$('btnFit').onclick = () => fitMapToThreats();

function toggleMapExpand() {
  const on = document.body.classList.toggle('map-expanded');
  $('btnExpand').classList.toggle('on', on);
  $('btnExpand').textContent = on ? '✕' : '⤢';
  $('btnExpand').title = on ? 'Exit expanded map (Esc)' : 'Expand tactical map (M)';
  setTimeout(resizeMap, 180);
}
$('btnExpand').onclick = toggleMapExpand;

$('feedTabs').querySelectorAll('button').forEach(b => {
  b.onclick = () => {
    const prev = state.feedAction;
    state.feedAction = b.dataset.fa;
    $('feedTabs').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    if (state.feedAction === 'Found' || prev === 'Found') { loadFeed(); }
    else { renderFeedList(); }
  };
});
$('feedSearch').oninput = e => { state.feedQuery = e.target.value; renderFeedList(); };
$('banSearch').oninput = e => { state.banQuery = e.target.value; renderBannedTable(); };
$('soundBtn').onclick = () => {
  state.soundOn = !state.soundOn;
  $('soundBtn').classList.toggle('on', state.soundOn);
  $('soundBtn').innerHTML = state.soundOn
    ? '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><path d="M15.54 8.46a5 5 0 0 1 0 7.07"/><path d="M19.07 4.93a10 10 0 0 1 0 14.14"/></svg>'
    : '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"><polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/><line x1="23" y1="9" x2="17" y2="15"/><line x1="17" y1="9" x2="23" y2="15"/></svg>';
  toast(state.soundOn ? 'Sonar alert ON' : 'Sonar alert muted');
};

$('dClose').onclick = () => $('drawer').classList.remove('on');
$('drawer').onclick = e => { if (e.target.id === 'drawer') $('drawer').classList.remove('on'); };
$('dCopy').onclick = () => { if (state.currentDrawerIp) copyText(state.currentDrawerIp); };

$('alertsBtn').onclick = () => openOpsDrawer('alerts');
$('opsClose').onclick = () => $('opsDrawer').classList.remove('on');
$('opsDrawer').onclick = e => { if (e.target.id === 'opsDrawer') $('opsDrawer').classList.remove('on'); };
$('opsTabs').querySelectorAll('button').forEach(b => {
  b.onclick = () => { state.opsTab = b.dataset.opstab; renderOpsDrawer(); };
});
$('origTabs').querySelectorAll('button').forEach(b => {
  b.onclick = () => {
    state.originTab = b.dataset.ot;
    $('origTabs').querySelectorAll('button').forEach(x => x.classList.toggle('on', x === b));
    renderOriginPanel();
  };
});
$('manualBanBtn').onclick = () => openOpsDrawer('response');
$('expCsvBtn').onclick = () => { location.href = buildExportUrl('iocs.csv', { active_only: 1 }); };
$('expJsonBtn').onclick = () => { location.href = buildExportUrl('iocs.json', { active_only: 1, download: 1 }); };
$('expBlkBtn').onclick = () => openOpsDrawer('feeds');

$('pauseBtn').onclick = () => {
  state.paused = !state.paused;
  $('pauseBtn').classList.toggle('on', state.paused);
  $('pauseBtn').innerHTML = state.paused
    ? '<span class="pico">▶</span><span class="ptxt"> RESUME</span>'
    : '<span class="pico">❚❚</span><span class="ptxt"> PAUSE</span>';
  $('pauseBtn').title = state.paused ? 'Resume live stream (Space)' : 'Pause live stream (Space)';
};

function toggleFS() {
  document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen().catch(() => {});
}
$('fsBtn').onclick = toggleFS;

addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    if ($('opsDrawer').classList.contains('on')) { $('opsDrawer').classList.remove('on'); return; }
    if ($('drawer').classList.contains('on')) { $('drawer').classList.remove('on'); return; }
    if ($('popFilter').classList.contains('on') || $('popLayers').classList.contains('on')) { closeMapPopovers(); return; }
    if (document.body.classList.contains('map-expanded')) { toggleMapExpand(); return; }
    clearMapSelection();
    return;
  }
  const typing = /INPUT|TEXTAREA|SELECT/.test(e.target.tagName);
  if (e.key === '/' && !typing) { e.preventDefault(); $('globalSearch').focus(); return; }
  if (typing) return;
  if (e.key === 'f' || e.key === 'F') toggleFS();
  if (e.key === 'm' || e.key === 'M') toggleMapExpand();
  if (e.key === 'g' || e.key === 'G') toggleGlobe();
  if (e.code === 'Space') { e.preventDefault(); $('pauseBtn').click(); }
});

function tickClock() {
  const d = new Date();
  $('clock').textContent = d.toLocaleTimeString('id-ID');
  $('date').textContent = d.toLocaleDateString('id-ID', { weekday: 'short', day: '2-digit', month: 'short', year: 'numeric' }).toUpperCase();
}
tickClock();
setInterval(tickClock, 1000);

/* Session status & logout control */
fetch('/api/auth/me').then(r => r.json()).then(a => {
  if (a.auth_enabled) {
    if (!a.authenticated) { location.replace('/login'); return; }
    const b = $('logoutBtn');
    b.style.display = 'inline-flex';
    b.title = `Sign out (${a.user || 'operator'})`;
    b.onclick = async () => {
      await fetch('/api/auth/logout', { method: 'POST' }).catch(() => {});
      location.replace('/login');
    };
  }
}).catch(() => {});

/* Initialize WebGL MapLibre engine cleanly without blocking telemetry */
try {
  initMap({
    openDrawer: ip => openThreatDrawer(ip),
    onScopeNode: nd => {
      state.node = nd;
      $('nodeSel').value = nd;
      loadAll();
    },
    onFilterFeed: ip => {
      $('feedSearch').value = ip;
      state.feedQuery = ip;
      renderFeedList();
      toast('Feed filtered to ' + ip);
    },
    onQuickAction: (act, ip, nd, jl) => {
      if (act === 'unban') runUnbanAction(ip, nd);
      else runBanAction(ip, nd, jl);
    },
  });
} catch (err) {
  const msg = (err && err.message) ? err.message : String(err);
  console.error('[AEGIS] Map initialization failed:', err);
  window.__aegisMapInitError = msg;
  const el = $('map');
  if (el) {
    el.innerHTML = `<div style="height:100%;display:grid;place-items:center;padding:24px;text-align:center;color:var(--txt2)">
      <div style="max-width:440px;background:var(--surface2);border:1px solid var(--line2);border-radius:8px;padding:16px 20px">
        <div style="font-size:11px;font-weight:800;letter-spacing:1.2px;color:var(--acc);margin-bottom:6px">WEBGL MAP ENGINE UNAVAILABLE</div>
        <div class="mono" id="mapErrMsg" style="font-size:11px;color:var(--crit-txt);margin-bottom:8px">${esc(msg)}</div>
        <div style="font-size:11px;color:var(--dim)">Enable hardware acceleration / WebGL in your browser to render the interactive 2D/3D vector threat map. Live telemetry panels remain active.</div>
      </div>
    </div>`;
  }
}

loadActiveConfig().then(() => {
  loadAll();
  loadOpsData();
});
connect();
setInterval(() => { if (!state.paused) loadAll(); }, 60000);
