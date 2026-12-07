/* =========================================================================
   AEGIS Slide-Over Threat Hunter Intel Drawer + OSINT Pivot
   ========================================================================= */
import { $, esc, FLAG, NCLS, J, state, fmtAsn, toast } from './state.js';

export async function openDrawer(ip, { onLocate, onFilterFeed, onBan, onUnban, onWhitelist }) {
  state.currentDrawerIp = ip;
  const d = $('drawer');
  $('dTitle').textContent = ip;
  $('dBadge').innerHTML = '';
  $('dBody').innerHTML = '<div class="empty">gathering threat intelligence…</div>';
  d.classList.add('on');
  try {
    const [feed, all] = await Promise.all([
      J(`/api/feed?limit=200&ip=${encodeURIComponent(ip)}` + (state.node === 'all' ? '' : '&node=' + encodeURIComponent(state.node))),
      J('/api/attackers?limit=100&hours=8760'),
    ]);
    const ev = (feed.events || []).filter(e => e.ip === ip).slice(-50).reverse();
    const prof = (all.attackers || []).find(a => a.ip === ip) || {};
    const g = prof.geo || (ev[0] ? { cc: ev[0].cc, country: ev[0].country, city: ev[0].city, lat: ev[0].lat, lon: ev[0].lon, asn: ev[0].asn, org: ev[0].org } : {});
    const asnTxt = fmtAsn(g.asn ?? (ev[0] && ev[0].asn), g.org || (ev[0] && ev[0].org));
    const score = prof.threat ?? 0;
    const tier = score >= 75 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 25 ? 'ELEVATED' : 'LOW';
    const tierCol = score >= 75 ? 'var(--crit)' : score >= 50 ? 'var(--acc)' : score >= 25 ? 'var(--warn)' : 'var(--ok)';
    $('dBadge').innerHTML = prof.active
      ? '<span class="badge-mini">ACTIVE BAN</span>'
      : '<span class="jchip">RELEASED</span>';

    const fd = prof.first_seen ? new Date(prof.first_seen * 1000).toLocaleString('id-ID',
      { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
    const ld = prof.last_seen ? new Date(prof.last_seen * 1000).toLocaleString('id-ID',
      { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
    const encIp = encodeURIComponent(ip);

    $('dBody').innerHTML = `
      <div class="d-hero">
        <div class="d-score" style="--p:${score};background:conic-gradient(${tierCol} calc(${score}*1%),var(--ring-track) 0)">
          <b class="mono">${score}</b>
        </div>
        <div style="min-width:0;flex:1">
          <div style="font-size:10px;font-weight:800;letter-spacing:1.1px;color:${tierCol}">RISK TIER: ${tier}</div>
          <div style="font-size:13.5px;font-weight:700;margin-top:2px">
            <span class="fl">${FLAG(g.cc)}</span>${esc(g.country || 'Unknown Origin')}${g.city ? ' · ' + esc(g.city) : ''}
          </div>
          <div class="mono" style="font-size:10px;color:var(--dim);margin-top:2px">
            ${g.lat != null && g.lon != null ? `${Number(g.lat).toFixed(4)}, ${Number(g.lon).toFixed(4)}` : 'No GeoIP coordinates'}
          </div>
          ${asnTxt ? `<div class="mono" style="font-size:10px;color:var(--acc-hi);margin-top:2px">${esc(asnTxt)}</div>` : ''}
        </div>
      </div>

      <div class="d-actions">
        <button class="insp-btn primary" id="dLocate">◎ LOCATE ON MAP</button>
        <button class="insp-btn" id="dFilterFeed">FILTER FEED</button>
        ${state.activeResp && state.activeResp.enabled ? (
          prof.active
            ? '<button class="insp-btn okbtn" id="dUnban">UNBAN IP</button>'
            : '<button class="insp-btn danger" id="dBan">BAN IP</button>'
        ) + '<button class="insp-btn" id="dWhitelist">WHITELIST</button>' : ''}
      </div>

      <div class="d-stats">
        <div class="d-stat"><b class="mono" style="color:var(--crit-txt)">${prof.bans ?? ev.filter(x => x.action === 'Ban').length}</b><small>Bans</small></div>
        <div class="d-stat"><b class="mono">${prof.active_days ?? '—'}</b><small>Days</small></div>
        <div class="d-stat"><b class="mono" style="color:var(--acc)">${prof.node_spread ?? (prof.nodes || []).length}</b><small>Nodes</small></div>
        <div class="d-stat"><b class="mono" style="color:var(--warn)">${prof.jail_spread ?? (prof.jails || []).length}</b><small>Jails</small></div>
      </div>

      <div>
        <div class="d-sec-title">OSINT External Pivot</div>
        <div class="osint-bar">
          <a class="osint-link" href="https://www.abuseipdb.com/check/${encIp}" target="_blank" rel="noopener noreferrer">AbuseIPDB ↗</a>
          <a class="osint-link" href="https://www.virustotal.com/gui/ip-address/${encIp}" target="_blank" rel="noopener noreferrer">VirusTotal ↗</a>
          <a class="osint-link" href="https://www.shodan.io/host/${encIp}" target="_blank" rel="noopener noreferrer">Shodan ↗</a>
          <a class="osint-link" href="https://viz.greynoise.io/ip/${encIp}" target="_blank" rel="noopener noreferrer">GreyNoise ↗</a>
          <a class="osint-link" href="https://ipinfo.io/${encIp}" target="_blank" rel="noopener noreferrer">IPinfo ↗</a>
        </div>
      </div>

      <div>
        <div class="d-sec-title">Telemetry Summary</div>
        <div class="d-kv">
          <b>Network / ASN</b><span class="mono">${asnTxt ? esc(asnTxt) : '—'}</span>
          <b>Targeted Nodes</b><span style="display:flex;gap:4px;flex-wrap:wrap">${(prof.nodes || []).map(nd => `<span class="ndot ${NCLS(nd)}">${esc(nd)}</span>`).join('') || '—'}</span>
          <b>Triggered Jails</b><span style="display:flex;gap:4px;flex-wrap:wrap">${(prof.jails || []).map(j => `<span class="jchip">${esc(j)}</span>`).join('') || '—'}</span>
          <b>First Observed</b><span class="mono">${fd}</span>
          <b>Last Observed</b><span class="mono">${ld}${prof.age_h != null ? ' (' + prof.age_h + 'h ago)' : ''}</span>
          <b>Persistence Span</b><span class="mono">${prof.span_h ?? '—'} hours · ${prof.hits ?? ev.length} total hits</span>
        </div>
      </div>

      <div>
        <div class="d-sec-title">Event Chronology (${ev.length})</div>
        <div class="d-tl">
          ${ev.map(e => `<div class="d-tl-row">
            <span class="tag ${esc(e.action)}">${esc(e.action)}</span>
            <span class="mono" style="color:var(--dim)">${esc((e.ts || '').slice(5))}</span>
            <span class="ndot ${NCLS(e.node)}">${esc(e.node)}</span>
            <span class="jchip">${esc(e.jail)}</span>
          </div>`).join('') || '<div class="empty">no recorded events</div>'}
        </div>
      </div>`;

    $('dLocate').onclick = () => { $('drawer').classList.remove('on'); onLocate(ip); };
    $('dFilterFeed').onclick = () => { onFilterFeed(ip); $('drawer').classList.remove('on'); toast('Feed filtered to ' + ip); };
    const bUnban = $('dUnban');
    if (bUnban && onUnban) bUnban.onclick = () => onUnban(ip, (prof.nodes && prof.nodes.length === 1) ? prof.nodes[0] : 'all');
    const bBan = $('dBan');
    if (bBan && onBan) bBan.onclick = () => onBan(ip, (prof.nodes && prof.nodes[0]) || state.activeResp.local_node || 'central', (prof.jails && prof.jails[0]) || 'sshd');
    const bWl = $('dWhitelist');
    if (bWl && onWhitelist) bWl.onclick = () => onWhitelist(ip);
  } catch (err) {
    $('dBody').textContent = 'Failed to load threat intel: ' + err;
  }
}
