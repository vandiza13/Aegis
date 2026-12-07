/* =========================================================================
   AEGIS Shared State, SOC Theme Palettes, ISO Mapping & Utilities
   ========================================================================= */
export const $ = s => document.getElementById(s);

export const FLAG = c => !c || c.length !== 2 ? '🌐'
  : String.fromCodePoint(...[...c.toUpperCase()].map(x => 0x1F1E6 + x.charCodeAt(0) - 65));

/* Every server-supplied string goes through esc() before innerHTML */
export const esc = v => String(v ?? '').replace(/[&<>"'`]/g,
  ch => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;', '`': '&#96;' }[ch]));

export const NCLS = n => /labs/i.test(n) ? 'labs' : /01/.test(n) ? 's01' : /02/.test(n) ? 's02' : '';
export const normVec = g => (g === 'net' || g === 'infra') ? 'net'
  : (g === 'web' || g === 'mail' || g === 'auth') ? g : 'auth';

/* Native WebGL vector map palettes + chart/heatmap ramps per SOC theme */
export const THEMES = {
  carbon: {
    acc: '#f97316', crit: '#e53935', warn: '#eab308', ok: '#22c55e', neutral: '#94a3b8',
    focusLine: '#f97316', singleDot: '#9ca3af',
    chartFound: '#eab308', chartFoundFill: 'rgba(234,179,8,.18)',
    chartBan: '#e53935', chartBanFill: 'rgba(229,57,53,.28)',
    chartGrid: 'rgba(255,255,255,.06)', chartTick: '#767e8c',
    tipBg: '#181b20', tipBorder: '#353b47', tipTitle: '#f0f2f5', tipBody: '#aeb5c0',
    hmZero: '#1a1d24',
    hmRamp: ['rgba(234,179,8,.28)', 'rgba(249,115,22,.50)', 'rgba(249,115,22,.78)', 'rgba(229,57,53,.82)', 'rgba(229,57,53,1)'],
    map: {
      ocean: '#0d0f13', land: '#171a20', landCover: '#1a1e25',
      border: '#2c313c', borderSub: '#20242c', road: '#22262f',
      label: '#778091', labelHalo: '#0d0f13',
      choroLow: 'rgba(249,115,22,0.14)', choroMid: 'rgba(249,115,22,0.27)', choroHigh: 'rgba(229,57,53,0.40)',
      sky: '#0a0b0d', horizon: '#1b1f27',
    },
    lightMap: false,
  },
  tungsten: {
    acc: '#d9a441', crit: '#df4646', warn: '#e09f3e', ok: '#3fb978', neutral: '#8fa29c',
    focusLine: '#e8bc66', singleDot: '#8fa29c',
    chartFound: '#d9a441', chartFoundFill: 'rgba(217,164,65,.20)',
    chartBan: '#df4646', chartBanFill: 'rgba(223,70,70,.28)',
    chartGrid: 'rgba(255,255,255,.06)', chartTick: '#76807c',
    tipBg: '#1c2127', tipBorder: '#3d4652', tipTitle: '#ecefe9', tipBody: '#a8b0a8',
    hmZero: '#1d2228',
    hmRamp: ['rgba(217,164,65,.25)', 'rgba(217,164,65,.52)', 'rgba(224,159,62,.76)', 'rgba(223,70,70,.80)', 'rgba(223,70,70,1)'],
    map: {
      ocean: '#0e1114', land: '#1a1f24', landCover: '#1e242a',
      border: '#343d47', borderSub: '#252c34', road: '#272f38',
      label: '#7d8a84', labelHalo: '#0e1114',
      choroLow: 'rgba(217,164,65,0.14)', choroMid: 'rgba(224,159,62,0.27)', choroHigh: 'rgba(223,70,70,0.40)',
      sky: '#0d0f11', horizon: '#20262c',
    },
    lightMap: false,
  },
  clinical: {
    acc: '#d9480f', crit: '#dc2626', warn: '#b45309', ok: '#15803d', neutral: '#64748b',
    focusLine: '#d9480f', singleDot: '#475569',
    chartFound: '#b45309', chartFoundFill: 'rgba(180,83,9,.14)',
    chartBan: '#dc2626', chartBanFill: 'rgba(220,38,38,.18)',
    chartGrid: 'rgba(15,23,42,.08)', chartTick: '#5e6a7d',
    tipBg: '#ffffff', tipBorder: '#bcc4d2', tipTitle: '#11161f', tipBody: '#384252',
    hmZero: '#edf0f5',
    hmRamp: ['rgba(245,158,11,.24)', 'rgba(249,115,22,.45)', 'rgba(217,72,15,.68)', 'rgba(220,38,38,.82)', 'rgba(185,28,28,.96)'],
    map: {
      ocean: '#dbe2ec', land: '#f4f6f9', landCover: '#ebeff4',
      border: '#bcc6d4', borderSub: '#d2dae4', road: '#dce2ea',
      label: '#4d596d', labelHalo: '#f4f6f9',
      choroLow: 'rgba(245,158,11,0.18)', choroMid: 'rgba(217,72,15,0.32)', choroHigh: 'rgba(220,38,38,0.46)',
      sky: '#e2e8f0', horizon: '#cbd5e1',
    },
    lightMap: true,
  },
};

/* Compact ISO-3166 alpha-2 -> alpha-3 map for MapLibre countries vector choropleth */
const _ISO_RAW =
  'AF:AFG,AL:ALB,DZ:DZA,AO:AGO,AR:ARG,AM:ARM,AU:AUS,AT:AUT,AZ:AZE,BS:BHS,BH:BHR,BD:BGD,BY:BLR,BE:BEL,' +
  'BZ:BLZ,BJ:BEN,BT:BTN,BO:BOL,BA:BIH,BW:BWA,BR:BRA,BN:BRN,BG:BGR,BF:BFA,BI:BDI,KH:KHM,CM:CMR,CA:CAN,' +
  'CF:CAF,TD:TCD,CL:CHL,CN:CHN,CO:COL,CG:COG,CD:COD,CR:CRI,CI:CIV,HR:HRV,CU:CUB,CY:CYP,CZ:CZE,DK:DNK,' +
  'DJ:DJI,DO:DOM,EC:ECU,EG:EGY,SV:SLV,GQ:GNQ,ER:ERI,EE:EST,ET:ETH,FJ:FJI,FI:FIN,FR:FRA,GA:GAB,GM:GMB,' +
  'GE:GEO,DE:DEU,GH:GHA,GR:GRC,GL:GRL,GT:GTM,GN:GIN,GW:GNB,GY:GUY,HT:HTI,HN:HND,HK:HKG,HU:HUN,IS:ISL,' +
  'IN:IND,ID:IDN,IR:IRN,IQ:IRQ,IE:IRL,IL:ISR,IT:ITA,JM:JAM,JP:JPN,JO:JOR,KZ:KAZ,KE:KEN,KP:PRK,KR:KOR,' +
  'KW:KWT,KG:KGZ,LA:LAO,LV:LVA,LB:LBN,LS:LSO,LR:LBR,LY:LBY,LT:LTU,LU:LUX,MK:MKD,MG:MDG,MW:MWI,MY:MYS,' +
  'ML:MLI,MR:MRT,MX:MEX,MD:MDA,MN:MNG,ME:MNE,MA:MAR,MZ:MOZ,MM:MMR,NA:NAM,NP:NPL,NL:NLD,NZ:NZL,NI:NIC,' +
  'NE:NER,NG:NGA,NO:NOR,OM:OMN,PK:PAK,PA:PAN,PG:PNG,PY:PRY,PE:PER,PH:PHL,PL:POL,PT:PRT,PR:PRI,QA:QAT,' +
  'RO:ROU,RU:RUS,RW:RWA,SA:SAU,SN:SEN,RS:SRB,SL:SLE,SG:SGP,SK:SVK,SI:SVN,SB:SLB,SO:SOM,ZA:ZAF,SS:SSD,' +
  'ES:ESP,LK:LKA,SD:SDN,SR:SUR,SZ:SWZ,SE:SWE,CH:CHE,SY:SYR,TW:TWN,TJ:TJK,TZ:TZA,TH:THA,TL:TLS,TG:TGO,' +
  'TT:TTO,TN:TUN,TR:TUR,TM:TKM,UG:UGA,UA:UKR,AE:ARE,GB:GBR,US:USA,UY:URY,UZ:UZB,VU:VUT,VE:VEN,VN:VNM,' +
  'YE:YEM,ZM:ZMB,ZW:ZWE,PS:PSE,XK:KOS';
export const ISO2_TO_3 = Object.fromEntries(_ISO_RAW.split(',').map(p => p.split(':')));
export const ISO3_TO_2 = Object.fromEntries(_ISO_RAW.split(',').map(p => p.split(':').reverse()));

export const state = {
  theme: localStorage.getItem('aegis_theme') || 'carbon',
  paused: false,
  win: 24,
  node: 'all',
  lastEvents: [],
  sparkHistory: [],
  nodes: [],
  mapPts: [],
  mapTimeline: [],
  timelineMin: 0,
  timelineMax: 0,
  bannedList: [],
  lastSeries: [],
  lastHm: null,
  topCountries: [],
  topAsns: [],
  originTab: 'countries',
  alerts: [],
  alerts24h: 0,
  alertConfig: {},
  activeResp: { enabled: false, dry_run: false, reason: '', local_node: 'central' },
  whitelist: [],
  commands: [],
  auditLog: [],
  opsTab: 'alerts',
  mapState: 'all',
  mapVec: 'all',
  mapCountry: '',
  mapCountryName: '',
  globalQuery: '',
  feedAction: 'all',
  feedQuery: '',
  banQuery: '',
  corridorsOn: true,
  arcOn: true,
  heatOn: false,
  clusterOn: true,
  choroplethOn: true,
  autoFitOn: false,
  globeOn: false,
  soundOn: false,
  selectedIp: null,
  selectedNode: null,
  currentDrawerIp: null,
  nodeCoords: {},
};

if (!THEMES[state.theme]) state.theme = 'carbon';
document.documentElement.setAttribute('data-theme', state.theme);

export const T = () => THEMES[state.theme];
export const nq = p => state.node === 'all' ? p : p + (p.includes('?') ? '&' : '?') + 'node=' + encodeURIComponent(state.node);
export const VEC_COLOR = g => g === 'web' ? T().acc : g === 'mail' ? T().warn
  : (g === 'net' || g === 'infra' || g === 'other') ? T().neutral : T().crit;

export const pctCls = v => (v == null) ? '' : (v > 0 ? 'up' : v < 0 ? 'down' : '');
export const pctTxt = v => (v == null) ? '—' : (v > 0 ? '▲' : v < 0 ? '▼' : '•') + Math.abs(v) + '%';

let _toastT = null;
export function toast(msg) {
  const t = $('toast');
  if (!t) return;
  t.textContent = msg;
  t.classList.add('on');
  clearTimeout(_toastT);
  _toastT = setTimeout(() => t.classList.remove('on'), 2100);
}

export function copyText(txt) {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(() => toast('Copied ' + txt)).catch(() => toast(txt));
  } else {
    toast(txt);
  }
}

export function fmtUptime(sec) {
  if (sec == null) return '—';
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  return d ? `${d}d ${h}h ${m}m` : h ? `${h}h ${m}m` : `${m}m`;
}

export function fmtBytes(b) {
  if (b == null) return '—';
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  if (b < 1073741824) return `${(b / 1048576).toFixed(1)} MB`;
  return `${(b / 1073741824).toFixed(2)} GB`;
}

export function fmtAsn(asn, org) {
  if (asn == null && !org) return '';
  if (asn != null && org) return `AS${asn} · ${org}`;
  return asn != null ? `AS${asn}` : org;
}

export function haversineKm(a, b) {
  const R = 6371, rad = x => x * Math.PI / 180;
  const dLat = rad(b[0] - a[0]), dLon = rad(b[1] - a[1]);
  const s = Math.sin(dLat / 2) ** 2 + Math.cos(rad(a[0])) * Math.cos(rad(b[0])) * Math.sin(dLon / 2) ** 2;
  return Math.round(2 * R * Math.asin(Math.sqrt(s)));
}

let _audioCtx = null;
export function playSonar() {
  if (!state.soundOn) return;
  try {
    const ctx = _audioCtx || (_audioCtx = new (window.AudioContext || window.webkitAudioContext)());
    const o = ctx.createOscillator(), g = ctx.createGain();
    o.type = 'sine';
    o.frequency.setValueAtTime(620, ctx.currentTime);
    o.frequency.exponentialRampToValueAtTime(310, ctx.currentTime + 0.14);
    g.gain.setValueAtTime(0.05, ctx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.0001, ctx.currentTime + 0.16);
    o.connect(g); g.connect(ctx.destination);
    o.start(); o.stop(ctx.currentTime + 0.16);
  } catch (_) {}
}

export const J = p => fetch(p).then(r => {
  if (r.status === 401) { location.replace('/login'); throw new Error('unauthorized'); }
  return r.json();
});

export async function postJson(url, body = {}) {
  const r = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (r.status === 401) { location.replace('/login'); throw new Error('unauthorized'); }
  const data = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, data };
}
