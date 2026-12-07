/* =========================================================================
   AEGIS WebGL Threat Hunting Map Engine — MapLibre GL JS v5
   Features: Native Vector Carbon/Tungsten/Daylight styles, 2D <-> 3D Globe,
   GPU Auto-Clustering, GPU Country Choropleth, WebGL Thermal Heatmap,
   60fps Geodesic Comet Arcs, Persistent Corridors, Attack Time-Scrubber.
   ========================================================================= */
import {
  $, esc, FLAG, NCLS, T, VEC_COLOR, normVec, state,
  ISO2_TO_3, ISO3_TO_2, haversineKm, fmtAsn, toast
} from './state.js';

const EMPTY_FC = { type: 'FeatureCollection', features: [] };
const MAX_ARCS = 18;

export const REGIONS = {
  global: [[-135, -38], [145, 66]],
  apac:   [[92, -16],   [152, 46]],
  emea:   [[-16, 22],   [52, 62]],
  amer:   [[-128, -38], [-52, 55]],
};

let map = null;
let styleReady = false;
let activeBaseMode = 'tactical';
let hoverPopup = null;
let hoverCountryCode = '';
let activeArcs = [];          // { pts, color, start, dur, from, to }
let rafId = null;
let hooks = { openDrawer: () => {}, onScopeNode: () => {}, onFilterFeed: () => {}, onQuickAction: null };

/* Time-scrubber state */
let scrubOpen = false;
let scrubPlaying = false;
let scrubSpeed = 1;
let scrubPos = 1;             // 0..1 normalized position
let scrubLastIdx = -1;
let scrubRaf = null;
let scrubLastTs = 0;

/* ---------------- geometry helpers ---------------- */
function greatCircle(from, to, steps = 42) {
  const rad = Math.PI / 180, deg = 180 / Math.PI;
  const lat1 = from[1] * rad, lon1 = from[0] * rad;
  const lat2 = to[1] * rad,   lon2 = to[0] * rad;
  const x1 = Math.cos(lat1) * Math.cos(lon1), y1 = Math.cos(lat1) * Math.sin(lon1), z1 = Math.sin(lat1);
  const x2 = Math.cos(lat2) * Math.cos(lon2), y2 = Math.cos(lat2) * Math.sin(lon2), z2 = Math.sin(lat2);
  const dot = Math.max(-1, Math.min(1, x1 * x2 + y1 * y2 + z1 * z2));
  const omega = Math.acos(dot);
  if (omega < 1e-4) return [from, to];
  const sinO = Math.sin(omega);
  const pts = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const a = Math.sin((1 - t) * omega) / sinO;
    const b = Math.sin(t * omega) / sinO;
    const x = a * x1 + b * x2, y = a * y1 + b * y2, z = a * z1 + b * z2;
    pts.push([Math.atan2(y, x) * deg, Math.atan2(z, Math.hypot(x, y)) * deg]);
  }
  return pts;
}

function bezier2D(from, to, steps = 40) {
  let [lon1, lat1] = from, [lon2, lat2] = to;
  if (Math.abs(lon2 - lon1) > 180) return [];
  lat1 = Math.max(-82, Math.min(82, lat1));
  lat2 = Math.max(-82, Math.min(82, lat2));
  const mlat = (lat1 + lat2) / 2, mlon = (lon1 + lon2) / 2;
  const dist = Math.hypot(lon2 - lon1, lat2 - lat1);
  const bow = Math.min(30, Math.max(5, dist * 0.26));
  const clat = Math.max(-82, Math.min(82, mlat + bow));
  const pts = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps, u = 1 - t;
    pts.push([
      u * u * lon1 + 2 * u * t * mlon + t * t * lon2,
      u * u * lat1 + 2 * u * t * clat + t * t * lat2,
    ]);
  }
  return pts;
}

function arcPoints(from, to, steps = 40) {
  return state.globeOn ? greatCircle(from, to, steps) : bezier2D(from, to, steps);
}

export function nodeTarget(nd) {
  if (state.nodeCoords[nd]) return state.nodeCoords[nd];
  const n = (state.nodes || []).find(x => x.node === nd);
  if (n && n.lat != null && n.lon != null) {
    state.nodeCoords[nd] = [n.lon, n.lat];
    return state.nodeCoords[nd];
  }
  return null;
}

/* ---------------- offscreen diamond shield sprite ---------------- */
function makeDiamondSprite(fillHex) {
  const sz = 40;
  const c = document.createElement('canvas');
  c.width = sz; c.height = sz;
  const ctx = c.getContext('2d');
  ctx.translate(sz / 2, sz / 2);
  ctx.rotate(Math.PI / 4);
  const r = 10;
  ctx.shadowColor = 'rgba(0,0,0,0.65)';
  ctx.shadowBlur = 6;
  ctx.fillStyle = fillHex;
  ctx.strokeStyle = '#ffffff';
  ctx.lineWidth = 3;
  ctx.beginPath();
  ctx.roundRect(-r, -r, r * 2, r * 2, 3);
  ctx.fill();
  ctx.shadowBlur = 0;
  ctx.stroke();
  return ctx.getImageData(0, 0, sz, sz);
}

function registerSprites() {
  if (!map) return;
  const t = T();
  for (const [id, col] of [['node-online', t.acc], ['node-offline', t.crit]]) {
    if (map.hasImage(id)) map.removeImage(id);
    map.addImage(id, makeDiamondSprite(col), { pixelRatio: 2 });
  }
}

/* ---------------- native WebGL style builder ---------------- */
function buildStyle(baseMode) {
  const t = T();
  const m = t.map;
  const sources = {
    openmaptiles: { type: 'vector', url: 'https://tiles.openfreemap.org/planet' },
    countries: { type: 'vector', url: 'https://demotiles.maplibre.org/tiles/tiles.json' },
  };
  if (baseMode === 'sat') {
    sources['esri-sat'] = {
      type: 'raster',
      tiles: ['https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}'],
      tileSize: 256,
      maxzoom: 16,
      attribution: 'Tiles &copy; Esri',
    };
  }

  const layers = [
    { id: 'bg-land', type: 'background', paint: { 'background-color': m.land } },
  ];

  if (baseMode === 'sat') {
    layers.push({
      id: 'sat-imagery', type: 'raster', source: 'esri-sat',
      paint: { 'raster-brightness-max': 0.68, 'raster-saturation': -0.28, 'raster-contrast': 0.14 },
    });
  } else {
    layers.push(
      {
        id: 'landcover-tint', type: 'fill', source: 'openmaptiles', 'source-layer': 'landcover',
        paint: { 'fill-color': m.landCover, 'fill-opacity': 0.45 },
      },
      {
        id: 'water-fill', type: 'fill', source: 'openmaptiles', 'source-layer': 'water',
        paint: { 'fill-color': m.ocean },
      }
    );
  }

  /* Country Choropleth fill & hover highlight (over land/sat, under borders) */
  layers.push(
    {
      id: 'country-choropleth', type: 'fill', source: 'countries', 'source-layer': 'countries',
      layout: { visibility: state.choroplethOn ? 'visible' : 'none' },
      paint: { 'fill-color': 'rgba(0,0,0,0)', 'fill-opacity': 0.85 },
    },
    {
      id: 'country-hover-line', type: 'line', source: 'countries', 'source-layer': 'countries',
      filter: ['==', ['get', 'ADM0_A3'], ''],
      paint: { 'line-color': t.acc, 'line-width': 1.6, 'line-opacity': 0.9 },
    }
  );

  if (baseMode === 'tactical') {
    layers.push({
      id: 'roads-major', type: 'line', source: 'openmaptiles', 'source-layer': 'transportation',
      minzoom: 5,
      filter: ['in', ['get', 'class'], ['literal', ['motorway', 'trunk', 'primary']]],
      paint: { 'line-color': m.road, 'line-width': ['interpolate', ['linear'], ['zoom'], 5, 0.4, 11, 1.4], 'line-opacity': 0.55 },
    });
  }

  /* Crisp national & subnational vector borders */
  layers.push(
    {
      id: 'admin-sub', type: 'line', source: 'openmaptiles', 'source-layer': 'boundary',
      minzoom: 4,
      filter: ['all', ['==', ['get', 'admin_level'], 4], ['!=', ['get', 'maritime'], 1]],
      paint: { 'line-color': m.borderSub, 'line-width': 0.6, 'line-dasharray': [2, 2] },
    },
    {
      id: 'admin-country', type: 'line', source: 'openmaptiles', 'source-layer': 'boundary',
      filter: ['all', ['==', ['get', 'admin_level'], 2], ['!=', ['get', 'maritime'], 1]],
      paint: {
        'line-color': baseMode === 'sat' ? 'rgba(255,255,255,0.28)' : m.border,
        'line-width': ['interpolate', ['linear'], ['zoom'], 1, 0.7, 6, 1.3],
      },
    }
  );

  /* Crisp vector labels (hidden in STEALTH mode) */
  if (baseMode !== 'stealth') {
    const lblCol = baseMode === 'sat' ? '#d4dae3' : m.label;
    const haloCol = baseMode === 'sat' ? '#08090c' : m.labelHalo;
    layers.push(
      {
        id: 'place-country', type: 'symbol', source: 'openmaptiles', 'source-layer': 'place',
        minzoom: 1, maxzoom: 6,
        filter: ['==', ['get', 'class'], 'country'],
        layout: {
          'text-field': ['coalesce', ['get', 'name:en'], ['get', 'name']],
          'text-font': ['Noto Sans Bold'],
          'text-size': ['interpolate', ['linear'], ['zoom'], 1, 8.5, 4, 10.5],
          'text-transform': 'uppercase',
          'text-letter-spacing': 0.14,
          'text-max-width': 8,
        },
        paint: { 'text-color': lblCol, 'text-halo-color': haloCol, 'text-halo-width': 1.2, 'text-opacity': 0.72 },
      },
      {
        id: 'place-city', type: 'symbol', source: 'openmaptiles', 'source-layer': 'place',
        minzoom: 3.2,
        filter: ['in', ['get', 'class'], ['literal', ['city', 'town']]],
        layout: {
          'text-field': ['coalesce', ['get', 'name:en'], ['get', 'name']],
          'text-font': ['Noto Sans Regular'],
          'text-size': ['interpolate', ['linear'], ['zoom'], 3, 9, 8, 12],
          'text-max-width': 8,
        },
        paint: { 'text-color': lblCol, 'text-halo-color': haloCol, 'text-halo-width': 1.2, 'text-opacity': 0.85 },
      }
    );
  }

  return {
    version: 8,
    glyphs: 'https://tiles.openfreemap.org/fonts/{fontstack}/{range}.pbf',
    sources,
    layers,
  };
}

/* ---------------- add all threat overlay layers ---------------- */
function addThreatLayers() {
  if (!map) return;
  const t = T();
  registerSprites();

  /* 1. Persistent Corridors */
  map.addSource('corridors-src', { type: 'geojson', data: EMPTY_FC });
  map.addLayer({
    id: 'corridors-line', type: 'line', source: 'corridors-src',
    layout: { 'line-cap': 'round', 'line-join': 'round', visibility: state.corridorsOn ? 'visible' : 'none' },
    paint: {
      'line-color': ['get', 'color'],
      'line-width': ['case', ['==', ['get', 'active'], true], 1.4, 0.95],
      'line-opacity': ['case', ['==', ['get', 'active'], true], 0.40, 0.20],
      'line-dasharray': [2.5, 2.5],
    },
  });

  /* 2. Focus Trajectory & Reticle */
  map.addSource('focus-src', { type: 'geojson', data: EMPTY_FC });
  map.addLayer({
    id: 'focus-glow', type: 'line', source: 'focus-src',
    filter: ['==', ['geometry-type'], 'LineString'],
    paint: { 'line-color': ['get', 'color'], 'line-width': 8, 'line-opacity': 0.18, 'line-blur': 3 },
  });
  map.addLayer({
    id: 'focus-line', type: 'line', source: 'focus-src',
    filter: ['==', ['geometry-type'], 'LineString'],
    paint: { 'line-color': t.focusLine, 'line-width': 2.2, 'line-opacity': 0.96, 'line-dasharray': [3, 2] },
  });
  map.addLayer({
    id: 'focus-reticle', type: 'circle', source: 'focus-src',
    filter: ['==', ['geometry-type'], 'Point'],
    paint: {
      'circle-radius': 15, 'circle-color': t.focusLine, 'circle-opacity': 0.08,
      'circle-stroke-color': t.focusLine, 'circle-stroke-width': 1.8,
    },
  });

  /* 3. Live Animated Comet Arcs + Shockwaves */
  map.addSource('arcs-src', { type: 'geojson', data: EMPTY_FC });
  map.addLayer({
    id: 'arcs-glow', type: 'line', source: 'arcs-src',
    filter: ['==', ['get', 'kind'], 'trail'],
    layout: { 'line-cap': 'round' },
    paint: { 'line-color': ['get', 'color'], 'line-width': 7, 'line-opacity': ['get', 'glowOp'], 'line-blur': 3 },
  });
  map.addLayer({
    id: 'arcs-comet', type: 'line', source: 'arcs-src',
    filter: ['==', ['get', 'kind'], 'comet'],
    layout: { 'line-cap': 'round' },
    paint: { 'line-color': ['get', 'color'], 'line-width': 3.2, 'line-opacity': ['get', 'op'] },
  });
  map.addLayer({
    id: 'arcs-pulse', type: 'circle', source: 'arcs-src',
    filter: ['==', ['get', 'kind'], 'pulse'],
    paint: {
      'circle-radius': ['get', 'r'],
      'circle-color': ['get', 'color'],
      'circle-opacity': ['get', 'fillOp'],
      'circle-stroke-color': ['get', 'color'],
      'circle-stroke-width': 2,
      'circle-stroke-opacity': ['get', 'op'],
    },
  });

  /* 4. Native WebGL Thermal Heatmap */
  map.addSource('heat-src', { type: 'geojson', data: EMPTY_FC });
  map.addLayer({
    id: 'threat-heat', type: 'heatmap', source: 'heat-src',
    layout: { visibility: state.heatOn ? 'visible' : 'none' },
    paint: {
      'heatmap-weight': ['interpolate', ['linear'], ['get', 'weight'], 0, 0.2, 1, 1],
      'heatmap-intensity': ['interpolate', ['linear'], ['zoom'], 1, 1.1, 6, 2.2],
      'heatmap-radius': ['interpolate', ['linear'], ['zoom'], 1, 24, 5, 36, 9, 48],
      'heatmap-opacity': 0.82,
      'heatmap-color': [
        'interpolate', ['linear'], ['heatmap-density'],
        0, 'rgba(0,0,0,0)',
        0.18, 'rgba(234,179,8,0.32)',
        0.45, 'rgba(249,115,22,0.58)',
        0.72, 'rgba(229,57,53,0.82)',
        1.0, 'rgba(255,236,179,0.96)',
      ],
    },
  });

  /* 5. Actors + Smart Auto-Clustering */
  addActorsSourceAndLayers();

  /* 6. Protected Server Node Diamond Beacons */
  map.addSource('nodes-src', { type: 'geojson', data: EMPTY_FC });
  map.addLayer({
    id: 'nodes-halo', type: 'circle', source: 'nodes-src',
    paint: {
      'circle-radius': 15,
      'circle-color': ['case', ['==', ['get', 'online'], true], t.acc, t.crit],
      'circle-opacity': 0.14,
      'circle-stroke-color': ['case', ['==', ['get', 'online'], true], t.acc, t.crit],
      'circle-stroke-width': 1.4,
      'circle-stroke-opacity': 0.65,
    },
  });
  map.addLayer({
    id: 'nodes-icon', type: 'symbol', source: 'nodes-src',
    layout: {
      'icon-image': ['case', ['==', ['get', 'online'], true], 'node-online', 'node-offline'],
      'icon-size': 0.9,
      'icon-allow-overlap': true,
      'icon-ignore-placement': true,
    },
  });
}

function addActorsSourceAndLayers() {
  if (!map) return;
  const t = T();
  for (const id of ['clusters-count', 'clusters-circle', 'clusters-glow', 'actors-dot', 'actors-ring']) {
    if (map.getLayer(id)) map.removeLayer(id);
  }
  if (map.getSource('actors-src')) map.removeSource('actors-src');
  const beforeId = map.getLayer('nodes-halo') ? 'nodes-halo' : undefined;

  map.addSource('actors-src', {
    type: 'geojson',
    data: EMPTY_FC,
    cluster: state.clusterOn,
    clusterMaxZoom: 6,
    clusterRadius: 40,
    clusterProperties: {
      active_cnt: ['+', ['case', ['==', ['get', 'active'], true], 1, 0]],
      total_hits: ['+', ['get', 'hits']],
    },
  });

  /* Cluster layers */
  map.addLayer({
    id: 'clusters-glow', type: 'circle', source: 'actors-src',
    filter: ['has', 'point_count'],
    paint: {
      'circle-radius': ['step', ['get', 'point_count'], 19, 5, 24, 15, 30],
      'circle-color': ['case', ['>', ['get', 'active_cnt'], 0], t.crit, t.acc],
      'circle-opacity': 0.22,
    },
  }, beforeId);
  map.addLayer({
    id: 'clusters-circle', type: 'circle', source: 'actors-src',
    filter: ['has', 'point_count'],
    paint: {
      'circle-radius': ['step', ['get', 'point_count'], 12, 5, 15, 15, 19],
      'circle-color': ['case', ['>', ['get', 'active_cnt'], 0], t.crit, t.acc],
      'circle-stroke-color': '#ffffff',
      'circle-stroke-width': 1.8,
      'circle-opacity': 0.92,
    },
  }, beforeId);
  map.addLayer({
    id: 'clusters-count', type: 'symbol', source: 'actors-src',
    filter: ['has', 'point_count'],
    layout: {
      'text-field': ['get', 'point_count_abbreviated'],
      'text-font': ['Noto Sans Bold'],
      'text-size': 10.5,
      'text-allow-overlap': true,
    },
    paint: { 'text-color': '#ffffff' },
  }, beforeId);

  /* Individual unclustered threat actors */
  map.addLayer({
    id: 'actors-ring', type: 'circle', source: 'actors-src',
    filter: ['all', ['!', ['has', 'point_count']], ['==', ['get', 'active'], true]],
    paint: {
      'circle-radius': ['interpolate', ['linear'], ['get', 'radius'], 5, 11, 10, 17],
      'circle-color': t.crit,
      'circle-opacity': 0.14,
      'circle-stroke-color': t.crit,
      'circle-stroke-width': 1.3,
      'circle-stroke-opacity': 0.72,
    },
  }, beforeId);
  map.addLayer({
    id: 'actors-dot', type: 'circle', source: 'actors-src',
    filter: ['!', ['has', 'point_count']],
    paint: {
      'circle-radius': ['get', 'radius'],
      'circle-color': ['get', 'color'],
      'circle-stroke-color': '#ffffff',
      'circle-stroke-width': 1.5,
      'circle-opacity': 0.95,
    },
  }, beforeId);
}

/* ---------------- 60fps comet arc animation engine ---------------- */
function ensureAnimLoop() {
  if (rafId) return;
  const tick = (now) => {
    if (!styleReady || !map || !activeArcs.length) {
      rafId = null;
      if (styleReady && map && map.getSource('arcs-src')) {
        map.getSource('arcs-src').setData(EMPTY_FC);
      }
      return;
    }
    const feats = [];
    const alive = [];
    for (const a of activeArcs) {
      const p = (now - a.start) / a.dur;
      if (p >= 1.25) continue;
      alive.push(a);
      const pts = a.pts;
      const n = pts.length - 1;
      if (p <= 1) {
        /* Launch flare at origin */
        if (p < 0.45) {
          const k = p / 0.45;
          feats.push({
            type: 'Feature',
            geometry: { type: 'Point', coordinates: a.from },
            properties: { kind: 'pulse', color: a.color, r: 4 + k * 14, op: (1 - k) * 0.9, fillOp: (1 - k) * 0.22 },
          });
        }
        /* Full faint trajectory bloom */
        feats.push({
          type: 'Feature',
          geometry: { type: 'LineString', coordinates: pts },
          properties: { kind: 'trail', color: a.color, glowOp: Math.sin(p * Math.PI) * 0.22 },
        });
        /* Travelling comet head segment (tail length = 26% of path) */
        const head = Math.min(n, Math.floor(p * n));
        const tail = Math.max(0, Math.floor((p - 0.26) * n));
        if (head > tail) {
          feats.push({
            type: 'Feature',
            geometry: { type: 'LineString', coordinates: pts.slice(tail, head + 1) },
            properties: { kind: 'comet', color: a.color, op: Math.min(1, (1 - p) * 2.4 + 0.35) },
          });
        }
      }
      /* Target impact radar shockwave at end of flight */
      if (p >= 0.72) {
        const k = Math.min(1, (p - 0.72) / 0.53);
        feats.push({
          type: 'Feature',
          geometry: { type: 'Point', coordinates: a.to },
          properties: { kind: 'pulse', color: T().acc, r: 5 + k * 24, op: (1 - k) * 0.95, fillOp: 0 },
        });
      }
    }
    activeArcs = alive;
    const src = map.getSource('arcs-src');
    if (src) src.setData({ type: 'FeatureCollection', features: feats });
    rafId = requestAnimationFrame(tick);
  };
  rafId = requestAnimationFrame(tick);
}

export function clearArcs() {
  activeArcs = [];
  if (rafId) { cancelAnimationFrame(rafId); rafId = null; }
  if (styleReady && map && map.getSource('arcs-src')) {
    map.getSource('arcs-src').setData(EMPTY_FC);
  }
}

export function spawnArc(fromLatLon, toLngLat, color, dur = 1250, force = false) {
  if (!styleReady || !map) return;
  if (!force && (!state.arcOn || state.paused || activeArcs.length >= MAX_ARCS)) return;
  if (!fromLatLon || !toLngLat) return;
  const from = [fromLatLon[1], fromLatLon[0]]; // [lon, lat]
  const pts = arcPoints(from, toLngLat, 42);
  if (pts.length < 2) return;
  activeArcs.push({
    pts, from, to: toLngLat, color: color || T().crit,
    start: performance.now(), dur,
  });
  ensureAnimLoop();
}

export function attackFromEvent(e, force = false) {
  if (!e || (!force && String(e.action || 'Ban').toUpperCase() !== 'BAN')) return false;
  if (e.lat == null || e.lon == null) return false;
  const target = nodeTarget(e.node);
  if (!target) return false;
  spawnArc([e.lat, e.lon], target, VEC_COLOR(e.group_name), 1250, force);
  return true;
}

export function replayArcs(list, cap = 12, force = false) {
  if (!force && !state.arcOn) return;
  (list || []).slice(0, cap).forEach((p, i) => {
    setTimeout(() => {
      const target = nodeTarget(p.node);
      if (target && p.lat != null && p.lon != null) {
        spawnArc([p.lat, p.lon], target, VEC_COLOR(p.group_name), 1200, force);
      }
    }, 170 * i + 120);
  });
}

/* ---------------- choropleth shading ---------------- */
function updateChoropleth(pts) {
  if (!styleReady || !map || !map.getLayer('country-choropleth')) return;
  map.setLayoutProperty('country-choropleth', 'visibility', state.choroplethOn ? 'visible' : 'none');
  if (!state.choroplethOn) return;

  const byIso3 = {};
  for (const p of pts) {
    const cc = (p.cc || '').toUpperCase();
    const iso3 = ISO2_TO_3[cc];
    if (!iso3) continue;
    byIso3[iso3] = (byIso3[iso3] || 0) + (p.hits || 1);
  }
  const entries = Object.entries(byIso3);
  if (!entries.length) {
    map.setPaintProperty('country-choropleth', 'fill-color', 'rgba(0,0,0,0)');
    return;
  }
  const maxVal = Math.max(1, ...entries.map(([, v]) => v));
  const m = T().map;
  const expr = ['match', ['get', 'ADM0_A3']];
  for (const [iso3, v] of entries) {
    const ratio = v / maxVal;
    expr.push(iso3, ratio > 0.65 ? m.choroHigh : ratio > 0.25 ? m.choroMid : m.choroLow);
  }
  expr.push('rgba(0,0,0,0)');
  map.setPaintProperty('country-choropleth', 'fill-color', expr);
}

/* ---------------- filtered map points ---------------- */
export function filteredMapPoints() {
  const q = state.globalQuery.trim().toLowerCase();
  let cutoff = null;
  if (scrubOpen && state.mapTimeline.length && scrubPos < 0.999) {
    cutoff = state.timelineMin + scrubPos * Math.max(1, state.timelineMax - state.timelineMin);
  }
  return (state.mapPts || []).filter(p => {
    if (p.lat == null || p.lon == null) return false;
    if (cutoff != null && (p.first_seen || p.last_seen || 0) > cutoff) return false;
    if (state.mapState === 'active' && !p.active) return false;
    if (state.mapState === 'repeat' && (p.hits || 0) <= 1) return false;
    if (state.mapVec !== 'all' && normVec(p.group_name) !== state.mapVec) return false;
    if (state.mapCountry && (p.cc || '').toUpperCase() !== state.mapCountry) return false;
    if (q) {
      const hay = `${p.ip} ${p.country || ''} ${p.cc || ''} ${p.city || ''} ${p.node || ''} ${p.asn ? 'AS' + p.asn : ''} ${p.org || ''} ${(p.jails || []).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

/* ---------------- render all data sources ---------------- */
export function renderNodesOnMap() {
  if (!styleReady || !map || !map.getSource('nodes-src')) return;
  const feats = [];
  for (const n of (state.nodes || [])) {
    if (n.lat == null || n.lon == null) continue;
    state.nodeCoords[n.node] = [n.lon, n.lat];
    feats.push({
      type: 'Feature',
      geometry: { type: 'Point', coordinates: [n.lon, n.lat] },
      properties: {
        node: n.node,
        host: n.host || '',
        online: !!n.online,
        active_bans: n.active_bans || 0,
        geo_country: n.geo_country || '',
        geo_cc: n.geo_cc || '',
      },
    });
  }
  map.getSource('nodes-src').setData({ type: 'FeatureCollection', features: feats });
}

export function renderMap() {
  const all = (state.mapPts || []).filter(p => p.lat != null && p.lon != null);
  $('cntAll').textContent = all.length;
  $('cntAct').textContent = all.filter(p => p.active).length;
  $('cntRep').textContent = all.filter(p => (p.hits || 0) > 1).length;

  const view = filteredMapPoints();
  const actCount = view.filter(p => p.active).length;
  $('mapInfo').textContent = `${view.length} geo · ${actCount} active`;
  renderActiveFilterPills();

  if (!styleReady || !map) return;

  const t = T();
  const maxHits = Math.max(1, ...view.map(p => p.hits || 1));

  /* Actors GeoJSON */
  const actorFeats = view.map(p => ({
    type: 'Feature',
    geometry: { type: 'Point', coordinates: [p.lon, p.lat] },
    properties: {
      ip: p.ip,
      hits: p.hits || 1,
      active: !!p.active,
      cc: p.cc || '',
      country: p.country || '',
      city: p.city || '',
      asn: p.asn || '',
      org: p.org || '',
      node: p.node || '',
      nodes: (p.nodes && p.nodes.length ? p.nodes : [p.node]).filter(Boolean).join(', '),
      group_name: p.group_name || 'auth',
      color: p.active ? t.crit : ((p.hits || 0) > 1 ? t.warn : t.singleDot),
      radius: Math.round(Math.max(4.5, Math.min(10, 4 + Math.log2((p.hits || 1) + 1) * 1.4))),
      weight: Math.min(1, (Math.log2((p.hits || 1) + 1) / Math.log2(maxHits + 2)) * 0.7 + (p.active ? 0.35 : 0.15)),
    },
  }));

  const actorsSrc = map.getSource('actors-src');
  if (actorsSrc) actorsSrc.setData({ type: 'FeatureCollection', features: actorFeats });
  const heatSrc = map.getSource('heat-src');
  if (heatSrc) heatSrc.setData({ type: 'FeatureCollection', features: actorFeats });

  /* Corridors GeoJSON */
  const corrFeats = [];
  if (state.corridorsOn) {
    for (const p of view.slice(0, 95)) {
      const targets = (p.nodes && p.nodes.length ? p.nodes : [p.node]).filter(Boolean);
      for (const nd of targets) {
        const tgt = nodeTarget(nd);
        if (!tgt) continue;
        const pts = arcPoints([p.lon, p.lat], tgt, 28);
        if (pts.length < 2) continue;
        corrFeats.push({
          type: 'Feature',
          geometry: { type: 'LineString', coordinates: pts },
          properties: { color: p.active ? t.crit : VEC_COLOR(p.group_name), active: !!p.active },
        });
      }
    }
  }
  const corrSrc = map.getSource('corridors-src');
  if (corrSrc) corrSrc.setData({ type: 'FeatureCollection', features: corrFeats });
  if (map.getLayer('corridors-line')) {
    map.setLayoutProperty('corridors-line', 'visibility', state.corridorsOn ? 'visible' : 'none');
  }
  if (map.getLayer('threat-heat')) {
    map.setLayoutProperty('threat-heat', 'visibility', state.heatOn ? 'visible' : 'none');
  }
  $('corridorReadout').textContent = state.corridorsOn ? `${corrFeats.length} corr` : 'off';

  renderNodesOnMap();
  updateChoropleth(view);

  if (state.autoFitOn && view.length && !state.selectedIp && !state.selectedNode && !scrubOpen) {
    fitMapToThreats(view);
  }
}

/* ---------------- focus, selection & inspector ---------------- */
export function drawFocusForActor(p, fireArc = false) {
  if (!styleReady || !map || !map.getSource('focus-src')) return;
  if (!p || p.lat == null || p.lon == null) return;
  const feats = [{
    type: 'Feature',
    geometry: { type: 'Point', coordinates: [p.lon, p.lat] },
    properties: {},
  }];
  const targets = (p.nodes && p.nodes.length ? p.nodes : [p.node]).filter(Boolean);
  for (const nd of targets) {
    const tgt = nodeTarget(nd);
    if (!tgt) continue;
    const pts = arcPoints([p.lon, p.lat], tgt, 42);
    const col = VEC_COLOR(p.group_name);
    if (pts.length >= 2) {
      feats.push({ type: 'Feature', geometry: { type: 'LineString', coordinates: pts }, properties: { color: col } });
    }
    if (fireArc) spawnArc([p.lat, p.lon], tgt, col, 1150, true);
  }
  map.getSource('focus-src').setData({ type: 'FeatureCollection', features: feats });
}

export function drawFocusForNode(n) {
  if (!styleReady || !map || !map.getSource('focus-src')) return;
  const tgt = nodeTarget(n.node);
  if (!tgt) return;
  const feats = [{ type: 'Feature', geometry: { type: 'Point', coordinates: tgt }, properties: {} }];
  const incoming = filteredMapPoints().filter(p => p.node === n.node || (p.nodes || []).includes(n.node));
  incoming.slice(0, 40).forEach((p, idx) => {
    const pts = arcPoints([p.lon, p.lat], tgt, 32);
    const col = p.active ? T().crit : T().warn;
    if (pts.length >= 2) {
      feats.push({ type: 'Feature', geometry: { type: 'LineString', coordinates: pts }, properties: { color: col } });
    }
    if (idx < 8) setTimeout(() => spawnArc([p.lat, p.lon], tgt, col, 1050, true), idx * 140);
  });
  map.getSource('focus-src').setData({ type: 'FeatureCollection', features: feats });
}

export function clearFocus() {
  if (styleReady && map && map.getSource('focus-src')) {
    map.getSource('focus-src').setData(EMPTY_FC);
  }
}

export function clearMapSelection() {
  state.selectedIp = null;
  state.selectedNode = null;
  clearFocus();
  $('mapInspector').classList.remove('on');
}

export function selectActorOnMap(p, fly = true) {
  state.selectedIp = p.ip;
  state.selectedNode = null;
  drawFocusForActor(p, true);
  if (fly && map && p.lat != null && p.lon != null) {
    const tgt = nodeTarget(p.node);
    if (tgt && !state.globeOn && Math.abs(tgt[0] - p.lon) <= 170) {
      const b = new maplibregl.LngLatBounds([p.lon, p.lat], [p.lon, p.lat]).extend(tgt);
      map.fitBounds(b, { padding: 70, maxZoom: 6.5, duration: 850 });
    } else {
      map.flyTo({ center: [p.lon, p.lat], zoom: Math.max(map.getZoom(), 4.5), duration: 800 });
    }
  }
  const tgt = nodeTarget(p.node);
  const distTxt = tgt ? `${haversineKm([p.lat, p.lon], [tgt[1], tgt[0]]).toLocaleString('id-ID')} km` : '—';
  const nodes = (p.nodes && p.nodes.length ? p.nodes : [p.node]).filter(Boolean);
  const jails = p.jails || [];
  const asnTxt = fmtAsn(p.asn, p.org);
  const box = $('mapInspector');
  box.innerHTML = `
    <div class="insp-head">
      <span class="fl" style="font-size:15px">${FLAG(p.cc)}</span>
      <div style="min-width:0;flex:1">
        <div class="insp-title mono">${esc(p.ip)}</div>
        <div style="font-size:10px;color:var(--dim)">${esc(p.country || 'Unknown')}${p.city ? ' · ' + esc(p.city) : ''}</div>
        ${asnTxt ? `<div class="mono" style="font-size:9.5px;color:var(--txt2);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(asnTxt)}</div>` : ''}
      </div>
      ${p.active ? '<span class="badge-mini">ACTIVE</span>' : '<span class="jchip">RELEASED</span>'}
      <button class="insp-close" id="inspClose" title="Close">✕</button>
    </div>
    <div class="insp-meta">
      <div class="insp-stat"><small>Bans (window)</small><b class="mono" style="color:${p.active ? 'var(--crit-txt)' : 'var(--txt)'}">${p.hits || 0}</b></div>
      <div class="insp-stat"><small>Vector Distance</small><b class="mono" style="color:var(--acc)">${distTxt}</b></div>
    </div>
    <div class="insp-tags">
      ${nodes.map(nd => `<span class="ndot ${NCLS(nd)}">${esc(nd)}</span>`).join('')}
      ${jails.map(j => `<span class="jchip">${esc(j)}</span>`).join('')}
      ${p.group_name ? `<span class="ngrp ${esc(p.group_name)}">${esc(p.group_name)}</span>` : ''}
    </div>
    <div class="insp-actions">
      <button class="insp-btn primary" id="inspIntel">DEEP INTEL →</button>
      <button class="insp-btn" id="inspTrace">⚡ TRACE</button>
      ${state.activeResp && state.activeResp.enabled
        ? (p.active
            ? '<button class="insp-btn okbtn" id="inspAct">UNBAN</button>'
            : '<button class="insp-btn danger" id="inspAct">BAN</button>')
        : '<button class="insp-btn" id="inspFilter">FILTER</button>'}
    </div>`;
  box.classList.add('on');
  $('inspClose').onclick = e => { e.stopPropagation(); clearMapSelection(); };
  $('inspIntel').onclick = e => { e.stopPropagation(); hooks.openDrawer(p.ip); };
  $('inspTrace').onclick = e => { e.stopPropagation(); drawFocusForActor(p, true); };
  const actBtn = $('inspAct');
  if (actBtn && hooks.onQuickAction) {
    actBtn.onclick = e => {
      e.stopPropagation();
      hooks.onQuickAction(p.active ? 'unban' : 'ban', p.ip, p.node || 'all', (jails[0]) || 'sshd');
    };
  }
  const fltBtn = $('inspFilter');
  if (fltBtn) fltBtn.onclick = e => { e.stopPropagation(); hooks.onFilterFeed(p.ip); };
}

export function selectNodeOnMap(n, fly = true) {
  state.selectedNode = n.node;
  state.selectedIp = null;
  drawFocusForNode(n);
  if (fly && map && n.lat != null && n.lon != null) {
    map.flyTo({ center: [n.lon, n.lat], zoom: Math.max(map.getZoom(), 4.5), duration: 800 });
  }
  const incoming = state.mapPts.filter(p => p.node === n.node || (p.nodes || []).includes(n.node));
  const jl = (n.jail_list || '').split(',').filter(Boolean);
  const box = $('mapInspector');
  box.innerHTML = `
    <div class="insp-head">
      <span class="ndot ${NCLS(n.node)}">${esc(n.node)}</span>
      <div>
        <div class="insp-title">${esc(n.host || n.node)}</div>
        <div style="font-size:10px;color:var(--dim)">${FLAG(n.geo_cc)} ${esc(n.geo_country || 'Protected Node')}</div>
      </div>
      <span class="jchip" style="color:${n.online ? 'var(--ok-txt)' : 'var(--crit-txt)'}">${n.online ? 'ONLINE' : 'OFFLINE'}</span>
      <button class="insp-close" id="inspClose">✕</button>
    </div>
    <div class="insp-meta">
      <div class="insp-stat"><small>Incoming Actors</small><b class="mono" style="color:var(--warn)">${incoming.length}</b></div>
      <div class="insp-stat"><small>Active Bans</small><b class="mono" style="color:var(--crit-txt)">${n.active_bans || 0}</b></div>
    </div>
    <div class="insp-tags">
      ${jl.length ? jl.map(j => `<span class="jchip">${esc(j)}</span>`).join('') : '<span class="jchip">no jails reported</span>'}
    </div>
    <div class="insp-actions">
      <button class="insp-btn primary" id="inspScope">${state.node === n.node ? 'SHOW ALL NODES' : 'SCOPE TO NODE'}</button>
      <button class="insp-btn" id="inspPulse">⚡ SHOW VECTORS</button>
    </div>`;
  box.classList.add('on');
  $('inspClose').onclick = e => { e.stopPropagation(); clearMapSelection(); };
  $('inspScope').onclick = e => { e.stopPropagation(); hooks.onScopeNode(state.node === n.node ? 'all' : n.node); };
  $('inspPulse').onclick = e => { e.stopPropagation(); drawFocusForNode(n); };
}

export function pingIpOnMap(ip) {
  const p = state.mapPts.find(x => x.ip === ip);
  if (!p || p.lat == null || p.lon == null) return;
  if (!state.selectedIp && !state.selectedNode) drawFocusForActor(p, false);
}

export function locateIp(ip, alsoOpenDrawer = false) {
  const p = state.mapPts.find(x => x.ip === ip);
  if (p) {
    selectActorOnMap(p, true);
  } else {
    const b = state.bannedList.find(x => x.ip === ip);
    if (b && b.lat != null && b.lon != null && map) {
      map.flyTo({ center: [b.lon, b.lat], zoom: 5, duration: 750 });
    }
  }
  if (alsoOpenDrawer) hooks.openDrawer(ip);
}

/* ---------------- filter pills & popovers ---------------- */
export function renderActiveFilterPills() {
  const pills = [];
  if (state.mapState !== 'all') pills.push({ k: 'state', label: `STATE: ${state.mapState.toUpperCase()}` });
  if (state.mapVec !== 'all') pills.push({ k: 'vec', label: `VECTOR: ${state.mapVec.toUpperCase()}` });
  if (state.mapCountry) pills.push({ k: 'country', label: `${FLAG(state.mapCountry)} ${state.mapCountryName || state.mapCountry}` });
  const has = pills.length > 0;
  $('btnFilterPop').classList.toggle('has-filter', has);
  $('btnResetFilters').classList.toggle('on', has);
  const host = $('activeFilterPills');
  host.classList.toggle('on', has);
  host.innerHTML = pills.map(p => `<button class="chip chip-active-tag" data-clr="${p.k}">${esc(p.label)} ✕</button>`).join('');
  host.querySelectorAll('[data-clr]').forEach(btn => {
    btn.onclick = e => {
      e.stopPropagation();
      const k = btn.dataset.clr;
      if (k === 'state') { state.mapState = 'all'; document.querySelectorAll('[data-mstate]').forEach(x => x.classList.toggle('on', x.dataset.mstate === 'all')); }
      if (k === 'vec') { state.mapVec = 'all'; document.querySelectorAll('[data-mvec]').forEach(x => x.classList.toggle('on', x.dataset.mvec === 'all')); }
      if (k === 'country') { state.mapCountry = ''; state.mapCountryName = ''; document.querySelectorAll('.ccrow').forEach(el => el.classList.remove('active-cc')); }
      renderMap();
    };
  });
}

export function closeMapPopovers() {
  $('popFilter').classList.remove('on');
  $('popLayers').classList.remove('on');
  $('btnFilterPop').classList.remove('on');
  $('btnLayersPop').classList.remove('on');
}

export function toggleMapPopover(which) {
  const pop = which === 'filter' ? $('popFilter') : $('popLayers');
  const btn = which === 'filter' ? $('btnFilterPop') : $('btnLayersPop');
  const wasOn = pop.classList.contains('on');
  closeMapPopovers();
  if (!wasOn) { pop.classList.add('on'); btn.classList.add('on'); }
}

export function setCountryFilter(cc, name) {
  const code = (cc || '').toUpperCase();
  if (state.mapCountry === code) { state.mapCountry = ''; state.mapCountryName = ''; }
  else { state.mapCountry = code; state.mapCountryName = name || code; toast(`Map filtered to ${state.mapCountryName}`); }
  renderMap();
  if (state.mapCountry) {
    const pts = filteredMapPoints();
    if (pts.length) fitMapToThreats(pts);
  }
  document.querySelectorAll('.ccrow').forEach(el => el.classList.toggle('active-cc', el.dataset.cc === state.mapCountry));
}

export function fitMapToThreats(list) {
  if (!map) return;
  const pts = list || filteredMapPoints();
  const coords = pts.map(p => [p.lon, p.lat]);
  (state.nodes || []).forEach(n => { if (n.lat != null && n.lon != null) coords.push([n.lon, n.lat]); });
  if (!coords.length) { map.flyTo({ center: [15, 18], zoom: 1.8, duration: 800 }); return; }
  const b = coords.reduce((acc, c) => acc.extend(c), new maplibregl.LngLatBounds(coords[0], coords[0]));
  map.fitBounds(b, { padding: 55, maxZoom: 6.5, duration: 850 });
}

export function flyToRegion(key) {
  if (!map || !REGIONS[key]) return;
  map.fitBounds(REGIONS[key], { padding: 28, duration: 850 });
}

/* ---------------- 2D Mercator <-> 3D Globe projection ---------------- */
export function toggleGlobe(forceVal) {
  if (!map || !styleReady) return;
  state.globeOn = forceVal != null ? !!forceVal : !state.globeOn;
  try {
    map.setProjection({ type: state.globeOn ? 'globe' : 'mercator' });
    if (state.globeOn) {
      map.easeTo({ center: [48, 16], zoom: 1.85, pitch: 18, duration: 750 });
    } else {
      map.easeTo({ center: [22, 16], pitch: 0, bearing: 0, zoom: 1.15, duration: 700 });
    }
  } catch (e) {
    console.warn('Globe projection unsupported:', e);
    state.globeOn = false;
  }
  $('mapStage').classList.toggle('is-globe', state.globeOn);
  $('btnGlobe').classList.toggle('on', state.globeOn);
  $('btnGlobe').textContent = state.globeOn ? '3D GLOBE' : '2D FLAT';
  renderMap();
  if (state.selectedIp) {
    const p = state.mapPts.find(x => x.ip === state.selectedIp);
    if (p) drawFocusForActor(p, false);
  }
  toast(state.globeOn ? '3D Threat Globe active' : '2D Tactical Mercator active');
}

export function setBasemapMode(mode) {
  activeBaseMode = mode;
  document.querySelectorAll('[data-base]').forEach(b => b.classList.toggle('on', b.dataset.base === mode));
  rebuildStyle();
}

export function setClusterMode(enabled) {
  state.clusterOn = !!enabled;
  $('btnCluster').classList.toggle('on', state.clusterOn);
  if (styleReady && map) {
    addActorsSourceAndLayers();
    renderMap();
  }
}

export function rebuildStyle() {
  if (!map) return;
  styleReady = false;
  /* diff:false guarantees MapLibre v5 fires 'style.load' and cleanly rebuilds
     custom sprites, GeoJSON sources, and threat overlay layers every time. */
  map.setStyle(buildStyle(activeBaseMode), { diff: false });
}

export function resizeMap() {
  if (map) { try { map.resize(); } catch (_) {} }
}

/* ---------------- Incident Attack Time-Scrubber ---------------- */
function fmtScrubTime(ep) {
  const d = new Date(ep * 1000);
  const mm = String(d.getMonth() + 1).padStart(2, '0');
  const dd = String(d.getDate()).padStart(2, '0');
  const hh = String(d.getHours()).padStart(2, '0');
  const mi = String(d.getMinutes()).padStart(2, '0');
  return `${mm}-${dd} ${hh}:${mi}`;
}

function updateScrubUI() {
  const evs = state.mapTimeline || [];
  const span = Math.max(1, state.timelineMax - state.timelineMin);
  const curEp = Math.round(state.timelineMin + scrubPos * span);
  $('scrubRange').value = String(Math.round(scrubPos * 1000));
  $('scrubTime').textContent = evs.length ? fmtScrubTime(curEp) : 'no events';
  const countUpTo = evs.filter(e => e.e <= curEp).length;
  $('scrubCnt').textContent = `${countUpTo}/${evs.length}`;
}

function stepScrubber(now) {
  if (!scrubPlaying || !scrubOpen) { scrubRaf = null; return; }
  const dt = Math.min(0.1, (now - scrubLastTs) / 1000);
  scrubLastTs = now;
  const sweepSec = 18 / scrubSpeed;
  scrubPos = Math.min(1, scrubPos + dt / sweepSec);
  const evs = state.mapTimeline || [];
  const span = Math.max(1, state.timelineMax - state.timelineMin);
  const curEp = state.timelineMin + scrubPos * span;

  let fired = 0;
  for (let i = scrubLastIdx + 1; i < evs.length; i++) {
    if (evs[i].e > curEp) break;
    scrubLastIdx = i;
    if (fired < 3) {
      const e = evs[i];
      const tgt = nodeTarget(e.n);
      if (tgt && e.lat != null && e.lon != null) {
        spawnArc([e.lat, e.lon], tgt, VEC_COLOR(e.g), 1050, true);
        fired++;
      }
    }
  }
  updateScrubUI();
  renderMap();

  if (scrubPos >= 1) {
    scrubPlaying = false;
    $('scrubPlay').classList.remove('playing');
    $('scrubPlay').textContent = '▶';
    scrubRaf = null;
    return;
  }
  scrubRaf = requestAnimationFrame(stepScrubber);
}

export function toggleScrubber(forceOpen) {
  scrubOpen = forceOpen != null ? !!forceOpen : !scrubOpen;
  $('mapScrubber').classList.toggle('on', scrubOpen);
  $('mapStage').classList.toggle('scrubber-on', scrubOpen);
  $('btnScrub').classList.toggle('on', scrubOpen);
  if (!scrubOpen) {
    scrubPlaying = false;
    $('scrubPlay').classList.remove('playing');
    $('scrubPlay').textContent = '▶';
    scrubPos = 1;
    renderMap();
  } else {
    scrubPos = 0;
    scrubLastIdx = -1;
    updateScrubUI();
    renderMap();
    /* Auto-start playback cleanly when opened */
    if ((state.mapTimeline || []).length) {
      scrubPlaying = true;
      $('scrubPlay').classList.add('playing');
      $('scrubPlay').textContent = '❚❚';
      scrubLastTs = performance.now();
      scrubRaf = requestAnimationFrame(stepScrubber);
    }
  }
}

/* ---------------- initialize MapLibre GL v5 ---------------- */
export function initMap(callbacks) {
  hooks = { ...hooks, ...callbacks };

  if (typeof window.maplibregl === 'undefined') {
    throw new Error('MapLibre GL JS failed to load from CDN');
  }

  map = new maplibregl.Map({
    container: 'map',
    style: buildStyle(activeBaseMode),
    center: [22, 16],
    zoom: 1.15,
    minZoom: 0.85,
    maxZoom: 14,
    renderWorldCopies: true,
    attributionControl: false,
    canvasContextAttributes: {
      antialias: true,
      failIfMajorPerformanceCaveat: false,
    },
  });

  map.on('error', ev => {
    const msg = (ev && ev.error && ev.error.message) || String(ev && ev.error || 'map error');
    console.warn('[AEGIS map]', msg);
    (window.__aegisMapErrors = window.__aegisMapErrors || []).push(msg);
  });

  map.addControl(new maplibregl.AttributionControl({ compact: true }), 'bottom-right');
  map.addControl(new maplibregl.NavigationControl({ showCompass: true, visualizePitch: true }), 'bottom-right');

  hoverPopup = new maplibregl.Popup({
    closeButton: false,
    closeOnClick: false,
    className: 'tactip-pop',
    offset: 12,
  });

  map.on('style.load', () => {
    styleReady = true;
    try {
      map.setProjection({ type: state.globeOn ? 'globe' : 'mercator' });
    } catch (_) {}
    addThreatLayers();
    renderMap();
    if (state.selectedIp) {
      const p = state.mapPts.find(x => x.ip === state.selectedIp);
      if (p) drawFocusForActor(p, false);
    } else if (state.selectedNode) {
      const n = state.nodes.find(x => x.node === state.selectedNode);
      if (n) drawFocusForNode(n);
    }
  });

  /* Live coordinate & zoom readout */
  const updateReadout = ll => {
    const c = ll || map.getCenter();
    const lat = `${Math.abs(c.lat).toFixed(2)}°${c.lat >= 0 ? 'N' : 'S'}`;
    const lon = `${Math.abs(c.lng).toFixed(2)}°${c.lng >= 0 ? 'E' : 'W'}`;
    $('coordReadout').innerHTML = `<b>${lat}</b> <b>${lon}</b> · Z${map.getZoom().toFixed(1)}`;
  };
  map.on('mousemove', e => updateReadout(e.lngLat));
  map.on('zoomend', () => updateReadout(null));

  /* Unified priority-ordered click handler: node > cluster > actor > empty map */
  map.on('click', async e => {
    const queryLayer = id => map.getLayer(id) ? map.queryRenderedFeatures(e.point, { layers: [id] }) : [];

    const nodeHits = queryLayer('nodes-icon');
    if (nodeHits.length) {
      const n = state.nodes.find(x => x.node === nodeHits[0].properties.node);
      if (n) selectNodeOnMap(n, true);
      return;
    }

    const clusterHits = queryLayer('clusters-circle');
    if (clusterHits.length) {
      const f = clusterHits[0];
      const src = map.getSource('actors-src');
      if (src) {
        try {
          const zoom = await src.getClusterExpansionZoom(f.properties.cluster_id);
          map.easeTo({ center: f.geometry.coordinates, zoom: Math.min(zoom + 0.6, 10), duration: 600 });
        } catch (_) {}
      }
      return;
    }

    const actorHits = queryLayer('actors-dot');
    if (actorHits.length) {
      const p = state.mapPts.find(x => x.ip === actorHits[0].properties.ip);
      if (p) selectActorOnMap(p, true);
      return;
    }

    closeMapPopovers();
    clearMapSelection();
  });

  /* Hover tooltip: Attackers */
  map.on('mouseenter', 'actors-dot', e => {
    if (hoverCountryCode) {
      hoverCountryCode = '';
      if (map.getLayer('country-hover-line')) map.setFilter('country-hover-line', ['==', ['get', 'ADM0_A3'], '']);
    }
    map.getCanvas().style.cursor = 'pointer';
    const f = e.features && e.features[0];
    if (!f) return;
    const pr = f.properties;
    const asnLine = (pr.asn || pr.org) ? `<br><span class="mono" style="color:var(--txt2);font-size:9.5px">${esc(fmtAsn(pr.asn || null, pr.org || null))}</span>` : '';
    hoverPopup.setLngLat(f.geometry.coordinates).setHTML(
      `<b class="mono" style="color:var(--acc)">${esc(pr.ip)}</b> ${pr.active ? '<span style="color:var(--crit-txt);font-weight:800">● ACTIVE</span>' : ''}<br>` +
      `${FLAG(pr.cc)} ${esc(pr.country || '?')}${pr.city ? ' · ' + esc(pr.city) : ''}${asnLine}<br>` +
      `<span style="color:var(--dim)">${pr.hits} ban${pr.hits > 1 ? 's' : ''} → ${esc(pr.nodes || pr.node)}</span>`
    ).addTo(map);
    const p = state.mapPts.find(x => x.ip === pr.ip);
    if (p && !state.selectedIp && !state.selectedNode) drawFocusForActor(p, false);
  });
  map.on('mouseleave', 'actors-dot', () => {
    map.getCanvas().style.cursor = '';
    hoverPopup.remove();
    if (!state.selectedIp && !state.selectedNode) clearFocus();
  });

  /* Hover tooltip: Clusters */
  map.on('mouseenter', 'clusters-circle', e => {
    if (hoverCountryCode) {
      hoverCountryCode = '';
      if (map.getLayer('country-hover-line')) map.setFilter('country-hover-line', ['==', ['get', 'ADM0_A3'], '']);
    }
    map.getCanvas().style.cursor = 'pointer';
    const f = e.features && e.features[0];
    if (!f) return;
    const pr = f.properties;
    hoverPopup.setLngLat(f.geometry.coordinates).setHTML(
      `<b style="color:var(--acc)">${pr.point_count} Threat Actors</b><br>` +
      `<span style="color:var(--crit-txt);font-weight:700">${pr.active_cnt || 0} active</span> · ` +
      `<span style="color:var(--dim)">${pr.total_hits || 0} bans · click to expand</span>`
    ).addTo(map);
  });
  map.on('mouseleave', 'clusters-circle', () => {
    map.getCanvas().style.cursor = '';
    hoverPopup.remove();
  });

  /* Hover tooltip: Protected Nodes */
  map.on('mouseenter', 'nodes-icon', e => {
    if (hoverCountryCode) {
      hoverCountryCode = '';
      if (map.getLayer('country-hover-line')) map.setFilter('country-hover-line', ['==', ['get', 'ADM0_A3'], '']);
    }
    map.getCanvas().style.cursor = 'pointer';
    const f = e.features && e.features[0];
    if (!f) return;
    const pr = f.properties;
    hoverPopup.setLngLat(f.geometry.coordinates).setHTML(
      `<b style="color:var(--acc)">🛡 ${esc(pr.node)}</b> · ${pr.online ? '<span style="color:var(--ok-txt)">ONLINE</span>' : '<span style="color:var(--crit-txt)">OFFLINE</span>'}<br>` +
      `${esc(pr.host || '')} ${pr.geo_country ? '· ' + esc(pr.geo_country) : ''}<br>` +
      `<span style="color:var(--dim)">${pr.active_bans || 0} active bans · click to inspect</span>`
    ).addTo(map);
    const n = state.nodes.find(x => x.node === pr.node);
    if (n && !state.selectedIp && !state.selectedNode) drawFocusForNode(n);
  });
  map.on('mouseleave', 'nodes-icon', () => {
    map.getCanvas().style.cursor = '';
    hoverPopup.remove();
    if (!state.selectedIp && !state.selectedNode) clearFocus();
  });

  /* Hover highlight on shaded choropleth countries */
  map.on('mousemove', 'country-choropleth', e => {
    if (!state.choroplethOn) return;
    const hitTop = ['actors-dot', 'clusters-circle', 'nodes-icon'].filter(l => map.getLayer(l));
    if (hitTop.length && map.queryRenderedFeatures(e.point, { layers: hitTop }).length) return;
    const f = e.features && e.features[0];
    const iso3 = f ? (f.properties.ADM0_A3 || '') : '';
    const cc = ISO3_TO_2[iso3];
    const bans = cc ? filteredMapPoints().filter(p => (p.cc || '').toUpperCase() === cc).reduce((a, x) => a + (x.hits || 1), 0) : 0;
    if (iso3 && bans > 0) {
      if (hoverCountryCode !== iso3) {
        hoverCountryCode = iso3;
        if (map.getLayer('country-hover-line')) map.setFilter('country-hover-line', ['==', ['get', 'ADM0_A3'], iso3]);
      }
      hoverPopup.setLngLat(e.lngLat).setHTML(
        `${FLAG(cc)} <b>${esc(f.properties.NAME || cc)}</b> · <span style="color:var(--acc);font-weight:700">${bans} bans</span>`
      ).addTo(map);
    } else if (hoverCountryCode) {
      hoverCountryCode = '';
      if (map.getLayer('country-hover-line')) map.setFilter('country-hover-line', ['==', ['get', 'ADM0_A3'], '']);
      hoverPopup.remove();
    }
  });
  map.on('mouseleave', 'country-choropleth', () => {
    if (hoverCountryCode) {
      hoverCountryCode = '';
      if (map.getLayer('country-hover-line')) map.setFilter('country-hover-line', ['==', ['get', 'ADM0_A3'], '']);
      hoverPopup.remove();
    }
  });

  /* Wire scrubber bar controls */
  $('scrubPlay').onclick = () => {
    if (!state.mapTimeline.length) { toast('No geo-located bans in window'); return; }
    scrubPlaying = !scrubPlaying;
    if (scrubPlaying) {
      if (scrubPos >= 0.999) { scrubPos = 0; scrubLastIdx = -1; }
      $('scrubPlay').classList.add('playing');
      $('scrubPlay').textContent = '❚❚';
      scrubLastTs = performance.now();
      scrubRaf = requestAnimationFrame(stepScrubber);
    } else {
      $('scrubPlay').classList.remove('playing');
      $('scrubPlay').textContent = '▶';
    }
  };
  $('scrubRange').oninput = e => {
    scrubPos = Number(e.target.value) / 1000;
    const span = Math.max(1, state.timelineMax - state.timelineMin);
    const curEp = state.timelineMin + scrubPos * span;
    scrubLastIdx = state.mapTimeline.findLastIndex ? state.mapTimeline.findLastIndex(x => x.e <= curEp)
      : state.mapTimeline.reduce((acc, x, i) => x.e <= curEp ? i : acc, -1);
    updateScrubUI();
    renderMap();
  };
  $('scrubSpeed').onclick = () => {
    scrubSpeed = scrubSpeed === 1 ? 2 : scrubSpeed === 2 ? 5 : 1;
    $('scrubSpeed').textContent = `${scrubSpeed}×`;
  };
  $('scrubClose').onclick = () => toggleScrubber(false);

  /* ResizeObserver for smooth WebGL canvas resize */
  if (window.ResizeObserver) {
    try { new ResizeObserver(() => resizeMap()).observe($('map')); } catch (_) {}
  }
}
