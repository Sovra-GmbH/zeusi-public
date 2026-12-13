// The constellation (docs/plans/2026-12-03-memory-dashboard.md KTD9, KTD10): notes as stars on a 2D canvas.
//
// Stars are notes (colour = scope, size = link degree, brightness = recency), lines are resolved wiki-links, faint
// nebulae are folder clusters. Layout: a small seeded simulation (repulsion on a spatial grid, link springs, a pull
// to the note's cluster anchor; the anchors themselves are packed first so clusters do not overlap). The same data
// gives the same picture. The first layout runs before the first frame; the last settling is animated unless the
// reader prefers reduced motion. Nothing animates while the tab is hidden. Labels are placed greedily by priority and
// never overlap each other or the panels. No network, no DOM besides the canvas.

// The scopes the page names, with their colours. A note in any other stored scope is still drawn, counted and read,
// in the neutral colour, and its scope is named "Other": the bundle names no other scope.
export const SCOPE_RGB = Object.freeze({
  work: [167, 139, 250],
  product: [103, 232, 249],
  personal: [251, 191, 36],
});
export const SCOPE_NAMES = Object.freeze({ work: 'Work', product: 'Northbank product', personal: 'Personal' });
export const OTHER_SCOPE_NAME = 'Other';
const OTHER_RGB = [203, 213, 225];
const GA = Math.PI * (3 - Math.sqrt(5));
const SIZE_R = [2.2, 3.1, 4.2, 5.5, 7.2];
const FONT = 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif';
const DAY = 86_400_000;

export const rgbOf = (scope) => SCOPE_RGB[scope] ?? OTHER_RGB;
/** The name the page shows for a scope: its own name when listed above, else "Other" (never the stored value). */
export const scopeName = (scope) => (Object.hasOwn(SCOPE_NAMES, scope) ? SCOPE_NAMES[scope] : OTHER_SCOPE_NAME);
const rgba = (c, a) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;

function mulberry32(seed) {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hash(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

const clamp = (v, a, b) => (v < a ? a : v > b ? b : v);
const ease = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

/** A glow sprite: white core, scope-coloured halo. */
function makeSprite(rgb, size = 96) {
  const c = document.createElement('canvas');
  c.width = c.height = size;
  const g = c.getContext('2d');
  const h = size / 2;
  const grd = g.createRadialGradient(h, h, 0, h, h, h);
  grd.addColorStop(0, 'rgba(255,255,255,1)');
  grd.addColorStop(0.06, 'rgba(255,255,255,0.96)');
  grd.addColorStop(0.12, rgba(rgb, 0.92));
  grd.addColorStop(0.24, rgba(rgb, 0.36));
  grd.addColorStop(0.5, rgba(rgb, 0.08));
  grd.addColorStop(1, rgba(rgb, 0));
  g.fillStyle = grd;
  g.fillRect(0, 0, size, size);
  return c;
}

/** The night behind the stars: gradient, two faint nebulae, seeded dust, a vignette. Drawn once per size. */
function makeBackdrop(w, h, dpr) {
  const c = document.createElement('canvas');
  c.width = Math.max(1, Math.round(w * dpr));
  c.height = Math.max(1, Math.round(h * dpr));
  const g = c.getContext('2d');
  g.scale(dpr, dpr);
  const base = g.createLinearGradient(0, 0, 0, h);
  base.addColorStop(0, '#070912');
  base.addColorStop(0.55, '#090c16');
  base.addColorStop(1, '#0c101b');
  g.fillStyle = base;
  g.fillRect(0, 0, w, h);
  const glow = (x, y, r, rgb, a) => {
    const grd = g.createRadialGradient(x, y, 0, x, y, r);
    grd.addColorStop(0, rgba(rgb, a));
    grd.addColorStop(1, rgba(rgb, 0));
    g.fillStyle = grd;
    g.fillRect(x - r, y - r, 2 * r, 2 * r);
  };
  glow(w * 0.74, h * 0.16, Math.max(w, h) * 0.55, [108, 92, 231], 0.13);
  glow(w * 0.1, h * 0.88, Math.max(w, h) * 0.45, [56, 189, 248], 0.06);
  glow(w * 0.95, h * 0.9, Math.max(w, h) * 0.3, [244, 114, 182], 0.035);
  const rnd = mulberry32(7);
  const n = Math.round((w * h) / 2600);
  for (let i = 0; i < n; i++) {
    const x = rnd() * w;
    const y = rnd() * h;
    const r = 0.25 + rnd() * rnd() * 1.05;
    g.fillStyle = `rgba(226,232,255,${0.12 + rnd() * 0.42})`;
    g.beginPath();
    g.arc(x, y, r, 0, Math.PI * 2);
    g.fill();
  }
  const v = g.createRadialGradient(w / 2, h / 2, Math.min(w, h) * 0.35, w / 2, h / 2, Math.max(w, h) * 0.78);
  v.addColorStop(0, 'rgba(0,0,0,0)');
  v.addColorStop(1, 'rgba(0,0,0,0.42)');
  g.fillStyle = v;
  g.fillRect(0, 0, w, h);
  return c;
}

/**
 * createSky(canvas, { onSelect(id|null), onHover(node|null, {x,y}) , reducedMotion }) -> controller.
 * setData(graph) takes the /app/api/graph answer (nodes, edges, clusters).
 */
export function createSky(canvas, opts = {}) {
  const ctx = canvas.getContext('2d');
  const reduced = !!opts.reducedMotion;
  let W = 1;
  let H = 1;
  let dpr = 1;
  let backdrop = null;
  const sprites = new Map();
  const spriteOf = (scope) => {
    let s = sprites.get(scope);
    if (!s) {
      s = makeSprite(rgbOf(scope));
      sprites.set(scope, s);
    }
    return s;
  };
  const insets = { top: 0, right: 0, bottom: 0, left: 0 };

  // Graph state (struct of arrays).
  let N = 0;
  let nodes = [];
  let X = new Float64Array(0);
  let Y = new Float64Array(0);
  let VX = new Float64Array(0);
  let VY = new Float64Array(0);
  let R = new Float64Array(0); // world collision radius
  let fixed = new Int8Array(0);
  let edges = [];
  let adj = [];
  let clusters = [];
  let AX = new Float64Array(0); // cluster anchors
  let AY = new Float64Array(0);
  let idIndex = new Map();
  let newest = 0;

  // View state.
  const cam = { x: 0, y: 0, k: 1 };
  let tween = null;
  let alpha = 0;
  let hover = -1;
  let selected = -1;
  let pulseUntil = 0;
  let hiddenScopes = new Set();
  let range = null;
  let highlight = null;
  let raf = 0;
  let dirty = true;
  // True while the camera shows the whole sky as fit() framed it (no pan, zoom or focus since): a change of the free
  // area (a panel opens or closes, the window resizes) then re-frames it; otherwise the sky stays where it was.
  let framed = true;

  // Spatial grid (world units).
  const CELL = 44;
  let grid = new Map();
  const cellKey = (cx, cy) => cx * 73856093 ^ cy * 19349663;
  function rebuildGrid() {
    grid = new Map();
    for (let i = 0; i < N; i++) {
      const key = cellKey(Math.floor(X[i] / CELL), Math.floor(Y[i] / CELL));
      const a = grid.get(key);
      if (a) a.push(i);
      else grid.set(key, [i]);
    }
  }

  function visible(i) {
    return !hiddenScopes.has(nodes[i].scope);
  }
  function inRange(i) {
    if (!range) return true;
    const t = nodes[i].t;
    return t >= range.from && t < range.to;
  }

  // ---- layout ------------------------------------------------------------------------------------------------------

  /** Cluster anchors: discs sized by their notes, packed to the free area's shape (wide screen: a wide band). */
  function packAnchors(aspect) {
    const C = clusters.length;
    AX = new Float64Array(C);
    AY = new Float64Array(C);
    const order = clusters.map((c, i) => i).sort((a, b) => clusters[b].count - clusters[a].count || a - b);
    const rad = clusters.map((c) => 19 * Math.sqrt(c.count) + 30);
    const S = 80 + 3.6 * Math.sqrt(N);
    const sx = 1 / Math.sqrt(aspect);
    const sy = Math.sqrt(aspect);
    order.forEach((ci, k) => {
      const r = k === 0 ? 0 : S * Math.sqrt(k + 0.3);
      AX[ci] = r * Math.cos(k * GA) * sx;
      AY[ci] = r * Math.sin(k * GA) * sy;
    });
    // Links between clusters pull them together; overlapping discs push apart.
    const pair = new Map();
    for (const [a, b] of edges) {
      const ca = nodes[a].c;
      const cb = nodes[b].c;
      if (ca === cb) continue;
      const k = ca < cb ? `${ca}:${cb}` : `${cb}:${ca}`;
      pair.set(k, (pair.get(k) ?? 0) + 1);
    }
    for (let it = 0; it < 360; it++) {
      const cool = 1 - it / 360;
      for (const [k, w] of pair) {
        const [a, b] = k.split(':').map(Number);
        const dx = AX[b] - AX[a];
        const dy = AY[b] - AY[a];
        const d = Math.hypot(dx, dy) || 1;
        const want = rad[a] + rad[b] + 24;
        if (d > want) {
          const f = Math.min(0.02 * Math.log1p(w), 0.06) * (d - want) * cool;
          AX[a] += (dx / d) * f;
          AY[a] += (dy / d) * f;
          AX[b] -= (dx / d) * f;
          AY[b] -= (dy / d) * f;
        }
      }
      for (let a = 0; a < C; a++) {
        for (let b = a + 1; b < C; b++) {
          const dx = AX[b] - AX[a];
          const dy = AY[b] - AY[a];
          const d = Math.hypot(dx, dy) || 0.01;
          const min = rad[a] + rad[b] + 46;
          if (d < min) {
            const push = (min - d) * 0.5;
            const wa = clusters[b].count / (clusters[a].count + clusters[b].count);
            AX[a] -= (dx / d) * push * wa;
            AY[a] -= (dy / d) * push * wa;
            AX[b] += (dx / d) * push * (1 - wa);
            AY[b] += (dy / d) * push * (1 - wa);
          }
        }
        // The pull to the middle is weaker along the long side of the free area (aspect = height / width).
        AX[a] *= 1 - 0.005 * cool * aspect * aspect;
        AY[a] *= 1 - 0.005 * cool / (aspect * aspect);
      }
    }
    // Then fill the free area's shape: stretch the anchors along its long side (distances only grow, so no two discs
    // come to overlap). A little short of the full shape, so the outer stars keep room for their names.
    if (C < 3) return;
    let x0 = Infinity;
    let x1 = -Infinity;
    let y0 = Infinity;
    let y1 = -Infinity;
    for (let a = 0; a < C; a++) {
      x0 = Math.min(x0, AX[a] - rad[a]);
      x1 = Math.max(x1, AX[a] + rad[a]);
      y0 = Math.min(y0, AY[a] - rad[a]);
      y1 = Math.max(y1, AY[a] + rad[a]);
    }
    const want = 0.9 / aspect;
    const have = (x1 - x0) / Math.max(1, y1 - y0);
    const mx = (x0 + x1) / 2;
    const my = (y0 + y1) / 2;
    if (have < want) {
      const s = Math.min(1.9, want / have);
      for (let a = 0; a < C; a++) AX[a] = mx + (AX[a] - mx) * s;
    } else if (have > want * 1.25) {
      const s = Math.min(1.9, have / (want * 1.25));
      for (let a = 0; a < C; a++) AY[a] = my + (AY[a] - my) * s;
    }
  }

  function tick() {
    const a = alpha;
    rebuildGrid();
    // Repulsion and collision between near stars.
    for (const [key, list] of grid) {
      void key;
      for (const i of list) {
        const cx = Math.floor(X[i] / CELL);
        const cy = Math.floor(Y[i] / CELL);
        for (let ox = -1; ox <= 1; ox++) {
          for (let oy = -1; oy <= 1; oy++) {
            const other = grid.get(cellKey(cx + ox, cy + oy));
            if (!other) continue;
            for (const j of other) {
              if (j <= i) continue;
              let dx = X[j] - X[i];
              let dy = Y[j] - Y[i];
              let d2 = dx * dx + dy * dy;
              if (d2 > CELL * CELL * 2.2) continue;
              if (d2 < 1e-6) {
                dx = (hash(`${i}:${j}`) % 7) - 3 || 1;
                dy = 1;
                d2 = dx * dx + dy * dy;
              }
              const d = Math.sqrt(d2);
              let f = (420 * a) / (d2 + 30);
              const min = R[i] + R[j] + 3.5;
              if (d < min) f += (min - d) * 0.35;
              const fx = (dx / d) * f;
              const fy = (dy / d) * f;
              VX[i] -= fx;
              VY[i] -= fy;
              VX[j] += fx;
              VY[j] += fy;
            }
          }
        }
      }
    }
    // Link springs: short inside a cluster, long and weak across.
    for (const [i, j] of edges) {
      const same = nodes[i].c === nodes[j].c;
      const L = same ? 22 + 3 * (nodes[i].size + nodes[j].size) : 90;
      const k = (same ? 0.06 : 0.004) * a;
      const dx = X[j] - X[i];
      const dy = Y[j] - Y[i];
      const d = Math.hypot(dx, dy) || 1;
      const f = (d - L) * k;
      VX[i] += (dx / d) * f;
      VY[i] += (dy / d) * f;
      VX[j] -= (dx / d) * f;
      VY[j] -= (dy / d) * f;
    }
    // The pull home, then integrate with friction.
    for (let i = 0; i < N; i++) {
      const c = nodes[i].c;
      VX[i] += (AX[c] - X[i]) * 0.03 * a;
      VY[i] += (AY[c] - Y[i]) * 0.03 * a;
      if (fixed[i]) {
        VX[i] = 0;
        VY[i] = 0;
        continue;
      }
      VX[i] *= 0.58;
      VY[i] *= 0.58;
      X[i] += clamp(VX[i], -40, 40);
      Y[i] += clamp(VY[i], -40, 40);
    }
    alpha *= 0.985;
    if (alpha < 0.004) alpha = 0;
  }

  // ---- data --------------------------------------------------------------------------------------------------------

  function setData(g) {
    const raw = Array.isArray(g?.nodes) ? g.nodes : [];
    N = raw.length;
    clusters = (Array.isArray(g?.clusters) ? g.clusters : []).map((c) => ({ label: String(c.label ?? ''), scope: String(c.scope ?? ''), count: Number(c.count) || 0 }));
    if (clusters.length === 0) clusters = [{ label: '', scope: '', count: N }];
    nodes = raw.map((n) => ({
      id: Number(n.id), title: String(n.title ?? ''), scope: String(n.scope ?? ''),
      c: Number.isInteger(n.cluster) && n.cluster >= 0 && n.cluster < clusters.length ? n.cluster : 0,
      t: Date.parse(n.mtime) || 0, degree: Number(n.degree) || 0, size: clamp(Number(n.size) || 0, 0, 4),
    }));
    newest = nodes.reduce((m, n) => Math.max(m, n.t), 0);
    idIndex = new Map(nodes.map((n, i) => [n.id, i]));
    edges = (Array.isArray(g?.edges) ? g.edges : []).filter((e) => Array.isArray(e) && e[0] !== e[1] && e[0] >= 0 && e[1] >= 0 && e[0] < N && e[1] < N);
    adj = nodes.map(() => []);
    for (const [a, b] of edges) {
      if (!adj[a].includes(b)) adj[a].push(b);
      if (!adj[b].includes(a)) adj[b].push(a);
    }
    X = new Float64Array(N);
    Y = new Float64Array(N);
    VX = new Float64Array(N);
    VY = new Float64Array(N);
    R = new Float64Array(N);
    fixed = new Int8Array(N);
    const f0 = free();
    packAnchors(clamp(f0.h / f0.w, 0.45, 2));
    const rnd = mulberry32(hash(nodes.map((n) => n.id).join(',')));
    const counts = new Map();
    nodes.forEach((n, i) => {
      const k = counts.get(n.c) ?? 0;
      counts.set(n.c, k + 1);
      // A sunflower inside the cluster's disc: an even start, so the simulation only has to refine it.
      const r = 9 * Math.sqrt(k + 0.5) + rnd() * 3;
      X[i] = AX[n.c] + r * Math.cos(k * GA + rnd() * 0.3);
      Y[i] = AY[n.c] + r * Math.sin(k * GA + rnd() * 0.3);
      R[i] = SIZE_R[n.size] * 1.25;
    });
    hover = -1;
    selected = -1;
    alpha = 1;
    // The layout settles before the first frame; the last part is animated (unless reduced motion).
    const warm = reduced ? 520 : 380;
    for (let s = 0; s < warm && alpha > 0; s++) tick();
    if (reduced) alpha = 0;
    rebuildGrid();
    fit(false);
    kick();
  }

  // ---- camera ------------------------------------------------------------------------------------------------------

  const free = () => ({ x: insets.left, y: insets.top, w: Math.max(80, W - insets.left - insets.right), h: Math.max(80, H - insets.top - insets.bottom) });
  const centre = () => {
    const f = free();
    return { x: f.x + f.w / 2, y: f.y + f.h / 2 };
  };
  const toScreen = (x, y) => {
    const c = centre();
    return { x: (x - cam.x) * cam.k + c.x, y: (y - cam.y) * cam.k + c.y };
  };
  const toWorld = (sx, sy) => {
    const c = centre();
    return { x: (sx - c.x) / cam.k + cam.x, y: (sy - c.y) / cam.k + cam.y };
  };

  function bbox(only) {
    let x0 = Infinity;
    let y0 = Infinity;
    let x1 = -Infinity;
    let y1 = -Infinity;
    for (let i = 0; i < N; i++) {
      if (!visible(i) || (only && !only(i))) continue;
      x0 = Math.min(x0, X[i] - R[i]);
      y0 = Math.min(y0, Y[i] - R[i]);
      x1 = Math.max(x1, X[i] + R[i]);
      y1 = Math.max(y1, Y[i] + R[i]);
    }
    return x0 === Infinity ? null : { x0, y0, x1, y1 };
  }

  function moveTo(target, animate) {
    if (!animate || reduced) {
      Object.assign(cam, target);
      tween = null;
    } else tween = { from: { ...cam }, to: target, start: performance.now(), dur: 650 };
    kick();
  }

  function fit(animate = true, only = null) {
    const b = bbox(only);
    const f = free();
    if (!b) return;
    const pad = Math.min(70, f.w * 0.08);
    const k = clamp(Math.min((f.w - 2 * pad) / Math.max(40, b.x1 - b.x0), (f.h - 2 * pad) / Math.max(40, b.y1 - b.y0)), 0.18, 2.4);
    framed = !only;
    moveTo({ x: (b.x0 + b.x1) / 2, y: (b.y0 + b.y1) / 2, k }, animate);
  }

  function focusNode(i, animate = true) {
    if (i < 0) return;
    const f = free();
    const p = toScreen(X[i], Y[i]);
    const inside = p.x > f.x + 60 && p.x < f.x + f.w - 60 && p.y > f.y + 60 && p.y < f.y + f.h - 60;
    if (inside && cam.k >= 1.15) return;
    framed = false;
    // The star with the stars it links to and from, when they fit at a readable zoom (room around them for names).
    const near = [i, ...adj[i].filter(visible)];
    if (near.length > 1) {
      let x0 = Infinity;
      let y0 = Infinity;
      let x1 = -Infinity;
      let y1 = -Infinity;
      for (const j of near) {
        x0 = Math.min(x0, X[j]);
        y0 = Math.min(y0, Y[j]);
        x1 = Math.max(x1, X[j]);
        y1 = Math.max(y1, Y[j]);
      }
      const k = Math.min((f.w - 240) / Math.max(1, x1 - x0), (f.h - 140) / Math.max(1, y1 - y0), 1.6);
      if (k >= 0.45) {
        moveTo({ x: (x0 + x1) / 2, y: (y0 + y1) / 2, k }, animate);
        return;
      }
    }
    moveTo({ x: X[i], y: Y[i], k: Math.max(cam.k, 1.15) }, animate);
  }

  // ---- drawing -----------------------------------------------------------------------------------------------------

  function focusSet() {
    const at = hover >= 0 ? hover : selected;
    if (at < 0) return null;
    const s = new Set([at]);
    for (const j of adj[at]) s.add(j);
    return s;
  }

  function starRadius(i) {
    return SIZE_R[nodes[i].size] * Math.pow(clamp(cam.k, 0.3, 3), 0.55);
  }

  function brightness(i) {
    const age = Math.max(0, (newest - nodes[i].t) / DAY);
    return 0.42 + 0.58 * Math.exp(-age / 24);
  }

  function clusterGeometry() {
    const C = clusters.length;
    const sx = new Float64Array(C);
    const sy = new Float64Array(C);
    const n = new Float64Array(C);
    for (let i = 0; i < N; i++) {
      if (!visible(i)) continue;
      const c = nodes[i].c;
      sx[c] += X[i];
      sy[c] += Y[i];
      n[c]++;
    }
    const out = [];
    for (let c = 0; c < C; c++) {
      if (n[c] === 0) continue;
      const cx = sx[c] / n[c];
      const cy = sy[c] / n[c];
      const ds = [];
      for (let i = 0; i < N; i++) if (visible(i) && nodes[i].c === c) ds.push(Math.hypot(X[i] - cx, Y[i] - cy));
      ds.sort((a, b) => a - b);
      const r = ds[Math.floor(ds.length * 0.82)] ?? 0;
      out.push({ c, x: cx, y: cy, r: r + 26, n: n[c] });
    }
    return out;
  }

  const textWidth = new Map();
  function measure(font, text) {
    const key = `${font}|${text}`;
    let w = textWidth.get(key);
    if (w === undefined) {
      ctx.font = font;
      w = ctx.measureText(text).width;
      if (textWidth.size > 5000) textWidth.clear();
      textWidth.set(key, w);
    }
    return w;
  }

  function draw() {
    dirty = false;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.globalCompositeOperation = 'source-over';
    ctx.globalAlpha = 1;
    if (backdrop) ctx.drawImage(backdrop, 0, 0, W, H);
    if (N === 0) return;
    const fs = focusSet();
    const now = performance.now();
    const geo = clusterGeometry();

    // Nebulae: one soft halo per folder cluster, in the colour of its main scope.
    ctx.globalCompositeOperation = 'screen';
    for (const g of geo) {
      const p = toScreen(g.x, g.y);
      const r = Math.max(40, g.r * cam.k * 1.7);
      const rgb = rgbOf(clusters[g.c].scope);
      const a = (fs ? 0.07 : 0.23) * Math.min(1, 0.55 + g.n / 40);
      const grd = ctx.createRadialGradient(p.x, p.y, 0, p.x, p.y, r);
      grd.addColorStop(0, rgba(rgb, a));
      grd.addColorStop(0.35, rgba(rgb, a * 0.62));
      grd.addColorStop(0.7, rgba(rgb, a * 0.18));
      grd.addColorStop(1, rgba(rgb, 0));
      ctx.fillStyle = grd;
      ctx.beginPath();
      ctx.arc(p.x, p.y, r, 0, Math.PI * 2);
      ctx.fill();
    }

    // Links: gentle arcs, by scope; the focused star's links bright.
    const c0 = centre();
    ctx.globalCompositeOperation = 'lighter';
    ctx.setTransform(dpr * cam.k, 0, 0, dpr * cam.k, dpr * (c0.x - cam.x * cam.k), dpr * (c0.y - cam.y * cam.k));
    const scopes = [...new Set(nodes.map((n) => n.scope))];
    const lw = 0.85 / cam.k;
    const drawEdge = (i, j) => {
      const mx = (X[i] + X[j]) / 2;
      const my = (Y[i] + Y[j]) / 2;
      const dx = X[j] - X[i];
      const dy = Y[j] - Y[i];
      ctx.moveTo(X[i], Y[i]);
      ctx.quadraticCurveTo(mx - dy * 0.12, my + dx * 0.12, X[j], Y[j]);
    };
    for (const scope of scopes) {
      for (const inner of [false, true]) {
        ctx.beginPath();
        let any = false;
        for (const [i, j] of edges) {
          if (nodes[i].scope !== scope || !visible(i) || !visible(j) || (nodes[i].c === nodes[j].c) !== inner) continue;
          if (fs && fs.has(i) && fs.has(j) && (i === hover || j === hover || i === selected || j === selected)) continue;
          if (range && (!inRange(i) || !inRange(j))) continue;
          drawEdge(i, j);
          any = true;
        }
        if (!any) continue;
        const base = inner ? 0.24 : 0.075;
        ctx.strokeStyle = rgba(rgbOf(scope), fs ? base * 0.25 : highlight ? base * 0.45 : base);
        ctx.lineWidth = inner ? lw : lw * 0.8;
        ctx.stroke();
      }
    }
    if (fs) {
      const at = hover >= 0 ? hover : selected;
      ctx.beginPath();
      for (const j of adj[at]) if (visible(j)) drawEdge(at, j);
      ctx.strokeStyle = rgba(rgbOf(nodes[at].scope), 0.75);
      ctx.lineWidth = 1.3 / cam.k;
      ctx.stroke();
    }

    // Stars.
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const order = [];
    for (let i = 0; i < N; i++) if (visible(i)) order.push(i);
    order.sort((a, b) => nodes[a].size - nodes[b].size);
    for (const i of order) {
      const p = toScreen(X[i], Y[i]);
      const r = starRadius(i);
      if (p.x < -40 || p.y < -40 || p.x > W + 40 || p.y > H + 40) continue;
      let a = brightness(i);
      if (fs && !fs.has(i)) a *= 0.16;
      if (range && !inRange(i)) a *= 0.1;
      if (highlight && !highlight.has(nodes[i].id)) a *= 0.3;
      const D = r * 10;
      ctx.globalAlpha = a;
      ctx.drawImage(spriteOf(nodes[i].scope), p.x - D / 2, p.y - D / 2, D, D);
    }
    ctx.globalAlpha = 1;
    ctx.globalCompositeOperation = 'source-over';

    // Rings: search hits, the hovered star, the selected one (with a short pulse).
    if (highlight) {
      ctx.lineWidth = 1.2;
      for (const id of highlight) {
        const i = idIndex.get(id);
        if (i === undefined || !visible(i)) continue;
        const p = toScreen(X[i], Y[i]);
        ctx.strokeStyle = 'rgba(254,247,237,0.75)';
        ctx.beginPath();
        ctx.arc(p.x, p.y, starRadius(i) + 5, 0, Math.PI * 2);
        ctx.stroke();
      }
    }
    for (const [i, base] of [[hover, 0.55], [selected, 0.95]]) {
      if (i < 0 || !visible(i)) continue;
      const p = toScreen(X[i], Y[i]);
      const r = starRadius(i);
      ctx.strokeStyle = `rgba(255,255,255,${base})`;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.arc(p.x, p.y, r + 6, 0, Math.PI * 2);
      ctx.stroke();
      if (i === selected && now < pulseUntil && !reduced) {
        const t = 1 - (pulseUntil - now) / 1600;
        ctx.strokeStyle = rgba(rgbOf(nodes[i].scope), 0.6 * (1 - (t * 2) % 1));
        ctx.beginPath();
        ctx.arc(p.x, p.y, r + 6 + ((t * 2) % 1) * 22, 0, Math.PI * 2);
        ctx.stroke();
      }
    }

    drawLabels(geo, fs);
  }

  function drawLabels(geo, fs) {
    const placed = [];
    const f = free();
    const stars = [];
    const blocked = (x, y, w, h) => {
      if (x < f.x + 4 || y < f.y + 4 || x + w > f.x + f.w - 4 || y + h > f.y + f.h - 4) return true;
      for (const b of placed) if (x < b.x + b.w && x + w > b.x && y < b.y + b.h && y + h > b.y) return true;
      for (const s of stars) if (s.x + s.r > x && s.x - s.r < x + w && s.y + s.r > y && s.y - s.r < y + h) return true;
      return false;
    };
    // Another cluster's core (on screen): a star's name over it is hard to read, so it is a last resort.
    const cores = geo.map((g) => {
      const p = toScreen(g.x, g.y);
      return { c: g.c, x: p.x, y: p.y, r: g.r * cam.k * 0.72 };
    });
    const overOther = (c, x, y, w, h) => cores.some((o) => o.c !== c
      && Math.hypot(clamp(o.x, x, x + w) - o.x, clamp(o.y, y, y + h) - o.y) < o.r);
    const jobs = [];
    // Folder clusters: above their nebula.
    const cFont = `600 10.5px ${FONT}`;
    for (const g of geo) {
      if (g.n < 3 && geo.length > 6) continue;
      const label = clusters[g.c].label.toUpperCase();
      if (!label) continue;
      jobs.push({ kind: 'cluster', pri: 2000 + g.n, g, label });
    }
    // Stars: the focused one and its neighbours, search hits, then the brightest hubs when zoomed in enough.
    const at = hover >= 0 ? hover : selected;
    if (at >= 0) jobs.push({ kind: 'node', pri: 10_000, i: at, strong: true });
    if (fs) for (const j of fs) if (j !== at) jobs.push({ kind: 'node', pri: 5000 + nodes[j].degree, i: j });
    if (highlight) for (const id of highlight) {
      const i = idIndex.get(id);
      if (i !== undefined) jobs.push({ kind: 'node', pri: 4000 + nodes[i].degree, i });
    }
    if (!fs && !highlight) {
      // The brightest hubs of each cluster (more as you zoom in), so every region of the sky is named.
      const k = cam.k;
      const per = k < 0.55 ? 1 : k < 1.1 ? 2 : k < 1.8 ? 4 : 8;
      const byCluster = new Map();
      for (let i = 0; i < N; i++) {
        if (!visible(i) || !inRange(i) || nodes[i].degree < 2) continue;
        const a = byCluster.get(nodes[i].c);
        if (a) a.push(i);
        else byCluster.set(nodes[i].c, [i]);
      }
      for (const list of byCluster.values()) {
        list.sort((a, b) => nodes[b].degree - nodes[a].degree || nodes[b].t - nodes[a].t);
        list.slice(0, per).forEach((i, rank) => jobs.push({ kind: 'node', pri: 1000 + nodes[i].degree - rank * 40, i }));
      }
    }
    jobs.sort((a, b) => b.pri - a.pri);
    const seen = new Set();
    ctx.lineJoin = 'round';
    for (const j of jobs) {
      if (j.kind === 'cluster') {
        const p = toScreen(j.g.x, j.g.y);
        const r = Math.max(24, j.g.r * cam.k);
        if ('letterSpacing' in ctx) ctx.letterSpacing = '1.6px';
        const w = measure(cFont, j.label) + (('letterSpacing' in ctx) ? j.label.length * 1.6 : 0);
        const h = 14;
        const spots = [[p.x - w / 2, p.y - r * 0.92 - h], [p.x - w / 2, p.y + r * 0.92], [p.x - w / 2, p.y - h / 2]];
        const spot = spots.find(([x, y]) => !blocked(x, y, w, h));
        if (!spot) {
          if ('letterSpacing' in ctx) ctx.letterSpacing = '0px';
          continue;
        }
        placed.push({ x: spot[0] - 4, y: spot[1] - 2, w: w + 8, h: h + 4 });
        ctx.font = cFont;
        ctx.textBaseline = 'top';
        const rgb = rgbOf(clusters[j.g.c].scope);
        ctx.fillStyle = rgba([Math.round((rgb[0] + 255 * 2) / 3), Math.round((rgb[1] + 255 * 2) / 3), Math.round((rgb[2] + 255 * 2) / 3)], fs ? 0.3 : 0.62);
        ctx.fillText(j.label, spot[0], spot[1] + 1);
        if ('letterSpacing' in ctx) ctx.letterSpacing = '0px';
        continue;
      }
      if (seen.has(j.i) || !visible(j.i)) continue;
      seen.add(j.i);
      const n = nodes[j.i];
      const title = n.title.length > 46 ? `${n.title.slice(0, 44)}…` : n.title;
      const font = `${j.strong ? 600 : 500} ${j.strong ? 13 : 12}px ${FONT}`;
      const w = measure(font, title);
      const h = j.strong ? 16 : 15;
      const p = toScreen(X[j.i], Y[j.i]);
      const r = starRadius(j.i) + 6;
      const spots = [[p.x + r, p.y - h / 2], [p.x - r - w, p.y - h / 2], [p.x - w / 2, p.y - r - h], [p.x - w / 2, p.y + r]];
      stars.push({ x: p.x, y: p.y, r: r - 2 });
      const spot = spots.find(([x, y]) => !blocked(x, y, w, h) && !overOther(n.c, x, y, w, h)) ?? spots.find(([x, y]) => !blocked(x, y, w, h));
      if (!spot) continue;
      placed.push({ x: spot[0] - 3, y: spot[1] - 1, w: w + 6, h: h + 2 });
      ctx.font = font;
      ctx.textBaseline = 'top';
      ctx.strokeStyle = 'rgba(6,8,15,0.86)';
      ctx.lineWidth = 3.2;
      ctx.strokeText(title, spot[0], spot[1] + 1);
      ctx.fillStyle = j.strong ? 'rgba(255,255,255,0.98)' : 'rgba(226,230,240,0.86)';
      ctx.fillText(title, spot[0], spot[1] + 1);
    }
  }

  // ---- loop --------------------------------------------------------------------------------------------------------

  function frame(now) {
    raf = 0;
    if (document.hidden) return;
    let more = false;
    if (alpha > 0 && !reduced) {
      tick();
      more = alpha > 0;
      dirty = true;
    }
    if (tween) {
      const t = clamp((now - tween.start) / tween.dur, 0, 1);
      const e = ease(t);
      cam.x = tween.from.x + (tween.to.x - tween.from.x) * e;
      cam.y = tween.from.y + (tween.to.y - tween.from.y) * e;
      cam.k = tween.from.k * Math.pow(tween.to.k / tween.from.k, e);
      if (t >= 1) tween = null;
      else more = true;
      dirty = true;
    }
    if (now < pulseUntil && !reduced) {
      more = true;
      dirty = true;
    }
    if (dirty) draw();
    if (more) kick();
  }

  function kick() {
    dirty = true;
    if (!raf && !document.hidden) raf = requestAnimationFrame(frame);
  }

  function reheat(a = 0.25) {
    if (reduced) return;
    alpha = Math.max(alpha, a);
    kick();
  }

  // ---- input -------------------------------------------------------------------------------------------------------

  function nearest(sx, sy, slop = 7) {
    const w = toWorld(sx, sy);
    const cx = Math.floor(w.x / CELL);
    const cy = Math.floor(w.y / CELL);
    let best = -1;
    let bestD = Infinity;
    for (let ox = -1; ox <= 1; ox++) {
      for (let oy = -1; oy <= 1; oy++) {
        for (const i of grid.get(cellKey(cx + ox, cy + oy)) ?? []) {
          if (!visible(i)) continue;
          const p = toScreen(X[i], Y[i]);
          const d = Math.hypot(p.x - sx, p.y - sy);
          if (d <= starRadius(i) + slop && d < bestD) {
            best = i;
            bestD = d;
          }
        }
      }
    }
    return best;
  }

  const pointers = new Map();
  let drag = null;
  let pinch = null;

  function local(e) {
    const r = canvas.getBoundingClientRect();
    return { x: e.clientX - r.left, y: e.clientY - r.top };
  }

  canvas.addEventListener('pointerdown', (e) => {
    canvas.setPointerCapture(e.pointerId);
    const p = local(e);
    pointers.set(e.pointerId, p);
    if (pointers.size === 2) {
      const [a, b] = [...pointers.values()];
      pinch = { d: Math.hypot(a.x - b.x, a.y - b.y), k: cam.k, mid: { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }, cam: { ...cam } };
      drag = null;
      return;
    }
    const i = nearest(p.x, p.y, e.pointerType === 'touch' ? 16 : 7);
    drag = { start: p, last: p, node: i, moved: false };
    tween = null;
  });

  canvas.addEventListener('pointermove', (e) => {
    const p = local(e);
    if (pointers.has(e.pointerId)) pointers.set(e.pointerId, p);
    if (pinch && pointers.size === 2) {
      const [a, b] = [...pointers.values()];
      const d = Math.hypot(a.x - b.x, a.y - b.y);
      const k = clamp(pinch.k * (d / Math.max(1, pinch.d)), 0.15, 6);
      const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
      const c = centre();
      const wx = (pinch.mid.x - c.x) / pinch.cam.k + pinch.cam.x;
      const wy = (pinch.mid.y - c.y) / pinch.cam.k + pinch.cam.y;
      cam.k = k;
      cam.x = wx - (mid.x - c.x) / k;
      cam.y = wy - (mid.y - c.y) / k;
      framed = false;
      kick();
      return;
    }
    if (drag) {
      const dx = p.x - drag.last.x;
      const dy = p.y - drag.last.y;
      if (!drag.moved && Math.hypot(p.x - drag.start.x, p.y - drag.start.y) > 4) drag.moved = true;
      drag.last = p;
      if (!drag.moved) return;
      if (drag.node >= 0) {
        const w = toWorld(p.x, p.y);
        X[drag.node] = w.x;
        Y[drag.node] = w.y;
        fixed[drag.node] = 1;
        reheat(0.18);
      } else {
        cam.x -= dx / cam.k;
        cam.y -= dy / cam.k;
        framed = false;
        kick();
      }
      canvas.style.cursor = 'grabbing';
      return;
    }
    const i = nearest(p.x, p.y);
    if (i !== hover) {
      hover = i;
      canvas.style.cursor = i >= 0 ? 'pointer' : 'grab';
      opts.onHover?.(i >= 0 ? nodes[i] : null, i >= 0 ? toScreen(X[i], Y[i]) : null);
      kick();
    }
  });

  const end = (e) => {
    const p = pointers.get(e.pointerId);
    pointers.delete(e.pointerId);
    if (pinch) {
      if (pointers.size < 2) pinch = null;
      return;
    }
    if (!drag) return;
    const d = drag;
    drag = null;
    canvas.style.cursor = hover >= 0 ? 'pointer' : 'grab';
    if (d.node >= 0) fixed[d.node] = 0;
    if (!d.moved && p && e.type === 'pointerup') {
      const i = nearest(p.x, p.y, e.pointerType === 'touch' ? 16 : 7);
      opts.onSelect?.(i >= 0 ? nodes[i].id : null);
    }
  };
  canvas.addEventListener('pointerup', end);
  canvas.addEventListener('pointercancel', end);
  canvas.addEventListener('pointerleave', () => {
    if (hover >= 0 && !drag) {
      hover = -1;
      opts.onHover?.(null, null);
      kick();
    }
  });
  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    const p = local(e);
    const w = toWorld(p.x, p.y);
    const k = clamp(cam.k * Math.exp(-e.deltaY * (e.ctrlKey ? 0.01 : 0.0016)), 0.15, 6);
    const c = centre();
    cam.k = k;
    cam.x = w.x - (p.x - c.x) / k;
    cam.y = w.y - (p.y - c.y) / k;
    tween = null;
    framed = false;
    kick();
  }, { passive: false });
  canvas.addEventListener('dblclick', (e) => {
    const p = local(e);
    if (nearest(p.x, p.y) < 0) fit(true);
  });

  function resize() {
    const r = canvas.getBoundingClientRect();
    W = Math.max(1, r.width);
    H = Math.max(1, r.height);
    dpr = Math.min(2, window.devicePixelRatio || 1);
    canvas.width = Math.round(W * dpr);
    canvas.height = Math.round(H * dpr);
    backdrop = makeBackdrop(W, H, dpr);
    kick();
  }
  const ro = new ResizeObserver(() => resize());
  ro.observe(canvas);
  resize();
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) kick();
  });

  // ---- controller ----------------------------------------------------------------------------------------------------

  return {
    setData,
    resize,
    fit: (animate = true) => fit(animate),
    /** The panels over the canvas. The framed sky is re-framed; a moved one stays put on screen (the selected star kept in view). */
    setInsets(v) {
      if (['top', 'right', 'bottom', 'left'].every((k) => Math.abs((v[k] ?? 0) - insets[k]) < 0.5)) return;
      const before = centre();
      Object.assign(insets, v);
      const after = centre();
      if (N > 0 && framed && selected < 0) {
        fit(true);
        return;
      }
      // Same screen position for every star: shift the camera (and a running move) with the free area's centre.
      const dx = after.x - before.x;
      const dy = after.y - before.y;
      for (const c of tween ? [cam, tween.from, tween.to] : [cam]) {
        c.x += dx / c.k;
        c.y += dy / c.k;
      }
      if (selected >= 0) focusNode(selected);
      kick();
    },
    setFilter(f) {
      if (f.hiddenScopes) hiddenScopes = new Set(f.hiddenScopes);
      if ('range' in f) range = f.range;
      if ('highlight' in f) highlight = f.highlight && f.highlight.size ? new Set(f.highlight) : null;
      if (hover >= 0 && !visible(hover)) hover = -1;
      kick();
    },
    /** Select a note by id (null clears); `focus` moves the camera to it. */
    select(id, focus = true) {
      const i = id === null || id === undefined ? -1 : idIndex.get(id) ?? -1;
      selected = i;
      if (i >= 0) {
        pulseUntil = performance.now() + 1600;
        if (focus) focusNode(i);
      }
      kick();
      return i >= 0;
    },
    /** Arrow keys: the neighbour of the selected star most in direction (dx, dy). Returns its id, or null. */
    step(dx, dy) {
      if (selected < 0) return null;
      let best = -1;
      let bestScore = -Infinity;
      for (const j of adj[selected]) {
        if (!visible(j)) continue;
        const vx = X[j] - X[selected];
        const vy = Y[j] - Y[selected];
        const d = Math.hypot(vx, vy) || 1;
        const cos = (vx * dx + vy * dy) / d;
        if (cos < 0.2) continue;
        const score = cos * 2 - d / 400;
        if (score > bestScore) {
          best = j;
          bestScore = score;
        }
      }
      return best >= 0 ? nodes[best].id : null;
    },
    zoom(f) {
      framed = false;
      moveTo({ ...cam, k: clamp(cam.k * f, 0.15, 6) }, true);
    },
    has: (id) => idIndex.has(id),
    count: () => N,
    destroy() {
      ro.disconnect();
      if (raf) cancelAnimationFrame(raf);
    },
  };
}
