// The dashboard app (docs/plans/2026-12-03-memory-dashboard.md U4): fills the shell (src/dashboard-pages.ts) from
// /app/api. Every string from the API reaches the page as text (textContent / text nodes), never as markup; note
// bodies go through the escape-first markdown tree (markdown.js). One fetch helper, same origin, /app/api only.

import { createSky, rgbOf, scopeName } from './sky.js';
import { parse, safeUrl } from './markdown.js';
import { createIntro } from './intro.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const $ = (sel) => document.querySelector(sel);
const reduced = matchMedia('(prefers-reduced-motion: reduce)').matches;
const phone = matchMedia('(max-width: 760px)');
const nf = new Intl.NumberFormat('en');
const dayFmt = new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', timeZone: 'UTC' });
const dateFmt = new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric', year: 'numeric', timeZone: 'UTC' });
const DAY = 86_400_000;

/** One element; children are nodes or strings (as text). Attributes are set as properties or plain attributes. */
function el(tag, attrs = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k === 'color') e.style.setProperty('--c', `rgb(${rgbOf(v).join(' ')})`);
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) e.append(typeof c === 'string' ? document.createTextNode(c) : c);
  return e;
}

function svg(tag, attrs = {}) {
  const e = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, String(v));
  return e;
}

async function api(path) {
  const r = await fetch(path, { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'application/json' } });
  if (r.status === 401) {
    location.assign('/app/signin');
    throw new Error('signed out');
  }
  let body = null;
  try {
    body = await r.json();
  } catch {
    body = null;
  }
  return { status: r.status, body: body && typeof body === 'object' ? body : {} };
}

function ago(iso, now = Date.now()) {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return '';
  const h = Math.max(0, (now - t) / 3_600_000);
  if (h < 1) return `${Math.max(1, Math.round(h * 60))} min ago`;
  if (h < 48) return `${h < 10 ? h.toFixed(1).replace(/\.0$/, '') : Math.round(h)} h ago`;
  return `${Math.round(h / 24)} d ago`;
}

// ---- state --------------------------------------------------------------------------------------------------------

const S = {
  graph: null,
  /** Graph node by note id. */
  nodes: new Map(),
  timeline: null,
  health: null,
  hidden: new Set(),
  range: null,
  selected: null,
  hits: [],
  active: -1,
  noteSeq: 0,
  searchSeq: 0,
};

const body = document.body;
const canvas = $('#sky');
const tip = $('#tip');
const drawer = $('#drawer');
const stateBox = $('#state');
const rail = $('#rail');
const horizon = $('#horizon');
const q = $('#q');
const results = $('#results');

const sky = createSky(canvas, {
  reducedMotion: reduced,
  onSelect: (id) => (id === null ? closeDrawer() : openNote(id)),
  onHover: (n, at) => showTip(n, at),
});

// ---- layout -------------------------------------------------------------------------------------------------------

/** A fixed panel's layout box in the viewport: where it rests, not where its entrance animation has it now. */
function box(e) {
  return { top: e.offsetTop, left: e.offsetLeft, right: e.offsetLeft + e.offsetWidth, bottom: e.offsetTop + e.offsetHeight };
}

function insets() {
  const vw = window.innerWidth;
  const vh = window.innerHeight;
  const top = box($('#top')).bottom + 6;
  if (phone.matches) {
    let bottom = vh - box($('#sheet-tabs')).top + 6;
    // A short sheet (the timeline) shares the screen: the sky re-frames above it. A tall one (health) covers the sky,
    // which stays as it was behind the glass.
    const sheet = body.dataset.sheet === 'health' ? rail : body.dataset.sheet === 'timeline' ? horizon : null;
    const sheetH = sheet && !sheet.hidden ? vh - box(sheet).top : 0;
    if (sheetH > 0 && sheetH < vh * 0.5) bottom = Math.max(bottom, sheetH + 6);
    if (!drawer.hidden) bottom = Math.max(bottom, vh - box(drawer).top + 6);
    return { top, left: 0, right: 0, bottom: Math.min(bottom, vh * 0.75) };
  }
  const left = rail.hidden ? 0 : box(rail).right + 6;
  const bottom = horizon.hidden ? 0 : vh - box(horizon).top + 6;
  const right = drawer.hidden ? 0 : vw - box(drawer).left + 6;
  return { top, left, right, bottom };
}

function relayout(refit = false) {
  // The phone's health sheet runs from under the top bar, whose height depends on the width.
  document.documentElement.style.setProperty('--top-bottom', `${Math.round(box($('#top')).bottom)}px`);
  sky.setInsets(insets());
  if (refit) sky.fit(false);
}

window.addEventListener('resize', () => relayout(false));
// A panel that changes size (a note's text arrives in the drawer, the top bar wraps) moves the sky's free area.
const panels = new ResizeObserver(() => relayout(false));
for (const e of [$('#top'), rail, horizon, drawer]) panels.observe(e);
phone.addEventListener('change', () => relayout(true));

// ---- states -------------------------------------------------------------------------------------------------------

const STATES = {
  no_workspace: {
    title: 'No workspace yet',
    text: 'Connect Zeusi to your assistant and sign in there with GitHub. Once your workspace exists, sign out here and sign in again to see it.',
  },
  locked: {
    title: 'Locked for the dashboard',
    text: 'Your workspace opens with a key this page does not hold, so the dashboard reads nothing from it. Your assistant still reads it while you are signed in there.',
  },
  changing: { title: 'Your workspace is changing', text: 'A change you started is still running. Try again in a few minutes.' },
  unavailable: { title: 'Not available right now', text: 'Zeusi could not open your workspace just now. Nothing was read or changed.', retry: true },
  empty: { title: 'No notes yet', text: 'Upload or sync notes from your assistant and they appear here as stars, linked by their wiki-links.' },
};

function showState(kind) {
  const s = STATES[kind] ?? STATES.unavailable;
  stateBox.replaceChildren(el('div', { class: 'state-card' },
    el('div', { class: `state-orb state-${kind}`, 'aria-hidden': 'true' }),
    el('h2', { text: s.title }),
    el('p', { text: s.text }),
    s.retry ? el('button', { class: 'btn', type: 'button', onclick: () => location.reload() }, 'Try again') : null));
  body.dataset.state = kind;
  body.classList.remove('is-loading');
}

// ---- rail: sync health and the scope legend --------------------------------------------------------------------------

const BADGE_TEXT = { green: 'In sync', amber: 'Sync is late', red: 'Sync needs attention', none: 'No syncs yet' };

function stat(label, value, hint) {
  return el('div', { class: 'stat' }, el('dt', {}, label, hint ? el('span', { class: 'hint', title: hint, 'aria-label': hint, tabindex: '0' }, '?') : null), el('dd', { text: value }));
}

function renderRail() {
  const h = S.health;
  const g = S.graph;
  const parts = [];
  if (h && h.state === 'ok') {
    const last = h.last_ok;
    const lastRun = h.last_run;
    parts.push(el('section', { class: 'card health' },
      el('header', { class: 'card-head' }, el('h2', { text: 'Sync health' }), el('span', { class: `badge badge-${h.badge}` }, el('i', { 'aria-hidden': 'true' }), BADGE_TEXT[h.badge] ?? '')),
      el('p', { class: 'last-sync' },
        last ? el('strong', { text: `Last good sync ${ago(last.finished_at, Date.parse(h.generated_at))}` }) : el('strong', { text: 'No good sync yet' }),
        last ? el('span', { class: 'muted', text: [last.importer, last.mode, last.host].filter(Boolean).join(' · ') }) : null,
        lastRun && lastRun.status === 'failed' ? el('span', { class: 'warn', text: `Last run failed ${ago(lastRun.finished_at ?? lastRun.started_at, Date.parse(h.generated_at))}` }) : null),
      el('dl', { class: 'stats' },
        stat('Notes', nf.format(h.notes.active)),
        stat('Deleted', nf.format(h.notes.deleted)),
        stat('Withheld', nf.format(g?.withheld ?? 0), 'Notes the dashboard withholds by Zeusi’s serving rules. Counted here, never shown.'),
        stat('Quarantined, 30 d', nf.format(h.quarantined_30d), 'Items your syncs set aside in the last 30 days, from the sync runs’ own counts.')),
      lastRun ? el('div', { class: 'last-run' },
        el('h3', { text: 'Last run' }),
        el('dl', { class: 'run-counts' }, ...['inserted', 'updated', 'skipped', 'quarantined'].map((k) => el('div', {}, el('dt', { text: k }), el('dd', { text: nf.format(lastRun.counts?.[k] ?? 0) }))))) : null,
      h.sources.length ? el('div', { class: 'sources' },
        el('h3', { text: 'Sources' }),
        el('ul', {}, ...h.sources.map((s) => el('li', {},
          el('i', { class: `dot dot-${s.last_status === 'failed' ? 'red' : s.last_status === 'ok_partial' ? 'amber' : s.last_status === 'running' ? 'blue' : 'green'}`, 'aria-hidden': 'true' }),
          el('span', { class: 'src-name', text: s.importer }),
          el('span', { class: 'muted', text: ago(s.last_at, Date.parse(h.generated_at)) }))))) : null,
      h.withheld > 0 ? el('p', { class: 'muted small', text: `${nf.format(h.withheld)} sync run${h.withheld === 1 ? '' : 's'} withheld` }) : null));
  }
  if (g && g.state === 'ok') {
    const byScope = new Map();
    for (const n of g.nodes) byScope.set(n.scope, (byScope.get(n.scope) ?? 0) + 1);
    parts.push(el('section', { class: 'card legend' },
      el('header', { class: 'card-head' }, el('h2', { text: 'Scopes' }), el('span', { class: 'muted small', text: `${nf.format(g.counts.shown)} stars` })),
      el('ul', {}, ...[...byScope].sort((a, b) => b[1] - a[1]).map(([scope, n]) => el('li', {},
        el('button', {
          type: 'button', class: 'scope-toggle', color: scope, 'aria-pressed': String(!S.hidden.has(scope)),
          onclick: (e) => {
            if (S.hidden.has(scope)) S.hidden.delete(scope);
            else S.hidden.add(scope);
            e.currentTarget.setAttribute('aria-pressed', String(!S.hidden.has(scope)));
            sky.setFilter({ hiddenScopes: S.hidden });
          },
        }, el('i', { class: 'swatch', 'aria-hidden': 'true' }), el('span', { class: 'scope-name', text: scopeName(scope) }), el('span', { class: 'count', text: nf.format(n) }))))),
      g.counts.capped ? el('p', { class: 'muted small', text: `Showing ${nf.format(g.counts.shown)} of ${nf.format(g.counts.served)}${g.counts.scan_capped ? '+' : ''} notes: the newest and the most linked.` }) : null,
      g.counts.unresolved_links > 0 ? el('p', { class: 'muted small', text: `${nf.format(g.counts.unresolved_links)} wiki-link${g.counts.unresolved_links === 1 ? '' : 's'} point to no note.` }) : null));
  }
  rail.replaceChildren(...parts);
}

// ---- the horizon: changes per day, sync runs, a brush that filters the sky -------------------------------------------

function renderHorizon() {
  const t = S.timeline;
  if (!t || t.state !== 'ok') {
    horizon.replaceChildren();
    return;
  }
  const days = t.days;
  const total = days.reduce((a, d) => a + d.notes, 0);
  const max = Math.max(1, ...days.map((d) => d.notes));
  const W = 900;
  const H = 64;
  const bw = W / days.length;
  const chart = svg('svg', { viewBox: `0 0 ${W} ${H + 18}`, preserveAspectRatio: 'none', class: 'bars', role: 'img', 'aria-label': `Notes changed per day, last ${days.length} days` });
  const defs = svg('defs');
  const grad = svg('linearGradient', { id: 'barfill', x1: '0', y1: '0', x2: '0', y2: '1' });
  grad.append(svg('stop', { offset: '0', 'stop-color': '#c4b5fd', 'stop-opacity': '0.95' }), svg('stop', { offset: '1', 'stop-color': '#7c3aed', 'stop-opacity': '0.25' }));
  defs.append(grad);
  chart.append(defs);
  const band = svg('rect', { class: 'band', x: 0, y: 0, width: 0, height: H, rx: 3 });
  chart.append(band);
  const bars = days.map((d, i) => {
    const h = d.notes === 0 ? 1.5 : 4 + Math.sqrt(d.notes / max) * (H - 8);
    return svg('rect', { class: d.notes === 0 ? 'bar empty' : 'bar', x: (i * bw + bw * 0.18).toFixed(2), y: (H - h).toFixed(2), width: (bw * 0.64).toFixed(2), height: h.toFixed(2), rx: Math.min(1.6, bw * 0.3).toFixed(2) });
  });
  chart.append(...bars);
  const from = Date.parse(`${t.from}T00:00:00Z`);
  for (const r of t.runs) {
    const at = Date.parse(r.at);
    if (!Number.isFinite(at)) continue;
    const x = ((at - from) / DAY) * bw;
    if (x < 0 || x > W) continue;
    chart.append(svg('circle', { class: `run run-${r.status}`, cx: x.toFixed(2), cy: H + 9, r: 2.6 }));
  }
  const labels = el('div', { class: 'axis', 'aria-hidden': 'true' });
  let lastMonth = '';
  days.forEach((d, i) => {
    const m = d.day.slice(0, 7);
    if (m !== lastMonth && i > 2 && i < days.length - 4) {
      const s = el('span', { text: dayFmt.format(new Date(`${d.day}T00:00:00Z`)).split(' ')[0] });
      s.style.setProperty('--x', `${(i / days.length) * 100}%`);
      labels.append(s);
    }
    lastMonth = m;
  });
  const summary = el('p', { class: 'h-summary' });
  const clear = el('button', { type: 'button', class: 'ghost small', hidden: true, onclick: () => setRange(null) }, 'Clear');
  const legend = el('div', { class: 'h-legend', 'aria-hidden': 'true' },
    el('span', {}, el('i', { class: 'key key-bar' }), 'notes changed'),
    el('span', {}, el('i', { class: 'key key-run' }), 'sync'),
    el('span', {}, el('i', { class: 'key key-failed' }), 'failed sync'));
  const wrap = el('div', { class: 'h-chart' }, chart, labels);
  horizon.replaceChildren(el('div', { class: 'h-head' }, el('h2', { text: `Last ${days.length} days` }), summary, clear, legend), wrap);

  const describe = () => {
    if (!S.range) {
      summary.textContent = `${nf.format(total)} note${total === 1 ? '' : 's'} changed${t.withheld ? ` · ${nf.format(t.withheld)} run${t.withheld === 1 ? '' : 's'} withheld` : ''}`;
      clear.hidden = true;
      band.setAttribute('width', '0');
      for (const b of bars) b.classList.remove('out');
      return;
    }
    const i0 = Math.round((S.range.from - from) / DAY);
    const i1 = Math.round((S.range.to - from) / DAY) - 1;
    const n = days.slice(i0, i1 + 1).reduce((a, d) => a + d.notes, 0);
    const a = dayFmt.format(new Date(S.range.from));
    const b = dayFmt.format(new Date(S.range.to - DAY));
    summary.textContent = `${i0 === i1 ? a : `${a} – ${b}`} · ${nf.format(n)} note${n === 1 ? '' : 's'}`;
    clear.hidden = false;
    band.setAttribute('x', (i0 * bw).toFixed(2));
    band.setAttribute('width', ((i1 - i0 + 1) * bw).toFixed(2));
    bars.forEach((b, i) => b.classList.toggle('out', i < i0 || i > i1));
  };
  S.describeRange = describe;
  describe();

  // Brush: drag across days (or tap one day) to light only the notes changed then.
  let brush = null;
  const dayAt = (e) => {
    const r = chart.getBoundingClientRect();
    return clampInt(Math.floor(((e.clientX - r.left) / r.width) * days.length), 0, days.length - 1);
  };
  chart.addEventListener('pointerdown', (e) => {
    chart.setPointerCapture(e.pointerId);
    brush = { a: dayAt(e) };
    applyBrush(brush.a, brush.a);
  });
  chart.addEventListener('pointermove', (e) => {
    if (brush) applyBrush(brush.a, dayAt(e));
  });
  const done = () => {
    brush = null;
  };
  chart.addEventListener('pointerup', done);
  chart.addEventListener('pointercancel', done);
  function applyBrush(a, b) {
    const i0 = Math.min(a, b);
    const i1 = Math.max(a, b);
    setRange({ from: from + i0 * DAY, to: from + (i1 + 1) * DAY });
  }
}

const clampInt = (v, a, b) => Math.max(a, Math.min(b, v));

function setRange(r) {
  S.range = r;
  sky.setFilter({ range: r });
  body.classList.toggle('has-range', !!r);
  S.describeRange?.();
}

// ---- tooltip ------------------------------------------------------------------------------------------------------

function showTip(n, at) {
  if (!n || !at || phone.matches) {
    tip.hidden = true;
    return;
  }
  const c = S.graph?.clusters?.[n.c];
  tip.replaceChildren(
    el('strong', { text: n.title }),
    el('span', { class: 'tip-meta' }, el('i', { class: 'swatch', color: n.scope, 'aria-hidden': 'true' }), [c?.label, `${n.degree} link${n.degree === 1 ? '' : 's'}`, `updated ${ago(new Date(n.t).toISOString())}`].filter(Boolean).join(' · ')));
  tip.hidden = false;
  const r = tip.getBoundingClientRect();
  const x = Math.min(window.innerWidth - r.width - 12, Math.max(12, at.x + 14));
  const y = Math.min(window.innerHeight - r.height - 12, Math.max(12, at.y - r.height - 12));
  tip.style.setProperty('--x', `${x}px`);
  tip.style.setProperty('--y', `${y}px`);
}

// ---- the note drawer ------------------------------------------------------------------------------------------------

const MD_TAGS = new Set(['p', 'h3', 'h4', 'h5', 'ul', 'ol', 'li', 'blockquote', 'pre', 'code', 'em', 'strong', 'del', 'hr', 'br', 'table', 'thead', 'tbody', 'tr', 'th', 'td']);
const normTarget = (s) => String(s).trim().replace(/\\/g, '/').replace(/\.md$/i, '').toLowerCase();
const textOf = (nodes) => nodes.map((n) => (typeof n === 'string' ? n : textOf(n.c ?? []))).join('');

function mdNodes(nodes, links) {
  const frag = document.createDocumentFragment();
  for (const n of nodes) frag.append(mdNode(n, links));
  return frag;
}

function mdNode(n, links) {
  if (typeof n === 'string') return document.createTextNode(n);
  const kids = n.c ?? [];
  if (n.t === 'a') {
    const href = safeUrl(n.href);
    if (!href) return mdNodes(kids, links);
    const a = el('a', { href, rel: 'noopener noreferrer nofollow', target: '_blank' });
    a.append(mdNodes(kids, links));
    return a;
  }
  if (n.t === 'wiki') {
    const hit = links.get(normTarget(n.target));
    const label = textOf(kids) || n.target;
    if (hit && hit.id) return el('button', { type: 'button', class: 'wikilink', color: hit.scope, onclick: () => openNote(hit.id) }, label);
    return el('span', { class: 'wikilink unresolved', title: 'No note with this name' }, label);
  }
  if (n.t === 'imgalt') return el('span', { class: 'md-img' }, `image: ${textOf(kids)}`);
  if (n.t === 'tag') return el('span', { class: 'md-tag' }, textOf(kids));
  if (n.t === 'task') return el('span', { class: `md-task ${kids[0] === 'done' ? 'done' : 'open'}`, role: 'img', 'aria-label': kids[0] === 'done' ? 'done' : 'to do' });
  if (!MD_TAGS.has(n.t)) return mdNodes(kids, links);
  const e = document.createElement(n.t);
  e.append(mdNodes(kids, links));
  return e;
}

function noteChip(ref) {
  return el('button', { type: 'button', class: 'note-chip', color: ref.scope, onclick: () => openNote(ref.id) }, el('i', { class: 'swatch', 'aria-hidden': 'true' }), ref.title);
}

function closeDrawer() {
  drawer.hidden = true;
  drawer.replaceChildren();
  S.selected = null;
  sky.select(null);
  if (location.hash) history.replaceState(null, '', location.pathname);
  relayout();
}

async function openNote(id) {
  const seq = ++S.noteSeq;
  S.selected = id;
  tip.hidden = true;
  drawer.hidden = false;
  drawer.replaceChildren(el('div', { class: 'drawer-loading', role: 'status' }, el('span', { class: 'spinner', 'aria-hidden': 'true' }), 'Opening note'));
  relayout();
  sky.select(id, true);
  history.replaceState(null, '', `#note=${id}`);
  const r = await api(`/app/api/note?id=${encodeURIComponent(String(id))}`);
  if (seq !== S.noteSeq) return;
  const close = el('button', { type: 'button', class: 'icon-btn close', 'aria-label': 'Close note', onclick: closeDrawer }, '×');
  if (r.status === 200 && r.body.state === 'withheld') {
    drawer.replaceChildren(close, el('div', { class: 'drawer-note withheld' },
      el('h2', { text: 'Withheld' }),
      el('p', { text: 'Zeusi’s serving rules withhold part of this note, so the dashboard does not show it. It is counted in Withheld.' })));
    return;
  }
  if (r.status !== 200 || r.body.state !== 'ok') {
    const s = r.status === 404 ? { title: 'Not found', text: 'This note is gone or was never here.' } : { title: 'Not available right now', text: 'The note could not be opened. Try again in a moment.' };
    drawer.replaceChildren(close, el('div', { class: 'drawer-note' }, el('h2', { text: s.title }), el('p', { class: 'muted', text: s.text })));
    return;
  }
  const n = r.body.note;
  const linkMap = new Map(n.links.filter((l) => l.id).map((l) => [normTarget(l.target), l]));
  const resolved = n.links.filter((l) => l.id);
  const unresolved = n.links.filter((l) => !l.id);
  const bodyEl = el('div', { class: 'md' });
  const tree = parse(n.body);
  if (tree[0] && tree[0].t === 'h3' && textOf(tree[0].c).trim().toLowerCase() === String(n.title).trim().toLowerCase()) tree.shift();
  bodyEl.append(mdNodes(tree, linkMap));
  drawer.replaceChildren(close, el('article', { class: 'drawer-note', 'aria-labelledby': 'note-title' },
    el('div', { class: 'note-kicker' }, el('span', { class: 'scope-chip', color: n.scope }, el('i', { class: 'swatch', 'aria-hidden': 'true' }), scopeName(n.scope)), el('span', { class: 'muted', text: n.cluster })),
    el('h2', { id: 'note-title', text: n.title || 'Untitled' }),
    el('p', { class: 'note-meta' },
      el('span', { text: `Updated ${n.mtime ? dateFmt.format(new Date(n.mtime)) : ''}` }),
      n.note_date ? el('span', { text: `Dated ${dateFmt.format(new Date(`${n.note_date}T00:00:00Z`))}` }) : null,
      el('span', { class: 'path', text: n.path })),
    bodyEl,
    n.body_truncated ? el('p', { class: 'muted small', text: 'This note is long; the rest is not shown here.' }) : null,
    el('section', { class: 'rel' },
      el('h3', {}, 'Links ', el('span', { class: 'count', text: String(resolved.length) })),
      resolved.length ? el('div', { class: 'chips' }, ...resolved.map(noteChip)) : el('p', { class: 'muted small', text: 'This note links to no other note.' }),
      unresolved.length ? el('p', { class: 'muted small', text: `Also mentions ${unresolved.map((l) => l.target).join(', ')} (no such note).` }) : null),
    el('section', { class: 'rel' },
      el('h3', {}, 'Linked from ', el('span', { class: 'count', text: String(n.backlinks.length) })),
      n.backlinks.length ? el('div', { class: 'chips' }, ...n.backlinks.map(noteChip)) : el('p', { class: 'muted small', text: 'No note links here yet.' }))));
  drawer.scrollTop = 0;
}

// ---- search -------------------------------------------------------------------------------------------------------

let searchTimer = 0;

function highlightText(text, query) {
  const frag = document.createDocumentFragment();
  const words = query.toLowerCase().split(/\s+/).filter((w) => w.length >= 2).slice(0, 6);
  if (!words.length) {
    frag.append(text);
    return frag;
  }
  const lower = text.toLowerCase();
  let i = 0;
  while (i < text.length) {
    let next = -1;
    let len = 0;
    for (const w of words) {
      const j = lower.indexOf(w, i);
      if (j >= 0 && (next < 0 || j < next)) {
        next = j;
        len = w.length;
      }
    }
    if (next < 0) {
      frag.append(text.slice(i));
      break;
    }
    if (next > i) frag.append(text.slice(i, next));
    frag.append(el('mark', {}, text.slice(next, next + len)));
    i = next + len;
  }
  return frag;
}

function renderResults(query, r) {
  results.replaceChildren();
  S.active = -1;
  if (!r) {
    results.hidden = true;
    return;
  }
  if (r.status !== 200 || r.body.state !== 'ok') {
    results.append(el('li', { class: 'empty', role: 'option', 'aria-disabled': 'true', text: r.body.state === 'locked' || r.body.state === 'no_workspace' ? STATES[r.body.state].title : 'Search is not available right now.' }));
    results.hidden = false;
    return;
  }
  S.hits = r.body.hits;
  if (S.hits.length === 0) results.append(el('li', { class: 'empty', role: 'option', 'aria-disabled': 'true', text: r.body.withheld ? `Nothing to show (${r.body.withheld} withheld).` : 'No note matches.' }));
  S.hits.forEach((h, i) => {
    const snippet = el('span', { class: 'snip' });
    snippet.append(highlightText(h.snippet, query));
    results.append(el('li', { role: 'option', id: `hit-${i}`, 'aria-selected': 'false', onclick: () => pick(i) },
      el('span', { class: 'hit-title' }, el('i', { class: 'swatch', color: h.scope, 'aria-hidden': 'true' }), h.title),
      snippet,
      el('span', { class: 'hit-meta', text: [S.graph?.clusters?.[S.nodes.get(h.id)?.cluster]?.label, h.heading !== h.title ? h.heading : null, ago(h.mtime)].filter(Boolean).join(' · ') })));
  });
  if (r.body.withheld && S.hits.length) results.append(el('li', { class: 'foot', role: 'option', 'aria-disabled': 'true', text: `${r.body.withheld} more withheld` }));
  results.hidden = false;
  sky.setFilter({ highlight: new Set(S.hits.map((h) => h.id)) });
}

function pick(i) {
  const h = S.hits[i];
  if (!h) return;
  results.hidden = true;
  q.blur();
  openNote(h.id);
}

function moveActive(d) {
  const items = [...results.querySelectorAll('li[id^="hit-"]')];
  if (!items.length) return;
  S.active = (S.active + d + items.length) % items.length;
  items.forEach((li, i) => li.setAttribute('aria-selected', String(i === S.active)));
  q.setAttribute('aria-activedescendant', items[S.active].id);
  items[S.active].scrollIntoView({ block: 'nearest' });
}

q.addEventListener('input', () => {
  clearTimeout(searchTimer);
  const query = q.value.trim();
  if (query.length < 2) {
    renderResults(query, null);
    sky.setFilter({ highlight: null });
    return;
  }
  searchTimer = setTimeout(async () => {
    const seq = ++S.searchSeq;
    const r = await api(`/app/api/search?q=${encodeURIComponent(query.slice(0, 200))}`);
    if (seq === S.searchSeq && q.value.trim() === query) renderResults(query, r);
  }, 180);
});
q.addEventListener('keydown', (e) => {
  if (e.key === 'ArrowDown') {
    e.preventDefault();
    moveActive(1);
  } else if (e.key === 'ArrowUp') {
    e.preventDefault();
    moveActive(-1);
  } else if (e.key === 'Enter') {
    e.preventDefault();
    pick(S.active >= 0 ? S.active : 0);
  } else if (e.key === 'Escape') {
    q.value = '';
    renderResults('', null);
    sky.setFilter({ highlight: null });
    q.blur();
  }
});
q.addEventListener('focus', () => {
  if (results.childElementCount) results.hidden = false;
});
document.addEventListener('pointerdown', (e) => {
  if (!e.target.closest('.search')) results.hidden = true;
});

// ---- the first-run intro (docs/plans/2026-12-08-what-zeusi-is.md) ------------------------------------------------------
// The shell renders it (closed); intro.js opens it on this browser's first visit and from the "What is Zeusi?" button,
// and keeps its one flag itself (app.js never touches storage). It is optional: if its markup is missing or the browser
// cannot run it, intro is null and the dashboard loads all the same.

const intro = wireIntro();

function wireIntro() {
  try {
    const introOpen = $('#intro-open');
    const controller = createIntro({
      dialog: $('#intro'),
      panels: [...document.querySelectorAll('#intro .intro-panel')],
      headings: [...document.querySelectorAll('#intro .intro-panel h2')],
      step: $('#intro-step'),
      back: $('#intro-back'),
      next: $('#intro-next'),
      done: $('#intro-done'),
      skip: $('#intro-skip'),
    });
    introOpen.addEventListener('click', () => controller.open(introOpen));
    return controller;
  } catch {
    return null;
  }
}

// ---- keyboard -------------------------------------------------------------------------------------------------------

document.addEventListener('keydown', (e) => {
  // The intro is a modal dialog: while it is open, its own keys (arrows, Escape) are the only ones.
  if (intro?.isOpen()) return;
  const typing = e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement;
  if (e.key === '/' && !typing) {
    e.preventDefault();
    q.focus();
    q.select();
    return;
  }
  if (typing) return;
  if (e.key === 'Escape') {
    if (!drawer.hidden) closeDrawer();
    else if (S.range) setRange(null);
    else if (body.dataset.sheet && body.dataset.sheet !== 'sky') setSheet('sky');
    return;
  }
  const dirs = { ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1] };
  if (dirs[e.key] && S.selected !== null) {
    e.preventDefault();
    const id = sky.step(...dirs[e.key]);
    if (id !== null) openNote(id);
    return;
  }
  if ((e.key === '+' || e.key === '=') && !e.metaKey && !e.ctrlKey) sky.zoom(1.25);
  else if (e.key === '-' && !e.metaKey && !e.ctrlKey) sky.zoom(0.8);
  else if (e.key === '0') sky.fit(true);
});

// ---- phone: panels as a bottom sheet ----------------------------------------------------------------------------------

function setSheet(name) {
  body.dataset.sheet = name;
  for (const b of document.querySelectorAll('#sheet-tabs button')) b.setAttribute('aria-pressed', String(b.dataset.sheet === name));
  if (name !== 'sky' && !drawer.hidden) closeDrawer();
  requestAnimationFrame(() => relayout());
}

$('#sheet-tabs').replaceChildren(...[['sky', 'Sky'], ['timeline', 'Timeline'], ['health', 'Health']].map(([k, label]) => el('button', { type: 'button', 'data-sheet': k, 'aria-pressed': String(k === 'sky'), onclick: () => setSheet(k) }, label)));
body.dataset.sheet = 'sky';

// ---- boot -----------------------------------------------------------------------------------------------------------

async function boot() {
  relayout();
  let g;
  let t;
  let h;
  try {
    [g, t, h] = await Promise.all([api('/app/api/graph'), api('/app/api/timeline'), api('/app/api/health')]);
  } catch {
    showState('unavailable');
    return;
  }
  const st = g.body.state;
  if (st !== 'ok') {
    showState(st in STATES ? st : 'unavailable');
    return;
  }
  S.graph = g.body;
  S.nodes = new Map(S.graph.nodes.map((n) => [n.id, n]));
  S.timeline = t.body.state === 'ok' ? t.body : null;
  S.health = h.body.state === 'ok' ? h.body : null;
  renderRail();
  renderHorizon();
  body.classList.remove('is-loading');
  body.dataset.state = S.graph.nodes.length ? 'ok' : 'empty';
  if (!S.graph.nodes.length) showState('empty');
  relayout();
  sky.setData(S.graph);
  fromHash();
  window.addEventListener('hashchange', fromHash);
}

/** #note=<id> opens that note (a link, or back and forward); no hash closes the drawer. */
function fromHash() {
  const m = /^#note=([1-9][0-9]{0,14})$/.exec(location.hash);
  if (m && Number(m[1]) !== S.selected) openNote(Number(m[1]));
  else if (!m && !drawer.hidden) closeDrawer();
}

boot();
// After boot(), and guarded: a browser that cannot show the dialog never stops the dashboard loading.
try {
  intro?.openOnFirstVisit();
} catch {
  // Nothing more to do: the data loads, and the button still offers the intro where the browser can show it.
}
