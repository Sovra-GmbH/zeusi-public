// The dashboard's first-run intro (docs/plans/2026-12-08-what-zeusi-is.md U4, KTD4, KTD5): the shell renders it from
// src/about.ts (escaped, closed, no CSP change), src/dashboard/intro.js drives it (run here against fakes: first visit
// only, one browser flag, steps, focus, keys), and app.js wires it (pinned as written: DOM code the tests do not run).
// The in-browser run (Chromium, 1440x900 and 390x844) is scripts/dashboard-shots.ts. Invented values only.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { INTRO_CONNECT, introPanels, MCP_URL, SITE_URL, WHAT_ZEUSI_IS } from '../src/about.ts';
import { ASSET_FILES } from '../src/dashboard-routes.ts';
import { INTRO_OPEN_LABEL, introDialog, SHELL_CSP, shellPage } from '../src/dashboard-pages.ts';
import { browserStorage, createIntro, firstVisit, INTRO_SEEN_KEY, rememberSeen, type IntroStorage } from '../src/dashboard/intro.js';
import type { WebWorkspace } from '../src/dashboard-session.ts';
import { esc } from '../src/mcp-oauth-views.ts';

const DIR = fileURLToPath(new URL('../src/dashboard/', import.meta.url));
const read = (name: string) => readFileSync(join(DIR, name), 'utf8');
const shellOf = (workspace: WebWorkspace) => shellPage({ version: 'v1', csrf: 'c', login: 'someone', workspace });
/** The shell of every workspace kind a session can have (review r1 P3-3: with a personal shell alone, an intro rendered only for personal workspaces passed). */
const SHELLS: ReadonlyArray<readonly [string, string]> = [
  ['personal', shellOf({ kind: 'personal', tenant: 'zt_x' })], ['work', shellOf({ kind: 'work' })], ['no workspace yet', shellOf({ kind: 'none' })],
];
const PANELS = introPanels().length + 1;

// ---------------------------------------------------------------------------
// Fakes: just the element and storage surface intro.js uses.

class FakeDoc {
  active: unknown = null;
}

class FakeEl {
  hidden = false;
  disabled = false;
  textContent: string | null = '';
  readonly dataset: Record<string, string | undefined> = {};
  private readonly on = new Map<string, Array<(e: never) => void>>();
  readonly name: string;
  protected readonly doc: FakeDoc;
  constructor(name: string, doc: FakeDoc) {
    this.name = name;
    this.doc = doc;
  }
  addEventListener(type: string, fn: (e: never) => void): void {
    this.on.set(type, [...(this.on.get(type) ?? []), fn]);
  }
  fire(type: string, e: Record<string, unknown> = {}): void {
    for (const fn of this.on.get(type) ?? []) fn(e as never);
  }
  focus(): void {
    this.doc.active = this;
  }
  /** A click as the browser delivers it: none on a hidden or disabled button. */
  click(): void {
    if (!this.hidden && !this.disabled) this.fire('click');
  }
}

class FakeDialog extends FakeEl {
  open = false;
  showModal(): void {
    if (this.open) throw new Error('InvalidStateError: the dialog is already open');
    this.open = true;
  }
  close(): void {
    if (!this.open) return;
    this.open = false;
    this.fire('close');
  }
  /** A key pressed in the dialog (the focused element is its target). True when the controller prevented the default. */
  key(key: string, mods: Partial<Record<'altKey' | 'ctrlKey' | 'metaKey' | 'shiftKey', boolean>> = {}): boolean {
    let prevented = false;
    this.fire('keydown', { key, target: this.doc.active, altKey: false, ctrlKey: false, metaKey: false, shiftKey: false, ...mods, preventDefault: () => { prevented = true; } });
    return prevented;
  }
  /** Escape on a modal dialog, as the browser handles it: the keydown, then cancel and close. */
  escape(): void {
    this.key('Escape');
    this.fire('cancel');
    this.close();
  }
}

class FakeStorage implements IntroStorage {
  readonly items = new Map<string, string>();
  writes = 0;
  private readonly o: { readThrows?: boolean; writeThrows?: boolean };
  constructor(o: { readThrows?: boolean; writeThrows?: boolean } = {}) {
    this.o = o;
  }
  getItem(k: string): string | null {
    if (this.o.readThrows) throw new Error('SecurityError: storage is blocked');
    return this.items.get(k) ?? null;
  }
  setItem(k: string, v: string): void {
    this.writes++;
    if (this.o.writeThrows) throw new Error('QuotaExceededError: storage is full');
    this.items.set(k, String(v));
  }
}

function fakeUi() {
  const doc = new FakeDoc();
  const el = (name: string) => new FakeEl(name, doc);
  return {
    doc, dialog: new FakeDialog('dialog', doc),
    panels: Array.from({ length: PANELS }, (_, i) => el(`panel ${i}`)), headings: Array.from({ length: PANELS }, (_, i) => el(`heading ${i}`)),
    step: el('step'), back: el('back'), next: el('next'), done: el('done'), skip: el('skip'), opener: el('opener'),
  };
}

/** Where the intro stands: the panel shown, its text, and which buttons a user can press. */
function state(u: ReturnType<typeof fakeUi>) {
  return {
    shown: u.panels.map((p) => !p.hidden), step: u.step.textContent, dot: u.dialog.dataset['step'],
    back: !u.back.disabled, next: !u.next.hidden, done: !u.done.hidden,
  };
}
const at = (i: number) => ({
  shown: Array.from({ length: PANELS }, (_, k) => k === i), step: `${i + 1} of ${PANELS}`, dot: String(i),
  back: i > 0, next: i < PANELS - 1, done: i === PANELS - 1,
});

// ---------------------------------------------------------------------------
// The shell

test('intro shell: on every workspace kind (personal, Sovra, no workspace yet), closed in the markup, the story panels of src/about.ts in order (every sentence once, escaped), then the connect step; the ids app.js wires exist once', () => {
  for (const [kind, SHELL] of SHELLS) {
    assert.ok(SHELL.includes(introDialog()), `${kind}: the shell carries the intro`);
    assert.equal(SHELL.split('<dialog').length - 1, 1, kind);
    assert.ok(SHELL.includes(`<dialog id="intro" aria-label="${INTRO_OPEN_LABEL}" data-step="0">`), `${kind}: closed: no open attribute`);
    for (const id of ['intro', 'intro-open', 'intro-step', 'intro-back', 'intro-next', 'intro-done', 'intro-skip']) {
      assert.equal(SHELL.split(` id="${id}"`).length - 1, 1, `${kind}: ${id}`);
    }
    const sections = [...SHELL.matchAll(/<section class="intro-panel" data-panel="([^"]+)" aria-labelledby="intro-h-\1"( hidden)?>\n<div class="intro-orb" aria-hidden="true"><\/div>\n<h2 id="intro-h-\1" tabindex="-1">([^<]*)<\/h2>\n([^]*?)\n<\/section>/g)];
    assert.deepEqual(sections.map((m) => m[1]), [...introPanels().map((p) => p.id), 'connect'], kind);
    assert.deepEqual(sections.map((m) => m[2] === undefined), [true, false, false, false], 'only the first panel shows before intro.js runs');
    assert.deepEqual(sections.map((m) => m[3]), [...introPanels().map((p) => esc(p.heading)), esc(INTRO_CONNECT.heading)]);
    const lines = sections.slice(0, -1).flatMap((m) => [...m[4]!.matchAll(/<p>([^<]*)<\/p>/g)].map((x) => x[1]!));
    assert.equal(lines.join(' '), esc(WHAT_ZEUSI_IS), 'the story, sentence by sentence, nothing else');
    assert.equal(sections.at(-1)![4], `<p>${esc(INTRO_CONNECT.text)}</p><p class="intro-url"><code>${esc(MCP_URL)}</code></p>`
      + `<p><a class="intro-link" href="${SITE_URL}/#connect" target="_blank" rel="noopener noreferrer">${esc(INTRO_CONNECT.linkLabel)}</a></p>`);
    assert.ok(SHELL.includes(`<span class="intro-step" id="intro-step">1 of ${PANELS}</span>`));
    assert.ok(SHELL.includes('<button type="button" class="ghost" id="intro-back" disabled>Back</button>'));
    assert.ok(SHELL.includes(`<span class="intro-dots" aria-hidden="true">${'<i></i>'.repeat(PANELS)}</span>`));
    assert.ok(SHELL.includes('<button type="button" class="btn" id="intro-done" hidden>Done</button>'));
    assert.ok(SHELL.includes(`<button type="button" class="ghost intro-open" id="intro-open" aria-haspopup="dialog" aria-controls="intro"><span class="intro-open-mark" aria-hidden="true">?</span><span class="intro-open-label">${INTRO_OPEN_LABEL}</span></button>`), `${kind}: the button`);
    assert.ok(PANELS >= 2 && PANELS <= 4, '2 to 4 panels');
  }
});

test('intro shell: hostile copy stays text: every panel heading and line, and every part of the connect step, is escaped where it is rendered', () => {
  const evil = '<img src=x onerror=alert(1)>"\'&';
  const href = '"><script>alert(1)</script>';
  const html = introDialog([{ id: 'what', heading: evil, lines: [evil, `${evil} two`] }], { heading: evil, text: evil, url: evil, linkLabel: evil, href });
  assert.doesNotMatch(html, /<img|<script/i);
  assert.equal(html.split(esc(evil)).length - 1, 7, 'panel heading, two lines; connect heading, text, address, link label');
  assert.ok(html.includes(`href="${esc(href)}"`));
});

test('intro shell: on every workspace kind, no CSP change: no inline script, style or event handler; it loads only from this origin; its one off-site link (the connect steps) opens in a new tab without an opener or referrer', () => {
  assert.equal(SHELL_CSP, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
  for (const [kind, SHELL] of SHELLS) {
    assert.deepEqual([...SHELL.matchAll(/<script\b[^>]*>/g)].map((m) => m[0]), ['<script type="module" src="/app/assets/v1/app.js">'], kind);
    assert.doesNotMatch(SHELL, /\sstyle=|<style|\son[a-z]+=/i, kind);
    const urls = [...SHELL.matchAll(/\s(?:src|href|action)="([^"]*)"/g)].map((m) => m[1]!);
    assert.deepEqual(urls.filter((u) => !u.startsWith('/')), [INTRO_CONNECT.href], kind);
    assert.ok(SHELL.includes(`<a class="intro-link" href="${INTRO_CONNECT.href}" target="_blank" rel="noopener noreferrer">`));
  }
});

// ---------------------------------------------------------------------------
// The one browser flag

/**
 * A storage handle or method in a bundle file other than intro.js (review r1 P2-1: the exported browserStorage() handed
 * the Storage object to any file, and .clear(), .key() and a property write slipped past the older token list).
 */
const STORAGE_RE = /localStorage|sessionStorage|browserStorage|getItem|setItem|removeItem|\.clear\(|\.key\(/;
/** The one `.clear(` outside intro.js: sky.js empties its text-width cache, a Map (`const textWidth = new Map();`). */
const SKY_MAP_CLEAR = 'if (textWidth.size > 5000) textWidth.clear();';

test('intro flag: intro.js alone touches storage: one read of local storage, one getItem and one setItem, of one fixed key with the value "1"; no DOM, fetch or import of its own; the storage never leaves it (no other bundle file names browserStorage, takes more than createIntro from it, or calls a Storage method)', () => {
  assert.equal(INTRO_SEEN_KEY, 'zeusi:intro-seen:v1');
  const intro = read('intro.js');
  assert.equal(intro.split('localStorage').length - 1, 1);
  assert.ok(intro.includes('return globalThis.localStorage ?? null;'));
  assert.deepEqual([...intro.matchAll(/\.(getItem|setItem|removeItem|clear|key)\(([^)]*)\)/g)].map((m) => `${m[1]}(${m[2]})`), ['getItem(INTRO_SEEN_KEY)', "setItem(INTRO_SEEN_KEY, '1')"]);
  // Only through those two calls: no other member of the storage is read or written (a property write on a Storage
  // object writes a key).
  assert.deepEqual([...intro.matchAll(/\bstorage(?:\?\.|\.)[\w$]+|\bstorage\s*(?:\?\.)?\[/g)].map((m) => m[0]), ['storage.getItem', 'storage.setItem']);
  // createIntro reads the storage itself, as its default: the one call of browserStorage().
  assert.ok(intro.includes('export function createIntro(ui, storage = browserStorage()) {'));
  assert.equal([...intro.matchAll(/(?<!function )\bbrowserStorage\(\)/g)].length, 1, 'browserStorage() is called once, as createIntro\'s default');
  assert.doesNotMatch(intro, /\bdocument\b|\bwindow\b|\bfetch\s*\(|^import\b/m);
  // Every other bundle file: no storage handle or method, and from intro.js only createIntro (app.js) or nothing.
  const sky = read('sky.js');
  assert.ok(sky.includes('const textWidth = new Map();') && sky.split(SKY_MAP_CLEAR).length - 1 === 1, 'the one .clear( outside intro.js empties a Map');
  for (const f of ASSET_FILES.filter((x) => x !== 'intro.js')) {
    const text = read(f);
    assert.doesNotMatch(f === 'sky.js' ? text.replace(SKY_MAP_CLEAR, '') : text, STORAGE_RE, f);
    const fromIntro = [...text.matchAll(/\bimport\b[^;]*?['"]\.\/intro\.js['"]/g)].map((m) => m[0]);
    assert.deepEqual(fromIntro, f === 'app.js' ? ["import { createIntro } from './intro.js'"] : [], `${f}: what it takes from intro.js`);
  }
  // Not vacuous: the review's three survivors (R1, R1b, R1c) and the older tokens trip it.
  for (const probe of ['browserStorage()?.clear();', "import { browserStorage } from './intro.js';", 'store.key(0);', "const keep = browserStorage(); if (keep) keep['k'] = '1';",
    'localStorage', 'sessionStorage.getItem(k)', 's.setItem(k, v)', 's.removeItem(k)']) {
    assert.match(probe, STORAGE_RE, probe);
  }
  assert.deepEqual([..."x.storage['k'] = 1; storage.foo = 2; storage?.[k];".matchAll(/\bstorage(?:\?\.|\.)[\w$]+|\bstorage\s*(?:\?\.)?\[/g)].map((m) => m[0]), ["storage[", 'storage.foo', 'storage?.[']);
});

test('intro flag: createIntro without a storage argument (as app.js calls it) reads this browser\'s local storage itself: it opens on the first visit and keeps the flag there; the next load and blocked storage do not open it', () => {
  const own = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const fake = new FakeStorage();
  try {
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: fake });
    assert.equal(createIntro(fakeUi()).openOnFirstVisit(), true, 'the first visit');
    assert.deepEqual([...fake.items], [[INTRO_SEEN_KEY, '1']], 'the flag is in this browser\'s storage');
    assert.equal(createIntro(fakeUi()).openOnFirstVisit(), false, 'the next page load');
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, get: () => { throw new Error('SecurityError: blocked'); } });
    const u = fakeUi();
    assert.equal(createIntro(u).openOnFirstVisit(), false, 'blocked storage');
    assert.equal(u.dialog.open, false);
  } finally {
    if (own) Object.defineProperty(globalThis, 'localStorage', own);
    else delete (globalThis as { localStorage?: unknown }).localStorage;
  }
  assert.equal(fake.writes, 1);
});

test('intro flag: firstVisit and rememberSeen: the one key, "1" only; blocked, full or missing storage is never a first visit and keeps nothing; browserStorage is null when reading it throws', () => {
  const s = new FakeStorage();
  assert.equal(firstVisit(s), true);
  assert.equal(rememberSeen(s), true);
  assert.deepEqual([...s.items], [[INTRO_SEEN_KEY, '1']]);
  assert.equal(firstVisit(s), false);
  s.items.set(INTRO_SEEN_KEY, 'yes');
  assert.equal(firstVisit(s), true, 'only the value it writes counts');
  for (const x of [null, undefined, new FakeStorage({ readThrows: true })]) assert.equal(firstVisit(x), false);
  for (const x of [null, undefined, new FakeStorage({ writeThrows: true })]) assert.equal(rememberSeen(x), false);
  const own = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const fake = new FakeStorage();
  try {
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, get: () => { throw new Error('SecurityError: blocked'); } });
    assert.equal(browserStorage(), null);
    Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: fake });
    assert.equal(browserStorage(), fake);
  } finally {
    if (own) Object.defineProperty(globalThis, 'localStorage', own);
    else delete (globalThis as { localStorage?: unknown }).localStorage;
  }
});

// ---------------------------------------------------------------------------
// The controller

test('intro: the first visit in a browser opens it by itself, once, on panel 1 with focus on its heading, after keeping the flag; the next page load does not', () => {
  const s = new FakeStorage();
  const u = fakeUi();
  const intro = createIntro(u, s);
  assert.equal(intro.isOpen(), false, 'nothing happens until it is asked');
  assert.equal(intro.openOnFirstVisit(), true);
  assert.equal(intro.isOpen(), true);
  assert.deepEqual(state(u), at(0));
  assert.equal(u.doc.active, u.headings[0]);
  assert.deepEqual([...s.items], [[INTRO_SEEN_KEY, '1']], 'one key, "1", nothing else');
  assert.equal(intro.openOnFirstVisit(), false, 'never twice');
  const next = fakeUi();
  assert.equal(createIntro(next, s).openOnFirstVisit(), false, 'the next page load in this browser');
  assert.equal(next.dialog.open, false);
  assert.equal(s.writes, 1);
});

test('intro: storage that cannot keep the flag (blocked, full, missing) never opens it by itself (it could never stop showing); the button still opens it', () => {
  for (const [label, s] of [['blocked', new FakeStorage({ readThrows: true })], ['full', new FakeStorage({ writeThrows: true })], ['missing', null]] as const) {
    const u = fakeUi();
    const intro = createIntro(u, s);
    assert.equal(intro.openOnFirstVisit(), false, label);
    assert.equal(u.dialog.open, false, label);
    intro.open(u.opener);
    assert.equal(intro.isOpen(), true, `${label}: the button opens it`);
  }
});

test('intro: the button opens it again on panel 1; Skip, Done and Escape each close it and hand focus back to the button; a seen browser is not written again', () => {
  const s = new FakeStorage();
  s.items.set(INTRO_SEEN_KEY, '1');
  const u = fakeUi();
  const intro = createIntro(u, s);
  assert.equal(intro.openOnFirstVisit(), false);
  for (const how of ['Skip', 'Done', 'Escape'] as const) {
    u.opener.focus();
    intro.open(u.opener);
    intro.open(u.opener); // a second press while open does nothing (showModal would throw)
    assert.equal(intro.isOpen(), true, how);
    assert.deepEqual(state(u), at(0), how);
    assert.equal(u.doc.active, u.headings[0], how);
    if (how === 'Skip') u.skip.click();
    else if (how === 'Done') {
      for (let i = 1; i < PANELS; i++) u.next.click();
      u.done.click();
    } else u.dialog.escape();
    assert.equal(intro.isOpen(), false, how);
    assert.equal(u.doc.active, u.opener, `${how}: focus back on the button`);
  }
  intro.open(u.opener);
  u.next.click();
  u.skip.click();
  intro.open(u.opener);
  assert.equal(intro.at(), 0, 'it opens on panel 1 again');
  assert.equal(s.writes, 0);
});

test('intro: Next and Back step through every panel: "n of N", one panel shown, no Back on the first, Done instead of Next on the last; focus stays on the pressed button or moves to the one that takes its place', () => {
  const u = fakeUi();
  const intro = createIntro(u, new FakeStorage());
  intro.open(u.opener);
  u.next.focus();
  for (let i = 1; i < PANELS; i++) {
    u.next.click();
    assert.deepEqual(state(u), at(i));
    assert.equal(u.doc.active, i === PANELS - 1 ? u.done : u.next, `panel ${i}`);
  }
  u.next.click(); // hidden on the last panel: nothing
  assert.equal(intro.at(), PANELS - 1);
  u.back.focus();
  for (let i = PANELS - 2; i >= 0; i--) {
    u.back.click();
    assert.deepEqual(state(u), at(i));
    assert.equal(u.doc.active, i === 0 ? u.next : u.back, `panel ${i}`);
  }
  u.back.click(); // off on the first panel: nothing
  assert.equal(intro.at(), 0);
});

test('intro: the arrow keys step too and stop at both ends (from a heading focus follows to the new heading; from a button it stays, or moves to the button that takes its place); with a modifier they do nothing', () => {
  const u = fakeUi();
  const intro = createIntro(u, new FakeStorage());
  intro.open(u.opener);
  assert.equal(u.dialog.key('ArrowLeft'), true);
  assert.equal(intro.at(), 0, 'no panel before the first');
  assert.equal(u.dialog.key('ArrowRight'), true);
  assert.deepEqual(state(u), at(1));
  assert.equal(u.doc.active, u.headings[1], 'from the old heading to the new one');
  u.skip.focus();
  u.dialog.key('ArrowRight');
  assert.equal(intro.at(), 2);
  assert.equal(u.doc.active, u.skip, 'a button keeps focus');
  for (const mod of ['altKey', 'ctrlKey', 'metaKey', 'shiftKey'] as const) {
    assert.equal(u.dialog.key('ArrowRight', { [mod]: true }), false, mod);
    assert.equal(intro.at(), 2, mod);
  }
  u.next.focus();
  for (let i = 3; i < PANELS; i++) u.dialog.key('ArrowRight');
  assert.deepEqual(state(u), at(PANELS - 1));
  assert.equal(u.doc.active, u.done, 'Next went away: Done takes its place');
  u.dialog.key('ArrowRight');
  assert.equal(intro.at(), PANELS - 1, 'no panel after the last');
  u.dialog.key('ArrowLeft');
  assert.equal(u.doc.active, u.next, 'Done went away: Next takes its place');
  assert.equal(u.dialog.key('Escape'), false, 'Escape is the browser\'s: it closes the dialog');
});

// ---------------------------------------------------------------------------
// app.js (DOM code the tests do not run: its wiring is pinned as written)

test('intro wiring in app.js: it imports only createIntro, hands it the shell\'s elements (never the storage), opens it from the button, ignores its own keys while the intro is open, and offers it on load after boot(); a missing intro or a browser that cannot show it never stops the dashboard loading', () => {
  const app = read('app.js');
  assert.match(app, /^import \{ createIntro \} from '\.\/intro\.js';$/m);
  for (const id of ['intro', 'intro-step', 'intro-back', 'intro-next', 'intro-done', 'intro-skip', 'intro-open']) assert.ok(app.includes(`$('#${id}')`), id);
  assert.ok(app.includes("panels: [...document.querySelectorAll('#intro .intro-panel')],"));
  assert.ok(app.includes("headings: [...document.querySelectorAll('#intro .intro-panel h2')],"));
  assert.ok(app.includes("      skip: $('#intro-skip'),\n    });\n"), 'createIntro gets the elements only: intro.js reads the storage itself');
  assert.equal([...app.matchAll(/\bcreateIntro\(/g)].length, 1);
  assert.ok(app.includes("introOpen.addEventListener('click', () => controller.open(introOpen));"));
  // Review r1 P3-3: all of the wiring runs inside one try that yields null, and every later use allows null.
  assert.ok(app.includes('\nconst intro = wireIntro();\n'));
  const wire = app.slice(app.indexOf('\nfunction wireIntro() {\n'));
  assert.ok(wire.startsWith("\nfunction wireIntro() {\n  try {\n    const introOpen = $('#intro-open');\n"), 'the try opens the function');
  assert.ok(wire.includes('\n    return controller;\n  } catch {\n    return null;\n  }\n}\n'), 'any throw: null');
  assert.deepEqual([...app.matchAll(/\bintro(\?)?\.(?!js\b)/g)].map((m) => m[0]), ['intro?.', 'intro?.'], 'intro may be null: every use is intro?.');
  // The one global key handler: its first statement returns while the intro is open (arrows step the sky, Escape closes
  // the reader, "/" jumps to search: none of that may happen behind the dialog).
  assert.equal([...app.matchAll(/document\.addEventListener\('keydown'/g)].length, 1);
  const handler = app.slice(app.indexOf("document.addEventListener('keydown', (e) => {")).split('\n').slice(1);
  assert.equal(handler.find((l) => !l.trim().startsWith('//'))?.trim(), 'if (intro?.isOpen()) return;');
  // Offered on load, after boot() starts reading the data, inside a try: a throw there (a browser without <dialog>)
  // cannot stop the dashboard loading.
  assert.equal([...app.matchAll(/^boot\(\);$/gm)].length, 1);
  assert.equal([...app.matchAll(/openOnFirstVisit\(/g)].length, 1);
  assert.match(app.slice(app.lastIndexOf('\nboot();\n')), /^\nboot\(\);\n(?:\/\/[^\n]*\n)*try \{\n {2}intro\?\.openOnFirstVisit\(\);\n\} catch \{\n(?: {2}\/\/[^\n]*\n)*\}\n$/, 'boot(), then the guarded offer, at the end');
});
