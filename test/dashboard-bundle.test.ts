// The web dashboard's static bundle (docs/plans/2026-12-03-memory-dashboard.md U4; KTD9): the escape-first markdown
// renderer, what the bundle may and may not contain, the copy (overclaim guard), loading it, and shipping it.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdirSync, copyFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { inline, parse, safeUrl, TAGS, wikiTargets, type MdNode } from '../src/dashboard/markdown.js';
import { OTHER_SCOPE_NAME, rgbOf, SCOPE_NAMES, SCOPE_RGB, scopeName } from '../src/dashboard/sky.js';
import { ASSET_FILES, loadAssets } from '../src/dashboard-routes.ts';
import { NOTICES, noticePage, shellPage, signinPage } from '../src/dashboard-pages.ts';
import { overclaims } from './helpers/overclaim.ts';
import { safeTmpDir } from './helpers/safe-tmp.ts';

const DIR = fileURLToPath(new URL('../src/dashboard/', import.meta.url));
const read = (name: string) => readFileSync(join(DIR, name), 'utf8');

/** What the app's DOM builder produces for a tree, as HTML (text escaped, as text nodes are). Test-side only. */
function html(nodes: MdNode[]): string {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  return nodes.map((n) => {
    if (typeof n === 'string') return esc(n);
    const inner = html(n.c);
    if (n.t === 'a') return `<a href="${esc(n.href!)}" rel="noopener noreferrer nofollow">${inner}</a>`;
    return `<${n.t}>${inner}</${n.t}>`;
  }).join('');
}

function walk(nodes: MdNode[], visit: (n: Exclude<MdNode, string>) => void): void {
  for (const n of nodes) {
    if (typeof n === 'string') continue;
    visit(n);
    walk(n.c, visit);
  }
}

const HOSTILE = [
  '<script>alert(1)</script>',
  '<img src=x onerror=alert(1)>',
  '<a href="javascript:alert(1)">x</a>',
  '[click](javascript:alert(1))',
  '[click](JaVaScRiPt:alert(1))',
  '[click]( javascript:alert(1))',
  '[click](java&#115;cript:alert(1))',
  '[click](data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==)',
  '[click](vbscript:msgbox(1))',
  '[click](//evil.example/x)',
  '[click](/app/logout)',
  '![x](https://tracker.example/pixel.gif)',
  '<https://ok.example/path>',
  '<javascript:alert(1)>',
  '<iframe src="https://evil.example"></iframe>',
  '<style>body{display:none}</style>',
  '**<b onmouseover=alert(1)>bold</b>**',
  '```\n<script>alert(1)</script>\n```',
  '> <svg onload=alert(1)>',
  '| a | b |\n|---|---|\n| <script>x</script> | [y](javascript:z) |',
  '- [ ] <img src=x onerror=y>',
  '[[<script>alert(1)</script>]]',
  '"><script>alert(1)</script>',
];

test('markdown: hostile input yields only known tags, text stays text, and a link is only ever an http(s) URL', () => {
  for (const src of HOSTILE) {
    const tree = parse(src);
    walk(tree, (n) => {
      assert.ok(TAGS.includes(n.t), `${src}: tag ${n.t}`);
      if (n.t === 'a') assert.match(n.href!, /^https?:\/\/[^\s<>"'`]+$/i, src);
      else assert.equal(n.href, undefined, src);
    });
    const out = html(tree);
    assert.doesNotMatch(out, /<(script|img|iframe|style|svg|b|object|embed)\b/i, `${src}: ${out}`);
    assert.doesNotMatch(out, /<[^>]*\son\w+=/i, `${src}: no event attribute on a real tag (text is escaped)`);
    assert.doesNotMatch(out, /href="(?!https?:\/\/)/i, src);
  }
  assert.ok(html(parse('<script>alert(1)</script>')).includes('&lt;script&gt;'), 'shown as the text it is');
  assert.equal(safeUrl('javascript:alert(1)'), null);
  assert.equal(safeUrl(' https://ok.example/a '), 'https://ok.example/a');
  assert.equal(safeUrl('https://ok.example/a"onmouseover=1'), null);
  // An image never loads: it is its alt text.
  assert.deepEqual(parse('![chart](https://tracker.example/p.png)'), [{ t: 'p', c: [{ t: 'imgalt', c: ['chart'] }] }]);
});

test('markdown: the notes\' own shapes: headings, lists, tasks, quotes, code, tables, emphasis, links, wiki-links', () => {
  assert.deepEqual(parse('# Title\n\nSome *soft* and **bold** and ~~gone~~ and `code`.'), [
    { t: 'h3', c: ['Title'] },
    { t: 'p', c: ['Some ', { t: 'em', c: ['soft'] }, ' and ', { t: 'strong', c: ['bold'] }, ' and ', { t: 'del', c: ['gone'] }, ' and ', { t: 'code', c: ['code'] }, '.'] },
  ]);
  assert.deepEqual(parse('- one\n- [x] done\n1. first'), [
    { t: 'ul', c: [{ t: 'li', c: ['one'] }, { t: 'li', c: [{ t: 'task', c: ['done'] }, 'done'] }] },
    { t: 'ol', c: [{ t: 'li', c: ['first'] }] },
  ]);
  assert.deepEqual(parse('> quoted [[Plan#Goals|the plan]]'), [{ t: 'blockquote', c: [{ t: 'p', c: ['quoted ', { t: 'wiki', c: ['the plan'], target: 'Plan' }] }] }]);
  assert.deepEqual(wikiTargets(parse('[[A]] and ![[B|b]] and [[C#x]]')), ['A', 'B', 'C']);
  assert.deepEqual(parse('see https://ok.example/x.'), [{ t: 'p', c: ['see ', { t: 'a', c: ['https://ok.example/x'], href: 'https://ok.example/x' }, '.'] }]);
  assert.deepEqual(inline('snake_case_word stays'), ['snake_case_word stays']);
  assert.deepEqual(inline('window.__x = 1; y.__z and __b__ and *i*'), ['window.__x = 1; y.__z and ', { t: 'strong', c: ['b'] }, ' and ', { t: 'em', c: ['i'] }], 'identifiers stay as written');
  assert.deepEqual(parse('| h |\n|---|\n| v |'), [{ t: 'table', c: [{ t: 'thead', c: [{ t: 'tr', c: [{ t: 'th', c: ['h'] }] }] }, { t: 'tbody', c: [{ t: 'tr', c: [{ t: 'td', c: ['v'] }] }] }] }]);
  assert.deepEqual(parse('```\na < b\n```'), [{ t: 'pre', c: [{ t: 'code', c: ['a < b'] }] }]);
  assert.equal(parse('x'.repeat(300_000))[0] !== undefined, true, 'a huge body is cut, not refused');
});

test('bundle: no external URL (the SVG namespace aside), no HTML sink, no eval, no storage or cookie access (the intro\'s one flag aside), one fetch, to /app/api only', () => {
  const files = ASSET_FILES.map((f) => [f, read(f)] as const);
  for (const [name, text] of files) {
    const urls = [...text.matchAll(/(?:https?:)?\/\/[a-z0-9][a-z0-9.-]*\.[a-z]{2,}[^\s'"`)]*/gi)].map((m) => m[0]);
    assert.deepEqual(urls.filter((u) => u !== 'http://www.w3.org/2000/svg'), [], `${name}: no URL with a host`);
    // The one storage use (docs/plans/2026-12-08-what-zeusi-is.md KTD5; test/dashboard-intro.test.ts pins its key and
    // value, and that the storage never leaves intro.js): intro.js reads globalThis.localStorage once. The ban runs on the
    // rest of intro.js and on every other file whole.
    const rest = name === 'intro.js' ? text.replace('return globalThis.localStorage ?? null;', '') : text;
    for (const re of [/innerHTML|outerHTML|insertAdjacentHTML|document\.write|DOMParser|createContextualFragment/, /\beval\s*\(|new\s+Function\b|setTimeout\(\s*['"`]/,
      /localStorage|sessionStorage|indexedDB|document\.cookie|navigator\.sendBeacon|XMLHttpRequest|WebSocket|EventSource|importScripts/,
      /setAttribute\(\s*['"]style|@import|url\(\s*['"]?(?:https?:)?\/\//i]) {
      assert.doesNotMatch(rest, re, `${name}: ${re}`);
    }
  }
  const app = read('app.js');
  assert.equal([...app.matchAll(/\bfetch\(/g)].length, 1, 'one fetch helper');
  const calls = [...app.matchAll(/\bapi\(\s*([`'"])(.*?)\1/g)].map((m) => m[2]!);
  assert.ok(calls.length >= 4);
  for (const c of calls) assert.match(c, /^\/app\/api\/(graph|timeline|health|search\?q=|note\?id=)/, c);
  assert.match(app, /credentials: 'same-origin'/);
  // Modules import only each other, by relative path (the versioned asset directory).
  const imports = ASSET_FILES.flatMap((f) => [...read(f).matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]!));
  assert.deepEqual([...new Set(imports)].sort(), ['./intro.js', './markdown.js', './sky.js']);
});

test('copy: no privacy or security claim beyond shipped code in the bundle, the sign-in page, every notice or the shell', () => {
  for (const f of ASSET_FILES) assert.deepEqual(overclaims(read(f)).map(String), [], f);
  const pages = [signinPage(false), signinPage(true), shellPage({ version: 'v', csrf: 'c', login: 'someone', workspace: { kind: 'personal', tenant: 'zt_x' } }),
    ...Object.values(NOTICES).map((n) => noticePage(n.title, n.text))];
  for (const p of pages) assert.deepEqual(overclaims(p).map(String), []);
  // The dashboard withholds a whole note on one verdict, while the MCP search walls each hit (one chunk) on its own: the
  // copy says only what the dashboard does, never that a note is kept out of "every answer".
  for (const [name, text] of [...ASSET_FILES.map((f) => [f, read(f)] as const), ...pages.map((p, i) => [`page ${i}`, p] as const)]) {
    assert.ok(!/every answer/i.test(text), `${name}: no "every answer" claim`);
  }
  // No workspace yet: a session's workspace is fixed at sign-in, so the page says to sign in again once it exists.
  const app = read('app.js');
  assert.ok(app.includes('sign out here and sign in again'), 'no workspace: sign in again');
  assert.ok(!app.includes('as soon as it exists'), 'no promise the session does not keep');
});

test('scopes: the bundle names only Sovra, Northbank product and Personal; any other stored scope is drawn, counted and read under "Other" in the neutral colour, and no bundle file names the third non-personal scope', () => {
  assert.deepEqual(Object.keys(SCOPE_NAMES).sort(), ['personal', 'product', 'work']);
  assert.deepEqual(Object.keys(SCOPE_RGB).sort(), Object.keys(SCOPE_NAMES).sort(), 'a colour for each named scope, none for any other');
  assert.deepEqual(['work', 'product', 'personal'].map(scopeName), ['Work', 'Northbank product', 'Personal']);
  assert.equal(OTHER_SCOPE_NAME, 'Other');
  // Built from fragments: the third non-personal scope's stored value is never spelled in this file.
  const third = ['client', 'co'].join('');
  for (const s of [third, third.toUpperCase(), 'a_new_scope', '', 'constructor', '__proto__']) assert.equal(scopeName(s), OTHER_SCOPE_NAME, `${s.length} chars`);
  assert.deepEqual(rgbOf(third), rgbOf('a_new_scope'), 'the neutral colour');
  for (const f of ASSET_FILES) assert.ok(!read(f).toLowerCase().includes(third), `${f}: never names the third non-personal scope`);
  // app.js names scopes only through sky.js scopeName. It is DOM code the tests do not run, so its two call sites (the
  // legend and the reader's scope chip) are pinned as written.
  const app = read('app.js');
  assert.match(app, /^import \{[^}]*\bscopeName\b[^}]*\} from '\.\/sky\.js';$/m, 'scopeName comes from sky.js');
  assert.doesNotMatch(app, /SCOPE_NAMES|\b(?:const|let|var|function)\s+scopeName\b/, 'no scope names of its own');
  assert.equal([...app.matchAll(/\bscopeName\(/g)].length, 2);
  assert.ok(app.includes("el('span', { class: 'scope-name', text: scopeName(scope) })"), 'the legend');
  assert.ok(app.includes("'aria-hidden': 'true' }), scopeName(n.scope))"), 'the reader\'s scope chip');
});

test('loadAssets: the real bundle from src/dashboard (exact names, types, a content version); a missing file -> null; any byte changes the version', () => {
  const b = loadAssets()!;
  assert.ok(b, 'found from the checkout');
  assert.match(b.version, /^[0-9a-f]{16}$/);
  assert.deepEqual([...b.files.keys()], [...ASSET_FILES]);
  assert.equal(b.files.get('app.js')!.type, 'text/javascript; charset=utf-8');
  assert.equal(b.files.get('app.css')!.type, 'text/css; charset=utf-8');
  const dir = safeTmpDir('zeusi-dash-assets-');
  try {
    mkdirSync(join(dir, 'b'));
    for (const f of ASSET_FILES) copyFileSync(join(DIR, f), join(dir, 'b', f));
    assert.equal(loadAssets([join(dir, 'b')])!.version, b.version, 'the version is the content');
    writeFileSync(join(dir, 'b', 'app.css'), `${read('app.css')}\n`);
    assert.notEqual(loadAssets([join(dir, 'b')])!.version, b.version);
    assert.equal(loadAssets([join(dir, 'nope')]), null);
    assert.equal(loadAssets([join(dir, 'nope'), join(dir, 'b')])!.files.size, ASSET_FILES.length, 'the next location');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('the Fly image ships exactly the bundle files next to dist/ (where loadAssets looks first)', () => {
  const docker = readFileSync(fileURLToPath(new URL('../Dockerfile', import.meta.url)), 'utf8');
  const runtime = docker.split(/^FROM /m)[2]!;
  assert.ok(runtime.includes(`COPY ${ASSET_FILES.map((f) => `src/dashboard/${f}`).join(' ')} ./dashboard/\n`));
  const ignore = readFileSync(fileURLToPath(new URL('../.dockerignore', import.meta.url)), 'utf8').split('\n').map((l) => l.trim());
  assert.ok(!ignore.some((l) => l === 'src' || l.startsWith('src/dashboard')), 'the bundle reaches the build context');
});
