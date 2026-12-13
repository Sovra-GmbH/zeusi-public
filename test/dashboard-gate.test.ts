// The web dashboard's gate (docs/plans/2026-12-03-memory-dashboard.md U1, U3; KTD1-KTD3): GitHub sign-in through the
// one OAuth callback, the session, the /app routes, and /mcp unchanged. The REAL hosted handler (127.0.0.1, fake
// GitHub, PGlite, the real roles; test/helpers/hosted-tenants.ts). No network, no Neon. Invented data only.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import type { Db } from '../src/db.ts';
import type { TokenRow } from '../src/mcp-tokens.ts';
import { PAGE_CSP, SHELL_CSP } from '../src/dashboard-pages.ts';
import { SESSION_ABSOLUTE_MS, SESSION_COOKIE, SESSION_IDLE_MS, webWorkspaceFor } from '../src/dashboard-session.ts';
import { STDERR_ONLY_ANONYMOUS } from '../src/signin-audit.ts';
import {
  appGet, callTool, INIT, LIST, mcpPost, mintStatic, send, serviceHome, signIn, startTenantHosted, TEST_ASSETS, webSignIn,
  type Resp, type TenantHarness, type TenantHarnessOptions,
} from './helpers/hosted-tenants.ts';
import { overclaims } from './helpers/overclaim.ts';
import { asOwner, plantInWorkspace, plantWork, WORK_MARKER, tenantTestDb } from './helpers/tenant-fixture.ts';

/** Invented marker of the stranger's own workspace (one lexical token). */
const OWN_MARKER = 'wombatdashboardownmark';
const LIMITS = { signupPerIp: 50, signupGlobal: 50, authorize: 10_000, callback: 10_000, consent: 10_000, token: 10_000, register: 10_000, registerGlobal: 10_000 };

let db: Db;
let h: TenantHarness;
let readRow: TokenRow;
let staticRead: string;
let clock = Date.parse('2026-12-01T09:00:00Z');

const base = (): TenantHarnessOptions => ({
  db, home: serviceHome(), tokensRows: [readRow], limits: LIMITS, hostedLimits: { perToken: 100_000, global: 100_000 },
});

before(async () => {
  db = await tenantTestDb();
  const read = await mintStatic('read');
  readRow = read.row;
  staticRead = read.token;
  await plantWork(db);
  h = await startTenantHosted({ ...base(), dashboard: { now: () => clock, limits: { perIp: 100_000, perSession: 100_000 } } });
});
after(async () => {
  await h.close();
  await db.close();
});

const json = (r: Resp) => JSON.parse(r.body) as Record<string, unknown>;
const webAudits = (hh: TenantHarness) => hh.audits.map((l) => JSON.parse(l) as Record<string, unknown>).filter((a) => a['action'] === 'web');
const sessionSet = (r: Resp) => ((r.headers['set-cookie'] as string[] | undefined) ?? []).filter((c) => c.startsWith(`${SESSION_COOKIE}=`) && !c.startsWith(`${SESSION_COOKIE}=;`));
const APIS = ['/app/api/graph', '/app/api/timeline', '/app/api/health', '/app/api/search?q=plan', '/app/api/note?id=1'];

test('anonymous: /app redirects to the sign-in page; every API and asset path is a bare 401 (no body, no hint); an unknown /app path is a bare 404', async () => {
  for (const p of ['/app', '/app/']) {
    const r = await appGet(h, p, null);
    assert.equal(r.status, 302, p);
    assert.equal(r.headers.location, '/app/signin');
    assert.equal(r.body, '');
  }
  const forged = `${SESSION_COOKIE}=${'A'.repeat(43)}`;
  for (const cookie of [null, forged, `${SESSION_COOKIE}=short`, `${SESSION_COOKIE}=`]) {
    for (const p of [...APIS, '/app/api/nope', `/app/assets/${TEST_ASSETS.version}/app.js`, `/app/assets/${TEST_ASSETS.version}/app.css`]) {
      const r = await appGet(h, p, cookie);
      assert.equal(r.status, 401, `${p} ${cookie}`);
      assert.equal(r.body, '', p);
      assert.equal(r.headers['www-authenticate'], undefined, p);
      assert.equal(r.headers['cache-control'], 'no-store', p);
    }
  }
  const r = await appGet(h, '/app/whatever', null);
  assert.equal(r.status, 404);
  assert.equal(r.body, '');
});

test('the sign-in page is static: no login, no workspace, no note text, no count, no script; page CSP; no overclaim; ?out=1 says signed out', async () => {
  const r = await appGet(h, '/app/signin', null);
  assert.equal(r.status, 200);
  assert.equal(r.headers['content-security-policy'], PAGE_CSP);
  assert.equal(PAGE_CSP, "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", 'no script source at all');
  assert.equal(r.headers['x-frame-options'], 'DENY');
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['referrer-policy'], 'no-referrer');
  assert.equal(r.headers['cache-control'], 'no-store');
  assert.match(r.body, /<a class="btn" href="\/app\/signin\/github">Continue with GitHub<\/a>/);
  for (const leak of [WORK_MARKER, 'work-bot', 'workspace yet', 'Sovra workspace', '<script']) assert.ok(!r.body.includes(leak), leak);
  assert.doesNotMatch(r.body, /(src|href|action)="(https?:)?\/\//, 'nothing loads from or posts to another origin');
  assert.deepEqual(overclaims(r.body).map(String), []);
  const out = await appGet(h, '/app/signin?out=1', null);
  assert.match(out.body, /You are signed out/);
  const put = await send(h.port, { method: 'PUT', path: '/app/signin' });
  assert.equal(put.status, 405);
  assert.equal(put.headers.allow, 'GET, HEAD');
});

test('a Sovra member signs in through the one GitHub callback: a __Host- session cookie (HttpOnly, Secure, SameSite=Lax, Path=/), 302 to /app, the sign-in cookie cleared, audit web/ok/work; a session on /app/signin goes to /app', async () => {
  const s = await webSignIn(h, 'gh-work');
  assert.equal(s.callback.status, 302);
  assert.equal(s.callback.headers.location, '/app');
  assert.equal(s.callback.headers['cache-control'], 'no-store');
  const set = s.callback.headers['set-cookie'] as string[];
  assert.equal(sessionSet(s.callback).length, 1);
  assert.match(sessionSet(s.callback)[0]!, /^__Host-zeusi_session=[A-Za-z0-9_-]{43}; Path=\/; Max-Age=28800; HttpOnly; Secure; SameSite=Lax$/);
  assert.ok(set.includes('__Host-zeusi_signin=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax'), 'the sign-in binding cookie is cleared');
  const a = webAudits(h).at(-1)!;
  assert.deepEqual([a['login'], a['github_id'], a['tenant_id'], a['outcome']], ['work-bot', 102, 'work', 'ok']);
  const again = await appGet(h, '/app/signin', s.cookie);
  assert.equal(again.status, 302);
  assert.equal(again.headers.location, '/app');
  // The binding cookie of the start step: __Host-, short-lived, never readable by script.
  const start = await send(h.port, { path: '/app/signin/github', headers: { 'fly-client-ip': '198.51.100.21' } });
  assert.match(String((start.headers['set-cookie'] as string[])[0]), /^__Host-zeusi_signin=[A-Za-z0-9_-]+; Path=\/; Max-Age=600; HttpOnly; Secure; SameSite=Lax$/);
});

test('GET /app with a session: the empty shell (no note data), shell CSP, DENY, nosniff, no-referrer, no-store; HEAD has no body; POST is 405', async () => {
  const { cookie } = await webSignIn(h, 'gh-work');
  const r = await appGet(h, '/app', cookie);
  assert.equal(r.status, 200);
  assert.equal(r.headers['content-security-policy'], SHELL_CSP);
  assert.equal(SHELL_CSP, "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'", 'this origin only; no inline script or style');
  assert.equal(r.headers['x-frame-options'], 'DENY');
  assert.equal(r.headers['x-content-type-options'], 'nosniff');
  assert.equal(r.headers['referrer-policy'], 'no-referrer');
  assert.equal(r.headers['cache-control'], 'no-store');
  assert.ok(!r.body.includes(WORK_MARKER), 'no note data in the shell');
  assert.ok(r.body.includes(`<script type="module" src="/app/assets/${TEST_ASSETS.version}/app.js"></script>`));
  assert.match(r.body, /<input type="hidden" name="csrf" value="[A-Za-z0-9_-]{43}">/);
  assert.match(r.body, /<span class="who">@work-bot<\/span>/);
  assert.match(r.body, /data-workspace="work"/);
  assert.match(r.body, /<span class="ws-label">Sovra workspace<\/span>/);
  assert.deepEqual(overclaims(r.body).map(String), []);
  const head = await send(h.port, { method: 'HEAD', path: '/app', headers: { cookie } });
  assert.equal(head.status, 200);
  assert.equal(head.body, '');
  const post = await send(h.port, { method: 'POST', path: '/app', headers: { cookie } });
  assert.equal(post.status, 405);
});

test('assets: session only; exactly the bundle names under its version, private immutable cache, nosniff; any other version, name or depth is a bare 404', async () => {
  const { cookie } = await webSignIn(h, 'gh-work');
  for (const [name, f] of TEST_ASSETS.files) {
    const r = await appGet(h, `/app/assets/${TEST_ASSETS.version}/${name}`, cookie);
    assert.equal(r.status, 200, name);
    assert.equal(r.body, f.body.toString('utf8'));
    assert.equal(r.headers['content-type'], f.type);
    assert.equal(r.headers['cache-control'], 'private, max-age=31536000, immutable');
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
  }
  for (const p of [
    `/app/assets/0000000000000000/app.js`, `/app/assets/${TEST_ASSETS.version}/APP.js`, `/app/assets/${TEST_ASSETS.version}/nope.js`,
    `/app/assets/${TEST_ASSETS.version}/app.js/x`, `/app/assets/${TEST_ASSETS.version}/../../mcp`, `/app/assets/${TEST_ASSETS.version}`, '/app/assets/',
  ]) {
    const r = await appGet(h, p, cookie);
    assert.equal(r.status, 404, p);
    assert.equal(r.body, '', p);
  }
  const post = await send(h.port, { method: 'POST', path: `/app/assets/${TEST_ASSETS.version}/app.js`, headers: { cookie } });
  assert.equal(post.status, 405);
});

test('KTD1: the session cookie opens nothing at /mcp (the same 401 as no credentials); an MCP bearer (OAuth or static) opens nothing under /app (bare 401 / 302)', async () => {
  const { cookie } = await webSignIn(h, 'gh-work');
  const anon = await mcpPost(h.port, null, INIT);
  const withCookie = await mcpPost(h.port, null, INIT, { cookie });
  assert.equal(anon.status, 401);
  assert.equal(withCookie.status, 401);
  assert.equal(withCookie.body, anon.body);
  assert.equal(withCookie.headers['www-authenticate'], anon.headers['www-authenticate']);
  const oauth = await signIn(h, 'gh-work', undefined, 'work');
  for (const [label, bearerValue] of [['oauth', oauth.access], ['static', staticRead]] as const) {
    assert.equal((await mcpPost(h.port, bearerValue, INIT)).status, 200, `${label} works at /mcp`);
    for (const p of APIS) {
      const r = await appGet(h, p, null, { authorization: `Bearer ${bearerValue}` });
      assert.equal(r.status, 401, `${label} ${p}`);
      assert.equal(r.body, '');
    }
    assert.equal((await appGet(h, '/app', null, { authorization: `Bearer ${bearerValue}` })).status, 302, label);
    // Put in the session cookie's place, a bearer value is not a session either.
    assert.equal((await appGet(h, '/app/api/graph', `${SESSION_COOKIE}=${bearerValue}`)).status, 401, label);
  }
  // And the session's own id sent as a bearer is not a session: /app reads the cookie only.
  const sid = cookie.slice(`${SESSION_COOKIE}=`.length);
  assert.equal((await appGet(h, '/app/api/graph', cookie)).status, 200, 'the cookie works');
  for (const p of APIS) assert.equal((await appGet(h, p, null, { authorization: `Bearer ${sid}` })).status, 401, p);
  assert.equal((await appGet(h, '/app', null, { authorization: `Bearer ${sid}` })).status, 302);
});

test('a session ends after 1 h idle, and after 8 h whatever the activity; an ended session is a bare 401 (API) or 302 (shell)', async () => {
  const idle = await webSignIn(h, 'gh-work');
  clock += SESSION_IDLE_MS - 1000;
  assert.equal((await appGet(h, '/app', idle.cookie)).status, 200, 'alive, and its idle clock restarts');
  clock += SESSION_IDLE_MS - 1000;
  assert.equal((await appGet(h, '/app', idle.cookie)).status, 200, 'activity keeps it alive');
  clock += SESSION_IDLE_MS;
  assert.equal((await appGet(h, '/app/api/graph', idle.cookie)).status, 401, 'idle');
  assert.equal((await appGet(h, '/app', idle.cookie)).status, 302, 'idle: gone for good');

  const busy = await webSignIn(h, 'gh-work');
  const start = clock;
  while (clock + SESSION_IDLE_MS / 2 < start + SESSION_ABSOLUTE_MS) {
    clock += SESSION_IDLE_MS / 2;
    assert.equal((await appGet(h, '/app', busy.cookie)).status, 200);
  }
  clock = start + SESSION_ABSOLUTE_MS;
  assert.equal((await appGet(h, '/app', busy.cookie)).status, 302, 'absolute limit');
  assert.equal((await appGet(h, '/app/api/health', busy.cookie)).status, 401);
});

test('KTD1: the workspace is the sign-in\'s, never a request value: no parameter, header or cookie moves a stranger, a personal user or a member to another workspace', async () => {
  const sneak = { 'x-zeusi-workspace': 'work', 'x-zeusi-tenant': 'work' };
  // A stranger with no workspace yet: `no_workspace`, nothing read, whatever it asks for.
  const none = await webSignIn(h, 'gh-stranger');
  assert.equal(none.callback.status, 302);
  const a0 = webAudits(h).at(-1)!;
  assert.deepEqual([a0['login'], a0['tenant_id'], a0['outcome']], ['stranger', null, 'no_workspace']);
  for (const p of ['/app/api/graph', '/app/api/graph?workspace=work', '/app/api/graph?tenant=work', `/app/api/search?q=${WORK_MARKER}&workspace=work`, '/app/api/health?scope=work']) {
    const r = await appGet(h, p, `${none.cookie}; zeusi_workspace=work`, sneak);
    assert.equal(r.status, 200, p);
    assert.deepEqual(json(r), { state: 'no_workspace' }, p);
  }
  // Its own workspace appears (an MCP sign-in creates it); the dashboard binds it at the NEXT sign-in only.
  await signIn(h, 'gh-stranger');
  const own = (await h.dir!.lookup('github:105'))!.tenantId;
  await plantInWorkspace(db, own, OWN_MARKER);
  assert.deepEqual(json(await appGet(h, '/app/api/graph', none.cookie)), { state: 'no_workspace' }, 'bound at sign-in');
  const mine = await webSignIn(h, 'gh-stranger');
  const a1 = webAudits(h).at(-1)!;
  assert.deepEqual([a1['tenant_id'], a1['outcome']], [own, 'ok']);
  const shell = await appGet(h, '/app', mine.cookie);
  assert.match(shell.body, /data-workspace="personal"/);
  assert.ok(!shell.body.includes(own), 'the shell never names the workspace id');
  for (const p of [`/app/api/search?q=${WORK_MARKER}`, `/app/api/search?q=${WORK_MARKER}&workspace=work`, `/app/api/search?q=${WORK_MARKER}&tenant=work`]) {
    const r = await appGet(h, p, `${mine.cookie}; zeusi_workspace=work`, sneak);
    assert.equal(r.status, 200, p);
    assert.ok(!r.body.includes(WORK_MARKER), p);
    assert.deepEqual(json(r)['hits'], [], `${p}: no Sovra hit`);
  }
  const ownHit = json(await appGet(h, `/app/api/search?q=${OWN_MARKER}`, mine.cookie));
  assert.equal((ownHit['hits'] as unknown[]).length, 1, 'its own note');
  // A member asking for the stranger's workspace by id reads Sovra.
  const member = await webSignIn(h, 'gh-work');
  for (const p of [`/app/api/search?q=${OWN_MARKER}&tenant=${own}`, `/app/api/search?q=${OWN_MARKER}&workspace=${own}`]) {
    const r = await appGet(h, p, `${member.cookie}; zeusi_workspace=${own}`, { 'x-zeusi-workspace': own });
    assert.equal(r.status, 200, p);
    assert.deepEqual(json(r)['hits'], [], p);
  }
  const sov = json(await appGet(h, `/app/api/search?q=${WORK_MARKER}&tenant=${own}`, member.cookie));
  assert.ok((sov['hits'] as unknown[]).length >= 1, 'the member reads Sovra');
});

test('a disabled workspace refuses the sign-in (403 notice, no session, audit web/disabled); a session whose workspace is disabled later reads nothing (503 unavailable)', async () => {
  await signIn(h, 'gh-n1');
  const t = (await h.dir!.lookup('github:5001'))!.tenantId;
  const before = await webSignIn(h, 'gh-n1');
  assert.equal(before.callback.status, 302);
  assert.equal((await appGet(h, '/app/api/graph', before.cookie)).status, 200, 'read once: its index is cached');
  await asOwner(db, () => db.query(`UPDATE zeusi_tenants.tenants SET status = 'disabled' WHERE tenant_id = $1`, [t]));
  try {
    const s = await webSignIn(h, 'gh-n1');
    assert.equal(s.callback.status, 403);
    assert.equal(s.cookie, '');
    assert.deepEqual(sessionSet(s.callback), []);
    assert.match(s.callback.body, /Access denied/);
    assert.ok(!s.callback.body.includes(t));
    const a = webAudits(h).at(-1)!;
    assert.deepEqual([a['login'], a['outcome'], a['tenant_id']], ['newbie-1', 'disabled', null]);
    const r = await appGet(h, '/app/api/graph', before.cookie);
    assert.equal(r.status, 503);
    assert.deepEqual(json(r), { state: 'unavailable' });
  } finally {
    await asOwner(db, () => db.query(`UPDATE zeusi_tenants.tenants SET status = 'active' WHERE tenant_id = $1`, [t]));
  }
});

test('webWorkspaceFor: a member reads work without a catalog lookup; otherwise the catalog by GitHub id: none, personal, disabled (or a bad id), unavailable on a throw; never provisions', async () => {
  let lookups = 0;
  const cat = (v: { tenantId: string; status: 'active' | 'disabled' } | null | 'throw') => ({
    lookup: async (subject: string) => {
      lookups++;
      assert.equal(subject, 'github:7');
      if (v === 'throw') throw new Error('ECONNREFUSED');
      return v;
    },
  });
  const zt = `zt_${'a'.repeat(26)}`;
  assert.deepEqual(await webWorkspaceFor({ id: 7 }, true, cat('throw')), { kind: 'work' });
  assert.equal(lookups, 0);
  assert.deepEqual(await webWorkspaceFor({ id: 7 }, false, undefined), { kind: 'none' });
  assert.deepEqual(await webWorkspaceFor({ id: 7 }, false, cat(null)), { kind: 'none' });
  assert.deepEqual(await webWorkspaceFor({ id: 7 }, false, cat({ tenantId: zt, status: 'active' })), { kind: 'personal', tenant: zt });
  assert.equal(await webWorkspaceFor({ id: 7 }, false, cat({ tenantId: zt, status: 'disabled' })), 'disabled');
  assert.equal(await webWorkspaceFor({ id: 7 }, false, cat({ tenantId: 'work', status: 'active' })), 'disabled');
  assert.equal(await webWorkspaceFor({ id: 7 }, false, cat('throw')), 'unavailable');
});

test('the web sign-in state is single use and bound to its own cookie: a replay, a missing or foreign cookie, or an MCP sign-in state never mints a session', async () => {
  const s = await webSignIn(h, 'gh-work');
  assert.equal(sessionSet(s.callback).length, 1);
  const replay = await send(h.port, { path: `/oauth/github/callback?code=gh-work&state=${s.state}`, headers: { cookie: s.bind } });
  assert.equal(replay.status, 400);
  assert.deepEqual(sessionSet(replay), []);
  // A fresh web state without its cookie, or with another browser's web cookie.
  const start = await send(h.port, { path: '/app/signin/github' });
  const state = new URL(String(start.headers.location)).searchParams.get('state')!;
  const other = String(((await send(h.port, { path: '/app/signin/github' })).headers['set-cookie'] as string[])[0]).split(';')[0]!;
  for (const cookie of [null, other, `__Host-zeusi_oauth=${other.split('=')[1]}`]) {
    const r = await send(h.port, { path: `/oauth/github/callback?code=gh-work&state=${state}`, headers: cookie ? { cookie } : {} });
    assert.equal(r.status, 400, String(cookie));
    assert.deepEqual(sessionSet(r), []);
  }
  // An MCP sign-in (its own state and cookie) gets the consent page and its tokens, never a dashboard session.
  const n = h.sessions!.size();
  await signIn(h, 'gh-work', undefined, 'work');
  assert.equal(h.sessions!.size(), n, 'an MCP sign-in adds no dashboard session');
});

test('GitHub cancelled or failed: a static notice (400 / 502), the sign-in cookie cleared, no session; the anonymous audit lines stay on stderr only', async () => {
  for (const [q, status, outcome, text] of [['error=access_denied', 400, 'cancelled', 'Sign-in cancelled'], ['code=gh-unknown-code', 502, 'failed', 'Sign-in failed']] as const) {
    const start = await send(h.port, { path: '/app/signin/github' });
    const bind = String((start.headers['set-cookie'] as string[])[0]).split(';')[0]!;
    const state = new URL(String(start.headers.location)).searchParams.get('state')!;
    const r = await send(h.port, { path: `/oauth/github/callback?${q}&state=${state}`, headers: { cookie: bind } });
    assert.equal(r.status, status, q);
    assert.match(r.body, new RegExp(text));
    assert.equal(r.headers['content-security-policy'], PAGE_CSP);
    assert.deepEqual(sessionSet(r), []);
    assert.ok((r.headers['set-cookie'] as string[]).includes('__Host-zeusi_signin=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax'));
    const a = webAudits(h).at(-1)!;
    assert.deepEqual([a['login'], a['outcome']], [null, outcome]);
  }
  assert.ok(STDERR_ONLY_ANONYMOUS.includes('web'), 'no anonymous web line in the audit file');
});

test('API: GET only (405), same-origin only (Sec-Fetch-Site cross-site / same-site: 403, nothing read), one value per key, q 1-200 chars, a numeric id; JSON with no-store and a deny-all CSP', async () => {
  const { cookie } = await webSignIn(h, 'gh-work');
  const ok = await appGet(h, '/app/api/health', cookie, { 'sec-fetch-site': 'same-origin' });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers['content-type'], 'application/json; charset=utf-8');
  assert.equal(ok.headers['content-security-policy'], "default-src 'none'; frame-ancestors 'none'");
  assert.equal(ok.headers['cache-control'], 'no-store');
  assert.equal(ok.headers['x-content-type-options'], 'nosniff');
  assert.equal(ok.headers['x-frame-options'], 'DENY');
  for (const site of ['cross-site', 'same-site']) {
    const r = await appGet(h, '/app/api/graph', cookie, { 'sec-fetch-site': site });
    assert.equal(r.status, 403, site);
    assert.equal(r.body, '');
  }
  for (const method of ['POST', 'PUT', 'DELETE']) {
    const r = await send(h.port, { method, path: '/app/api/graph', headers: { cookie } });
    assert.equal(r.status, 405, method);
    assert.equal(r.headers.allow, 'GET');
  }
  for (const p of ['/app/api/search', '/app/api/search?q=', '/app/api/search?q=%20%20', `/app/api/search?q=${'x'.repeat(201)}`, '/app/api/search?q=a&q=b',
    '/app/api/note', '/app/api/note?id=0', '/app/api/note?id=01', '/app/api/note?id=-1', '/app/api/note?id=1e3', '/app/api/note?id=1&id=2', `/app/api/note?id=${'9'.repeat(16)}`]) {
    const r = await appGet(h, p, cookie);
    assert.equal(r.status, 400, p);
    assert.deepEqual(json(r), { error: 'bad_request' }, p);
  }
  assert.equal((await appGet(h, `/app/api/search?q=${'x'.repeat(200)}`, cookie)).status, 200, '200 chars is fine');
  assert.equal((await appGet(h, '/app/api/nope', cookie)).status, 404);
  assert.equal((await appGet(h, '/app/api/note?id=999999', cookie)).status, 404);
});

test('logout: POST only, same-origin form only, the session\'s own CSRF value exactly once; then the session is gone and the cookie cleared', async () => {
  const { cookie } = await webSignIn(h, 'gh-work');
  const shell = await appGet(h, '/app', cookie);
  const csrf = /name="csrf" value="([^"]+)"/.exec(shell.body)![1]!;
  const other = /name="csrf" value="([^"]+)"/.exec((await appGet(h, '/app', (await webSignIn(h, 'gh-work')).cookie)).body)![1]!;
  const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
  const post = (body: string, headers: Record<string, string> = {}) => send(h.port, { method: 'POST', path: '/app/logout', headers: { ...FORM, cookie, ...headers }, body });
  assert.equal((await send(h.port, { path: '/app/logout', headers: { cookie } })).status, 405);
  for (const [body, headers, why] of [
    [`csrf=${csrf}`, { 'sec-fetch-site': 'cross-site' }, 'cross-site'],
    [`csrf=${csrf}`, { 'content-type': 'application/json' }, 'not a form'],
    ['', {}, 'no csrf'],
    [`csrf=${other}`, {}, 'another session\'s csrf'],
    [`csrf=${csrf}&csrf=${csrf}`, {}, 'twice'],
    [`csrf=${csrf.slice(0, -1)}`, {}, 'truncated'],
  ] as const) {
    const r = await post(body, headers);
    assert.equal(r.status, 403, why);
    assert.equal((await appGet(h, '/app', cookie)).status, 200, `${why}: still signed in`);
  }
  const out = await post(`csrf=${csrf}`, { 'sec-fetch-site': 'same-origin' });
  assert.equal(out.status, 303);
  assert.equal(out.headers.location, '/app/signin?out=1');
  assert.deepEqual(out.headers['set-cookie'], ['__Host-zeusi_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax']);
  assert.equal((await appGet(h, '/app/api/graph', cookie)).status, 401);
  assert.equal((await appGet(h, '/app', cookie)).status, 302);
});

test('the request log of /app calls holds counts only: never the search text, a path, a title or a cookie', async () => {
  const { cookie } = await webSignIn(h, 'gh-work');
  const from = h.logs.length;
  const q = 'zebrasearchlogprobe';
  await appGet(h, `/app/api/search?q=${q}`, cookie);
  const g = await appGet(h, '/app/api/graph', cookie);
  const lines = h.logs.slice(from);
  assert.equal(lines.length, 2);
  for (const l of lines) {
    for (const bad of [q, 'search', 'graph', '/app', SESSION_COOKIE, cookie.split('=')[1]!, 'Sovra secret plan']) assert.ok(!l.includes(bad), bad);
  }
  const last = JSON.parse(lines[1]!) as Record<string, unknown>;
  assert.equal(last['hit_count'], (json(g)['nodes'] as unknown[]).length);
  assert.equal(last['tool'], null);
  assert.equal(last['status'], 200);
});

test('/mcp is byte-identical with and without the dashboard: initialize, tools/list, a tool call, no token, an unknown path, an icon, the glama claim; without it /app is the plain 404', async () => {
  const plain = await startTenantHosted(base());
  try {
    // Per-call values (a search's random query_id) are the only difference allowed.
    const strip = (r: Resp) => {
      const { date: _d, connection: _c, 'keep-alive': _k, ...headers } = r.headers;
      return { status: r.status, headers, body: r.body.replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '<uuid>') };
    };
    const calls: Array<[string, (port: number) => Promise<Resp>]> = [
      ['initialize', (p) => mcpPost(p, staticRead, INIT)],
      ['tools/list', (p) => mcpPost(p, staticRead, LIST)],
      ['tools/call', (p) => mcpPost(p, staticRead, callTool('zeusi_search', { query: WORK_MARKER }))],
      ['no token', (p) => mcpPost(p, null, INIT)],
      ['unknown path', (p) => send(p, { path: '/nope' })],
      ['icon', (p) => send(p, { path: '/favicon.svg' })],
      ['glama claim', (p) => send(p, { path: '/.well-known/glama.json' })],
      ['GET /mcp', (p) => send(p, { path: '/mcp', headers: { authorization: `Bearer ${staticRead}` } })],
    ];
    for (const [label, call] of calls) assert.deepEqual(strip(await call(h.port)), strip(await call(plain.port)), label);
    const none = await send(plain.port, { path: '/app' });
    assert.deepEqual(strip(none), strip(await send(plain.port, { path: '/nope' })));
  } finally {
    await plain.close();
  }
});

test('limits: every /app request per client IP, every API call per session; over a limit 429 + Retry-After, nothing read', async () => {
  const hh = await startTenantHosted({ ...base(), dashboard: { limits: { perIp: 6, perSession: 2 } } });
  try {
    const ip = '203.0.113.9';
    const s = await webSignIn(hh, 'gh-work', ip); // 1: /app/signin/github
    const at = (p: string, from = ip) => appGet(hh, p, s.cookie, { 'fly-client-ip': from });
    assert.equal((await at('/app/api/health')).status, 200); // 2
    assert.equal((await at('/app/api/health')).status, 200); // 3
    const r = await at('/app/api/health'); // 4: the session's third API call
    assert.equal(r.status, 429);
    assert.deepEqual(json(r), { error: 'rate_limited' });
    assert.ok(Number(r.headers['retry-after']) > 0);
    assert.equal((await at('/app')).status, 200); // 5: the shell is not an API call
    assert.equal((await at('/app/signin')).status, 302); // 6
    const page = await at('/app'); // 7: over the IP limit
    assert.equal(page.status, 429);
    assert.match(page.body, /Too many requests/);
    assert.ok(Number(page.headers['retry-after']) > 0);
    assert.equal((await at('/app', '203.0.113.10')).status, 200, 'another IP');
    assert.equal((await mcpPost(hh.port, staticRead, INIT, { 'fly-client-ip': ip })).status, 200, '/mcp has its own limits');
  } finally {
    await hh.close();
  }
});

test('limits fail closed: when the limiter throws, every /app path answers 429 + Retry-After and nothing else runs; /mcp is unaffected', async () => {
  const hh = await startTenantHosted({ ...base(), dashboard: { now: () => { throw new Error('clock unavailable'); } } });
  try {
    for (const p of ['/app', '/app/', '/app/signin', '/app/signin/github', '/app/api/graph', '/app/api/search?q=plan', '/app/assets/x/app.js']) {
      const r = await appGet(hh, p, null);
      assert.equal(r.status, 429, p);
      assert.equal(r.headers['retry-after'], '60', p);
      assert.equal(r.headers['set-cookie'], undefined, `${p}: no sign-in started`);
    }
    assert.equal((await send(hh.port, { method: 'POST', path: '/app/logout', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'csrf=x' })).status, 429);
    assert.equal((await mcpPost(hh.port, staticRead, INIT)).status, 200);
  } finally {
    await hh.close();
  }
});

test('no bundle: every /app path answers 503 (nothing read), /mcp is unaffected', async () => {
  const hh = await startTenantHosted({ ...base(), dashboard: { assets: null } });
  try {
    const page = await appGet(hh, '/app', null);
    assert.equal(page.status, 503);
    assert.match(page.body, /Not available right now/);
    const api = await appGet(hh, '/app/api/graph', null);
    assert.equal(api.status, 503);
    assert.deepEqual(json(api), { error: 'not_configured' });
    assert.equal((await mcpPost(hh.port, staticRead, INIT)).status, 200);
  } finally {
    await hh.close();
  }
});
