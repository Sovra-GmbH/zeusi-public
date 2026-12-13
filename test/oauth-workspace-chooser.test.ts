// Workspace chooser at consent for Sovra members (docs/plans/2026-11-22-oauth-workspace-chooser.md, U1-U3): the stored
// pick (src/mcp-oauth-store.ts workspace_choices), the chooser page (src/mcp-oauth-views.ts) and the flow (src/mcp-oauth.ts)
// end to end on the hosted handler (127.0.0.1, FAKE GitHub, PGlite with the real roles). A Sovra member picks, on the
// consent page, the Sovra team workspace or their own personal workspace: nothing is preselected the first time, the
// last pick after that. Non-members are unchanged. Member fixtures (KTD12) take the login from the server's own
// allowlist and a fresh synthetic GitHub id per scenario, so every scenario starts with no workspace and no stored pick;
// grants are found by client_id and audit lines by github_id, never by login. Every token and key below is a TEST value.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Db } from '../src/db.ts';
import { chooserPreselect, CLAUDE_CALLBACK, type TenantSignup } from '../src/mcp-oauth.ts';
import { ALLOWED_GITHUB_LOGINS } from '../src/mcp-oauth-github.ts';
import {
  GRANT_SCOPE_READ, GRANT_SCOPE_WORKSPACE_WRITE, MAX_WORKSPACE_CHOICES, OAuthStore, OAuthStoreError, REFRESH_TTL_MS, WORKSPACE_KINDS, type WorkspaceKind,
} from '../src/mcp-oauth-store.ts';
import { CONSENT_SCRIPT_HASH, consentPage, READ_ONLY_SCOPE, WRITE_SCOPE, type ConsentChooserView } from '../src/mcp-oauth-views.ts';
import { AUDIT_FIELDS } from '../src/signin-audit.ts';
import { TENANT_ID_RE } from '../src/tenant-ddl.ts';
import { openSessionDek, parseRecoveryCode } from '../src/workspace-keys.ts';
import {
  callTool, dcrClient, IDENTITIES, ISSUER, mcpPost, RESOURCE, send, serviceHome, startTenantHosted, toConsent, toolJson, type Resp, type TenantHarness,
} from './helpers/hosted-tenants.ts';
import { overclaims } from './helpers/overclaim.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { enrollFields, SoftAuthenticator } from './helpers/soft-webauthn.ts';
import { asOwner, plantWork, WORK_MARKER, WORK_NOTE_URI, tenantTestDb } from './helpers/tenant-fixture.ts';

const KEY = 'w'.repeat(48);
/** The PKCE verifier and client IP of test/helpers/hosted-tenants.ts toConsent. */
const VERIFIER = 'v'.repeat(50) + '-._~';
const IP = '198.51.100.10';
const DEK = Buffer.from('chooser-test-dek-pattern-0123456', 'utf8'); // 32 bytes
const LIMITS = { authorize: 1000, callback: 1000, consent: 1000, token: 1000, register: 1000, registerGlobal: 1000, revoke: 1000, signupPerIp: 1000, signupGlobal: 1000 };
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const NO_SCRIPT_CSP = (origin: string) => `default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${origin}; frame-ancestors 'none'; base-uri 'none'`;
const form = (o: Record<string, string>) => new URLSearchParams(o).toString();
const hidden = (html: string, name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)![1]!;
const loc = (r: Resp) => new URL(String(r.headers.location));

/** The chooser's radios in page order: value, required, checked. */
function radios(html: string): Array<{ value: string; required: boolean; checked: boolean }> {
  return [...html.matchAll(/<input type="radio" name="workspace" value="([^"]*)"([^>]*)>/g)]
    .map((m) => ({ value: m[1]!, required: /\srequired(?=\s|$)/.test(m[2]!), checked: /\schecked(?=\s|$)/.test(m[2]!) }));
}

/** Text of every prominent element (.big or <strong>), joined by '|' (as test/mcp-oauth.test.ts prominent()). */
function prominent(html: string): string {
  return [...html.matchAll(/<(code|strong)\b[^>]*class="big"[^>]*>([^<]*)<\/\1>|<strong>([^<]*)<\/strong>/g)].map((m) => m[2] ?? m[3]).join('|');
}

// ---------------------------------------------------------------------------
// U1: the stored pick (KTD7)

function storeDir(): string {
  const d = safeMkdtemp(join(tmpdir(), 'zeusi-chooser-store-'));
  chmodSync(d, 0o700);
  return d;
}
type StoreJson = { clients: unknown[]; grants: Array<Record<string, unknown>>; workspace_choices?: Array<Record<string, unknown>> };
const fileOf = (path: string) => JSON.parse(readFileSync(path, 'utf8')) as StoreJson;
const signatureOf = (path: string) => { const s = statSync(path); return [s.ino, s.size, s.mtimeMs].join(':'); };

test('store: a version-1 file without workspace_choices loads; no member has a stored pick', () => {
  const path = join(storeDir(), 'mcp-oauth.json');
  const s = new OAuthStore({ hashKey: KEY, path });
  const c = s.registerClient({ clientName: 'Claude', redirectUris: [CLAUDE_CALLBACK] });
  s.createGrant({ clientId: c.client_id, subject: 'github:11', login: 'member-one', tenant: 'work' });
  const f = fileOf(path);
  assert.deepEqual(Object.keys(f), ['version', 'clients', 'grants'], 'the shape every file had before the chooser');
  const reloaded = new OAuthStore({ hashKey: KEY, path });
  assert.equal(reloaded.list().grants.length, 1);
  assert.equal(reloaded.workspaceChoice('github:11'), null);
  assert.equal(s.workspaceChoice('github:11'), null);
});

test('store: remembering a pick writes kind and time only and leaves every client and grant row byte-identical', () => {
  const path = join(storeDir(), 'mcp-oauth.json');
  let now = Date.parse('2026-11-22T16:00:00Z');
  const s = new OAuthStore({ hashKey: KEY, path, now: () => now });
  const c = s.registerClient({ clientName: 'Claude', redirectUris: [CLAUDE_CALLBACK] });
  s.createGrant({ clientId: c.client_id, subject: 'github:21', login: 'member-two', tenant: 'work' });
  s.createGrant({ clientId: c.client_id, subject: 'github:22', login: 'member-three', tenant: `zt_${'p'.repeat(26)}`, workspaceWrite: true });
  const before0 = fileOf(path);
  now += 1000;
  s.rememberWorkspaceChoice('github:22', 'personal');
  const after0 = fileOf(path);
  assert.ok(JSON.stringify(after0.clients) === JSON.stringify(before0.clients), 'client rows unchanged');
  assert.ok(JSON.stringify(after0.grants) === JSON.stringify(before0.grants), 'grant rows unchanged');
  assert.deepEqual(Object.keys(after0), ['version', 'clients', 'grants', 'workspace_choices']);
  assert.deepEqual(after0.workspace_choices, [{ subject: 'github:22', kind: 'personal', updated_at: new Date(now).toISOString() }]);
  assert.doesNotMatch(JSON.stringify(after0.workspace_choices), /zt_/, 'a kind, never a workspace id');
  const reloaded = new OAuthStore({ hashKey: KEY, path });
  assert.equal(reloaded.workspaceChoice('github:22'), 'personal');
  assert.equal(reloaded.workspaceChoice('github:21'), null);
});

test('store: grant, rotation, revoke, client revoke and prune keep the stored picks', () => {
  const path = join(storeDir(), 'mcp-oauth.json');
  let now = Date.parse('2026-11-22T16:00:00Z');
  const s = new OAuthStore({ hashKey: KEY, path, now: () => now });
  const c = s.registerClient({ clientName: 'Claude', redirectUris: [CLAUDE_CALLBACK] });
  const g1 = s.createGrant({ clientId: c.client_id, subject: 'github:31', login: 'member-four', tenant: 'work' });
  s.rememberWorkspaceChoice('github:31', 'work');
  s.rememberWorkspaceChoice('github:32', 'personal');
  const kept = (step: string) => {
    const fresh = new OAuthStore({ hashKey: KEY, path });
    assert.deepEqual([fresh.workspaceChoice('github:31'), fresh.workspaceChoice('github:32')], ['work', 'personal'], step);
  };
  kept('stored');
  const g2 = s.createGrant({ clientId: c.client_id, subject: 'github:31', login: 'member-four', tenant: 'work' });
  kept('after a grant');
  assert.notEqual(s.rotate(g2.refreshToken, c.client_id), 'invalid');
  kept('after a rotation');
  assert.equal(s.revokeGrant(g1.grant.grant_id), true);
  kept('after a revoke');
  assert.equal(s.revokeClient(c.client_id), true);
  kept('after a client revoke');
  const c2 = s.registerClient({ clientName: null, redirectUris: [CLAUDE_CALLBACK] });
  s.createGrant({ clientId: c2.client_id, subject: 'github:33', login: 'member-five', tenant: 'work' });
  now += REFRESH_TTL_MS + 1;
  s.registerClient({ clientName: null, redirectUris: [CLAUDE_CALLBACK] });
  assert.equal(fileOf(path).grants.length, 0, 'the expired grant was pruned');
  kept('after an expired-grant prune');
});

test('store: a store that never stored a pick never writes the key', () => {
  const path = join(storeDir(), 'mcp-oauth.json');
  const s = new OAuthStore({ hashKey: KEY, path });
  const c = s.registerClient({ clientName: 'Claude', redirectUris: [CLAUDE_CALLBACK] });
  const g = s.createGrant({ clientId: c.client_id, subject: 'github:41', login: 'member-six', tenant: 'work' });
  assert.notEqual(s.rotate(g.refreshToken, c.client_id), 'invalid');
  assert.ok(!('workspace_choices' in fileOf(path)));
  assert.equal(s.workspaceChoice('github:41'), null);
  assert.ok(!('workspace_choices' in fileOf(path)), 'a read never writes');
});

test('store: a malformed pick fails closed and the file is not overwritten', () => {
  const path = join(storeDir(), 'mcp-oauth.json');
  const s = new OAuthStore({ hashKey: KEY, path });
  const c = s.registerClient({ clientName: 'Claude', redirectUris: [CLAUDE_CALLBACK] });
  s.createGrant({ clientId: c.client_id, subject: 'github:51', login: 'member-seven', tenant: 'work' });
  s.rememberWorkspaceChoice('github:51', 'work');
  const good = JSON.parse(readFileSync(path, 'utf8')) as Record<string, unknown>;
  const row = (o: Record<string, unknown> = {}) => ({ subject: 'github:51', kind: 'work', updated_at: '2026-11-22T16:00:00.000Z', ...o });
  const bad: Array<[string, unknown]> = [
    ['a workspace id as the kind', [row({ kind: `zt_${'q'.repeat(26)}` })]],
    ['an unknown kind', [row({ kind: 'team' })]],
    ['another case', [row({ kind: 'Work' })]],
    ['no subject', [{ kind: 'work', updated_at: '2026-11-22T16:00:00.000Z' }]],
    ['a bad subject', [row({ subject: 'github:x' })]],
    ['a duplicate subject', [row(), row({ kind: 'personal' })]],
    ['an extra key', [row({ tenant: 'work' })]],
    ['no time', [{ subject: 'github:51', kind: 'work' }]],
    ['too many rows', Array.from({ length: MAX_WORKSPACE_CHOICES + 1 }, (_, i) => row({ subject: `github:${1000 + i}` }))],
    ['not a list', { 'github:51': 'work' }],
  ];
  for (const [what, choices] of bad) {
    const text = JSON.stringify({ ...good, workspace_choices: choices });
    writeFileSync(path, text);
    chmodSync(path, 0o600);
    assert.throws(() => new OAuthStore({ hashKey: KEY, path }), OAuthStoreError, what);
    assert.throws(() => s.rememberWorkspaceChoice('github:51', 'personal'), OAuthStoreError, `${what}: the running store refuses too`);
    assert.equal(readFileSync(path, 'utf8'), text, `${what}: not overwritten`);
  }
});

test('store: an unchanged pick is not rewritten; a changed pick replaces the row', () => {
  const path = join(storeDir(), 'mcp-oauth.json');
  const s = new OAuthStore({ hashKey: KEY, path });
  s.rememberWorkspaceChoice('github:61', 'work');
  const s0 = signatureOf(path);
  s.rememberWorkspaceChoice('github:61', 'work');
  assert.equal(signatureOf(path), s0, 'the same pick again: no write');
  s.rememberWorkspaceChoice('github:61', 'personal');
  assert.notEqual(signatureOf(path), s0);
  assert.deepEqual(fileOf(path).workspace_choices!.map((r) => [r['subject'], r['kind']]), [['github:61', 'personal']]);
});

test('store: picks are bounded (the least recently picked is dropped first)', () => {
  const s = new OAuthStore({ hashKey: KEY });
  for (let i = 1; i <= MAX_WORKSPACE_CHOICES; i++) s.rememberWorkspaceChoice(`github:${i}`, 'work');
  s.rememberWorkspaceChoice('github:1', 'personal'); // a new pick moves the row to the end
  s.rememberWorkspaceChoice(`github:${MAX_WORKSPACE_CHOICES + 1}`, 'work');
  assert.equal(s.workspaceChoice('github:2'), null, 'the least recently picked row went');
  assert.equal(s.workspaceChoice('github:1'), 'personal');
  assert.equal(s.workspaceChoice('github:3'), 'work');
  assert.equal(s.workspaceChoice(`github:${MAX_WORKSPACE_CHOICES + 1}`), 'work');
});

test('store: an invalid subject or kind is refused; a non-subject reads as no pick', () => {
  const s = new OAuthStore({ hashKey: KEY });
  for (const subject of ['github:x', 'github:', 'gitlab:1', '', `github:${'1'.repeat(21)}`]) {
    assert.throws(() => s.rememberWorkspaceChoice(subject, 'work'), OAuthStoreError, subject);
    assert.equal(s.workspaceChoice(subject), null);
  }
  for (const kind of ['team', 'Work', `zt_${'r'.repeat(26)}`, '']) {
    assert.throws(() => s.rememberWorkspaceChoice('github:71', kind as WorkspaceKind), OAuthStoreError, kind);
  }
  assert.equal(s.workspaceChoice('github:71'), null);
  assert.deepEqual([...WORKSPACE_KINDS], ['work', 'personal']);
});

// ---------------------------------------------------------------------------
// U2: the chooser page (KTD9) and the preselect rule (KTD2)

const BASE = { clientLabel: { kind: 'dcr' as const, name: 'Claude' }, redirectHost: 'claude.ai', local: false, login: 'member-login', txn: 'T'.repeat(43), csrf: 'C'.repeat(43) };
const chooserView = (c: Partial<ConsentChooserView> = {}) => consentPage({ ...BASE, chooser: { preselect: null, personal: 'none', write: true, ...c } });

test('views (chooser): two required radios, work then personal; nothing checked when nothing is preselected; Deny skips validation; Approve does not', () => {
  const html = chooserView();
  assert.deepEqual(radios(html), [{ value: 'work', required: true, checked: false }, { value: 'personal', required: true, checked: false }]);
  assert.match(html, /<h1>Allow access to Zeusi\?<\/h1>/);
  assert.match(html, /<p><label><input type="radio" name="workspace" value="work" required> The Sovra team workspace<\/label><\/p>/);
  assert.match(html, /<p><label><input type="radio" name="workspace" value="personal" required> Your personal workspace/);
  assert.match(html, /<p class="label" id="zeusi-workspace-label">Choose the workspace this app may use<\/p>\n<div role="radiogroup" aria-labelledby="zeusi-workspace-label">/);
  assert.match(html, /<button type="submit" name="decision" value="deny" formnovalidate>Deny<\/button>/);
  assert.match(html, /<button class="primary" type="submit" name="decision" value="approve">Approve<\/button>/);
  assert.equal((html.match(/formnovalidate/g) ?? []).length, 1, 'only Deny skips the required pick');
  assert.equal((html.match(/<form\b/g) ?? []).length, 1, 'one form');
  assert.deepEqual([...html.matchAll(/<(?:input|button)\b[^>]*name="([a-z]+)"/g)].map((m) => m[1]), ['txn', 'csrf', 'workspace', 'workspace', 'decision', 'decision']);
});

test('views (chooser): the preselected kind is the only checked radio', () => {
  for (const k of WORKSPACE_KINDS) {
    const html = chooserView({ preselect: k, personal: 'active' });
    assert.deepEqual(radios(html).map((r) => [r.value, r.checked]), [['work', k === 'work'], ['personal', k === 'personal']], k);
    assert.ok(radios(html).every((r) => r.required), `${k}: still required`);
  }
});

test("views (chooser): 'new, empty' only when no personal workspace exists", () => {
  assert.match(chooserView({ personal: 'none' }), /> Your personal workspace \(new, empty: created when you approve\)<\/label>/);
  for (const p of ['active', 'unknown'] as const) {
    const html = chooserView({ personal: p });
    assert.match(html, /> Your personal workspace<\/label>/, p);
    assert.doesNotMatch(html, /new, empty/, p);
  }
});

test('views (chooser): the team option is read-only; the personal option lists write only when writes are on', () => {
  const parts = (html: string) => {
    const team = html.indexOf('value="work"');
    const personal = html.indexOf('value="personal"');
    return { team: html.slice(team, personal), personal: html.slice(personal, html.indexOf('<p class="note">Your personal workspace is separate')) };
  };
  const on = parts(chooserView({ write: true }));
  assert.ok(on.team.includes(READ_ONLY_SCOPE) && !on.team.includes(WRITE_SCOPE), 'team: read-only');
  assert.ok(on.personal.includes(WRITE_SCOPE) && !on.personal.includes(READ_ONLY_SCOPE), 'personal, writes on: read and write');
  const off = parts(chooserView({ write: false }));
  assert.ok(off.team.includes(READ_ONLY_SCOPE) && !off.team.includes(WRITE_SCOPE), 'team: read-only');
  assert.ok(off.personal.includes(READ_ONLY_SCOPE) && !off.personal.includes(WRITE_SCOPE), 'personal, writes off: read-only');
  // The lists are the existing consent lists (their bytes are pinned by the C4 pre-consent fixture).
  assert.match(READ_ONLY_SCOPE, /^<ul>\n<li>Read-only: search, standing rules and current decisions, with citations\.<\/li>\n/);
  assert.match(WRITE_SCOPE, /<li>Write: only into your own workspace\. Filling your memory is only after it shows you a preview and you say yes\. A nightly sync you set up adds, updates and removes the listed notes with no preview step\.<\/li>/);
  assert.match(chooserView(), /<p class="note">Your personal workspace is separate from every other Zeusi workspace: nothing in it is shared, and nothing from anyone else's workspace is visible in it\.<\/p>\n<\/div>/);
});

test('views (chooser): no prominent workspace label, no warning class, no script or external load, no workspace id, no over-claim; every value escaped', () => {
  for (const c of [{}, { preselect: 'work' as const }, { preselect: 'personal' as const, personal: 'active' as const }, { write: false }, { personal: 'unknown' as const }]) {
    const html = chooserView(c);
    assert.equal(prominent(html), 'claude.ai', 'only the verified redirect host is prominent');
    assert.doesNotMatch(html, /class="warn"/);
    assert.doesNotMatch(html, /<script|\ssrc=|href="http|zt_/);
    assert.deepEqual(overclaims(html), []);
  }
  const local = consentPage({ ...BASE, redirectHost: 'localhost:1234', local: true, chooser: { preselect: null, personal: 'none', write: true } });
  assert.match(local, /<p class="warn">This sends access to a program on this computer \(<code>localhost:1234<\/code>\)/, 'the local-program warning stays');
  const odd = consentPage({ ...BASE, login: 'a<b', txn: 't"x', csrf: 'c&d', chooser: { preselect: null, personal: 'none', write: true } });
  assert.ok(odd.includes('<code>a&lt;b</code>') && odd.includes('value="t&quot;x"') && odd.includes('value="c&amp;d"'));
  assert.ok(!odd.includes('a<b') && !odd.includes('t"x'));
});

test('chooser preselect rule: only a stored work, or a stored personal with an active workspace, is preselected', () => {
  const table: Array<[WorkspaceKind | null, 'active' | 'none' | 'unknown', WorkspaceKind | null]> = [
    [null, 'active', null], [null, 'none', null], [null, 'unknown', null],
    ['work', 'active', 'work'], ['work', 'none', 'work'], ['work', 'unknown', 'work'],
    ['personal', 'active', 'personal'], ['personal', 'none', null], ['personal', 'unknown', null],
  ];
  for (const [last, personal, want] of table) assert.equal(chooserPreselect(last, personal), want, `${String(last)} / ${personal}`);
});

// ---------------------------------------------------------------------------
// U3: the flow on the hosted handler

let db: Db;
let hA: TenantHarness; // personal workspaces on; workspace writes on for consent (no writer service)
let hR: TenantHarness; // personal workspaces on; workspace writes off
let hN: TenantHarness; // this server creates no personal workspaces
let hC: TenantHarness; // a directory whose sign-up cap is reached
let hK: TenantHarness; // ZEUSI_WORKSPACE_ENCRYPTION=on (born encrypted: a passkey is required), the writer on

before(async () => {
  assert.equal(DEK.length, 32);
  db = await tenantTestDb({ writer: true });
  await plantWork(db);
  const home = serviceHome();
  const capped: TenantSignup = { lookup: async () => null, provision: async () => ({ kind: 'cap_reached' }) };
  hA = await startTenantHosted({ db, home, limits: LIMITS, writer: 'grant-only' });
  hR = await startTenantHosted({ db, home, limits: LIMITS });
  hN = await startTenantHosted({ db, home, limits: LIMITS, tenants: 'off' });
  hC = await startTenantHosted({ db, home, limits: LIMITS, tenants: capped });
  hK = await startTenantHosted({ db, home, limits: LIMITS, writer: 'on', flagOn: { newDek: () => Buffer.from(DEK) }, routerCacheMs: 0 });
});
after(async () => {
  for (const h of [hA, hR, hN, hC, hK]) await h?.close();
  await db?.close();
});

let nextId = 8800;
/** KTD12: a fresh Sovra member: the login from the server's own allowlist, a new synthetic GitHub id (no workspace, no pick). */
function member(): { code: string; id: number; subject: string } {
  const id = ++nextId;
  const code = `gh-member-${id}`;
  IDENTITIES[code] = { id, login: ALLOWED_GITHUB_LOGINS[0]!, verifiedEmails: [] };
  return { code, id, subject: `github:${id}` };
}

interface Step { clientId: string; page: Resp; cookie: string }

/** /authorize -> fake GitHub -> the callback's page (200 asserted), with its own new DCR client. */
async function callback(h: TenantHarness, ghCode: string): Promise<Step> {
  const clientId = await dcrClient(h);
  const { consent, cookie } = await toConsent(h, clientId, ghCode);
  assert.equal(consent.status, 200, `${ghCode}: callback`);
  return { clientId, page: consent, cookie };
}

function post(h: TenantHarness, cookie: string, fields: Record<string, string>): Promise<Resp> {
  return send(h.port, { method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie, 'fly-client-ip': IP }, body: form(fields) });
}

/** POST a page's form with `workspace` (null: no pick) and `decision`. */
function pick(h: TenantHarness, s: { page: Resp; cookie: string }, workspace: string | null, decision = 'approve'): Promise<Resp> {
  return post(h, s.cookie, { txn: hidden(s.page.body, 'txn'), csrf: hidden(s.page.body, 'csrf'), decision, ...(workspace === null ? {} : { workspace }) });
}

/** The one-time code of a 302 to the claude.ai callback. */
function codeOf(r: Resp): string {
  assert.equal(r.status, 302);
  const u = loc(r);
  assert.equal(u.origin + u.pathname, CLAUDE_CALLBACK);
  const code = u.searchParams.get('code');
  assert.ok(code, 'a code');
  return code;
}

async function exchange(h: TenantHarness, clientId: string, code: string): Promise<{ access: string; scope: string }> {
  const t = await send(h.port, {
    method: 'POST', path: '/token', headers: FORM,
    body: form({ grant_type: 'authorization_code', code, redirect_uri: CLAUDE_CALLBACK, client_id: clientId, code_verifier: VERIFIER, resource: RESOURCE }),
  });
  assert.equal(t.status, 200);
  const j = JSON.parse(t.body) as { access_token: string; scope: string };
  return { access: j.access_token, scope: j.scope };
}

/** A member's whole sign-in with one pick and no passkey step: chooser -> pick -> code -> tokens. */
async function signInPicking(h: TenantHarness, ghCode: string, workspace: WorkspaceKind): Promise<{ clientId: string; access: string; scope: string }> {
  const s = await callback(h, ghCode);
  assert.equal(radios(s.page.body).length, 2, 'the chooser');
  const t = await exchange(h, s.clientId, codeOf(await pick(h, s, workspace)));
  return { clientId: s.clientId, ...t };
}

const grantsOf = (h: TenantHarness, clientId: string) => h.store.list().grants.filter((g) => g.client_id === clientId);
/** The grant rows as the store file holds them (scope included), for one client. */
const rawGrants = (h: TenantHarness, clientId: string) => (JSON.parse(readFileSync((h.store as unknown as { o: { path: string } }).o.path, 'utf8')) as {
  grants: Array<{ client_id: string; tenant?: string; scope: string; revoked_at: string | null }>;
}).grants.filter((g) => g.client_id === clientId).map((g) => [g.tenant, g.scope, g.revoked_at]);
const auditOf = (h: TenantHarness, githubId: number) => h.audits.map((l) => JSON.parse(l) as Record<string, unknown>).filter((l) => l['github_id'] === githubId);
const trail = (h: TenantHarness, githubId: number) => auditOf(h, githubId).map((l) => [l['action'], l['outcome'], l['tenant_id']]);
const checked = (html: string) => radios(html).filter((r) => r.checked).map((r) => r.value);

async function searchUris(h: TenantHarness, access: string, query: string): Promise<string[]> {
  const r = toolJson(await mcpPost(h.port, access, callTool('zeusi_search', { query })));
  assert.equal(r.isError, false, r.text);
  return ((r.json?.['hits'] ?? []) as Array<{ source_uri: string }>).map((x) => x.source_uri);
}

test('chooser (first sign-in): a Sovra member sees both workspaces with nothing preselected; nothing is provisioned, stored or audited at the callback; the page has no script and form-action keeps the redirect origin', async () => {
  const m = member();
  const s = await callback(hA, m.code);
  assert.deepEqual(radios(s.page.body), [{ value: 'work', required: true, checked: false }, { value: 'personal', required: true, checked: false }]);
  assert.match(s.page.body, /<h1>Allow access to Zeusi\?<\/h1>/);
  assert.match(s.page.body, /> Your personal workspace \(new, empty: created when you approve\)<\/label>/, 'none yet: approving it would create it');
  assert.doesNotMatch(s.page.body, /<script|zeusi-keys|zt_/);
  assert.equal(s.page.headers['content-security-policy'], NO_SCRIPT_CSP('https://claude.ai'));
  assert.equal(s.page.headers['set-cookie'], undefined, 'the browser binding stays for the pick');
  assert.deepEqual(auditOf(hA, m.id), [], 'no audit line at the callback');
  assert.equal(await hA.dir!.lookup(m.subject), null, 'nothing provisioned');
  assert.equal(hA.store.workspaceChoice(m.subject), null, 'nothing stored');
  assert.deepEqual(grantsOf(hA, s.clientId), []);
});

test('chooser (first sign-in): approve without a pick, or with an unknown, differently-cased or other-workspace value, is refused with no code and nothing stored', async () => {
  const other = await hA.dir!.provision(member().subject);
  assert.equal(other.kind, 'created');
  const otherWorkspace = other.kind === 'created' ? other.tenantId : '';
  const m = member();
  const grants0 = hA.store.list().grants.length;
  for (const v of [null, '', 'team', 'Work', 'PERSONAL', ' work', 'personal ', otherWorkspace, `zt_${'s'.repeat(26)}`]) {
    const s = await callback(hA, m.code);
    const r = await pick(hA, s, v);
    assert.equal(r.status, 400, JSON.stringify(v));
    assert.equal(r.headers.location, undefined);
    assert.match(r.body, /No workspace was chosen\. Nothing was shared\./);
    assert.match(String(r.headers['set-cookie']), /Max-Age=0/, 'the sign-in is over');
    assert.equal((await pick(hA, s, 'work')).status, 400, 'and used up');
  }
  assert.equal(hA.store.list().grants.length, grants0);
  assert.equal(hA.store.workspaceChoice(m.subject), null);
  assert.equal(await hA.dir!.lookup(m.subject), null, 'nothing provisioned');
  assert.deepEqual(auditOf(hA, m.id), []);
});

test('chooser (first sign-in): the personal pick creates the workspace through the sign-up path, binds the new grant to it with zeusi.workspace_write, audits signup/created and is preselected next time', async () => {
  const m = member();
  const s = await signInPicking(hA, m.code, 'personal');
  const mine = await hA.dir!.lookup(m.subject);
  assert.ok(mine && TENANT_ID_RE.test(mine.tenantId), 'a personal workspace now exists');
  assert.equal(mine.status, 'active');
  assert.deepEqual(grantsOf(hA, s.clientId).map((g) => g.tenant), [mine.tenantId], 'the grant reads the new workspace (its tenant field)');
  assert.deepEqual(rawGrants(hA, s.clientId), [[mine.tenantId, GRANT_SCOPE_WORKSPACE_WRITE, null]]);
  assert.equal(s.scope, 'zeusi.read zeusi.workspace_write');
  assert.equal(hA.store.workspaceChoice(m.subject), 'personal');
  assert.deepEqual(trail(hA, m.id), [['signup', 'created', mine.tenantId]]);
  const next = await callback(hA, m.code);
  assert.deepEqual(radios(next.page.body).map((r) => [r.value, r.checked]), [['work', false], ['personal', true]]);
  assert.doesNotMatch(next.page.body, /new, empty/, 'an existing workspace is never called new');
  assert.deepEqual(await searchUris(hA, s.access, WORK_MARKER), [], 'nothing of the Sovra workspace is in it (no copy)');
});

test('chooser (first sign-in): the team pick provisions nothing, binds a read-only grant to work, audits signin/ok work at consent and is preselected next time', async () => {
  const m = member();
  const s = await callback(hA, m.code);
  const r = await pick(hA, s, 'work');
  assert.equal(loc(r).searchParams.get('state'), 'st-123');
  assert.equal(loc(r).searchParams.get('iss'), ISSUER);
  const t = await exchange(hA, s.clientId, codeOf(r));
  assert.equal(t.scope, 'zeusi.read');
  assert.deepEqual(rawGrants(hA, s.clientId), [['work', GRANT_SCOPE_READ, null]]);
  assert.equal(await hA.dir!.lookup(m.subject), null, 'nothing provisioned');
  assert.equal(hA.store.workspaceChoice(m.subject), 'work');
  assert.deepEqual(trail(hA, m.id), [['signin', 'ok', 'work']]);
  assert.ok((await searchUris(hA, t.access, WORK_MARKER)).includes(`${WORK_NOTE_URI}#c0`), 'the grant reads the Sovra workspace');
  const next = await callback(hA, m.code);
  assert.deepEqual(radios(next.page.body).map((x) => [x.value, x.checked]), [['work', true], ['personal', false]]);
  assert.match(next.page.body, /new, empty: created when you approve/, 'still no personal workspace');
});

test('chooser (returning member): the stored pick is the checked radio and is what posts; switching to the other workspace binds that tenant with its own scope; the earlier grant keeps its tenant and scope (no remap)', async () => {
  const m = member();
  // A first approve stores the pick (at code issuance); its code is never redeemed, so it makes no grant.
  const first = await callback(hA, m.code);
  codeOf(await pick(hA, first, 'personal'));
  const tenant = (await hA.dir!.lookup(m.subject))!.tenantId;
  const s1 = await callback(hA, m.code);
  assert.deepEqual(checked(s1.page.body), ['personal'], 'the stored pick is the one checked radio');
  assert.doesNotMatch(s1.page.body, /new, empty/);
  const t1 = await exchange(hA, s1.clientId, codeOf(await pick(hA, s1, checked(s1.page.body)[0]!)));
  assert.equal(t1.scope, 'zeusi.read zeusi.workspace_write');
  assert.deepEqual(rawGrants(hA, s1.clientId), [[tenant, GRANT_SCOPE_WORKSPACE_WRITE, null]]);
  const s2 = await callback(hA, m.code);
  assert.deepEqual(checked(s2.page.body), ['personal']);
  const t2 = await exchange(hA, s2.clientId, codeOf(await pick(hA, s2, 'work')));
  assert.equal(t2.scope, 'zeusi.read');
  assert.deepEqual(rawGrants(hA, s2.clientId), [['work', GRANT_SCOPE_READ, null]]);
  assert.deepEqual(rawGrants(hA, s1.clientId), [[tenant, GRANT_SCOPE_WORKSPACE_WRITE, null]], 'the earlier grant keeps its workspace and scope');
  assert.ok(hA.store.grantForAccess(t1.access), 'and still authenticates');
  assert.deepEqual([first, s1, s2].map((x) => grantsOf(hA, x.clientId).length), [0, 1, 1], 'two grants, one per redeemed code');
  assert.equal(hA.store.workspaceChoice(m.subject), 'work', 'the last approve wins');
  assert.deepEqual(checked((await callback(hA, m.code)).page.body), ['work']);
});

test('chooser (writes off): the personal pick gets a zeusi.read grant and the page lists no Write line', async () => {
  const m = member();
  const s = await callback(hR, m.code);
  assert.doesNotMatch(s.page.body, /<li>Write:/);
  assert.equal(s.page.body.split(READ_ONLY_SCOPE).length - 1, 2, 'both options read-only');
  const t = await exchange(hR, s.clientId, codeOf(await pick(hR, s, 'personal')));
  assert.equal(t.scope, 'zeusi.read');
  const tenant = (await hR.dir!.lookup(m.subject))!.tenantId;
  assert.deepEqual(rawGrants(hR, s.clientId), [[tenant, GRANT_SCOPE_READ, null]]);
  assert.equal(hR.store.workspaceChoice(m.subject), 'personal');
});

test('chooser (state): a CSRF mismatch, a missing cookie, a replayed chooser txn and a repeated workspace key are refused; deny without a pick redirects access_denied and stores nothing', async () => {
  const m = member();
  const s = await callback(hA, m.code);
  const txn = hidden(s.page.body, 'txn');
  const csrf = hidden(s.page.body, 'csrf');
  const otherCsrf = hidden((await callback(hA, m.code)).page.body, 'csrf');
  for (const wrong of ['wrong', otherCsrf, '']) {
    const r = await post(hA, s.cookie, { txn, csrf: wrong, decision: 'approve', workspace: 'work' });
    assert.equal(r.status, 400, 'CSRF mismatch');
    assert.equal(r.headers.location, undefined);
  }
  const noCookie = await send(hA.port, { method: 'POST', path: '/oauth/consent', headers: FORM, body: form({ txn, csrf, decision: 'approve', workspace: 'work' }) });
  assert.equal(noCookie.status, 400);
  const twice = await send(hA.port, {
    method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie: s.cookie }, body: `${form({ txn, csrf, decision: 'approve', workspace: 'work' })}&workspace=personal`,
  });
  assert.equal(twice.status, 400);
  assert.equal((JSON.parse(twice.body) as { error_description: string }).error_description, 'repeated parameter');
  assert.equal(hA.store.workspaceChoice(m.subject), null);
  // None of the refusals above used the sign-in up: the same txn still works, once, with one value.
  codeOf(await post(hA, s.cookie, { txn, csrf, decision: 'approve', workspace: 'work' }));
  const replay = await post(hA, s.cookie, { txn, csrf, decision: 'approve', workspace: 'work' });
  assert.equal(replay.status, 400, 'a chooser txn is single use');
  assert.equal(replay.headers.location, undefined);
  // Deny needs no pick (formnovalidate) and stores nothing; with a pick it is still a deny.
  const d = member();
  for (const v of [null, 'personal']) {
    const deny = await pick(hA, await callback(hA, d.code), v, 'deny');
    assert.equal(deny.status, 302);
    assert.equal(loc(deny).searchParams.get('error'), 'access_denied');
    assert.equal(loc(deny).searchParams.get('code'), null);
  }
  assert.equal(hA.store.workspaceChoice(d.subject), null);
  assert.equal(await hA.dir!.lookup(d.subject), null);
  assert.deepEqual(auditOf(hA, d.id), []);
});

test('chooser (non-member): no chooser and the same page, tenant and scope as before; a posted workspace=work is refused (400, no code); no workspace_choices key is written', async () => {
  // A server of its own: its store file has seen no member's pick, so "no key" is meaningful.
  const hX = await startTenantHosted({ db, home: serviceHome(), limits: LIMITS, writer: 'grant-only' });
  try {
    const s = await callback(hX, 'gh-n11');
    assert.deepEqual(radios(s.page.body), [], 'no chooser');
    const page = consentPage({
      clientLabel: { kind: 'dcr', name: 'Claude' }, redirectHost: 'claude.ai', local: false, login: IDENTITIES['gh-n11']!.login,
      txn: hidden(s.page.body, 'txn'), csrf: hidden(s.page.body, 'csrf'), personal: { created: true, write: true },
    });
    assert.equal(s.page.body, page, 'the personal consent page as it was before the chooser');
    assert.equal(s.page.headers['content-security-policy'], NO_SCRIPT_CSP('https://claude.ai'));
    const tenant = (await hX.dir!.lookup('github:5011'))!.tenantId;
    const t = await exchange(hX, s.clientId, codeOf(await pick(hX, s, null)));
    assert.equal(t.scope, 'zeusi.read zeusi.workspace_write');
    assert.deepEqual(rawGrants(hX, s.clientId), [[tenant, GRANT_SCOPE_WORKSPACE_WRITE, null]]);
    for (const v of ['work', 'personal', '']) {
      const again = await callback(hX, 'gh-n11');
      const r = await pick(hX, again, v);
      assert.equal(r.status, 400, `workspace=${v}`);
      assert.equal(r.headers.location, undefined);
      assert.match(r.body, /This sign-in is not valid\./);
      assert.deepEqual(grantsOf(hX, again.clientId), []);
    }
    const file = JSON.parse(readFileSync((hX.store as unknown as { o: { path: string } }).o.path, 'utf8')) as Record<string, unknown>;
    assert.ok(!('workspace_choices' in file), 'no workspace_choices key');
    assert.equal(hX.store.workspaceChoice('github:5011'), null);
    assert.deepEqual(trail(hX, 5011).map((x) => x[0]), ['signup', 'reuse', 'reuse', 'reuse']);
  } finally {
    await hX.close();
  }
});

test('chooser (failures): a sign-up cap, a disabled personal workspace and a server without personal workspaces answer the existing static page, issue nothing and store no pick; the team pick still works there', async () => {
  // A sign-up cap (the fake directory refuses to provision).
  const m1 = member();
  const r1 = await pick(hC, await callback(hC, m1.code), 'personal');
  assert.equal(r1.status, 429);
  assert.match(r1.body, /Too many new workspaces right now/);
  assert.equal(r1.headers.location, undefined);
  assert.equal(hC.store.workspaceChoice(m1.subject), null);
  assert.deepEqual(trail(hC, m1.id), [['signup', 'cap_reached', null]]);
  codeOf(await pick(hC, await callback(hC, m1.code), 'work'));
  assert.equal(hC.store.workspaceChoice(m1.subject), 'work');
  // A disabled personal workspace.
  const m2 = member();
  await signInPicking(hA, m2.code, 'personal');
  const ws = (await hA.dir!.lookup(m2.subject))!;
  await asOwner(db, () => db.query(`UPDATE zeusi_tenants.tenants SET status = 'disabled' WHERE tenant_id = $1`, [ws.tenantId]));
  try {
    const s2 = await callback(hA, m2.code);
    assert.deepEqual(checked(s2.page.body), [], 'a stored personal pick is not preselected while that workspace is disabled');
    assert.doesNotMatch(s2.page.body, /new, empty/, 'a known workspace is never called new');
    const n = hA.store.list().grants.length;
    const r2 = await pick(hA, s2, 'personal');
    assert.equal(r2.status, 403);
    assert.match(r2.body, /Access denied/);
    assert.ok(!r2.body.includes(ws.tenantId));
    assert.equal(r2.headers.location, undefined);
    assert.equal(hA.store.list().grants.length, n);
    assert.deepEqual(trail(hA, m2.id).at(-1), ['denied', 'disabled', ws.tenantId]);
    codeOf(await pick(hA, await callback(hA, m2.code), 'work'));
  } finally {
    await asOwner(db, () => db.query(`UPDATE zeusi_tenants.tenants SET status = 'active' WHERE tenant_id = $1`, [ws.tenantId]));
  }
  // No personal workspaces on this server.
  const m3 = member();
  const s3 = await callback(hN, m3.code);
  assert.equal(radios(s3.page.body).length, 2, 'the chooser is shown even here');
  assert.doesNotMatch(s3.page.body, /new, empty/, 'no directory: never "new, empty"');
  const r3 = await pick(hN, s3, 'personal');
  assert.equal(r3.status, 503);
  assert.match(r3.body, /New workspaces are not available/);
  assert.equal(r3.headers.location, undefined);
  assert.equal(hN.store.workspaceChoice(m3.subject), null);
  assert.deepEqual(trail(hN, m3.id), [['denied', 'unavailable', null]]);
  const team = await signInPicking(hN, m3.code, 'work');
  assert.deepEqual(grantsOf(hN, team.clientId).map((g) => g.tenant), ['work']);
  assert.equal(hN.store.workspaceChoice(m3.subject), 'work');
});

test('chooser (flag on): a member\'s personal pick gets the existing passkey page with the pinned script; approve without a passkey is refused and stores nothing; enroll, recovery code, continue then bind the personal grant with its session key and store the pick', async () => {
  const m = member();
  const s = await callback(hK, m.code);
  assert.equal(radios(s.page.body).length, 2);
  assert.doesNotMatch(s.page.body, /<script/);
  assert.equal(s.page.headers['content-security-policy'], NO_SCRIPT_CSP('https://claude.ai'));
  const keys = await pick(hK, s, 'personal');
  assert.equal(keys.status, 200);
  assert.match(keys.body, /data-mode="enroll"/);
  assert.match(keys.body, /data-required="yes"/);
  assert.match(keys.body, /<strong>Your personal workspace<\/strong> \(new, empty\)/, 'the personal consent page a non-member gets');
  assert.deepEqual(radios(keys.body), [], 'no second chooser');
  const csp = String(keys.headers['content-security-policy']);
  assert.ok(csp.includes(`script-src ${CONSENT_SCRIPT_HASH}`), 'the pinned consent script');
  assert.ok(csp.includes("form-action 'self' https://claude.ai"));
  assert.equal(keys.headers['set-cookie'], undefined, 'the browser binding stays for the passkey step');
  assert.notEqual(hidden(keys.body, 'txn'), hidden(s.page.body, 'txn'), 'a new txn for the passkey step');
  assert.equal((await pick(hK, s, 'personal')).status, 400, 'the chooser txn is used up');
  const tenant = (await hK.dir!.lookup(m.subject))!.tenantId;
  const refused = await post(hK, s.cookie, { txn: hidden(keys.body, 'txn'), csrf: hidden(keys.body, 'csrf'), decision: 'approve', enc: '' });
  assert.equal(refused.status, 400);
  assert.match(refused.body, /needs a passkey/);
  assert.equal(refused.headers.location, undefined);
  assert.equal(hK.store.workspaceChoice(m.subject), null, 'a refused approve stores nothing');
  // A fresh sign-in: chooser -> personal -> enroll (passkey) -> recovery code -> continue -> code.
  const s2 = await callback(hK, m.code);
  assert.deepEqual(checked(s2.page.body), [], 'nothing stored yet');
  assert.doesNotMatch(s2.page.body, /new, empty/, 'the workspace exists now');
  const k2 = await pick(hK, s2, 'personal');
  assert.equal(k2.status, 200);
  const auth = new SoftAuthenticator({ credentialId: Buffer.from(`chooser-credential-${m.id}`) });
  const e = await post(hK, s2.cookie, { txn: hidden(k2.body, 'txn'), csrf: hidden(k2.body, 'csrf'), decision: 'approve', ...enrollFields(auth, k2.body, ISSUER) });
  assert.equal(e.status, 200);
  assert.ok(parseRecoveryCode(/id="zeusi-recovery-code">([^<]+)</.exec(e.body)![1]!), 'the recovery code page');
  assert.equal(hK.store.workspaceChoice(m.subject), null, 'not stored before a code is issued');
  const cont = await post(hK, s2.cookie, { txn: hidden(e.body, 'txn'), csrf: hidden(e.body, 'csrf'), decision: 'approve' });
  const t = await exchange(hK, s2.clientId, codeOf(cont));
  assert.equal(t.scope, 'zeusi.read zeusi.workspace_write');
  const session = openSessionDek(hK.store, t.access);
  assert.ok(session, 'the grant carries the workspace key (C4 session wraps)');
  assert.equal(session.tenant, tenant);
  session.dek.fill(0);
  assert.equal(hK.store.workspaceChoice(m.subject), 'personal', 'stored once the code is issued');
  const v = (await hK.dir!.encryptionView(tenant))!;
  assert.deepEqual([v.encState, v.passkeys.length, v.recovery], ['on', 1, 1]);
});

test('chooser (audit): member lines keep the allowlisted fields; no line at the callback; signin only for the team pick; a personal pick audits signup or reuse with the personal tenant', async () => {
  const m = member();
  const s1 = await callback(hA, m.code);
  assert.deepEqual(auditOf(hA, m.id), [], 'none at the first callback');
  codeOf(await pick(hA, s1, 'personal'));
  const tenant = (await hA.dir!.lookup(m.subject))!.tenantId;
  const s2 = await callback(hA, m.code);
  assert.equal(auditOf(hA, m.id).length, 1, 'none at a later callback');
  codeOf(await pick(hA, s2, 'personal'));
  codeOf(await pick(hA, await callback(hA, m.code), 'work'));
  const deny = await pick(hA, await callback(hA, m.code), null, 'deny');
  assert.equal(loc(deny).searchParams.get('error'), 'access_denied');
  await callback(hA, m.code); // abandoned at the chooser
  assert.deepEqual(trail(hA, m.id), [['signup', 'created', tenant], ['reuse', 'ok', tenant], ['signin', 'ok', 'work']], 'a deny or an abandoned chooser writes nothing');
  assert.ok(auditOf(hA, m.id).every((l) => l['login'] === ALLOWED_GITHUB_LOGINS[0]), 'every line names the member by GitHub login');
  for (const line of hA.audits) {
    assert.deepEqual(Object.keys(JSON.parse(line) as object), [...AUDIT_FIELDS]);
    assert.ok(!line.includes('@') && !line.includes(IP), 'no email, no IP');
  }
});
