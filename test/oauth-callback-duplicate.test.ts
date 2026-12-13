// A duplicate load of the GitHub callback gets the first load's page back (docs/plans/2026-11-23-oauth-callback-duplicate-load.md).
// On an iPhone the GitHub step can hand the same callback URL back to the browser more than once ("GitHub came back"):
// the first load signs in and renders the next page, the later ones found the single-use state spent and showed
// "This sign-in expired or is not valid" (since docs/plans/2026-12-04-signin-ux-round-2.md KTD4 the static page "This
// sign-in was already used"). Now the SAME browser (same sign-in cookie) with the SAME GitHub code gets the
// SAME page (same next txn) while that txn is unused; no second GitHub exchange, no new txn. Everything else is refused
// as before. Real hosted handler on 127.0.0.1, PGlite catalog, fake GitHub. Every value is a TEST value.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync } from 'node:fs';
import { createServer, request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Db } from '../src/db.ts';
import { Authenticator } from '../src/mcp-auth.ts';
import { createHostedHandler } from '../src/mcp-hosted.ts';
import { createMcpState, type McpDeps } from '../src/mcp-server.ts';
import { OAuthServer, pkceChallenge, TXN_TTL_MS } from '../src/mcp-oauth.ts';
import { signinUsedPage } from '../src/mcp-oauth-views.ts';
import { ALLOWED_EMAILS, type GithubApi, type GithubIdentity } from '../src/mcp-oauth-github.ts';
import { OAuthStore } from '../src/mcp-oauth-store.ts';
import type { SigninAuditEvent } from '../src/signin-audit.ts';
import { TenantDirectory } from '../src/tenants.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { asLogin, tenantTestDb } from './helpers/tenant-fixture.ts';

const ISSUER = 'https://mcp.zeusi.dev';
const RESOURCE = `${ISSUER}/mcp`;
const KEY = 'd'.repeat(48);
const VERIFIER = 'w'.repeat(50) + '-._~';
const CALLBACK = 'https://www.cursor.com/agents/mcp/oauth/callback';
const IDS: Record<string, GithubIdentity> = {
  'gh-d1': { id: 9401, login: 'dup-person-one', verifiedEmails: [] },
  // A Sovra member by the server's own allowlist (read from src, never spelled here).
  'gh-dm': { id: 9402, login: 'dup-member', verifiedEmails: [ALLOWED_EMAILS[0]!] },
};
/** GitHub's code exchange, counted, with an optional delay (a duplicate load can arrive while it runs). */
const gh = { exchanges: 0, delayMs: 0 };
const github: GithubApi = {
  async exchange(code) {
    gh.exchanges += 1;
    if (gh.delayMs > 0) await new Promise((r) => setTimeout(r, gh.delayMs));
    return code in IDS ? `ghtok-${code}` : null;
  },
  async identity(t) { return IDS[t.replace(/^ghtok-/, '')] ?? null; },
};

let db: Db;
let dir: TenantDirectory;
before(async () => {
  db = await tenantTestDb({ writer: true });
  dir = new TenantDirectory({ connectAdmin: asLogin(db, 'zeusi_tenant_admin') });
});
after(async () => db.close());

interface H { port: number; events: SigninAuditEvent[]; store: OAuthStore; clock: { t: number }; close: () => Promise<void> }

async function hosted(): Promise<H> {
  const root = safeMkdtemp(join(tmpdir(), 'zeusi-cbdup-'));
  chmodSync(root, 0o700);
  const events: SigninAuditEvent[] = [];
  const clock = { t: Date.now() };
  const store = new OAuthStore({ hashKey: KEY, path: join(root, 'mcp-oauth.json') });
  const server = new OAuthServer({
    issuer: ISSUER, githubClientId: 'Iv1.duptest', github, signingKey: KEY, store, tenants: dir, workspaceWrite: false,
    audit: (e) => { events.push(e); }, now: () => clock.t,
    limits: { authorize: 1000, callback: 1000, consent: 1000, token: 1000, register: 1000, registerGlobal: 1000, revoke: 1000, signupPerIp: 1000, signupGlobal: 1000 },
  });
  const srv: Server = createServer();
  await new Promise<void>((res) => srv.listen(0, '127.0.0.1', res));
  const port = (srv.address() as AddressInfo).port;
  const deps: McpDeps = {
    env: { HOME: root }, home: root, readService: 'zeusi_ro',
    connectRead: async () => { throw new Error('not used'); }, connectWrite: async () => { throw new Error('not used'); },
    embeddings: () => null, feedbackPath: join(root, '.zeusi', 'search-feedback.jsonl'), queryLedgerPath: join(root, '.zeusi', 'q.json'),
  };
  srv.on('request', createHostedHandler({
    deps, state: createMcpState(), authenticator: new Authenticator({ tokensPath: join(root, 'mcp-tokens.json'), oauth: server }),
    allowedHosts: [`127.0.0.1:${port}`], log: () => {}, oauth: { state: 'enabled', server },
  }));
  return { port, events, store, clock, close: () => new Promise((res) => srv.close(() => res())) };
}

interface Resp { status: number; headers: Record<string, string | string[] | undefined>; body: string }
function send(port: number, o: { method?: string; path: string; headers?: Record<string, string>; body?: string }): Promise<Resp> {
  return new Promise((resolve, reject) => {
    const req = request({ host: '127.0.0.1', port, method: o.method ?? 'GET', path: o.path, headers: o.headers ?? {} }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') }));
    });
    req.on('error', reject);
    if (o.body !== undefined) req.write(o.body);
    req.end();
  });
}
const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const form = (o: Record<string, string>) => new URLSearchParams(o).toString();
const loc = (r: Resp) => new URL(String(r.headers.location));
const hidden = (html: string, name: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)![1]!;

async function register(h: H): Promise<string> {
  const r = await send(h.port, { method: 'POST', path: '/register', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [CALLBACK], client_name: 'Cursor' }) });
  assert.equal(r.status, 201, r.body);
  return (JSON.parse(r.body) as { client_id: string }).client_id;
}

/** authorize: the sign-in cookie and the GitHub callback path GitHub would send the browser back to (code `gh`). */
async function authorize(h: H, clientId: string, gh: string): Promise<{ cookie: string; cb: string }> {
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: CALLBACK, code_challenge: pkceChallenge(VERIFIER),
    code_challenge_method: 'S256', state: 'st', scope: 'zeusi.read offline_access', resource: RESOURCE,
  });
  const a = await send(h.port, { path: `/authorize?${q}`, headers: { 'fly-client-ip': '203.0.113.8' } });
  assert.equal(a.status, 302);
  const cookie = String((a.headers['set-cookie'] as string[])[0]).split(';')[0]!;
  return { cookie, cb: `/oauth/github/callback?code=${gh}&state=${loc(a).searchParams.get('state')}` };
}
const load = (h: H, path: string, cookie?: string) => send(h.port, { path, headers: { ...(cookie ? { cookie } : {}), 'fly-client-ip': '203.0.113.8' } });
const cb = (h: H) => h.events.filter((e) => e.action === 'callback').map((e) => e.outcome);

const approve = (h: H, cookie: string, page: string) => send(h.port, {
  method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie, 'fly-client-ip': '203.0.113.8' },
  body: form({ txn: hidden(page, 'txn'), csrf: hidden(page, 'csrf'), decision: 'approve' }),
});

test('duplicate callback load: same browser + same code gets the same page; one GitHub exchange; spent once consent is posted', async () => {
  const h = await hosted();
  try {
    const clientId = await register(h);
    const a = await authorize(h, clientId, 'gh-d1');
    gh.exchanges = 0;
    const first = await load(h, a.cb, a.cookie);
    assert.equal(first.status, 200, first.body);
    const again = await load(h, a.cb, a.cookie);
    const third = await load(h, a.cb, a.cookie);
    assert.equal(again.status, 200, 'a duplicate load gets the page, not "expired"');
    assert.equal(again.body, first.body, 'the SAME page: same next txn and CSRF value');
    assert.equal(third.body, first.body);
    assert.equal(String(again.headers['content-security-policy']), String(first.headers['content-security-policy']), 'same CSP (form-action, script hash)');
    assert.equal(gh.exchanges, 1, 'never a second GitHub exchange');
    assert.deepEqual(cb(h), ['replayed', 'replayed']);
    // The page works once: approve issues a code; after that a duplicate load is refused (its txn is spent).
    const ok = await approve(h, a.cookie, again.body);
    assert.equal(ok.status, 302, ok.body);
    assert.ok(loc(ok).searchParams.get('code'), 'a code for the client');
    const late = await load(h, a.cb, a.cookie);
    assert.equal(late.status, 400);
    // Round 2 KTD4: the static "already used" page, not "Sign-in failed" (mutant: the callback keeps errorPage -> red).
    assert.equal(late.body, signinUsedPage());
    assert.match(late.body, /<h1>This sign-in was already used<\/h1>\n<p>Go back to your app and connect again\.<\/p>/);
    assert.doesNotMatch(late.body, /Sign-in failed/);
    assert.deepEqual(cb(h), ['replayed', 'replayed', 'txn_invalid']);
    // A second approve with the replayed page is refused too (the consent txn stays single use), with the same page.
    const again2 = await approve(h, a.cookie, third.body);
    assert.equal(again2.status, 400);
    assert.equal(again2.body, signinUsedPage(), 'mutant: the consent refusal keeps errorPage -> red');
  } finally {
    await h.close();
  }
});

test('duplicate callback load while the first is still exchanging with GitHub waits for it and gets the same page', async () => {
  const h = await hosted();
  try {
    const clientId = await register(h);
    const a = await authorize(h, clientId, 'gh-d1');
    gh.exchanges = 0;
    gh.delayMs = 300;
    const [x, y] = await Promise.all([load(h, a.cb, a.cookie), new Promise<Resp>((r) => setTimeout(() => r(load(h, a.cb, a.cookie)), 50))]);
    gh.delayMs = 0;
    assert.equal(x.status, 200, x.body);
    assert.equal(y.status, 200, y.body);
    assert.equal(y.body, x.body);
    assert.equal(gh.exchanges, 1);
  } finally {
    gh.delayMs = 0;
    await h.close();
  }
});

test('a Sovra member\'s chooser page is replayed the same way', async () => {
  const h = await hosted();
  try {
    const clientId = await register(h);
    const a = await authorize(h, clientId, 'gh-dm');
    const first = await load(h, a.cb, a.cookie);
    assert.equal(first.status, 200, first.body);
    assert.match(first.body, /name="workspace"/, 'the chooser');
    const again = await load(h, a.cb, a.cookie);
    assert.equal(again.status, 200);
    assert.equal(again.body, first.body);
  } finally {
    await h.close();
  }
});

test('refused as before: another browser, no cookie, another code, a failed first load, an expired sign-in', async () => {
  const h = await hosted();
  try {
    const clientId = await register(h);
    const a = await authorize(h, clientId, 'gh-d1');
    const other = await authorize(h, clientId, 'gh-d1');
    assert.equal((await load(h, a.cb, a.cookie)).status, 200);
    const before = h.events.length;
    // Each refusal is the same static page, 400 as before (round 2 KTD4: one page, nothing in it depends on which check refused).
    const used = (r: Resp, what: string) => {
      assert.equal(r.status, 400, what);
      assert.equal(r.body, signinUsedPage(), what);
    };
    // Another browser's sign-in cookie (a real, live one): refused.
    used(await load(h, a.cb, other.cookie), 'another browser');
    // No cookie at all: refused, and audited as no_cookie.
    used(await load(h, a.cb), 'no cookie');
    // The same browser with another GitHub code in the same state: refused.
    used(await load(h, a.cb.replace('code=gh-d1', 'code=gh-dm'), a.cookie), 'another code');
    assert.deepEqual(h.events.slice(before).map((e) => `${e.action}/${e.outcome}`), ['callback/txn_invalid', 'callback/no_cookie', 'callback/txn_invalid']);
    for (const e of h.events.slice(before)) assert.ok(e.login === null && e.tenantId === null && e.githubId === null, 'no account on a callback line');

    // A first load that failed (GitHub refused the code): a duplicate is refused, never replayed.
    const bad = await authorize(h, clientId, 'gh-nope');
    const failed = await load(h, bad.cb, bad.cookie);
    assert.equal(failed.status, 502);
    // A genuine failure keeps "Sign-in failed" (round 2 KTD4; mutant: errorPage says "already used" -> red).
    assert.match(failed.body, /<h1>Sign-in failed<\/h1>\n<p>GitHub sign-in did not complete\.<\/p>/);
    const t0 = Date.now();
    used(await load(h, bad.cb, bad.cookie), 'duplicate of a failed first load');
    assert.ok(Date.now() - t0 < 2_000, 'refused at once: a failed first load settles its waiters (no 15 s wait)');
    // Cancelled at GitHub (error=...): the first load redirects to the client; a duplicate is refused.
    const can = await authorize(h, clientId, 'gh-d1');
    const cancel = can.cb.replace('code=gh-d1', 'error=access_denied');
    assert.equal((await load(h, cancel, can.cookie)).status, 302);
    used(await load(h, cancel, can.cookie), 'duplicate of a cancelled first load');

    // Expired: past the sign-in lifetime the duplicate is refused.
    const e = await authorize(h, clientId, 'gh-d1');
    assert.equal((await load(h, e.cb, e.cookie)).status, 200);
    h.clock.t += TXN_TTL_MS + 1;
    used(await load(h, e.cb, e.cookie), 'expired');
  } finally {
    await h.close();
  }
});

test('consent POST (round 2 KTD4): an expired sign-in, another browser, no cookie or a wrong CSRF value -> the static "already used" page, 400, a consent/txn_invalid line each; the same page as the callback\'s', async () => {
  const h = await hosted();
  try {
    const clientId = await register(h);
    const used = (r: Resp, what: string) => {
      assert.equal(r.status, 400, what);
      assert.equal(r.body, signinUsedPage(), `${what} (mutant: the consent refusal keeps errorPage -> red)`);
      assert.doesNotMatch(r.body, /Sign-in failed|<form|<script/, what);
    };
    const before = h.events.length;
    // Expired: the consent page was open longer than the sign-in lives.
    const e = await authorize(h, clientId, 'gh-d1');
    const ePage = await load(h, e.cb, e.cookie);
    assert.equal(ePage.status, 200, ePage.body);
    h.clock.t += TXN_TTL_MS + 1;
    used(await approve(h, e.cookie, ePage.body), 'expired');
    // A live sign-in posted from another browser (its own live cookie), with no cookie, or with a wrong CSRF value.
    const a = await authorize(h, clientId, 'gh-d1');
    const page = await load(h, a.cb, a.cookie);
    const other = await authorize(h, clientId, 'gh-d1');
    used(await approve(h, other.cookie, page.body), 'another browser');
    used(await send(h.port, { method: 'POST', path: '/oauth/consent', headers: { ...FORM, 'fly-client-ip': '203.0.113.8' }, body: form({ txn: hidden(page.body, 'txn'), csrf: hidden(page.body, 'csrf'), decision: 'approve' }) }), 'no cookie');
    used(await send(h.port, { method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie: a.cookie, 'fly-client-ip': '203.0.113.8' }, body: form({ txn: hidden(page.body, 'txn'), csrf: 'C'.repeat(43), decision: 'approve' }) }), 'wrong CSRF value');
    assert.deepEqual(h.events.slice(before).filter((x) => x.action === 'consent').map((x) => x.outcome), ['txn_invalid', 'txn_invalid', 'txn_invalid', 'txn_invalid']);
    // The refusals did not spend the live sign-in: this browser's own approve still works.
    const ok = await approve(h, a.cookie, page.body);
    assert.equal(ok.status, 302, ok.body);
  } finally {
    await h.close();
  }
});
