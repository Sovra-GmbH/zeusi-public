// /token and stale-consent outcomes are audited (docs/plans/2026-11-23-oauth-token-audit.md). A sign-in that ends at
// the client's callback can still fail at the client's code exchange; the request log only says "400", the same as a
// second click on a spent consent page. One sign-in audit line per authorization_code exchange (ok, or the ONE check
// that refused it) and one per refused consent POST tells the two apart. Real hosted handler on 127.0.0.1, PGlite
// catalog, fake GitHub. Every value below is a TEST value; no live service is contacted.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, existsSync, readFileSync } from 'node:fs';
import { createServer, request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Db } from '../src/db.ts';
import { Authenticator } from '../src/mcp-auth.ts';
import { createHostedHandler } from '../src/mcp-hosted.ts';
import { createMcpState, type McpDeps } from '../src/mcp-server.ts';
import { OAuthServer, pkceChallenge } from '../src/mcp-oauth.ts';
import { SIGNIN_USED_HEADING, SIGNIN_USED_TEXT } from '../src/mcp-oauth-views.ts';
import type { GithubApi, GithubIdentity } from '../src/mcp-oauth-github.ts';
import { OAuthStore, OAuthStoreError } from '../src/mcp-oauth-store.ts';
import { AUDIT_OUTCOMES, auditSink, buildAuditLine, TOKEN_AUDIT_OUTCOMES, type SigninAuditEvent } from '../src/signin-audit.ts';
import { TenantDirectory } from '../src/tenants.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { asLogin, tenantTestDb } from './helpers/tenant-fixture.ts';

const ISSUER = 'https://mcp.zeusi.dev';
const RESOURCE = `${ISSUER}/mcp`;
const KEY = 'a'.repeat(48);
const VERIFIER = 'w'.repeat(50) + '-._~';
const CALLBACK = 'https://www.cursor.com/agents/mcp/oauth/callback';
const IDS: Record<string, GithubIdentity> = { 'gh-t1': { id: 9301, login: 'audit-person-one', verifiedEmails: [] } };
const github: GithubApi = {
  async exchange(code) { return code in IDS ? `ghtok-${code}` : null; },
  async identity(t) { return IDS[t.replace(/^ghtok-/, '')] ?? null; },
};

let db: Db;
let dir: TenantDirectory;
before(async () => {
  db = await tenantTestDb({ writer: true });
  dir = new TenantDirectory({ connectAdmin: asLogin(db, 'zeusi_tenant_admin') });
});
after(async () => db.close());

/** A store whose createGrant can be made to fail like a broken volume (OAuthStoreError -> 503). */
class FlakyStore extends OAuthStore {
  failGrant = false;
  override createGrant(g: Parameters<OAuthStore['createGrant']>[0]): ReturnType<OAuthStore['createGrant']> {
    if (this.failGrant) throw new OAuthStoreError('test: volume unavailable');
    return super.createGrant(g);
  }
}

interface H { port: number; events: SigninAuditEvent[]; store: FlakyStore; clock: { t: number }; close: () => Promise<void> }

async function hosted(): Promise<H> {
  const root = safeMkdtemp(join(tmpdir(), 'zeusi-tokaudit-'));
  chmodSync(root, 0o700);
  const events: SigninAuditEvent[] = [];
  const clock = { t: Date.now() };
  const store = new FlakyStore({ hashKey: KEY, path: join(root, 'mcp-oauth.json') });
  const server = new OAuthServer({
    issuer: ISSUER, githubClientId: 'Iv1.audittest', github, signingKey: KEY, store, tenants: dir, workspaceWrite: false,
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

/** authorize -> GitHub -> consent approve: the one-time code, plus the consent POST to replay. */
async function signIn(h: H, clientId: string): Promise<{ code: string; replayConsent: () => Promise<Resp>; reloadCallback: () => Promise<Resp> }> {
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: CALLBACK, code_challenge: pkceChallenge(VERIFIER),
    code_challenge_method: 'S256', state: 'st', scope: 'zeusi.read offline_access', resource: RESOURCE,
  });
  const a = await send(h.port, { path: `/authorize?${q}`, headers: { 'fly-client-ip': '203.0.113.7' } });
  assert.equal(a.status, 302);
  const cookie = String((a.headers['set-cookie'] as string[])[0]).split(';')[0]!;
  const cbPath = `/oauth/github/callback?code=gh-t1&state=${loc(a).searchParams.get('state')}`;
  const reloadCallback = () => send(h.port, { path: cbPath, headers: { cookie, 'fly-client-ip': '203.0.113.7' } });
  const consent = await reloadCallback();
  assert.equal(consent.status, 200, consent.body);
  const body = form({ txn: hidden(consent.body, 'txn'), csrf: hidden(consent.body, 'csrf'), decision: 'approve' });
  const postIt = () => send(h.port, { method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie, 'fly-client-ip': '203.0.113.7' }, body });
  const ok = await postIt();
  assert.equal(ok.status, 302, ok.body);
  assert.equal(loc(ok).origin + loc(ok).pathname, CALLBACK);
  return { code: loc(ok).searchParams.get('code')!, replayConsent: postIt, reloadCallback };
}

const token = (h: H, fields: Record<string, string>) => send(h.port, { method: 'POST', path: '/token', headers: FORM, body: form(fields) });
const good = (clientId: string, code: string) => ({ grant_type: 'authorization_code', code, redirect_uri: CALLBACK, client_id: clientId, code_verifier: VERIFIER, resource: RESOURCE });
const tokenLines = (h: H) => h.events.filter((e) => e.action === 'token');

// ---------------------------------------------------------------------------

test('/token audit: ok, then each refusing check names itself (and only that check); the response stays the same invalid_grant/400', async () => {
  const h = await hosted();
  try {
    const clientId = await register(h);
    const other = await register(h);
    // Each case: [fields to change, expected outcome, expected status/error]
    const cases: Array<[string, (c: string) => Record<string, string>, string, number, string]> = [
      ['client_mismatch', (c) => ({ ...good(clientId, c), client_id: other }), 'client_mismatch', 400, 'invalid_grant'],
      ['redirect_mismatch', (c) => ({ ...good(clientId, c), redirect_uri: 'https://cursor.com/agents/mcp/oauth/callback' }), 'redirect_mismatch', 400, 'invalid_grant'],
      ['pkce_failed', (c) => ({ ...good(clientId, c), code_verifier: 'x'.repeat(50) }), 'pkce_failed', 400, 'invalid_grant'],
      ['invalid_target', (c) => ({ ...good(clientId, c), resource: `${ISSUER}/other` }), 'invalid_target', 400, 'invalid_target'],
      ['invalid_client', (c) => { const g: Record<string, string> = good(clientId, c); delete g.client_id; return g; }, 'invalid_client', 401, 'invalid_client'],
      ['unknown_code', (c) => ({ ...good(clientId, c), code: `${c}x` }), 'unknown_code', 400, 'invalid_grant'],
    ];
    for (const [name, mk, outcome, status, error] of cases) {
      const { code } = await signIn(h, clientId);
      const before = tokenLines(h).length;
      const r = await token(h, mk(code));
      assert.equal(r.status, status, `${name}: ${r.body}`);
      assert.equal((JSON.parse(r.body) as { error: string }).error, error, name);
      const lines = tokenLines(h).slice(before);
      assert.deepEqual(lines.map((e) => e.outcome), [outcome], name);
      const line = buildAuditLine(lines[0]!);
      assert.ok(!line.includes(code) && !line.includes(VERIFIER), `${name}: no code or verifier in the audit line`);
    }

    // ok, then the same code again: replay (and the grant it produced is revoked).
    const { code, replayConsent } = await signIn(h, clientId);
    const before = tokenLines(h).length;
    const ok = await token(h, good(clientId, code));
    assert.equal(ok.status, 200, ok.body);
    const issued = JSON.parse(ok.body) as { access_token: string; refresh_token: string };
    const again = await token(h, good(clientId, code));
    assert.equal(again.status, 400);
    const lines = tokenLines(h).slice(before);
    assert.deepEqual(lines.map((e) => e.outcome), ['ok', 'replay']);
    assert.equal(lines[0]!.login, 'audit-person-one');
    assert.match(String(lines[0]!.tenantId), /^zt_/);
    for (const l of lines) {
      const s = buildAuditLine(l);
      assert.ok(!s.includes(code) && !s.includes(issued.access_token) && !s.includes(issued.refresh_token), 'no code or token in the audit line');
      assert.equal(JSON.parse(s).action, 'token', 'the action survives the allowlist');
      assert.equal(JSON.parse(s).outcome, l.outcome, 'the outcome survives the allowlist');
    }

    // A second click on the spent consent page: a consent/txn_invalid line, and no token line.
    const tBefore = tokenLines(h).length;
    const stale = await replayConsent();
    assert.equal(stale.status, 400);
    // docs/plans/2026-12-04-signin-ux-round-2.md KTD4: the spent page says so; "Sign-in failed" stays for real failures.
    assert.ok(stale.body.includes(`<h1>${SIGNIN_USED_HEADING}</h1>`) && stale.body.includes(`<p>${SIGNIN_USED_TEXT}</p>`));
    assert.doesNotMatch(stale.body, /Sign-in failed/);
    assert.deepEqual(h.events.filter((e) => e.action === 'consent').map((e) => e.outcome), ['txn_invalid']);
    assert.equal(tokenLines(h).length, tBefore);

    // Expired code (5 minutes) and an inactive (revoked) client.
    const late = await signIn(h, clientId);
    h.clock.t += 5 * 60_000 + 1;
    const lb = tokenLines(h).length;
    assert.equal((await token(h, good(clientId, late.code))).status, 400);
    assert.deepEqual(tokenLines(h).slice(lb).map((e) => e.outcome), ['unknown_code'], 'an expired code is swept before /token reads it');
    const gone = await register(h);
    const g = await signIn(h, gone);
    assert.ok(h.store.revokeClient(gone));
    const gb = tokenLines(h).length;
    assert.equal((await token(h, good(gone, g.code))).status, 400);
    assert.deepEqual(tokenLines(h).slice(gb).map((e) => e.outcome), ['client_inactive']);
    assertClean(h, [clientId, other, gone, CALLBACK, encodeURIComponent(CALLBACK), code, late.code, g.code, VERIFIER, 'approve']);

    // A refresh exchange writes no token line (sign-ins only).
    const rb = tokenLines(h).length;
    const rr = await token(h, { grant_type: 'refresh_token', refresh_token: 'rt_nope', client_id: clientId });
    assert.equal(rr.status, 400);
    assert.equal(tokenLines(h).length, rb);
  } finally {
    await h.close();
  }
});

test('/token audit outcomes: every token outcome is an allowlisted sign-in audit outcome', () => {
  for (const o of TOKEN_AUDIT_OUTCOMES) assert.ok((AUDIT_OUTCOMES as readonly string[]).includes(o), o);
  for (const o of TOKEN_AUDIT_OUTCOMES) assert.equal(JSON.parse(buildAuditLine({ requestId: null, githubId: null, login: null, tenantId: null, action: 'token', outcome: o })).outcome, o);
  assert.equal(JSON.parse(buildAuditLine({ requestId: null, githubId: null, login: null, tenantId: null, action: 'consent', outcome: 'txn_invalid' })).action, 'consent');
});

/** Every line, as served: no client id, callback URL, code or token; login/tenant only on lines that found a code. */
function assertClean(h: H, secrets: string[]): void {
  for (const e of h.events) {
    const line = buildAuditLine(e);
    for (const x of secrets) assert.ok(!line.includes(x), `${e.action}/${e.outcome}: holds a request value`);
    const o = JSON.parse(line) as { login: string | null; tenant_id: string | null; action: string; outcome: string };
    if (o.action === 'callback' || o.action === 'consent' || (o.action === 'token' && ['invalid_request', 'unsupported_grant_type', 'invalid_client', 'invalid_target', 'unknown_code'].includes(o.outcome))) {
      // The raw event, before the shape check: nothing from the request may stand in for an account.
      assert.equal(e.login, null, `${o.action}/${o.outcome}: no login before a code is found`);
      assert.equal(e.tenantId, null, `${o.action}/${o.outcome}: no workspace before a code is found`);
      assert.equal(e.githubId, null, `${o.action}/${o.outcome}: no GitHub id before a code is found`);
    }
    if (o.action === 'token' && ['replay', 'client_mismatch', 'redirect_mismatch', 'pkce_failed', 'client_inactive', 'ok', 'failed'].includes(o.outcome)) {
      // After the code lookup the account comes from the stored code entry only.
      assert.equal(e.login, 'audit-person-one', `${o.outcome}: login from the code entry`);
      assert.match(String(e.tenantId), /^zt_/, `${o.outcome}: workspace from the code entry`);
    }
  }
}

test('/token audit: unreadable body, unknown grant type, stale callback reload, refresh (never), store failure (failed + same 503)', async () => {
  const h = await hosted();
  try {
    const clientId = await register(h);
    const { code, reloadCallback } = await signIn(h, clientId);

    // Before any code lookup: login/tenant null on each line.
    const n0 = tokenLines(h).length;
    const rep = await send(h.port, { method: 'POST', path: '/token', headers: FORM, body: `${form(good(clientId, code))}&resource=${encodeURIComponent(RESOURCE)}` });
    assert.equal(rep.status, 400, 'a repeated parameter is refused');
    const json = await send(h.port, { method: 'POST', path: '/token', headers: { 'content-type': 'application/json' }, body: '{}' });
    assert.equal(json.status, 415);
    const ugt = await token(h, { ...good(clientId, code), grant_type: 'password' });
    assert.equal(ugt.status, 400);
    assert.equal((JSON.parse(ugt.body) as { error: string }).error, 'unsupported_grant_type');
    const noGt = await token(h, { client_id: clientId });
    assert.equal(noGt.status, 400);
    assert.deepEqual(tokenLines(h).slice(n0).map((e) => e.outcome), ['invalid_request', 'invalid_request', 'unsupported_grant_type', 'unsupported_grant_type']);
    for (const e of tokenLines(h).slice(n0)) assert.ok(e.login === null && e.tenantId === null, 'no account on a refusal before the code lookup');

    // The code is still good after those refusals; a real exchange and its refresh.
    const ok = await token(h, good(clientId, code));
    assert.equal(ok.status, 200, ok.body);
    const issued = JSON.parse(ok.body) as { refresh_token: string; access_token: string };

    // Refresh writes no token line: ok, bad client, bad resource, bad token.
    const r0 = tokenLines(h).length;
    const rOk = await token(h, { grant_type: 'refresh_token', refresh_token: issued.refresh_token, client_id: clientId });
    assert.equal(rOk.status, 200, rOk.body);
    assert.equal((await token(h, { grant_type: 'refresh_token', refresh_token: 'rt_x' })).status, 401);
    assert.equal((await token(h, { grant_type: 'refresh_token', refresh_token: 'rt_x', client_id: clientId, resource: `${ISSUER}/other` })).status, 400);
    assert.equal((await token(h, { grant_type: 'refresh_token', refresh_token: 'rt_x', client_id: clientId })).status, 400);
    assert.equal(tokenLines(h).length, r0, 'refresh is not a sign-in step');

    // A reload of the spent GitHub callback: callback/txn_invalid, no account.
    const c0 = h.events.length;
    const stale = await reloadCallback();
    assert.equal(stale.status, 400);
    assert.deepEqual(h.events.slice(c0).map((e) => `${e.action}/${e.outcome}`), ['callback/txn_invalid']);

    // Store failure at createGrant: the same 503 temporarily_unavailable, and one token/failed line.
    const f = await signIn(h, clientId);
    h.store.failGrant = true;
    const f0 = tokenLines(h).length;
    const broken = await token(h, good(clientId, f.code));
    h.store.failGrant = false;
    assert.equal(broken.status, 503);
    assert.equal((JSON.parse(broken.body) as { error: string }).error, 'temporarily_unavailable');
    assert.deepEqual(tokenLines(h).slice(f0).map((e) => e.outcome), ['failed']);

    assertClean(h, [clientId, CALLBACK, encodeURIComponent(CALLBACK), code, f.code, VERIFIER, issued.access_token, issued.refresh_token, 'approve', 'password']);
  } finally {
    await h.close();
  }
});

test('sign-in audit: off-shape values never print; an anonymous refusal stays on stderr, an account line reaches the volume file', () => {
  const zc = 'zc_' + 'Q'.repeat(22);
  const line = JSON.parse(buildAuditLine({ requestId: null, githubId: null, login: zc, tenantId: CALLBACK, action: 'token', outcome: 'client_mismatch' })) as Record<string, unknown>;
  assert.equal(line.login, 'unknown', 'a client id is not a login');
  assert.equal(line.tenant_id, 'unknown', 'a URL is not a workspace id');

  const root = safeMkdtemp(join(tmpdir(), 'zeusi-tokaudit-file-'));
  const file = join(root, '.zeusi', 'signin-audit.jsonl');
  const out: string[] = [];
  const sink = auditSink({ log: (l) => out.push(l), file });
  sink({ requestId: null, githubId: null, login: null, tenantId: null, action: 'token', outcome: 'unknown_code' });
  sink({ requestId: null, githubId: null, login: null, tenantId: null, action: 'consent', outcome: 'txn_invalid' });
  sink({ requestId: null, githubId: null, login: null, tenantId: null, action: 'callback', outcome: 'txn_invalid' });
  assert.equal(out.length, 3, 'stderr gets every line');
  assert.ok(!existsSync(file), 'anonymous refusals never write the volume');
  sink({ requestId: null, githubId: null, login: 'audit-person-one', tenantId: null, action: 'token', outcome: 'ok' });
  sink({ requestId: null, githubId: 1, login: null, tenantId: null, action: 'error', outcome: 'failed' });
  const kept = readFileSync(file, 'utf8').trim().split('\n').map((l) => (JSON.parse(l) as { action: string; outcome: string }));
  assert.deepEqual(kept.map((k) => `${k.action}/${k.outcome}`), ['token/ok', 'error/failed'], 'account lines and the older actions still reach the file');
});
