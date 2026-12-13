// The consent page's CSP form-action must cover every hop of the redirect after the consent POST
// (docs/plans/2026-11-23-oauth-form-action-redirect-hop.md). CSP3 checks form-action on each redirect of a form
// submission; Cursor's registered callback (www.cursor.com) answers 308 to the apex host, so a page that allows only
// https://www.cursor.com stops the sign-in in the browser: the code never reaches Cursor, and the next click finds the
// single-use sign-in spent ("This sign-in expired or is not valid", since docs/plans/2026-12-04-signin-ux-round-2.md
// "This sign-in was already used"). Real hosted handler on 127.0.0.1, PGlite
// catalog, fake GitHub, soft authenticator. Every value below is a TEST value; no live service is contacted.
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
import { CLAUDE_CALLBACK, EXACT_REDIRECTS, formActionSources, OAuthServer, pkceChallenge } from '../src/mcp-oauth.ts';
import { ALLOWED_EMAILS, type GithubApi, type GithubIdentity } from '../src/mcp-oauth-github.ts';
import { OAuthStore } from '../src/mcp-oauth-store.ts';
import { RecoveryAttemptLimiter } from '../src/recovery-limit.ts';
import { TenantDirectory } from '../src/tenants.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { asLogin, tenantTestDb } from './helpers/tenant-fixture.ts';
import { enrollFields, SoftAuthenticator, unlockFields } from './helpers/soft-webauthn.ts';

const ISSUER = 'https://mcp.zeusi.dev';
const RESOURCE = `${ISSUER}/mcp`;
const KEY = 'h'.repeat(48);
const VERIFIER = 'v'.repeat(50) + '-._~';
const CURSOR_CALLBACK = 'https://www.cursor.com/agents/mcp/oauth/callback';
/** Where www.cursor.com forwards the callback (measured 2026-11-23: HTTP 308, same path and query). */
const CURSOR_HOP = (u: URL) => new URL(`https://cursor.com${u.pathname}${u.search}`);

const IDS: Record<string, GithubIdentity> = {
  'gh-h1': { id: 9201, login: 'hop-person-one', verifiedEmails: [] },
  'gh-h2': { id: 9202, login: 'hop-person-two', verifiedEmails: [] },
  // A Sovra member by the server's own allowlist (read from src, never spelled here).
  'gh-hm': { id: 9203, login: 'hop-member', verifiedEmails: [ALLOWED_EMAILS[0]!] },
};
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

/** CSP3 form-action, as a browser applies it to a form POST and EACH redirect after it. */
function formActionAllowsChain(csp: string, pageOrigin: string, chain: readonly URL[]): boolean {
  const d = csp.split(';').map((x) => x.trim()).find((x) => x.startsWith('form-action '));
  if (!d) return true;
  const sources = d.split(' ').slice(1);
  return chain.every((u) => sources.some((s) => (s === "'self'" ? u.origin === pageOrigin : s === u.origin)));
}

interface H { port: number; close: () => Promise<void> }

async function hosted(): Promise<H> {
  const root = safeMkdtemp(join(tmpdir(), 'zeusi-hop-data-'));
  chmodSync(root, 0o700);
  const server = new OAuthServer({
    issuer: ISSUER, githubClientId: 'Iv1.hoptest', github, signingKey: KEY, store: new OAuthStore({ hashKey: KEY, path: join(root, 'mcp-oauth.json') }), tenants: dir, workspaceWrite: false,
    limits: { authorize: 1000, callback: 1000, consent: 1000, token: 1000, register: 1000, registerGlobal: 1000, revoke: 1000, signupPerIp: 1000, signupGlobal: 1000 },
    keys: {
      mode: 'enroll',
      catalog: { encryptionView: (t) => dir.encryptionView(t), wrapsFor: (t, k) => dir.wrapsFor(t, k), enroll: (t, r) => dir.enroll(t, r), advanceSignCount: (t, c, f, to) => dir.advanceSignCount(t, c, f, to) },
      limiter: new RecoveryAttemptLimiter({ hashKey: KEY, file: join(root, '.zeusi', 'recovery-attempts.json') }),
      newDek: () => Buffer.from('hop-test-dek-pattern-0123456789a', 'utf8'),
    },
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
  return { port, close: () => new Promise((res) => srv.close(() => res())) };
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
const csp = (r: Resp) => String(r.headers['content-security-policy']);

async function register(h: H, redirect: string): Promise<string> {
  const r = await send(h.port, { method: 'POST', path: '/register', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [redirect], client_name: 'Cursor' }) });
  assert.equal(r.status, 201, r.body);
  return (JSON.parse(r.body) as { client_id: string }).client_id;
}

async function toConsent(h: H, clientId: string, redirect: string, gh: string): Promise<{ consent: Resp; cookie: string }> {
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: redirect, code_challenge: pkceChallenge(VERIFIER),
    code_challenge_method: 'S256', state: 'st', scope: 'zeusi.read offline_access', resource: RESOURCE,
  });
  const a = await send(h.port, { path: `/authorize?${q}`, headers: { 'fly-client-ip': '203.0.113.9' } });
  assert.equal(a.status, 302);
  const cookie = String((a.headers['set-cookie'] as string[])[0]).split(';')[0]!;
  const consent = await send(h.port, { path: `/oauth/github/callback?code=${gh}&state=${loc(a).searchParams.get('state')}`, headers: { cookie, 'fly-client-ip': '203.0.113.9' } });
  assert.equal(consent.status, 200, consent.body);
  return { consent, cookie };
}
const post = (h: H, cookie: string, fields: Record<string, string>) =>
  send(h.port, { method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie, 'fly-client-ip': '203.0.113.9' }, body: form(fields) });

async function exchange(h: H, clientId: string, redirect: string, code: string): Promise<void> {
  const r = await send(h.port, { method: 'POST', path: '/token', headers: FORM, body: form({ grant_type: 'authorization_code', code, redirect_uri: redirect, client_id: clientId, code_verifier: VERIFIER, resource: RESOURCE }) });
  assert.equal(r.status, 200, r.body);
}

// ---------------------------------------------------------------------------

test('formActionSources: the redirect origin plus its known hops; Cursor adds the apex host; others and loopback add nothing', () => {
  // Mutant: drop `hops` from the Cursor entry -> red here and in both flows below.
  assert.deepEqual(formActionSources(CURSOR_CALLBACK), ['https://www.cursor.com', 'https://cursor.com']);
  assert.deepEqual(formActionSources(CLAUDE_CALLBACK), ['https://claude.ai']);
  assert.deepEqual(formActionSources('http://127.0.0.1:8787/callback'), ['http://127.0.0.1:8787']);
  assert.deepEqual(formActionSources('http://localhost/'), ['http://localhost']);
  for (const e of EXACT_REDIRECTS) {
    const s = formActionSources(e.uri);
    assert.equal(s[0], new URL(e.uri).origin, `${e.client}: its own origin first`);
    assert.equal(new Set(s).size, s.length, `${e.client}: no duplicate source`);
    for (const h of e.hops ?? []) assert.match(h, /^https:\/\/[a-z0-9.-]+$/, `${e.client}: a hop is a bare https origin`);
  }
});

test('Cursor, non-member, passkey enroll then unlock: every consent page lets the browser follow www.cursor.com -> cursor.com; the code reaches /token', async () => {
  const h = await hosted();
  try {
    const c = await register(h, CURSOR_CALLBACK);
    const pageOrigin = `http://127.0.0.1:${h.port}`;
    // 1) the personal + passkey page
    const s = await toConsent(h, c, CURSOR_CALLBACK, 'gh-h1');
    assert.match(csp(s.consent), /form-action 'self' https:\/\/www\.cursor\.com https:\/\/cursor\.com;/);
    const auth = new SoftAuthenticator({ credentialId: Buffer.from('hop-test-credential-1') });
    const e = await post(h, s.cookie, { txn: hidden(s.consent.body, 'txn'), csrf: hidden(s.consent.body, 'csrf'), decision: 'approve', ...enrollFields(auth, s.consent.body, ISSUER) });
    assert.equal(e.status, 200, e.body);
    // 2) the recovery-code page (the page the browser is on when it posts "continue")
    assert.match(csp(e), /form-action 'self' https:\/\/www\.cursor\.com https:\/\/cursor\.com;/);
    const cont = await post(h, s.cookie, { txn: hidden(e.body, 'txn'), csrf: hidden(e.body, 'csrf'), decision: 'approve' });
    assert.equal(cont.status, 302);
    assert.equal(loc(cont).origin, 'https://www.cursor.com');
    // What the browser does next: POST /oauth/consent -> 302 www.cursor.com -> 308 cursor.com, each hop checked.
    const chain = [new URL(`${pageOrigin}/oauth/consent`), loc(cont), CURSOR_HOP(loc(cont))];
    assert.ok(formActionAllowsChain(csp(e), pageOrigin, chain), 'the recovery page lets the browser reach cursor.com');
    assert.ok(!formActionAllowsChain(csp(e).replace(' https://cursor.com', ''), pageOrigin, chain), 'the pre-fix CSP blocks the 308 hop');
    await exchange(h, c, CURSOR_CALLBACK, loc(cont).searchParams.get('code')!);

    // 3) a later sign-in: the unlock page
    const s2 = await toConsent(h, c, CURSOR_CALLBACK, 'gh-h1');
    assert.match(s2.consent.body, /data-mode="unlock"/);
    assert.match(csp(s2.consent), /form-action 'self' https:\/\/www\.cursor\.com https:\/\/cursor\.com;/);
    const u = await post(h, s2.cookie, { txn: hidden(s2.consent.body, 'txn'), csrf: hidden(s2.consent.body, 'csrf'), decision: 'approve', ...unlockFields(auth, s2.consent.body, ISSUER) });
    assert.equal(u.status, 302, u.body);
    assert.ok(formActionAllowsChain(csp(s2.consent), pageOrigin, [new URL(`${pageOrigin}/oauth/consent`), loc(u), CURSOR_HOP(loc(u))]));
    await exchange(h, c, CURSOR_CALLBACK, loc(u).searchParams.get('code')!);
  } finally {
    await h.close();
  }
});

test('Cursor, Sovra member: the chooser page also allows the apex hop; a Claude sign-in keeps exactly its own origin', async () => {
  const h = await hosted();
  try {
    const c = await register(h, CURSOR_CALLBACK);
    const m = await toConsent(h, c, CURSOR_CALLBACK, 'gh-hm');
    assert.match(m.consent.body, /name="workspace" value="personal"/);
    assert.match(csp(m.consent), /form-action 'self' https:\/\/www\.cursor\.com https:\/\/cursor\.com;/);
    const claude = await register(h, CLAUDE_CALLBACK);
    const k = await toConsent(h, claude, CLAUDE_CALLBACK, 'gh-h2');
    assert.match(csp(k.consent), /form-action 'self' https:\/\/claude\.ai;/);
  } finally {
    await h.close();
  }
});
