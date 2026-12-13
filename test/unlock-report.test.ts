// Unlock-failure diagnostics (docs/plans/2026-12-04-unlock-failure-diagnostics.md): when the passkey step of the OAuth
// unlock page fails in the browser, the page says why in plain words, keeps the button for another try, puts the fixed
// failure category and two fixed hints into the recovery-code form, and reports them once to POST /oauth/unlock-report,
// which writes one unlock_passkey `failed` audit line and changes nothing of the sign-in.
//
//   A. The audit line and the one reading of client-sent values (src/enroll-audit.ts), as units.
//   B. The real hosted handler end to end (ephemeral 127.0.0.1 port, PGlite catalog, fake GitHub, temp dirs, a software
//      authenticator): the report, the sign-in that still works after it, every refusal, the whitelist, the caps, the
//      recovery line, the CSP.
//   C. The page script (CONSENT_SCRIPT) in a VM with a fake navigator.credentials and fetch.
// Every key, PRF output, DEK, credential id and code here is a TEST value made in this run. No live service is contacted.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { runInNewContext } from 'node:vm';
import type { Db } from '../src/db.ts';
import {
  buildEnrollAuditLine, ENROLL_AUDIT_ACTIONS, ENROLL_AUDIT_FIELDS, ENROLL_AUDIT_OUTCOMES, enrollAuditSink, UNLOCK_ATTACH, UNLOCK_FAIL_REASONS,
  UNLOCK_REFUSALS, UNLOCK_TRANSPORTS, unlockDiagnosis, type EnrollAuditEvent,
} from '../src/enroll-audit.ts';
import { Authenticator } from '../src/mcp-auth.ts';
import { createHostedHandler } from '../src/mcp-hosted.ts';
import { createMcpState, type McpDeps } from '../src/mcp-server.ts';
import { CLAUDE_CALLBACK, OAUTH_PATHS, OAuthServer, PATHS, pkceChallenge, TXN_TTL_MS, type OAuthLimits, type WrapCatalog } from '../src/mcp-oauth.ts';
import { ALLOWED_GITHUB_LOGINS, type GithubApi } from '../src/mcp-oauth-github.ts';
import { OAuthStore } from '../src/mcp-oauth-store.ts';
import {
  CONSENT_SCRIPT, CONSENT_SCRIPT_HASH, DOM_ERROR_REASONS, UNLOCK_APPROVE_WITHOUT, UNLOCK_FAIL_MESSAGES, UNLOCK_NEXT_TRY_OTHER_WAY, UNLOCK_REPORT_FIELDS,
  UNLOCK_REPORT_PATH, UNLOCK_REPORTS_PER_TXN, UNLOCK_SWITCH_REASONS,
} from '../src/mcp-oauth-views.ts';
import { RecoveryAttemptLimiter } from '../src/recovery-limit.ts';
import { TENANT_ID_RE } from '../src/tenant-ddl.ts';
import { TenantDirectory } from '../src/tenants.ts';
import { openSessionDek, parseRecoveryCode } from '../src/workspace-keys.ts';
import { ab, ADATA, b64u, CDJ, CSRF, fieldsOf, full, PLANTED, RAW_ID, rejected, resolved, runScript, settle, SIG, softGet, TXN, UNLOCK_ATTRS } from './helpers/consent-script.ts';
import { overclaims } from './helpers/overclaim.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { enrollFields, keysOf, SoftAuthenticator, unlockFields } from './helpers/soft-webauthn.ts';
import { asLogin, tenantTestDb } from './helpers/tenant-fixture.ts';

const ISSUER = 'https://mcp.zeusi.dev';
const RESOURCE = `${ISSUER}/mcp`;
const KEY = 'd'.repeat(48);
const DEK = Buffer.from('unlock-report-test-dek-012345678', 'utf8'); // 32 bytes, a TEST value
const VERIFIER = 'g'.repeat(50) + '-._~';
const IP = '203.0.113.40';
const NO_SCRIPT_CSP = (formAction: string) => `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'${formAction}; frame-ancestors 'none'; base-uri 'none'`;
const SCRIPT_CSP = `default-src 'none'; style-src 'unsafe-inline'; script-src ${CONSENT_SCRIPT_HASH}; connect-src 'self'; form-action 'self' https://claude.ai; frame-ancestors 'none'; base-uri 'none'`;
/** The two messages the owner gave word for word (required page, recovery form present). */
const OWNER_PRF_MISSING = "Your passkey app (like 1Password) can't unlock Zeusi. Use the passkey saved in Apple Passwords or Google Password Manager, or your recovery code below.";
const OWNER_NOT_ALLOWED = 'The passkey prompt was closed, timed out or refused. Try again, choose Other options in the prompt to pick another passkey or your phone, or use your recovery code below.';

// ================================================================================================ A. units

test('audit line: the field list and order; reason, attach and transport are null unless a reason from the closed set is given', () => {
  assert.deepEqual([...ENROLL_AUDIT_FIELDS], ['ts', 'request_id', 'tenant_id', 'action', 'outcome', 'count', 'reason', 'attach', 'transport']);
  assert.deepEqual([...UNLOCK_FAIL_REASONS], ['not_allowed', 'security', 'invalid_state', 'not_supported', 'abort', 'constraint', 'other_error', 'prf_missing', 'no_webauthn']);
  assert.deepEqual([...UNLOCK_ATTACH], ['platform', 'cross-platform', 'unknown']);
  assert.deepEqual([...UNLOCK_TRANSPORTS], ['internal', 'hybrid', 'usb', 'nfc', 'ble', 'unknown']);
  const tenantId = `zt_${'a'.repeat(26)}`;
  const line = (e: Partial<EnrollAuditEvent>) => JSON.parse(buildEnrollAuditLine({ requestId: null, tenantId, action: 'unlock_passkey', outcome: 'failed', ...e })) as Record<string, unknown>;
  const diag = { reason: 'not_allowed', attach: 'platform', transport: 'hybrid' } as const;
  assert.deepEqual(Object.keys(line({})), [...ENROLL_AUDIT_FIELDS]);
  assert.deepEqual([line({}).reason, line({}).attach, line({}).transport], [null, null, null], 'no diagnosis: null');
  assert.deepEqual([line({ diag }).reason, line({ diag }).attach, line({ diag }).transport], ['not_allowed', 'platform', 'hybrid']);
  // Only a failed passkey unlock (the page's report) and a recovery submit carry one.
  assert.equal(line({ action: 'unlock_recovery', outcome: 'ok', count: 2, diag }).reason, 'not_allowed');
  for (const [action, outcome] of [['unlock_passkey', 'ok'], ['enroll', 'failed'], ['enroll', 'ok'], ['unlock_passkey', 'unavailable']] as const) {
    assert.deepEqual([line({ action, outcome, diag }).reason, line({ action, outcome, diag }).attach], [null, null], `${action} ${outcome}`);
  }
  // The builder is the last gate: any value outside its closed set is null, never written (mutant: copy diag as is -> red).
  const cred = randomBytes(32).toString('base64url');
  const bad = (d: Record<string, unknown>) => line({ diag: d as never });
  assert.deepEqual([bad({ reason: cred, attach: 'platform', transport: 'usb' }).reason, bad({ reason: cred, attach: 'platform', transport: 'usb' }).attach], [null, null], 'no hint without a reason');
  assert.deepEqual([bad({ reason: 'abort', attach: cred, transport: 'x'.repeat(500) }).attach, bad({ reason: 'abort', attach: cred, transport: 'x'.repeat(500) }).transport], [null, null]);
  for (const d of [{ reason: 'NotAllowedError' }, { reason: '__proto__' }, { reason: 'toString' }, { reason: 5 }, 'not_allowed', 7, null]) {
    assert.equal(line({ diag: d as never }).reason, null, JSON.stringify(d));
  }
  const raw = buildEnrollAuditLine({ requestId: null, tenantId, action: 'unlock_passkey', outcome: 'failed', diag: { reason: cred, attach: cred, transport: cred } as never });
  assert.ok(!raw.includes(cred), 'a credential-shaped value never reaches the line');
});

test('audit line: a server refusal gate is kept only on a failed passkey unlock, never beside a browser reason, only from the closed set, with no hints', () => {
  const tenantId = `zt_${'a'.repeat(26)}`;
  const line = (e: Partial<EnrollAuditEvent>) => JSON.parse(buildEnrollAuditLine({ requestId: null, tenantId, action: 'unlock_passkey', outcome: 'failed', ...e })) as Record<string, unknown>;
  const gate = (e: Partial<EnrollAuditEvent>) => [line(e).reason, line(e).attach, line(e).transport];
  assert.deepEqual(gate({ refusal: 'counter_cas' }), ['counter_cas', null, null]);
  assert.deepEqual(gate({ refusal: 'verify_signature' }), ['verify_signature', null, null]);
  assert.deepEqual(gate({ refusal: 'counter_cas', diag: { reason: 'not_allowed', attach: 'platform', transport: 'hybrid' } }), ['not_allowed', 'platform', 'hybrid'], 'the browser report wins');
  assert.deepEqual(gate({ refusal: 'counter_cas', outcome: 'ok' }), [null, null, null], 'a success has no gate');
  assert.deepEqual(gate({ refusal: 'counter_cas', action: 'unlock_recovery' }), [null, null, null], 'a recovery line has no gate');
  assert.deepEqual(gate({ refusal: 'counter_cas', action: 'enroll' }), [null, null, null]);
  assert.deepEqual(gate({ refusal: 'a'.repeat(300) as never }), [null, null, null], 'a name outside the closed set is dropped (never a free string)');
  assert.deepEqual(gate({ refusal: 'verify_' as never }), [null, null, null]);
  assert.ok(UNLOCK_REFUSALS.every((r) => /^[a-z_]{1,40}$/.test(r)), 'names only');
  const browser = new Set<string>(UNLOCK_FAIL_REASONS);
  assert.ok(UNLOCK_REFUSALS.every((r) => !browser.has(r)), 'the server gates and the browser reasons never share a name');
});

test('unlockDiagnosis: no reason -> null; each value from its closed set; an unknown reason is other_error and an unknown hint unknown; never the sent string', () => {
  const m = (o: Record<string, string>) => unlockDiagnosis(new Map(Object.entries(o)));
  assert.equal(m({}), null);
  assert.equal(m({ reason: '', attach: 'platform' }), null, 'the empty hidden fields of a recovery form without a failure');
  for (const r of UNLOCK_FAIL_REASONS) assert.deepEqual(m({ reason: r }), { reason: r, attach: 'unknown', transport: 'unknown' });
  for (const a of UNLOCK_ATTACH) assert.equal(m({ reason: 'abort', attach: a })!.attach, a);
  for (const t of UNLOCK_TRANSPORTS) assert.equal(m({ reason: 'abort', transport: t })!.transport, t);
  const cred = randomBytes(48).toString('base64url');
  for (const v of ['NotAllowedError', 'NOT_ALLOWED', ' not_allowed', '__proto__', 'constructor', cred, 'x'.repeat(10_000)]) {
    assert.deepEqual(m({ reason: v, attach: v, transport: v }), { reason: 'other_error', attach: 'unknown', transport: 'unknown' }, v.slice(0, 20));
  }
});

// ===================================================================================== B. end to end

let db: Db;
before(async () => {
  db = await tenantTestDb({ writer: true });
});
after(async () => db.close());

/** u<n>: an ordinary GitHub identity; m<n>: a Sovra member (the first allowed login, read from the code, never spelled here). */
const github: GithubApi = {
  async exchange(code) { return /^[um][0-9]{1,8}$/.test(code) ? `ghtok-${code}` : null; },
  async identity(t) {
    const code = t.replace(/^ghtok-/, '');
    const n = Number(code.slice(1));
    if (!Number.isSafeInteger(n)) return null;
    return code.startsWith('m') ? { id: n, login: ALLOWED_GITHUB_LOGINS[0]!, verifiedEmails: [] } : { id: n, login: `diag-user-${n}`, verifiedEmails: [] };
  },
};

interface Calls { view: number; wraps: number; enroll: number; counter: number }
interface H {
  port: number; dir: TenantDirectory; calls: Calls; audit: string[]; auditFile: string; store: OAuthStore; clock: { t: number };
  close: () => Promise<void>;
}

const BIG: Partial<OAuthLimits> = {
  authorize: 10_000, callback: 10_000, consent: 10_000, token: 10_000, register: 10_000, registerGlobal: 10_000, revoke: 10_000,
  unlockReport: 10_000, signupPerIp: 10_000, signupGlobal: 10_000,
};

async function hosted(o: { mode: 'enroll' | 'on'; born: boolean; keys?: boolean; limits?: Partial<OAuthLimits> }): Promise<H> {
  const dir = new TenantDirectory({ connectAdmin: asLogin(db, 'zeusi_tenant_admin'), bornEncrypted: o.born });
  const root = safeMkdtemp(join(tmpdir(), 'zeusi-unlock-report-'));
  const calls: Calls = { view: 0, wraps: 0, enroll: 0, counter: 0 };
  const audit: string[] = [];
  const auditFile = join(root, '.zeusi', 'enroll-audit.jsonl');
  const clock = { t: Date.now() };
  const catalog: WrapCatalog = {
    encryptionView: (t) => { calls.view++; return dir.encryptionView(t); },
    wrapsFor: (t, k) => { calls.wraps++; return dir.wrapsFor(t, k); },
    enroll: (t, r) => { calls.enroll++; return dir.enroll(t, r); },
    advanceSignCount: (t, c, f, n) => { calls.counter++; return dir.advanceSignCount(t, c, f, n); },
  };
  const store = new OAuthStore({ hashKey: KEY, path: join(root, 'mcp-oauth.json'), now: () => clock.t });
  const server = new OAuthServer({
    issuer: ISSUER, githubClientId: 'Iv1.diagtest', github, signingKey: KEY, store, tenants: dir, workspaceWrite: false, now: () => clock.t,
    limits: { ...BIG, ...(o.limits ?? {}) },
    ...(o.keys === false ? {} : {
      keys: {
        mode: o.mode, catalog, limiter: new RecoveryAttemptLimiter({ hashKey: KEY, file: join(root, '.zeusi', 'recovery-attempts.json'), now: () => clock.t }),
        audit: enrollAuditSink({ log: (l) => audit.push(l), file: auditFile }), newDek: () => Buffer.from(DEK),
      },
    }),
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
  return { port, dir, calls, audit, auditFile, store, clock, close: () => new Promise((res) => srv.close(() => res())) };
}

interface Resp { status: number; headers: Record<string, string | string[] | undefined>; body: string }
function send(port: number, o: { method?: string; path: string; headers?: Record<string, string>; body?: string | undefined }): Promise<Resp> {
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
const hidden = (html: string, name: string, formId?: string) => new RegExp(`name="${name}" value="([^"]+)"`).exec(formId ? html.slice(html.indexOf(`id="${formId}"`)) : html)![1]!;
const csp = (r: Resp) => String(r.headers['content-security-policy']);

let nextUser = 7000;
interface Sign { body: string; status: number; headers: Resp['headers']; cookie: string; txn: string; csrf: string; clientId: string; gh: string; ip: string; state: string }

async function signIn(h: H, gh: string, ip = IP): Promise<Sign> {
  const r = await send(h.port, { method: 'POST', path: '/register', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [CLAUDE_CALLBACK], client_name: 'Diag' }) });
  const clientId = (JSON.parse(r.body) as { client_id: string }).client_id;
  const q = new URLSearchParams({
    response_type: 'code', client_id: clientId, redirect_uri: CLAUDE_CALLBACK, code_challenge: pkceChallenge(VERIFIER),
    code_challenge_method: 'S256', state: 'st', scope: 'zeusi.read offline_access', resource: RESOURCE,
  });
  const a = await send(h.port, { path: `/authorize?${q}`, headers: { 'fly-client-ip': ip } });
  assert.equal(a.status, 302, a.body);
  const cookie = String((a.headers['set-cookie'] as string[])[0]).split(';')[0]!;
  const state = new URL(String(a.headers.location)).searchParams.get('state')!;
  const c = await send(h.port, { path: `/oauth/github/callback?code=${gh}&state=${state}`, headers: { cookie, 'fly-client-ip': ip } });
  assert.equal(c.status, 200, c.body);
  return { body: c.body, status: c.status, headers: c.headers, cookie, txn: hidden(c.body, 'txn'), csrf: hidden(c.body, 'csrf'), clientId, gh, ip, state };
}

function post(h: H, s: Sign, fields: Record<string, string>, txn = s.txn, csrf = s.csrf): Promise<Resp> {
  return send(h.port, { method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie: s.cookie, 'fly-client-ip': s.ip }, body: new URLSearchParams({ txn, csrf, decision: 'approve', ...fields }).toString() });
}

/** The recovery-code form as the page posts it, with its three hidden fields as the script left them. */
function recover(h: H, s: Sign, code: string, diag: { reason: string; attach: string; transport: string }): Promise<Resp> {
  return send(h.port, {
    method: 'POST', path: '/oauth/consent', headers: { ...FORM, cookie: s.cookie, 'fly-client-ip': s.ip },
    body: new URLSearchParams({ txn: hidden(s.body, 'txn', 'zeusi-recover'), csrf: hidden(s.body, 'csrf', 'zeusi-recover'), enc: 'recover', ...diag, recovery: code, decision: 'approve' }).toString(),
  });
}

/** POST /oauth/unlock-report as the page's script sends it (txn and csrf of the page), plus `fields`. */
function report(h: H, s: Sign, fields: Record<string, string>, o: { cookie?: string | null; ip?: string } = {}): Promise<Resp> {
  const cookie = o.cookie === undefined ? s.cookie : o.cookie;
  return send(h.port, {
    method: 'POST', path: UNLOCK_REPORT_PATH, headers: { ...FORM, ...(cookie ? { cookie } : {}), 'fly-client-ip': o.ip ?? s.ip },
    body: new URLSearchParams({ txn: s.txn, csrf: s.csrf, ...fields }).toString(),
  });
}

async function exchange(h: H, s: Sign, r: Resp): Promise<string> {
  const code = new URL(String(r.headers.location)).searchParams.get('code')!;
  const t = await send(h.port, { method: 'POST', path: '/token', headers: FORM, body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: CLAUDE_CALLBACK, client_id: s.clientId, code_verifier: VERIFIER, resource: RESOURCE }).toString() });
  assert.equal(t.status, 200, t.body);
  return (JSON.parse(t.body) as { access_token: string }).access_token;
}

/** A new identity, enrolled with `auth` (verified): its sign-in name, workspace and the recovery code shown once. */
async function enrolledUser(h: H, auth: SoftAuthenticator): Promise<{ gh: string; tenant: string; code: string }> {
  const gh = `u${nextUser++}`;
  const s = await signIn(h, gh);
  const e = await post(h, s, enrollFields(auth, s.body, ISSUER));
  assert.equal(e.status, 200, e.body);
  const code = /id="zeusi-recovery-code">([^<]+)</.exec(e.body)![1]!;
  assert.ok(parseRecoveryCode(code));
  const cont = await post(h, s, {}, hidden(e.body, 'txn'), hidden(e.body, 'csrf'));
  assert.equal(cont.status, 302, cont.body);
  await exchange(h, s, cont);
  return { gh, tenant: (await h.dir.lookup(`github:${gh.slice(1)}`))!.tenantId, code };
}

const lines = (h: H) => h.audit.map((l) => JSON.parse(l) as Record<string, unknown>);
const pick = (l: Record<string, unknown>, keys: string[]) => Object.fromEntries(keys.map((k) => [k, l[k]]));
const DIAG_KEYS = ['tenant_id', 'action', 'outcome', 'count', 'reason', 'attach', 'transport'];

test('report (the owner case: born encrypted, unlock required): 204 with no body, one unlock_passkey failed line with the reason and hints, no catalog call; the sign-in is untouched and the passkey unlock still succeeds after it', async () => {
  const h = await hosted({ mode: 'on', born: true });
  try {
    const auth = new SoftAuthenticator();
    const { gh, tenant } = await enrolledUser(h, auth);
    const s = await signIn(h, gh);
    assert.deepEqual([keysOf(s.body).mode, keysOf(s.body).required], ['unlock', true]);
    const calls = { ...h.calls };
    const n0 = h.audit.length;
    const r = await report(h, s, { reason: 'prf_missing', attach: 'platform', transport: 'internal' });
    assert.equal(r.status, 204);
    assert.equal(r.body, '');
    assert.equal(r.headers['cache-control'], 'no-store');
    assert.equal(r.headers['set-cookie'], undefined, 'the browser binding stays');
    assert.deepEqual(h.calls, calls, 'the report reads no wrap, credential or counter (mutant: a catalog read in the handler -> red)');
    const added = lines(h).slice(n0);
    assert.equal(added.length, 1);
    assert.deepEqual(pick(added[0]!, DIAG_KEYS), { tenant_id: tenant, action: 'unlock_passkey', outcome: 'failed', count: null, reason: 'prf_missing', attach: 'platform', transport: 'internal' });
    // The same line reached the 0600 file on the volume.
    assert.equal(readFileSync(h.auditFile, 'utf8').trimEnd().split('\n').at(-1), h.audit.at(-1));
    // Not consumed: the passkey unlock on this very page still works (mutant: the report deletes the txn -> red).
    const u = await post(h, s, unlockFields(auth, s.body, ISSUER));
    assert.equal(u.status, 302, u.body);
    assert.deepEqual(openSessionDek(h.store, await exchange(h, s, u))!.dek, DEK, 'the grant opens the workspace key');
    assert.deepEqual(pick(lines(h).at(-1)!, DIAG_KEYS), { tenant_id: tenant, action: 'unlock_passkey', outcome: 'ok', count: null, reason: null, attach: null, transport: null });
    // The consent POST spent the sign-in: a report now is refused and writes nothing.
    const n1 = h.audit.length;
    assert.equal((await report(h, s, { reason: 'not_allowed' })).status, 400);
    assert.equal(h.audit.length, n1);
  } finally {
    await h.close();
  }
});

test('report, then the recovery code: the recovery submit still succeeds and its unlock_recovery line carries the reason and hints; empty hidden fields give nulls; unknown values are normalised; the recovery count is unchanged', async () => {
  const h = await hosted({ mode: 'on', born: true });
  try {
    const { gh, code } = await enrolledUser(h, new SoftAuthenticator());
    const s1 = await signIn(h, gh, '198.51.100.31');
    assert.equal((await report(h, s1, { reason: 'not_allowed', attach: 'unknown', transport: 'unknown' })).status, 204);
    const r1 = await recover(h, s1, code, { reason: 'not_allowed', attach: 'unknown', transport: 'unknown' });
    assert.equal(r1.status, 302, r1.body);
    assert.deepEqual(openSessionDek(h.store, await exchange(h, s1, r1))!.dek, DEK, 'mutant: the report consumes the txn -> red');
    // No failed passkey attempt: the page's hidden fields are empty.
    const s2 = await signIn(h, gh, '198.51.100.32');
    const r2 = await recover(h, s2, code, { reason: '', attach: '', transport: '' });
    assert.equal(r2.status, 302, r2.body);
    // Values the page never sends: normalised, never written as sent.
    const s3 = await signIn(h, gh, '198.51.100.33');
    const r3 = await recover(h, s3, code, { reason: 'NotAllowedError', attach: 'roaming', transport: 'smart-card' });
    assert.equal(r3.status, 302, r3.body);
    // A wrong code after a failed passkey step: refused as before, counted as before, the line names the step's reason.
    const s4 = await signIn(h, gh, '198.51.100.34');
    const sym = code.replace(/-/g, '');
    const typo = `${sym.slice(0, 3)}${sym[3] === 'A' ? 'B' : 'A'}${sym.slice(4)}`;
    const r4 = await recover(h, s4, typo, { reason: 'security', attach: 'cross-platform', transport: 'usb' });
    assert.equal(r4.status, 400);
    const rec = lines(h).filter((l) => l.action === 'unlock_recovery');
    assert.deepEqual(rec.map((l) => [l.outcome, l.count, l.reason, l.attach, l.transport]), [
      ['ok', 1, 'not_allowed', 'unknown', 'unknown'],
      ['ok', 2, null, null, null],
      ['ok', 3, 'other_error', 'unknown', 'unknown'],
      ['failed', 4, 'security', 'cross-platform', 'usb'],
    ], 'mutant: the recovery line drops the diagnosis -> red');
    for (const l of h.audit) assert.ok(!l.includes('NotAllowedError') && !l.includes('roaming') && !l.includes('smart-card'));
  } finally {
    await h.close();
  }
});

test('report refusals: no cookie, another browser, a wrong or empty CSRF, an unknown txn, no reason, any field but the five: the same 400 each, no audit line; malformed requests are refused by the form reader; the sign-in still works after all of them', async () => {
  const h = await hosted({ mode: 'on', born: true });
  try {
    const auth = new SoftAuthenticator();
    const { gh } = await enrolledUser(h, auth);
    const s = await signIn(h, gh);
    const other = await signIn(h, gh, '198.51.100.40');
    const n0 = h.audit.length;
    const calls = { ...h.calls };
    const refusals: Array<[string, Resp]> = [
      ['no cookie (mutant: no cookie binding -> red)', await report(h, s, { reason: 'not_allowed' }, { cookie: null })],
      ["another browser's cookie (mutant: no cookie binding -> red)", await report(h, s, { reason: 'not_allowed' }, { cookie: other.cookie })],
      ["another sign-in's CSRF (mutant: no CSRF check -> red)", await report(h, s, { reason: 'not_allowed', csrf: other.csrf })],
      ['an empty CSRF', await report(h, s, { reason: 'not_allowed', csrf: '' })],
      ['an unknown txn', await report(h, s, { reason: 'not_allowed', txn: randomBytes(32).toString('base64url') })],
      ['an over-long txn', await report(h, s, { reason: 'not_allowed', txn: 'x'.repeat(65) })],
      ['no reason', await report(h, s, {})],
      ['an empty reason', await report(h, s, { reason: '' })],
    ];
    for (const extra of ['prf', 'cred', 'recovery', 'sig', 'acdj', 'ad', 'challenge', 'message', 'enc', 'decision']) {
      refusals.push([`an extra field ${extra} (mutant: extra fields accepted -> red)`, await report(h, s, { reason: 'not_allowed', [extra]: 'QUFBQQ' })]);
    }
    for (const [name, r] of refusals) assert.equal(r.status, 400, name);
    assert.equal(new Set(refusals.map(([, r]) => `${r.status} ${r.headers['content-type']} ${r.body}`)).size, 1, 'every refusal is the same answer (no oracle for txn, cookie or CSRF)');
    // Malformed requests never reach the sign-in check.
    const raw = (o: { method?: string; ct?: string; body?: string }) => send(h.port, {
      method: o.method ?? 'POST', path: UNLOCK_REPORT_PATH, headers: { 'content-type': o.ct ?? FORM['content-type'], cookie: s.cookie, 'fly-client-ip': s.ip }, body: o.body,
    });
    const good = new URLSearchParams({ txn: s.txn, csrf: s.csrf, reason: 'not_allowed' }).toString();
    assert.equal((await raw({ method: 'GET' })).status, 405);
    assert.equal((await raw({ ct: 'application/json', body: JSON.stringify({ txn: s.txn, csrf: s.csrf, reason: 'not_allowed' }) })).status, 415);
    assert.equal((await raw({ ct: 'text/plain', body: good })).status, 415);
    assert.equal((await raw({ body: `${good}&reason=abort` })).status, 400, 'a repeated field');
    assert.equal((await raw({ body: `${good}&attach=${'p'.repeat(17 * 1024)}` })).status, 413, 'the form body cap');
    assert.equal(h.audit.length, n0, 'no audit line for any refusal');
    assert.deepEqual(h.calls, calls, 'no catalog call for any refusal');
    // The sign-in survived every refusal: its own report and its unlock still work.
    assert.equal((await report(h, s, { reason: 'not_allowed' })).status, 204);
    const u = await post(h, s, unlockFields(auth, s.body, ISSUER));
    assert.equal(u.status, 302, u.body);
  } finally {
    await h.close();
  }
});

test('report: only at an unlock page. A valid cookie and CSRF at the GitHub stage, an enroll page, the recovery-code page, a Sovra member\'s chooser page, a flag-off consent page, or after the sign-in expired: the same 400, no audit line', async () => {
  const hmac = (txn: string) => createHmac('sha256', KEY).update(`consent:${txn}`, 'utf8').digest('base64url');
  const h = await hosted({ mode: 'on', born: true });
  const off = await hosted({ mode: 'on', born: true, keys: false });
  try {
    const answers: Array<[string, Resp]> = [];
    // GitHub stage: the txn the authorize step made (the GitHub `state`), with this browser's cookie and its true CSRF value.
    const reg = await send(h.port, { method: 'POST', path: '/register', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ redirect_uris: [CLAUDE_CALLBACK] }) });
    const clientId = (JSON.parse(reg.body) as { client_id: string }).client_id;
    const a = await send(h.port, { path: `/authorize?${new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: CLAUDE_CALLBACK, code_challenge: pkceChallenge(VERIFIER), code_challenge_method: 'S256' })}`, headers: { 'fly-client-ip': IP } });
    const cookie = String((a.headers['set-cookie'] as string[])[0]).split(';')[0]!;
    const ghTxn = new URL(String(a.headers.location)).searchParams.get('state')!;
    answers.push(['GitHub stage', await send(h.port, { method: 'POST', path: UNLOCK_REPORT_PATH, headers: { ...FORM, cookie, 'fly-client-ip': IP }, body: new URLSearchParams({ txn: ghTxn, csrf: hmac(ghTxn), reason: 'abort' }).toString() })]);
    // An enroll page (no wrap yet) and, after enrolling, the recovery-code page (stage `continue`).
    const fresh = await signIn(h, `u${nextUser++}`);
    assert.equal(keysOf(fresh.body).mode, 'enroll');
    assert.equal(hmac(fresh.txn), fresh.csrf, "this test's CSRF value is the server's own: the GitHub stage above is refused for its stage alone");
    answers.push(['enroll page (mutant: no unlock-offer check -> red)', await report(h, fresh, { reason: 'abort' })]);
    const e = await post(h, fresh, enrollFields(new SoftAuthenticator(), fresh.body, ISSUER));
    assert.equal(e.status, 200, e.body);
    answers.push(['recovery-code page', await report(h, { ...fresh, txn: hidden(e.body, 'txn'), csrf: hidden(e.body, 'csrf') }, { reason: 'abort' })]);
    // A Sovra member's chooser page: no workspace and no offer yet.
    const member = await signIn(h, `m${nextUser++}`);
    assert.match(member.body, /name="workspace" value="work"/);
    answers.push(["Sovra member's chooser page", await report(h, member, { reason: 'abort' })]);
    // A flag-off server: its consent page has no passkey block at all.
    const plain = await signIn(off, `u${nextUser++}`);
    assert.doesNotMatch(plain.body, /zeusi-keys/);
    answers.push(['flag-off consent page (mutant: no unlock-offer check -> red)', await report(off, plain, { reason: 'abort' })]);
    // An unlock page whose sign-in expired.
    const { gh } = await enrolledUser(h, new SoftAuthenticator());
    const late = await signIn(h, gh);
    h.clock.t += TXN_TTL_MS + 1;
    answers.push(['expired sign-in', await report(h, late, { reason: 'abort' })]);
    for (const [name, r] of answers) assert.equal(r.status, 400, name);
    assert.equal(new Set(answers.map(([, r]) => r.body)).size, 1);
    assert.ok(lines(h).every((l) => l.reason === null), 'no report line');
    assert.deepEqual(off.audit, []);
  } finally {
    await h.close();
    await off.close();
  }
});

test('report whitelist: values the page never sends are normalised (other_error / unknown); a credential-id-shaped or long value never reaches the audit file; every line holds only allowed values', async () => {
  const h = await hosted({ mode: 'enroll', born: false });
  try {
    const auth = new SoftAuthenticator();
    const { gh } = await enrolledUser(h, auth);
    const credId = auth.credentialId.toString('base64url');
    const long = 'Z'.repeat(4000);
    const sent: Array<Record<string, string>> = [
      { reason: credId, attach: credId, transport: credId },
      { reason: long, attach: long, transport: long },
      { reason: 'NotAllowedError', attach: 'Platform', transport: 'HYBRID' },
      { reason: '__proto__', attach: 'constructor', transport: 'toString' },
    ];
    for (const f of sent) {
      const s = await signIn(h, gh);
      assert.equal((await report(h, s, f)).status, 204);
    }
    const reports = lines(h).filter((l) => l.reason !== null);
    assert.deepEqual(reports.map((l) => [l.reason, l.attach, l.transport]), sent.map(() => ['other_error', 'unknown', 'unknown']), 'mutant: the raw value kept -> red');
    const file = readFileSync(h.auditFile, 'utf8');
    for (const needle of [credId, long.slice(0, 64), 'NotAllowedError', 'Platform', 'HYBRID', '__proto__', 'constructor']) assert.ok(!file.includes(needle), `not in the file: ${needle.slice(0, 20)}`);
    // Every line of the file: exactly the fields, each value from its closed set or pattern.
    const allowed: Record<string, (v: unknown) => boolean> = {
      ts: (v) => typeof v === 'string' && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/.test(v),
      request_id: (v) => v === null || (typeof v === 'string' && /^[0-9a-f-]{1,64}$/i.test(v)),
      tenant_id: (v) => typeof v === 'string' && TENANT_ID_RE.test(v),
      action: (v) => (ENROLL_AUDIT_ACTIONS as readonly unknown[]).includes(v),
      outcome: (v) => (ENROLL_AUDIT_OUTCOMES as readonly unknown[]).includes(v),
      count: (v) => v === null || (typeof v === 'number' && Number.isSafeInteger(v)),
      reason: (v) => v === null || (UNLOCK_FAIL_REASONS as readonly unknown[]).includes(v),
      attach: (v) => v === null || (UNLOCK_ATTACH as readonly unknown[]).includes(v),
      transport: (v) => v === null || (UNLOCK_TRANSPORTS as readonly unknown[]).includes(v),
    };
    const fileLines = file.trimEnd().split('\n').map((l) => JSON.parse(l) as Record<string, unknown>);
    assert.ok(fileLines.length >= 5);
    for (const l of fileLines) {
      assert.deepEqual(Object.keys(l), [...ENROLL_AUDIT_FIELDS]);
      for (const [k, ok] of Object.entries(allowed)) assert.ok(ok(l[k]), `${k}: ${String(l[k]).slice(0, 40)}`);
    }
  } finally {
    await h.close();
  }
});

test('report caps: at most 3 lines per sign-in (the 4th is 429, no line) and a new sign-in has its own 3; the per-IP limit answers 429 with Retry-After; the server cap is the page\'s', async () => {
  assert.equal(UNLOCK_REPORTS_PER_TXN, 3);
  const h = await hosted({ mode: 'on', born: true, limits: { unlockReport: 6 } });
  try {
    const { gh } = await enrolledUser(h, new SoftAuthenticator());
    const s = await signIn(h, gh);
    const n0 = h.audit.length;
    const got: number[] = [];
    for (const reason of ['not_allowed', 'abort', 'security', 'other_error']) got.push((await report(h, s, { reason })).status);
    assert.deepEqual(got, [204, 204, 204, 429], 'mutant: no per-sign-in cap -> red');
    assert.deepEqual(lines(h).slice(n0).map((l) => l.reason), ['not_allowed', 'abort', 'security']);
    // A new sign-in from the same IP: its own 3, until the per-IP limit (6 per minute here) answers.
    const s2 = await signIn(h, gh);
    const per: Resp[] = [];
    for (let i = 0; i < 3; i++) per.push(await report(h, s2, { reason: 'abort' }));
    assert.deepEqual(per.map((r) => r.status), [204, 204, 429], 'the 7th report from this IP in the minute');
    assert.ok(Number(per[2]!.headers['retry-after']) > 0, 'mutant: the report route without the per-IP limiter -> red');
    // Another IP is not limited by this one.
    assert.equal((await report(h, s2, { reason: 'abort' }, { ip: '198.51.100.77' })).status, 204);
    assert.equal(lines(h).slice(n0).length, 6);
  } finally {
    await h.close();
  }
});

test('CSP: connect-src \'self\' only on a page that carries the consent script (unlock, enroll); the chooser, a flag-off consent page, the recovery-code page and an error page keep every request at default-src \'none\'; the served script matches its hash', async () => {
  const h = await hosted({ mode: 'on', born: true });
  const off = await hosted({ mode: 'on', born: true, keys: false });
  try {
    const { gh } = await enrolledUser(h, new SoftAuthenticator());
    const unlock = await signIn(h, gh);
    assert.equal(csp(unlock), SCRIPT_CSP, 'mutant: connect-src dropped -> red');
    const script = /<script>([\s\S]*?)<\/script>/.exec(unlock.body)![1]!;
    assert.equal(script, CONSENT_SCRIPT);
    assert.equal(`'sha256-${createHash('sha256').update(script, 'utf8').digest('base64')}'`, CONSENT_SCRIPT_HASH);
    const fresh = await signIn(h, `u${nextUser++}`);
    assert.equal(keysOf(fresh.body).mode, 'enroll');
    assert.equal(csp(fresh), SCRIPT_CSP);
    const e = await post(h, fresh, enrollFields(new SoftAuthenticator(), fresh.body, ISSUER));
    assert.equal(e.status, 200);
    assert.doesNotMatch(e.body, /<script/);
    assert.equal(csp(e), NO_SCRIPT_CSP(' https://claude.ai'), 'the recovery-code page (mutant: connect-src on every page -> red)');
    const err = await post(h, unlock, { enc: 'unlock' });
    assert.equal(err.status, 400);
    assert.equal(csp(err), NO_SCRIPT_CSP(''), 'an error page');
    const member = await signIn(h, `m${nextUser++}`);
    assert.equal(csp(member), NO_SCRIPT_CSP(' https://claude.ai'), "a Sovra member's chooser page");
    const plain = await signIn(off, `u${nextUser++}`);
    assert.equal(csp(plain), NO_SCRIPT_CSP(' https://claude.ai'), 'a flag-off consent page');
    for (const r of [e, err, member, plain] as Array<{ headers: Resp['headers'] }>) assert.doesNotMatch(String(r.headers['content-security-policy']), /connect-src/);
    // The route exists exactly once among the OAuth paths.
    assert.equal(PATHS.unlockReport, UNLOCK_REPORT_PATH);
    assert.equal(OAUTH_PATHS.filter((p) => p === UNLOCK_REPORT_PATH).length, 1);
  } finally {
    await h.close();
    await off.close();
  }
});

// ================================================================================== C. the page script

test('script messages: the owner\'s two texts word for word; every message names the recovery code, is plain, claims nothing and blames no one', () => {
  assert.equal(full('prf_missing'), OWNER_PRF_MISSING);
  assert.equal(full('not_allowed'), OWNER_NOT_ALLOWED);
  assert.deepEqual(Object.keys(UNLOCK_FAIL_MESSAGES).sort(), [...UNLOCK_FAIL_REASONS].sort(), 'one message per category');
  assert.deepEqual(Object.values(DOM_ERROR_REASONS).sort(), ['abort', 'constraint', 'invalid_state', 'not_allowed', 'not_supported', 'security']);
  for (const r of UNLOCK_FAIL_REASONS) {
    for (const m of [full(r), full(r) + UNLOCK_APPROVE_WITHOUT, `${UNLOCK_FAIL_MESSAGES[r][0]}.`]) {
      assert.deepEqual(overclaims(m), [], `${r}: no over-claim`);
      assert.doesNotMatch(m, /PRF|WebAuthn|DOMException|credential|authenticator|error|extension|\bRP\b|origin/i, `${r}: no jargon`);
      assert.doesNotMatch(m, /\byou (?:did|made|entered|typed|chose|picked)\b|\bwrong\b|mistake|\bfault\b|incorrect|invalid|failed to/i, `${r}: blames no one`);
    }
    assert.match(full(r), /recovery code below\.$/, `${r}: ends with the recovery code`);
    assert.ok(UNLOCK_FAIL_MESSAGES[r][0].length + UNLOCK_FAIL_MESSAGES[r][1].length <= 200, `${r}: short`);
  }
  for (const r of ['security', 'invalid_state', 'not_supported', 'no_webauthn', 'other_error', 'abort', 'constraint'] as const) {
    assert.equal(full(r).split(/[.!?](?:\s|$)/).filter(Boolean).length, 1, `${r}: one sentence`);
  }
  assert.ok(!CONSENT_SCRIPT.includes('.message'), 'the script never reads an error message');
});

test('script (unlock, required, recovery form): NotAllowedError -> the owner\'s message, the button back, one report with the fixed fields, the recovery fields filled; never the error text or a credential value', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(new DOMException(PLANTED, 'NotAllowedError')) });
  assert.ok(run.clicked);
  await run.click();
  // The first failure of this one-passkey page also says that the next press asks another way (test/unlock-prf-form.test.ts).
  assert.equal(run.status.textContent, OWNER_NOT_ALLOWED + UNLOCK_NEXT_TRY_OTHER_WAY);
  assert.equal(run.status.hidden, false);
  assert.equal(run.go.disabled, false, 'the button is back for another try');
  assert.equal(run.submitted, null);
  assert.equal(run.reports.length, 1);
  const r = run.reports[0]!;
  assert.equal(r.url, '/oauth/unlock-report');
  assert.deepEqual([r.init.method, r.init.keepalive, r.init.credentials], ['POST', true, 'same-origin']);
  assert.deepEqual(fieldsOf(r), { txn: TXN, csrf: CSRF, reason: 'not_allowed', attach: 'unknown', transport: 'unknown' });
  // Exactly the shared list, in its order: the one list the server takes (adding a field to it turns this red).
  assert.deepEqual([...UNLOCK_REPORT_FIELDS], ['txn', 'csrf', 'reason', 'attach', 'transport']);
  assert.deepEqual([...new URLSearchParams(String(r.init.body)).keys()], [...UNLOCK_REPORT_FIELDS]);
  assert.deepEqual([run.recover!.reason!.value, run.recover!.attach!.value, run.recover!.transport!.value], ['not_allowed', 'unknown', 'unknown']);
  assert.deepEqual([run.recover!.txn!.value, run.recover!.recovery!.value], ['', ''], 'nothing else of the recovery form is touched');
  for (const v of [run.status.textContent, String(r.init.body), ...Object.values(run.recover!).map((x) => x.value)]) assert.ok(!v.includes(PLANTED), 'never the error text');
  for (const k of ['cred', 'prf', 'acdj', 'ad', 'sig', 'enc']) assert.equal(run.consent[k]!.value, '', `${k} untouched`);
});

test('script (unlock): every DOMException name maps to its category and message; any other rejection is other_error', async () => {
  const cases: Array<[unknown, string]> = [
    ...Object.entries(DOM_ERROR_REASONS).map(([name, reason]) => [new DOMException(PLANTED, name), reason] as [unknown, string]),
    [new TypeError(PLANTED), 'other_error'], [new DOMException(PLANTED, 'UnknownError'), 'other_error'], [{ name: '__proto__' }, 'other_error'],
    [{ name: 'constructor' }, 'other_error'], [{ name: 'toString' }, 'other_error'], [{ name: 5 }, 'other_error'], [undefined, 'other_error'], [PLANTED, 'other_error'],
  ];
  for (const [err, reason] of cases) {
    const run = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(err) });
    await run.click();
    const note = (UNLOCK_SWITCH_REASONS as readonly string[]).includes(reason) ? UNLOCK_NEXT_TRY_OTHER_WAY : '';
    assert.equal(run.status.textContent, full(reason as keyof typeof UNLOCK_FAIL_MESSAGES) + note, `${String((err as { name?: unknown })?.name)}`);
    assert.equal(fieldsOf(run.reports[0]!).reason, reason, 'mutant: a name mapped to the wrong category -> red');
    assert.equal(run.recover!.reason!.value, reason);
    assert.equal(run.go.disabled, false);
  }
  assert.equal(full('security'), 'This browser blocked the passkey on this page; start the sign-in again in another browser, or use your recovery code below.');
});

test('script (unlock): get() resolves without a PRF result -> prf_missing, the owner\'s message, the attachment and first known transport as hints; no credential id, client data, signature or user handle is sent', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: resolved({ prf: false, attachment: 'cross-platform', transports: ['smart-card', 'hybrid', 'internal'] }) });
  await run.click();
  assert.equal(run.status.textContent, OWNER_PRF_MISSING + UNLOCK_NEXT_TRY_OTHER_WAY);
  assert.equal(run.go.disabled, false);
  assert.equal(run.submitted, null, 'nothing is submitted');
  assert.deepEqual(fieldsOf(run.reports[0]!), { txn: TXN, csrf: CSRF, reason: 'prf_missing', attach: 'cross-platform', transport: 'hybrid' });
  assert.deepEqual([run.recover!.reason!.value, run.recover!.attach!.value, run.recover!.transport!.value], ['prf_missing', 'cross-platform', 'hybrid']);
  const body = String(run.reports[0]!.init.body);
  for (const v of [RAW_ID, CDJ, ADATA, SIG, Buffer.from('user-handle')]) {
    for (const f of [b64u(v), v.toString('base64'), v.toString('hex')]) assert.ok(!body.includes(f), 'no response value in the report');
  }
  // Hints the browser does not give, or gives in a shape the page does not know: unknown.
  for (const [attachment, transports] of [[undefined, undefined], ['roaming', ['smart-card']], [5, 'usb'], ['platform', null]] as Array<[unknown, unknown]>) {
    const r = await runScript({ attrs: UNLOCK_ATTRS, get: resolved({ prf: false, attachment, transports }) });
    await r.click();
    const f = fieldsOf(r.reports[0]!);
    assert.deepEqual([f.reason, f.attach, f.transport], ['prf_missing', attachment === 'platform' ? 'platform' : 'unknown', 'unknown']);
  }
  const throwing = await runScript({ attrs: UNLOCK_ATTRS, get: async () => ({ ...(await resolved({ prf: false })()) as object, authenticatorAttachment: 'platform', response: { clientDataJSON: ab(CDJ), authenticatorData: ab(ADATA), signature: ab(SIG), getTransports: () => { throw new Error(PLANTED); } } }) });
  await throwing.click();
  assert.deepEqual(fieldsOf(throwing.reports[0]!), { txn: TXN, csrf: CSRF, reason: 'prf_missing', attach: 'platform', transport: 'unknown' });
});

test('script (unlock): the success path is unchanged: the form is filled and submitted, no report, the recovery fields stay empty', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: resolved({ prf: true, attachment: 'platform', transports: ['internal'] }) });
  await run.click();
  assert.equal((run.submitted as { id?: string } | null)?.id, 'zeusi-approve', 'submitted with the approve button');
  assert.deepEqual([run.consent.enc!.value, run.consent.cred!.value, run.consent.acdj!.value, run.consent.ad!.value, run.consent.sig!.value], ['unlock', b64u(RAW_ID), b64u(CDJ), b64u(ADATA), b64u(SIG)]);
  assert.equal(run.consent.prf!.value, b64u(Buffer.alloc(32, 0x44)));
  assert.equal(run.reports.length, 0, 'mutant: a report on success -> red');
  assert.deepEqual([run.recover!.reason!.value, run.recover!.attach!.value, run.recover!.transport!.value], ['', '', '']);
  assert.equal(run.status.hidden, true);
});

test('script (unlock): at most 3 reports per page, while every failure still shows its message and fills the fields; a missing, throwing or rejecting fetch changes nothing on the page', async () => {
  let n = 0;
  const names = ['NotAllowedError', 'AbortError', 'SecurityError', 'InvalidStateError', 'NotSupportedError'];
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: async () => { throw new DOMException(PLANTED, names[n++]!); } });
  for (let i = 0; i < names.length; i++) await run.click();
  assert.deepEqual(run.reports.map((r) => fieldsOf(r).reason), ['not_allowed', 'abort', 'security'], 'mutant: no page cap -> red');
  assert.equal(run.status.textContent, full('not_supported'), 'the last failure is shown');
  assert.equal(run.recover!.reason!.value, 'not_supported');
  for (const mode of ['missing', 'throws', 'rejects'] as const) {
    const r = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(new DOMException(PLANTED, 'NotAllowedError')), fetch: mode });
    await r.click();
    assert.equal(r.status.textContent, OWNER_NOT_ALLOWED + UNLOCK_NEXT_TRY_OTHER_WAY, mode);
    assert.equal(r.go.disabled, false, mode);
    assert.equal(r.recover!.reason!.value, 'not_allowed', mode);
    assert.equal(r.reports.length, mode === 'missing' ? 0 : 1, mode);
  }
});

test('script (unlock): no WebAuthn -> no_webauthn at load: its message, the button stays off, one report and the recovery fields filled', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, webauthn: false });
  assert.equal(run.clicked, false, 'no click handler without WebAuthn');
  assert.equal(run.go.disabled, true);
  assert.equal(run.status.textContent, full('no_webauthn'));
  assert.deepEqual(fieldsOf(run.reports[0]!), { txn: TXN, csrf: CSRF, reason: 'no_webauthn', attach: 'unknown', transport: 'unknown' });
  assert.equal(run.reports.length, 1);
  assert.equal(run.recover!.reason!.value, 'no_webauthn');
});

test('script (unlock): required vs not required as before (only a not-required page offers approve without unlocking); a page without the recovery form never names the recovery code', async () => {
  for (const [err, reason] of [[new DOMException(PLANTED, 'NotAllowedError'), 'not_allowed'], [new DOMException(PLANTED, 'SecurityError'), 'security']] as const) {
    const req = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(err) });
    await req.click();
    assert.doesNotMatch(req.status.textContent, /approve/i, `required page (${reason}): no approve without unlocking`);
    // The switch note (round 2) sits between the recovery clause and the approve-without sentence.
    const note = reason === 'not_allowed' ? UNLOCK_NEXT_TRY_OTHER_WAY : '';
    const notReq = await runScript({ attrs: { ...UNLOCK_ATTRS, 'data-required': '' }, get: rejected(err) });
    await notReq.click();
    assert.equal(notReq.status.textContent, full(reason) + note + UNLOCK_APPROVE_WITHOUT);
    const noForm = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(err), recoverForm: false });
    await noForm.click();
    assert.equal(noForm.status.textContent, `${UNLOCK_FAIL_MESSAGES[reason][0]}.${note}`);
    assert.doesNotMatch(noForm.status.textContent, /recovery/i);
    assert.equal(fieldsOf(noForm.reports[0]!).reason, reason, 'the report does not need the recovery form');
  }
  const prf = await runScript({ attrs: { ...UNLOCK_ATTRS, 'data-required': '' }, get: resolved({ prf: false }) });
  await prf.click();
  assert.equal(prf.status.textContent, OWNER_PRF_MISSING + UNLOCK_NEXT_TRY_OTHER_WAY + UNLOCK_APPROVE_WITHOUT);
});

test('script (enroll): a failure keeps today\'s messages and sends nothing', async () => {
  const attrs = { 'data-mode': 'enroll', 'data-rp': 'mcp.zeusi.dev', 'data-user': 'AQ', 'data-name': 'u', 'data-challenge': 'Ag', 'data-challenge2': 'Aw', 'data-salt': 'BA', 'data-required': 'yes' };
  const consent: Record<string, { value: string }> = Object.fromEntries(['txn', 'csrf', 'enc', 'cred', 'prf', 'att', 'cdj', 'acdj', 'ad', 'sig'].map((k) => [k, { value: '' }]));
  const reports: unknown[] = [];
  const handler: { click: (() => void) | null } = { click: null };
  const status = { textContent: '', hidden: true };
  const go = { disabled: false, addEventListener: (_: string, f: () => void) => { handler.click = f; } };
  runInNewContext(CONSENT_SCRIPT, {
    document: { getElementById: (id: string) => ({ 'zeusi-keys': { getAttribute: (n: string) => (attrs as Record<string, string>)[n] ?? null }, 'zeusi-consent': { elements: { namedItem: (n: string) => consent[n] }, requestSubmit: () => {} }, 'zeusi-keys-go': go, 'zeusi-approve': {}, 'zeusi-keys-status': status } as Record<string, unknown>)[id] ?? null },
    navigator: { credentials: { create: rejected(new DOMException(PLANTED, 'NotAllowedError')) } }, window: { PublicKeyCredential: function PKC() {} },
    atob: globalThis.atob, btoa: globalThis.btoa, Uint8Array, String, JSON, URLSearchParams, fetch: (...a: unknown[]) => { reports.push(a); return Promise.resolve({}); },
  });
  handler.click!();
  await settle();
  assert.equal(status.textContent, 'The passkey step did not complete. You can try again.');
  assert.equal(go.disabled, false);
  assert.deepEqual(reports, [], 'the enroll page never reports');
});

test('page and server agree: the report the served script builds, sent with a browser\'s content type, is taken (204, its line); the served recovery-code form carries the three fields, empty', async () => {
  const h = await hosted({ mode: 'on', born: true });
  try {
    const { gh, tenant } = await enrolledUser(h, new SoftAuthenticator());
    const s = await signIn(h, gh);
    const served = /<script>([\s\S]*?)<\/script>/.exec(s.body)![1]!;
    const tag = /<section id="zeusi-keys"[^>]*>/.exec(s.body)![0];
    const attrs = Object.fromEntries([...tag.matchAll(/ (data-[a-z0-9]+)="([^"]*)"/g)].map((m) => [m[1]!, m[2]!]));
    assert.deepEqual([attrs['data-mode'], attrs['data-required']], ['unlock', 'yes']);
    const run = await runScript({ script: served, attrs, txn: s.txn, csrf: s.csrf, get: rejected(new DOMException(PLANTED, 'NotAllowedError')) });
    await run.click();
    assert.equal(run.status.textContent, OWNER_NOT_ALLOWED + UNLOCK_NEXT_TRY_OTHER_WAY);
    assert.equal(run.reports.length, 1);
    const sent = run.reports[0]!;
    const n0 = h.audit.length;
    // What a browser sends for a URLSearchParams body (mutant: the form reader compares the content type exactly -> red).
    const r = await send(h.port, {
      method: String(sent.init.method), path: String(sent.url),
      headers: { 'content-type': 'application/x-www-form-urlencoded;charset=UTF-8', cookie: s.cookie, 'fly-client-ip': s.ip }, body: String(sent.init.body),
    });
    assert.equal(r.status, 204, r.body);
    assert.equal(h.audit.length, n0 + 1);
    assert.deepEqual(pick(lines(h).at(-1)!, DIAG_KEYS), { tenant_id: tenant, action: 'unlock_passkey', outcome: 'failed', count: null, reason: 'not_allowed', attach: 'unknown', transport: 'unknown' });
    const form = /<form method="post" action="\/oauth\/consent" id="zeusi-recover">([\s\S]*?)<\/form>/.exec(s.body)![1]!;
    const inputs = [...form.matchAll(/<input type="hidden" name="([a-z]+)" value="([^"]*)">/g)].map((m) => [m[1], m[1] === 'txn' || m[1] === 'csrf' ? 'set' : m[2]]);
    assert.deepEqual(inputs, [['txn', 'set'], ['csrf', 'set'], ['enc', 'recover'], ['reason', ''], ['attach', ''], ['transport', '']]);
  } finally {
    await h.close();
  }
});

// ======================================= D. the PRF request form against the real server (docs/plans/2026-12-04-signin-ux-round-2.md)

/** The served unlock page of `s` run in the VM: its own script, its own data attributes, its txn and CSRF value. */
async function servedRun(s: Sign, get: (opts: unknown) => Promise<unknown>) {
  const served = /<script>([\s\S]*?)<\/script>/.exec(s.body)![1]!;
  const tag = /<section id="zeusi-keys"[^>]*>/.exec(s.body)![0];
  const attrs = Object.fromEntries([...tag.matchAll(/ (data-[a-z0-9]+)="([^"]*)"/g)].map((m) => [m[1]!, m[2]!]));
  return runScript({ script: served, attrs, txn: s.txn, csrf: s.csrf, get });
}
/** The consent form as the script left it (every field the browser would post with the approve button). */
const formOf = (run: { consent: Record<string, { value: string }> }) => Object.fromEntries(Object.entries(run.consent).map(([k, v]) => [k, v.value]));

test('page and server agree (round 2): one stored passkey -> the served script asks prf.eval naming only that passkey; a passkey app that answers only that form (the reported 1Password case) unlocks the real server on the first press, and the grant opens the workspace key', async () => {
  const h = await hosted({ mode: 'on', born: true });
  try {
    const auth = new SoftAuthenticator();
    const { gh } = await enrolledUser(h, auth);
    const s = await signIn(h, gh);
    assert.equal(keysOf(s.body).creds.length, 1);
    const app = softGet(auth, ISSUER, (form) => form === 'eval');
    const run = await servedRun(s, app.get);
    await run.click();
    assert.deepEqual(app.forms, ['eval'], 'one prompt, the eval form (mutant: evalByCredential first -> this passkey app gives no PRF -> red)');
    assert.equal((run.submitted as { id?: string } | null)?.id, 'zeusi-approve');
    assert.equal(run.reports.length, 0);
    const u = await post(h, s, formOf(run));
    assert.equal(u.status, 302, `the same salt gives the same PRF output (mutant: eval with another salt -> 400): ${u.body.slice(0, 200)}`);
    assert.deepEqual(openSessionDek(h.store, await exchange(h, s, u))!.dek, DEK);
  } finally {
    await h.close();
  }
});

test('page and server agree (round 2): a passkey app that answers only evalByCredential: the first press (eval) gets no PRF result, the page says so and offers another way, sends one prf_missing report; the second press asks evalByCredential, says it is trying again another way, and unlocks the real server', async () => {
  const h = await hosted({ mode: 'on', born: true });
  try {
    const auth = new SoftAuthenticator();
    const { gh } = await enrolledUser(h, auth);
    const s = await signIn(h, gh);
    const app = softGet(auth, ISSUER, (form) => form === 'evalByCredential');
    const run = await servedRun(s, app.get);
    await run.click();
    assert.deepEqual(app.forms, ['eval']);
    assert.equal(run.submitted, null);
    assert.equal(run.status.textContent, OWNER_PRF_MISSING + UNLOCK_NEXT_TRY_OTHER_WAY);
    assert.deepEqual(run.reports.map((r) => fieldsOf(r).reason), ['prf_missing']);
    assert.equal(run.go.disabled, false, 'the button is back; nothing prompts again without a press');
    await settle();
    assert.equal(app.forms.length, 1, 'no automatic second prompt');
    await run.click();
    assert.deepEqual(app.forms, ['eval', 'evalByCredential'], 'mutant: no switch after prf_missing -> red');
    assert.equal(run.statusAtCall[1], 'Trying again another way.');
    assert.equal((run.submitted as { id?: string } | null)?.id, 'zeusi-approve');
    const u = await post(h, s, formOf(run));
    assert.equal(u.status, 302, u.body.slice(0, 200));
    assert.deepEqual(openSessionDek(h.store, await exchange(h, s, u))!.dek, DEK);
  } finally {
    await h.close();
  }
});
