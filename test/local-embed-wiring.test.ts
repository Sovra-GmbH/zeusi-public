// The meaning search wiring (docs/plans/2026-12-04-local-semantic-personal.md U6; R6, R7, R14): the startup token, the
// ONE embedder src/mcp.ts builds per process (write hook + sealed read route + startup line), and the REAL hosted
// handler (127.0.0.1, fake GitHub, PGlite, the real roles, writer login, B1 cache and index hook;
// test/helpers/hosted-tenants.ts) with the fake model. A FIXED test DEK. No network, no Neon, no model file.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { Db } from '../src/db.ts';
import type { EmbeddingsClient } from '../src/embeddings.ts';
import { localEmbedFromEnv, localEmbedStartupStatus } from '../src/local-embed.ts';
import { modelFilePath, type PinnedFile } from '../src/local-embed-model.ts';
import { PERSONAL_LEXICAL_NOTICE } from '../src/search.ts';
import { sealSessionWraps } from '../src/workspace-keys.ts';
import { TEST_DEK } from './helpers/c6-fixture.ts';
import { fakeEmbedder, type FakeEmbedder } from './helpers/fake-embedder.ts';
import { callTool, dcrClient, mcpPost, mintStatic, serviceHome, signIn, startTenantHosted, toolJson, type TenantHarness } from './helpers/hosted-tenants.ts';
import { safeTmpDir } from './helpers/safe-tmp.ts';
import { asOwner, tenantTestDb } from './helpers/tenant-fixture.ts';

const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

test('R14 startup token: off -> "off"; on with every pinned file in place -> "on"; a missing file or a changed byte -> "unavailable (<code>)", never a path', async () => {
  assert.equal(await localEmbedStartupStatus(localEmbedFromEnv({ ZEUSI_LOCAL_EMBED: 'off' })), 'off');
  const dir = safeTmpDir('zeusi-local-embed-status-');
  const local = localEmbedFromEnv({ ZEUSI_LOCAL_EMBED_DIR: dir });
  try {
    assert.equal(local.status, 'on');
    assert.equal(local.dir, dir);
    assert.equal(await localEmbedStartupStatus(local), 'unavailable (missing)', 'the real pins against an empty dir');
    const b = Buffer.from('{"model_type":"bert"}');
    const files: PinnedFile[] = [{ path: 'config.json', size: b.length, sha256: sha(b) }];
    mkdirSync(dirname(modelFilePath(dir, files[0]!)), { recursive: true });
    writeFileSync(modelFilePath(dir, files[0]!), b);
    assert.equal(await localEmbedStartupStatus(local, files), 'on');
    const c = Buffer.from(b);
    c[0] = c[0]! ^ 1;
    writeFileSync(modelFilePath(dir, files[0]!), c);
    const s = await localEmbedStartupStatus(local, files);
    assert.equal(s, 'unavailable (checksum)');
    assert.ok(!s.includes(dir));
  } finally {
    await local.embedder.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('src/mcp.ts: ONE embedder per process, from the switch, into the write hook (sealedIndexHook), the hosted handler (sealed read route) and the startup line', () => {
  const src = readFileSync(new URL('../src/mcp.ts', import.meta.url), 'utf8');
  assert.equal(src.match(/localEmbedFromEnv\(/g)?.length, 1, 'one embedder per process');
  assert.match(src, /const local = localEmbedFromEnv\(process\.env\);/);
  assert.match(src, /workspaceWriteSetup\(a, process\.env, connect, tenants\?\.router, \{[\s\S]{0,200}?\}, wsAudit, undefined, local\.embedder\);/);
  assert.match(src, /indexHook: sealedIndexHook\(embedder\)/);
  assert.match(src, /createHostedHandler\(\{[\s\S]{0,300}?localEmbed: local\.embedder,/);
  assert.match(src, /; local meaning search \$\{meaning\}\\n/);
});

let db: Db;
let h: TenantHarness;
/** The same server shape without the encryption flag: its sign-ups are born plain (enc_state off), as before C5. */
let hp: TenantHarness;
let fe: FakeEmbedder;
let workRead: string;
const spy = { factory: 0, embed: 0 };

before(async () => {
  db = await tenantTestDb({ writer: true });
  const read = await mintStatic('read');
  workRead = read.token;
  fe = fakeEmbedder();
  const spyClient = { embed: async () => { spy.embed++; throw new Error('never'); }, model: 'x', dims: 1536 } as unknown as EmbeddingsClient;
  // keysMode 'enroll': the test mints its session-wrapped grants directly (as test/c7a-read-route.test.ts does).
  h = await startTenantHosted({
    db, home: serviceHome(), tokensRows: [read.row], writer: 'on', flagOn: { newDek: () => Buffer.from(TEST_DEK), keysMode: 'enroll' },
    limits: { signupPerIp: 50, signupGlobal: 50 }, hostedLimits: { perToken: 100_000, global: 100_000 }, wsLimits: { preview: 50, commit: 50, sync: 50 },
    over: { embeddings: () => { spy.factory++; return spyClient; } }, localEmbed: fe.embedder,
  });
  hp = await startTenantHosted({
    db, home: serviceHome(), writer: 'on', limits: { signupPerIp: 50, signupGlobal: 50 }, hostedLimits: { perToken: 100_000, global: 100_000 },
    wsLimits: { preview: 50, commit: 50, sync: 50 }, over: { embeddings: () => { spy.factory++; return spyClient; } }, localEmbed: fe.embedder,
  });
});
after(async () => {
  await hp.close();
  await h.close();
  await fe.embedder.close();
  await db.close();
});

const call = async (tok: string, name: string, args: Record<string, unknown> = {}, on: TenantHarness = h) => toolJson(await mcpPost(on.port, tok, callTool(name, args)));
const tenantOf = (login: string, on: TenantHarness = h) => on.store.list().grants.filter((g) => g.login === login).at(-1)!.tenant;
/** A write grant of `t` (with C4 session wraps of the test DEK on the encrypted server, as /token issues after an enroll). */
async function writeGrant(t: string, login: string, subject: string, on: TenantHarness = h): Promise<string> {
  const clientId = await dcrClient(on);
  return on.store.createGrant({
    clientId, subject, login, tenant: t, workspaceWrite: true, ...(on === h ? { seal: (g, a, r) => sealSessionWraps(t, g, a, r, TEST_DEK, 1) } : {}),
  }).accessToken;
}
async function importDocs(tok: string, documents: Array<{ kind: 'markdown'; title: string; text: string }>, on: TenantHarness = h): Promise<void> {
  const p = await call(tok, 'zeusi_import_preview', { documents }, on);
  assert.equal(p.isError, false, p.text);
  const c = await call(tok, 'zeusi_import_commit', { preview_id: (p.json as { preview_id: string }).preview_id, confirm: true }, on);
  assert.equal(c.isError, false, c.text);
}
const md = (title: string, text: string) => ({ kind: 'markdown' as const, title, text });

test('hosted (R6, R7): a born-encrypted workspace\'s write embeds through the server\'s hook factory and its search is hybrid; a plain personal workspace stays word-only with its old notice; Sovra keeps its embeddings client; the local model never sees a plain or Sovra text', async () => {
  await signIn(h, 'gh-n11');
  const t = tenantOf('newbie-11');
  const tok = await writeGrant(t, 'newbie-11', 'github:5011');
  await importDocs(tok, [
    md('Team handbook', '# Leave\n\nVacation requests are approved by the team lead at least two weeks ahead.\n'),
    md('Operations', '# Builds\n\nThe build cache is cleared every Sunday night.\n'),
  ]);
  assert.equal(h.hookStats.vectorsEmbedded, 2, 'the write hook embedded both passages with the server\'s embedder');
  const s = await call(tok, 'zeusi_search', { query: 'who signs off on time off' });
  assert.equal(s.isError, false, s.text);
  assert.equal(s.json!['mode'], 'hybrid');
  assert.match((s.json!['hits'] as Array<{ text: string }>)[0]!.text, /^Vacation requests are approved/);
  assert.deepEqual(s.json!['coverage'], { passages: 2, indexed: 2 });
  // Meaning search ran (hybrid, then meaning only), every passage indexed: no notice, so nothing says this workspace
  // is searched by keyword (#79: PERSONAL_LEXICAL_NOTICE is the plain route's). Mutant: serve it here -> red.
  assert.equal(s.json!['notice'], undefined, 'hybrid meaning search: no notice');
  const v = await call(tok, 'zeusi_search', { query: 'who signs off on time off', hybrid: false });
  assert.equal(v.isError, false, v.text);
  assert.equal(v.json!['mode'], 'vector');
  assert.equal(v.json!['notice'], undefined, 'meaning-only search: no notice');

  await signIn(hp, 'gh-n12');
  const p = tenantOf('newbie-12', hp);
  const state = await asOwner(db, async () => (await db.query<{ s: string }>(`SELECT enc_state::text AS s FROM zeusi_tenants.tenants WHERE tenant_id = $1`, [p])).rows[0]!.s);
  assert.equal(state, 'off', 'born plain');
  const ptok = await writeGrant(p, 'newbie-12', 'github:5012', hp);
  await importDocs(ptok, [md('Plain memo', '# Plain\n\nThe greenhouse thermostat is set to nineteen degrees.\n')], hp);
  const seen = fe.worker.seen.length;
  const ps = await call(ptok, 'zeusi_search', { query: 'greenhouse thermostat' }, hp);
  assert.equal(ps.isError, false, ps.text);
  assert.equal(ps.json!['mode'], 'lexical');
  assert.equal(ps.json!['notice'], PERSONAL_LEXICAL_NOTICE, 'a plain personal workspace: searched by keyword, never a missing key (no API client: embeddings: () => null)');
  assert.equal((ps.json!['hits'] as unknown[]).length, 1);
  assert.equal(ps.json!['coverage'], undefined);
  assert.equal(spy.factory, 0, 'no personal request builds an embeddings API client');

  const so = await call(workRead, 'zeusi_search', { query: 'quarterly roadmap' });
  assert.equal(so.isError, false, so.text);
  assert.deepEqual(spy, { factory: 1, embed: 1 }, 'Sovra keeps its embeddings client path, unchanged');
  assert.equal(fe.worker.seen.length, seen, 'the local model saw nothing of the plain or the Sovra request');
  assert.ok(fe.worker.seen.every((x) => !/greenhouse|roadmap/i.test(x.text)));
});
