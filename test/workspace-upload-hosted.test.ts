// Bulk import, U6 (docs/plans/2026-12-01-bulk-import-preview.md KTD11, KTD12; AE1, AE3, AE5): the upload through the
// real hosted /mcp endpoint (127.0.0.1, FAKE GitHub, PGlite with the real roles and the writer login). Several
// zeusi_import_upload calls -> one zeusi_import_preview(upload_id) -> zeusi_import_commit -> zeusi_search cites the
// note by its folder path. Sovra credentials get 403; the request body cap still holds; folder standing rules stay off.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import type { Db } from '../src/db.ts';
import { MAX_BODY_BYTES } from '../src/mcp-hosted.ts';
import { PREVIEW_ONE_INPUT } from '../src/mcp-server.ts';
import { callTool, IDENTITIES, mcpPost, mintStatic, serviceHome, signIn, startTenantHosted, toolJson, type TenantHarness } from './helpers/hosted-tenants.ts';
import { plantWork, tenantTestDb } from './helpers/tenant-fixture.ts';

let db: Db;
let h: TenantHarness;
let staticRead: string;
let staticWrite: string;

before(async () => {
  db = await tenantTestDb({ writer: true });
  await plantWork(db);
  const read = await mintStatic('read');
  const write = await mintStatic('write');
  staticRead = read.token;
  staticWrite = write.token;
  h = await startTenantHosted({
    db, home: serviceHome(), limits: { signupPerIp: 50, signupGlobal: 50 }, writer: 'on', tokensRows: [read.row, write.row],
    wsLimits: { preview: 100, commit: 100, sync: 50, upload: 4 }, hostedLimits: { perToken: 100_000, global: 100_000 },
  });
});
after(async () => {
  await h.close();
  await db.close();
});

type Note = { path: string; text: string; mtime?: string };
const jsonl = (notes: Note[]) => notes.map((n) => JSON.stringify(n)).join('\n') + '\n';
const md = (body: string, fm = 'date: 2026-11-10') => `---\n${fm}\n---\n${body}\n`;
const raw = (token: string, name: string, args: Record<string, unknown>) => mcpPost(h.port, token, callTool(name, args));
const call = async (token: string, name: string, args: Record<string, unknown>) => {
  const r = toolJson(await raw(token, name, args));
  assert.equal(r.isError, false, `${name}: ${r.text}`);
  return r.json!;
};

test('AE1 end to end: three upload calls, one preview, one commit; zeusi_search cites the note by its folder path', async () => {
  const u = await signIn(h, 'gh-n21');
  const u1 = await call(u.access, 'zeusi_import_upload', {
    bundle: jsonl([{ path: 'CLIENT/knowledge-vault/x.md', text: md('SYNTHETIC kestrelupload vault note') }]),
    bundle_2: jsonl([{ path: 'Work/products/product/y.md', text: md('SYNTHETIC northbank note') }]),
    bundle_3: jsonl([{ path: 'hq/northbank/2026-11-20-z.md', text: md('SYNTHETIC hq note', 'date: 2026-11-20') }]),
    bundle_4: jsonl([{ path: 'notes/a.md', text: md('SYNTHETIC note a') }]),
  });
  assert.equal(u1['status'], 'uploaded');
  const id = u1['upload_id'] as string;
  await call(u.access, 'zeusi_import_upload', { upload_id: id, bundle: jsonl([{ path: 'notes/b.md', text: md('SYNTHETIC note b') }]) });
  const u3 = await call(u.access, 'zeusi_import_upload', { upload_id: id, bundle: jsonl([{ path: 'notes/c.md', text: md('SYNTHETIC note c') }]) });
  assert.deepEqual(u3['upload'], { calls: 3, notes: 6, admitted: 6, bytes: (u3['upload'] as { bytes: number }).bytes });
  const p = await call(u.access, 'zeusi_import_preview', { upload_id: id });
  assert.equal(p['status'], 'preview');
  assert.equal((p['counts'] as { notes: number }).notes, 6);
  const c1 = await call(u.access, 'zeusi_import_commit', { preview_id: p['preview_id'], confirm: true });
  assert.equal((c1['notes'] as { inserted: number }).inserted, 6);
  assert.equal(c1['workspace'], 'personal');
  const c2 = await call(u.access, 'zeusi_import_commit', { preview_id: p['preview_id'], confirm: true });
  assert.equal(c2['already_committed'], true);
  const s = await call(u.access, 'zeusi_search', { query: 'kestrelupload' });
  const uris = (s['hits'] as Array<{ source_uri: string }>).map((x) => x.source_uri);
  assert.ok(uris.some((x) => x.startsWith('import:client/CLIENT/knowledge-vault/x.md')), JSON.stringify(uris));
});

test('body: a call with more than 800 KB of notes fits the 1 MiB request; a request over 1 MiB gets 413 and runs nothing', async () => {
  const u = await signIn(h, 'gh-n22');
  const line = 'SYNTHETIC filler words for a large but ordinary note body here\n';
  const notes: Note[] = [];
  let bytes = 0;
  for (let i = 0; bytes < 820_000; i++) {
    const text = md(line.repeat(45));
    notes.push({ path: `big/n${String(i).padStart(4, '0')}.md`, text });
    bytes += Buffer.byteLength(text);
  }
  const body = JSON.stringify(callTool('zeusi_import_upload', { bundle: jsonl(notes) }));
  assert.ok(Buffer.byteLength(body) < MAX_BODY_BYTES && Buffer.byteLength(body) > 800_000, `${Buffer.byteLength(body)} bytes`);
  const r = await call(u.access, 'zeusi_import_upload', { bundle: jsonl(notes) });
  assert.deepEqual([(r['this_call'] as { notes: number }).notes, (r['this_call'] as { admitted: number }).admitted], [notes.length, notes.length]);
  const over = await raw(u.access, 'zeusi_import_upload', { bundle: jsonl([...notes, ...notes.map((n) => ({ ...n, path: `more/${n.path}` }))]) });
  assert.equal(over.status, 413);
});

test('AE5: Sovra credentials and a batch with an upload call get 403; nothing runs', async () => {
  // A Sovra member fixture picking the Sovra workspace on the chooser (by position, as test/workspace-write-hosted.test.ts does).
  const work = await signIn(h, Object.keys(IDENTITIES)[2]!, undefined, 'work');
  const args = { bundle: jsonl([{ path: 'notes/x.md', text: md('SYNTHETIC work attempt') }]) };
  for (const tok of [staticRead, staticWrite, work.access]) assert.equal((await raw(tok, 'zeusi_import_upload', args)).status, 403);
  const batch = await mcpPost(h.port, work.access, [callTool('zeusi_search', { query: 'x' }, 1), callTool('zeusi_import_upload', args, 2)]);
  assert.equal(batch.status, 403);
});

test('rate limit: the fifth upload call of a workspace in an hour gets 429 (limit 4 here); another workspace is unaffected', async () => {
  const u = await signIn(h, 'gh-n23');
  const v = await signIn(h, 'gh-n24');
  const one = (n: number) => ({ bundle: jsonl([{ path: `rl/n${n}.md`, text: md(`SYNTHETIC rate ${n}`) }]) });
  let id: string | undefined;
  for (let n = 0; n < 4; n++) {
    const r = await call(u.access, 'zeusi_import_upload', { ...(id ? { upload_id: id } : {}), ...one(n) });
    id = r['upload_id'] as string;
  }
  const r5 = await raw(u.access, 'zeusi_import_upload', { upload_id: id, ...one(5) });
  assert.equal(r5.status, 429);
  assert.match(String(r5.headers['retry-after']), /^[1-9][0-9]*$/);
  assert.equal((await raw(v.access, 'zeusi_import_upload', one(6))).status, 200);
  assert.ok(h.wsAudits.some((l) => /"action":"import_upload"/.test(l) && /"outcome":"rate_limited"/.test(l)));
});

test('zeusi_import_preview takes exactly one of documents or upload_id', async () => {
  const u = await signIn(h, 'gh-n25');
  for (const args of [{}, { documents: [{ kind: 'markdown', text: 'x\n' }], upload_id: 'A'.repeat(43) }]) {
    const r = toolJson(await raw(u.access, 'zeusi_import_preview', args));
    assert.equal(r.isError, true);
    assert.equal(r.text, PREVIEW_ONE_INPUT);
  }
});

const ruleNote = (locks: string[], marker: string | null) =>
  `---\ntitle: Ops rules\ndate: 2026-11-18\nlocks:\n${locks.map((l) => `  - ${JSON.stringify(l)}`).join('\n')}\n${marker === null ? '' : `standing_locks: ${marker}\n`}---\nWhy: SYNTHETIC.\n`;
const rulesTotal = (st: Record<string, unknown>) => (st['rules_total'] as { total: number }).total;

test('AE3, KTD12: an uploaded Work/ops note\'s locks are not standing by folder; only the strict marker makes one standing; Sovra startup unchanged', async () => {
  const workBefore = await call(staticRead, 'zeusi_startup', {});
  const importOne = async (token: string, text: string) => {
    const up = await call(token, 'zeusi_import_upload', { bundle: jsonl([{ path: 'Work/ops/rules.md', text }]) });
    const p = await call(token, 'zeusi_import_preview', { upload_id: up['upload_id'] });
    await call(token, 'zeusi_import_commit', { preview_id: p['preview_id'], confirm: true });
    return p;
  };
  const n = await signIn(h, 'gh-n26');
  const p1 = await importOne(n.access, ruleNote(['SYNTHETIC folder lock one', 'SYNTHETIC folder lock two'], null));
  assert.equal((p1['counts'] as { note_lock_rules: number }).note_lock_rules, 2);
  const st = await call(n.access, 'zeusi_startup', {});
  assert.equal(rulesTotal(st), 0, 'no standing rule from the folder');
  const ctx = await call(n.access, 'zeusi_context_for_task', { task: 'SYNTHETIC folder lock one' });
  assert.ok(JSON.stringify(ctx['items']).includes('SYNTHETIC folder lock one'), 'still a lock for a matching task');
  const m = await signIn(h, 'gh-n27');
  await importOne(m.access, ruleNote(['SYNTHETIC marked lock one', 'SYNTHETIC marked lock two'], '[2]'));
  const st2 = await call(m.access, 'zeusi_startup', {});
  assert.equal(rulesTotal(st2), 1);
  assert.deepEqual((st2['rules'] as Array<{ text: string }>).map((r) => r.text), ['SYNTHETIC marked lock two']);
  const workAfter = await call(staticRead, 'zeusi_startup', {});
  assert.deepEqual({ ...workAfter, generated_at: null }, { ...workBefore, generated_at: null }, 'Sovra: same output');
});

test('review r1 P2-3: revoking a connection drops its open upload, its tombstone and its upload preview at once (the session-end hook as src/mcp.ts wires it)', async () => {
  const mcpSrc = readFileSync(new URL('../src/mcp.ts', import.meta.url), 'utf8');
  assert.match(mcpSrc, /onSessionEnded: sessionEndHook\(cache, state, wws\.writes\),/, 'the server wires the workspace writes into the hook');
  const u = await signIn(h, 'gh-n28');
  const up = await call(u.access, 'zeusi_import_upload', { bundle: jsonl([{ path: 'revoke/a.md', text: md('SYNTHETIC revoke a') }]) });
  assert.equal((await call(u.access, 'zeusi_import_preview', { upload_id: up['upload_id'] }))['status'], 'preview');
  await call(u.access, 'zeusi_import_upload', { bundle: jsonl([{ path: 'revoke/b.md', text: md('SYNTHETIC revoke b') }]) });
  const w = h.writes as unknown as { uploads: Map<string, { grantId: string }>; previews: Map<string, { grantId: string }> };
  const grants = () => [...w.uploads.values(), ...w.previews.values()].map((x) => x.grantId);
  const held = grants();
  const before = h.ended.length;
  assert.ok(h.store.revokeClient(u.clientId));
  const ended = h.ended.slice(before).map((e) => e.grantId);
  assert.equal(ended.length, 1);
  assert.equal(held.filter((g) => g === ended[0]).length, 3, 'the tombstone, the open upload and the upload preview');
  assert.equal(grants().filter((g) => g === ended[0]).length, 0, 'all gone at once');
});
