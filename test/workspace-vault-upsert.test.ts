// zeusi_vault_upsert (WorkspaceWrites.vaultUpsert): an unattended, idempotent batch of vault notes, each with its path,
// into the caller's OWN workspace, with no preview step; deleted paths mark exactly the listed imported notes removed.
// PGlite with the real migrations, the tenant logins and the writer login (test/helpers/tenant-fixture.ts). No network.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Db } from '../src/db.ts';
import { TenantDirectory, TenantRouter, TenantWriter, TENANT_WR_ROLE } from '../src/tenants.ts';
import type { WsAuditEvent } from '../src/workspace-audit.ts';
import { WORKSPACE_WRITE_CAPS, WorkspaceWriteRefused, WorkspaceWrites, workspaceVaultProfile } from '../src/workspace-write.ts';
import { DELETE_GUARD } from '../src/importers/vault.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { asLogin, asOwner, plantWork, tenantTestDb, WALLED } from './helpers/tenant-fixture.ts';
import { j, P, X0 } from './secret-fixtures.ts';

let db: Db;
let A: string;
let B: string;
let ww: WorkspaceWrites;
let root: string;
const clock = Date.parse('2026-12-03T08:00:00Z');
const audits: WsAuditEvent[] = [];
const FAKE_KEY = j(P.akia, X0(8));
const IBAN = ['CH93', '0076', '2011', '6238', '5295', '7'].join(' ');

before(async () => {
  db = await tenantTestDb({ writer: true });
  await plantWork(db);
  const dir = new TenantDirectory({ connectAdmin: asLogin(db, 'zeusi_tenant_admin') });
  const router = new TenantRouter({ connectRuntime: asLogin(db, 'zeusi_tenant_rt'), cacheMs: 0 });
  A = ((await dir.provision('github:801')) as { tenantId: string }).tenantId;
  B = ((await dir.provision('github:802')) as { tenantId: string }).tenantId;
  const writer = new TenantWriter({ connectWriter: asLogin(db, TENANT_WR_ROLE), check: (t) => router.check(t) });
  root = join(safeMkdtemp(join(tmpdir(), 'zeusi-vault-upsert-')), 'workspace-import');
  ww = new WorkspaceWrites({ workRoot: root, openWrite: (t) => writer.open(t), encState: (t) => router.encState(t), audit: (e) => audits.push(e), now: () => clock });
});
after(async () => {
  ww.close();
  await db.close();
});

const md = (body: string, fm = 'date: 2026-12-02') => `---\n${fm}\n---\n${body}\n`;
let grantSeq = 0;
const caller = (tenantId: string) => ({ tenantId, grantId: `grant-vu-${String(++grantSeq).padStart(4, '0')}`, subject: 'github:801', requestId: null });
type Row = { vault_path: string; scope: string; status: string; body: string };
const notesOf = (schema: string, where = 'true') => asOwner(db, async () =>
  (await db.query<Row>(`SELECT vault_path, scope::text AS scope, status, body FROM "${schema}".notes WHERE ${where} ORDER BY vault_path`)).rows);
const activeCount = (schema: string) => asOwner(db, async () => (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM "${schema}".notes WHERE status = 'active'`)).rows[0]!.n);
const workNotes = () => asOwner(db, async () => (await db.query<{ n: number }>('SELECT count(*)::int AS n FROM zeusi.notes')).rows[0]!.n);
const refusedWith = (msg: string | RegExp) => (e: unknown) => e instanceof WorkspaceWriteRefused && (typeof msg === 'string' ? e.message === msg : msg.test(e.message));
const lastAudit = () => audits.at(-1)!;

test('upsert: a batch is stored at import:<project>/<path> with its scope and no preview; sending it again changes nothing; a changed note is updated in place', async () => {
  const c = caller(A);
  const work0 = await workNotes();
  const b0 = (await notesOf(B)).length;
  const items = [
    { path: 'Work/ops/2026-12-02-workshop-speech.md', text: md('SYNTHETIC workshop speech vu-marker-1') },
    { path: 'Work/products/product/2026-12-02-plan.md', text: md('SYNTHETIC northbank plan vu-marker-2') },
    { path: 'CLIENT/knowledge-vault/x.md', text: md('SYNTHETIC client note vu-marker-3') },
    { path: 'Work/handbook/forward-deployed-engineers.md', text: md('SYNTHETIC fde vu-marker-4'), mtime: '2026-12-02T09:00:00+01:00' },
  ];
  const r1 = await ww.vaultUpsert(c, items, []);
  assert.equal(r1.status, 'ok');
  assert.equal(r1.saved, true);
  assert.deepEqual([r1.counts.inserted, r1.counts.updated, r1.counts.unchanged, r1.counts.errors], [4, 0, 0, 0]);
  const rows = await notesOf(A);
  assert.deepEqual(rows.map((x) => [x.vault_path, x.scope, x.status]), [
    ['import:client/CLIENT/knowledge-vault/x.md', 'client', 'active'],
    ['import:northbank/Work/products/product/2026-12-02-plan.md', 'product', 'active'],
    ['import:work/Work/handbook/forward-deployed-engineers.md', 'work', 'active'],
    ['import:work/Work/ops/2026-12-02-workshop-speech.md', 'work', 'active'],
  ]);
  assert.equal(lastAudit().action, 'vault_upsert');
  assert.equal(lastAudit().outcome, 'ok');

  const r2 = await ww.vaultUpsert(c, items, []);
  assert.deepEqual([r2.counts.inserted, r2.counts.updated, r2.counts.unchanged], [0, 0, 4], 'idempotent: same uri + sha256 is skipped');
  assert.equal((await notesOf(A)).length, 4);

  const changed = [{ ...items[0]!, text: md('SYNTHETIC workshop speech vu-marker-1 EDITED') }];
  const r3 = await ww.vaultUpsert(c, changed, []);
  assert.deepEqual([r3.counts.inserted, r3.counts.updated, r3.counts.unchanged], [0, 1, 0]);
  const after1 = await notesOf(A, `vault_path = 'import:work/Work/ops/2026-12-02-workshop-speech.md'`);
  assert.equal(after1.length, 1, 'updated in place, not duplicated');
  assert.match(after1[0]!.body, /EDITED/);

  assert.equal((await notesOf(B)).length, b0, 'another workspace is never touched');
  assert.equal(await workNotes(), work0, 'the Sovra schema is never touched');
});

test('deletes: only the listed imported notes are removed (text blanked); exact path only; a path that is not there is counted; a later upsert restores it', async () => {
  const c = caller(A);
  await ww.vaultUpsert(c, [
    { path: 'del/a.md', text: md('SYNTHETIC del a vu-del-a') },
    { path: 'a.md', text: md('SYNTHETIC top a vu-del-top') },
    { path: 'keep/a.md', text: md('SYNTHETIC keep a vu-del-keep') },
  ], []);
  const r = await ww.vaultUpsert(c, [], ['a.md', 'gone/never-there.md', 'a.md']);
  assert.deepEqual([r.counts.deleted, r.counts.deleted_not_found, r.counts.errors], [1, 1, 0], 'a repeated path counts once');
  const rows = await notesOf(A, `vault_path LIKE 'import:work/%a.md'`);
  const by = Object.fromEntries(rows.map((x) => [x.vault_path, x]));
  assert.equal(by['import:work/a.md']!.status, 'deleted');
  assert.equal(by['import:work/a.md']!.body, '');
  assert.equal(by['import:work/del/a.md']!.status, 'active', 'a note whose path ends the same is not removed');
  assert.equal(by['import:work/keep/a.md']!.status, 'active');
  const again = await ww.vaultUpsert(c, [], ['a.md']);
  assert.deepEqual([again.counts.deleted, again.counts.deleted_not_found], [0, 1], 'an already removed path is only counted');
  const back = await ww.vaultUpsert(c, [{ path: 'a.md', text: md('SYNTHETIC top a vu-del-top') }], []);
  assert.equal(back.counts.inserted + back.counts.updated, 1);
  assert.equal((await notesOf(A, `vault_path = 'import:work/a.md'`))[0]!.status, 'active', 'a later upsert of the same path restores it');
});

test('deletes find notes of every scope: the project folder comes from the vault\'s folder rules, as at the write', async () => {
  const c = caller(A);
  const paths = ['Work/products/product/vu-scope-del.md', 'CLIENT/knowledge-vault/vu-scope-del.md', 'Work/ops/vu-scope-del.md'];
  await ww.vaultUpsert(c, paths.map((path) => ({ path, text: md(`SYNTHETIC scope delete ${path.length}`) })), []);
  assert.equal((await notesOf(A, `vault_path LIKE '%vu-scope-del.md' AND status = 'active'`)).length, 3);
  const r = await ww.vaultUpsert(c, [], paths);
  assert.deepEqual([r.counts.deleted, r.counts.deleted_not_found], [3, 0]);
  assert.equal((await notesOf(A, `vault_path LIKE '%vu-scope-del.md' AND status = 'active'`)).length, 0);
});

test('deletes never reach synced (hq:) notes, nor another workspace', async () => {
  const c = caller(A);
  await ww.sync(c, [{ path: 'journal/2026-12-02-hq-keep.md', text: '---\nproject: journal\nkind: memory\ndate: 2026-12-02\ntitle: K\nsource: test\n---\nSYNTHETIC hq keep vu-hq\n' }], []);
  await ww.vaultUpsert(caller(B), [{ path: 'shared/same.md', text: md('SYNTHETIC b same vu-b') }], []);
  await ww.vaultUpsert(c, [{ path: 'shared/same.md', text: md('SYNTHETIC a same vu-a') }], []);
  const r = await ww.vaultUpsert(c, [], ['journal/2026-12-02-hq-keep.md', 'shared/same.md']);
  assert.deepEqual([r.counts.deleted, r.counts.deleted_not_found], [1, 1]);
  const hq = await notesOf(A, `vault_path LIKE 'hq:%'`);
  assert.deepEqual(hq.map((x) => x.status), ['active'], 'the synced note stays');
  assert.equal((await notesOf(B, `vault_path = 'import:work/shared/same.md'`))[0]!.status, 'active', 'the other workspace keeps its note');
});

test('filters: secrets, a credential file or folder name, a bank account, the walled name and a withheld entry are never stored and never echoed', async () => {
  const c = caller(A);
  const before0 = await activeCount(A);
  const items = [
    { path: 'f/entry-key.md', text: `---\ndate: 2026-12-02\n---\n## 2026-12-02\n\nkey ${FAKE_KEY}\n\n## 2026-12-03\n\nSYNTHETIC clean entry vu-f-clean\n` },
    { path: 'f/iban.md', text: md(`SYNTHETIC pay to ${IBAN} please vu-f-iban`) },
    { path: 'f/walled.md', text: md(`SYNTHETIC something about ${WALLED} here vu-f-walled`) },
    { path: `f/${FAKE_KEY}/cred-folder.md`, text: md('SYNTHETIC credential folder vu-f-folder') },
    { path: 'f/fm.md', text: `---\ndate: 2026-12-02\napi_key: ${FAKE_KEY}\n---\nSYNTHETIC body vu-f-fm\n` },
  ];
  const r = await ww.vaultUpsert(c, items, []);
  const answer = JSON.stringify(r) + JSON.stringify(audits.slice(-3));
  for (const leak of [FAKE_KEY, IBAN, WALLED, 'f/iban', 'cred-folder']) assert.ok(!answer.toLowerCase().includes(leak.toLowerCase()), 'never echoed');
  const stored = (await notesOf(A, `vault_path LIKE 'import:work/f/%'`)).map((x) => x.vault_path + x.body).join('\n');
  for (const leak of [FAKE_KEY, IBAN, WALLED]) assert.ok(!stored.includes(leak), 'never stored');
  assert.ok(!/vu-f-iban|vu-f-walled|vu-f-folder|vu-f-fm/.test(stored), 'the refused notes are not stored');
  assert.ok(r.counts.not_admitted + r.counts.quarantined + r.counts.withheld_entries > 0, 'the answer says something was held back');
  const paths = (await notesOf(A, `vault_path LIKE 'import:work/f/%'`)).map((x) => x.vault_path);
  assert.deepEqual(paths, ['import:work/f/entry-key.md', 'import:work/f/walled.md'], 'the whole-file refusals (bank account, credential names) store nothing; the entry-level ones keep only what is clean');
  assert.match(stored, /vu-f-clean/, 'the clean entry of the first file is kept');
  assert.ok(await activeCount(A) - before0 === 2);
});

test('refusals: an empty batch, too many notes or deletions, a bad path, a bad mtime, a path twice, a path in both lists; nothing is changed', async () => {
  const c = caller(A);
  const n0 = (await notesOf(A)).length;
  await assert.rejects(() => ww.vaultUpsert(c, [], []), refusedWith(/empty batch/));
  await assert.rejects(() => ww.vaultUpsert(c, Array.from({ length: WORKSPACE_WRITE_CAPS.vaultItems + 1 }, (_, i) => ({ path: `r/${i}.md`, text: md('x') })), []), refusedWith(/At most 100 notes per batch/));
  await assert.rejects(() => ww.vaultUpsert(c, [], Array.from({ length: WORKSPACE_WRITE_CAPS.vaultDeleted + 1 }, (_, i) => `r/${i}.md`)), refusedWith(/At most 200 deleted paths/));
  for (const bad of ['../x.md', '/abs.md', '.hidden/x.md', 'a/b.txt', 'a\\b.md', 'a/b#c.md', 'a:b.md', '']) {
    await assert.rejects(() => ww.vaultUpsert(c, [{ path: bad, text: md('x') }], []), (e) => e instanceof WorkspaceWriteRefused, `path ${JSON.stringify(bad)}`);
    await assert.rejects(() => ww.vaultUpsert(c, [], [bad]), (e) => e instanceof WorkspaceWriteRefused, `deleted ${JSON.stringify(bad)}`);
  }
  await assert.rejects(() => ww.vaultUpsert(c, [{ path: 'r/a.md', text: md('x'), mtime: 'yesterday' }], []), refusedWith(/mtime must be an ISO 8601/));
  await assert.rejects(() => ww.vaultUpsert(c, [{ path: 'r/a.md', text: md('x') }, { path: 'R/A.md', text: md('y') }], []), refusedWith(/twice in this batch/));
  await assert.rejects(() => ww.vaultUpsert(c, [{ path: 'r/a.md', text: md('x') }], ['r/a.md']), refusedWith(/both in notes and in deleted/));
  await assert.rejects(() => ww.vaultUpsert(c, [{ path: 'r/big.md', text: 'x'.repeat(WORKSPACE_WRITE_CAPS.vaultItemBytes + 1) }], []), refusedWith(/larger than 256 KiB/));
  assert.equal((await notesOf(A)).length, n0, 'nothing was changed');
  assert.equal(lastAudit().outcome, 'too_large');
});

test('deletion guard: a batch that would remove more than max(20, 25%) of the imported notes is refused whole', async () => {
  const c = caller(B);
  const items = Array.from({ length: 30 }, (_, i) => ({ path: `guard/n${i}.md`, text: md(`SYNTHETIC guard note ${i} vu-guard`) }));
  await ww.vaultUpsert(c, items, []);
  const active = await activeCount(B);
  const limit = Math.max(DELETE_GUARD.min, Math.floor(DELETE_GUARD.fraction * active));
  const tooMany = items.slice(0, limit + 1).map((x) => x.path);
  await assert.rejects(() => ww.vaultUpsert(c, [], tooMany), refusedWith(/Deletion guard/));
  assert.equal(await activeCount(B), active, 'nothing was removed');
  const ok = await ww.vaultUpsert(c, [], items.slice(0, limit).map((x) => x.path));
  assert.equal(ok.counts.deleted, limit);
});

test('the importer name is per workspace (own lock and ingest_runs rows) and no raw text stays on the work disk', () => {
  assert.equal(workspaceVaultProfile(A).importer, `workspace-vault:${A}`);
  assert.notEqual(workspaceVaultProfile(A).importer, workspaceVaultProfile(B).importer);
  for (const d of ['inbox', 'runs']) {
    let left: string[] = [];
    try { left = readdirSync(join(root, d)); } catch { /* never created */ }
    assert.deepEqual(left, [], `${d} is empty after the calls`);
  }
});

test('audit: one vault_upsert line per call (and per refusal), numbers only', () => {
  const lines = audits.filter((e) => e.action === 'vault_upsert');
  assert.ok(lines.length > 5);
  for (const e of lines) for (const [k, v] of Object.entries(e.counts ?? {})) assert.ok(typeof v === 'number' && Number.isFinite(v), `${k} is a number`);
});
