// Bulk import, U4 + U5 (docs/plans/2026-12-01-bulk-import-preview.md): many notes uploaded over several calls into
// ONE preview, each note with its folder path, through the same filters; committed exactly once. PGlite with the
// real migrations, the tenant logins and the writer login (test/helpers/tenant-fixture.ts). No network.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Db } from '../src/db.ts';
import { MAX_TENANTS, TenantDirectory, TenantRouter, TenantWriter, TENANT_WR_ROLE } from '../src/tenants.ts';
import type { WsAuditEvent } from '../src/workspace-audit.ts';
import {
  COMMIT_RETRY, PREVIEW_TTL_MS, PREVIEW_UNKNOWN, UPLOAD_COMMITTED_TTL_MS, UPLOAD_DISK_FULL, UPLOAD_STORE_FULL, UPLOAD_TENANT_FULL, UPLOAD_TTL_MS, UPLOAD_UNKNOWN, UPLOAD_USED,
  WORKSPACE_LOCKED, WORKSPACE_WRITE_CAPS, WorkspaceWriteRefused, WorkspaceWrites,
} from '../src/workspace-write.ts';
import { defaultServeCheck } from '../src/mcp-wall.ts';
import { randomRunName } from '../src/run-dir.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { asLogin, asOwner, plantWork, WORK_MARKER, tenantTestDb, WALLED } from './helpers/tenant-fixture.ts';
import { j, P, X0 } from './secret-fixtures.ts';

let db: Db;
let A: string;
let B: string;
let ww: WorkspaceWrites;
let root: string;
let clock = Date.parse('2026-12-01T08:00:00Z');
let inject: ((d: Db) => Db) | null = null;
const audits: WsAuditEvent[] = [];
const FAKE_KEY = j(P.akia, X0(8));
const IBAN = ['CH93', '0076', '2011', '6238', '5295', '7'].join(' ');
const H = 3600_000;

before(async () => {
  db = await tenantTestDb({ writer: true });
  await plantWork(db);
  const dir = new TenantDirectory({ connectAdmin: asLogin(db, 'zeusi_tenant_admin') });
  const router = new TenantRouter({ connectRuntime: asLogin(db, 'zeusi_tenant_rt'), cacheMs: 0 });
  A = ((await dir.provision('github:701')) as { tenantId: string }).tenantId;
  B = ((await dir.provision('github:702')) as { tenantId: string }).tenantId;
  const writer = new TenantWriter({ connectWriter: asLogin(db, TENANT_WR_ROLE), check: (t) => router.check(t) });
  root = join(safeMkdtemp(join(tmpdir(), 'zeusi-upload-')), 'workspace-import');
  ww = new WorkspaceWrites({
    workRoot: root, openWrite: async (t) => {
      const d = await writer.open(t);
      return inject ? inject(d) : d;
    },
    encState: (t) => router.encState(t), audit: (e) => audits.push(e), now: () => clock,
  });
});
after(async () => {
  ww.close();
  await db.close();
});

type Note = { path: string; text: string; mtime?: string };
const jsonl = (notes: Note[]) => notes.map((n) => JSON.stringify(n)).join('\n') + '\n';
const bundles = (...groups: Note[][]) => groups.map((g, i) => ({ name: i === 0 ? 'bundle' : `bundle_${i + 1}`, text: jsonl(g) }));
const md = (body: string, fm = 'date: 2026-11-10') => `---\n${fm}\n---\n${body}\n`;
let grantSeq = 0;
const caller = (tenantId: string, grantId = `grant-up-${String(++grantSeq).padStart(4, '0')}`) => ({ tenantId, grantId, subject: 'github:701', requestId: null });
const notesOf = (schema: string, where = 'true') => asOwner(db, async () =>
  (await db.query<{ vault_path: string; source_uri: string; scope: string; status: string; note_date: string | null }>(
    `SELECT vault_path, source_uri, scope::text AS scope, status, note_date::text AS note_date FROM "${schema}".notes WHERE ${where} ORDER BY vault_path`)).rows);
const count = (schema: string) => asOwner(db, async () => (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM "${schema}".notes`)).rows[0]!.n);
const workNotes = () => asOwner(db, async () => (await db.query<{ n: number }>('SELECT count(*)::int AS n FROM zeusi.notes')).rows[0]!.n);
const kept = () => readdirSync(join(root, 'kept'));
const refusedWith = (msg: string | RegExp) => (e: unknown) => e instanceof WorkspaceWriteRefused && (typeof msg === 'string' ? e.message === msg : msg.test(e.message));
type Uploaded = Awaited<ReturnType<WorkspaceWrites['upload']>>;
type Received = { notes: number; admitted: number; quarantined_notes: number; skipped: number; deduped: number; dropped_by_filter: number; errors: number };
type Preview = Record<string, unknown> & { status: string; preview_id: string; counts: Record<string, number>; received: Received; items: Array<{ title: string; first_line: string; path?: string }> };
const previewOf = async (c: ReturnType<typeof caller>, id: string) => (await ww.previewUpload(c, id)) as Preview;
/** The workspace forgets its uploads and previews between tests that need a clean slate. */
const fresh = () => ww.close();

test('AE1, AE2, AE8: three calls (4, 1 and 2 bundles) fill one upload; one preview covers them; the commit stores each note at import:<project>/<path> with its scope, once', async () => {
  const c = caller(A);
  const work0 = await workNotes();
  const b0 = await count(B);
  const u1 = await ww.upload(c, bundles(
    [{ path: 'CLIENT/knowledge-vault/x.md', text: md('SYNTHETIC client x up-marker-1') }],
    [{ path: 'Work/products/product/y.md', text: md('SYNTHETIC northbank y') }],
    [{ path: 'hq/northbank/2026-11-20-z.md', text: md('SYNTHETIC hq z', 'date: 2026-11-20') }],
    [{ path: 'product/plan.md', text: md('SYNTHETIC top northbank plan') }, { path: 'notes/a.md', text: md('SYNTHETIC note a') }],
  ));
  assert.equal(u1.status, 'uploaded');
  assert.equal(u1.saved, false);
  assert.match(u1.upload_id, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual([u1.this_call.notes, u1.this_call.admitted, u1.upload.notes, u1.upload.calls], [5, 5, 5, 1]);
  const u2 = await ww.upload(c, bundles([{ path: 'notes/b.md', text: md('SYNTHETIC note b') }]), u1.upload_id);
  const u3 = await ww.upload(c, bundles([{ path: 'notes/c.md', text: md('SYNTHETIC note c') }], [{ path: 'CLIENT/knowledge-vault/w.md', text: md('SYNTHETIC client w') }]), u1.upload_id);
  assert.equal(u2.upload_id, u1.upload_id);
  assert.deepEqual([u3.upload.notes, u3.upload.admitted, u3.upload.calls], [8, 8, 3]);
  assert.equal(ww.pendingUploads(), 1);
  assert.equal(await count(A), 0, 'an upload saves nothing');

  const p = await previewOf(c, u1.upload_id);
  assert.equal(p.status, 'preview');
  assert.equal(p.counts.notes, 8);
  const r = p.received;
  assert.equal(r.notes, r.admitted + r.quarantined_notes + r.skipped + r.deduped + r.dropped_by_filter + r.errors, 'R7: the counts add up');
  assert.deepEqual(p['scopes'], { client: 2, product: 2, work: 4 });
  assert.deepEqual((p['folders'] as Array<{ folder: string; notes: number }>).find((f) => f.folder === 'CLIENT'), { folder: 'CLIENT', notes: 2 });
  assert.ok(p.items.some((i) => i.path === 'CLIENT/knowledge-vault/x.md' && /up-marker-1/.test(i.first_line)), 'items name their path');
  assert.match(String(p['expires_at']), /^2026-12-02T08:00:00/, '24 hours');
  assert.match(String(p['next']), /expires by itself in 24 hours/);

  const r1 = await ww.commit(c, p.preview_id);
  assert.equal(r1.already_committed, false);
  assert.equal(r1.notes.inserted, p.counts.notes, 'exactly what the preview said');
  const rows = await notesOf(A);
  assert.deepEqual(rows.map((x) => [x.vault_path, x.scope]), [
    ['import:client/CLIENT/knowledge-vault/w.md', 'client'],
    ['import:client/CLIENT/knowledge-vault/x.md', 'client'],
    ['import:northbank/Work/products/product/y.md', 'product'],
    ['import:work/hq/northbank/2026-11-20-z.md', 'work'],
    ['import:work/notes/a.md', 'work'],
    ['import:work/notes/b.md', 'work'],
    ['import:work/notes/c.md', 'work'],
    ['import:work/product/plan.md', 'product'],
  ]);
  assert.ok(rows.every((x) => x.source_uri === x.vault_path));
  const r2 = await ww.commit(c, p.preview_id);
  assert.equal(r2.already_committed, true);
  assert.equal(await count(A), 8, 'a repeat saves nothing');
  assert.equal(await count(B), b0);
  assert.equal(await workNotes(), work0);
  await asOwner(db, async () => {
    assert.ok((await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM zeusi.notes WHERE body LIKE '%' || $1 || '%'`, [WORK_MARKER])).rows[0]!.n > 0, 'Sovra rows intact');
    assert.equal((await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM zeusi.notes WHERE body LIKE '%up-marker-1%'`)).rows[0]!.n, 0, 'never in Sovra');
  });
  assert.deepEqual(kept(), [], 'a final commit removes the sealed parts');
  fresh();
});

test('AE4: another grant, another workspace, a malformed or an unknown upload_id get one static text; the upload does not change', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'notes/one.md', text: md('SYNTHETIC one') }]));
  const add = bundles([{ path: 'notes/two.md', text: md('SYNTHETIC two') }]);
  for (const [who, id] of [
    [caller(A), u.upload_id], // same workspace, another grant
    [caller(B), u.upload_id], // another workspace
    [c, 'A'.repeat(43)], // unknown
    [c, `${u.upload_id}x`], // malformed
    [{ ...caller(B), tenantId: A }, u.upload_id], // B's grant claiming A
    [{ ...c, tenantId: B }, u.upload_id], // the same grant, another workspace (review r1 P2-1)
  ] as const) {
    await assert.rejects(ww.upload(who, add, id), refusedWith(UPLOAD_UNKNOWN));
    await assert.rejects(ww.previewUpload(who, id), refusedWith(UPLOAD_UNKNOWN));
  }
  const again = await ww.upload(c, add, u.upload_id);
  assert.deepEqual([again.upload.notes, again.upload.calls], [2, 2], 'the refused calls changed nothing');
  fresh();
});

test('AE5: tenant work is refused before anything is written', async () => {
  const before0 = { kept: kept().length, inbox: readdirSync(join(root, 'inbox')).length, runs: readdirSync(join(root, 'runs')).length };
  const work = { tenantId: 'work', grantId: 'grant-work-aaaaaaaaaaaa', subject: null, requestId: null };
  assert.throws(() => ww.upload(work, bundles([{ path: 'notes/x.md', text: md('SYNTHETIC work write') }])), /not a workspace id/);
  assert.throws(() => ww.previewUpload(work, 'A'.repeat(43)), /not a workspace id/);
  assert.deepEqual({ kept: kept().length, inbox: readdirSync(join(root, 'inbox')).length, runs: readdirSync(join(root, 'runs')).length }, before0);
});

test('AE9: caps and bad input refuse the whole call with an actionable text; earlier calls stay', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'uploadNotes' | 'uploadBytes', number>;
  const saved = { ...caps };
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'Notes/one.md', text: md('SYNTHETIC one') }]));
  const id = u.upload_id;
  try {
    const big = 'x'.repeat(WORKSPACE_WRITE_CAPS.uploadCallBytes);
    await assert.rejects(ww.upload(c, bundles([{ path: 'notes/big.md', text: big }]), id), refusedWith(/at most 1000 KB of bundles/));
    await assert.rejects(ww.upload(c, [{ name: 'bundle', text: 'not json\n' }], id), refusedWith(/^bundle line 1: not valid JSON/));
    await assert.rejects(ww.upload(c, bundles([{ path: 'Notes/d.md', text: 'a' }, { path: 'NOTES/D.md', text: 'b' }]), id), refusedWith(/^bundle line 2: this path is twice in this call/));
    await assert.rejects(ww.upload(c, bundles([{ path: 'notes/one.md', text: 'other text' }]), id), refusedWith(/already in this upload with other text/), 'same key, other case');
    await assert.rejects(ww.upload(c, bundles([{ path: 'Notes/one.md', text: 'other text' }]), id), refusedWith(/^bundle line 1: this path is already in this upload with other text/));
    await assert.rejects(ww.upload(c, bundles([{ path: 'notes/new.md', text: md('SYNTHETIC') }]), id), refusedWith(/other upper or lower case/), 'one spelling per folder');
    caps.uploadNotes = 2;
    await assert.rejects(ww.upload(c, bundles([{ path: 'Notes/b.md', text: md('b') }, { path: 'Notes/c.md', text: md('c') }]), id), refusedWith(/at most 2 notes/));
    caps.uploadNotes = saved.uploadNotes;
    caps.uploadBytes = 100;
    await assert.rejects(ww.upload(c, bundles([{ path: 'Notes/b.md', text: 'y'.repeat(90) }]), id), refusedWith(/at most 0\.0001 MB/));
  } finally {
    Object.assign(caps, saved);
  }
  const ok = await ww.upload(c, bundles([{ path: 'Notes/b.md', text: md('SYNTHETIC b') }]), id);
  assert.deepEqual([ok.upload.notes, ok.upload.calls], [2, 2], 'refused calls added nothing');
  assert.ok(audits.slice(-12).some((a) => a.action === 'import_upload' && a.outcome === 'too_large'));
  fresh();
});

test('KD3 and resends: a new upload replaces the workspace\'s open one (and says so); a resent call adds nothing', async () => {
  const c = caller(A);
  const first = await ww.upload(c, bundles([{ path: 'notes/r1.md', text: md('SYNTHETIC r1') }, { path: 'notes/r2.md', text: md('SYNTHETIC r2') }]));
  const call = bundles([{ path: 'notes/r3.md', text: md('SYNTHETIC r3') }]);
  const once = await ww.upload(c, call, first.upload_id);
  const twice = await ww.upload(c, call, first.upload_id);
  assert.deepEqual([once.upload.notes, twice.upload.notes, twice.this_call.already_uploaded, twice.this_call.notes], [3, 3, 1, 0]);
  const second = await ww.upload(caller(A), bundles([{ path: 'notes/s1.md', text: md('SYNTHETIC s1') }]));
  assert.deepEqual(second.replaced_upload, { notes: 3 });
  await assert.rejects(ww.upload(c, call, first.upload_id), refusedWith(UPLOAD_UNKNOWN));
  assert.equal(ww.pendingUploads(), 1);
  // Another workspace's upload is never replaced.
  const b = await ww.upload(caller(B), bundles([{ path: 'notes/b1.md', text: md('SYNTHETIC b1') }]));
  assert.equal(b.replaced_upload, undefined);
  assert.equal(ww.pendingUploads(), 2);
  fresh();
});

test('mtime keeps a note\'s real day when its frontmatter has no date', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'dated/no-date.md', text: '# A note without a date\n\nSYNTHETIC dated body\n', mtime: '2025-03-04T10:00:00+01:00' }]));
  const p = await previewOf(c, u.upload_id);
  await ww.commit(c, p.preview_id);
  assert.deepEqual((await notesOf(A, `vault_path = 'import:work/dated/no-date.md'`)).map((x) => x.note_date), ['2025-03-04']);
  fresh();
});

test('KTD6: a sealed-route workspace this connection cannot unlock is refused at the first upload call (WORKSPACE_LOCKED), before any file is kept', async () => {
  const r = join(safeMkdtemp(join(tmpdir(), 'zeusi-upload-locked-')), 'workspace-import');
  const seen: WsAuditEvent[] = [];
  const store = new WorkspaceWrites({
    workRoot: r, openWrite: () => Promise.reject(new Error('never opened')), encState: async () => ({ status: 'active', encState: 'on' }), audit: (e) => seen.push(e), now: () => clock,
  });
  try {
    await assert.rejects(store.upload(caller(A), bundles([{ path: 'notes/x.md', text: md('SYNTHETIC locked') }])), refusedWith(WORKSPACE_LOCKED));
    assert.deepEqual([readdirSync(join(r, 'kept')), readdirSync(join(r, 'runs')), readdirSync(join(r, 'inbox'))], [[], [], []]);
    assert.deepEqual([seen.at(-1)?.action, seen.at(-1)?.outcome], ['import_upload', 'refused']);
    assert.equal(store.pendingUploads(), 0);
  } finally {
    store.close();
  }
});

test('R4, R5, AE6: an upload lasts 24 hours; its preview lasts 24 hours from the preview; expired files go', async () => {
  const c = caller(A);
  const t0 = clock;
  const u = await ww.upload(c, bundles([{ path: 'ttl/a.md', text: md('SYNTHETIC ttl a') }]));
  assert.equal(u.expires_at, new Date(t0 + UPLOAD_TTL_MS).toISOString());
  assert.equal(kept().length, 1);
  clock = t0 + 24 * H - 1000;
  await ww.upload(c, bundles([{ path: 'ttl/b.md', text: md('SYNTHETIC ttl b') }]), u.upload_id);
  clock = t0 + 24 * H + 1;
  await assert.rejects(ww.upload(c, bundles([{ path: 'ttl/c.md', text: md('SYNTHETIC ttl c') }]), u.upload_id), refusedWith(UPLOAD_UNKNOWN));
  assert.equal(ww.pendingUploads(), 0);
  assert.deepEqual(kept(), [], 'the expired upload\'s sealed parts are gone');
  // A preview made now lasts 24 hours from now: committed just before, refused just after.
  const p1 = await previewOf(c, (await ww.upload(c, bundles([{ path: 'ttl/d.md', text: md('SYNTHETIC ttl d') }]))).upload_id);
  const t1 = clock;
  clock = t1 + 24 * H - 1000;
  assert.equal((await ww.commit(c, p1.preview_id)).notes.inserted, 1);
  const p2 = await previewOf(c, (await ww.upload(c, bundles([{ path: 'ttl/e.md', text: md('SYNTHETIC ttl e') }]))).upload_id);
  clock += 24 * H + 1;
  await assert.rejects(ww.commit(c, p2.preview_id), refusedWith(PREVIEW_UNKNOWN));
  assert.deepEqual(kept(), []);
  fresh();
});

test('KTD6: the expiry sweep removes an expired upload\'s files and key without any call', async () => {
  const r = join(safeMkdtemp(join(tmpdir(), 'zeusi-upload-sweep-')), 'workspace-import');
  let now = Date.parse('2026-12-01T08:00:00Z');
  const store = new WorkspaceWrites({
    workRoot: r, openWrite: () => Promise.reject(new Error('offline')), encState: async () => ({ status: 'active', encState: 'off' }), now: () => now, sweepEveryMs: 20,
  });
  try {
    await store.upload(caller(A), bundles([{ path: 'sweep/a.md', text: md('SYNTHETIC sweep') }]));
    assert.equal(readdirSync(join(r, 'kept')).length, 1);
    now += UPLOAD_TTL_MS + 1;
    for (let i = 0; i < 100 && readdirSync(join(r, 'kept')).length > 0; i++) await new Promise((res) => setTimeout(res, 10));
    assert.deepEqual(readdirSync(join(r, 'kept')), [], 'removed by the timer, no call made');
  } finally {
    store.close();
  }
});

test('uploadTtlMs is configurable from 30 minutes to 24 hours', () => {
  const mk = (ttl: number) => new WorkspaceWrites({
    workRoot: join(safeMkdtemp(join(tmpdir(), 'zeusi-upload-ttl-')), 'workspace-import'), openWrite: () => Promise.reject(new Error('x')), encState: async () => ({ status: 'active', encState: 'off' }), uploadTtlMs: ttl,
  });
  for (const bad of [29 * 60_000, 24 * H + 1, Number.NaN]) assert.throws(() => mk(bad), /between 30 minutes and 24 hours/);
  for (const ok of [30 * 60_000, 2 * H, 24 * H]) mk(ok).close();
});

test('R6, AE7: the same filters on uploaded notes; counts equal a documents preview of the same texts; nothing echoed', async () => {
  const c = caller(A);
  const texts = [
    `---\ndate: 2026-11-10\n---\n## 2026-11-10\n\nkey ${FAKE_KEY}\n\n## 2026-11-11\n\nSYNTHETIC clean entry\n`,
    md(`SYNTHETIC pay to ${IBAN} please`),
    md(`SYNTHETIC something about ${WALLED} here`),
    md('SYNTHETIC plain note'),
  ];
  const u = await ww.upload(c, bundles([
    ...texts.map((text, i) => ({ path: `f/n${i}.md`, text })),
    { path: 'g/personal/p.md', text: md('SYNTHETIC personal') },
    { path: 'g/fm.md', text: `---\ndate: 2026-11-10\napi_key: ${FAKE_KEY}\n---\nSYNTHETIC body\n` },
  ]));
  const p = await previewOf(c, u.upload_id);
  assert.equal(p.received.skipped, 2, 'walled folder and frontmatter secret skipped');
  const docs = await ww.preview(caller(A), texts.map((text) => ({ kind: 'markdown' as const, text })));
  assert.equal(docs.status, 'preview');
  if (docs.status !== 'preview') return;
  for (const k of ['notes', 'quarantined', 'withheld_entries', 'dropped_files', 'errors'] as const) assert.equal(p.counts[k], docs.counts[k], `${k}: one pipeline`);
  const shown = JSON.stringify(p) + JSON.stringify(u);
  for (const leak of [FAKE_KEY, IBAN, WALLED, 'personal']) assert.ok(!shown.toLowerCase().includes(leak.toLowerCase()), 'never echoed');
  const r = await ww.commit(c, p.preview_id);
  const stored = await asOwner(db, async () => (await db.query<{ body: string }>(`SELECT body FROM "${A}".notes`)).rows.map((x) => x.body).join('\n'));
  for (const leak of [FAKE_KEY, IBAN, WALLED]) assert.ok(!stored.includes(leak), 'never stored');
  assert.ok(r.notes.inserted >= 2);
  fresh();
});

test('a call where nothing is admitted is accepted with admitted 0; an upload with nothing admitted previews as nothing_to_import', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'raw/x.md', text: md('SYNTHETIC raw') }]));
  assert.deepEqual([u.this_call.notes, u.this_call.admitted, u.upload.admitted], [1, 0, 0]);
  const p = await ww.previewUpload(c, u.upload_id);
  assert.equal(p['status'], 'nothing_to_import');
  await assert.rejects(ww.previewUpload(c, u.upload_id), refusedWith(UPLOAD_UNKNOWN), 'the upload is gone');
  fresh();
});

test('workspace room and disk: over the workspace notes refuses; a forced small upload disk cap and the free-space floor refuse; the call keeps no file', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'workspaceNotes' | 'uploadDiskBytes', number>;
  const saved = { ...caps };
  const c = caller(A);
  try {
    caps.workspaceNotes = (await count(A)) + 1;
    await assert.rejects(ww.upload(c, bundles([{ path: 'room/a.md', text: md('SYNTHETIC a') }, { path: 'room/b.md', text: md('SYNTHETIC b') }])), refusedWith(/no room for this many notes/));
    caps.workspaceNotes = saved.workspaceNotes;
    caps.uploadDiskBytes = 1;
    await assert.rejects(ww.upload(c, bundles([{ path: 'room/c.md', text: md('SYNTHETIC c') }])), refusedWith(/takes too much space/));
  } finally {
    Object.assign(caps, saved);
  }
  assert.deepEqual([kept(), readdirSync(join(root, 'runs')), readdirSync(join(root, 'inbox'))], [[], [], []], 'no file left');
  const r = join(safeMkdtemp(join(tmpdir(), 'zeusi-upload-floor-')), 'workspace-import');
  const store = new WorkspaceWrites({
    workRoot: r, openWrite: () => Promise.reject(new Error('offline')), encState: async () => ({ status: 'active', encState: 'off' }), now: () => clock,
    freeBytes: () => WORKSPACE_WRITE_CAPS.workDiskFloorBytes - 1,
  });
  try {
    await assert.rejects(store.upload(caller(A), bundles([{ path: 'room/d.md', text: md('SYNTHETIC d') }])), refusedWith(UPLOAD_DISK_FULL));
    assert.deepEqual(readdirSync(join(r, 'kept')), []);
  } finally {
    store.close();
  }
  fresh();
});

test('KTD7: a part older than 6 hours survives another workspace\'s preview (kept/ is outside the stale-run sweep) and commits', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'old/a.md', text: md('SYNTHETIC old part') }]));
  // The part's directory, wherever the store keeps it (the claim is that the stale-run sweep never reaches it).
  const entry = (ww as unknown as { uploads: Map<string, { parts: Array<{ sealed: { dir: string } }> }> }).uploads.get(u.upload_id)!;
  const partDir = entry.parts[0]!.sealed.dir;
  const old = new Date(Date.now() - 7 * H);
  utimesSync(partDir, old, old);
  // Another workspace's documents preview runs prepareImport, which sweeps stale run-* dirs of runs/.
  assert.equal((await ww.preview(caller(B), [{ kind: 'markdown', text: 'SYNTHETIC other workspace\n' }])).status, 'preview');
  assert.ok(existsSync(partDir), 'the part is still there');
  const p = await previewOf(c, u.upload_id);
  assert.equal((await ww.commit(c, p.preview_id)).notes.inserted, 1);
  fresh();
});

test('KD2: the same grant previewing again gets the same preview; another grant gets the static text; an upload call on a used upload is refused', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'replay/a.md', text: md('SYNTHETIC replay') }]));
  const p1 = await previewOf(c, u.upload_id);
  const p2 = await previewOf(c, u.upload_id);
  assert.equal(p2.preview_id, p1.preview_id);
  assert.equal(p2['already_previewed'], true);
  assert.deepEqual({ ...p2, already_previewed: undefined }, { ...p1, already_previewed: undefined });
  await assert.rejects(ww.previewUpload(caller(A), u.upload_id), refusedWith(UPLOAD_UNKNOWN));
  await assert.rejects(ww.upload(c, bundles([{ path: 'replay/b.md', text: md('SYNTHETIC b') }]), u.upload_id), refusedWith(UPLOAD_USED));
  fresh();
});

test('structured entries across calls: the same headed rule in two notes of two calls is counted once and written once', async () => {
  const c = caller(A);
  const rule = '## 2026-11-19T09:00:00+01:00 me\nType: rule\nSubject: synthetic-upload-dedupe\n\nSYNTHETIC rule: one rule through two uploaded notes\n';
  const u = await ww.upload(c, bundles([{ path: 'rules/one.md', text: md(rule) }]));
  await ww.upload(c, bundles([{ path: 'rules/two.md', text: md(`Other context.\n\n${rule}`) }]), u.upload_id);
  const p = await previewOf(c, u.upload_id);
  assert.equal(p.counts.rules, 1, 'counted once across parts');
  const r = await ww.commit(c, p.preview_id);
  assert.equal(r.rules, 1);
  const n = await asOwner(db, async () => (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM "${A}".facts WHERE subject = 'synthetic-upload-dedupe'`)).rows[0]!.n);
  assert.equal(n, 1);
  fresh();
});

test('KTD8: documents previews never evict a pending upload preview; a second upload preview replaces the first', async () => {
  const c = caller(A);
  const open = () => (ww as unknown as { previews: Map<string, unknown> }).previews;
  const p1 = await previewOf(c, (await ww.upload(c, bundles([{ path: 'evict/a.md', text: md('SYNTHETIC evict a') }]))).upload_id);
  for (let i = 0; i < WORKSPACE_WRITE_CAPS.previewsPerTenant + 1; i++) {
    assert.equal((await ww.preview(c, [{ kind: 'markdown', text: `SYNTHETIC documents preview ${i}\n` }])).status, 'preview');
  }
  assert.ok(open().has(p1.preview_id), 'documents previews never evict the pending upload preview');
  assert.equal(open().size, WORKSPACE_WRITE_CAPS.previewsPerTenant + 1, 'the documents previews still evict their own oldest');
  const p2 = await previewOf(c, (await ww.upload(c, bundles([{ path: 'evict/b.md', text: md('SYNTHETIC evict b') }]))).upload_id);
  assert.ok(!open().has(p1.preview_id), 'a newer upload preview of the workspace replaces the older one');
  await assert.rejects(ww.commit(c, p1.preview_id), refusedWith(PREVIEW_UNKNOWN), 'replaced by the newer upload preview');
  assert.equal((await ww.commit(c, p2.preview_id)).notes.inserted, 1);
  fresh();
});

test('KTD9: a commit where one note fails answers ok_partial and stays open; the repeat saves that note; a third is already_committed', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([1, 2, 3].map((n) => ({ path: `partial/n${n}.md`, text: md(`SYNTHETIC partial ${n} partial-marker-55`) }))));
  const p = await previewOf(c, u.upload_id);
  let inserts = 0;
  inject = (d) => ({
    ...d,
    query: async (sql: string, params?: unknown[]) => {
      if (/INSERT INTO zeusi\.notes/.test(sql) && ++inserts === 2) throw Object.assign(new Error('synthetic connection drop'), { code: '08006' });
      return d.query(sql, params);
    },
  } as Db);
  let r1;
  try {
    r1 = await ww.commit(c, p.preview_id);
  } finally {
    inject = null;
  }
  assert.deepEqual([r1.status, r1.notes.inserted, r1.notes.errors, r1.retry, r1.already_committed], ['ok_partial', 2, 1, COMMIT_RETRY, false]);
  const r2 = await ww.commit(c, p.preview_id);
  assert.deepEqual([r2.status, r2.notes.inserted, r2.notes.unchanged, r2.notes.errors, r2.retry, r2.already_committed], ['ok', 1, 2, 0, undefined, false]);
  const r3 = await ww.commit(c, p.preview_id);
  assert.equal(r3.already_committed, true);
  assert.equal((await notesOf(A, `vault_path LIKE 'import:work/partial/%'`)).length, 3);
  fresh();
});

test('KTD9: a commit that fails in its second scope is retryable: the retry saves the rest and skips what is there', async () => {
  const c = caller(A);
  const rule = '## 2026-11-19T09:00:00+01:00 me\nType: rule\nSubject: synthetic-second-scope\n\nSYNTHETIC rule in a client note\n';
  const u = await ww.upload(c, bundles([{ path: 'scopes/first.md', text: md('SYNTHETIC first scope') }, { path: 'CLIENT/scopes/second.md', text: md(rule) }]));
  const p = await previewOf(c, u.upload_id);
  inject = (d) => ({
    ...d,
    query: async (sql: string, params?: unknown[]) => {
      if (/INSERT INTO zeusi\.facts/.test(sql)) throw Object.assign(new Error('synthetic structured failure'), { code: '08006' });
      return d.query(sql, params);
    },
  } as Db);
  try {
    await assert.rejects(ww.commit(c, p.preview_id), refusedWith(/Saving did not complete/));
  } finally {
    inject = null;
  }
  const r = await ww.commit(c, p.preview_id);
  assert.equal(r.already_committed, false);
  assert.equal(r.rules, 1);
  assert.deepEqual((await notesOf(A, `vault_path LIKE '%scopes/%'`)).map((x) => [x.vault_path, x.scope]), [
    ['import:client/CLIENT/scopes/second.md', 'client'], ['import:work/scopes/first.md', 'work'],
  ]);
  fresh();
});

// Review r1 of #69 (docs/plans/2026-12-01-bulk-import-preview.md KTD15). An offline store: no workspace session (the room read
// fails and is skipped), the state from `enc`, the clock from `now`.
function offlineStore(name: string, o: Partial<ConstructorParameters<typeof WorkspaceWrites>[0]> = {}) {
  const r = join(safeMkdtemp(join(tmpdir(), `zeusi-upload-${name}-`)), 'workspace-import');
  const store = new WorkspaceWrites({
    workRoot: r, openWrite: () => Promise.reject(new Error('offline')), encState: async () => ({ status: 'active', encState: 'off' }), now: () => clock, ...o,
  });
  return { store, kept: () => readdirSync(join(r, 'kept')), runs: () => readdirSync(join(r, 'runs')) };
}
const b32 = 'abcdefghijklmnopqrstuvwxyz234567';
const tid = (i: number) => `zt_${Array.from({ length: 26 }, (_, k) => b32[(Math.floor(i / 32 ** Math.min(k, 3)) + k) % 32]).join('')}`;

test('review r1 P1-1: a credential or a database host in a folder or file name skips the note at upload (path_gated); nothing of it is stored or shown', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([
    { path: `notes/${FAKE_KEY}/folder-case.md`, text: md('SYNTHETIC credential folder up-p11-a') },
    { path: `notes/${FAKE_KEY}.md`, text: md('SYNTHETIC credential file name up-p11-b') },
    { path: 'notes/db.neon.tech/host-case.md', text: md('SYNTHETIC host folder up-p11-c') },
    { path: 'notes/up-p11-clean.md', text: md('SYNTHETIC clean up-p11-d') },
  ]));
  assert.deepEqual([u.this_call.notes, u.this_call.admitted, u.this_call.skipped['path_gated']], [4, 1, 3]);
  const p = await previewOf(c, u.upload_id);
  assert.equal(p.counts.notes, 1);
  const r = await ww.commit(c, p.preview_id);
  assert.equal(r.notes.inserted, 1);
  const n = await asOwner(db, async () => (await db.query<{ notes: number; chunks: number; quarantine: number }>(
    `SELECT (SELECT count(*)::int FROM "${A}".notes WHERE strpos(vault_path, $1) > 0 OR strpos(source_uri, $1) > 0 OR strpos(vault_path, $2) > 0) AS notes,
            (SELECT count(*)::int FROM "${A}".chunks WHERE strpos(source_uri, $1) > 0 OR strpos(source_uri, $2) > 0) AS chunks,
            (SELECT count(*)::int FROM "${A}".quarantine WHERE strpos(source_uri, $1) > 0 OR strpos(source_uri, $2) > 0) AS quarantine`,
    [FAKE_KEY, 'neon.tech'])).rows[0]!);
  assert.deepEqual([n.notes, n.chunks, n.quarantine], [0, 0, 0], 'vault_path, source_uri, chunk and quarantine uris never hold the name');
  const shown = JSON.stringify(u) + JSON.stringify(p) + JSON.stringify(r);
  assert.ok(!shown.includes(FAKE_KEY) && !shown.includes('neon.tech'), 'never echoed');
  fresh();
});

test('review r1 P2-1 (MD, ME): a path and a top folder the serve check withholds are shown as (path withheld) and (folder withheld), never as written', async () => {
  const MARK = 'zz-serve-check-mark';
  const { store } = offlineStore('serve', { serveCheck: (x) => x.includes(MARK) || defaultServeCheck(x) });
  try {
    const c = caller(A);
    const u = await store.upload(c, bundles([{ path: `${MARK}-folder/n.md`, text: md('SYNTHETIC marked folder note') }, { path: 'plain/m.md', text: md('SYNTHETIC plain note') }]));
    assert.equal(u.this_call.admitted, 2, 'only the serve check (not the ingest check) flags the mark');
    const p = (await store.previewUpload(c, u.upload_id)) as Preview;
    assert.deepEqual(p.items.map((i) => i.path).sort(), ['(path withheld)', 'plain/m.md']);
    assert.deepEqual((p['folders'] as Array<{ folder: string; notes: number }>).find((f) => f.folder === '(folder withheld)'), { folder: '(folder withheld)', notes: 1 });
    assert.ok(!JSON.stringify(p).includes(MARK), 'never shown');
  } finally {
    store.close();
  }
});

test('review r1 P2-1 (KTD6): a workspace that turns sealed (no key for this connection) after the upload refuses the preview with WORKSPACE_LOCKED; the upload stays', async () => {
  let enc = 'off';
  const { store } = offlineStore('flip', { encState: async () => ({ status: 'active', encState: enc }) });
  try {
    const c = caller(A);
    const u = await store.upload(c, bundles([{ path: 'flip/a.md', text: md('SYNTHETIC flip') }]));
    enc = 'on';
    await assert.rejects(store.previewUpload(c, u.upload_id), refusedWith(WORKSPACE_LOCKED));
    assert.equal(store.pendingUploads(), 1, 'the upload stays');
    enc = 'off';
    assert.equal((await store.previewUpload(c, u.upload_id))['status'], 'preview');
  } finally {
    store.close();
  }
});

test('review r1 P2-1 (KTD8): each upload disk budget refuses through the caps seam: the workspace allowance (UPLOAD_TENANT_FULL) and the total (UPLOAD_DISK_FULL); no file is kept', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'uploadTenantDiskBytes' | 'uploadDiskBytesTotal', number>;
  const saved = { ...caps };
  const c = caller(A);
  try {
    caps.uploadTenantDiskBytes = 1;
    await assert.rejects(ww.upload(c, bundles([{ path: 'budget/a.md', text: md('SYNTHETIC budget a') }])), refusedWith(UPLOAD_TENANT_FULL));
    Object.assign(caps, saved);
    caps.uploadDiskBytesTotal = 1;
    await assert.rejects(ww.upload(c, bundles([{ path: 'budget/b.md', text: md('SYNTHETIC budget b') }])), refusedWith(UPLOAD_DISK_FULL));
  } finally {
    Object.assign(caps, saved);
  }
  assert.deepEqual(kept(), []);
  assert.equal(ww.pendingUploads(), 0);
  fresh();
});

test('review r1 P2-1 (KTD6): a used upload (its tombstone) goes once its preview expires', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'tomb/a.md', text: md('SYNTHETIC tombstone') }]));
  await previewOf(c, u.upload_id);
  const uploads = (ww as unknown as { uploads: Map<string, unknown> }).uploads;
  assert.ok(uploads.has(u.upload_id), 'the tombstone replays the preview while it lives');
  clock += UPLOAD_TTL_MS + 1;
  ww.pendingUploads(); // the expiry sweep
  assert.equal(uploads.has(u.upload_id), false, 'gone with its preview');
  await assert.rejects(ww.previewUpload(c, u.upload_id), refusedWith(UPLOAD_UNKNOWN));
  fresh();
});

test('review r1 P1-2: an upload keeps 22-character hashes of its paths and folders, never a path, and clears them once its preview is made', async () => {
  const c = caller(A);
  const u = await ww.upload(c, bundles([{ path: 'hash-check/p12-folder-mark/x.md', text: md('SYNTHETIC hashed x') }, { path: 'hash-check/y.md', text: md('SYNTHETIC hashed y') }]));
  type Kept = { paths: Map<string, string>; folders: Map<string, string>; pathBytes: number };
  const e = (ww as unknown as { uploads: Map<string, Kept> }).uploads.get(u.upload_id)!;
  assert.deepEqual([e.paths.size, e.folders.size, e.pathBytes], [2, 2, 'hash-check/p12-folder-mark/x.md'.length + 'hash-check/y.md'.length]);
  const held = [...e.paths, ...e.folders].flat();
  assert.ok(held.every((x) => /^[A-Za-z0-9_-]{22}$/.test(x)), 'fixed-size hashes only');
  assert.ok(!held.some((x) => /hash-check|p12-folder-mark|SYNTHETIC/.test(x)), 'never a path or a text');
  await previewOf(c, u.upload_id);
  assert.deepEqual([e.paths.size, e.folders.size], [0, 0], 'the tombstone keeps nothing of the paths');
  fresh();
});

test('review r1 P1-2: one upload holds notes in at most 5000 folders and 500 KB of paths, across calls; over that a call is refused before the pipeline runs, and the upload is unchanged', async () => {
  const c = caller(A);
  // 16 parts (15 folders, all new for each note): the deepest path accepted.
  const deep = (i: number) => `u${i}/${[...'abcdefghijklmn'].join('/')}/x.md`;
  assert.equal(deep(0).split('/').length, 16);
  const u = await ww.upload(c, bundles(Array.from({ length: 20 }, (_, i) => ({ path: deep(i), text: md(`SYNTHETIC deep ${i}`) }))));
  assert.equal(u.this_call.admitted, 20, '16-part paths are accepted');
  const parts = kept().length;
  // 20 x 15 + 314 x 15 = 5010 folders.
  await assert.rejects(ww.upload(c, bundles(Array.from({ length: 314 }, (_, i) => ({ path: deep(100 + i), text: md(`SYNTHETIC deep ${i}`) }))), u.upload_id),
    refusedWith(/^One upload holds notes in at most 5000 folders; preview this upload first and start another for the rest\. Nothing from this call was added\.$/));
  // 1001 paths of 500 bytes in two folders: 500 500 bytes of paths.
  const long = (i: number) => `${'p'.repeat(200)}/${'q'.repeat(200)}/${String(i).padStart(4, '0')}-${'r'.repeat(90)}.md`;
  assert.equal(long(0).length, 500);
  await assert.rejects(ww.upload(c, bundles(Array.from({ length: 1001 }, (_, i) => ({ path: long(i), text: `n${i}` }))), u.upload_id),
    refusedWith(/^The paths of one upload's notes add up to at most 500 KB; preview this upload first and start another for the rest, or use shorter folder names\./));
  assert.equal(kept().length, parts, 'no part from the refused calls');
  const again = await ww.upload(c, bundles([{ path: 'after/z.md', text: md('SYNTHETIC after') }]), u.upload_id);
  assert.deepEqual([again.upload.notes, again.upload.calls], [21, 2], 'the refused calls changed nothing');
  fresh();
});

test('review r1 P1-2: at most uploadsOpenTotal open uploads and upload previews over every workspace; a new upload over that is refused before anything runs; replacing one\'s own is not', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'uploadsOpenTotal', number>;
  const saved = caps.uploadsOpenTotal;
  // Review r2 P1, r3 P1: re-derived from the measured slot (at most about 3.2 MiB at the caps, large notes included; 4 MiB per slot): 16 slots, 64 MiB.
  assert.equal(saved, 16);
  let names = 0;
  const { store, kept: keptHere } = offlineStore('slots', { runName: () => { names++; return randomRunName(); } });
  const one = bundles([{ path: 'slots/a.md', text: md('SYNTHETIC slot') }]);
  try {
    caps.uploadsOpenTotal = 2;
    const [t1, t2, t3] = [caller(tid(1)), caller(tid(2)), caller(tid(3))];
    const u1 = await store.upload(t1, one);
    assert.equal((await store.previewUpload(t1, u1.upload_id))['status'], 'preview'); // slot 1: t1's upload preview
    const walled = bundles([{ path: 'raw/w.md', text: md('SYNTHETIC walled slot') }]); // admitted 0: no part
    await store.upload(t2, walled); // slot 2: t2's open upload
    const before = names;
    await assert.rejects(store.upload(t3, one), refusedWith(UPLOAD_STORE_FULL));
    assert.equal(names, before, 'refused before the pipeline ran');
    const again = await store.upload(t2, walled);
    assert.deepEqual(again.replaced_upload, { notes: 1 }, 'a workspace replacing its own upload needs no new slot');
    assert.equal((await store.previewUpload(t2, again.upload_id))['status'], 'nothing_to_import'); // t2's upload goes: its slot is free
    assert.equal((await store.upload(t3, one)).status, 'uploaded');
    assert.equal(keptHere().length, 2, 't1\'s preview and t3\'s upload');
  } finally {
    caps.uploadsOpenTotal = saved;
    store.close();
  }
});

test('review r1 P1-2: the open-upload slot is checked again after the pipeline: two new uploads of two workspaces at once with one slot left, exactly one is kept', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'uploadsOpenTotal', number>;
  const saved = caps.uploadsOpenTotal;
  const { store, kept: keptHere } = offlineStore('slots-race');
  try {
    caps.uploadsOpenTotal = 1;
    const one = bundles([{ path: 'slots/race.md', text: md('SYNTHETIC slot race') }]);
    // Both calls pass the first check before either awaits anything; only the check after the pipeline can refuse one.
    const settled = await Promise.allSettled([store.upload(caller(tid(4)), one), store.upload(caller(tid(5)), one)]);
    assert.deepEqual(settled.map((x) => x.status).sort(), ['fulfilled', 'rejected']);
    const no = settled.find((x) => x.status === 'rejected') as PromiseRejectedResult;
    assert.ok(refusedWith(UPLOAD_STORE_FULL)(no.reason), 'UPLOAD_STORE_FULL');
    assert.equal(store.pendingUploads(), 1);
    assert.equal(keptHere().length, 1, 'the refused call kept no part');
  } finally {
    caps.uploadsOpenTotal = saved;
    store.close();
  }
});

/** Every string reachable from `root` through objects, arrays, Maps and Sets (never through a function or a Buffer). */
function reachableStrings(root: unknown): { distinct: Set<string>; count: number } {
  const seen = new Set<object>();
  const distinct = new Set<string>();
  let count = 0;
  const walk = (v: unknown): void => {
    if (typeof v === 'string') {
      distinct.add(v);
      count++;
      return;
    }
    if (v === null || typeof v !== 'object' || seen.has(v) || ArrayBuffer.isView(v)) return;
    seen.add(v);
    if (v instanceof Map) for (const [k, x] of v) {
      walk(k);
      walk(x);
    }
    else if (v instanceof Set) for (const x of v) walk(x);
    else for (const x of Object.values(v)) walk(x);
  };
  walk(root);
  return { distinct, count };
}

test('review r2 P1: an upload whose notes name N distinct handles keeps no handle in its parts, its preview or its tombstone (O(1) handle state); a documents preview neither', async () => {
  const c = caller(A);
  const N = 300;
  const handle = (i: number) => `r2p1h${String(i).padStart(4, '0')}`;
  const rules = (from: number, to: number, who: (i: number) => string) =>
    Array.from({ length: to - from }, (_, k) => `## 2026-11-19T09:00:00+01:00 ${who(from + k)}\nType: rule\nSubject: r2p1-subject-${from + k}\n\nSYNTHETIC rule ${from + k}\n`).join('\n');
  // A plain first line: the preview shows each note's first line (at most previewItemsShown items, not handle state).
  const notes = (who: (i: number) => string) => [0, 1, 2].map((n) => ({ path: `r2p1/n${n}.md`, text: md(`SYNTHETIC r2p1 note ${n}\n\n${rules(n * 100, n * 100 + 100, who)}`) }));
  const uploads = (ww as unknown as { uploads: Map<string, unknown> }).uploads;
  const previews = (ww as unknown as { previews: Map<string, unknown> }).previews;
  const holdsHandle = (root: unknown) => [...reachableStrings(root).distinct].some((s) => /r2p1h\d{4}/.test(s));

  // The same notes once with one handle for every entry, once with N distinct handles.
  const one = await ww.upload(c, bundles(notes(() => 'me')));
  const oneState = reachableStrings(uploads.get(one.upload_id));
  fresh();
  const many = await ww.upload(c, bundles(notes(handle)));
  const entry = uploads.get(many.upload_id);
  assert.equal(many.this_call.admitted, 3);
  assert.equal((entry as { records: number }).records, N, 'the upload counts its entries');
  assert.equal(holdsHandle(entry), false, 'no handle in the open upload or its parts');
  const manyState = reachableStrings(entry);
  assert.deepEqual([manyState.distinct.size, manyState.count], [oneState.distinct.size, oneState.count], 'the same state for 1 and for N handles');

  const p = await previewOf(c, many.upload_id);
  assert.equal(p.counts.rules, N, 'the preview still counts every entry');
  assert.equal(p['decisions_kept_as_notes'], N, 'and says which stay notes (no such person)');
  assert.equal(holdsHandle(previews.get(p.preview_id)), false, 'no handle in the upload preview');
  assert.equal(holdsHandle(uploads.get(many.upload_id)), false, 'no handle in the tombstone');
  fresh();

  const docs = await ww.preview(c, [{ kind: 'markdown', text: md(`SYNTHETIC r2p1 documents note\n\n${rules(0, 100, handle)}`) }]);
  assert.equal(docs.status, 'preview');
  if (docs.status !== 'preview') return;
  assert.equal(docs.decisions_kept_as_notes, 100);
  assert.equal(holdsHandle(previews.get(docs.preview_id)), false, 'no handle in the documents preview');
  fresh();
});

test('review r2 P1: one upload holds at most uploadRecords decision, rule or focus entries, across calls; over that a call is refused and keeps no part; earlier calls stay', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'uploadRecords', number>;
  const saved = caps.uploadRecords;
  assert.equal(saved, 10_000);
  const c = caller(A);
  const rules = (tag: string, n: number) =>
    md(Array.from({ length: n }, (_, k) => `## 2026-11-19T09:00:00+01:00 me\nType: rule\nSubject: r2-cap-${tag}-${k}\n\nSYNTHETIC rule ${k}\n`).join('\n'));
  const refused = /^One upload holds at most 5 decision, rule or focus entries \(headed entries of its notes\); preview this upload first and start another for the rest, and send fewer notes per call if one call holds more\. Nothing from this call was added\.$/;
  const before0 = kept().length;
  try {
    caps.uploadRecords = 5;
    await assert.rejects(ww.upload(c, bundles([{ path: 'cap/alone.md', text: rules('alone', 6) }])), refusedWith(refused), 'one call over the cap');
    assert.equal(kept().length, before0, 'no part kept');
    const u = await ww.upload(c, bundles([{ path: 'cap/a.md', text: rules('a', 3) }, { path: 'cap/plain.md', text: md('SYNTHETIC no entry') }]));
    const parts = kept().length;
    await assert.rejects(ww.upload(c, bundles([{ path: 'cap/b.md', text: rules('b', 3) }]), u.upload_id), refusedWith(refused));
    assert.equal(kept().length, parts, 'the refused call kept no part');
    const ok = await ww.upload(c, bundles([{ path: 'cap/c.md', text: rules('c', 2) }]), u.upload_id);
    assert.deepEqual([ok.upload.notes, ok.upload.calls], [3, 2], 'the refused call changed nothing');
    assert.equal((await previewOf(c, u.upload_id)).counts.rules, 5);
  } finally {
    caps.uploadRecords = saved;
  }
  fresh();
});

test('review r1 P2-4: documents previews and uploads hold separate budgets; the upload disk total covers every workspace\'s allowance', async () => {
  const caps = WORKSPACE_WRITE_CAPS;
  assert.ok(caps.uploadDiskBytesTotal >= MAX_TENANTS * caps.uploadTenantDiskBytes, 'upload disk total >= MAX_TENANTS x the workspace allowance');
  const { store } = offlineStore('fair', { freeBytes: () => 1024 ** 4 });
  try {
    const previews = (store as unknown as { previews: Map<string, unknown> }).previews;
    // Every workspace holds its documents allowance (the last one all but one), and upload previews hold every upload slot
    // but one, each at the per-upload disk cap. Seeded directly.
    for (let i = 0; i < MAX_TENANTS; i++) {
      for (let n = 0; n < caps.previewsPerTenant - (i === MAX_TENANTS - 1 ? 1 : 0); n++) {
        previews.set(`doc-${i}-${n}`, {
          kind: 'documents', tenantId: tid(i), grantId: `grant-doc-${i}`, expires: clock + PREVIEW_TTL_MS, runs: [{}], bytes: 1, disk: 1, notes: 1, result: null, running: null,
        });
      }
    }
    for (let i = 0; i < caps.uploadsOpenTotal - 1; i++) {
      previews.set(`up-${i}`, {
        kind: 'upload', tenantId: tid(i), grantId: `grant-up-${i}`, expires: clock + UPLOAD_TTL_MS, runs: [{}], bytes: 1, disk: caps.uploadDiskBytes, notes: 1, result: null, running: null,
      });
    }
    const last = { tenantId: tid(MAX_TENANTS - 1), grantId: 'grant-last', subject: null, requestId: null };
    assert.equal((await store.preview(last, [{ kind: 'markdown', text: 'SYNTHETIC a note about herons\n' }])).status, 'preview', 'upload previews take no documents slot');
    const other = { tenantId: tid(100), grantId: 'grant-other', subject: null, requestId: null };
    const u = await store.upload(other, bundles([{ path: 'fair/a.md', text: md('SYNTHETIC fair share') }]));
    assert.equal(u.status, 'uploaded', 'the others\' upload disk does not refuse this workspace\'s own allowance');
    assert.equal((await store.previewUpload(other, u.upload_id))['status'], 'preview', 'documents previews take no upload slot');
  } finally {
    store.close();
  }
});

test('review r1 P2-2: near the workspace cap, a retry after ok_partial is charged only what is not saved yet: room for exactly 3, one failed insert, the retry saves the last', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'workspaceNotes', number>;
  const saved = caps.workspaceNotes;
  const c = caller(A);
  const active = await asOwner(db, async () => (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM "${A}".notes WHERE status = 'active'`)).rows[0]!.n);
  try {
    caps.workspaceNotes = active + 3;
    const u = await ww.upload(c, bundles([1, 2, 3].map((n) => ({ path: `retry-cap/n${n}.md`, text: md(`SYNTHETIC retry near the cap ${n}`) }))));
    const p = await previewOf(c, u.upload_id);
    let inserts = 0;
    inject = (d) => ({
      ...d,
      query: async (sql: string, params?: unknown[]) => {
        if (/INSERT INTO zeusi\.notes/.test(sql) && ++inserts === 2) throw Object.assign(new Error('synthetic connection drop'), { code: '08006' });
        return d.query(sql, params);
      },
    } as Db);
    let r1;
    try {
      r1 = await ww.commit(c, p.preview_id);
    } finally {
      inject = null;
    }
    assert.deepEqual([r1.status, r1.notes.inserted, r1.notes.errors], ['ok_partial', 2, 1]);
    const r2 = await ww.commit(c, p.preview_id);
    assert.deepEqual([r2.status, r2.notes.inserted, r2.notes.unchanged, r2.notes.errors], ['ok', 1, 2, 0], 'the last note is saved, not refused as over the limit');
  } finally {
    caps.workspaceNotes = saved;
    inject = null;
  }
  fresh();
});

test('review r2 P2-2: near the workspace cap, a commit that throws after its notes are saved (one failed query, or a session gone after it) is retried for what is not saved: room for exactly 3, the retry answers ok', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'workspaceNotes', number>;
  const saved = caps.workspaceNotes;
  const c = caller(A);
  // executeImport's active-rows query (plain route): it runs after importVault has inserted the notes.
  const activeRows = /vault_path = ANY\(\$1::text\[\]\)/;
  const activeIn = () => asOwner(db, async () => (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM "${A}".notes WHERE status = 'active'`)).rows[0]!.n);
  try {
    for (const gone of [false, true]) {
      const dir = gone ? 'retry-gone' : 'retry-once';
      caps.workspaceNotes = (await activeIn()) + 3;
      const u = await ww.upload(c, bundles([1, 2, 3].map((n) => ({ path: `${dir}/n${n}.md`, text: md(`SYNTHETIC retry after a throw ${n}`) }))));
      const p = await previewOf(c, u.upload_id);
      let thrown = false;
      inject = (d) => {
        let dead = false;
        return {
          ...d,
          query: async (sql: string, params?: unknown[]) => {
            if (dead) throw Object.assign(new Error('synthetic session gone'), { code: '08006' });
            if (!thrown && activeRows.test(sql)) {
              thrown = true;
              dead = gone;
              throw Object.assign(new Error('synthetic failure after the inserts'), { code: '08006' });
            }
            return d.query(sql, params);
          },
        } as Db;
      };
      try {
        await assert.rejects(ww.commit(c, p.preview_id), /synthetic failure after the inserts/);
      } finally {
        inject = null;
      }
      assert.equal(thrown, true, dir);
      assert.equal((await notesOf(A, `vault_path LIKE 'import:work/${dir}/%' AND status = 'active'`)).length, 3, `${dir}: the throw came after all 3 were saved`);
      const r2 = await ww.commit(c, p.preview_id);
      assert.deepEqual([r2.status, r2.notes.inserted, r2.notes.unchanged, r2.notes.errors, r2.already_committed], ['ok', 0, 3, 0, false], `${dir}: not refused as over the size limit`);
      assert.equal((await ww.commit(c, p.preview_id)).already_committed, true, dir);
      fresh();
    }
  } finally {
    caps.workspaceNotes = saved;
    inject = null;
  }
});

test('review r1 P2-5: the expiry sweep running during an upload call drops the upload: the call answers UPLOAD_UNKNOWN and keeps no part', async () => {
  let during: (() => void) | null = null;
  const { store, kept: keptHere } = offlineStore('race', {
    openWrite: async () => {
      during?.();
      throw new Error('offline');
    },
  });
  try {
    const c = caller(A);
    const u = await store.upload(c, bundles([{ path: 'race/a.md', text: md('SYNTHETIC race a') }]));
    assert.equal(keptHere().length, 1);
    // During the next call's room read the clock passes the upload's expiry and the sweep runs (as the 60 s timer would).
    during = () => {
      clock += UPLOAD_TTL_MS;
      store.pendingUploads();
    };
    await assert.rejects(store.upload(c, bundles([{ path: 'race/b.md', text: md('SYNTHETIC race b') }]), u.upload_id), refusedWith(UPLOAD_UNKNOWN));
    during = null;
    assert.equal(store.pendingUploads(), 0);
    assert.deepEqual(keptHere(), [], 'no orphaned part');
  } finally {
    store.close();
  }
});

test('review r1 P2-5: the expiry sweep running during an upload preview (its room read, or its people read) drops the upload: UPLOAD_UNKNOWN, no preview, no file', async () => {
  const rule = '## 2026-11-19T09:00:00+01:00 me\nType: rule\nSubject: synthetic-race-rule\n\nSYNTHETIC rule in a racing preview\n';
  for (const at of [1, 2]) {
    let opens = 0;
    let armed = false;
    let store: WorkspaceWrites | null = null;
    const o = offlineStore(`race-preview-${at}`, {
      openWrite: async () => {
        if (armed && ++opens === at) {
          clock += UPLOAD_TTL_MS;
          store!.pendingUploads();
        }
        throw new Error('offline');
      },
    });
    store = o.store;
    try {
      const c = caller(A);
      const u = await store.upload(c, bundles([{ path: 'race/rule.md', text: md(rule) }]));
      armed = true;
      await assert.rejects(store.previewUpload(c, u.upload_id), refusedWith(UPLOAD_UNKNOWN), `at await ${at}`);
      assert.equal(opens, at, 'the sweep ran during that await');
      assert.equal(store.pending(), 0, 'no preview');
      assert.deepEqual(o.kept(), [], 'no file');
    } finally {
      store.close();
    }
  }
});

test('review r1 P2-3: endSession drops that grant\'s uploads and previews with their files at once; another grant\'s stay; a call of the ended grant still running keeps nothing', async () => {
  let during: (() => void) | null = null;
  const o = offlineStore('end', {
    openWrite: async () => {
      during?.();
      throw new Error('offline');
    },
  });
  const { store } = o;
  try {
    const a = caller(A);
    const b = caller(B);
    const ua = await store.upload(a, bundles([{ path: 'end/a.md', text: md('SYNTHETIC end a') }]));
    assert.equal((await store.previewUpload(a, ua.upload_id))['status'], 'preview');
    const ua2 = await store.upload(a, bundles([{ path: 'end/a2.md', text: md('SYNTHETIC end a2') }]));
    assert.equal((await store.preview(a, [{ kind: 'markdown', text: 'SYNTHETIC end documents a\n' }])).status, 'preview');
    const ub = await store.upload(b, bundles([{ path: 'end/b.md', text: md('SYNTHETIC end b') }]));
    assert.deepEqual([o.kept().length, o.runs().length, store.pending(), store.pendingUploads()], [3, 1, 2, 2]);
    store.endSession(a.grantId);
    assert.deepEqual([o.kept().length, o.runs().length, store.pending(), store.pendingUploads()], [1, 0, 0, 1], 'only b\'s upload is left');
    await assert.rejects(store.upload(a, bundles([{ path: 'end/a3.md', text: md('SYNTHETIC end a3') }]), ua2.upload_id), refusedWith(UPLOAD_UNKNOWN));
    assert.equal((await store.previewUpload(b, ub.upload_id))['status'], 'preview', 'another grant\'s upload stays');
    // Calls of a grant whose session ends while they run keep nothing: a new upload, and a documents preview.
    const a2 = caller(A);
    during = () => store.endSession(a2.grantId);
    await assert.rejects(store.upload(a2, bundles([{ path: 'end/a4.md', text: md('SYNTHETIC end a4') }])), refusedWith(WORKSPACE_LOCKED));
    const a3 = caller(A);
    during = () => store.endSession(a3.grantId);
    await assert.rejects(store.preview(a3, [{ kind: 'markdown', text: 'SYNTHETIC end documents a3\n' }]), refusedWith(WORKSPACE_LOCKED));
    during = null;
    assert.deepEqual([o.kept().length, o.runs().length, store.pendingUploads()], [1, 0, 0], 'nothing kept for the ended grants (b\'s parts moved into its preview)');
  } finally {
    store.close();
  }
});

test('review r1 P2-3: a session that ends while its preview is being committed: the commit finishes (both of its scopes), then the preview goes', async () => {
  const c = caller(A);
  // Two scopes: the second scope's parts are unsealed only after the session ended during the first one's import.
  const u = await ww.upload(c, bundles([{ path: 'end-commit/a.md', text: md('SYNTHETIC end during commit a') }, { path: 'CLIENT/end-commit/b.md', text: md('SYNTHETIC end during commit b') }]));
  const p = await previewOf(c, u.upload_id);
  inject = (d) => ({
    ...d,
    query: async (sql: string, params?: unknown[]) => {
      if (/INSERT INTO zeusi\.notes/.test(sql)) ww.endSession(c.grantId);
      return d.query(sql, params);
    },
  } as Db);
  let r;
  try {
    r = await ww.commit(c, p.preview_id);
  } finally {
    inject = null;
  }
  assert.equal(r.notes.inserted, 2, 'the running commit finished, its second scope too');
  ww.pending(); // the sweep
  assert.equal((ww as unknown as { previews: Map<string, unknown> }).previews.has(p.preview_id), false, 'then the preview went');
  fresh();
});

type Kept = { kind: string; runs: unknown[] | null; disk: number; expires: number; result: unknown };
const keptPreviews = () => (ww as unknown as { previews: Map<string, Kept> }).previews;
const keptUploads = () => (ww as unknown as { uploads: Map<string, { used: { previewId: string; answer: unknown } | null }> }).uploads;
/** One upload of one note, previewed: its upload id and the preview's answer. */
const previewedUpload = async (c: ReturnType<typeof caller>, tag: string) => {
  const u = await ww.upload(c, bundles([{ path: `r3p1/${tag}.md`, text: md(`SYNTHETIC r3p1 ${tag}`) }]));
  return { u: u.upload_id, p: await previewOf(c, u.upload_id) };
};
const committedAgain = async (c: ReturnType<typeof caller>, previewId: string) => (await ww.commit(c, previewId)).already_committed;

test('review r3 P1: a final commit drops the upload preview\'s parts and frees its slot at once; its upload\'s tombstone keeps the answer as one JSON string; both go 30 minutes after the commit', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'uploadsOpenTotal', number>;
  const slots = caps.uploadsOpenTotal;
  assert.equal(UPLOAD_COMMITTED_TTL_MS, 30 * 60_000);
  const c = caller(A);
  try {
    caps.uploadsOpenTotal = 1;
    const one = await previewedUpload(c, 'one');
    const tomb = keptUploads().get(one.u)!.used!;
    assert.equal(typeof tomb.answer, 'string', 'the tombstone keeps the answer serialized, not the object built from the notes');
    assert.deepEqual(JSON.parse(tomb.answer as string), one.p);
    const other = bundles([{ path: 'r3p1/other.md', text: md('SYNTHETIC r3p1 other') }]);
    await assert.rejects(ww.upload(caller(B), other), refusedWith(UPLOAD_STORE_FULL), 'the upload preview holds the only slot');
    const t0 = clock;
    assert.equal((await ww.commit(c, one.p.preview_id)).notes.inserted, 1);
    const e = keptPreviews().get(one.p.preview_id)!;
    assert.deepEqual([e.runs, e.disk, kept()], [null, 0, []], 'the parts and their files go at the final commit');
    assert.equal(e.expires, t0 + UPLOAD_COMMITTED_TTL_MS, '30 minutes after the commit, not 24 hours after the preview');
    assert.equal((await ww.upload(caller(B), other)).status, 'uploaded', 'its slot is free at once');
    caps.uploadsOpenTotal = slots;
    // Within the 30 minutes a repeat is a no-op: the commit says already_committed, the preview call replays the answer.
    clock = t0 + UPLOAD_COMMITTED_TTL_MS - 1;
    assert.equal(await committedAgain(c, one.p.preview_id), true);
    const again = await previewOf(c, one.u);
    assert.deepEqual({ ...again, already_previewed: undefined }, { ...one.p, already_previewed: undefined });
    clock = t0 + UPLOAD_COMMITTED_TTL_MS + 1;
    ww.pendingUploads(); // the expiry sweep
    assert.deepEqual([keptPreviews().has(one.p.preview_id), keptUploads().has(one.u)], [false, false], 'the committed preview and its tombstone are gone');
    await assert.rejects(ww.commit(c, one.p.preview_id), refusedWith(PREVIEW_UNKNOWN));
    await assert.rejects(ww.previewUpload(c, one.u), refusedWith(UPLOAD_UNKNOWN));
  } finally {
    caps.uploadsOpenTotal = slots;
  }
  fresh();
});

test('review r3 P1: a workspace keeps its 2 newest committed upload previews and the store its uploadCommittedTotal newest; older commits go first, with their tombstones; committed documents previews are not counted', async () => {
  const caps = WORKSPACE_WRITE_CAPS as unknown as Record<'uploadCommittedTotal', number>;
  const total = caps.uploadCommittedTotal;
  assert.deepEqual([WORKSPACE_WRITE_CAPS.uploadCommittedPerTenant, total], [2, 64]);
  const a = caller(A);
  const b = caller(B);
  const docs = await ww.preview(a, [{ kind: 'markdown', text: 'SYNTHETIC r3p1 documents note\n' }]);
  assert.equal(docs.status, 'preview');
  if (docs.status !== 'preview') return;
  assert.equal((await ww.commit(a, docs.preview_id)).already_committed, false);
  const gone = async (x: { u: string; p: { preview_id: string } }, who = a) => {
    await assert.rejects(ww.commit(who, x.p.preview_id), refusedWith(PREVIEW_UNKNOWN));
    await assert.rejects(ww.previewUpload(who, x.u), refusedWith(UPLOAD_UNKNOWN), 'its tombstone went with it');
  };
  try {
    const done = [];
    for (const tag of ['two', 'three', 'four']) {
      const x = await previewedUpload(a, tag);
      await ww.commit(a, x.p.preview_id);
      done.push(x);
    }
    assert.deepEqual([keptPreviews().has(done[0]!.p.preview_id), keptUploads().has(done[0]!.u)], [false, false], 'the oldest goes at the third commit, its tombstone at once');
    await gone(done[0]!);
    assert.deepEqual([await committedAgain(a, done[1]!.p.preview_id), await committedAgain(a, done[2]!.p.preview_id)], [true, true], 'the 2 newest stay');
    assert.equal(await committedAgain(a, docs.preview_id), true, 'a committed documents preview is not counted');
    // The store: at most uploadCommittedTotal (here 3) over every workspace; the oldest commit of any workspace goes first.
    caps.uploadCommittedTotal = 3;
    const b1 = await previewedUpload(b, 'b1');
    await ww.commit(b, b1.p.preview_id);
    assert.equal(await committedAgain(a, done[1]!.p.preview_id), true, 'three committed upload previews: none goes');
    const b2 = await previewedUpload(b, 'b2');
    await ww.commit(b, b2.p.preview_id);
    await gone(done[1]!);
    assert.deepEqual([await committedAgain(a, done[2]!.p.preview_id), await committedAgain(b, b1.p.preview_id), await committedAgain(b, b2.p.preview_id)], [true, true, true]);
    assert.equal([...keptPreviews().values()].filter((e) => e.kind === 'upload' && e.result).length, 3);
  } finally {
    caps.uploadCommittedTotal = total;
  }
  fresh();
});

test('review r3 (pin gap): a commit with the same grant but another workspace is refused with the static text and saves nothing there; the preview still commits for its own workspace', async () => {
  const grant = 'grant-r3-tenant-check';
  const a = caller(A, grant);
  const elsewhere = caller(B, grant);
  const b0 = await count(B);
  const x = await previewedUpload(a, 'tenant');
  await assert.rejects(ww.commit(elsewhere, x.p.preview_id), refusedWith(PREVIEW_UNKNOWN));
  assert.equal(await count(B), b0, 'nothing saved in the other workspace');
  assert.equal(keptPreviews().get(x.p.preview_id)!.result, null, 'the preview is not committed');
  const r = await ww.commit(a, x.p.preview_id);
  assert.deepEqual([r.already_committed, r.notes.inserted], [false, 1]);
  fresh();
});

test('audit: upload lines carry counts only (no path, title, text or id)', () => {
  const lines = audits.filter((a) => a.action === 'import_upload');
  assert.ok(lines.length > 5);
  for (const a of lines) {
    const s = JSON.stringify(a);
    for (const leak of ['notes/', 'CLIENT', 'SYNTHETIC', 'upload_id', 'preview_id']) assert.ok(!s.includes(leak), `${a.outcome}: ${leak}`);
  }
  assert.ok(lines.some((a) => a.outcome === 'ok' && (a.counts?.items ?? 0) > 0));
});
