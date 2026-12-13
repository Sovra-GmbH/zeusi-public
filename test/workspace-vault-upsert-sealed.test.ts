// zeusi_vault_upsert on the sealed write route (workspace in state `on`): the stored path stays inside the sealed
// columns, the index hook sees each note, a repeat is a no-op, a delete finds the note by its keyed path hash
// (blanking its sealed text); a connection whose key does not open is refused before anything is written.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { WorkspaceKey } from '../src/workspace-seal.ts';
import { syncStoredPath, WORKSPACE_LOCKED, WorkspaceWriteRefused } from '../src/workspace-write.ts';
import { c6Fixture, callerOf, newWorkspace, rowsOf, TEST_DEK, type C6Fixture } from './helpers/c6-fixture.ts';
import { asOwner } from './helpers/tenant-fixture.ts';

let f: C6Fixture;
before(async () => {
  f = await c6Fixture();
});
after(async () => f.close());

const md = (body: string) => `---\ndate: 2026-12-02\n---\n${body}\n`;

test('sealed route: upsert seals the rows (no plain path), a repeat is unchanged, a delete finds the note by its keyed path hash', async () => {
  const t = await newWorkspace(f, 'on');
  const c = callerOf(t);
  const items = [{ path: 'Work/ops/sealed-a.md', text: md('SYNTHETIC sealed a') }, { path: 'CLIENT/sealed/b.md', text: md('SYNTHETIC sealed b') }];
  const hook0 = f.hook.filter((x) => x.kind === 'note').length;
  const r1 = await f.ww.vaultUpsert(c, items, []);
  assert.deepEqual([r1.counts.inserted, r1.counts.errors], [2, 0]);
  assert.equal(f.hook.filter((x) => x.kind === 'note').length - hook0, 2, 'the index hook got each note');
  const k = WorkspaceKey.fromUnlocked({ dek: Buffer.from(TEST_DEK), keyVersion: 1 }, t);
  try {
    const rows = await rowsOf<Record<string, unknown>>(f.db, t, 'notes');
    const opened = rows.map((x) => {
      assert.equal(x['vault_path'], null, 'no plain path on a sealed row');
      return k.open('notes', 'vault_path', Number(x['id']), x['vault_path_ct'] as Uint8Array);
    }).sort();
    assert.deepEqual(opened, ['import:client/CLIENT/sealed/b.md', 'import:work/Work/ops/sealed-a.md']);
    assert.equal((await f.ww.vaultUpsert(c, items, [])).counts.unchanged, 2, 'a repeat changes nothing');
    const r3 = await f.ww.vaultUpsert(c, [], ['CLIENT/sealed/b.md', 'CLIENT/sealed/none.md']);
    assert.deepEqual([r3.counts.deleted, r3.counts.deleted_not_found, r3.counts.errors], [1, 1, 0]);
    const after1 = await rowsOf<Record<string, unknown>>(f.db, t, 'notes');
    assert.deepEqual(after1.map((x) => x['status']).sort(), ['active', 'deleted']);
  } finally {
    k.dispose();
  }
});

test('sealed sync: a nested note is sealed, a repeat changes nothing, and a delete does not remove an imported note', async () => {
  const t = await newWorkspace(f, 'on');
  const c = callerOf(t);
  const imported = 'notes/imported.md';
  const nested = 'notes/other.md';
  const text = '---\nkind: memory\ndate: 2026-12-05\ntitle: Style\nsource: vault\n---\nSYNTHETIC sealed nested\n';
  const hq = { path: 'journal/2026-12-05-sealed.md', text: '---\nproject: journal\nkind: memory\ndate: 2026-12-05\ntitle: Sealed\nsource: assistant\n---\nSYNTHETIC sealed legacy\n' };
  const up = await f.ww.vaultUpsert(c, [{ path: imported, text: md('SYNTHETIC import side') }], []);
  assert.equal(up.counts.inserted, 1);
  const r1 = await f.ww.sync(c, [{ path: nested, text }, hq], []);
  assert.equal(r1.counts.inserted, 2);
  const k = WorkspaceKey.fromUnlocked({ dek: Buffer.from(TEST_DEK), keyVersion: 1 }, t);
  try {
    const rows = await rowsOf<Record<string, unknown>>(f.db, t, 'notes');
    const opened = rows.map((x) => {
      assert.equal(x['vault_path'], null, 'no plain path');
      assert.equal(x['body'], null, 'no plain body');
      assert.equal(x['title'], null, 'no plain title');
      assert.equal(x['source_uri'], null, 'no plain uri');
      return k.open('notes', 'vault_path', Number(x['id']), x['vault_path_ct'] as Uint8Array);
    }).sort();
    assert.deepEqual(opened, ['hq:journal/2026-12-05-sealed.md', syncStoredPath(nested), 'import:work/notes/imported.md'].sort());
    const nestedRow = rows.find((x) => k.open('notes', 'vault_path', Number(x['id']), x['vault_path_ct'] as Uint8Array) === syncStoredPath(nested))!;
    assert.ok(k.open('notes', 'body', Number(nestedRow['id']), nestedRow['body_ct'] as Uint8Array).includes('SYNTHETIC sealed nested'));
    assert.equal((await f.ww.sync(c, [{ path: nested, text }, hq], [])).counts.unchanged, 2);
    const d = await f.ww.sync(c, [], [imported, 'personal/missing.md']);
    assert.deepEqual([d.counts.deleted, d.counts.deleted_not_found], [0, 2]);
    const still = await rowsOf<Record<string, unknown>>(f.db, t, 'notes');
    assert.deepEqual(still.map((x) => x['status']).sort(), ['active', 'active', 'active']);
    const d2 = await f.ww.sync(c, [], [nested]);
    assert.equal(d2.counts.deleted, 1);
    const after = await rowsOf<Record<string, unknown>>(f.db, t, 'notes');
    const importedRow = after.find((x) => k.open('notes', 'vault_path', Number(x['id']), x['vault_path_ct'] as Uint8Array) === 'import:work/notes/imported.md')!;
    assert.equal(importedRow['status'], 'active');
    assert.deepEqual(after.map((x) => x['status']).sort(), ['active', 'active', 'deleted']);
  } finally {
    k.dispose();
  }
});

test('sealed sync: the deletion guard refuses before any row is written', async () => {
  const t = await newWorkspace(f, 'on');
  const keep = { path: 'notes/guard-keep.md', text: '---\ndate: 2026-12-05\n---\nguardkeep\n' };
  const tooMany = Array.from({ length: 21 }, (_, i) => `guard/n${i}.md`);
  await assert.rejects(f.ww.sync(callerOf(t), [keep], tooMany), /Deletion guard/);
  assert.equal((await rowsOf(f.db, t, 'notes')).length, 0, 'the item in the refused batch has no row');
});

test('sealed sync: a delete does not remove a manual note at the sync path key', async () => {
  const t = await newWorkspace(f, 'on');
  const c = callerOf(t);
  const path = 'notes/kept.md';
  const text = '---\nkind: memory\ndate: 2026-12-05\ntitle: Kept\nsource: vault\n---\nSYNTHETIC sealed kept\n';
  assert.equal((await f.ww.sync(c, [{ path, text }], [])).counts.inserted, 1);
  const k = WorkspaceKey.fromUnlocked({ dek: Buffer.from(TEST_DEK), keyVersion: 1 }, t);
  try {
    await asOwner(f.db, async () => {
      await f.db.query(`UPDATE "${t}".notes SET source_kind = 'manual'::"${t}".source_kind WHERE vault_path_hmac = $1`, [k.indexHmac('vault_path', syncStoredPath(path))]);
    });
    const d = await f.ww.sync(c, [], [path]);
    assert.deepEqual([d.counts.deleted, d.counts.deleted_not_found], [0, 1]);
    const rows = await rowsOf<{ status: string; source_kind: string }>(f.db, t, 'notes', `status, source_kind::text AS source_kind`);
    assert.equal(rows.length, 1);
    assert.equal(rows[0]?.status, 'active');
    assert.equal(rows[0]?.source_kind, 'manual');
  } finally {
    k.dispose();
  }
});

test('sealed route: a connection whose key does not open is refused (WORKSPACE_LOCKED); nothing is written', async () => {
  const t = await newWorkspace(f, 'on');
  for (const c of [callerOf(t, { key: 'none' }), callerOf(t, { keyGrant: 'grant-of-someone-else' })]) {
    await assert.rejects(
      f.ww.vaultUpsert(c, [{ path: 'notes/z.md', text: md('SYNTHETIC locked') }], []),
      (e: unknown) => e instanceof WorkspaceWriteRefused && e.message === WORKSPACE_LOCKED,
    );
  }
  assert.equal((await rowsOf<Record<string, unknown>>(f.db, t, 'notes')).length, 0);
});
