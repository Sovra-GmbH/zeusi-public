// Bulk import on the sealed write route (docs/plans/2026-12-01-bulk-import-preview.md KTD6, KTD9; C6
// docs/plans/2026-11-19-c6-write-path.md): an upload into a workspace in state `on` (born encrypted) is committed
// through the sealed route. The stored path keeps its folder inside the sealed columns (no plain path on the row),
// and the index hook sees every note. A connection whose key does not open is refused at the FIRST upload call.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync } from 'node:fs';
import { join } from 'node:path';
import { WorkspaceKey } from '../src/workspace-seal.ts';
import { WORKSPACE_LOCKED, WorkspaceWriteRefused } from '../src/workspace-write.ts';
import { c6Fixture, callerOf, newWorkspace, rowsOf, TEST_DEK, type C6Fixture } from './helpers/c6-fixture.ts';

let f: C6Fixture;
before(async () => {
  f = await c6Fixture();
});
after(async () => f.close());

const jsonl = (notes: Array<{ path: string; text: string }>) => notes.map((n) => JSON.stringify(n)).join('\n') + '\n';
const md = (body: string) => `---\ndate: 2026-11-19\n---\n${body}\n`;

test('sealed route: an upload commits sealed rows whose opened vault_path and source_uri keep the folder; no plain path on the row; the hook saw each note', async () => {
  const t = await newWorkspace(f, 'on');
  const c = callerOf(t);
  const u = await f.ww.upload(c, [{ name: 'bundle', text: jsonl([{ path: 'CLIENT/sealed/x.md', text: md('SYNTHETIC sealed client note') }, { path: 'notes/y.md', text: md('SYNTHETIC sealed note') }]) }]);
  const p = await f.ww.previewUpload(c, u.upload_id);
  assert.equal(p['status'], 'preview');
  const hook0 = f.hook.filter((x) => x.kind === 'note').length;
  const r = await f.ww.commit(c, p['preview_id'] as string);
  assert.equal(r.notes.inserted, 2);
  const k = WorkspaceKey.fromUnlocked({ dek: Buffer.from(TEST_DEK), keyVersion: 1 }, t);
  try {
    const rows = await rowsOf<Record<string, unknown>>(f.db, t, 'notes');
    const opened = rows.map((x) => {
      const id = Number(x['id']);
      assert.equal(x['vault_path'], null, 'no plain path on a sealed row');
      return [k.open('notes', 'vault_path', id, x['vault_path_ct'] as Uint8Array), k.open('notes', 'source_uri', id, x['source_uri_ct'] as Uint8Array), x['scope']];
    }).sort();
    assert.deepEqual(opened, [['import:client/CLIENT/sealed/x.md', 'import:client/CLIENT/sealed/x.md', 'client'], ['import:work/notes/y.md', 'import:work/notes/y.md', 'work']]);
  } finally {
    k.dispose();
  }
  assert.equal(f.hook.filter((x) => x.kind === 'note').length - hook0, 2, 'the B1 index hook got each note');
});

test('KTD6: a connection whose key does not open is refused at the first upload call (WORKSPACE_LOCKED); nothing is kept', async () => {
  const t = await newWorkspace(f, 'on');
  const root = (f.ww as unknown as { root: string }).root;
  const kept0 = readdirSync(join(root, 'kept')).length;
  for (const c of [callerOf(t, { key: 'none' }), callerOf(t, { keyGrant: 'grant-of-someone-else' })]) {
    await assert.rejects(
      f.ww.upload(c, [{ name: 'bundle', text: jsonl([{ path: 'notes/z.md', text: md('SYNTHETIC locked') }]) }]),
      (e: unknown) => e instanceof WorkspaceWriteRefused && e.message === WORKSPACE_LOCKED,
    );
  }
  assert.equal(readdirSync(join(root, 'kept')).length, kept0);
});
