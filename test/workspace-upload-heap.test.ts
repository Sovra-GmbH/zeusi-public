// Review r3 P1 of #69 (docs/plans/2026-12-01-bulk-import-preview.md KTD17): what an upload preview keeps, and what its
// answer holds, keeps no reference into its notes' texts. V8 keeps a string cut out of a note (split, slice, a regex
// capture) as a slice that keeps the WHOLE note alive, and a walker over strings cannot see that, so this file measures
// the retained heap after forced garbage collections. --expose-gc is turned on in this file's own process only (node
// --test runs one process per file). PGlite with the real migrations (test/helpers/tenant-fixture.ts). Texts are
// SYNTHETIC: q, x, digits and plain words.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { setFlagsFromString } from 'node:v8';
import { runInNewContext } from 'node:vm';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Db } from '../src/db.ts';
import { TenantDirectory, TenantRouter, TenantWriter, TENANT_WR_ROLE } from '../src/tenants.ts';
import { freshString } from '../src/fresh-string.ts';
import { WORKSPACE_WRITE_CAPS, WorkspaceWrites, type WorkspaceCaller } from '../src/workspace-write.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { asLogin, plantWork, tenantTestDb } from './helpers/tenant-fixture.ts';

setFlagsFromString('--expose-gc');
const gc = runInNewContext('gc') as () => void;
/** heapUsed after four full collections. */
const heapAfterGc = (): number => {
  for (let i = 0; i < 4; i++) gc();
  return process.memoryUsage().heapUsed;
};
/**
 * Let the promise jobs of the call just made run: the workspace lane (WorkspaceWrites.serial) holds a call's answer until
 * its tail settles, so a measurement right after an `await` would count that answer on both sides.
 */
const settle = () => new Promise<void>((resolve) => setImmediate(resolve));
const MiB = 1024 * 1024;
const mib = (n: number) => `${(n / MiB).toFixed(2)} MiB`;

let db: Db;
let A: string;
let writer: TenantWriter;
let router: TenantRouter;
before(async () => {
  db = await tenantTestDb({ writer: true });
  await plantWork(db);
  const dir = new TenantDirectory({ connectAdmin: asLogin(db, 'zeusi_tenant_admin') });
  router = new TenantRouter({ connectRuntime: asLogin(db, 'zeusi_tenant_rt'), cacheMs: 0 });
  A = ((await dir.provision('github:771')) as { tenantId: string }).tenantId;
  writer = new TenantWriter({ connectWriter: asLogin(db, TENANT_WR_ROLE), check: (t) => router.check(t) });
});
after(async () => db.close());

test('review r3 P1: freshString returns an equal string that does not keep the string it was cut from alive (the control: a line cut by split does)', () => {
  for (const x of ['', 'q', 'a "quoted" \\ back\\slash', 'ctl \u0001\u001f\u007f', 'lone \ud800 and \udc00 surrogates', 'pair \ud83d\ude00 and \u0101']) {
    assert.equal(freshString(x), x);
  }
  // 20 lines of 100 characters, each cut out of its own 400 KB text: kept as cut, then as fresh copies.
  const keep = (copy: boolean): number => {
    const h0 = heapAfterGc();
    let lines: string[] | null = [];
    for (let k = 0; k < 20; k++) {
      const text = `${`q${k}`.padEnd(100, 'q')}\n${'SYNTHETIC filler words\n'.repeat(400_000 / 23)}`;
      const line = text.split('\n')[0]!;
      lines.push(copy ? freshString(line) : line);
    }
    const held = heapAfterGc() - h0;
    assert.equal(lines.length, 20);
    lines = null;
    return held;
  };
  const sliced = keep(false);
  const copied = keep(true);
  assert.ok(sliced > 5 * MiB, `the control: cut lines keep their texts (${mib(sliced)}), so this file can see a slice`);
  assert.ok(copied < 0.5 * MiB, `fresh copies keep only themselves: ${mib(copied)}`);
});

/** A store whose every workspace session open runs `onOpen` first (the upload preview's second open is its people query). */
function heapStore(onOpen: () => void) {
  return new WorkspaceWrites({
    workRoot: join(safeMkdtemp(join(tmpdir(), 'zeusi-upload-heap-')), 'workspace-import'),
    openWrite: async (t) => {
      onOpen();
      return writer.open(t);
    },
    encState: (t) => router.encState(t),
  });
}

/**
 * One note of about `bytes`: a title and a first line WITHOUT whitespace (oneLine returns such a line as it was cut, a
 * slice of the note), one headed rule entry whose handle (cut from the note too) the preview sends to its people query,
 * and filler lines with spaces.
 */
function flatNote(tag: string, bytes: number): string {
  const lines = ['---', 'date: 2026-11-10', `title: q${tag}${'q'.repeat(50)}`, '---', `q${tag}`.padEnd(100, 'q'), ''];
  let n = lines.join('\n').length;
  for (let i = 0; n < bytes; i++) {
    const l = `SYNTHETIC filler ${tag} line ${i} with plain words in it`;
    lines.push(l);
    n += l.length + 1;
  }
  lines.push('', `## 2026-11-10T10:00Z r3p1-${tag}`.padEnd(60, 'x'), 'Type: rule', `Subject: r3p1-${tag}`, '', 'SYNTHETIC rule text');
  return `${lines.join('\n')}\n`;
}

const NOTES = 20;
const PER_CALL = 4;
const NOTE_BYTES = 200_000;

/** NOTES notes of NOTE_BYTES in calls of PER_CALL; returns only the upload id (no text stays referenced here). */
async function uploadFlat(ww: WorkspaceWrites, c: WorkspaceCaller, tag: string, notes = NOTES, bytes = NOTE_BYTES): Promise<string> {
  let id: string | undefined;
  for (let k = 0; k < notes / PER_CALL; k++) {
    const text = Array.from({ length: PER_CALL }, (_, i) => JSON.stringify({ path: `r3p1/${tag}/c${k}/n${i}.md`, text: flatNote(`${tag}c${k}n${i}`, bytes) })).join('\n');
    assert.ok(Buffer.byteLength(text) <= WORKSPACE_WRITE_CAPS.uploadCallBytes);
    const r = await ww.upload(c, [{ name: 'bundle', text }], id);
    assert.equal(r.this_call.admitted, PER_CALL);
    id = r.upload_id;
  }
  return id!;
}

test('review r3 P1: an upload preview of 20 notes x 200 KB whose title, first line and entry handle have no whitespace keeps less than 1 MiB of heap: while it waits for its people query, previewed, its answer, and after its commit', { timeout: 300_000 }, async (t) => {
  let opens = 0;
  let during = 0;
  let armed = false;
  const onOpen = () => {
    // The upload preview opens a session for its room, then for its people query (structuredFate): the items, folders
    // and the handle map are alive during that second await.
    if (armed && ++opens === 2) during = heapAfterGc();
  };
  const c = (g: string): WorkspaceCaller => ({ tenantId: A, grantId: `grant-r3p1-heap-${g}`, subject: 'github:771', requestId: null });

  // Warm-up: the same code paths once (compiled code and caches are not what is measured), then dropped.
  const warm = heapStore(onOpen);
  const wid = await uploadFlat(warm, c('warm'), 'w', PER_CALL, 20_000);
  const wp = await warm.previewUpload(c('warm'), wid);
  await warm.commit(c('warm'), wp['preview_id'] as string);
  warm.close();

  // 1. Previewed, not committed (the preview holds one upload slot): its kept state, its answer, the people-query await.
  const ww = heapStore(onOpen);
  const id = await uploadFlat(ww, c('one'), 'a');
  armed = true;
  let answer: Record<string, unknown> | null = await ww.previewUpload(c('one'), id);
  armed = false;
  assert.equal(answer['status'], 'preview');
  assert.equal((answer['items'] as unknown[]).length, WORKSPACE_WRITE_CAPS.previewItemsShown);
  assert.equal((answer['counts'] as { rules: number }).rules, NOTES, 'every entry is counted');
  assert.ok(during > 0, 'the people query ran');
  await settle();
  const withAnswer = heapAfterGc();
  answer = null;
  const previewed = heapAfterGc();
  ww.close();
  const closed1 = heapAfterGc();

  // 2. The same, committed (the preview holds no slot): what stays is the committed preview and its upload's tombstone.
  const ww2 = heapStore(() => {});
  const id2 = await uploadFlat(ww2, c('two'), 'b');
  const pid = (await ww2.previewUpload(c('two'), id2))['preview_id'] as string; // the answer itself is not kept here
  const r = await ww2.commit(c('two'), pid);
  assert.equal(r.notes.inserted + r.notes.unchanged, NOTES, 'every note is saved');
  await settle();
  const committed = heapAfterGc();
  ww2.close();
  const closed2 = heapAfterGc();

  // A slice would keep each shown note whole: 20 x 200 KB is about 3.8 MiB.
  const limit = 1 * MiB;
  t.diagnostic(JSON.stringify({
    r3p1HeapMiB: { peopleQuery: (during - closed1) / MiB, previewed: (previewed - closed1) / MiB, answer: (withAnswer - previewed) / MiB, committed: (committed - closed2) / MiB },
  }));
  assert.ok(during - closed1 < limit, `while the people query runs: ${mib(during - closed1)}`);
  assert.ok(previewed - closed1 < limit, `the previewed upload: ${mib(previewed - closed1)}`);
  assert.ok(withAnswer - previewed < limit, `the preview's answer: ${mib(withAnswer - previewed)}`);
  assert.ok(committed - closed2 < limit, `the committed preview and its tombstone: ${mib(committed - closed2)}`);
});
