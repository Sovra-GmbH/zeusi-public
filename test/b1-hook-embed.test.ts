// The embedding write hook (docs/plans/2026-12-04-local-semantic-personal.md U4, KTD9, KTD10): a sealed write embeds
// its passages within the budget, reuses unchanged ones by digest, backfills older ones (at most 256, newest first)
// and never fails because of the model (R12). PGlite with the real migrations, the REAL index hook, the fake model
// (test/helpers/fake-embedder.ts), a FIXED test DEK. No network.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { dbCoverage, loadPacked, type Manifest, type Packed } from '../src/b1-index.ts';
import { createLocalEmbedder, disabledEmbedder } from '../src/local-embed.ts';
import { LOCAL_EMBED_ID } from '../src/local-embed-model.ts';
import { WorkspaceKey } from '../src/workspace-seal.ts';
import { callerOf, commitDocs, counts, hqItem, newWorkspace, TEST_DEK } from './helpers/c6-fixture.ts';
import { fakeEmbedder, fakeWorker, type FakeEmbedder } from './helpers/fake-embedder.ts';
import { c7World, type C7World } from './helpers/c7-sealed.ts';
import { asOwner } from './helpers/tenant-fixture.ts';

let w: C7World;
let fe: FakeEmbedder;
before(async () => {
  fe = fakeEmbedder();
  w = await c7World({ embedder: fe.embedder });
});
after(async () => {
  await fe.embedder.close();
  await w.f.close();
});

const md = (title: string, text: string) => ({ kind: 'markdown' as const, title, text });
const sections = (prefix: string, n: number, word = 'note') => Array.from({ length: n }, (_, i) => `## ${prefix} ${i}\n\n${word} ${prefix} section ${i} text.\n`).join('\n');
const keyOf = (t: string) => WorkspaceKey.fromUnlocked({ dek: Buffer.from(TEST_DEK), keyVersion: 1 }, t);

async function packedOf(t: string): Promise<Packed> {
  const s = await w.f.router.open(t);
  const key = keyOf(t);
  try {
    const { coverage } = await dbCoverage(s, 1);
    return (await loadPacked(s, key, coverage, { embedder: LOCAL_EMBED_ID })).packed;
  } finally {
    key.dispose();
    await s.close();
  }
}
const withVec = (p: Packed) => [...p.chunkIds].filter((_, i) => p.vecHas[i] === 1);
const without = (p: Packed) => [...p.chunkIds].filter((_, i) => p.vecHas[i] !== 1);
async function manifestOf(t: string): Promise<Manifest> {
  const r = await asOwner(w.f.db, async () => (await w.f.db.query<{ blob_ct: Uint8Array }>(`SELECT blob_ct FROM "${t}".b1_index WHERE kind = 'manifest'`)).rows[0]!);
  const k = keyOf(t);
  try {
    return JSON.parse(k.openIndex({ kind: 'manifest' }, r.blob_ct).toString('utf8')) as Manifest;
  } finally {
    k.dispose();
  }
}
const inTodo = (m: Manifest, id: number) => m.vec!.todo.some(([lo, hi]) => lo <= id && id <= hi);
async function using<T>(e: FakeEmbedder | ReturnType<typeof disabledEmbedder>, bounds: C7World['embed']['bounds'], fn: () => Promise<T>): Promise<T> {
  const prev = { ...w.embed };
  w.embed.embedder = 'embedder' in e ? e.embedder : e;
  if (bounds) w.embed.bounds = bounds;
  else delete w.embed.bounds;
  try {
    return await fn();
  } finally {
    w.embed.embedder = prev.embedder;
    if (prev.bounds) w.embed.bounds = prev.bounds;
    else delete w.embed.bounds;
  }
}
const snap = () => ({ ...w.stats });
const delta = (a: ReturnType<typeof snap>) => Object.fromEntries(Object.entries(w.stats).map(([k, v]) => [k, v - a[k as keyof typeof a]])) as Record<keyof typeof a, number>;

test('AE3 (R12): a model that fails every input never fails the write: the commit succeeds, the rows are stored, every passage is counted missed and stays in todo; the next write with a working model backfills them', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  const broken = fakeEmbedder({ mode: 'error' });
  const s0 = snap();
  const r = await using(broken, undefined, () => commitDocs(w.f, c, [md('Leave', `# Leave\n\n${sections('leave', 3, 'vacation')}`)]));
  assert.equal((r as { status?: string }).status, 'ok', 'the write committed');
  const d = delta(s0);
  assert.equal(d.vectorsMissed, 3, 'three passages, each counted');
  assert.equal(d.vectorsEmbedded, 0);
  assert.equal(d.vectorsBackfilled, 0, 'a failing model is not asked to backfill');
  assert.equal(d.segments, 1, 'the segment (words) was still written');
  assert.equal((await counts(w.f.db, t))['chunks'], 4, 'the rows are stored');
  const m = await manifestOf(t);
  const missing = without(await packedOf(t));
  assert.equal(missing.length, 3);
  for (const id of missing) assert.ok(inTodo(m, id), `chunk ${id} is in todo`);
  assert.equal(broken.embedder.state(), 'on', 'a per-item model error is not a latch');
  await broken.embedder.close();

  const s1 = snap();
  await commitDocs(w.f, c, [md('Next', '# Next\n\nThe build cache is cleared.\n')]);
  assert.equal(delta(s1).vectorsBackfilled, 3, 'backfilled by the next write');
  assert.deepEqual(without(await packedOf(t)), []);
  assert.deepEqual((await manifestOf(t)).vec?.todo, []);
});

test('R11: a resync of a note with one changed paragraph embeds only that passage; the unchanged ones are reused by digest (new chunk ids, same vectors)', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  const body = (third: string) => `# Plan\n\nThe pricing adjustment is planned.\n\n## Lead\n\nVacation requests are approved by the lead.\n\n## Third\n\n${third}\n`;
  await w.f.ww.sync(c, [hqItem('alpha', '2026-10-15-plan.md', 'Plan', body('Tenants must give notice.'))], []);
  const s0 = snap();
  await w.f.ww.sync(c, [hqItem('alpha', '2026-10-15-plan.md', 'Plan', body('Tenants must give notice before moving out.'))], []);
  const d = delta(s0);
  assert.equal(d.vectorsReused, 2, 'two unchanged passages reused');
  assert.equal(d.vectorsEmbedded, 1, 'one changed passage embedded');
  assert.equal(d.vectorsMissed, 0);
  assert.deepEqual(without(await packedOf(t)), []);
});

test('R13 backfill bound: 300 passages without a vector and one small write -> exactly 256 backfilled, newest first; the next write takes the rest', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await using(disabledEmbedder(), undefined, async () => {
    for (let n = 0; n < 15; n++) await commitDocs(w.f, c, [md(`Bulk ${n}`, `# Bulk ${n}\n\n${sections(`b${n}`, 20)}`)]);
  });
  const before0 = await packedOf(t);
  assert.equal(before0.chunkIds.length, 300);
  assert.equal(withVec(before0).length, 0, 'written with the switch off');
  const s0 = snap();
  await commitDocs(w.f, c, [md('Small', '# Small\n\nThe garden needs water.\n')]);
  assert.equal(delta(s0).vectorsBackfilled, 256);
  const p = await packedOf(t);
  const old = [...before0.chunkIds].sort((a, b) => b - a);
  const has = new Set(withVec(p));
  assert.ok(old.slice(0, 256).every((id) => has.has(id)), 'the 256 newest old passages');
  assert.ok(old.slice(256).every((id) => !has.has(id)), 'the 44 oldest wait');
  const s1 = snap();
  await commitDocs(w.f, c, [md('Small 2', '# Small 2\n\nThe build cache is cleared.\n')]);
  assert.equal(delta(s1).vectorsBackfilled, 44);
  assert.deepEqual(without(await packedOf(t)), []);
  assert.deepEqual((await manifestOf(t)).vec?.todo, []);
});

test('KTD10 budgets: at 400 ms a passage, a 1000 ms transaction budget embeds 3 and leaves the rest in todo; a 2000 ms call budget spreads over the transactions of one write call, then stops', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  const slow = fakeEmbedder({ msPerItem: 400 });
  const s0 = snap();
  await using(slow, { txBudgetMs: 1000 }, () => commitDocs(w.f, c, [md('Five', `# Five\n\n${sections('five', 5)}`)]));
  let d = delta(s0);
  assert.equal(d.vectorsEmbedded, 3);
  assert.equal(d.vectorsMissed, 2);
  assert.equal(d.embedMs, 1200, 'the charged time (the check runs before each passage: one passage of overrun at most)');
  const m = await manifestOf(t);
  assert.equal(without(await packedOf(t)).filter((id) => inTodo(m, id)).length, 2);

  // One write call (a sync of three notes = three transactions, three passages each), call budget 2000: 3 + 2 + 0.
  const s1 = snap();
  await using(slow, { txBudgetMs: 1000, callBudgetMs: 2000, backfillMax: 0 }, () => w.f.ww.sync(c, [
    hqItem('beta', '2026-10-01-a.md', 'A', `# A\n\n${sections('a', 3)}`),
    hqItem('beta', '2026-10-01-b.md', 'B', `# B\n\n${sections('b', 3)}`),
    hqItem('beta', '2026-10-01-c.md', 'C', `# C\n\n${sections('c', 3)}`),
  ], []));
  d = delta(s1);
  assert.equal(d.segments, 3);
  assert.equal(d.vectorsEmbedded, 5);
  assert.equal(d.vectorsMissed, 4);
  assert.equal(d.embedMs, 2000);
  await slow.embedder.close();
});

test('switch off: writes persist v2 layers with no vector and a growing todo; nothing is embedded; no sealed row ever gets an embedding column value', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  const spawned = fe.worker.spawned();
  const seen = fe.worker.seen.length;
  const s0 = snap();
  await using(disabledEmbedder(), undefined, async () => {
    await commitDocs(w.f, c, [md('Off 1', '# Off 1\n\nVacation requests are approved.\n')]);
    await commitDocs(w.f, c, [md('Off 2', '# Off 2\n\nThe build cache is cleared.\n')]);
  });
  const d = delta(s0);
  assert.equal(d.vectorsEmbedded + d.vectorsBackfilled + d.vectorsReused, 0);
  assert.equal(d.vectorsMissed, 2, 'each write\'s passage, the first write (a full build) included');
  assert.equal(fe.worker.spawned(), spawned);
  assert.equal(fe.worker.seen.length, seen, 'the model saw nothing');
  const m = await manifestOf(t);
  assert.equal(m.v, 2);
  const p = await packedOf(t);
  assert.equal(withVec(p).length, 0);
  for (const id of p.chunkIds) assert.ok(inTodo(m, id));
  const n = await asOwner(w.f.db, async () => (await w.f.db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM "${t}".chunks WHERE embedding IS NOT NULL OR embed_model IS NOT NULL OR text IS NOT NULL`)).rows[0]!.n);
  assert.equal(n, 0, 'sealed rows: no plain text, no embedding');
});

test('R12: an embedder that throws (not only misses) never fails the write either: committed, every passage counted missed and queued', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  const prev = w.embed.embedder;
  w.embed.embedder = {
    id: LOCAL_EMBED_ID, dims: 384, state: () => 'on', close: async () => {},
    embedQuery: async () => { throw new Error('model exploded'); },
    embedPassages: async () => { throw new Error('model exploded'); },
  };
  const s0 = snap();
  try {
    const r = await commitDocs(w.f, c, [md('Two', `# Two\n\n${sections('two', 2)}`)]);
    assert.equal((r as { status?: string }).status, 'ok', 'the write committed');
  } finally {
    w.embed.embedder = prev;
  }
  const d = delta(s0);
  assert.equal(d.vectorsMissed, 2);
  assert.equal(d.vectorsEmbedded + d.vectorsBackfilled, 0);
  const m = await manifestOf(t);
  const missing = without(await packedOf(t));
  assert.equal(missing.length, 2);
  for (const id of missing) assert.ok(inTodo(m, id));
});

test('KTD10: a write while the model is still loading waits at most its transaction budget, then commits; its passages are counted missed and queued (the lock is never held for the load)', { timeout: 30_000 }, async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  const prev = { embedder: w.embed.embedder, bounds: w.embed.bounds };
  const loading = createLocalEmbedder({ dir: '/fake-models', spawn: fakeWorker({ mode: 'stall' }).spawn, log: () => {}, bounds: { loadTimeoutMs: 60_000 } });
  w.embed.embedder = loading;
  w.embed.bounds = { txBudgetMs: 150 };
  const s0 = snap();
  let took: number;
  try {
    const t0 = performance.now();
    const r = await commitDocs(w.f, c, [md('Two', `# Two\n\n${sections('two', 2)}`)]);
    took = performance.now() - t0;
    assert.equal((r as { status?: string }).status, 'ok', 'the write committed');
  } finally {
    w.embed.embedder = prev.embedder;
    if (prev.bounds) w.embed.bounds = prev.bounds;
    else delete w.embed.bounds;
    await loading.close();
  }
  assert.ok(took < 10_000, `bounded by the budget, not by the load (${Math.round(took)} ms)`);
  const d = delta(s0);
  assert.equal(d.vectorsMissed, 2);
  assert.equal(d.vectorsEmbedded + d.vectorsBackfilled, 0);
  const m = await manifestOf(t);
  const missing = without(await packedOf(t));
  assert.equal(missing.length, 2);
  for (const id of missing) assert.ok(inTodo(m, id));
});

/** Flip one byte of a sealed column of one row (owner SQL): the row no longer opens (a tag failure), as in review r1's probe. */
async function corrupt(t: string, table: 'chunks' | 'notes', col: 'text_ct' | 'title_ct', id: number): Promise<void> {
  await asOwner(w.f.db, async () => {
    const ct = Buffer.from((await w.f.db.query<{ ct: Uint8Array }>(`SELECT ${col} AS ct FROM "${t}".${table} WHERE id = $1`, [id])).rows[0]!.ct);
    ct[ct.length >> 1]! ^= 1;
    await w.f.db.query(`UPDATE "${t}".${table} SET ${col} = $2 WHERE id = $1`, [id, ct]);
  });
}

test('review r1 P2-1: backfill opens the rows one by one when a batch does not open: the passages that open get their vectors, a chunk or a note row that does not open leaves the todo (later writes do not open it again), and the write commits', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  await using(disabledEmbedder(), undefined, () => commitDocs(w.f, c, [md('Old', `# Old\n\n${sections('old', 4)}`)]));
  await using(disabledEmbedder(), undefined, () => commitDocs(w.f, c, [md('Other', `# Other\n\n${sections('other', 2)}`)]));
  const waiting = without(await packedOf(t));
  assert.equal(waiting.length, 6, 'four Old passages, then two Other passages, all in todo');
  const badChunk = waiting[1]!;
  const otherNote = await asOwner(w.f.db, async () => Number((await w.f.db.query<{ n: string }>(`SELECT note_id::text AS n FROM "${t}".chunks WHERE id = $1`, [waiting[4]!])).rows[0]!.n));
  await corrupt(t, 'chunks', 'text_ct', badChunk);
  await corrupt(t, 'notes', 'title_ct', otherNote);
  const s0 = snap();
  const r = await commitDocs(w.f, c, [md('New', '# New\n\nThe roof was repaired in spring.\n')]);
  assert.equal((r as { status?: string }).status, 'ok', 'the write committed');
  assert.equal(delta(s0).vectorsBackfilled, 3, 'the three Old passages that open are backfilled');
  const still = without(await packedOf(t));
  assert.deepEqual(still, [badChunk, waiting[4]!, waiting[5]!].sort((a, b) => a - b), 'only the rows that do not open (and the passages of the note that does not open) lack a vector');
  const m = await manifestOf(t);
  for (const id of waiting) assert.equal(inTodo(m, id), false, `${id} left the newest-first window`);
  const s1 = snap();
  await commitDocs(w.f, c, [md('Later', '# Later\n\nThe fence was painted green.\n')]);
  assert.equal(delta(s1).vectorsBackfilled, 0, 'nothing is left to backfill: the rows that do not open are not tried again');
});
