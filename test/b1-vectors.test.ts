// B1 index v2 (docs/plans/2026-12-04-local-semantic-personal.md U3, KTD6-KTD8): meaning vectors live only inside sealed
// v2 layers and the packed copy; v1 layers still load; a tampered or foreign object fails closed into the rebuild;
// tombstones, orphans, compaction and the rebuild's carry-over by digest; packed accounting and the generic wipe.
// PGlite with the real migrations, the REAL index hook with the fake model (test/helpers/fake-embedder.ts), a FIXED
// test DEK. No network, no Neon, no real workspace or key.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { B1Cache } from '../src/b1-cache.ts';
import {
  COMPACT_SEGMENTS, dbCoverage, encodeVector, exactTodo, IndexStale, loadPacked, Merged, pack, persistFull, rangesAdd, rangesNormalize,
  rangesSubtract, todoOf, wipePacked, type Manifest, type Packed, type VectorEntry,
} from '../src/b1-index.ts';
import { toTsvector } from '../src/b1-lexer.ts';
import type { Db } from '../src/db.ts';
import { disabledEmbedder, passageDigest, passageInput, quantize } from '../src/local-embed.ts';
import { LOCAL_EMBED_DIMS, LOCAL_EMBED_ID } from '../src/local-embed-model.ts';
import { openedRow, sealedUpdateSql, sealRow, WorkspaceKey } from '../src/workspace-seal.ts';
import { callerOf, commitDocs, hqItem, newWorkspace, TEST_DEK } from './helpers/c6-fixture.ts';
import { conceptVector, fakeEmbedder, withId, type FakeEmbedder } from './helpers/fake-embedder.ts';
import { c7World, proofFor, type C7World } from './helpers/c7-sealed.ts';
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

const ID = LOCAL_EMBED_ID;
const md = (title: string, text: string) => ({ kind: 'markdown' as const, title, text });
const keyOf = (t: string) => {
  const k = WorkspaceKey.fromUnlocked({ dek: Buffer.from(TEST_DEK), keyVersion: 1 }, t);
  k.startCounter(0);
  return k;
};

async function packedOf(t: string, meaning = true): Promise<{ packed: Packed; rebuilt: boolean }> {
  const s = await w.f.router.open(t);
  const key = keyOf(t);
  try {
    const { coverage } = await dbCoverage(s, 1);
    return await loadPacked(s, key, coverage, meaning ? { embedder: ID } : undefined);
  } finally {
    key.dispose();
    await s.close();
  }
}

/** chunk id -> [scale, ...int8 values] of every packed vector. */
function vecs(p: Packed): Map<number, number[]> {
  const out = new Map<number, number[]>();
  p.chunkIds.forEach((id, i) => {
    if (p.vecHas[i] === 1) out.set(id, [p.vecScale[i]!, ...p.vecQ.subarray(i * LOCAL_EMBED_DIMS, (i + 1) * LOCAL_EMBED_DIMS)]);
  });
  return out;
}

interface Obj { kind: 'base' | 'segment' | 'manifest'; shard_no: number; generation: string; blob_ct: Uint8Array }
const objects = (t: string) => asOwner(w.f.db, async () => (await w.f.db.query<Obj>(
  `SELECT kind, shard_no, generation::text AS generation, blob_ct FROM "${t}".b1_index ORDER BY kind, shard_no`)).rows);
function plainOf(t: string, r: Obj): Buffer {
  const k = keyOf(t);
  try {
    return k.openIndex(r.kind === 'manifest' ? { kind: 'manifest' } : { kind: r.kind, no: r.shard_no }, r.blob_ct);
  } finally {
    k.dispose();
  }
}
const headerOf = (plain: Buffer) => JSON.parse(plain.subarray(8, 8 + plain.readUInt32LE(4)).toString('utf8')) as Record<string, unknown>;
const manifestOf = async (t: string) => JSON.parse(plainOf(t, (await objects(t)).find((r) => r.kind === 'manifest')!).toString('utf8')) as Manifest;

/** chunk id -> its passage input, opened from the rows as the owner (title + heading_path + text). */
async function passagesIn(t: string): Promise<Map<number, string>> {
  const key = keyOf(t);
  try {
    return await asOwner(w.f.db, async () => {
      const notes = new Map((await w.f.db.query<Record<string, unknown>>(`SELECT id, key_version, title, title_ct FROM "${t}".notes`)).rows
        .map((r) => [Number(r['id']), String(openedRow(key, 'notes', r, ['title'])['title'])]));
      const out = new Map<number, string>();
      for (const r of (await w.f.db.query<Record<string, unknown>>(`SELECT id, note_id, key_version, heading_path, heading_path_ct, text, text_ct FROM "${t}".chunks`)).rows) {
        const o = openedRow(key, 'chunks', r, ['heading_path', 'text']);
        out.set(Number(r['id']), passageInput(notes.get(Number(r['note_id']))!, (o['heading_path'] as string | null) ?? null, String(o['text'])));
      }
      return out;
    });
  } finally {
    key.dispose();
  }
}
const modelVec = (input: string) => {
  const v = quantize(conceptVector(input));
  return [v.scale, ...v.q];
};
const close = (a: number[] | undefined, b: number[]) => a !== undefined && Math.abs(a[0]! - b[0]!) < 1e-6 && a.slice(1).every((x, i) => x === b[i + 1]);

// ---- the frozen v1 format (src/b1-index.ts before this change), to prove old objects load and old code refuses new ones

function v1EncodeLayer(h: Record<string, unknown>, chunks: ReadonlyArray<{ id: number; noteId: number; vec: Buffer }>): Buffer {
  const header = Buffer.from(JSON.stringify({ ...h, nChunks: chunks.length }), 'utf8');
  const parts: Buffer[] = [Buffer.from('B1L1', 'ascii'), Buffer.alloc(4), header];
  parts[1]!.writeUInt32LE(header.length);
  for (const c of chunks) {
    const b = Buffer.alloc(20);
    b.writeDoubleLE(c.id, 0);
    b.writeDoubleLE(c.noteId, 8);
    b.writeUInt32LE(c.vec.length, 16);
    parts.push(b, c.vec);
  }
  return Buffer.concat(parts);
}
function v1DecodeLayer(b: Buffer): { h: Record<string, unknown> } {
  if (b.length < 8 || !b.subarray(0, 4).equals(Buffer.from('B1L1', 'ascii'))) throw new IndexStale('not an index layer');
  const hl = b.readUInt32LE(4);
  return { h: JSON.parse(b.subarray(8, 8 + hl).toString('utf8')) as Record<string, unknown> };
}
const v1ManifestAccepts = (m: { v: number }) => m.v === 1;

test('v2 round trip: a sealed write stores its passages\' vectors only inside sealed layers (B1L2, header vec: the first write\'s base shard, then one segment per write), the manifest is v2 with an empty todo, and the packed copy holds exactly the model\'s vector per chunk', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [md('Seed', '# Seed\n\nTenants must give notice before moving.\n')]);
  const base = (await objects(t)).filter((r) => r.kind === 'base');
  assert.equal(base.length, 1, 'the first write builds the index (no manifest yet)');
  assert.deepEqual(headerOf(plainOf(t, base[0]!))['vec'], { embedder: ID, dims: LOCAL_EMBED_DIMS, n: 1 });
  assert.equal((await manifestOf(t)).v, 2, 'a full build writes a v 2 manifest (an old image refuses it)');
  await commitDocs(w.f, callerOf(t), [md('Team handbook', '# Leave\n\nVacation requests are approved by the team lead.\n\n## Builds\n\nThe build cache is cleared every Sunday night.\n')]);
  const segs = (await objects(t)).filter((r) => r.kind === 'segment');
  assert.equal(segs.length, 1);
  const plain = plainOf(t, segs[0]!);
  assert.equal(plain.subarray(0, 4).toString('ascii'), 'B1L2');
  const h = headerOf(plain);
  assert.equal(h['v'], 2);
  assert.deepEqual(h['vec'], { embedder: ID, dims: LOCAL_EMBED_DIMS, n: 2 });
  const m = await manifestOf(t);
  assert.equal(m.v, 2);
  assert.deepEqual(m.vec, { embedder: ID, todo: [] });
  const { packed, rebuilt } = await packedOf(t);
  assert.equal(rebuilt, false);
  assert.equal(packed.embedder, ID);
  const inputs = await passagesIn(t);
  const v = vecs(packed);
  assert.equal(v.size, 3);
  for (const [id, input] of inputs) assert.ok(close(v.get(id), modelVec(input)), `chunk ${id}`);
  // Nothing of a vector outside the sealed layers: the overlay's embedding column stays NULL on every sealed row.
  const plainCols = await asOwner(w.f.db, async () => (await w.f.db.query<{ n: number }>(
    `SELECT count(*)::int AS n FROM "${t}".chunks WHERE embedding IS NOT NULL OR embed_model IS NOT NULL`)).rows[0]!.n);
  assert.equal(plainCols, 0);
});

test('rollback safety: the frozen v1 decoder refuses a v2 layer with IndexStale (the magic), never a misparse; the frozen v1 manifest rule refuses a v2 manifest (-> an old image rebuilds from rows)', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [md('Seed', '# Seed\n\nbeta passage.\n')]);
  await commitDocs(w.f, callerOf(t), [md('Rollback', '# One\n\nalpha passage.\n')]);
  const seg = (await objects(t)).find((r) => r.kind === 'segment')!;
  assert.throws(() => v1DecodeLayer(plainOf(t, seg)), (e: unknown) => e instanceof IndexStale && /not an index layer/.test((e as Error).message));
  assert.equal(v1ManifestAccepts(await manifestOf(t)), false);
});

test('v1 still loads: a v1 index (frozen old encoder, v1 manifest) loads with no vectors and no rebuild; the next write embeds its own passages and backfills the old ones (todo [1, max] for a v1 manifest)', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Old', '# Old\n\nVacation requests are approved by the team lead.\n\n## Two\n\nThe pricing adjustment is planned.\n')]);
  // Rewrite the index as an old image would have: one v1 base shard + a v1 manifest.
  const key = keyOf(t);
  try {
    const s = await w.f.router.open(t);
    let merged: Merged;
    let coverage: Manifest['coverage'];
    try {
      coverage = (await dbCoverage(s, 1)).coverage;
      const { buildFromRows } = await import('../src/b1-index.ts');
      merged = await buildFromRows(s, key);
    } finally {
      await s.close();
    }
    const gen = 7;
    const h = { v: 1, kind: 'base', no: 0, generation: gen, keyVersion: 1, notes: [...merged.notes.values()], facts: [], decisions: [], links: [], tomb: { chunks: [] } };
    const layer = v1EncodeLayer(h, [...merged.chunks.values()]);
    const manifest = { v: 1, kind: 'manifest', generation: gen, keyVersion: 1, coverage, base: [{ no: 0, generation: gen, bytes: layer.length }], segments: [], nextSegment: 0 };
    const lb = key.sealIndex({ kind: 'base', no: 0 }, layer);
    const mb = key.sealIndex({ kind: 'manifest' }, Buffer.from(JSON.stringify(manifest), 'utf8'));
    await asOwner(w.f.db, async () => {
      await w.f.db.query(`DELETE FROM "${t}".b1_index`);
      await w.f.db.query(`INSERT INTO "${t}".b1_index (key_version, kind, shard_no, generation, blob_ct) VALUES (1, 'base', 0, $1, $2::bytea), (1, 'manifest', 0, $1, $3::bytea)`, [gen, lb, mb]);
    });
  } finally {
    key.dispose();
  }
  const before = await packedOf(t);
  assert.equal(before.rebuilt, false, 'the v1 index loads');
  assert.equal(before.packed.chunkIds.length, 2);
  assert.equal(vecs(before.packed).size, 0, 'a v1 index has no vectors');
  const bf = w.stats.vectorsBackfilled;
  await commitDocs(w.f, c, [md('New', '# New\n\nThe build cache is cleared.\n')]);
  assert.equal(w.stats.vectorsBackfilled, bf + 2, 'both old passages backfilled by the next write');
  const after = await packedOf(t);
  assert.equal(after.rebuilt, false);
  assert.equal(vecs(after.packed).size, 3);
  assert.deepEqual((await manifestOf(t)).vec, { embedder: ID, todo: [] });
});

test('tamper (AE5): one changed byte in a sealed v2 segment -> the read rebuilds from rows and packs no vector from that segment (the others are carried over by digest); a segment copied from another workspace does not open', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  await commitDocs(w.f, c, [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  await commitDocs(w.f, c, [md('A', '# A\n\nVacation requests are approved by the team lead.\n')]);
  await commitDocs(w.f, c, [md('B', '# B\n\nThe build cache is cleared every Sunday night.\n')]);
  const inputs = await passagesIn(t);
  const idA = [...inputs].find(([, s]) => s.includes('Vacation'))![0];
  const idB = [...inputs].find(([, s]) => s.includes('build cache'))![0];
  const segs = (await objects(t)).filter((r) => r.kind === 'segment');
  assert.equal(segs.length, 2);
  const last = segs[segs.length - 1]!;
  const bad = Buffer.from(last.blob_ct);
  bad[bad.length - 5] = bad[bad.length - 5]! ^ 0x01;
  await asOwner(w.f.db, async () => { await w.f.db.query(`UPDATE "${t}".b1_index SET blob_ct = $1::bytea WHERE kind = 'segment' AND shard_no = $2`, [bad, last.shard_no]); });
  const r = await packedOf(t);
  assert.equal(r.rebuilt, true, 'a tampered segment does not open: rebuild from rows');
  assert.equal(r.packed.chunkIds.length, 3, 'word search still has every passage');
  const v = vecs(r.packed);
  assert.ok(close(v.get(idA), modelVec(inputs.get(idA)!)), 'the intact segment\'s vector is carried over');
  assert.equal(v.has(idB), false, 'no vector from the tampered segment');

  // Another workspace's segment at the same position: sealed under another tenant's index AAD.
  const u = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(u), [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  await commitDocs(w.f, callerOf(u), [md('U', '# U\n\nTenants must give notice before moving.\n')]);
  const foreign = (await objects(u)).find((x) => x.kind === 'segment')!;
  const t2 = await newWorkspace(w.f, 'on');
  w.embed.embedder = disabledEmbedder();
  try {
    await commitDocs(w.f, callerOf(t2), [md('Seed', '# Seed\n\nThe garden needs water.\n')]);
  } finally {
    w.embed.embedder = fe.embedder;
  }
  await commitDocs(w.f, callerOf(t2), [md('T2', '# T2\n\nThe pricing adjustment is planned.\n')]);
  const own = (await objects(t2)).find((x) => x.kind === 'segment')!;
  await asOwner(w.f.db, async () => { await w.f.db.query(`UPDATE "${t2}".b1_index SET blob_ct = $1::bytea WHERE kind = 'segment' AND shard_no = $2`, [foreign.blob_ct, own.shard_no]); });
  const r2 = await packedOf(t2);
  assert.equal(r2.rebuilt, true);
  assert.equal(vecs(r2.packed).size, 0, 'nothing from the foreign object, and t2\'s own segment is gone');
});

test('tombstones (KTD7): a passage backfilled by a vector-only record and then deleted leaves neither chunk nor vector; coverage still matches (no rebuild, no resurrection)', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  w.embed.embedder = disabledEmbedder();
  try {
    await w.f.ww.sync(c, [hqItem('alpha', '2026-10-15-ka.md', 'Leave', '# Leave\n\nVacation requests are approved.\n\n## More\n\nHoliday approval by the lead.')], []);
  } finally {
    w.embed.embedder = fe.embedder;
  }
  assert.equal(vecs((await packedOf(t)).packed).size, 0, 'written with the switch off: no vector, both ids in todo');
  assert.ok((await manifestOf(t)).vec!.todo.length > 0);
  const bf = w.stats.vectorsBackfilled;
  await commitDocs(w.f, c, [md('Other', '# Other\n\nThe build cache is cleared.\n')]);
  assert.equal(w.stats.vectorsBackfilled, bf + 2, 'the next write backfilled both as vector-only records');
  const seg = (await objects(t)).filter((r) => r.kind === 'segment').at(-1)!;
  const h = headerOf(plainOf(t, seg));
  assert.equal(h['nChunks'], 1, 'the segment adds one chunk ...');
  assert.deepEqual(h['vec'], { embedder: ID, dims: LOCAL_EMBED_DIMS, n: 3 }, '... and three vectors (one own, two backfilled)');
  const rebuilds = w.stats.rebuilds;
  await w.f.ww.sync(c, [], ['alpha/2026-10-15-ka.md']);
  const r = await packedOf(t);
  assert.equal(r.rebuilt, false, 'coverage matches: chunks only');
  assert.equal(w.stats.rebuilds, rebuilds);
  assert.equal(r.packed.chunkIds.length, 1);
  assert.equal(vecs(r.packed).size, 1, 'the deleted passages\' vectors are gone with them');
});

const note = (id: number) => ({ id, title: `n${id}`, vaultPath: `p${id}`, sourceUri: `u${id}`, fm: null });
const chunk = (id: number, noteId: number) => ({ id, noteId, vec: encodeVector(toTsvector(`word${id}`)) });
const vector = (id: number, fill = 3): VectorEntry => ({ id, digest: passageDigest(`p${id}`), scale: 0.01, q: new Int8Array(LOCAL_EMBED_DIMS).fill(fill) });
const none = { notes: [], facts: [], decisions: [], links: [], tomb: { chunks: [] } };

test('orphans (KTD7, unit): a vector record after its chunk\'s tombstone never creates the chunk, is never packed, and is never persisted; a vector of another embedder is never kept', async () => {
  const m = new Merged(ID);
  m.apply({ ...none, notes: [note(1)] }, [chunk(10, 1), chunk(12, 1)], [vector(10)], ID);
  m.apply({ ...none, tomb: { chunks: [{ id: 10, note: 1 }] } }, []);
  assert.equal(m.vectors.has(10), false, 'a tombstone drops the vector with its chunk');
  m.apply(none, [], [vector(10), vector(11), vector(12)], ID);
  m.apply(none, [], [vector(12, 9)], 'another-model@x');
  assert.deepEqual([...m.chunks.keys()], [12]);
  assert.equal(m.coverage().chunks.n, 1, 'coverage counts chunks only');
  assert.equal(m.liveVector(10), undefined);
  assert.equal(m.liveVector(11), undefined);
  assert.equal(m.liveVector(12)!.q[0], 3, 'another embedder\'s vector was ignored');
  const p = pack(m, 1, true);
  assert.deepEqual([...p.chunkIds], [12]);
  assert.equal(p.vecHas.length, 1);
  assert.equal(p.vecQ.length, LOCAL_EMBED_DIMS);
  // persistFull writes base shards through the same rule: capture its statements with a recording Db.
  const puts: Array<{ kind: string; no: number; blob: Buffer }> = [];
  const db: Db = {
    label: 'rec',
    query: async (sql: string, params?: unknown[]) => {
      if (/^INSERT INTO/.test(sql.trim())) puts.push({ kind: String(params![1]), no: Number(params![2]), blob: params![4] as Buffer });
      return { rows: [], rowCount: 0 } as never;
    },
    exec: async () => {},
    close: async () => {},
  };
  const t = 'zt_aaaaaaaaaaaaaaaaaaaaaaaaaa';
  const key = keyOf(t);
  try {
    const man = await persistFull(db, key, m, 3);
    assert.deepEqual(man.vec, { embedder: ID, todo: [] });
    const base = puts.find((x) => x.kind === 'base')!;
    const h = headerOf(key.openIndex({ kind: 'base', no: base.no }, base.blob));
    assert.deepEqual(h['vec'], { embedder: ID, dims: LOCAL_EMBED_DIMS, n: 1 }, 'only the live chunk\'s vector is persisted');
  } finally {
    key.dispose();
  }
});

test('compaction and a full rebuild keep every vector byte for byte (no re-embedding); a rebuild carries a vector only when its digest equals the rebuilt passage\'s', async () => {
  const t = await newWorkspace(w.f, 'on');
  const c = callerOf(t);
  const items = Array.from({ length: COMPACT_SEGMENTS + 2 }, (_, i) => hqItem('beta', `2026-10-01-c${i}.md`, `C${i}`, `# C${i}\n\nThe pricing adjustment ${i} is planned for the quarter.`));
  const compactions = w.stats.compactions;
  await w.f.ww.sync(c, items, []);
  assert.ok(w.stats.compactions > compactions, 'compacted');
  const inputs = await passagesIn(t);
  const check = async (label: string, skip?: number) => {
    const v = vecs((await packedOf(t)).packed);
    for (const [id, input] of inputs) {
      if (id === skip) continue;
      assert.ok(close(v.get(id), modelVec(input)), `${label}: chunk ${id}`);
    }
    return v;
  };
  await check('after compaction');
  assert.deepEqual((await manifestOf(t)).vec?.todo, []);

  // A full rebuild (manifest gone) under a write: carried over, nothing re-embedded.
  await asOwner(w.f.db, async () => { await w.f.db.query(`DELETE FROM "${t}".b1_index WHERE kind = 'manifest'`); });
  const emb = w.stats.vectorsEmbedded;
  const rb = w.stats.rebuilds;
  await commitDocs(w.f, c, [md('Extra', '# Extra\n\nThe garden needs water.\n')]);
  assert.equal(w.stats.rebuilds, rb + 1);
  assert.equal(w.stats.vectorsEmbedded, emb + 1, 'only the new passage was embedded');
  await check('after rebuild');

  // Change one passage's text behind the index (owner SQL), then force a rebuild with the switch off:
  // its old vector no longer matches the rebuilt passage and is dropped; the others are carried.
  const target = [...inputs.keys()][3]!;
  const key = keyOf(t);
  try {
    await asOwner(w.f.db, async () => {
      const r = (await w.f.db.query<Record<string, unknown>>(`SELECT id, key_version, heading_path, heading_path_ct, text, text_ct, source_uri, source_uri_ct FROM "${t}".chunks WHERE id = $1`, [target])).rows[0]!;
      const o = openedRow(key, 'chunks', r, ['heading_path', 'text', 'source_uri']);
      const sealed = sealRow(key, 'chunks', target, { heading_path: (o['heading_path'] as string | null) ?? null, text: 'An entirely different passage now.', source_uri: String(o['source_uri']) });
      const u = sealedUpdateSql('chunks', target, [], sealed);
      await w.f.db.query(u.sql.replace(/zeusi\.chunks/, `"${t}".chunks`), u.params);
      await w.f.db.query(`DELETE FROM "${t}".b1_index WHERE kind = 'manifest'`);
    });
  } finally {
    key.dispose();
  }
  w.embed.embedder = disabledEmbedder();
  try {
    await commitDocs(w.f, c, [md('Extra2', '# Extra2\n\nTenants must give notice.\n')]);
  } finally {
    w.embed.embedder = fe.embedder;
  }
  const v = await check('after the digest rebuild', target);
  assert.equal(v.has(target), false, 'the changed passage lost its vector');
  assert.ok((await manifestOf(t)).vec!.todo.some(([lo, hi]) => lo <= target && target <= hi), 'and is in todo');
});

test('packed (KTD8): meaning on adds exactly n x (dims + 4 + 1) bytes; off packs no vector; wipePacked zero-fills EVERY ArrayBuffer view (enumerated); a cache eviction zeroes the vectors', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [md('P', '# P\n\nVacation requests are approved.\n\n## Q\n\nThe build cache is cleared.\n\n## R\n\nTenants must give notice.\n')]);
  const on = (await packedOf(t, true)).packed;
  const off = (await packedOf(t, false)).packed;
  assert.equal(on.bytes - off.bytes, 3 * (LOCAL_EMBED_DIMS + 4 + 1));
  assert.equal(off.embedder, null);
  assert.equal(off.vecQ.length + off.vecScale.length + off.vecHas.length, 0);
  const views = Object.entries(on).filter(([, v]) => ArrayBuffer.isView(v));
  assert.ok(views.length >= 13, `views: ${views.map(([k]) => k).join(',')}`);
  assert.ok(views.some(([k]) => k === 'vecQ') && views.some(([k]) => k === 'vecScale') && views.some(([k]) => k === 'vecHas'));
  assert.ok(on.vecQ.some((x) => x !== 0));
  wipePacked(on);
  for (const [k, v] of views) assert.ok(new Uint8Array((v as Uint8Array).buffer, (v as Uint8Array).byteOffset, (v as Uint8Array).byteLength).every((b) => b === 0), k);

  const cache = new B1Cache();
  const proof = proofFor(t);
  const s = await w.f.router.open(t);
  let packed: Packed;
  try {
    const { coverage } = await dbCoverage(s, 1);
    packed = await cache.use(proof, { generation: Number((await objects(t)).find((r) => r.kind === 'manifest')!.generation), coverage }, (key) => loadPacked(s, key, coverage, { embedder: ID }));
  } finally {
    await s.close();
  }
  assert.ok(packed.vecQ.some((x) => x !== 0));
  proof.dispose();
  cache.clear();
  assert.ok(packed.vecQ.every((x) => x === 0) && packed.vecScale.every((x) => x === 0) && packed.vecHas.every((x) => x === 0), 'evicted: zeroed');
});

test('todo ranges: normalize merges overlaps and neighbours; add; subtract splits; exactTodo is the runs of live chunks without a vector; todoOf: own list, else [1, max] (v1 or another embedder)', () => {
  assert.deepEqual(rangesNormalize([[5, 7], [1, 2], [3, 3], [9, 9], [8, 8], [20, 19]]), [[1, 3], [5, 9]]);
  assert.deepEqual(rangesAdd([], [4, 2, 3]), [[2, 4]]);
  assert.deepEqual(rangesAdd([[1, 1]], []), [[1, 1]]);
  assert.deepEqual(rangesSubtract([[1, 10]], [[3, 4], [10, 10]]), [[1, 2], [5, 9]]);
  assert.deepEqual(rangesSubtract([[1, 1]], [[1, 1]]), []);
  assert.deepEqual(rangesSubtract([[2, 5]], [[0, 1], [6, 9]]), [[2, 5]]);
  const m = new Merged(ID);
  m.apply({ ...none, notes: [note(1)] }, [chunk(1, 1), chunk(2, 1), chunk(5, 1), chunk(7, 1), chunk(9, 1)], [vector(5)], ID);
  assert.deepEqual(exactTodo(m), [[1, 2], [7, 9]], 'a run may span id gaps; a chunk with a vector breaks it');
  assert.deepEqual(exactTodo(new Merged(ID)), []);
  const base = { v: 2 as const, kind: 'manifest' as const, generation: 1, keyVersion: 1, base: [], segments: [], nextSegment: 0, coverage: { ...m.coverage(), chunks: { n: 3, max: 40, sum: '0' } } };
  assert.deepEqual(todoOf({ ...base, vec: { embedder: ID, todo: [[3, 4]] } }, ID), [[3, 4]]);
  assert.deepEqual(todoOf({ ...base, vec: { embedder: 'old@x', todo: [] } }, ID), [[1, 40]]);
  assert.deepEqual(todoOf({ ...base, v: 1 }, ID), [[1, 40]]);
  void withId;
});
