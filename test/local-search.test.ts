// Meaning search on the sealed read route (docs/plans/2026-12-04-local-semantic-personal.md U5: R1-R5, R7, R9, R10,
// AE1, AE2, AE4, KTD11, KTD12): zeusi_search over the real MCP handler, the real sealed read source and the real B1
// index, with the fake model (test/helpers/fake-embedder.ts) on the route. PGlite with the real migrations, a FIXED
// test DEK. No network, no OpenAI client (a spy proves it is never built).
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { B1Cache, type WrapProof } from '../src/b1-cache.ts';
import type { Packed } from '../src/b1-index.ts';
import {
  MEANING_NONE_INDEXED_NOTICE, MEANING_OFF_NOTICE, MEANING_QUERY_FAILED_NOTICE, MEANING_UNAVAILABLE_NOTICE, meaningPartialNotice, meaningQueryTooLongNotice,
} from '../src/local-embed-copy.ts';
import { disabledEmbedder, LOCAL_EMBED_BOUNDS, localEmbedFromEnv, passageInput, type LocalEmbedder, type LocalVector } from '../src/local-embed.ts';
import { LOCAL_EMBED_QUERY_INSTRUCTION } from '../src/local-embed-model.ts';
import { QUERY_CAPS } from '../src/search.ts';
import { MEANING_CANDIDATES } from '../src/sealed-read.ts';
import { openedRow, sealedUpdateSql, sealRow, WorkspaceKey } from '../src/workspace-seal.ts';
import { callerOf, commitDocs, decisionLog, decisionEntry, hqItem, newWorkspace, TEST_DEK } from './helpers/c6-fixture.ts';
import { mcpHarness, recordingDb, type Recorded } from './helpers/c7-fixture.ts';
import { c7World, proofFor, routedDeps, type C7World } from './helpers/c7-sealed.ts';
import { fakeEmbedder, type FakeEmbedder } from './helpers/fake-embedder.ts';
import { asOwner } from './helpers/tenant-fixture.ts';
import { fakeGoogleKey } from './secret-fixtures.ts';

let w: C7World;
let fe: FakeEmbedder;
const extra: FakeEmbedder[] = [];
before(async () => {
  fe = fakeEmbedder();
  w = await c7World({ embedder: fe.embedder });
});
after(async () => {
  for (const e of [fe, ...extra]) await e.embedder.close();
  w.cache.clear();
  await w.f.close();
});
const another = (o: Parameters<typeof fakeEmbedder>[0] = {}) => {
  const e = fakeEmbedder(o);
  extra.push(e);
  return e;
};

const md = (title: string, text: string) => ({ kind: 'markdown' as const, title, text });
const HANDBOOK = md('Team handbook', '# Leave\n\nVacation requests are approved by the team lead at least two weeks ahead.\n');
const OTHERS = [
  md('Operations', '# Builds\n\nThe build cache is cleared every Sunday night.\n'),
  md('Lease', '# Moving out\n\nTenants must give notice before moving out.\n'),
  md('Pricing', '# Pricing\n\nThe pricing adjustment is planned for the next quarter.\n'),
];
/** Shares no word with HANDBOOK's passage, its title or its heading (asserted in AE1). */
const QUERY = 'who signs off on time off';
const VACATION = /^Vacation requests are approved/;

interface Hit { source_uri: string; source_ts: string; scope: string; heading_path: string | null; text: string; score: number }
interface Res { isError: boolean; text: string; json: Record<string, unknown> | null }
async function search(t: string, args: Record<string, unknown>, o: Parameters<typeof routedDeps>[2] = {}): Promise<Res> {
  return (await mcpHarness(routedDeps(w, t, o))).call('zeusi_search', args);
}
const hitsOf = (r: Res) => {
  assert.equal(r.isError, false, r.text.slice(0, 300));
  return r.json!['hits'] as Hit[];
};
/** Write with the switch off: the passages get no vector (todo), as before this change or with ZEUSI_LOCAL_EMBED=off. */
async function writeOff<T>(fn: () => Promise<T>): Promise<T> {
  const prev = w.embed.embedder;
  w.embed.embedder = disabledEmbedder();
  try {
    return await fn();
  } finally {
    w.embed.embedder = prev;
  }
}
const keyOf = (t: string) => {
  const k = WorkspaceKey.fromUnlocked({ dek: Buffer.from(TEST_DEK), keyVersion: 1 }, t);
  k.startCounter(0);
  return k;
};
/** The chunk id whose opened text contains `needle` (owner SQL; test-only). */
async function chunkIdWith(t: string, needle: string): Promise<number> {
  const key = keyOf(t);
  try {
    return await asOwner(w.f.db, async () => {
      const rows = (await w.f.db.query<Record<string, unknown>>(`SELECT id, key_version, text, text_ct FROM "${t}".chunks ORDER BY id`)).rows;
      const r = rows.find((x) => String(openedRow(key, 'chunks', x, ['text'])['text']).includes(needle));
      assert.ok(r, `a chunk with ${needle}`);
      return Number(r['id']);
    });
  } finally {
    key.dispose();
  }
}
/** chunk id -> its passage input by the write hook's rule (passageInput over the opened note title and chunk), owner SQL. */
async function passageInputs(t: string): Promise<Map<number, string>> {
  const key = keyOf(t);
  try {
    return await asOwner(w.f.db, async () => {
      const titles = new Map((await w.f.db.query<Record<string, unknown>>(`SELECT id, key_version, title, title_ct FROM "${t}".notes`)).rows
        .map((r) => [Number(r['id']), String(openedRow(key, 'notes', r, ['title'])['title'])]));
      const out = new Map<number, string>();
      for (const r of (await w.f.db.query<Record<string, unknown>>(`SELECT id, note_id, key_version, heading_path, heading_path_ct, text, text_ct FROM "${t}".chunks`)).rows) {
        const o = openedRow(key, 'chunks', r, ['heading_path', 'text']);
        out.set(Number(r['id']), passageInput(titles.get(Number(r['note_id']))!, (o['heading_path'] as string | null) ?? null, String(o['text'])));
      }
      return out;
    });
  } finally {
    key.dispose();
  }
}
/** Re-seal one chunk's text behind the index (owner SQL): the index, its lexemes and its vector stay as they were. */
async function resealText(t: string, id: number, text: string): Promise<void> {
  const key = keyOf(t);
  try {
    await asOwner(w.f.db, async () => {
      const r = (await w.f.db.query<Record<string, unknown>>(`SELECT id, key_version, heading_path, heading_path_ct, text, text_ct, source_uri, source_uri_ct FROM "${t}".chunks WHERE id = $1`, [id])).rows[0]!;
      const o = openedRow(key, 'chunks', r, ['heading_path', 'source_uri']);
      const u = sealedUpdateSql('chunks', id, [], sealRow(key, 'chunks', id, { heading_path: (o['heading_path'] as string | null) ?? null, text, source_uri: String(o['source_uri']) }));
      await w.f.db.query(u.sql.replace(/zeusi\.chunks/, `"${t}".chunks`), u.params);
    });
  } finally {
    key.dispose();
  }
}
const indexObjects = (t: string) => asOwner(w.f.db, async () => (await w.f.db.query<{ kind: string; shard_no: number; generation: string; blob_ct: Uint8Array }>(
  `SELECT kind, shard_no, generation::text AS generation, blob_ct FROM "${t}".b1_index ORDER BY kind, shard_no`)).rows.map((r) => ({ ...r, blob_ct: Buffer.from(r.blob_ct).toString('hex') })));
const queriesSeen = (e: FakeEmbedder) => e.worker.seen.filter((x) => x.kind === 'query').length;

test('AE1 (R1, R2, R5, R7): a query that shares no word with the passage finds it first, hybrid by default and meaning-only with hybrid false; full coverage, no notice; word search alone finds nothing; no embeddings client is ever built', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]);
  const words = (s: string) => new Set(s.toLowerCase().split(/[^a-z]+/).filter(Boolean));
  const qw = words(QUERY);
  assert.ok([...words('Team handbook Leave Vacation requests are approved by the team lead at least two weeks ahead.')].every((x) => !qw.has(x)), 'no shared word');
  let built = 0;
  const spy = { extra: { embeddings: () => { built++; return null; } } };
  const h = await search(t, { query: QUERY }, spy);
  assert.equal(h.json!['mode'], 'hybrid');
  assert.match(hitsOf(h)[0]!.text, VACATION);
  assert.deepEqual(h.json!['coverage'], { passages: 4, indexed: 4 });
  assert.equal(h.json!['notice'], undefined, 'every passage is indexed: no notice');
  const v = await search(t, { query: QUERY, hybrid: false }, spy);
  assert.equal(v.json!['mode'], 'vector');
  const top = hitsOf(v)[0]!;
  assert.match(top.text, VACATION);
  assert.ok(top.score > 0.5 && top.score < 1.01, `cosine ${top.score}`);
  assert.ok(hitsOf(v).slice(1).every((x) => x.score < top.score));
  assert.deepEqual(v.json!['coverage'], { passages: 4, indexed: 4 });
  const l = await search(t, { query: QUERY }, { ...spy, embed: disabledEmbedder() });
  assert.equal(l.json!['mode'], 'lexical');
  assert.deepEqual(hitsOf(l), [], 'word search alone finds nothing');
  assert.equal(l.json!['coverage'], undefined, 'no coverage on a word search');
  assert.equal(built, 0, 'the sealed route never builds an embeddings API client');
});

test('R1: decisions stay word-matched in every mode: the same list in hybrid, meaning-only and word search; a decision that only means the same as the query is never matched', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS, decisionLog(
    decisionEntry('The pricing adjustment is planned for the next quarter.', { applies: ['pricing'] })
    + decisionEntry('Holiday approval goes to the supervisor.', { at: '2026-11-19T11:00:00+01:00', applies: ['holidays'] }),
  )]);
  const modes = [{}, { hybrid: false }, { embed: disabledEmbedder() }] as const;
  const lists = [];
  for (const m of modes) {
    const r = await search(t, { query: 'pricing adjustment', ...('hybrid' in m ? m : {}) }, 'embed' in m ? m : {});
    lists.push(r.json!['decisions']);
  }
  assert.equal((lists[0] as unknown[]).length, 1);
  assert.deepEqual(lists[1], lists[0]);
  assert.deepEqual(lists[2], lists[0]);
  for (const m of [{}, { hybrid: false }] as const) {
    const r = await search(t, { query: QUERY, ...m });
    assert.deepEqual(r.json!['decisions'], [], 'the meaning path never matches decisions');
    assert.match(hitsOf(r)[0]!.text, VACATION);
  }
});

test('AE2 (R3): the best meaning match in another scope is never served to a scoped query, hybrid or meaning-only (the word hits\' scope filter); a deleted note\'s passage never surfaces', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]);
  const id = await chunkIdWith(t, 'Vacation requests');
  await asOwner(w.f.db, async () => { // a chunk inherits its note's scope (0001 chunks_inherit): move the note, then its chunk
    await w.f.db.query(`UPDATE "${t}".notes SET scope = 'client' WHERE id = (SELECT note_id FROM "${t}".chunks WHERE id = $1)`, [id]);
    await w.f.db.query(`UPDATE "${t}".chunks SET scope = 'client' WHERE id = $1`, [id]);
  });
  for (const m of [{}, { hybrid: false }] as const) {
    const s = hitsOf(await search(t, { query: QUERY, scope: 'work', ...m }));
    assert.ok(s.length >= 1 && s.every((x) => !VACATION.test(x.text) && x.scope === 'work'), JSON.stringify(m));
    const client = hitsOf(await search(t, { query: QUERY, scope: 'client', ...m }));
    assert.equal(client.length, 1);
    assert.match(client[0]!.text, VACATION);
    assert.equal(client[0]!.scope, 'client');
  }

  const u = await newWorkspace(w.f, 'on');
  const c = callerOf(u);
  await commitDocs(w.f, c, OTHERS);
  await w.f.ww.sync(c, [hqItem('alpha', '2026-10-15-leave.md', 'Leave', '# Leave\n\nVacation requests are approved by the team lead.')], []);
  assert.match(hitsOf(await search(u, { query: QUERY }))[0]!.text, VACATION);
  await w.f.ww.sync(c, [], ['alpha/2026-10-15-leave.md']);
  for (const m of [{}, { hybrid: false }] as const) {
    const r = await search(u, { query: QUERY, ...m });
    assert.ok(hitsOf(r).every((x) => !VACATION.test(x.text)), JSON.stringify(m));
    assert.deepEqual(r.json!['coverage'], { passages: 3, indexed: 3 });
  }
});

test('R3: a meaning hit passes the same serve-time secret guard as a word hit: withheld and counted, never served', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]);
  const planted = fakeGoogleKey();
  await resealText(t, await chunkIdWith(t, 'Vacation requests'), `Vacation requests are approved by the team lead. Portal key ${planted}`);
  for (const m of [{}, { hybrid: false }] as const) {
    const r = await search(t, { query: QUERY, ...m });
    assert.ok(!r.text.includes(planted), 'never served');
    assert.ok(hitsOf(r).every((x) => !VACATION.test(x.text)));
    assert.equal(r.json!['withheld'], 1, JSON.stringify(m));
  }
});

test('AE4 (R4, R14): with ZEUSI_LOCAL_EMBED=off a sealed search is a word search with the same hits as before (the plain route\'s, P) and the switch-off notice; the model is never asked', async () => {
  const off = localEmbedFromEnv({ ZEUSI_LOCAL_EMBED: 'off' });
  assert.equal(off.status, 'off');
  const p = await newWorkspace(w.f, 'off');
  const s = await newWorkspace(w.f, 'on');
  for (const t of [p, s]) await commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]);
  const q = fe.worker.seen.length;
  for (const query of ['vacation requests', 'cache', 'notice moving']) {
    const rs = await search(s, { query }, { embed: off.embedder });
    const rp = await search(p, { query });
    assert.equal(rs.json!['mode'], 'lexical');
    assert.equal(rs.json!['notice'], MEANING_OFF_NOTICE);
    assert.ok(hitsOf(rs).length >= 1, query);
    assert.deepEqual(hitsOf(rs), hitsOf(rp), query);
  }
  assert.equal(fe.worker.seen.length, q, 'the model saw nothing');
});

test('R4 notices: the model unavailable (a load refusal), no passage indexed, a query over 2000 characters, the query embedding failed -> a word search with the notice that says so; no line names a text (R10)', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]);

  const broken = another({ mode: { failed: 'checksum' } });
  for (let i = 0; i < 2; i++) {
    const r = await search(t, { query: QUERY }, { embed: broken.embedder });
    assert.equal(r.json!['mode'], 'lexical');
    assert.equal(r.json!['notice'], MEANING_UNAVAILABLE_NOTICE, `call ${i + 1}`);
  }
  assert.equal(broken.embedder.state(), 'unavailable');
  assert.deepEqual(broken.lines, ['zeusi-mcp: local meaning search unavailable (checksum); search uses words only until restart.']);

  const long = `${'vacation approval '.repeat(112)}x`;
  assert.ok(long.length > QUERY_CAPS.maxQueryChars && long.length <= 4000);
  const before0 = queriesSeen(fe);
  const r = await search(t, { query: long });
  assert.equal(r.json!['mode'], 'lexical');
  assert.equal(r.json!['notice'], meaningQueryTooLongNotice(QUERY_CAPS.maxQueryChars));
  assert.equal(QUERY_CAPS.maxQueryChars, 2000, 'the cap every route shares');
  assert.equal(queriesSeen(fe), before0, 'a long query is not embedded');

  const noQuery = another({ failItem: (s) => s.startsWith(LOCAL_EMBED_QUERY_INSTRUCTION) });
  const f = await search(t, { query: QUERY }, { embed: noQuery.embedder });
  assert.equal(f.json!['mode'], 'lexical');
  assert.equal(f.json!['notice'], MEANING_QUERY_FAILED_NOTICE);
  assert.equal(noQuery.embedder.state(), 'on', 'a model error is not a latch');

  const u = await newWorkspace(w.f, 'on');
  await writeOff(() => commitDocs(w.f, callerOf(u), [HANDBOOK, ...OTHERS]));
  const failing = another({ mode: 'error' });
  const n = await search(u, { query: QUERY }, { embed: failing.embedder });
  assert.equal(n.json!['mode'], 'lexical');
  assert.equal(n.json!['notice'], MEANING_NONE_INDEXED_NOTICE);
  assert.equal(queriesSeen(failing), 0, 'nothing indexed: the query is not embedded either');

  for (const e of [fe, broken, noQuery, failing]) for (const line of e.lines) assert.ok(!/vacation|signs|team lead|cache/i.test(line), line);
});

test('R5, KTD11 fill: passages without a vector are filled in memory, at most 32 per request, newest first: coverage and the partial notice say so with the same numbers; the next request fills the rest; SELECT only, no user text to Postgres, the stored index is unchanged', async () => {
  const t = await newWorkspace(w.f, 'on');
  const sections = (p: string) => Array.from({ length: 20 }, (_, i) => `## ${p} ${i}\n\nvacation ${p} section ${i} text.\n`).join('\n');
  await writeOff(async () => {
    await commitDocs(w.f, callerOf(t), [md('Bulk old', `# Old\n\n${sections('old')}`)]);
    await commitDocs(w.f, callerOf(t), [md('Bulk new', `# New\n\n${sections('new')}`)]);
  });
  const stored = await indexObjects(t);
  const log: Recorded[] = [];
  const tenantRead = async () => recordingDb(await w.f.router.open(t), log);
  const seen0 = fe.worker.seen.length;
  const a = await search(t, { query: 'holiday approval' }, { tenantRead });
  assert.equal(a.json!['mode'], 'hybrid');
  assert.deepEqual(a.json!['coverage'], { passages: 40, indexed: 32 });
  assert.equal(a.json!['notice'], meaningPartialNotice(32, 40));
  const filled = fe.worker.seen.slice(seen0).filter((x) => x.kind === 'passage').map((x) => x.text);
  assert.equal(filled.length, 32);
  const expected = [...(await passageInputs(t)).values()];
  assert.ok(filled.every((x) => expected.includes(x)), 'the write hook\'s passage input rule (note title > heading path, then the text)');
  const newer = expected.filter((x) => x.includes('vacation new section'));
  assert.equal(newer.length, 20);
  assert.ok(newer.every((x) => filled.includes(x)), 'the newer note first');
  const b = await search(t, { query: 'holiday approval' }, { tenantRead });
  assert.deepEqual(b.json!['coverage'], { passages: 40, indexed: 40 });
  assert.equal(b.json!['notice'], undefined);
  assert.deepEqual(await indexObjects(t), stored, 'the fill is memory only: the stored index is unchanged');
  for (const s of log) {
    assert.ok(!/^\s*(INSERT|UPDATE|DELETE|MERGE|TRUNCATE|CREATE|ALTER|DROP|COPY)\b/i.test(s.sql) && !/nextval\s*\(/i.test(s.sql), s.sql.slice(0, 120));
    const text = `${s.sql} ${JSON.stringify(s.params)}`;
    assert.ok(!/holiday|vacation|section/i.test(text), `no user text to Postgres: ${text.slice(0, 160)}`);
  }

  const u = await newWorkspace(w.f, 'on');
  await writeOff(() => commitDocs(w.f, callerOf(u), [md('Bulk', `# B\n\n${sections('b')}`)]));
  const slow = another({ msPerItem: 400 });
  const r = await search(u, { query: 'holiday approval' }, { embed: slow.embedder });
  assert.deepEqual(r.json!['coverage'], { passages: 20, indexed: 3 }, `the ${LOCAL_EMBED_BOUNDS.readFillMs} ms fill budget at 400 ms a passage`);
});

test('KTD11, R9: the fill writes into the leased copy only while this request\'s proof is live, and zero-fills the vectors the model returned either way', async () => {
  const t = await newWorkspace(w.f, 'on');
  await writeOff(() => commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]));
  const own = new B1Cache();
  let captured: Packed | null = null;
  const cache = { use: async (...a: Parameters<B1Cache['use']>) => (captured = await own.use(...a)) } as unknown as B1Cache;
  const proofs: WrapProof[] = [];
  const base = another();
  const returned: LocalVector[] = [];
  const embed: LocalEmbedder = {
    id: base.embedder.id, dims: base.embedder.dims, state: () => base.embedder.state(), close: () => base.embedder.close(),
    embedQuery: (q) => base.embedder.embedQuery(q),
    embedPassages: async (inputs, budgetMs) => {
      const out = await base.embedder.embedPassages(inputs, budgetMs);
      for (const v of out.vectors) if (typeof v !== 'string') returned.push(v);
      // The request ends while the model answers: the copy is dropped and its last lease released (wiped now).
      own.clear();
      proofs.at(-1)!.dispose();
      return out;
    },
  };
  const r = await search(t, { query: QUERY }, { cache, embed, proof: () => { const p = proofFor(t); proofs.push(p); return p; } });
  assert.equal(r.isError, true, 'the request cannot continue without its key');
  assert.ok(!/vacation/i.test(r.text));
  assert.equal(returned.length, 4);
  assert.ok(returned.every((v) => v.q.every((x) => x === 0)), 'the returned vectors are zero-filled');
  const p = captured as Packed | null;
  assert.ok(p && p.vecHas.length === 4, 'the copy had room for the vectors');
  assert.ok(p.vecHas.every((x) => x === 0) && p.vecQ.every((x) => x === 0) && p.vecScale.every((x) => x === 0), 'nothing written after the proof ended');
});

test('bounded row fetch: a scoped meaning-only query that matches no passage reads at most MEANING_CANDIDATES / 50 = 20 row batches, not every vectored passage of the workspace', async () => {
  assert.equal(MEANING_CANDIDATES, 1000);
  const t = await newWorkspace(w.f, 'on');
  const sections = (n: number) => Array.from({ length: 100 }, (_, i) => `## part ${n} ${i}\n\nvacation note ${n} section ${i}.\n`).join('\n');
  for (let n = 0; n < 11; n++) await commitDocs(w.f, callerOf(t), [md(`Batch ${n}`, `# Batch ${n}\n\n${sections(n)}`)]);
  const log: Recorded[] = [];
  const r = await search(t, { query: 'holiday approval', scope: 'client', hybrid: false }, { tenantRead: async () => recordingDb(await w.f.router.open(t), log) });
  assert.equal(r.json!['mode'], 'vector');
  assert.deepEqual(r.json!['coverage'], { passages: 1100, indexed: 1100 });
  assert.deepEqual(hitsOf(r), [], 'nothing in scope client');
  const fetches = log.filter((s) => /FROM zeusi\.chunks c WHERE c\.id = ANY\(\$1::bigint\[\]\) AND \(\$2::text IS NULL/.test(s.sql));
  assert.equal(fetches.length, MEANING_CANDIDATES / 50, 'without the cap: 22 (1100 / 50)');
});

test('R9: the query vector the model returned is zero-filled once the passages are ranked', async () => {
  const t = await newWorkspace(w.f, 'on');
  await commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]);
  const base = another();
  const queries: Float32Array[] = [];
  const embed: LocalEmbedder = {
    id: base.embedder.id, dims: base.embedder.dims, state: () => base.embedder.state(), close: () => base.embedder.close(),
    embedPassages: (inputs, budgetMs) => base.embedder.embedPassages(inputs, budgetMs),
    embedQuery: async (q) => {
      const v = await base.embedder.embedQuery(q);
      if (v instanceof Float32Array) queries.push(v);
      return v;
    },
  };
  const r = await search(t, { query: QUERY }, { embed });
  assert.match(hitsOf(r)[0]!.text, VACATION, 'the query vector was used');
  assert.equal(queries.length, 1);
  assert.ok(queries[0]!.every((x) => x === 0), 'zero-filled after use');
});

/** Flip one byte of a chunk's sealed text (owner SQL): the row no longer opens (a tag failure), as in review r1's probe. */
async function corruptText(t: string, id: number): Promise<void> {
  await asOwner(w.f.db, async () => {
    const ct = Buffer.from((await w.f.db.query<{ ct: Uint8Array }>(`SELECT text_ct AS ct FROM "${t}".chunks WHERE id = $1`, [id])).rows[0]!.ct);
    ct[ct.length >> 1]! ^= 1;
    await w.f.db.query(`UPDATE "${t}".chunks SET text_ct = $2 WHERE id = $1`, [id, ct]);
  });
}
const FILL_SKIPPED = 'zeusi-mcp: meaning fill skipped 1 passage(s) that did not open (open); they get no meaning index.';

test('review r1 P2-1: one passage row that does not open (a changed ciphertext byte) never breaks meaning search: hybrid and meaning-only still answer, the row gets no vector (one line, a code and a count only); a word hit on it still fails closed, with meaning search on or off, as before', async () => {
  const t = await newWorkspace(w.f, 'on');
  await writeOff(() => commitDocs(w.f, callerOf(t), [HANDBOOK, ...OTHERS]));
  const bad = await chunkIdWith(t, 'build cache');
  await corruptText(t, bad);
  for (const args of [{ query: QUERY }, { query: QUERY, hybrid: false }]) {
    const lines: string[] = [];
    const r = await search(t, args, { log: (l) => lines.push(l) });
    const hits = hitsOf(r);
    assert.equal(r.json!['mode'], args.hybrid === false ? 'vector' : 'hybrid');
    assert.match(hits[0]!.text, VACATION);
    assert.ok(hits.every((h) => !h.text.includes('build cache')), 'the row that does not open is never served');
    assert.deepEqual(r.json!['coverage'], { passages: 4, indexed: 3 }, 'it gets no vector');
    // Meaning-only mode pins the numbers only: its notice wording is review r1 P3-10, a follow-up.
    if (args.hybrid === false) assert.match(String(r.json!['notice']), /\b3 of 4 passages\b/);
    else assert.equal(r.json!['notice'], meaningPartialNotice(3, 4));
    assert.deepEqual(lines, [FILL_SKIPPED], 'one line: a code and a count, never text, the query or a vector');
  }
  for (const o of [{}, { embed: null }]) {
    const lines: string[] = [];
    const r = await search(t, { query: 'build cache' }, { ...o, log: (l) => lines.push(l) });
    assert.equal(r.isError, true, `a word hit on the row fails closed (meaning ${'embed' in o ? 'off' : 'on'})`);
    assert.ok(!r.text.includes('build cache'), 'the error never echoes the query');
    assert.deepEqual(lines, 'embed' in o ? [] : [FILL_SKIPPED]);
  }
});
