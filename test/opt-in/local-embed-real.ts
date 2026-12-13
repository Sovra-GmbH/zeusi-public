// Opt-in: the REAL pinned model end to end (docs/plans/2026-12-04-local-semantic-personal.md U8, M6). Not part of
// `npm test` (outside test/*.test.ts): it needs the model files (about 35 MB) that the image build fetches. It FAILS,
// never skips, without ZEUSI_REAL_MODEL_TEST=1 and a verified model directory (AGENTS.md no-skip). Run:
//   node scripts/fetch-model.ts <dir>
//   ZEUSI_REAL_MODEL_TEST=1 ZEUSI_LOCAL_EMBED_DIR=<dir> node scripts/test-hermetic.ts test/opt-in/local-embed-real.ts
// Synthetic English and German text only; PGlite with the real migrations and a FIXED test DEK for the end-to-end case.
// No network: the worker thread refuses it.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { createLocalEmbedder, passageInput, scoreQ, type LocalEmbedder, type LocalVector } from '../../src/local-embed.ts';
import { verifyModelFiles } from '../../src/local-embed-model.ts';
import { callerOf, commitDocs, newWorkspace } from '../helpers/c6-fixture.ts';
import { mcpHarness } from '../helpers/c7-fixture.ts';
import { c7World, routedDeps, type C7World } from '../helpers/c7-sealed.ts';

const enabled = process.env['ZEUSI_REAL_MODEL_TEST'] === '1';
const dir = process.env['ZEUSI_LOCAL_EMBED_DIR']?.trim() ?? '';
const lines: string[] = [];
let e: LocalEmbedder;
let w: C7World;

before(async () => {
  e = createLocalEmbedder({ dir: dir || '/nonexistent', log: (l) => lines.push(l), bounds: { processBusyMsPerMinute: Number.MAX_SAFE_INTEGER } });
  w = await c7World({ embedder: e });
});
after(async () => {
  await e.close();
  w.cache.clear();
  await w.f.close();
});

test('opt-in: ZEUSI_REAL_MODEL_TEST=1 and ZEUSI_LOCAL_EMBED_DIR with the verified pinned files (fails, never skips, without them)', async () => {
  assert.ok(enabled, 'set ZEUSI_REAL_MODEL_TEST=1 to run the real-model test');
  assert.ok(dir !== '', 'set ZEUSI_LOCAL_EMBED_DIR to a directory filled by scripts/fetch-model.ts');
  assert.deepEqual(await verifyModelFiles(dir), { ok: true });
});

async function score(query: string, passages: string[]): Promise<number[]> {
  const q = await e.embedQuery(query);
  assert.ok(q instanceof Float32Array, `query: ${String(q)} ${lines.join(' | ')}`);
  const out = await e.embedPassages(passages, 60_000);
  return out.vectors.map((v) => {
    assert.ok(typeof v !== 'string', `passage: ${String(v)}`);
    return scoreQ((v as LocalVector).q, 0, (v as LocalVector).scale, q);
  });
}

const PAIRS = [
  ['who signs off on time off', passageInput('Team handbook', 'Leave', 'Vacation requests are approved by the team lead at least two weeks ahead.'), passageInput('Operations', null, 'The build cache is cleared every Sunday night.')],
  ['when do prices go up', passageInput('Pricing', null, 'The pricing adjustment is planned for the next quarter.'), passageInput('Garden', null, 'The tomatoes need water twice a week in summer.')],
  ['how much warning must a renter give before leaving', passageInput('Lease', 'Moving out', 'Tenants must give notice three months before they move out.'), passageInput('Builds', null, 'The staging deploy runs every Tuesday.')],
  ['wer genehmigt Urlaub', passageInput('Handbuch', 'Ferien', 'Urlaubsanträge werden von der Teamleitung freigegeben.'), passageInput('Betrieb', null, 'Der Build-Cache wird jeden Sonntag geleert.')],
] as const;

test('M6 (R2): English queries and a German query score their right passage above an unrelated one (int8 + scale, as stored); German-English is printed, not asserted (weak, KTD1)', async (t) => {
  for (const [query, right, other] of PAIRS) {
    const [r, o] = await score(query, [right, other]);
    assert.ok(r! > o!, `${query}: ${r} <= ${o}`);
    assert.ok(r! <= 1.01 && o! >= -1.01);
  }
  const [deEnRight, deEnOther] = await score('wer genehmigt Urlaub', [PAIRS[0][1], PAIRS[0][2]]);
  const [enDeRight, enDeOther] = await score('who approves vacation', [PAIRS[3][1], PAIRS[3][2]]);
  t.diagnostic(`DE query -> EN passages: right ${deEnRight!.toFixed(3)}, other ${deEnOther!.toFixed(3)}`);
  t.diagnostic(`EN query -> DE passages: right ${enDeRight!.toFixed(3)}, other ${enDeOther!.toFixed(3)}`);
  assert.deepEqual(lines, [], 'no latch line');
});

test('determinism and truncation: the same passage gives the same int8 vector and scale twice; a passage far over 512 tokens embeds (truncated), never fails', async () => {
  const text = passageInput('Team handbook', 'Leave', 'Vacation requests are approved by the team lead at least two weeks ahead.');
  const a = (await e.embedPassages([text], 60_000)).vectors[0] as LocalVector;
  const b = (await e.embedPassages([text], 60_000)).vectors[0] as LocalVector;
  assert.ok(typeof a !== 'string' && typeof b !== 'string');
  assert.equal(a.scale, b.scale);
  assert.deepEqual([...a.q], [...b.q]);
  const long = passageInput('Long', null, Array.from({ length: 3000 }, (_, i) => `word${i % 97}`).join(' '));
  const l = (await e.embedPassages([long], 60_000)).vectors[0];
  assert.ok(l !== undefined && typeof l !== 'string', String(l));
});

test('end to end with the real model (AE1): a sealed write embeds through the real hook, and zeusi_search ranks the paraphrased passage first, hybrid and meaning-only', async () => {
  const t = await newWorkspace(w.f, 'on');
  const md = (title: string, text: string) => ({ kind: 'markdown' as const, title, text });
  await commitDocs(w.f, callerOf(t), [
    md('Team handbook', '# Leave\n\nVacation requests are approved by the team lead at least two weeks ahead.\n'),
    md('Operations', '# Builds\n\nThe build cache is cleared every Sunday night.\n'),
    md('Lease', '# Moving out\n\nTenants must give notice before moving out.\n'),
    md('Pricing', '# Pricing\n\nThe pricing adjustment is planned for the next quarter.\n'),
  ]);
  assert.equal(w.stats.vectorsEmbedded, 4);
  assert.equal(w.stats.vectorsMissed, 0);
  const h = await mcpHarness(routedDeps(w, t));
  for (const args of [{ query: 'who signs off on time off' }, { query: 'who signs off on time off', hybrid: false }]) {
    const r = await h.call('zeusi_search', args);
    assert.equal(r.isError, false, r.text);
    assert.equal(r.json!['mode'], args.hybrid === false ? 'vector' : 'hybrid');
    assert.match((r.json!['hits'] as Array<{ text: string }>)[0]!.text, /^Vacation requests are approved/);
    assert.deepEqual(r.json!['coverage'], { passages: 4, indexed: 4 });
  }
});
