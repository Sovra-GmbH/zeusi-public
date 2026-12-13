// The web dashboard's data (docs/plans/2026-12-03-memory-dashboard.md U2; KTD2, KTD4-KTD8) through the REAL hosted
// handler (test/helpers/hosted-tenants.ts: PGlite, the real roles, the Sovra read login, personal workspaces) and the
// pure parts directly. Invented fixtures only (test/helpers/dashboard-fixture.ts); every withheld-class string is built
// from fragments. No network, no Neon.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import type { Db } from '../src/db.ts';
import type { McpDeps } from '../src/mcp-server.ts';
import type { TenantRoutes } from '../src/mcp-hosted.ts';
import { storedNoteLinks } from '../src/importers/vault.ts';
import {
  BODY_SERVE_CAP, clusterLabeler, DashboardData, LinkResolver, noteVerdict, relPath, servedBody, stringsVerdict, syncBadge, TIMELINE_DAYS, withLabel,
} from '../src/dashboard-data.ts';
import { defaultServeCheck } from '../src/mcp-wall.ts';
import { search as realSearch, type SearchOptions } from '../src/search.ts';
import { appGet, serviceHome, signIn, startTenantHosted, webSignIn, type Resp, type TenantHarness } from './helpers/hosted-tenants.ts';
import { CRED_TITLE, DB_HOST, plantNotes, plantRuns, plantSyntheticVault, syntheticVault, WALLED, WALLED_VARIANT } from './helpers/dashboard-fixture.ts';
import { asOwner, tenantTestDb } from './helpers/tenant-fixture.ts';

const NOW = new Date('2026-12-01T12:00:00Z');
const ago = (days: number, hours = 0) => new Date(NOW.getTime() - days * 86_400_000 - hours * 3_600_000);
/** One lexical token in every planted chunk (served, withheld and deleted alike). */
const PROBE = 'lanternprobe';
/** Unique tokens of the withheld and deleted rows: none may ever appear in an answer. */
const HELD = ['heldmarkone', 'heldmarktwo', 'heldmarkthree', 'heldmarkfour', 'deletedmark'];
const LIMITS = { signupPerIp: 50, signupGlobal: 50, authorize: 10_000, callback: 10_000, consent: 10_000, token: 10_000, register: 10_000, registerGlobal: 10_000 };

let db: Db;
let h: TenantHarness;
let member: string;
/** The `workspace` each search() call through `h` was given (src/read-route.ts ReadSource.search requires it). */
const searchedAs: Array<SearchOptions['workspace']> = [];
const id: Record<string, number> = {};

before(async () => {
  db = await tenantTestDb();
  const run = (await plantRuns(db, [
    { importer: 'vault', host: 'mini', status: 'ok', started: ago(0, 3), finished: ago(0, 2.9), counts: { inserted: 3, updated: 2, skipped: 10, quarantined: 1, by_rule: { r: 1 } } },
    { importer: 'onboard-import', host: DB_HOST, status: 'ok', started: ago(1), finished: ago(1), counts: { quarantined: 50 } },
    { importer: 'vault', host: 'mini', status: 'failed', started: ago(5), finished: ago(5) },
    { importer: 'hq-sync', host: 'box', status: 'ok_partial', started: ago(10), finished: ago(10), counts: { quarantined: 2, inserted: 'x' } },
  ]))[0]!;
  const served = await plantNotes(db, [
    {
      path: 'Ops/runbooks/deploy-checklist.md', title: 'Deploy checklist', mtime: ago(1), frontmatter: { links: ['rollback', 'Product/release-train'] },
      body: 'Steps before a release. See [[rollback]].', chunks: [`deploy steps ${PROBE} before a release`],
    },
    { path: 'Ops/runbooks/rollback.md', title: 'Rollback', mtime: ago(2), body: 'How to roll back. Back to [[Deploy checklist]].', chunks: [`roll back ${PROBE} safely`] },
    {
      path: 'Product/release-train.md', title: 'Release train', mtime: ago(3),
      frontmatter: { links: ['deploy-checklist', 'Ghost note', 'Ops/people/contact', 'Ops/people/vendor-access'] },
      body: 'The cadence.', chunks: [`release train ${PROBE} cadence`],
    },
    { path: 'Product/pricing-ideas.md', title: 'Pricing ideas', mtime: ago(40), scope: 'product', body: 'Ideas.' },
    { path: 'Research/market-map.md', title: 'Market map', mtime: ago(100), scope: 'product', body: 'Map.' },
  ], { run });
  served.forEach((v, i) => { id['ABCDE'[i]!] = v; });
  const held = await plantNotes(db, [
    { path: 'Ops/people/contact.md', title: 'Contact sheet heldmarkone', mtime: ago(1), body: `Call ${WALLED} about the offsite heldmarkone`, chunks: [`contact ${WALLED} ${PROBE} heldmarkone`] },
    { path: 'Ops/people/vendor-access.md', title: CRED_TITLE, mtime: ago(2), body: 'vendor access heldmarktwo', chunks: [`vendor access ${PROBE} heldmarktwo`] },
    { path: 'Ops/links/handover.md', title: 'Handover heldmarkthree', mtime: ago(1), frontmatter: { links: [`${WALLED_VARIANT} notes`] }, body: 'Handover heldmarkthree', chunks: [`handover ${PROBE} heldmarkthree`] },
    { path: 'Infra/replica.md', title: 'Replica heldmarkfour', mtime: ago(1), body: `Replica lives at ${DB_HOST} heldmarkfour`, chunks: [`replica ${PROBE} heldmarkfour`] },
    { path: 'Ops/old-draft.md', title: 'Old draft deletedmark', mtime: ago(1), status: 'deleted', body: 'deletedmark', chunks: [`old draft ${PROBE} deletedmark`] },
  ], { bypassWall: true, run });
  held.forEach((v, i) => { id[['W1', 'W2', 'W3', 'W4', 'X'][i]!] = v; });
  h = await startTenantHosted({
    db, home: serviceHome(), limits: LIMITS, hostedLimits: { perToken: 100_000, global: 100_000 },
    dashboard: { limits: { perIp: 100_000, perSession: 100_000 }, dataNow: () => NOW, indexTtlMs: 0 },
    over: { searchFn: (o: SearchOptions) => { searchedAs.push(o.workspace); return realSearch(o); } },
  });
  member = (await webSignIn(h, 'gh-work')).cookie;
});
after(async () => {
  await h.close();
  await db.close();
});

const json = (r: Resp) => JSON.parse(r.body) as Record<string, any>;
const noLeak = (r: Resp, what: string) => {
  for (const t of [...HELD, WALLED, WALLED_VARIANT, CRED_TITLE, DB_HOST, 'hunter2', 'neon.tech']) assert.ok(!r.body.toLowerCase().includes(t.toLowerCase()), `${what}: no withheld string`);
};

test('graph: served notes only; the walled note, the credential-shaped title, the link to the name variant and the database host are each withheld and only counted; no edge to or from them; deleted notes never appear', async () => {
  const r = await appGet(h, '/app/api/graph', member);
  assert.equal(r.status, 200);
  noLeak(r, 'graph');
  const g = json(r);
  assert.equal(g['state'], 'ok');
  assert.equal(g['workspace'], 'work');
  const nodes = g['nodes'] as Array<{ id: number; title: string; scope: string; cluster: number; degree: number; size: number }>;
  assert.deepEqual(nodes.map((n) => n.title), ['Deploy checklist', 'Rollback', 'Release train', 'Pricing ideas', 'Market map'], 'newest first, served only');
  assert.equal(g['withheld'], 4);
  const ids = nodes.map((n) => n.id);
  for (const k of ['W1', 'W2', 'W3', 'W4', 'X']) assert.ok(!ids.includes(id[k]!), k);
  // Edges by title: A->B (stored link), A->C (path), B->A (a body link, by title), C->A (by file name). The links from C
  // to the withheld contact and vendor notes resolve to THEM and are dropped (not re-pointed, not counted as unresolved).
  const t = (i: number) => nodes[i]!.title;
  assert.deepEqual((g['edges'] as Array<[number, number]>).map(([a, b]) => `${t(a)} -> ${t(b)}`).sort(), [
    'Deploy checklist -> Release train', 'Deploy checklist -> Rollback', 'Release train -> Deploy checklist', 'Rollback -> Deploy checklist',
  ]);
  assert.deepEqual(g['counts'], { served: 5, shown: 5, scanned: 9, scan_capped: false, node_cap: 2000, capped: false, unresolved_links: 1 });
  assert.deepEqual(nodes.map((n) => [n.degree, n.size]), [[2, 1], [1, 1], [1, 1], [0, 0], [0, 0]]);
  // Clusters: one top folder holds over half the notes with sub-folders, so its notes cluster one level down.
  const clusters = g['clusters'] as Array<{ label: string; scope: string; count: number }>;
  assert.deepEqual(nodes.map((n) => clusters[n.cluster]!.label), ['runbooks', 'runbooks', 'Product', 'Product', 'Research']);
  assert.deepEqual(clusters.map((c) => c.count), [2, 2, 1]);
  // The request log line counts it too (no text).
  const line = JSON.parse(h.logs.at(-1)!) as Record<string, unknown>;
  assert.deepEqual([line['hit_count'], line['withheld_count'], line['redacted_count']], [5, 4, 1]);
});

test('search: lexical, served notes only, one hit per note; the withheld notes are counted once each, deleted ones are not hits; the query is not echoed', async () => {
  searchedAs.length = 0;
  const r = await appGet(h, `/app/api/search?q=${PROBE}`, member);
  assert.equal(r.status, 200);
  noLeak(r, 'search');
  const s = json(r);
  assert.equal(s['mode'], 'lexical');
  // No `notice`: search() computes one (no client: src/search.ts), and the dashboard never serves it. It does tell
  // search() which workspace it reads: Sovra here. Mutant: pass 'personal' -> red.
  assert.deepEqual(Object.keys(s).sort(), ['hits', 'mode', 'state', 'withheld'], 'the search answer, key for key');
  assert.deepEqual(searchedAs, ['work'], 'the dashboard passes the workspace it reads');
  assert.equal(s['q'], undefined);
  assert.deepEqual((s['hits'] as Array<{ id: number }>).map((x) => x.id).sort((a, b) => a - b), [id['A'], id['B'], id['C']].sort((a, b) => a! - b!));
  assert.equal(s['withheld'], 4);
  for (const hit of s['hits'] as Array<Record<string, unknown>>) assert.deepEqual(Object.keys(hit).sort(), ['heading', 'id', 'mtime', 'scope', 'snippet', 'title']);
  // A withheld note's own words find nothing.
  for (const q of ['heldmarkone', 'heldmarktwo', 'deletedmark']) {
    const x = json(await appGet(h, `/app/api/search?q=${q}`, member));
    assert.deepEqual(x['hits'], [], q);
  }
});

test('detail: a served note with its links (resolved, unresolved as text, links to withheld notes dropped) and backlinks; each withheld note answers exactly {state: withheld, withheld: 1}; deleted or unknown is 404', async () => {
  const a = json(await appGet(h, `/app/api/note?id=${id['A']}`, member));
  assert.equal(a['state'], 'ok');
  assert.deepEqual(a['note']['links'], [
    { target: 'rollback', id: id['B'], title: 'Rollback', scope: 'work' },
    { target: 'Product/release-train', id: id['C'], title: 'Release train', scope: 'work' },
  ]);
  assert.deepEqual(a['note']['backlinks'], [{ id: id['B'], title: 'Rollback', scope: 'work' }, { id: id['C'], title: 'Release train', scope: 'work' }]);
  assert.equal(a['note']['body'], 'Steps before a release. See [[rollback]].');
  assert.equal(a['note']['cluster'], 'runbooks');
  assert.equal(a['note']['body_truncated'], false);
  const c = await appGet(h, `/app/api/note?id=${id['C']}`, member);
  noLeak(c, 'detail');
  assert.deepEqual(json(c)['note']['links'], [{ target: 'deploy-checklist', id: id['A'], title: 'Deploy checklist', scope: 'work' }, { target: 'Ghost note', id: null }]);
  for (const k of ['W1', 'W2', 'W3', 'W4']) {
    const r = await appGet(h, `/app/api/note?id=${id[k]}`, member);
    assert.equal(r.status, 200, k);
    assert.deepEqual(json(r), { state: 'withheld', withheld: 1 }, k);
  }
  for (const missing of [id['X']!, 987654]) {
    const r = await appGet(h, `/app/api/note?id=${missing}`, member);
    assert.equal(r.status, 404);
    assert.deepEqual(json(r), { state: 'not_found' });
  }
});

test('KTD4: the reader and search check what they serve, not the cached index: a note rewritten with walled words after the index was built is withheld at once by both; a chunk heading rewritten so (its text clean) withholds its hit', async () => {
  const vdb = await tenantTestDb();
  const [turning, , headed] = await plantNotes(vdb, [
    { path: 'Ops/runbooks/turning.md', title: 'Turning note', mtime: ago(1), body: 'Clean for now.', chunks: ['turnprobe clean for now'] },
    { path: 'Ops/runbooks/steady.md', title: 'Steady note', mtime: ago(2), body: 'Always clean.', chunks: ['turnprobe always clean'] },
    { path: 'Ops/runbooks/headed.md', title: 'Headed note', mtime: ago(3), body: 'Clean as well.', chunks: ['turnprobe clean as well'] },
  ]);
  const hv = await startTenantHosted({
    db: vdb, home: serviceHome(), limits: LIMITS, dashboard: { limits: { perIp: 100_000, perSession: 100_000 }, dataNow: () => NOW, indexTtlMs: 60_000 },
  });
  try {
    const cookie = (await webSignIn(hv, 'gh-work')).cookie;
    const titles = async () => (json(await appGet(hv, '/app/api/graph', cookie))['nodes'] as Array<{ title: string }>).map((n) => n.title);
    assert.deepEqual(await titles(), ['Turning note', 'Steady note', 'Headed note'], 'the index is built and cached');
    // Rewritten within the cache's lifetime, the way a row stored before a wall rule exists (triggers off for this write).
    await asOwner(vdb, async () => {
      await vdb.exec('ALTER TABLE zeusi.notes DISABLE TRIGGER zeusi_90_wall; ALTER TABLE zeusi.chunks DISABLE TRIGGER zeusi_90_wall');
      try {
        await vdb.query('UPDATE zeusi.notes SET body = $1 WHERE id = $2', [`Now about ${WALLED} too.`, turning]);
        await vdb.query(`UPDATE zeusi.chunks SET text = $1, text_sha256 = sha256(convert_to($1, 'UTF8')) WHERE note_id = $2`, [`turnprobe now about ${WALLED}`, turning]);
        // Only the heading: the chunk's text stays clean, so the heading alone must trip the guard.
        await vdb.query('UPDATE zeusi.chunks SET heading_path = $1 WHERE note_id = $2', [`${WALLED} section`, headed]);
      } finally {
        await vdb.exec('ALTER TABLE zeusi.notes ENABLE TRIGGER zeusi_90_wall; ALTER TABLE zeusi.chunks ENABLE TRIGGER zeusi_90_wall');
      }
    });
    assert.deepEqual(await titles(), ['Turning note', 'Steady note', 'Headed note'], 'the cached index still calls them served (the graph shows titles only)');
    const r = await appGet(hv, `/app/api/note?id=${turning}`, cookie);
    assert.deepEqual(json(r), { state: 'withheld', withheld: 1 }, 'the reader re-reads and re-checks the note as served');
    const s = await appGet(hv, '/app/api/search?q=turnprobe', cookie);
    for (const x of [r, s]) assert.ok(!x.body.toLowerCase().includes(WALLED.toLowerCase()), 'no withheld word served');
    assert.deepEqual((json(s)['hits'] as Array<{ title: string }>).map((x) => x.title), ['Steady note'], 'a hit whose chunk trips the guard (its text, or its heading alone) is not served');
    assert.equal(json(s)['withheld'], 2, 'and each is counted');
  } finally {
    await hv.close();
    await vdb.close();
  }
});

test('timeline: served notes per UTC day over 90 days (withheld notes are not counted), the sync runs in the window, a run with a walled host withheld and counted', async () => {
  const r = await appGet(h, '/app/api/timeline', member);
  noLeak(r, 'timeline');
  const t = json(r);
  assert.equal(t['to'], '2026-12-01');
  assert.equal((t['days'] as unknown[]).length, TIMELINE_DAYS);
  const day = (d: string) => (t['days'] as Array<{ day: string; notes: number }>).find((x) => x.day === d)!.notes;
  assert.equal(day('2026-11-30'), 1, 'one served note that day; three withheld ones are not counted');
  assert.equal(day('2026-11-29'), 1);
  assert.equal(day('2026-11-28'), 1);
  assert.equal(day('2026-10-22'), 1);
  assert.equal((t['days'] as Array<{ notes: number }>).reduce((n, d) => n + d.notes, 0), 4, 'the 100-day-old note is outside the window');
  assert.deepEqual((t['runs'] as Array<{ importer: string; status: string }>).map((x) => `${x.importer}:${x.status}`), ['vault:ok', 'vault:failed', 'hq-sync:ok_partial']);
  assert.equal(t['withheld'], 1);
});

test('health: badge from the newest good vault sync, sources, note counts by status and scope, quarantined in 30 days from the runs\' own counts, a walled run withheld; only the known count keys', async () => {
  const r = await appGet(h, '/app/api/health', member);
  noLeak(r, 'health');
  const x = json(r);
  assert.equal(x['badge'], 'green');
  assert.equal(x['last_ok']['importer'], 'vault');
  assert.equal(x['last_ok']['age_hours'], 2.9);
  assert.deepEqual(x['last_run']['counts'], { inserted: 3, updated: 2, skipped: 10, quarantined: 1, deleted: 0, errors: 0 });
  assert.deepEqual(x['notes'], { total: 10, active: 9, deleted: 1 });
  assert.deepEqual(x['scopes'], [{ scope: 'product', active: 2 }, { scope: 'work', active: 7 }]);
  assert.equal(x['quarantined_30d'], 3, 'the walled run\'s counts are withheld with it');
  assert.deepEqual((x['sources'] as Array<{ importer: string; runs: number; last_status: string }>).map((s) => [s.importer, s.runs, s.last_status]), [
    ['vault', 2, 'ok'], ['hq-sync', 1, 'ok_partial'],
  ]);
  assert.equal(x['withheld'], 1);
  assert.ok(!r.body.includes('by_rule'));
});

test('a personal workspace: its own notes and links through the workspace session (the SQL runs in its schema), workspace personal', async () => {
  await signIn(h, 'gh-n2');
  const t = (await h.dir!.lookup('github:5002'))!.tenantId;
  await plantNotes(db, [
    { path: 'journal/today.md', title: 'Today', mtime: ago(0, 1), scope: 'personal', body: 'See [[ideas]].', chunks: ['today wombatpersonal'] },
    { path: 'journal/ideas.md', title: 'Ideas', mtime: ago(0, 2), scope: 'personal', body: 'Ideas.', chunks: ['ideas wombatpersonal'] },
  ], { schema: t });
  const cookie = (await webSignIn(h, 'gh-n2')).cookie;
  const g = json(await appGet(h, '/app/api/graph', cookie));
  assert.equal(g['workspace'], 'personal');
  assert.deepEqual((g['nodes'] as Array<{ title: string }>).map((n) => n.title), ['Today', 'Ideas']);
  assert.deepEqual(g['edges'], [[0, 1]]);
  searchedAs.length = 0;
  const s = json(await appGet(h, '/app/api/search?q=wombatpersonal', cookie));
  assert.equal((s['hits'] as unknown[]).length, 2);
  // The dashboard tells search() it reads a personal workspace (so the notice search() computes is never the no-key
  // one), and the answer carries no `notice` at all. Mutants: pass 'work', or serve search()'s notice -> red.
  assert.deepEqual(Object.keys(s).sort(), ['hits', 'mode', 'state', 'withheld'], 'a personal search answer, key for key: no notice');
  assert.deepEqual(searchedAs, ['personal'], 'the dashboard passes the personal workspace it reads');
  const sov = json(await appGet(h, `/app/api/search?q=${PROBE}`, cookie));
  assert.deepEqual([sov['hits'], sov['withheld']], [[], 0], 'nothing of Sovra, not even a count');
});

test('KTD2: a sealed workspace answers exactly {state: locked} on every endpoint and no workspace session is opened (a warm cache is not served); a state in change -> changing; a catalog failure -> 503 unavailable', async () => {
  let override: string | 'throw' | null = null;
  const spy = { open: 0 };
  let inner: TenantRoutes | null = null;
  const routes: TenantRoutes = {
    check: (t) => inner!.check(t),
    open: (t) => { spy.open++; return inner!.open(t); },
    encState: async (t) => {
      if (override === 'throw') throw new Error('ECONNREFUSED catalog');
      if (override !== null) return { status: 'active', encState: override as 'on' };
      return inner!.encState(t);
    },
  };
  const hh = await startTenantHosted({ db, home: serviceHome(), limits: LIMITS, routes, dashboard: { indexTtlMs: 60_000, dataNow: () => NOW } });
  try {
    inner = hh.router!;
    await signIn(hh, 'gh-n3');
    const t = (await hh.dir!.lookup('github:5003'))!.tenantId;
    await plantNotes(db, [{ path: 'a/b.md', title: 'Sealed soon', mtime: ago(1), scope: 'personal', body: 'x', chunks: ['sealedprobe'] }], { schema: t });
    const cookie = (await webSignIn(hh, 'gh-n3')).cookie;
    assert.equal(json(await appGet(hh, '/app/api/graph', cookie))['nodes'].length, 1, 'plain: read, and the index is now cached');
    const paths = ['/app/api/graph', '/app/api/timeline', '/app/api/health', '/app/api/search?q=sealedprobe', '/app/api/note?id=1'];
    for (const [state, status, body] of [['on', 200, { state: 'locked' }], ['encrypting', 200, { state: 'locked' }], ['bogus', 200, { state: 'changing' }], ['throw', 503, { state: 'unavailable' }]] as const) {
      override = state;
      const before = spy.open;
      for (const p of paths) {
        const r = await appGet(hh, p, cookie);
        assert.equal(r.status, status, `${state} ${p}`);
        assert.deepEqual(json(r), body, `${state} ${p}`);
      }
      assert.equal(spy.open, before, `${state}: no workspace session opened`);
    }
    override = null;
    assert.equal(json(await appGet(hh, '/app/api/graph', cookie))['nodes'].length, 1, 'plain again');
  } finally {
    await hh.close();
  }
});

test('the Sovra read gate refuses a service that is not a read-only login before any connection (503 unavailable, nothing opened); failures answer 503 without a cause', async () => {
  const home = serviceHome();
  let connects = 0;
  const deps = (readService: string, fail = false) => ({
    env: { HOME: home }, home, readService,
    connectRead: async () => {
      connects++;
      if (fail) throw new Error(`ECONNREFUSED ${DB_HOST}`);
      throw new Error('unreachable');
    },
  }) as unknown as McpDeps;
  const refused = new DashboardData({ deps: deps('zeusi_decision'), now: () => NOW });
  for (const a of [await refused.graph({ kind: 'work' }), await refused.health({ kind: 'work' }), await refused.note({ kind: 'work' }, 1)]) {
    assert.equal(a.status, 503);
    assert.deepEqual(a.body, { state: 'unavailable' });
  }
  assert.equal(connects, 0, 'refused before any connection');
  const failing = new DashboardData({ deps: deps('zeusi_ro', true), now: () => NOW });
  const a = await failing.graph({ kind: 'work' });
  assert.equal(connects, 1);
  assert.deepEqual([a.status, a.body], [503, { state: 'unavailable' }]);
  // No workspace, or no workspace router: a state, nothing read.
  assert.deepEqual((await refused.graph({ kind: 'none' })).body, { state: 'no_workspace' });
  assert.deepEqual((await refused.graph({ kind: 'personal', tenant: `zt_${'a'.repeat(26)}` })).body, { state: 'unavailable' });
  assert.equal(connects, 1);
});

test('storedNoteLinks: the importer\'s stored links when present (a list of strings), else the importer\'s own rule over the frontmatter values and the body', () => {
  assert.deepEqual(storedNoteLinks({ links: ['a', 'b'] }, 'body [[c]]'), ['a', 'b'], 'stored: the body is not re-read');
  assert.deepEqual(storedNoteLinks({ links: ['a', 7] }, 'body [[c]]'), ['c'], 'not a list of strings: not stored links');
  assert.deepEqual(storedNoteLinks({}, 'see [[One]] and [[Two|alias]] and [[One]]'), ['One', 'Two']);
  assert.deepEqual(storedNoteLinks({ related: '[[Three]]', tags: ['x', '[[Four]]'] }, ''), ['Three', 'Four']);
  assert.deepEqual(storedNoteLinks(null, 'no links'), []);
  assert.deepEqual(storedNoteLinks('not an object', '[[Five]]'), ['Five']);
});

test('LinkResolver: whole path, then a path suffix, then a file name, then a title (case and .md ignored, storage prefixes stripped); ties to the shortest path, then the lowest id', () => {
  const r = new LinkResolver([
    { id: 1, path: 'vault:Ops/runbooks/deploy.md', title: 'Deploy guide' },
    { id: 2, path: 'hq:Archive/Ops/runbooks/deploy.md', title: 'Old deploy' },
    { id: 3, path: 'Notes/rollback.md', title: 'Rollback' },
    { id: 4, path: 'People/rollback.md', title: 'Someone' },
    { id: 5, path: 'x/y.md', title: 'Pricing Ideas' },
    { id: 7, path: 'Aa/same.md', title: 'Same one' },
    { id: 6, path: 'Bb/same.md', title: 'Same two' },
  ]);
  assert.equal(r.resolve('Ops/runbooks/deploy'), 1, 'whole path');
  assert.equal(r.resolve('archive/ops/runbooks/deploy.md'), 2, 'whole path, any case, with .md');
  assert.equal(r.resolve('runbooks/deploy'), 1, 'suffix: the shorter path');
  assert.equal(r.resolve('deploy'), 1, 'file name: the shorter path (storage prefix not counted)');
  assert.equal(r.resolve('rollback'), 3, 'file name: the shorter path');
  assert.equal(r.resolve('same'), 6, 'equal length: the lowest id');
  assert.equal(r.resolve('pricing ideas'), 5, 'title');
  assert.equal(r.resolve('nothing here'), null);
  assert.equal(r.resolve('  '), null);
  assert.equal(relPath('import:a/b.md'), 'a/b.md');
});

test('clusterLabeler: the top folder; one dominant top folder with sub-folders clusters a level down; numeric prefixes go; no folder falls back to the scope', () => {
  const one = clusterLabeler(['Vault/10-ops/a.md', 'Vault/20-product_ideas/b.md', 'Vault/20-product_ideas/c.md', 'Other/d.md', 'top.md']);
  assert.equal(one('Vault/10-ops/a.md', 'work'), 'ops');
  assert.equal(one('Vault/20-product_ideas/b.md', 'work'), 'product ideas');
  assert.equal(one('Other/d.md', 'work'), 'Other');
  assert.equal(one('top.md', 'product'), 'product');
  assert.equal(one('Vault/flat.md', 'work'), 'Vault', 'a note directly in the root folder');
  const flat = clusterLabeler(['A/x.md', 'B/y.md', 'B/z/w.md']);
  assert.equal(flat('B/z/w.md', 'work'), 'B', 'no dominant root with two sub-folders: top folder');
});

test('syncBadge: none without runs; red when the last run failed or nothing ever finished well; green under 26 h, amber under 72 h, red beyond', () => {
  const h = (n: number) => new Date(NOW.getTime() - n * 3_600_000);
  assert.equal(syncBadge(null, null, NOW), 'none');
  assert.equal(syncBadge('failed', h(1), NOW), 'red');
  assert.equal(syncBadge('ok', null, NOW), 'red');
  assert.equal(syncBadge('ok', h(25.9), NOW), 'green');
  assert.equal(syncBadge('running', h(26), NOW), 'amber');
  assert.equal(syncBadge('ok', h(71.9), NOW), 'amber');
  assert.equal(syncBadge('ok', h(72), NOW), 'red');
});

test('the one note verdict: every servable string of a note (title, path, scope, body as served and in full, links) and its folder label through the MCP output wall', () => {
  const clean = { title: 'Plan', path: 'Ops/plan.md', scope: 'work', body: 'b', served_body: 'b', links: ['x'] };
  assert.deepEqual(noteVerdict(clean, 'Ops', defaultServeCheck), { served: true, secret: false });
  const long = `${'a'.repeat(BODY_SERVE_CAP)} ${WALLED}`;
  for (const [k, v] of [['title', CRED_TITLE], ['path', `Ops/${WALLED}.md`], ['scope', WALLED], ['links', [`${WALLED_VARIANT} notes`]], ['body', long], ['served_body', DB_HOST]] as const) {
    assert.equal(noteVerdict({ ...clean, [k]: v }, 'Ops', defaultServeCheck).served, false, k);
  }
  assert.equal(noteVerdict(clean, `${WALLED} folder`, defaultServeCheck).served, false, 'label');
  assert.deepEqual(noteVerdict({ ...clean, title: CRED_TITLE }, 'Ops', defaultServeCheck), { served: false, secret: true });
  assert.deepEqual(servedBody(long), { text: long.slice(0, BODY_SERVE_CAP), truncated: true }, 'the tail past the cap is not served, but it is checked');
  // Its two halves, as the index runs them: a withheld note stays withheld whatever its label; a label withheld by the
  // secret check withholds a clean note and counts as redacted.
  assert.deepEqual(stringsVerdict({ ...clean, title: CRED_TITLE }, defaultServeCheck), { served: false, secret: true });
  assert.deepEqual(withLabel({ served: false, secret: true }, { text: 'Ops', secretWithheld: 0 }), { served: false, secret: true });
  assert.deepEqual(withLabel(stringsVerdict(clean, defaultServeCheck), { text: null, secretWithheld: 1 }), { served: false, secret: true });
  assert.deepEqual(withLabel(stringsVerdict(clean, defaultServeCheck), { text: 'Ops', secretWithheld: 0 }), { served: true, secret: false });
});

test('the folder label is checked as the string served: a label that trips the check withholds its notes everywhere (counted as redacted), though their path passes', async () => {
  const vdb = await tenantTestDb();
  const ids = await plantNotes(vdb, [
    { path: 'Ops/runbooks/open.md', title: 'Open note', mtime: ago(1), body: 'Fine.', chunks: ['harbourprobe open'] },
    { path: 'Ops/Quiet_harbour/moored.md', title: 'Moored note', mtime: ago(2), body: 'Fine too.', chunks: ['harbourprobe moored'] },
  ]);
  // A serve check that flags exactly the label as served ('Quiet harbour'); the path spells it 'Quiet_harbour' and passes.
  const serveCheck = (s: string) => defaultServeCheck(s) || s === 'Quiet harbour';
  assert.equal(serveCheck('Ops/Quiet_harbour/moored.md'), false);
  const hv = await startTenantHosted({
    db: vdb, home: serviceHome(), limits: LIMITS, over: { serveCheck }, dashboard: { limits: { perIp: 100_000, perSession: 100_000 }, dataNow: () => NOW },
  });
  try {
    const cookie = (await webSignIn(hv, 'gh-work')).cookie;
    const g = await appGet(hv, '/app/api/graph', cookie);
    const line = JSON.parse(hv.logs.at(-1)!) as Record<string, unknown>;
    assert.deepEqual((json(g)['nodes'] as Array<{ title: string }>).map((n) => n.title), ['Open note']);
    assert.deepEqual((json(g)['clusters'] as Array<{ label: string }>).map((c) => c.label), ['runbooks']);
    assert.deepEqual([json(g)['withheld'], line['withheld_count'], line['redacted_count']], [1, 1, 1]);
    const s = json(await appGet(hv, '/app/api/search?q=harbourprobe', cookie));
    assert.deepEqual([(s['hits'] as Array<{ title: string }>).map((x) => x.title), s['withheld']], [['Open note'], 1]);
    assert.deepEqual(json(await appGet(hv, `/app/api/note?id=${ids[1]}`, cookie)), { state: 'withheld', withheld: 1 });
  } finally {
    await hv.close();
    await vdb.close();
  }
});

test('scope is checked as the string served: a scope that trips the check withholds its notes everywhere (no star, edge, hit, link or reader) and its health row, counted; a note moved into that scope after the index was built is withheld by the reader at once', async () => {
  const vdb = await tenantTestDb();
  const [a, b, c] = await plantNotes(vdb, [
    { path: 'Ops/alpha.md', title: 'Alpha note', mtime: ago(1), frontmatter: { links: ['Beta note', 'Gamma note'] }, body: 'See [[Beta note]] and [[Gamma note]].', chunks: ['scopeprobe alpha'] },
    { path: 'Ops/beta.md', title: 'Beta note', mtime: ago(2), scope: 'product', frontmatter: { links: ['Alpha note'] }, body: 'Back to [[Alpha note]].', chunks: ['scopeprobe beta'] },
    { path: 'Ops/gamma.md', title: 'Gamma note', mtime: ago(3), frontmatter: { links: ['Alpha note'] }, body: 'Back to [[Alpha note]].', chunks: ['scopeprobe gamma'] },
  ]);
  // A serve check that flags exactly one stored scope value as served; every other string of these notes passes.
  const FLAGGED = 'product';
  const serveCheck = (s: string) => defaultServeCheck(s) || s === FLAGGED;
  assert.equal(serveCheck('Beta note') || serveCheck('Ops/beta.md') || serveCheck('Ops'), false);
  const hv = await startTenantHosted({
    db: vdb, home: serviceHome(), limits: LIMITS, over: { serveCheck },
    dashboard: { limits: { perIp: 100_000, perSession: 100_000 }, dataNow: () => NOW, indexTtlMs: 60_000 },
  });
  try {
    const cookie = (await webSignIn(hv, 'gh-work')).cookie;
    const answers: Resp[] = [];
    const get = async (path: string) => {
      const r = await appGet(hv, path, cookie);
      answers.push(r);
      return json(r);
    };
    const g = await get('/app/api/graph');
    const nodes = g['nodes'] as Array<{ title: string }>;
    assert.deepEqual(nodes.map((n) => n.title), ['Alpha note', 'Gamma note']);
    assert.deepEqual((g['edges'] as Array<[number, number]>).map(([x, y]) => `${nodes[x]!.title} -> ${nodes[y]!.title}`).sort(), ['Alpha note -> Gamma note', 'Gamma note -> Alpha note']);
    assert.equal(g['withheld'], 1);
    const s = await get('/app/api/search?q=scopeprobe');
    assert.deepEqual([(s['hits'] as Array<{ title: string }>).map((x) => x.title).sort(), s['withheld']], [['Alpha note', 'Gamma note'], 1]);
    const ra = await get(`/app/api/note?id=${a}`);
    assert.deepEqual((ra['note']['links'] as Array<{ title?: string }>).map((l) => l.title), ['Gamma note'], 'the link to the withheld note is dropped');
    assert.deepEqual((ra['note']['backlinks'] as Array<{ title: string }>).map((l) => l.title), ['Gamma note']);
    assert.deepEqual(await get(`/app/api/note?id=${b}`), { state: 'withheld', withheld: 1 });
    const health = await get('/app/api/health');
    const line = JSON.parse(hv.logs.at(-1)!) as Record<string, unknown>;
    assert.deepEqual(health['scopes'], [{ scope: 'work', active: 2 }], 'the flagged scope row is left out');
    assert.deepEqual([health['withheld'], line['withheld_count'], line['redacted_count']], [0, 1, 1], 'and counted in the request log (the body counts sync runs)');
    // Gamma moves into the flagged scope while the index is cached: the reader re-reads it and withholds it at once.
    await asOwner(vdb, async () => {
      await vdb.query('UPDATE zeusi.notes SET scope = $1 WHERE id = $2', [FLAGGED, c]);
    });
    assert.deepEqual(((await get('/app/api/graph'))['nodes'] as Array<{ title: string }>).map((n) => n.title), ['Alpha note', 'Gamma note'], 'the cached index still serves it, under the scope it checked');
    assert.deepEqual(await get(`/app/api/note?id=${c}`), { state: 'withheld', withheld: 1 }, 'the reader checks the scope it serves');
    for (const r of answers) {
      assert.equal(r.status, 200);
      assert.ok(!r.body.includes(FLAGGED), 'the flagged scope is never served');
    }
  } finally {
    await hv.close();
    await vdb.close();
  }
});

test('the invented screenshot vault (U6): about 260 stars in two scopes (never the third non-personal scope), folder clusters and links; its withheld-class rows and its deleted note vanish from every answer', async () => {
  const vdb = await tenantTestDb();
  const now = new Date();
  const v = syntheticVault(now);
  const ids = await plantSyntheticVault(vdb, v);
  const hv = await startTenantHosted({ db: vdb, home: serviceHome(), limits: LIMITS, dashboard: { limits: { perIp: 100_000, perSession: 100_000 } } });
  try {
    const cookie = (await webSignIn(hv, 'gh-work')).cookie;
    const answers: Resp[] = [];
    const g = await appGet(hv, '/app/api/graph', cookie);
    answers.push(g);
    const graph = json(g);
    assert.equal(graph['nodes'].length, v.served.length);
    assert.ok(graph['nodes'].length >= 250 && graph['nodes'].length <= 270, String(graph['nodes'].length));
    assert.deepEqual([...new Set((graph['nodes'] as Array<{ scope: string }>).map((n) => n.scope))].sort(), ['product', 'work'], 'two scopes only');
    assert.ok((graph['clusters'] as unknown[]).length >= 8, 'folder clusters');
    assert.ok((graph['edges'] as unknown[]).length >= 250, 'linked');
    assert.equal(graph['withheld'], v.withheld.length);
    answers.push(await appGet(hv, '/app/api/timeline', cookie), await appGet(hv, '/app/api/health', cookie));
    for (const q of [...v.heldTokens, 'quillgone', 'vendor', 'replica']) answers.push(await appGet(hv, `/app/api/search?q=${q}`, cookie));
    for (const t of ['Ops weekly', 'Launch plan', 'Connection pooling', 'Memory dashboard', 'Markdown edge cases']) answers.push(await appGet(hv, `/app/api/note?id=${ids.get(t)}`, cookie));
    for (const r of answers) {
      assert.equal(r.status, 200);
      for (const t of [...v.heldTokens, 'quillgone', WALLED, WALLED_VARIANT, CRED_TITLE, DB_HOST, 'neon.tech']) assert.ok(!r.body.toLowerCase().includes(t.toLowerCase()), 'nothing withheld leaks');
    }
    const md = json(answers.at(-1)!);
    assert.equal(md['note']['title'], 'Markdown edge cases', 'markup in a body is served as text (the browser renders it as text)');
  } finally {
    await hv.close();
    await vdb.close();
  }
});
