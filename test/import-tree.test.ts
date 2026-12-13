// Bulk import, U2 (docs/plans/2026-12-01-bulk-import-preview.md KTD4, KTD5, KTD14): a markdown note keeps its
// relative path through the UNCHANGED pipeline. The inbox holds neutral names; each note's path is its
// logical name, so the adapter's path, component and frontmatter checks see the path; the export filter runs
// on the flat staging layout; then the filtered notes move to tree/<project>/<path> and the dry and real
// importer passes read that tree. PGlite for the real pass, as zeusi_mini_ingest. No network.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join } from 'node:path';
import type { Db } from '../src/db.ts';
import { executeImport, prepareImport, TREE_DIR, type PreparedImport } from '../src/import-run.ts';
import { belowRootRefused, belowRootUriForms, KTD14_SUFFIXES_MAX, partHoldsHash, clientComponent, type ImportInput } from '../src/importers/onboard.ts';
import { hqFormatProblem, importTreeFormatProblem, IMPORT_TREE_PROFILE, IMPORT_PROFILE } from '../src/importers/profile.ts';
import { assertIngestReady, splitNote } from '../src/importers/vault.ts';
import { migrate } from '../src/migrate.ts';
import { compileWall, seedWall, type Wall } from '../src/wall.ts';
import { pgliteDb } from './pglite-db.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { WALLED } from './helpers/tenant-fixture.ts';
import { j, P, X0 } from './secret-fixtures.ts';

const FAKE_KEY = j(P.akia, X0(8));
const IBAN = ['CH93', '0076', '2011', '6238', '5295', '7'].join(' ');
const SHA = 'ef'.repeat(32);

let db: Db;
let dir: string;
let n = 0;

before(async () => {
  dir = safeMkdtemp(join(tmpdir(), 'zeusi-import-tree-'));
  db = await pgliteDb();
  await migrate(db);
  const run = (await db.query<{ id: number }>(`INSERT INTO zeusi.ingest_runs (importer, host, mode) VALUES ('test', 'mini', 'manual') RETURNING id::int AS id`)).rows[0]!.id;
  await db.query(`INSERT INTO zeusi.people (handle, display_name, kind, org, scope, source_kind, source_uri, source_ts, source_sha256, ingest_run_id)
                  VALUES ('synthetic-owner', 'Synthetic Owner', 'human', 'work', 'work', 'manual', 'manual:people/x', now(), decode($1, 'hex'), $2)`, [SHA, run]);
});
after(async () => db.close());

/** An inbox like the workspace upload's: neutral names on disk, each note's path as its logical name. */
function inbox(notes: Record<string, string>): ImportInput {
  const d = join(dir, `inbox-${++n}`, 'notes');
  mkdirSync(d, { recursive: true });
  const names = new Map<string, string>();
  Object.entries(notes).forEach(([path, text], i) => {
    const name = `${String(i + 1).padStart(3, '0')}.md`;
    writeFileSync(join(d, name), text, { mode: 0o600 });
    names.set(name, path);
  });
  return { kind: 'markdown', path: d, names };
}

const prep = (input: ImportInput, scope: string, keepPaths = true) =>
  prepareImport({ inputs: [input], scope, workRoot: join(dir, 'runs'), home: dir, keepPaths, standingLocks: true });

const note = (body: string, fm = 'date: 2026-11-10') => `---\n${fm}\n---\n${body}\n`;

async function real(p: PreparedImport) {
  await db.exec('SET ROLE zeusi_mini_ingest');
  try {
    await assertIngestReady(db);
    return await executeImport(p, db, { host: 'test', home: dir, profile: { ...IMPORT_PROFILE, importer: 'tree-test' } });
  } finally {
    await db.exec('RESET ROLE');
  }
}

test('AE2: each note keeps its path: admitted rels are <project>/<path>, the tree holds the filtered files, layout tree', async () => {
  const cases: Array<[string, string, string]> = [
    ['client', 'CLIENT/knowledge-vault/x.md', 'client/CLIENT/knowledge-vault/x.md'],
    ['product', 'Work/products/product/y.md', 'northbank/Work/products/product/y.md'],
    ['work', 'hq/northbank/2026-11-20-z.md', 'work/hq/northbank/2026-11-20-z.md'],
  ];
  for (const [scope, path, rel] of cases) {
    const p = await prep(inbox({ [path]: note(`SYNTHETIC tree note ${path}`) }), scope);
    try {
      assert.equal(p.layout, 'tree');
      assert.equal(basename(p.filteredDir), TREE_DIR);
      assert.deepEqual(p.admitted, [rel], path);
      assert.deepEqual(p.staged.map((s) => [s.rel, s.path]), [[rel, path]]);
      assert.match(readFileSync(join(p.filteredDir, ...rel.split('/')), 'utf8'), /SYNTHETIC tree note/);
      assert.ok(!existsSync(join(p.workDir, 'filtered')), 'the flat filtered dir is gone');
      assert.equal(p.preview.targets.notes, 1);
    } finally {
      p.cleanup();
    }
  }
});

test('the same text at two paths stays two notes with keepPaths; without it the second is still deduped (flat layout unchanged)', async () => {
  const same = note('SYNTHETIC identical body');
  const tree = await prep(inbox({ 'a/one.md': same, 'b/one.md': same }), 'work');
  try {
    assert.deepEqual(tree.admitted, ['work/a/one.md', 'work/b/one.md']);
    assert.equal(tree.preview.inputs[0]!.deduped, 0);
  } finally {
    tree.cleanup();
  }
  const flat = await prep(inbox({ 'a/one.md': same, 'b/one.md': same }), 'work', false);
  try {
    assert.equal(flat.layout, 'flat');
    assert.equal(flat.admitted.length, 1);
    assert.equal(flat.preview.inputs[0]!.deduped, 1);
    assert.match(flat.admitted[0]!, /^work\/2026-11-10-memory-[0-9a-f]{8}\.md$/, 'flat names are the HQ layout, as before');
  } finally {
    flat.cleanup();
  }
});

test('path rules on the kept path: hard folder names, the private hard term, requests/ and dot segments are skipped; a CLIENT path under scope work is a scope mismatch', async () => {
  const p = await prep(inbox({
    'notes/personal/x.md': note('SYNTHETIC personal'),
    [`notes/${WALLED}-folder/y.md`]: note('SYNTHETIC walled folder'),
    'team/requests/z.md': note('SYNTHETIC requests'),
    'notes/.hidden/h.md': note('SYNTHETIC hidden'),
    'clients/client/v.md': note('SYNTHETIC client under work'),
    'notes/ok.md': note('SYNTHETIC fine'),
  }), 'work');
  try {
    const sk = p.preview.inputs[0]!.skipped;
    assert.equal(sk.path_gated, 3);
    assert.equal(sk.dot, 1);
    assert.equal(sk.scope_mismatch, 1);
    assert.deepEqual(p.admitted, ['work/notes/ok.md']);
  } finally {
    p.cleanup();
  }
  // Under scope client the CLIENT path is admitted, in its own project folder.
  const v = await prep(inbox({ 'clients/client/v.md': note('SYNTHETIC client note') }), 'client');
  try {
    assert.deepEqual(v.admitted, ['client/clients/client/v.md']);
  } finally {
    v.cleanup();
  }
});

test('KTD14: a vault-rooted hard rule holds wherever the path starts (every suffix is checked); a look-alike name is admitted', async () => {
  assert.equal(belowRootRefused('Work/intake/n.md', join(dir, 'x', 'Work/intake/n.md')), true, 'vault-rooted form');
  assert.equal(belowRootRefused('x/Work/intake/n.md', join(dir, 'x', 'x/Work/intake/n.md')), true, 'prefixed root');
  assert.equal(belowRootRefused('backup/Work/ops/attic/n.md', join(dir, 'x', 'backup/Work/ops/attic/n.md')), true);
  assert.equal(belowRootRefused('notes/inbox-ideas.md', join(dir, 'x', 'notes/inbox-ideas.md')), false);
  const p = await prep(inbox({
    'x/Work/intake/n.md': note('SYNTHETIC inbox note'),
    'backup/Work/ops/attic/a.md': note('SYNTHETIC archived'),
    'notes/inbox-ideas.md': note('SYNTHETIC ideas'),
  }), 'work');
  try {
    assert.equal(p.preview.inputs[0]!.skipped.path_gated, 2);
    assert.deepEqual(p.admitted, ['work/notes/inbox-ideas.md']);
  } finally {
    p.cleanup();
  }
});

test('review r1 P1-1: a folder or file name with a credential shape or a database host skips the note (path_gated); the stored rows never hold it', async () => {
  const p = await prep(inbox({
    [`notes/${FAKE_KEY}/folder-case.md`]: note('SYNTHETIC credential folder p11-folder'),
    [`notes/${FAKE_KEY}.md`]: note('SYNTHETIC credential file name p11-file'),
    'notes/db.neon.tech/host-case.md': note('SYNTHETIC host folder p11-host'),
    'notes/p11-clean.md': note('SYNTHETIC clean p11-clean'),
  }), 'work');
  try {
    assert.equal(p.preview.inputs[0]!.skipped.path_gated, 3, 'credential folder, credential file name, host folder');
    assert.equal(p.admitted.length, 1);
    assert.ok(p.admitted[0] === 'work/notes/p11-clean.md', 'only the clean note is admitted');
    const r = await real(p);
    assert.equal(r.notes.inserted, 1);
    const n = (await db.query<{ notes: number; chunks: number; quarantine: number }>(
      `SELECT (SELECT count(*)::int FROM zeusi.notes WHERE strpos(vault_path, $1) > 0 OR strpos(source_uri, $1) > 0 OR strpos(vault_path, $2) > 0) AS notes,
              (SELECT count(*)::int FROM zeusi.chunks WHERE strpos(source_uri, $1) > 0 OR strpos(source_uri, $2) > 0) AS chunks,
              (SELECT count(*)::int FROM zeusi.quarantine WHERE strpos(source_uri, $1) > 0 OR strpos(source_uri, $2) > 0) AS quarantine`,
      [FAKE_KEY, 'neon.tech'])).rows[0]!;
    assert.deepEqual([n.notes, n.chunks, n.quarantine], [0, 0, 0], 'vault_path, source_uri, chunk and quarantine uris never hold the name');
  } finally {
    p.cleanup();
  }
  // One function for the upload, the documents preview and the CLI import (one-rule).
  assert.equal(belowRootRefused(`notes/${FAKE_KEY}/x.md`, join(dir, 'x', 'notes', 'x.md')), true);
  assert.equal(belowRootRefused('notes/host=db1/x.md', join(dir, 'x', 'notes', 'x.md')), true);
  assert.equal(belowRootRefused('notes/plain-folder/x.md', join(dir, 'x', 'notes', 'x.md')), false);
});

/** Review r1 P1-2 (KTD14 linear): the uri forms before that fix, every suffix of the relative path (the oracle). */
function everySuffixForms(rel: string, abs: string): string[] {
  const forms = [`vault:${rel}`, `vault:${rel}/`, `hq:${rel}`, `file:${abs}`, `file:${abs}/`];
  const segs = rel.split('/');
  for (let i = 1; i < segs.length; i++) forms.push(`vault:${segs.slice(i).join('/')}`, `vault:${segs.slice(i).join('/')}/`);
  return forms;
}

test('review r1 P1-2 (KTD14 linear): a 16-part path costs 5 uri checks instead of 35; a part that can start a rooted rule adds its own two', () => {
  const seed = seedWall();
  let calls = 0;
  const recording: Wall = { ...seed, checkUri: (u: string) => { calls++; return seed.checkUri(u); } };
  const deep = `${Array.from({ length: 15 }, (_, i) => `f${i}`).join('/')}/n.md`;
  assert.equal(deep.split('/').length, 16);
  const abs = join(dir, 'x', deep);
  assert.equal(belowRootRefused(deep, abs, recording), false);
  assert.equal(calls, 5, 'the whole path\'s five forms only');
  assert.equal(everySuffixForms(deep, abs).length, 35, 'every suffix: 5 + 2 x 15');
  const rooted = `${Array.from({ length: 13 }, (_, i) => `f${i}`).join('/')}/Work/intake/n.md`;
  assert.equal(rooted.split('/').length, 16);
  assert.equal(belowRootUriForms(rooted, join(dir, 'x', rooted), recording)?.length, 7, 'the five, and the suffix that starts at Work/');
  calls = 0;
  assert.equal(belowRootRefused(rooted, join(dir, 'x', rooted), recording), true);
  assert.ok(calls <= 7);
});

test('review r2 P2-1 (KTD14 linear for every input): a 16-part path with %23, lanes or a rooted folder in every part is refused (path_gated) before any uri check; two such parts cost 9 checks', async () => {
  const seed = seedWall();
  let calls = 0;
  const recording: Wall = { ...seed, checkUri: (u: string) => { calls++; return seed.checkUri(u); } };
  const every = (part: (i: number) => string) => `${Array.from({ length: 15 }, (_, i) => part(i)).join('/')}/n.md`;
  assert.equal(KTD14_SUFFIXES_MAX, 2);
  const over = [
    ['%23 in every part', every((i) => `f${i}%23`)],
    ['%2523 in every part', every((i) => `f${i}%2523`)],
    ['lanes in every part', every((i) => `f${i}lanes`)],
    ['a rooted folder in every part', every(() => 'Work')],
  ] as const;
  for (const [name, rel] of over) {
    assert.equal(rel.split('/').length, 16, name);
    calls = 0;
    assert.equal(belowRootUriForms(rel, join(dir, 'x', rel), recording), null, `${name}: more than ${KTD14_SUFFIXES_MAX} suffixes`);
    assert.equal(belowRootRefused(rel, join(dir, 'x', rel), recording), true, `${name}: refused`);
    assert.equal(calls, 0, `${name}: no uri check at all (every suffix: 35)`);
  }
  // Two such parts: their two suffixes are checked, 5 + 2 x 2 = 9 uri checks, and a plain path is not refused for them.
  for (const [name, rel] of [
    ['two %23 parts', `a/f1%23/f2%23/${Array.from({ length: 12 }, (_, i) => `g${i}`).join('/')}/n.md`],
    ['two lanes parts', `a/f1lanes/f2lanes/${Array.from({ length: 12 }, (_, i) => `g${i}`).join('/')}/n.md`],
  ] as const) {
    assert.equal(rel.split('/').length, 16, name);
    assert.equal(belowRootUriForms(rel, join(dir, 'x', rel), recording)?.length, 9, name);
    calls = 0;
    assert.equal(belowRootRefused(rel, join(dir, 'x', rel), recording), false, `${name}: not refused`);
    assert.equal(calls, 9, `${name}: 9 uri checks`);
  }
  assert.deepEqual(['a#b', 'a%23b', 'a%2523b', 'a%2Fb', 'ab'].map((p) => partHoldsHash(p)), [true, true, true, false, false]);
  // Through the pipeline (the upload's and the CLI import's walker): each is skipped as path_gated.
  const p = await prep(inbox({ ...Object.fromEntries(over.map(([, rel], i) => [rel, note(`SYNTHETIC ktd14 bound ${i}`)])), 'notes/ktd14-clean.md': note('SYNTHETIC clean') }), 'work');
  try {
    assert.equal(p.preview.inputs[0]!.skipped.path_gated, over.length);
    assert.deepEqual(p.admitted, ['work/notes/ktd14-clean.md']);
  } finally {
    p.cleanup();
  }
});

test('review r1 P1-2 (KTD14 linear): percent-encoded, full-width, upper-case and slash-encoded forms of a rooted folder below the root are still refused', () => {
  const cases = [
    'x/%72aw/n.md', 'x/%2572aw/n.md', 'x/ｒａｗ/n.md', 'x/RAW/n.md',
    'x/%57ork/intake/n.md', 'x/Work%2Fintake/n.md', 'x/%2FWork/intake/n.md', 'x/ＷＯＲＫ/intake/n.md', 'x/a#b/Work/intake/n.md',
  ];
  for (const [i, rel] of cases.entries()) assert.equal(belowRootRefused(rel, join(dir, 'x', 'n.md')), true, `case ${i}`);
  assert.equal(belowRootRefused('x/%72aw-notes/n.md', join(dir, 'x', 'n.md')), false, 'a look-alike name is admitted');
});

test('review r1 P1-2 (KTD14 linear): over paths built from every rooted rule and lane rule, the linear forms refuse exactly what every suffix refused, or the path is refused outright (review r2 P2-1: fail closed)', () => {
  const seed = seedWall();
  const blocked = (forms: string[]) => forms.some((f) => seed.checkUri(f).blocked);
  // Concrete paths of the rules themselves (never spelled here), as a client could write them, below other folders.
  const rooted = seed.rules.filter((r) => r.hard && r.kind === 'path_glob' && !r.pattern.startsWith('**'))
    .map((r) => r.pattern.replace(/\*\*$/, 'n.md').replace(/\*/g, 'x'));
  const lanes = seed.rules.filter((r) => r.hard && r.kind === 'lane' && !/[*?]/.test(r.pattern)).map((r) => r.pattern);
  assert.ok(rooted.length >= 10 && lanes.length >= 1);
  const hex = (ch: string) => ch.charCodeAt(0).toString(16).padStart(2, '0');
  const wide = (s: string) => s.replace(/[!-~]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) + 0xfee0));
  const variants = (p: string): string[] => {
    const [first, ...rest] = p.split('/') as [string, ...string[]];
    const tail = rest.join('/');
    return [
      p, p.toUpperCase(), `%${hex(first)}${first.slice(1)}/${tail}`, `%25${hex(first)}${first.slice(1)}/${tail}`, `${wide(first)}/${tail}`,
      `${first}%2F${tail}`, `%2F${first}/${tail}`, `${first}#x/${tail}`, `${first}%23x/${tail}`, `${first}%2523x/${tail}`,
    ];
  };
  const paths: string[] = [];
  for (const p of rooted) for (const v of variants(p)) paths.push(v, `x/${v}`, `a/b/${v}`, `a/lanes/ok/${v}`, `a#b/${v}`, `a%23b/${v}`, `a#b/c#d/${v}`);
  for (const l of lanes) {
    paths.push(`a/lanes/ok/b/lanes/${l}/n.md`, `lanes/${l}/n.md`, `x/lanes/${l}/n.md`, `a/foolanes/${l}/n.md`, `a/la%6Ees/${l}/n.md`, `a/x%2Flanes%2F${l}/n.md`);
  }
  paths.push('notes/a.md', `${Array.from({ length: 15 }, (_, i) => `f${i}`).join('/')}/n.md`, 'a/b#c/d.md', 'a/b%23c/d.md');
  let hits = 0;
  let closed = 0;
  for (const [i, rel] of paths.entries()) {
    const abs = join(dir, 'x', 'n.md');
    const want = blocked(everySuffixForms(rel, abs));
    const linear = belowRootUriForms(rel, abs, seed);
    // Review r2 P2-1: more than KTD14_SUFFIXES_MAX suffixes needed: no forms, the path is refused (never less than every suffix).
    if (linear === null) {
      closed++;
      assert.equal(belowRootRefused(rel, abs, seed), true, `case ${i} (fail closed)`);
    } else assert.equal(blocked(linear), want, `case ${i}`);
    if (want) hits++;
  }
  for (const [i, p] of rooted.entries()) assert.equal(blocked(belowRootUriForms(`x/${p}`, join(dir, 'x', 'n.md'), seed) ?? []), true, `rooted ${i} below a folder`);
  assert.ok(hits > rooted.length * 10, 'the corpus is mostly refused paths');
  assert.ok(closed > 0 && closed < paths.length / 4, 'some corpus paths (three parts that need a suffix) fail closed; most are checked exactly');
});

test('review r1 P1-2 (KTD14 linear): a wall whose only hard rule is a lane still sees a later lanes/ part through its own suffix', () => {
  // The seed wall refuses these through other rules on the whole path too; a lane rule alone needs the suffix.
  const lane = compileWall([{ id: 1, kind: 'lane', hard: true, pattern: 'zz-walled-lane' }], []);
  const blocked = (forms: string[]) => forms.some((f) => lane.checkUri(f).blocked);
  const abs = join(dir, 'x', 'n.md');
  for (const [i, rel] of ['a/lanes/ok/b/lanes/zz-walled-lane/n.md', 'a/lanes/ok/b/foolanes/zz-walled-lane/n.md', 'a/lanes/ok/b/x%2Flanes%2Fzz-walled-lane/n.md'].entries()) {
    assert.equal(blocked([`vault:${rel}`, `vault:${rel}/`]), false, `the whole path reads the first lane only (${i})`);
    assert.equal(blocked(everySuffixForms(rel, abs)), true, `every suffix (${i})`);
    const linear = belowRootUriForms(rel, abs, lane);
    assert.notEqual(linear, null, `two lanes parts are checked (${i})`);
    assert.equal(blocked(linear ?? []), true, `the linear forms (${i})`);
  }
  assert.equal(belowRootUriForms('a/lanes/ok/b/c/d/e/n.md', abs, lane)?.length, 7, 'one lanes/ part: one suffix');
});

test('the same filters on tree notes: a secret in the frontmatter skips the note, a credential entry is withheld, an IBAN note is quarantined; nothing leaks into the tree', async () => {
  const p = await prep(inbox({
    'a/fm-secret.md': `---\ndate: 2026-11-10\napi_key: ${FAKE_KEY}\n---\nSYNTHETIC body\n`,
    'a/entry.md': `---\ndate: 2026-11-10\n---\n## 2026-11-10\n\nkey ${FAKE_KEY}\n\n## 2026-11-11\n\nSYNTHETIC clean entry\n`,
    'b/bank.md': note(`SYNTHETIC pay to ${IBAN} please`),
    [`b/${'wall'}.md`]: note(`SYNTHETIC something about ${WALLED} here`),
  }), 'work');
  try {
    assert.equal(p.preview.inputs[0]!.skipped.path_gated, 1, 'frontmatter check');
    assert.ok(p.preview.filter.entries_withheld >= 2, 'credential and walled entries withheld');
    assert.ok(p.preview.importer.quarantined >= 1, 'IBAN quarantined by the dry pass');
    assert.ok(p.admitted.includes('work/a/entry.md'));
    assert.ok(!p.admitted.includes('work/b/bank.md'));
    for (const rel of p.admitted) {
      const t = readFileSync(join(p.filteredDir, ...rel.split('/')), 'utf8');
      for (const leak of [FAKE_KEY, IBAN, WALLED]) assert.ok(!t.includes(leak), `${rel} holds no planted value`);
    }
  } finally {
    p.cleanup();
  }
});

test('locks, related and a valid standing_locks marker survive into the tree file; note_locks counts the lock items', async () => {
  const p = await prep(inbox({
    'Work/ops/rules.md': '---\ntitle: Ops rules\ndate: 2026-11-18\nlocks:\n  - SYNTHETIC lock one\n  - SYNTHETIC lock two\nstanding_locks: [2]\nrelated:\n  - "[[Other note]]"\n---\nWhy: SYNTHETIC.\n',
  }), 'work');
  try {
    assert.deepEqual(p.admitted, ['work/Work/ops/rules.md']);
    const fm = splitNote(readFileSync(join(p.filteredDir, 'work', 'Work', 'ops', 'rules.md'), 'utf8')).fm!;
    assert.deepEqual(fm['locks'], ['SYNTHETIC lock one', 'SYNTHETIC lock two']);
    assert.deepEqual(fm['standing_locks'], ['2']);
    assert.deepEqual(fm['related'], ['[[Other note]]']);
    assert.equal(p.preview.targets.note_locks, 2);
  } finally {
    p.cleanup();
  }
});

test('importTreeFormatProblem accepts nested paths and refuses bad layouts; hqFormatProblem answers as before', () => {
  const fm = { project: 'work', kind: 'memory', date: '2026-11-10', title: 'T', source: 'markdown' };
  assert.equal(importTreeFormatProblem('work/a/b.md', fm, 'work'), null);
  assert.equal(importTreeFormatProblem('work/b.MD', fm, null), null);
  assert.match(importTreeFormatProblem('work', fm, null)!, /not <project>\/<path>/);
  assert.match(importTreeFormatProblem('Work/a.md', fm, null)!, /not a slug/);
  assert.match(importTreeFormatProblem('work//a.md', fm, null)!, /empty or dot/);
  assert.match(importTreeFormatProblem('work/.x/a.md', fm, null)!, /empty or dot/);
  assert.match(importTreeFormatProblem('work/a.txt', fm, null)!, /not a \.md file/);
  assert.match(importTreeFormatProblem('client/a.md', { ...fm, project: 'client' }, 'work')!, /folder differs/);
  assert.match(importTreeFormatProblem('work/a.md', { ...fm, project: 'client' }, null)!, /frontmatter project differs/);
  assert.match(importTreeFormatProblem('work/a.md', { ...fm, date: '2026-02-30' }, null)!, /date is not a day/);
  assert.match(importTreeFormatProblem('work/a.md', null, null)!, /no frontmatter/);
  assert.equal(IMPORT_TREE_PROFILE.formatProblem, importTreeFormatProblem);
  assert.equal(IMPORT_TREE_PROFILE.storedPrefix, IMPORT_PROFILE.storedPrefix);
  assert.equal(IMPORT_TREE_PROFILE.deletes, false);
  // The flat check keeps its exact answers.
  assert.equal(hqFormatProblem('work/2026-11-10-x.md', fm, null), null);
  assert.equal(hqFormatProblem('work/a/2026-11-10-x.md', fm, null), 'hq export: not <project>/<file>');
  assert.equal(hqFormatProblem('work/2026-11-11-x.md', fm, null), 'hq export: frontmatter date differs from the file name');
  assert.equal(hqFormatProblem('work/2026-11-10-x.md', null, null), 'hq export: no frontmatter');
  assert.equal(hqFormatProblem('work/2026-11-10-x.md', { ...fm, kind: 'x' }, null), 'hq export: kind is not chat|journal|memory|decision');
  assert.equal(clientComponent('a/CLIENT/b.md'), true);
  assert.equal(clientComponent('a/client-notes/b.md'), false);
});

test('executeImport on a tree run stores import:<project>/<path> with the scope, and its post-pass finds the notes so headed entries become rules', async () => {
  const rule = '## 2026-11-13T11:00:00Z synthetic-owner\nType: rule\nSubject: synthetic-tree-review\n\nSYNTHETIC rule: tree notes keep their structured entries\n';
  const p = await prep(inbox({
    'CLIENT/knowledge-vault/x.md': note('SYNTHETIC client body tree-marker-41'),
    'CLIENT/deep/a/b/rules.md': note(rule),
  }), 'client');
  try {
    const r = await real(p);
    assert.equal(r.status, 'ok', r.error ?? 'no error');
    assert.equal(r.notes.inserted, 2);
    assert.equal(r.structured.rules_inserted, 1, 'the post-pass found the nested note');
    const rows = (await db.query<{ vault_path: string; source_uri: string; scope: string }>(
      `SELECT vault_path, source_uri, scope::text AS scope FROM zeusi.notes WHERE vault_path LIKE 'import:client/CLIENT/%' ORDER BY vault_path`)).rows;
    assert.deepEqual(rows, [
      { vault_path: 'import:client/CLIENT/deep/a/b/rules.md', source_uri: 'import:client/CLIENT/deep/a/b/rules.md', scope: 'client' },
      { vault_path: 'import:client/CLIENT/knowledge-vault/x.md', source_uri: 'import:client/CLIENT/knowledge-vault/x.md', scope: 'client' },
    ]);
    const chunk = (await db.query<{ source_uri: string }>(`SELECT source_uri FROM zeusi.chunks WHERE text LIKE '%tree-marker-41%'`)).rows;
    assert.deepEqual(chunk.map((c) => c.source_uri), ['import:client/CLIENT/knowledge-vault/x.md#c0']);
  } finally {
    p.cleanup();
  }
});
