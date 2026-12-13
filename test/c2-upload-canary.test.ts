// Bulk import, U8 (docs/plans/2026-12-01-bulk-import-preview.md R4, KTD3, KTD7; C2 plan
// docs/plans/2026-11-18-c2-log-disk-hygiene.md R5): a canary string in a FOLDER NAME and in the text of uploaded
// notes goes through two zeusi_import_upload calls, zeusi_import_preview(upload_id), zeusi_import_commit and
// zeusi_search on the real hosted handler (PGlite, real roles, FAKE GitHub, loopback only). Between the calls and
// while the preview waits, the work root holds only sealed files under neutral names; the canary is in no name and
// no byte there, and in no log, audit or stderr line. Controls: the work root really holds the parts, the canary is
// stored in the workspace, and a search hit's source_uri carries the kept folder path.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Db } from '../src/db.ts';
import { LOG_FIELDS } from '../src/mcp-log.ts';
import { callTool, mcpPost, serviceHome, signIn, startTenantHosted, toolJson, type TenantHarness } from './helpers/hosted-tenants.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';
import { asOwner, plantWork, tenantTestDb } from './helpers/tenant-fixture.ts';

const CANARY = 'wombatupload8d3k1q';
const CANARY_B = Buffer.from(CANARY, 'utf8');

/** Every path below `root` (names) and every regular file's bytes, never through a symlink. */
function scanTree(root: string): { names: string[]; files: number; hit: string[] } {
  const names: string[] = [];
  const hit: string[] = [];
  let files = 0;
  const walk = (p: string) => {
    for (const n of readdirSync(p)) {
      const q = join(p, n);
      names.push(q);
      if (q.toLowerCase().includes(CANARY)) hit.push(`name ${q}`);
      const st = lstatSync(q);
      if (st.isDirectory()) walk(q);
      else if (st.isFile()) {
        files++;
        if (readFileSync(q).includes(CANARY_B)) hit.push(`content ${q}`);
      }
    }
  };
  if (existsSync(root)) walk(root);
  return { names, files, hit };
}

let db: Db;
let h: TenantHarness;
let workRoot: string;
let tok: string;
let tenant: string;
const stderr: string[] = [];
let restoreStderr: () => void;

before(async () => {
  const orig = process.stderr.write.bind(process.stderr);
  process.stderr.write = ((chunk: string | Uint8Array, ...rest: unknown[]) => {
    stderr.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString('utf8'));
    return (orig as (...a: unknown[]) => boolean)(chunk, ...rest);
  }) as typeof process.stderr.write;
  restoreStderr = () => { process.stderr.write = orig; };
  db = await tenantTestDb({ writer: true });
  await plantWork(db);
  workRoot = join(safeMkdtemp(join(tmpdir(), 'zeusi-c2u-work-')), 'workspace-import');
  h = await startTenantHosted({
    db, home: serviceHome(), workRoot, writer: 'on', limits: { signupPerIp: 50, signupGlobal: 50 }, wsLimits: { preview: 20, commit: 20, sync: 20, upload: 20 },
  });
  tok = (await signIn(h, 'gh-n31')).access;
  tenant = (await h.dir!.lookup('github:5031'))!.tenantId;
});
after(async () => {
  restoreStderr();
  await h.close();
  await db.close();
});

const call = async (name: string, args: Record<string, unknown>) => {
  const r = toolJson(await mcpPost(h.port, tok, callTool(name, args)));
  assert.equal(r.isError, false, `${name}: ${r.text}`);
  return r;
};
const jsonl = (notes: Array<{ path: string; text: string }>) => notes.map((n) => JSON.stringify(n)).join('\n') + '\n';
const storedIn = (like: string) => asOwner(db, async () =>
  (await db.query<{ n: number }>(`SELECT count(*)::int AS n FROM "${tenant}".notes WHERE body LIKE $1 OR title LIKE $1`, [`%${like}%`])).rows[0]!.n);

test('R4: a canary folder and text through two upload calls, the preview and the commit: never in a name or byte of the work root, a log, an audit or stderr', async () => {
  const folder = `${CANARY}-folder`;
  const u1 = await call('zeusi_import_upload', {
    bundle: jsonl([{ path: `${folder}/one.md`, text: `---\ntitle: ${CANARY} plan\ndate: 2026-11-17\n---\nThe ${CANARY} project ships on Monday.\n` }]),
    bundle_2: jsonl([{ path: 'plain/two.md', text: `---\ndate: 2026-11-17\n---\nWe met about ${CANARY}.\n` }]),
  });
  const id = String(u1.json!['upload_id']);
  const between = scanTree(workRoot);
  assert.ok(between.files >= 2, `control: the parts are on disk between calls (${between.files} files)`);
  assert.deepEqual(between.hit, [], 'no canary in a name or a byte between upload calls');
  assert.ok(between.names.every((n) => !/inbox\/.+/.test(n.slice(workRoot.length))), 'no inbox left after the call');
  assert.ok(between.names.some((n) => n.slice(workRoot.length).startsWith('/kept/')), 'control: the parts live under kept/');

  await call('zeusi_import_upload', {
    upload_id: id, bundle: jsonl([{ path: `${folder}/sub/three.md`, text: `---\ntitle: ${CANARY} three\ndate: 2026-11-18\n---\nThird ${CANARY} note.\n` }]),
  });
  assert.deepEqual(scanTree(workRoot).hit, [], 'after the second call');

  const p = await call('zeusi_import_preview', { upload_id: id });
  assert.ok(p.text.includes(CANARY), 'control: the preview items show the canary path and title to the caller (the response, not a log)');
  const pending = scanTree(workRoot);
  assert.ok(pending.files >= 3, `control: the preview's runs are on disk (${pending.files} files)`);
  assert.deepEqual(pending.hit, [], 'no canary in a name or a byte while the preview waits');

  await call('zeusi_import_commit', { preview_id: p.json!['preview_id'], confirm: true });
  assert.ok(await storedIn(CANARY) >= 3, 'control: the canary is stored in the workspace');
  const done = scanTree(workRoot);
  assert.deepEqual(done.hit, [], 'after commit');
  assert.deepEqual(readdirSync(join(workRoot, 'kept')), [], 'the committed parts are gone');

  const s = await call('zeusi_search', { query: CANARY });
  const uris = (s.json!['hits'] as Array<{ source_uri: string }>).map((x) => x.source_uri);
  assert.ok(uris.some((x) => x.startsWith(`import:work/${folder}/`)), `control: a hit's source_uri carries the kept folder (${uris.join(', ')})`);

  assert.ok(h.logs.length >= 5, 'control: requests were logged');
  for (const line of h.logs) {
    assert.ok(!line.includes(CANARY), `request log: ${line}`);
    assert.deepEqual(Object.keys(JSON.parse(line) as object), [...LOG_FIELDS], 'request-log allowlist (src/mcp-log.ts) holds');
  }
  assert.ok(h.wsAudits.some((l) => /"action":"import_upload"/.test(l)), 'control: the upload calls were audited');
  for (const line of h.wsAudits) assert.ok(!line.includes(CANARY), `workspace audit: ${line}`);
  assert.ok(!stderr.join('').includes(CANARY), 'stderr');
});
