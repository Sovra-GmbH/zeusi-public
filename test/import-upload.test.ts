// Bulk import, U3 (docs/plans/2026-12-01-bulk-import-preview.md KTD1, KTD2, KTD5): the upload's input rules.
// Pure functions: the JSONL bundle format, the path rule, the path key, the folder spelling, the scope rule and
// `mtime`. Refusals name a bundle and a line, never a path or text. No wall here: that stays with the pipeline.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  folderPrefixes, normalizeUploadPath, parseBundles, parseUploadMtime, uploadPathKey, uploadPathProblem, uploadScope, UploadRefused, wellFormed,
} from '../src/import-upload.ts';

const NOW = Date.parse('2026-12-01T12:00:00Z');
const line = (o: unknown) => JSON.stringify(o);

test('parseBundles: CRLF and LF line ends, blank lines and a final newline; notes in bundle order with NFC paths and mtime', () => {
  const b1 = [line({ path: 'CLIENT/a.md', text: '# A\n\nbody' }), '', line({ path: 'notes/b.md', text: 'b', mtime: '2025-03-04' })].join('\r\n') + '\r\n';
  const b2 = `${line({ path: 'Notes/Café/x.md', text: 'x', mtime: '2026-11-20T10:00:00+01:00' })}\n   \n`;
  const notes = parseBundles([{ name: 'bundle', text: b1 }, { name: 'bundle_2', text: b2 }], NOW);
  assert.deepEqual(notes.map((n) => n.path), ['CLIENT/a.md', 'notes/b.md', 'Notes/Café/x.md']);
  assert.equal(notes[0]!.text, '# A\n\nbody');
  assert.equal(notes[0]!.mtime, null);
  assert.equal(notes[1]!.mtime!.toISOString(), '2025-03-04T00:00:00.000Z');
  assert.equal(notes[2]!.mtime!.toISOString(), '2026-11-20T09:00:00.000Z');
  assert.deepEqual(notes.map((x) => x.where), ['bundle line 1', 'bundle line 3', 'bundle_2 line 1']);
  assert.deepEqual(parseBundles([{ name: 'bundle', text: '\n\n' }], NOW), []);
});

test('parseBundles refusals name the bundle and the line, never the path or the text', () => {
  const PATH = 'secretfolder/planted-path.md';
  const TEXT = 'planted text that must never be echoed';
  const cases: Array<[string, RegExp]> = [
    ['[1, 2]', /not a JSON object/],
    ['"just a string"', /not a JSON object/],
    ['null', /not a JSON object/],
    [`{"path": "${PATH}", "text": "${TEXT}"`, /not valid JSON/],
    [line({ path: PATH, text: TEXT, title: 'x' }), /only the keys path, text and mtime/],
    [line({ path: PATH }), /must both be strings/],
    [line({ text: TEXT }), /must both be strings/],
    [line({ path: PATH, text: 7 }), /must both be strings/],
    [line({ path: PATH, text: '' }), /text is empty/],
    [`{"path": "${PATH}", "text": "lone \\ud800 surrogate"}`, /not valid text/],
    [line({ path: '/abs.md', text: TEXT }), /must be relative/],
    [line({ path: PATH, text: TEXT, mtime: 1700000000 }), /mtime must be/],
  ];
  for (const [l, re] of cases) {
    const ok = line({ path: 'notes/fine.md', text: 'fine' });
    const err = (() => {
      try {
        parseBundles([{ name: 'bundle', text: ok }, { name: 'bundle_3', text: `${ok.replace('fine.md', 'fine2.md')}\n\n${l}\n` }], NOW);
        return null;
      } catch (e) {
        return e;
      }
    })();
    assert.ok(err instanceof UploadRefused, l);
    assert.match((err as Error).message, /^bundle_3 line 3: /, l);
    assert.match((err as Error).message, re, l);
    assert.match((err as Error).message, /Nothing from this call was kept/);
    for (const leak of [PATH, TEXT, 'secretfolder', 'planted']) assert.ok(!(err as Error).message.includes(leak), `${l}: no echo`);
  }
});

test('uploadPathProblem (KTD2): what is refused and what is accepted', () => {
  const refused: Array<[string, RegExp]> = [
    ['/abs.md', /relative/],
    ['a//b.md', /empty/],
    ['./a.md', /dot/],
    ['a/../b.md', /dot/],
    ['.hidden/a.md', /dot/],
    ['a/.b.md', /dot/],
    ['a\\b.md', /character/],
    ['a#b.md', /character/],
    ['a:b.md', /character/],
    ['a/b\u0007.md', /character/],
    ['a/b​.md', /character/],
    ['a/b‮.md', /character/],
    ['a.txt', /end in \.md/],
    ['a/b', /end in \.md/],
    // Review r1 P1-2 of #69: 16 parts at most (17 refused; 16 accepted below).
    [`${Array.from({ length: 17 }, () => 'd').join('/')}.md`, /more than 16 parts/],
    [`${'x'.repeat(253)}.md`, /longer than 255 bytes/],
    [`${Array.from({ length: 8 }, () => 'y'.repeat(130)).join('/')}.md`, /longer than 1024 bytes/],
    ['2026-11-20-memory-0a1b2c3d.md', /staged notes/],
    ['2026-11-20-CHAT-0A1B2C3D.MD', /staged notes/],
    // Review r2 P2-1 of #69: `#` percent-encoded, in any part and through any number of encodings, as `#` itself.
    ['a%23b.md', /encoded # \(%23\)/],
    ['notes/c%2523/x.md', /encoded # \(%23\)/],
    ['notes/x%2523.md', /encoded # \(%23\)/],
  ];
  for (const [p, re] of refused) assert.match(uploadPathProblem(p) ?? 'accepted', re, p);
  for (const p of ['Notes/Été/x.MD', 'my notes/with spaces.md', 'notes/2026-11-20-memory-0a1b2c3d.md', 'x.md', 'notes/100%25 sure.md', 'a%2Fb/x.md', `${Array.from({ length: 16 }, () => 'd').join('/')}.md`, `${'x'.repeat(252)}.md`]) {
    assert.equal(uploadPathProblem(p), null, p);
  }
  assert.equal(wellFormed('ok 😀'), true);
  assert.equal(wellFormed('bad \ud800'), false);
  assert.equal(wellFormed('bad \udc00 low'), false);
});

test('keys and folder spelling: NFD and NFC are one note; case differences collide; prefixes keep their exact spelling', () => {
  const nfd = 'Notes/Café/x.md';
  assert.equal(normalizeUploadPath(nfd), 'Notes/Café/x.md');
  assert.equal(uploadPathKey(nfd), uploadPathKey('notes/café/X.md'));
  assert.equal(uploadPathKey('CLIENT/a.md'), uploadPathKey('client/A.md'));
  assert.notEqual(uploadPathKey('CLIENT/a.md'), uploadPathKey('CLIENT/b.md'));
  assert.deepEqual(folderPrefixes('A/b/c.md'), [['a', 'A'], ['a/b', 'A/b']]);
  assert.deepEqual(folderPrefixes('c.md'), []);
});

test('uploadScope (KTD5): the vault folder rules, never the client', () => {
  const cases: Array<[string, string]> = [
    ['CLIENT/knowledge-vault/x.md', 'client'],
    ['hq/client/2026-11-20-x.md', 'client'],
    ['clients/Client/x.md', 'client'],
    ['Work/products/product/y.md', 'product'],
    ['Work/product/y.md', 'product'],
    ['work/Product/y.md', 'product'],
    ['hq/northbank/2026-11-20-z.md', 'work'],
    ['notes/client-ideas.md', 'work'],
    ['notes/x.md', 'work'],
  ];
  for (const [p, scope] of cases) assert.equal(uploadScope(p), scope, p);
});

test('parseUploadMtime: a real day or an offset date-time, from 1990-01-01 to one day ahead', () => {
  assert.equal(parseUploadMtime('2026-11-20', NOW)!.toISOString(), '2026-11-20T00:00:00.000Z');
  assert.equal(parseUploadMtime('2026-11-20T10:00:00Z', NOW)!.toISOString(), '2026-11-20T10:00:00.000Z');
  assert.equal(parseUploadMtime('1990-01-01', NOW)!.toISOString(), '1990-01-01T00:00:00.000Z');
  assert.ok(parseUploadMtime('2026-12-02T11:00:00Z', NOW), 'within a day ahead');
  for (const bad of ['1989-12-31', '2026-12-03', '2026-02-30', '2026-11-20T10:00:00', '20 Nov 2026', '', 'x']) assert.equal(parseUploadMtime(bad, NOW), null, bad);
  for (const bad of [1700000000, null, {}, true]) assert.equal(parseUploadMtime(bad, NOW), null, String(bad));
});
