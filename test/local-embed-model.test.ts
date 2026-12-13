// The pinned model (src/local-embed-model.ts) and its image fetch (scripts/fetch-model.ts); docs/plans/
// 2026-12-04-local-semantic-personal.md U1. No network: the downloads come from an injected fetch.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  LOCAL_EMBED_DIMS, LOCAL_EMBED_FILES, LOCAL_EMBED_ID, LOCAL_EMBED_REPO, LOCAL_EMBED_REVISION, modelFilePath, modelFileUrl,
  verifyModelFiles, type PinnedFile,
} from '../src/local-embed-model.ts';
import { fetchModel, ModelFetchError } from '../scripts/fetch-model.ts';
import { safeTmpDir } from './helpers/safe-tmp.ts';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');

test('pins: exactly the four files the runtime loads, each with a size and a 64-hex sha256; the revision is a full commit; the id names model, revision, dims, pooling and scheme', () => {
  assert.deepEqual(LOCAL_EMBED_FILES.map((f) => f.path), ['config.json', 'tokenizer.json', 'tokenizer_config.json', 'onnx/model_quantized.onnx']);
  for (const f of LOCAL_EMBED_FILES) {
    assert.match(f.sha256, /^[0-9a-f]{64}$/, f.path);
    assert.ok(Number.isInteger(f.size) && f.size > 0, f.path);
    assert.ok(Object.isFrozen(f));
  }
  assert.ok(Object.isFrozen(LOCAL_EMBED_FILES));
  assert.match(LOCAL_EMBED_REVISION, /^[0-9a-f]{40}$/);
  assert.equal(LOCAL_EMBED_REPO, 'Xenova/bge-small-en-v1.5');
  assert.equal(LOCAL_EMBED_DIMS, 384);
  assert.equal(LOCAL_EMBED_ID, `bge-small-en-v1.5@${LOCAL_EMBED_REVISION.slice(0, 8)}@384@cls@q8s1`);
  assert.equal(modelFileUrl(LOCAL_EMBED_FILES[3]!), `https://huggingface.co/Xenova/bge-small-en-v1.5/resolve/${LOCAL_EMBED_REVISION}/onnx/model_quantized.onnx`);
  assert.equal(modelFilePath('/m', LOCAL_EMBED_FILES[3]!), '/m/Xenova/bge-small-en-v1.5/onnx/model_quantized.onnx');
});

function synthetic(): { files: PinnedFile[]; bytes: Map<string, Buffer> } {
  const bytes = new Map<string, Buffer>([
    ['config.json', Buffer.from('{"model_type":"bert"}')],
    ['onnx/model_quantized.onnx', Buffer.alloc(4096, 7)],
  ]);
  return { files: [...bytes].map(([path, b]) => ({ path, size: b.length, sha256: sha(b) })), bytes };
}

function fakeFetch(bytes: Map<string, Buffer>, calls: string[], tamper?: (path: string, b: Buffer) => Buffer): typeof fetch {
  return (async (input: string | URL | Request) => {
    const url = String(input);
    calls.push(url);
    const path = url.split(`/resolve/${LOCAL_EMBED_REVISION}/`)[1] ?? '';
    const b = bytes.get(path);
    if (!b) return new Response('no', { status: 404 });
    return new Response(tamper ? tamper(path, b) : b, { status: 200 });
  }) as typeof fetch;
}

test('fetchModel: downloads each pinned file at the pinned revision, verifies size + sha256, renames into place; a file already in place is not fetched again', async () => {
  const dir = safeTmpDir('zeusi-fetch-model-');
  try {
    const { files, bytes } = synthetic();
    const calls: string[] = [];
    const lines: string[] = [];
    await fetchModel(dir, { files, fetchImpl: fakeFetch(bytes, calls), log: (l) => lines.push(l) });
    assert.deepEqual(calls, files.map((f) => modelFileUrl(f)));
    for (const f of files) assert.ok(readFileSync(modelFilePath(dir, f)).equals(bytes.get(f.path)!));
    assert.deepEqual(await verifyModelFiles(dir, files), { ok: true });
    await fetchModel(dir, { files, fetchImpl: fakeFetch(bytes, calls), log: (l) => lines.push(l) });
    assert.equal(calls.length, files.length, 'no second download');
    assert.ok(lines.some((l) => /present and verified/.test(l)));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fetchModel: a download with a changed byte (right size) or a wrong size is refused; the part file is deleted and nothing is renamed', async () => {
  for (const tamper of [(_p: string, b: Buffer) => { const c = Buffer.from(b); c[c.length - 1] = c[c.length - 1]! ^ 1; return c; }, (_p: string, b: Buffer) => b.subarray(1)]) {
    const dir = safeTmpDir('zeusi-fetch-model-bad-');
    try {
      const { files, bytes } = synthetic();
      await assert.rejects(
        fetchModel(dir, { files, fetchImpl: fakeFetch(bytes, [], tamper), log: () => {} }),
        (e: unknown) => e instanceof ModelFetchError && /config\.json: size or sha256 differs from the pin; refused/.test(e.message),
      );
      const where = dirname(modelFilePath(dir, files[0]!));
      assert.deepEqual(existsSync(where) ? readdirSync(where) : [], [], 'no part file and no final file');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
  const dir = safeTmpDir('zeusi-fetch-model-404-');
  try {
    const { files } = synthetic();
    await assert.rejects(fetchModel(dir, { files, fetchImpl: fakeFetch(new Map(), []), log: () => {} }), /HTTP 404/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('verifyModelFiles: missing -> missing; wrong size -> size; right size, one changed byte -> checksum (code and file name only)', async () => {
  const dir = safeTmpDir('zeusi-verify-model-');
  try {
    const { files, bytes } = synthetic();
    assert.deepEqual(await verifyModelFiles(dir, files), { ok: false, code: 'missing', file: 'config.json' });
    for (const f of files) {
      mkdirSync(dirname(modelFilePath(dir, f)), { recursive: true });
      writeFileSync(modelFilePath(dir, f), bytes.get(f.path)!);
    }
    assert.deepEqual(await verifyModelFiles(dir, files), { ok: true });
    const onnx = files[1]!;
    const b = Buffer.from(bytes.get(onnx.path)!);
    b[100] = b[100]! ^ 0xff;
    writeFileSync(modelFilePath(dir, onnx), b);
    assert.deepEqual(await verifyModelFiles(dir, files), { ok: false, code: 'checksum', file: onnx.path });
    writeFileSync(modelFilePath(dir, onnx), b.subarray(1));
    assert.deepEqual(await verifyModelFiles(dir, files), { ok: false, code: 'size', file: onnx.path });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('scripts/fetch-model.ts --verify against the real pins: exit 1 with the code for a missing file, a wrong size and a changed byte; no network', () => {
  const dir = safeTmpDir('zeusi-fetch-model-cli-');
  try {
    const run = () => spawnSync(process.execPath, [join(ROOT, 'scripts/fetch-model.ts'), '--verify', dir], { encoding: 'utf8', env: { PATH: process.env['PATH'] ?? '' } });
    let r = run();
    assert.equal(r.status, 1);
    assert.equal(r.stderr.trim(), 'fetch-model: config.json: missing');
    const cfg = LOCAL_EMBED_FILES[0]!;
    mkdirSync(dirname(modelFilePath(dir, cfg)), { recursive: true });
    writeFileSync(modelFilePath(dir, cfg), Buffer.alloc(cfg.size - 1, 0x20));
    r = run();
    assert.equal(r.status, 1);
    assert.equal(r.stderr.trim(), 'fetch-model: config.json: size');
    writeFileSync(modelFilePath(dir, cfg), Buffer.alloc(cfg.size, 0x20));
    r = run();
    assert.equal(r.status, 1);
    assert.equal(r.stderr.trim(), 'fetch-model: config.json: checksum');
    const usage = spawnSync(process.execPath, [join(ROOT, 'scripts/fetch-model.ts')], { encoding: 'utf8', env: { PATH: process.env['PATH'] ?? '' } });
    assert.equal(usage.status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
