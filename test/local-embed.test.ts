// The local embedder (src/local-embed.ts, src/local-embed-worker.ts; docs/plans/2026-12-04-local-semantic-personal.md
// U2): the switch, quantisation, the client queue / budgets / latch over a fake worker, the worker's item handling, the
// real worker's refusal of changed model files, the no-network setup with the REAL library (no model needed), and the
// shipped start sequence and spawn options with recording fakes (review r1 P3-1).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { PassThrough } from 'node:stream';
import { Worker } from 'node:worker_threads';
import {
  createLocalEmbedder, disabledEmbedder, embedWorkerSpawner, localEmbedFromEnv, localEmbedMode, LOCAL_EMBED_BOUNDS, LOCAL_EMBED_DIR_ENV,
  LOCAL_EMBED_ENV, LOCAL_EMBED_WORKER_KIND, normalizeInPlace, passageDigest, passageInput, quantize, queryInput, scoreQ, spawnEmbedWorker,
  type WorkerCtor,
} from '../src/local-embed.ts';
import {
  LOCAL_EMBED_DEFAULT_DIR, LOCAL_EMBED_DIMS, LOCAL_EMBED_FILES, LOCAL_EMBED_ID, LOCAL_EMBED_QUERY_INSTRUCTION, LOCAL_EMBED_REPO, modelFilePath, type PinnedFile,
} from '../src/local-embed-model.ts';
import { answer, embedOne, SESSION_OPTIONS, type Model, type TensorLike, type Tok } from '../src/local-embed-worker.ts';
import { embedText } from '../src/chunking.ts';
import { conceptVector, fakeClock, fakeEmbedder, fakeWorker } from './helpers/fake-embedder.ts';
import { safeTmpDir } from './helpers/safe-tmp.ts';

function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
function randomUnit(r: () => number): Float32Array {
  const v = new Float32Array(LOCAL_EMBED_DIMS);
  for (let i = 0; i < v.length; i++) v[i] = r() * 2 - 1;
  normalizeInPlace(v);
  return v;
}
const dot = (a: Float32Array, b: Float32Array) => a.reduce((s, x, i) => s + x * b[i]!, 0);

test('switch (R14): unset or on -> on; off -> off silently; any other value -> off with ONE line naming the variable, never the value', () => {
  assert.deepEqual(localEmbedMode({}), { mode: 'on' });
  assert.deepEqual(localEmbedMode({ [LOCAL_EMBED_ENV]: 'on' }), { mode: 'on' });
  assert.deepEqual(localEmbedMode({ [LOCAL_EMBED_ENV]: 'off' }), { mode: 'off' });
  for (const v of ['true', '', ' on', 'ON', '1', 'canary-value-7']) {
    const m = localEmbedMode({ [LOCAL_EMBED_ENV]: v });
    assert.equal(m.mode, 'off', JSON.stringify(v));
    assert.ok(m.log?.includes(LOCAL_EMBED_ENV), 'the line names the variable');
    assert.match(m.log!, /OFF/);
    if (v.trim() !== '' && v !== 'ON' && v !== ' on') assert.ok(!m.log!.includes(v), 'the line never holds the value');
  }
  assert.equal(LOCAL_EMBED_ENV, 'ZEUSI_LOCAL_EMBED');
});

test('localEmbedFromEnv: off -> the disabled embedder (every call a miss "off", no worker); on -> one worker on ZEUSI_LOCAL_EMBED_DIR (default /app/models), spawned at the first item only', async () => {
  const off = localEmbedFromEnv({ [LOCAL_EMBED_ENV]: 'off' });
  assert.equal(off.status, 'off');
  assert.equal(off.log, undefined);
  assert.equal(off.embedder.state(), 'off');
  assert.equal(await off.embedder.embedQuery('q'), 'off');
  assert.deepEqual(await off.embedder.embedPassages(['a', 'b'], 1000), { vectors: ['off', 'off'], ms: 0 });
  const bad = localEmbedFromEnv({ [LOCAL_EMBED_ENV]: 'yes' });
  assert.equal(bad.status, 'off');
  assert.match(bad.log!, /ZEUSI_LOCAL_EMBED is not on or off/);

  const w = fakeWorker();
  const on = localEmbedFromEnv({ [LOCAL_EMBED_DIR_ENV]: '/models-here' }, { spawn: w.spawn, log: () => {} });
  assert.equal(on.status, 'on');
  assert.equal(on.embedder.id, LOCAL_EMBED_ID);
  assert.equal(w.spawned(), 0, 'nothing loads until the first item');
  assert.ok((await on.embedder.embedQuery('q')) instanceof Float32Array);
  assert.deepEqual(w.dirs, ['/models-here']);
  await on.embedder.close();
  const w2 = fakeWorker();
  const def = localEmbedFromEnv({}, { spawn: w2.spawn, log: () => {} });
  await def.embedder.embedQuery('q');
  assert.deepEqual(w2.dirs, [LOCAL_EMBED_DEFAULT_DIR]);
  await def.embedder.close();
  assert.equal(disabledEmbedder().id, LOCAL_EMBED_ID);
});

test('inputs: passages are embedText (the one rule of the Sovra pipeline), queries get the bge instruction; the digest is 16 bytes of sha256(input)', () => {
  assert.equal(passageInput('T', 'A > B', 'body'), embedText('T', 'A > B', 'body'));
  assert.equal(queryInput('who approves leave'), `${LOCAL_EMBED_QUERY_INSTRUCTION}who approves leave`);
  const d = passageDigest('x');
  assert.equal(d.length, 16);
  assert.ok(!d.equals(passageDigest('y')));
  assert.ok(d.equals(passageDigest('x')));
});

test('quantize (KTD5): int8 + one scale; score within 0.01 of the exact cosine on random unit vectors; zero / NaN vectors give scale 0 and score 0', () => {
  const r = rng(7);
  let worst = 0;
  for (let i = 0; i < 300; i++) {
    const a = randomUnit(r);
    const b = randomUnit(r);
    const qa = quantize(a);
    assert.ok(qa.q.every((x) => x >= -127 && x <= 127));
    assert.ok(qa.q.some((x) => Math.abs(x) === 127), 'the largest component maps to +-127');
    worst = Math.max(worst, Math.abs(scoreQ(qa.q, 0, qa.scale, b) - dot(a, b)));
  }
  assert.ok(worst < 0.01, `worst gap ${worst}`);
  // A packed array: the offset selects the vector.
  const a = randomUnit(r);
  const qa = quantize(a);
  const packed = new Int8Array(LOCAL_EMBED_DIMS * 2);
  packed.set(qa.q, LOCAL_EMBED_DIMS);
  assert.equal(scoreQ(packed, LOCAL_EMBED_DIMS, qa.scale, a), scoreQ(qa.q, 0, qa.scale, a));
  const z = quantize(new Float32Array(LOCAL_EMBED_DIMS));
  assert.equal(z.scale, 0);
  assert.equal(scoreQ(z.q, 0, z.scale, a), 0);
  const n = new Float32Array(LOCAL_EMBED_DIMS);
  n[3] = Number.NaN;
  assert.equal(quantize(n).scale, 0);
  assert.equal(normalizeInPlace(new Float32Array(4)), false);
});

test('the fake model (test helper) ranks a no-shared-word paraphrase above an unrelated passage', () => {
  const q = conceptVector(queryInput('who signs off on time off'));
  const pos = conceptVector(passageInput('Team handbook', 'Leave', 'Vacation requests are approved by the team lead.'));
  const neg = conceptVector(passageInput('Operations', null, 'The build cache is cleared every Sunday night.'));
  assert.ok(dot(q, pos) > dot(q, neg) + 0.3);
});

test('queue: a query enqueued while passages run goes before the remaining passages', async () => {
  const f = fakeEmbedder();
  const p = f.embedder.embedPassages(['p1', 'p2', 'p3'], 60_000);
  await new Promise((r) => setImmediate(r));
  await new Promise((r) => setImmediate(r));
  const q = f.embedder.embedQuery('q1');
  const [pr, qr] = await Promise.all([p, q]);
  assert.ok(qr instanceof Float32Array);
  assert.equal(pr.vectors.length, 3);
  assert.ok(pr.vectors.every((v) => typeof v !== 'string'));
  const order = f.worker.seen.map((s) => (s.kind === 'query' ? 'q' : s.text));
  assert.ok(order.indexOf('q') < order.indexOf('p3') && order.indexOf('q') <= 2, order.join(','));
  assert.equal(order.indexOf('q') < order.indexOf('p2'), true, `the query runs before the next passage: ${order.join(',')}`);
  await f.embedder.close();
});

test('a model error is a miss ("error") for that item only: no latch, no line, the next item embeds', async () => {
  const f = fakeEmbedder({ failItem: (t) => t === 'bad' });
  const r = await f.embedder.embedPassages(['ok1', 'bad', 'ok2'], 60_000);
  assert.equal(r.vectors[1], 'error');
  assert.ok(typeof r.vectors[0] !== 'string' && typeof r.vectors[2] !== 'string');
  assert.equal(f.embedder.state(), 'on');
  assert.deepEqual(f.lines, []);
  await f.embedder.close();
});

test('a load refusal latches unavailable with ONE line that holds a known code only; an unknown code reads as "load"', async () => {
  for (const [sent, shown] of [['checksum', 'checksum'], ['missing', 'missing'], ['canary text of a note', 'load'], ['zz', 'load']] as const) {
    const f = fakeEmbedder({ mode: { failed: sent } });
    assert.equal(await f.embedder.embedQuery('q'), 'unavailable');
    assert.equal(f.embedder.state(), 'unavailable');
    assert.equal(f.lines.length, 1);
    assert.equal(f.lines[0], `zeusi-mcp: local meaning search unavailable (${shown}); search uses words only until restart.`);
    assert.deepEqual((await f.embedder.embedPassages(['a'], 1000)).vectors, ['unavailable']);
    assert.equal(f.lines.length, 1, 'one line per process, not per call');
    assert.equal(f.worker.spawned(), 1, 'never respawned');
  }
});

test('a worker exit latches unavailable: pending items become misses, one line, no respawn', async () => {
  const f = fakeEmbedder({ mode: { exitAfter: 1 } });
  const r = await f.embedder.embedPassages(['a', 'b', 'c'], 60_000);
  assert.ok(typeof r.vectors[0] !== 'string');
  assert.deepEqual(r.vectors.slice(1), ['unavailable', 'unavailable']);
  assert.equal(f.lines.length, 1);
  assert.match(f.lines[0]!, /\(exit\)/);
  assert.equal(await f.embedder.embedQuery('q'), 'unavailable');
  assert.equal(f.worker.spawned(), 1);
  assert.ok(f.worker.terminated() >= 1);
});

test('an item timeout latches unavailable (a hung model never blocks a request for longer than the item timeout)', async () => {
  const f = fakeEmbedder({ mode: 'hang', bounds: { itemTimeoutMs: 30 } });
  const t0 = Date.now();
  assert.equal(await f.embedder.embedQuery('q'), 'unavailable');
  assert.ok(Date.now() - t0 < 2000);
  assert.match(f.lines[0]!, /\(timeout\)/);
  assert.equal(LOCAL_EMBED_BOUNDS.itemTimeoutMs, 15_000);
});

test('a model load that never finishes (KTD10): a passage waits at most what is left of its call\'s budget ("budget"), a query until the load timeout; then ONE line (load-timeout) and every later item is a miss', { timeout: 20_000 }, async () => {
  const worker = fakeWorker({ mode: 'stall' });
  const lines: string[] = [];
  const e = createLocalEmbedder({ dir: '/fake-models', spawn: worker.spawn, log: (l) => lines.push(l), bounds: { loadTimeoutMs: 400 } });
  try {
    const t0 = performance.now();
    const r = await e.embedPassages(['a', 'b', 'c'], 80);
    const took = performance.now() - t0;
    assert.deepEqual(r.vectors, ['budget', 'budget', 'budget'], 'the write goes on without the model; its passages are misses');
    assert.ok(took >= 70 && took < 300, `the call waited about its budget (${Math.round(took)} ms), not for the load`);
    assert.equal(e.state(), 'on', 'still loading: not latched');
    assert.deepEqual(lines, []);
    assert.deepEqual(worker.seen, [], 'nothing was dispatched');
    const q = await e.embedQuery('q');
    assert.equal(q, 'unavailable', 'the query waited for the load and ended with the latch');
    assert.ok(performance.now() - t0 < 2000);
    assert.equal(e.state(), 'unavailable');
    assert.deepEqual(lines, ['zeusi-mcp: local meaning search unavailable (load-timeout); search uses words only until restart.']);
    assert.equal(worker.terminated(), 1);
    assert.deepEqual((await e.embedPassages(['d'], 80)).vectors, ['unavailable']);
    assert.equal(LOCAL_EMBED_BOUNDS.loadTimeoutMs, 30_000);
  } finally {
    await e.close();
  }
});

test('budgets (KTD10): the per-call budget stops dispatch (the rest are "budget" misses); the process cap spans calls; queries are exempt', async () => {
  const f = fakeEmbedder({ msPerItem: 400 });
  const r = await f.embedder.embedPassages(['a', 'b', 'c', 'd', 'e'], 1000);
  assert.deepEqual(r.vectors.map((v) => (typeof v === 'string' ? v : 'vec')), ['vec', 'vec', 'vec', 'budget', 'budget']);
  assert.equal(r.ms, 1200, 'the elapsed time of the call, charged by the caller');
  await f.embedder.close();

  const clock = fakeClock();
  const g = fakeEmbedder({ msPerItem: 400, clock, bounds: { processBusyMsPerMinute: 1000 } });
  const a = await g.embedder.embedPassages(['a', 'b', 'c', 'd'], 60_000);
  assert.deepEqual(a.vectors.map((v) => (typeof v === 'string' ? v : 'vec')), ['vec', 'vec', 'vec', 'budget']);
  const b = await g.embedder.embedPassages(['x', 'y'], 60_000);
  assert.deepEqual(b.vectors, ['budget', 'budget'], 'another call (another write) is capped too');
  assert.ok((await g.embedder.embedQuery('q')) instanceof Float32Array, 'queries are exempt from the cap');
  clock.t += 61_000;
  const c = await g.embedder.embedPassages(['z'], 60_000);
  assert.ok(typeof c.vectors[0] !== 'string', 'the window rolls');
  await g.embedder.close();
  assert.deepEqual(
    { ...LOCAL_EMBED_BOUNDS },
    { txBudgetMs: 3000, callBudgetMs: 15000, backfillMax: 256, processBusyMsPerMinute: 20000, readFillMax: 32, readFillMs: 1000, itemTimeoutMs: 15000, loadTimeoutMs: 30000 },
  );
});

test('a vector the worker returns is zero-filled after quantisation (no float copy stays behind)', async () => {
  const held: Float32Array[] = [];
  const w = fakeWorker();
  const spawn = (dir: string) => {
    const real = w.spawn(dir);
    return {
      ...real,
      on(ev: 'message' | 'error' | 'exit', fn: (x: never) => void) {
        if (ev !== 'message') return real.on(ev as 'exit', fn as never);
        return real.on('message', (m: unknown) => {
          const r = m as { v?: Float32Array };
          if (r.v instanceof Float32Array) held.push(r.v);
          (fn as (m: unknown) => void)(m);
        });
      },
    };
  };
  const e = createLocalEmbedder({ dir: '/x', spawn, log: () => {} });
  const r = await e.embedPassages(['vacation approved'], 60_000);
  assert.ok(typeof r.vectors[0] !== 'string');
  assert.equal(held.length, 1);
  assert.ok(held[0]!.every((x) => x === 0));
  await e.close();
});

// ---- the worker side (src/local-embed-worker.ts), without the model

function tensor(data: Float32Array | BigInt64Array, dims: number[]): TensorLike {
  return { data: data as unknown as ArrayLike<number>, dims };
}

test('worker answer(): a model error whose message holds the input text crosses as the fixed code "error", never the text', async () => {
  const canary = 'canary passage text 4c1d';
  const tok: Tok = () => ({ input_ids: tensor(new BigInt64Array([101n, 7n, 102n]), [1, 3]) });
  const model: Model = async () => { throw new Error(`Inputs given to model: ${canary}`); };
  const { reply, transfer } = await answer(tok, model, { id: 5, kind: 'passage', text: canary });
  assert.deepEqual(reply, { type: 'result', id: 5, ok: false, code: 'error' });
  assert.deepEqual(transfer, []);
  assert.ok(!JSON.stringify(reply).includes('canary'));
});

test('worker embedOne(): CLS row of last_hidden_state, L2-normalised; the input and output tensors are zero-filled after', async () => {
  const ids = new BigInt64Array([101n, 2000n, 102n]);
  const hidden = new Float32Array(3 * LOCAL_EMBED_DIMS);
  hidden[0] = 3;
  hidden[1] = 4;
  hidden[LOCAL_EMBED_DIMS] = 9;
  let disposed = 0;
  const tok: Tok = (texts, o) => {
    assert.deepEqual(o, { padding: false, truncation: true, max_length: 512 });
    assert.deepEqual(texts, ['x']);
    return { input_ids: { ...tensor(ids, [1, 3]), dispose: () => { disposed++; } } };
  };
  const model: Model = async () => ({ last_hidden_state: { ...tensor(hidden, [1, 3, LOCAL_EMBED_DIMS]), dispose: () => { disposed++; } } });
  const v = await embedOne(tok, model, 'x');
  assert.equal(v.length, LOCAL_EMBED_DIMS);
  assert.ok(Math.abs(v[0]! - 0.6) < 1e-6 && Math.abs(v[1]! - 0.8) < 1e-6);
  assert.ok(ids.every((x) => x === 0n), 'token ids zero-filled');
  assert.ok(hidden.every((x) => x === 0), 'hidden states zero-filled');
  assert.equal(disposed, 2);
  const bad: Model = async () => ({ last_hidden_state: tensor(new Float32Array(3 * 10), [1, 3, 10]) });
  await assert.rejects(embedOne(tok, bad, 'x'));
  assert.deepEqual({ ...SESSION_OPTIONS }, { intraOpNumThreads: 1, interOpNumThreads: 1, logSeverityLevel: 4, logVerbosityLevel: 0 });
});

test('the REAL worker refuses a models dir with a missing or changed file before it loads anything: one line, a code only, no path', async () => {
  const dir = safeTmpDir('zeusi-local-embed-pins-');
  try {
    const lines: string[] = [];
    const e1 = createLocalEmbedder({ dir, spawn: spawnEmbedWorker, log: (l) => lines.push(l) });
    assert.equal(await e1.embedQuery('q'), 'unavailable');
    assert.deepEqual(lines, ['zeusi-mcp: local meaning search unavailable (missing); search uses words only until restart.']);
    await e1.close();
    // Every file present; config.json has the pinned size but one changed byte.
    for (const f of LOCAL_EMBED_FILES) {
      const p = modelFilePath(dir, f);
      mkdirSync(dirname(p), { recursive: true });
      writeFileSync(p, Buffer.alloc(f.path === 'config.json' ? f.size : 1, 0x41));
    }
    lines.length = 0;
    const e2 = createLocalEmbedder({ dir, spawn: spawnEmbedWorker, log: (l) => lines.push(l) });
    assert.equal(await e2.embedQuery('q'), 'unavailable');
    assert.deepEqual(lines, ['zeusi-mcp: local meaning search unavailable (checksum); search uses words only until restart.']);
    assert.ok(!lines[0]!.includes(dir));
    await e2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('no network (R7): the REAL library under the worker setup never attempts the network, even with the model missing and no local_files_only; the block refuses fetch, http, https and net', async () => {
  const dir = safeTmpDir('zeusi-local-embed-empty-');
  try {
    const w = new Worker(new URL('./helpers/local-embed-net-probe.ts', import.meta.url), { workerData: { dir }, stdout: true, stderr: true });
    let out = '';
    w.stdout.on('data', (d: Buffer) => { out += d.toString(); });
    w.stderr.on('data', (d: Buffer) => { out += d.toString(); });
    const r = await new Promise<Record<string, unknown>>((resolve, reject) => {
      w.once('message', resolve);
      w.once('error', reject);
    });
    await w.terminate();
    assert.deepEqual(r['refused'], { fetch: true, http: true, https: true, net: true });
    assert.equal(r['blockedProbes'], 4, 'each blocked probe counted');
    assert.equal(r['libraryAttempts'], 0, 'the library never tried the network (remote models off)');
    assert.equal(r['tokenizerRefused'], true);
    assert.equal(r['modelRefused'], true);
    assert.equal(r['envFetchRefused'], true, "the library's own fetch hook throws");
    assert.deepEqual(r['env'], { allowRemoteModels: false, allowLocalModels: true, useFSCache: false, useBrowserCache: false, logLevelIsNone: true });
    assert.equal(out, '', 'the library printed nothing (logLevel NONE)');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** Run the shipped start sequence (loadModel) in a worker thread with a recording fake library (the block patches the thread). */
async function loadProbe(data: { dir: string; files: PinnedFile[]; touchNetwork?: boolean }): Promise<Record<string, unknown>> {
  const w = new Worker(new URL('./helpers/local-embed-load-probe.ts', import.meta.url), { workerData: { touchNetwork: false, ...data }, stdout: true, stderr: true });
  w.stdout.resume();
  w.stderr.resume();
  try {
    return await new Promise<Record<string, unknown>>((resolve, reject) => {
      w.once('message', resolve);
      w.once('error', reject);
    });
  } finally {
    await w.terminate();
  }
}

test('worker start (review r1 P3-1): loadModel, which the worker\'s main() calls, blocks the network before the library import, checks the pins before the import, configures the library (no remote models, no caches, the models dir, logLevel NONE, a refusing fetch) and loads the tokenizer and the int8 model with local_files_only; a missing file stops before the import; a network attempt during the load refuses to serve', async () => {
  const dir = safeTmpDir('zeusi-local-embed-load-');
  try {
    const b = Buffer.from('{"model_type":"bert"}');
    const files: PinnedFile[] = [{ path: 'config.json', size: b.length, sha256: createHash('sha256').update(b).digest('hex') }];
    mkdirSync(dirname(modelFilePath(dir, files[0]!)), { recursive: true });
    writeFileSync(modelFilePath(dir, files[0]!), b);
    const ok = await loadProbe({ dir, files });
    assert.equal(ok['ok'], true, String(ok['code']));
    assert.equal(ok['importedBlocked'], true, 'the network was blocked before the library import');
    const at = { allowRemoteModels: false, allowLocalModels: true, localModelPath: `${dir}/`, logLevelNone: true, useFSCache: false, useBrowserCache: false, networkBlocked: true };
    assert.deepEqual(ok['calls'], [
      { load: 'tokenizer', repo: LOCAL_EMBED_REPO, localFilesOnly: true, ...at },
      { load: 'model', repo: LOCAL_EMBED_REPO, localFilesOnly: true, dtype: 'q8', device: 'cpu', sessionOptions: { ...SESSION_OPTIONS }, ...at },
    ]);
    assert.equal(ok['envFetchRefused'], true, "the library's own fetch hook throws");
    assert.equal(ok['netAttempts'], 0);
    const missing = await loadProbe({ dir, files: [{ ...files[0]!, path: 'tokenizer.json' }] });
    assert.deepEqual({ ok: missing['ok'], code: missing['code'], importedBlocked: missing['importedBlocked'], calls: missing['calls'] }, { ok: false, code: 'missing', importedBlocked: null, calls: [] }, 'nothing is imported before the pins pass');
    const touched = await loadProbe({ dir, files, touchNetwork: true });
    assert.deepEqual({ ok: touched['ok'], code: touched['code'] }, { ok: false, code: 'network' });
    const src = readFileSync(new URL('../src/local-embed-worker.ts', import.meta.url), 'utf8');
    assert.match(src, /async function main\(dir: string\): Promise<void> \{\n  const port = parentPort!;\n  const loaded = await loadModel\(\(\) => import\('@huggingface\/transformers'\)/, 'main() starts through loadModel with the real library');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('spawnEmbedWorker (review r1 P3-1): the worker thread gets its own stdout and stderr, both drained and dropped (nothing the library prints reaches the server log), the models dir under its marker and a heap cap', () => {
  const made: Array<{ url: string; o: unknown; streams: PassThrough[] }> = [];
  class RecordingWorker {
    readonly stdout = new PassThrough();
    readonly stderr = new PassThrough();
    constructor(url: URL, o: unknown) {
      made.push({ url: url.href, o, streams: [this.stdout, this.stderr] });
    }
    postMessage(): void {}
    on(): this { return this; }
    async terminate(): Promise<number> { return 0; }
    ref(): void {}
    unref(): void {}
  }
  embedWorkerSpawner(RecordingWorker as unknown as WorkerCtor)('/models');
  assert.equal(made.length, 1);
  assert.match(made[0]!.url, /\/local-embed-worker\.(ts|js)$/);
  assert.deepEqual(made[0]!.o, { workerData: { kind: LOCAL_EMBED_WORKER_KIND, dir: '/models' }, stdout: true, stderr: true, resourceLimits: { maxOldGenerationSizeMb: 192 } });
  assert.ok(made[0]!.streams.every((x) => x.readableFlowing === true), 'both streams are drained');
  assert.equal(typeof spawnEmbedWorker, 'function');
});
