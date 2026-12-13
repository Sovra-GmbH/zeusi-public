// The local embedder (docs/plans/2026-12-04-local-semantic-personal.md KTD2-KTD5, KTD10): meaning search for encrypted
// personal workspaces without any text leaving the server.
//
//   model      the pinned bge-small-en-v1.5 int8 (src/local-embed-model.ts), run by @huggingface/transformers +
//              onnxruntime-node in ONE worker thread of this process (src/local-embed-worker.ts). onnxruntime-node
//              runs inference synchronously on its thread, so the event loop of the server never waits on it.
//   inputs     passages: chunking.embedText(title, heading_path, text), the one definition the Sovra pipeline uses;
//              queries: the bge retrieval instruction + the query. Nothing else is ever embedded.
//   queue      one item in the worker at a time; queries go before passages, so a search waits for at most one
//              passage of a running write.
//   bounds     LOCAL_EMBED_BOUNDS: the caller's time budget per call, a process-wide cap on passage embedding per
//              rolling minute (the shared CPU's burst credit), a per-item timeout. A cut item is a miss, never an error.
//   failure    a missing or changed model file, a failed load, a worker exit or a timeout latches "unavailable" for
//              the process, with ONE stderr line that holds a code only. Callers fall back to word search.
//   switch     ZEUSI_LOCAL_EMBED (localEmbedMode): unset or 'on' -> on, 'off' -> off, anything else -> off + one line.
//
// Vectors leave this module as int8 + one float scale (quantize). The float copies it receives are zero-filled after
// use. Never logs, returns in an error or renders an input, a token, a vector or a value.
import { createHash } from 'node:crypto';
import { Worker } from 'node:worker_threads';
import { embedText } from './chunking.ts';
import {
  LOCAL_EMBED_DEFAULT_DIR, LOCAL_EMBED_DIMS, LOCAL_EMBED_FILES, LOCAL_EMBED_ID, LOCAL_EMBED_QUERY_INSTRUCTION, verifyModelFiles, type PinnedFile,
} from './local-embed-model.ts';

export const LOCAL_EMBED_ENV = 'ZEUSI_LOCAL_EMBED';
export const LOCAL_EMBED_DIR_ENV = 'ZEUSI_LOCAL_EMBED_DIR';
/** workerData marker of the embedding worker (src/local-embed-worker.ts runs only under it). */
export const LOCAL_EMBED_WORKER_KIND = 'zeusi-local-embed';

/**
 * KTD10, the measured bounds. Per sealed transaction and per write call: the embedding time a write may add while it
 * holds its index lock. Per process: passage embedding per rolling minute, all workspaces together. Read-side fill:
 * per search request. A check runs before each passage, so the worst overrun is one passage. A passage waits for the
 * worker (still loading the model, or busy with another item) at most what is left of its call's budget, so a write
 * never holds its lock for the model load. A load that is not ready within loadTimeoutMs latches unavailable.
 */
export interface LocalEmbedBounds {
  txBudgetMs: number;
  callBudgetMs: number;
  backfillMax: number;
  processBusyMsPerMinute: number;
  readFillMax: number;
  readFillMs: number;
  itemTimeoutMs: number;
  loadTimeoutMs: number;
}
export const LOCAL_EMBED_BOUNDS: Readonly<LocalEmbedBounds> = Object.freeze({
  txBudgetMs: 3_000,
  callBudgetMs: 15_000,
  backfillMax: 256,
  processBusyMsPerMinute: 20_000,
  readFillMax: 32,
  readFillMs: 1_000,
  itemTimeoutMs: 15_000,
  /** Worker start + file check + library import + model load (S2: about 1.0-1.5 s here). */
  loadTimeoutMs: 30_000,
});

// ---------------------------------------------------------------------------- the switch

export type LocalEmbedMode = 'on' | 'off';

/** R14. The line names the variable only, never its value. */
export function localEmbedMode(env: NodeJS.ProcessEnv): { mode: LocalEmbedMode; log?: string } {
  const v = env[LOCAL_EMBED_ENV];
  if (v === undefined || v === 'on') return { mode: 'on' };
  if (v === 'off') return { mode: 'off' };
  return { mode: 'off', log: `zeusi-mcp: LOCAL MEANING SEARCH OFF: ${LOCAL_EMBED_ENV} is not on or off; treated as off.` };
}

// ---------------------------------------------------------------------------- inputs and vectors

/** The passage text that is embedded: the one embedText rule (src/chunking.ts), no prefix (bge passages). */
export function passageInput(title: string, headingPath: string | null, text: string): string {
  return embedText(title, headingPath, text);
}

/** The query text that is embedded: the bge retrieval instruction + the query. */
export function queryInput(query: string): string {
  return `${LOCAL_EMBED_QUERY_INSTRUCTION}${query}`;
}

/** 16 bytes of sha256(passage input): stored beside the vector INSIDE the sealed layer, to reuse and carry vectors. */
export function passageDigest(input: string): Buffer {
  return createHash('sha256').update(input, 'utf8').digest().subarray(0, 16);
}

/** A stored vector: int8 values of one unit-length vector and its one float scale (KTD5). */
export interface LocalVector {
  readonly q: Int8Array;
  readonly scale: number;
}

/** KTD5: scale = max|v| / 127, q = round(v / scale) clamped to +-127. A zero or non-finite vector gives scale 0. */
export function quantize(v: Float32Array): LocalVector {
  let m = 0;
  for (let i = 0; i < v.length; i++) {
    const a = Math.abs(v[i]!);
    if (a > m) m = a;
  }
  const q = new Int8Array(v.length);
  if (!(m > 0) || !Number.isFinite(m)) return { q, scale: 0 };
  const scale = m / 127;
  for (let i = 0; i < v.length; i++) q[i] = Math.max(-127, Math.min(127, Math.round(v[i]! / scale)));
  return { q, scale };
}

/** scale * dot(q[off .. off+dims), query): about the cosine, because stored vectors are unit length (KTD5). */
export function scoreQ(q: Int8Array, off: number, scale: number, query: Float32Array): number {
  let s = 0;
  for (let i = 0; i < query.length; i++) s += q[off + i]! * query[i]!;
  return scale * s;
}

/** L2-normalise in place; false when the vector is zero or not finite (the caller drops it). */
export function normalizeInPlace(v: Float32Array): boolean {
  let n = 0;
  for (let i = 0; i < v.length; i++) n += v[i]! * v[i]!;
  n = Math.sqrt(n);
  if (!(n > 0) || !Number.isFinite(n)) return false;
  for (let i = 0; i < v.length; i++) v[i] = v[i]! / n;
  return true;
}

// ---------------------------------------------------------------------------- the embedder

/** Why an item got no vector. Codes only. */
export type EmbedMiss = 'off' | 'unavailable' | 'budget' | 'error';
export type EmbedderState = 'on' | 'off' | 'unavailable';

export interface LocalEmbedder {
  /** The embedder id stored with every vector (KTD4). */
  readonly id: string;
  readonly dims: number;
  state(): EmbedderState;
  /** One unit-length query vector, or a miss. The caller zero-fills it after use. */
  embedQuery(query: string): Promise<Float32Array | EmbedMiss>;
  /**
   * One result per input, in order, within `budgetMs` of wall time from the call (and the process cap). `ms` = the
   * time the call took: the caller charges its budgets with it.
   */
  embedPassages(inputs: readonly string[], budgetMs: number): Promise<{ vectors: Array<LocalVector | EmbedMiss>; ms: number }>;
  close(): Promise<void>;
}

/** The embedder of a server whose switch is off: every call is a miss with 'off'. */
export function disabledEmbedder(): LocalEmbedder {
  return Object.freeze({
    id: LOCAL_EMBED_ID, dims: LOCAL_EMBED_DIMS,
    state: () => 'off' as const,
    embedQuery: async () => 'off' as const,
    embedPassages: async (inputs: readonly string[]) => ({ vectors: inputs.map(() => 'off' as const), ms: 0 }),
    close: async () => {},
  });
}

/** What the worker thread exposes to the client (a node:worker_threads Worker, or a fake in tests). */
export interface WorkerLike {
  postMessage(m: unknown): void;
  on(ev: 'message', fn: (m: unknown) => void): unknown;
  on(ev: 'error', fn: (e: unknown) => void): unknown;
  on(ev: 'exit', fn: (code: number) => void): unknown;
  terminate(): Promise<number>;
  ref(): void;
  unref(): void;
}
export type SpawnWorker = (dir: string) => WorkerLike;

/** The only codes a worker's 'failed' message may carry into the stderr line; anything else reads as 'load'. */
const WORKER_FAILURE_CODES: ReadonlySet<string> = new Set(['missing', 'size', 'checksum', 'load', 'network', 'crash']);

/** Worker -> client messages (src/local-embed-worker.ts). */
export type WorkerReply =
  | { type: 'ready' }
  | { type: 'failed'; code: string }
  | { type: 'result'; id: number; ok: true; v: Float32Array; ms: number }
  | { type: 'result'; id: number; ok: false; code: string };

/** The Worker constructor the spawner uses (node:worker_threads; a recording fake in a test, review r1 P3-1). */
export type WorkerCtor = new (url: URL, o: {
  workerData: { kind: string; dir: string }; stdout: boolean; stderr: boolean; resourceLimits: { maxOldGenerationSizeMb: number };
}) => WorkerLike & { stdout: { resume(): unknown }; stderr: { resume(): unknown } };

/** The real worker: src/local-embed-worker.ts next to this module (.ts under type stripping, .js in dist). */
export function embedWorkerSpawner(W: WorkerCtor = Worker as unknown as WorkerCtor): SpawnWorker {
  return (dir) => {
    const self = import.meta.url;
    const url = new URL(self.endsWith('.ts') ? './local-embed-worker.ts' : './local-embed-worker.js', self);
    // stdout / stderr of the worker are its own streams, drained and dropped: nothing the library prints reaches the
    // server's output (R10). Native onnxruntime logging is held at fatal by the worker's session options.
    const w = new W(url, { workerData: { kind: LOCAL_EMBED_WORKER_KIND, dir }, stdout: true, stderr: true, resourceLimits: { maxOldGenerationSizeMb: 192 } });
    w.stdout.resume();
    w.stderr.resume();
    return w;
  };
}
export const spawnEmbedWorker: SpawnWorker = embedWorkerSpawner();

export interface LocalEmbedderOptions {
  dir: string;
  spawn?: SpawnWorker;
  /** One stderr line (default process.stderr). */
  log?: (line: string) => void;
  now?: () => number;
  bounds?: Partial<LocalEmbedBounds>;
}

interface Job {
  kind: 'query' | 'passage';
  text: string;
  resolve: (r: Float32Array | EmbedMiss) => void;
  /** A passage's wait before dispatch (bounded by its call's budget); cleared at dispatch. */
  wait: ReturnType<typeof setTimeout> | null;
}

/** setTimeout's largest delay (a larger or non-finite one fires at once). */
const MAX_TIMER_MS = 2_147_483_647;

/** The process-wide embedder (one worker, lazily started on the first item). */
export function createLocalEmbedder(o: LocalEmbedderOptions): LocalEmbedder {
  return new WorkerEmbedder(o);
}

class WorkerEmbedder implements LocalEmbedder {
  readonly id = LOCAL_EMBED_ID;
  readonly dims = LOCAL_EMBED_DIMS;
  readonly #dir: string;
  readonly #spawn: SpawnWorker;
  readonly #log: (line: string) => void;
  readonly #now: () => number;
  readonly #b: LocalEmbedBounds;
  #phase: 'idle' | 'starting' | 'ready' | 'unavailable' | 'closed' = 'idle';
  #worker: WorkerLike | null = null;
  readonly #queries: Job[] = [];
  readonly #passages: Job[] = [];
  #inflight: { id: number; job: Job; timer: ReturnType<typeof setTimeout> } | null = null;
  #loadTimer: ReturnType<typeof setTimeout> | null = null;
  #nextId = 1;
  /** [end time, busy ms] of passages in the last minute (the process cap). */
  #busy: Array<[number, number]> = [];

  constructor(o: LocalEmbedderOptions) {
    this.#dir = o.dir;
    this.#spawn = o.spawn ?? spawnEmbedWorker;
    this.#log = o.log ?? ((line) => { process.stderr.write(`${line}\n`); });
    this.#now = o.now ?? Date.now;
    this.#b = { ...LOCAL_EMBED_BOUNDS, ...(o.bounds ?? {}) };
  }

  state(): EmbedderState {
    return this.#phase === 'unavailable' || this.#phase === 'closed' ? 'unavailable' : 'on';
  }

  async embedQuery(query: string): Promise<Float32Array | EmbedMiss> {
    if (this.state() !== 'on') return 'unavailable';
    // No wait bound of its own: queries go first, so a query waits for the load (loadTimeoutMs) or one item (itemTimeoutMs).
    return this.#run('query', queryInput(query), null);
  }

  async embedPassages(inputs: readonly string[], budgetMs: number): Promise<{ vectors: Array<LocalVector | EmbedMiss>; ms: number }> {
    const start = this.#now();
    const out: Array<LocalVector | EmbedMiss> = [];
    for (const input of inputs) {
      if (this.state() !== 'on') {
        out.push('unavailable');
        continue;
      }
      const left = budgetMs - (this.#now() - start);
      if (!(left > 0) || !this.#allow()) {
        out.push('budget');
        continue;
      }
      const r = await this.#run('passage', input, left);
      if (r instanceof Float32Array) {
        out.push(quantize(r));
        r.fill(0);
      } else out.push(r);
    }
    return { vectors: out, ms: this.#now() - start };
  }

  async close(): Promise<void> {
    const w = this.#worker;
    this.#phase = 'closed';
    this.#worker = null;
    this.#fail('unavailable');
    if (w) await w.terminate().catch(() => 0);
  }

  /** The process cap: busy ms of passages that ended within the last minute. */
  #allow(): boolean {
    const now = this.#now();
    this.#busy = this.#busy.filter(([t]) => now - t < 60_000);
    return this.#busy.reduce((a, [, ms]) => a + ms, 0) < this.#b.processBusyMsPerMinute;
  }

  /** Queue one item. `maxWaitMs` (passages): still queued after that long, it leaves the queue as a 'budget' miss. */
  #run(kind: Job['kind'], text: string, maxWaitMs: number | null): Promise<Float32Array | EmbedMiss> {
    return new Promise((resolve) => {
      if (this.state() !== 'on') {
        resolve('unavailable');
        return;
      }
      const queue = kind === 'query' ? this.#queries : this.#passages;
      const job: Job = { kind, text, resolve, wait: null };
      queue.push(job);
      if (this.#phase === 'idle') this.#start();
      this.#pump();
      if (maxWaitMs !== null && queue.includes(job)) {
        job.wait = setTimeout(() => {
          const i = queue.indexOf(job);
          if (i < 0) return;
          queue.splice(i, 1);
          job.wait = null;
          resolve('budget');
        }, Number.isFinite(maxWaitMs) ? Math.min(Math.max(0, maxWaitMs), MAX_TIMER_MS) : MAX_TIMER_MS);
        job.wait.unref();
      }
    });
  }

  #start(): void {
    this.#phase = 'starting';
    let w: WorkerLike;
    try {
      w = this.#spawn(this.#dir);
    } catch {
      this.#latch('spawn');
      return;
    }
    this.#worker = w;
    this.#loadTimer = setTimeout(() => {
      if (this.#phase === 'starting' && this.#worker === w) this.#latch('load-timeout');
    }, this.#b.loadTimeoutMs);
    this.#loadTimer.unref();
    w.on('message', (m) => this.#onMessage(w, m));
    w.on('error', () => this.#latch('crash'));
    w.on('exit', () => {
      if (this.#worker === w) this.#latch('exit');
    });
  }

  #onMessage(w: WorkerLike, m: unknown): void {
    if (this.#worker !== w || typeof m !== 'object' || m === null) return;
    const r = m as WorkerReply;
    if (r.type === 'ready') {
      this.#clearLoadTimer();
      if (this.#phase === 'starting') this.#phase = 'ready';
      this.#pump();
      return;
    }
    if (r.type === 'failed') {
      this.#latch(typeof r.code === 'string' && WORKER_FAILURE_CODES.has(r.code) ? r.code : 'load');
      return;
    }
    if (r.type !== 'result' || !this.#inflight || r.id !== this.#inflight.id) return;
    const { job, timer } = this.#inflight;
    clearTimeout(timer);
    this.#inflight = null;
    if (r.ok && r.v instanceof Float32Array && r.v.length === this.dims && r.v.every(Number.isFinite)) {
      if (job.kind === 'passage') this.#busy.push([this.#now(), Math.max(0, Number(r.ms) || 0)]);
      job.resolve(r.v);
    } else {
      if (r.ok && r.v instanceof Float32Array) r.v.fill(0);
      job.resolve('error');
    }
    this.#pump();
  }

  #pump(): void {
    const w = this.#worker;
    if (this.#phase !== 'ready' || !w || this.#inflight) return;
    const job = this.#queries.shift() ?? this.#passages.shift();
    if (!job) {
      w.unref();
      return;
    }
    w.ref();
    if (job.wait) {
      clearTimeout(job.wait);
      job.wait = null;
    }
    const id = this.#nextId++;
    const timer = setTimeout(() => this.#latch('timeout'), this.#b.itemTimeoutMs);
    this.#inflight = { id, job, timer };
    w.postMessage({ id, kind: job.kind, text: job.text });
  }

  /** Latch unavailable for the process: one line with a code, every pending item a miss, the worker stopped. */
  #latch(code: string): void {
    if (this.#phase === 'unavailable' || this.#phase === 'closed') return;
    this.#phase = 'unavailable';
    this.#log(`zeusi-mcp: local meaning search unavailable (${code}); search uses words only until restart.`);
    const w = this.#worker;
    this.#worker = null;
    this.#fail('unavailable');
    if (w) void w.terminate().catch(() => 0);
  }

  #fail(miss: EmbedMiss): void {
    this.#clearLoadTimer();
    if (this.#inflight) {
      clearTimeout(this.#inflight.timer);
      this.#inflight.job.resolve(miss);
      this.#inflight = null;
    }
    for (const j of [...this.#queries.splice(0), ...this.#passages.splice(0)]) {
      if (j.wait) clearTimeout(j.wait);
      j.resolve(miss);
    }
  }

  #clearLoadTimer(): void {
    if (this.#loadTimer) clearTimeout(this.#loadTimer);
    this.#loadTimer = null;
  }
}

// ---------------------------------------------------------------------------- wiring (src/mcp.ts)

/**
 * The server's one embedder from its environment (R14). Off: a disabled embedder (every call 'off'), so search can
 * say the switch is off. On: the worker embedder over ZEUSI_LOCAL_EMBED_DIR (default /app/models); nothing loads
 * until the first item.
 */
export function localEmbedFromEnv(
  env: NodeJS.ProcessEnv, o: Omit<LocalEmbedderOptions, 'dir'> = {},
): { embedder: LocalEmbedder; status: LocalEmbedMode; dir?: string; log?: string } {
  const m = localEmbedMode(env);
  if (m.mode === 'off') return { embedder: disabledEmbedder(), status: 'off', ...(m.log ? { log: m.log } : {}) };
  const dir = env[LOCAL_EMBED_DIR_ENV]?.trim() || LOCAL_EMBED_DEFAULT_DIR;
  return { embedder: createLocalEmbedder({ ...o, dir }), status: 'on', dir };
}

/**
 * The startup line's token (R14): `off`, `on`, or `unavailable (<code>)` when the pinned model files do not verify
 * (missing, size, checksum). Only the code: never a path or a value. The worker checks the files again before it loads
 * the model, so this is a report, not the gate.
 */
export async function localEmbedStartupStatus(local: { status: LocalEmbedMode; dir?: string }, files: readonly PinnedFile[] = LOCAL_EMBED_FILES): Promise<string> {
  if (local.status === 'off' || local.dir === undefined) return 'off';
  const v = await verifyModelFiles(local.dir, files).catch(() => ({ ok: false as const, code: 'missing' as const }));
  return v.ok ? 'on' : `unavailable (${v.code})`;
}
