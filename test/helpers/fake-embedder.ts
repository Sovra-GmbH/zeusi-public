// A deterministic stand-in for the local model (docs/plans/2026-12-04-local-semantic-personal.md KTD14). The REAL
// client (src/local-embed.ts createLocalEmbedder: queue, budgets, process cap, latch) runs against a fake worker that
// answers with "concept vectors": each word maps to a concept slot through a small synonym table, so a paraphrase that
// shares no word with its passage still lands close to it, and the hermetic suite tests real ranking.
// No model file, no native module, no thread: the fake worker answers on the next macrotask.
import { createLocalEmbedder, normalizeInPlace, type LocalEmbedBounds, type LocalEmbedder, type SpawnWorker, type WorkerLike } from '../../src/local-embed.ts';
import { LOCAL_EMBED_DIMS, LOCAL_EMBED_QUERY_INSTRUCTION } from '../../src/local-embed-model.ts';

/** Synonym groups: every word of a group lights the same slot. */
export const CONCEPTS: readonly (readonly string[])[] = [
  ['vacation', 'vacations', 'holiday', 'holidays', 'leave', 'time', 'off', 'pto', 'absence'],
  ['approve', 'approved', 'approves', 'approval', 'signs', 'sign', 'signoff', 'authorise', 'authorize', 'okay', 'okays'],
  ['lead', 'manager', 'boss', 'supervisor', 'head'],
  ['price', 'prices', 'pricing', 'cost', 'costs', 'fee', 'fees', 'tariff'],
  ['change', 'changes', 'adjustment', 'adjust', 'update', 'increase', 'raise'],
  ['scheduled', 'planned', 'plan', 'date', 'quarter', 'deadline'],
  ['cache', 'build', 'cleared', 'clear', 'purge', 'pipeline'],
  ['tenant', 'tenants', 'renter', 'renters', 'lessee'],
  ['notice', 'warning', 'inform', 'tell'],
  ['moving', 'move', 'vacate', 'leaving'],
  ['garden', 'tomatoes', 'water', 'plants'],
];
const STOP = new Set(['a', 'an', 'the', 'is', 'are', 'was', 'be', 'by', 'on', 'at', 'of', 'to', 'in', 'for', 'and', 'or', 'who', 'what', 'when', 'how', 'do', 'does', 'have', 'has', 'every', 'least', 'this', 'that', 'it', 'with', 'from', 'after', 'before', 'must']);
const SLOT: ReadonlyMap<string, number> = new Map(CONCEPTS.flatMap((g, i) => g.map((w) => [w, i] as const)));
/** Words outside the table hash into the slots after the concepts, with a smaller weight. */
const HASH_BASE = 64;
const HASH_WEIGHT = 0.3;

function hashSlot(w: string): number {
  let h = 2166136261;
  for (let i = 0; i < w.length; i++) h = Math.imul(h ^ w.charCodeAt(i), 16777619) >>> 0;
  return HASH_BASE + (h % (LOCAL_EMBED_DIMS - HASH_BASE));
}

/** The unit-length concept vector of a text (the query instruction is ignored). A text with no word gets slot 63. */
export function conceptVector(text: string): Float32Array {
  const v = new Float32Array(LOCAL_EMBED_DIMS);
  const body = text.startsWith(LOCAL_EMBED_QUERY_INSTRUCTION) ? text.slice(LOCAL_EMBED_QUERY_INSTRUCTION.length) : text;
  for (const w of body.toLowerCase().split(/[^a-z0-9]+/)) {
    if (!w || STOP.has(w)) continue;
    const c = SLOT.get(w);
    if (c !== undefined) v[c]! += 1;
    else v[hashSlot(w)]! += HASH_WEIGHT;
  }
  if (!normalizeInPlace(v)) v[63] = 1;
  return v;
}

export interface FakeClock {
  t: number;
  now(): number;
}
export function fakeClock(): FakeClock {
  const c: FakeClock = { t: 0, now: () => c.t };
  return c;
}

/** How the fake worker behaves. */
export type FakeWorkerMode =
  | 'ok'
  /** every item answers ok: false (a model error) */
  | 'error'
  /** the worker sends 'failed' with this code at start (a load refusal) */
  | { failed: string }
  /** the worker exits after `after` items */
  | { exitAfter: number }
  /** the worker never answers items */
  | 'hang'
  /** the worker never reports ready (a model load that never finishes) */
  | 'stall';

export interface FakeWorkerOptions {
  mode?: FakeWorkerMode;
  /** Fake time each item takes: advances `clock` and is reported as the item's ms. Default 1. */
  msPerItem?: number;
  clock?: FakeClock;
  /** Return true to answer that item with a model error (ok: false). */
  failItem?: (text: string) => boolean;
}

export interface FakeWorkerHandle {
  spawn: SpawnWorker;
  /** Every item the worker received, in order. */
  seen: Array<{ kind: string; text: string }>;
  /** How many workers were spawned. */
  spawned(): number;
  /** Directories the client asked to spawn with. */
  dirs: string[];
  terminated(): number;
  /** Change the behaviour of later items (a model that starts to fail). */
  setMode(m: FakeWorkerMode): void;
}

export function fakeWorker(o: FakeWorkerOptions = {}): FakeWorkerHandle {
  let mode: FakeWorkerMode = o.mode ?? 'ok';
  const clock = o.clock;
  const ms = o.msPerItem ?? 1;
  const seen: Array<{ kind: string; text: string }> = [];
  const dirs: string[] = [];
  let spawned = 0;
  let terminated = 0;
  const spawn: SpawnWorker = (dir) => {
    spawned++;
    dirs.push(dir);
    const on: { message: Array<(m: unknown) => void>; error: Array<(e: unknown) => void>; exit: Array<(c: number) => void> } = { message: [], error: [], exit: [] };
    let dead = false;
    let items = 0;
    const emit = (m: unknown) => setImmediate(() => { if (!dead) for (const f of on.message) f(m); });
    const exit = (code: number) => setImmediate(() => { if (!dead) { dead = true; for (const f of on.exit) f(code); } });
    setImmediate(() => {
      if (mode === 'stall') return;
      if (typeof mode === 'object' && 'failed' in mode) emit({ type: 'failed', code: mode.failed });
      else emit({ type: 'ready' });
    });
    const w: WorkerLike = {
      postMessage(m: unknown) {
        const { id, kind, text } = m as { id: number; kind: string; text: string };
        seen.push({ kind, text });
        items++;
        if (typeof mode === 'object' && 'exitAfter' in mode && items > mode.exitAfter) {
          exit(1);
          return;
        }
        if (mode === 'hang') return;
        if (clock) clock.t += ms;
        if (mode === 'error' || o.failItem?.(text)) emit({ type: 'result', id, ok: false, code: 'error' });
        else emit({ type: 'result', id, ok: true, v: conceptVector(text), ms });
      },
      on(ev: 'message' | 'error' | 'exit', fn: (x: never) => void) {
        (on[ev] as Array<(x: never) => void>).push(fn);
        return w;
      },
      async terminate() {
        terminated++;
        dead = true;
        return 0;
      },
      ref() {},
      unref() {},
    };
    return w;
  };
  return { spawn, seen, spawned: () => spawned, dirs, terminated: () => terminated, setMode: (m) => { mode = m; } };
}

export interface FakeEmbedder {
  embedder: LocalEmbedder;
  worker: FakeWorkerHandle;
  clock: FakeClock;
  /** The embedder's stderr lines. */
  lines: string[];
}

/** The real client over a fake worker and a fake clock. */
export function fakeEmbedder(o: FakeWorkerOptions & { bounds?: Partial<LocalEmbedBounds> } = {}): FakeEmbedder {
  const clock = o.clock ?? fakeClock();
  const worker = fakeWorker({ ...o, clock });
  const lines: string[] = [];
  const embedder = createLocalEmbedder({ dir: '/fake-models', spawn: worker.spawn, now: clock.now, log: (l) => lines.push(l), ...(o.bounds ? { bounds: o.bounds } : {}) });
  return { embedder, worker, clock, lines };
}

/** An embedder with another id (a model change): its vectors must never be compared with the current one's. */
export function withId(e: LocalEmbedder, id: string): LocalEmbedder {
  return {
    id,
    dims: e.dims,
    state: () => e.state(),
    embedQuery: (q) => e.embedQuery(q),
    embedPassages: (inputs, budgetMs) => e.embedPassages(inputs, budgetMs),
    close: () => e.close(),
  };
}
