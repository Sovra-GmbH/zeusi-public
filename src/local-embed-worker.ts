// The embedding worker thread (docs/plans/2026-12-04-local-semantic-personal.md KTD2). Started ONLY by
// src/local-embed.ts spawnEmbedWorker; its top level runs only under that workerData marker.
//
// Order at start (loadModel, which main() calls; test/local-embed.test.ts "worker start" drives it), before any model
// byte is read:
//   1. the network is blocked for this thread (blockNetwork): fetch, net / tls connects, http(s) requests and DNS
//      lookups throw, so neither the library nor anything it loads can reach a network endpoint;
//   2. every pinned model file is checked (size + sha256, src/local-embed-model.ts); a missing or changed file is
//      refused with a code and nothing is loaded;
//   3. @huggingface/transformers is imported here, lazily (it loads sharp and onnxruntime-node natively: a failure
//      stays in this thread), configured by configureTransformers (no remote models, no caches, no logging, a fetch
//      that throws), and the tokenizer + the int8 ONNX session are created (one thread, fatal-only native logs).
// A network attempt during the load refuses to serve ('network'). Then one message at a time (answer): { id, kind, text }
// -> { type: 'result', id, ok, v (unit-length Float32Array, transferred), ms } or { ok: false, code: 'error' }. Errors
// cross the thread as codes only: a library message, which can carry token data, is never forwarded. Intermediate
// tensors are zero-filled after each item (best effort).
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import { syncBuiltinESMExports } from 'node:module';
import net from 'node:net';
import tls from 'node:tls';
import { performance } from 'node:perf_hooks';
import { parentPort, workerData } from 'node:worker_threads';
import { LOCAL_EMBED_DIMS, LOCAL_EMBED_FILES, LOCAL_EMBED_MAX_TOKENS, LOCAL_EMBED_REPO, verifyModelFiles, type PinnedFile } from './local-embed-model.ts';
import { LOCAL_EMBED_WORKER_KIND, normalizeInPlace, type WorkerReply } from './local-embed.ts';

/** Blocked network attempts in this thread (tests read it through the export). */
export const netAttempts = { n: 0 };

/** Make every network entry point of THIS thread throw (worker threads have their own module instances). */
export function blockNetwork(): void {
  const refuse = (): never => {
    netAttempts.n++;
    throw new Error('network disabled in the embedding worker');
  };
  globalThis.fetch = (() => {
    netAttempts.n++;
    return Promise.reject(new Error('network disabled in the embedding worker'));
  }) as typeof fetch;
  net.Socket.prototype.connect = refuse as never;
  net.connect = refuse as never;
  net.createConnection = refuse as never;
  tls.connect = refuse as never;
  http.request = refuse as never;
  http.get = refuse as never;
  https.request = refuse as never;
  https.get = refuse as never;
  dns.lookup = refuse as never;
  dns.resolve = refuse as never;
  dns.promises.lookup = refuse as never;
  // Named ESM imports of these builtins (`import { request } from 'node:https'`) see the patched functions too.
  syncBuiltinESMExports();
}

/** The library env this server needs (the no-network test applies it to the real library too). */
export function configureTransformers(env: {
  logLevel: number; allowRemoteModels: boolean; allowLocalModels: boolean; localModelPath: string;
  useFSCache: boolean; useBrowserCache: boolean; fetch: unknown;
}, none: number, dir: string): void {
  env.logLevel = none;
  env.allowRemoteModels = false;
  env.allowLocalModels = true;
  env.localModelPath = dir.endsWith('/') ? dir : `${dir}/`;
  env.useFSCache = false;
  env.useBrowserCache = false;
  env.fetch = () => {
    netAttempts.n++;
    return Promise.reject(new Error('network disabled'));
  };
}

/** onnxruntime session options: one thread each, fatal-only native logs (no data in stderr). */
export const SESSION_OPTIONS = Object.freeze({ intraOpNumThreads: 1, interOpNumThreads: 1, logSeverityLevel: 4 as const, logVerbosityLevel: 0 });

export interface TensorLike { data: ArrayLike<number | bigint>; dims: number[]; dispose?: () => void }
export type Tok = (texts: string[], o: { padding: boolean; truncation: boolean; max_length: number }) => Record<string, TensorLike>;
export type Model = (inputs: Record<string, TensorLike>) => Promise<Record<string, TensorLike>>;

/** Zero a tensor's data and release it (best effort). */
function wipe(t: TensorLike | undefined): void {
  if (!t) return;
  try {
    const d = t.data as unknown as { fill: (v: number | bigint) => unknown };
    d.fill(typeof (t.data as ArrayLike<unknown>)[0] === 'bigint' ? 0n : 0);
  } catch { /* best effort */ }
  try { t.dispose?.(); } catch { /* best effort */ }
}

/** CLS pooling + L2 normalisation of one text (bge). Throws on anything unexpected. */
export async function embedOne(tok: Tok, model: Model, text: string): Promise<Float32Array> {
  const inputs = tok([text], { padding: false, truncation: true, max_length: LOCAL_EMBED_MAX_TOKENS });
  let out: Record<string, TensorLike> | undefined;
  try {
    out = await model(inputs);
    const h = out['last_hidden_state'];
    if (!h || h.dims.length !== 3 || h.dims[2] !== LOCAL_EMBED_DIMS || !(h.data instanceof Float32Array)) throw new Error('unexpected output');
    const v = Float32Array.from(h.data.subarray(0, LOCAL_EMBED_DIMS));
    if (!normalizeInPlace(v)) throw new Error('zero vector');
    return v;
  } finally {
    for (const t of Object.values(inputs)) wipe(t);
    for (const t of Object.values(out ?? {})) wipe(t);
  }
}

/** What loadModel uses of @huggingface/transformers (the real module, or a recording fake in a test). */
export interface TransformersLib {
  env: Parameters<typeof configureTransformers>[0];
  LogLevel: { NONE: number };
  AutoTokenizer: { from_pretrained(repo: string, o: { local_files_only: boolean }): Promise<unknown> };
  AutoModel: {
    from_pretrained(repo: string, o: { local_files_only: boolean; dtype: string; device: string; session_options: Record<string, unknown> }): Promise<unknown>;
  };
}

/**
 * The worker's start, steps 1 to 3 above, in that order (exported so a test drives the shipped sequence with a
 * recording fake library, review r1 P3-1): block this thread's network, check every pinned file, import the library
 * (`importLib` runs only after both), configure it, then load the tokenizer and the int8 session from local files
 * only. A network attempt during all that refuses to serve ('network').
 */
export async function loadModel(
  importLib: () => Promise<TransformersLib>, dir: string, files: readonly PinnedFile[] = LOCAL_EMBED_FILES,
): Promise<{ ok: true; tok: Tok; model: Model } | { ok: false; code: string }> {
  blockNetwork();
  const v = await verifyModelFiles(dir, files);
  if (!v.ok) return { ok: false, code: v.code };
  let tok: Tok;
  let model: Model;
  try {
    const T = await importLib();
    configureTransformers(T.env, T.LogLevel.NONE, dir);
    tok = (await T.AutoTokenizer.from_pretrained(LOCAL_EMBED_REPO, { local_files_only: true })) as Tok;
    model = (await T.AutoModel.from_pretrained(LOCAL_EMBED_REPO, {
      local_files_only: true, dtype: 'q8', device: 'cpu', session_options: { ...SESSION_OPTIONS },
    })) as Model;
  } catch {
    return { ok: false, code: 'load' };
  }
  // Remote models are off, so loading never fetches: an attempt means the setup is wrong. Refuse to serve.
  if (netAttempts.n > 0) return { ok: false, code: 'network' };
  return { ok: true, tok, model };
}

async function main(dir: string): Promise<void> {
  const port = parentPort!;
  const loaded = await loadModel(() => import('@huggingface/transformers') as unknown as Promise<TransformersLib>, dir);
  if (!loaded.ok) {
    port.postMessage({ type: 'failed', code: loaded.code });
    return;
  }
  const { tok, model } = loaded;
  port.on('message', (m: unknown) => {
    void answer(tok, model, m).then(({ reply, transfer }) => port.postMessage(reply, transfer));
  });
  port.postMessage({ type: 'ready' });
}

/** One item -> one reply. A failure is the fixed code 'error': the library's message (it can hold text) is dropped. */
export async function answer(tok: Tok, model: Model, m: unknown): Promise<{ reply: WorkerReply; transfer: ArrayBuffer[] }> {
  const t0 = performance.now();
  const item = (typeof m === 'object' && m !== null ? m : {}) as { id?: unknown; text?: unknown };
  const id = typeof item.id === 'number' ? item.id : -1;
  try {
    const v = await embedOne(tok, model, typeof item.text === 'string' ? item.text : '');
    return { reply: { type: 'result', id, ok: true, v, ms: performance.now() - t0 }, transfer: [v.buffer as ArrayBuffer] };
  } catch {
    return { reply: { type: 'result', id, ok: false, code: 'error' }, transfer: [] };
  }
}

const wd = workerData as { kind?: unknown; dir?: unknown } | null;
if (parentPort && wd && wd.kind === LOCAL_EMBED_WORKER_KIND && typeof wd.dir === 'string') {
  main(wd.dir).catch(() => parentPort!.postMessage({ type: 'failed', code: 'crash' }));
}
