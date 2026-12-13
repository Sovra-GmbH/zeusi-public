// Runs in a worker thread started by test/local-embed.test.ts ("worker start"): the shipped start sequence of the
// embedding worker (src/local-embed-worker.ts loadModel, which its main() calls) with a RECORDING fake library, so the
// order and the settings are pinned without the model or the native runtime (review r1 P3-1). Posts flags and
// settings only; the models directory holds one synthetic pinned file.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { parentPort, workerData } from 'node:worker_threads';
import type { PinnedFile } from '../../src/local-embed-model.ts';
import { loadModel, netAttempts, type TransformersLib } from '../../src/local-embed-worker.ts';

const { dir, files, touchNetwork } = workerData as { dir: string; files: PinnedFile[]; touchNetwork: boolean };
const orig = { fetch: globalThis.fetch, http: http.request, https: https.request, net: net.connect, dns: dns.lookup };
/** Every network entry point of this thread was replaced (blockNetwork ran). */
const blocked = () => globalThis.fetch !== orig.fetch && http.request !== orig.http && https.request !== orig.https && net.connect !== orig.net && dns.lookup !== orig.dns;
const NONE = 42;
const env: TransformersLib['env'] = { logLevel: 0, allowRemoteModels: true, allowLocalModels: false, localModelPath: '/default/', useFSCache: true, useBrowserCache: true, fetch: null };
const at = () => ({
  allowRemoteModels: env.allowRemoteModels, allowLocalModels: env.allowLocalModels, localModelPath: env.localModelPath,
  logLevelNone: env.logLevel === NONE, useFSCache: env.useFSCache, useBrowserCache: env.useBrowserCache, networkBlocked: blocked(),
});
const calls: Array<Record<string, unknown>> = [];
const lib: TransformersLib = {
  env,
  LogLevel: { NONE },
  AutoTokenizer: {
    from_pretrained: async (repo, o) => {
      calls.push({ load: 'tokenizer', repo, localFilesOnly: o?.local_files_only === true, ...at() });
      return () => ({});
    },
  },
  AutoModel: {
    from_pretrained: async (repo, o) => {
      if (touchNetwork) await globalThis.fetch('http://127.0.0.1:9/').catch(() => undefined);
      calls.push({ load: 'model', repo, localFilesOnly: o?.local_files_only === true, dtype: o?.dtype, device: o?.device, sessionOptions: o?.session_options, ...at() });
      return async () => ({});
    },
  },
};
let importedBlocked: boolean | null = null;
const r = await loadModel(async () => {
  importedBlocked = blocked();
  return lib;
}, dir, files);
const attempts = netAttempts.n;
let envFetchRefused: boolean | null = null;
if (r.ok) {
  try {
    await (env.fetch as (u: string) => Promise<unknown>)('http://127.0.0.1:9/');
    envFetchRefused = false;
  } catch {
    envFetchRefused = true;
  }
}
parentPort!.postMessage({ ok: r.ok, code: r.ok ? null : r.code, importedBlocked, calls, envFetchRefused, netAttempts: attempts });
