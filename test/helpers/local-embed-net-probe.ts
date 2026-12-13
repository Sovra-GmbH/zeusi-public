// Runs in a worker thread started by test/local-embed.test.ts ("no network"): the embedding worker's network block and
// library setup (src/local-embed-worker.ts) with the REAL @huggingface/transformers, pointed at an empty models
// directory, and WITHOUT local_files_only (the worst case). Posts counts and flags only.
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { parentPort, workerData } from 'node:worker_threads';
import { LOCAL_EMBED_REPO } from '../../src/local-embed-model.ts';
import { blockNetwork, configureTransformers, netAttempts } from '../../src/local-embed-worker.ts';

const dir = (workerData as { dir: string }).dir;
blockNetwork();
const refused = { fetch: false, http: false, https: false, net: false };
try { await fetch('http://127.0.0.1:9/'); } catch { refused.fetch = true; }
try { http.request('http://127.0.0.1:9/'); } catch { refused.http = true; }
try { https.get('https://127.0.0.1:9/'); } catch { refused.https = true; }
try { net.connect(9, '127.0.0.1'); } catch { refused.net = true; }
const blockedProbes = netAttempts.n;

const T = await import('@huggingface/transformers');
configureTransformers(T.env as never, T.LogLevel.NONE, dir);
const before = netAttempts.n;
let tokenizerRefused = false;
let modelRefused = false;
try { await T.AutoTokenizer.from_pretrained(LOCAL_EMBED_REPO); } catch { tokenizerRefused = true; }
try { await T.AutoModel.from_pretrained(LOCAL_EMBED_REPO, { dtype: 'q8', device: 'cpu' }); } catch { modelRefused = true; }
const libraryAttempts = netAttempts.n - before;
let envFetchRefused = false;
try { await (T.env.fetch as (u: string) => Promise<unknown>)('http://127.0.0.1:9/'); } catch { envFetchRefused = true; }
parentPort!.postMessage({
  refused, blockedProbes, libraryAttempts, tokenizerRefused, modelRefused, envFetchRefused,
  env: {
    allowRemoteModels: T.env.allowRemoteModels, allowLocalModels: T.env.allowLocalModels, useFSCache: T.env.useFSCache,
    useBrowserCache: T.env.useBrowserCache, logLevelIsNone: T.env.logLevel === T.LogLevel.NONE,
  },
});
