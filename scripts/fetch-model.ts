// The pinned local embedding model for the image (Dockerfile build stage; docs/plans/2026-12-04-local-semantic-personal.md
// KTD1, KTD13). The pins (revision, every file's size and sha256) live in src/local-embed-model.ts only.
//
//   node scripts/fetch-model.ts <dir>            download every pinned file at the pinned revision into <dir>/<repo>/,
//                                                check its size and sha256, then check the whole set again
//   node scripts/fetch-model.ts --verify <dir>   check only (no network)
//   node scripts/fetch-model.ts --smoke <dir>    check, then embed one fixed sample through the real worker
//                                                (src/local-embed-smoke.ts; no network)
//
// A download goes to <file>.part and is renamed only after its size and sha256 match; a mismatch deletes the part and
// exits 1. A file already in place that matches is not downloaded again. The server never runs this: at runtime the
// worker reads <dir> with remote models off and the network blocked (src/local-embed-worker.ts).
import { createWriteStream, realpathSync } from 'node:fs';
import { mkdir, rename, rm, stat } from 'node:fs/promises';
import { dirname } from 'node:path';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import type { ReadableStream as WebReadableStream } from 'node:stream/web';
import { pathToFileURL } from 'node:url';
import {
  LOCAL_EMBED_FILES, modelFilePath, modelFileUrl, sha256File, verifyModelFiles, type PinnedFile,
} from '../src/local-embed-model.ts';

export class ModelFetchError extends Error {}

/** One file's state on disk: matching the pin, absent, or present and different. */
async function fileState(path: string, f: PinnedFile): Promise<'ok' | 'absent' | 'differs'> {
  let size: number;
  try {
    size = (await stat(path)).size;
  } catch {
    return 'absent';
  }
  if (size !== f.size) return 'differs';
  return (await sha256File(path)) === f.sha256 ? 'ok' : 'differs';
}

/** Download the pinned files into `dir` (KTD13). `fetchImpl` and `files` are injectable for the tests. */
export async function fetchModel(
  dir: string,
  o: { fetchImpl?: typeof fetch; files?: readonly PinnedFile[]; log?: (line: string) => void } = {},
): Promise<void> {
  const files = o.files ?? LOCAL_EMBED_FILES;
  const doFetch = o.fetchImpl ?? fetch;
  const log = o.log ?? ((line: string) => { process.stdout.write(`${line}\n`); });
  for (const f of files) {
    const dest = modelFilePath(dir, f);
    if ((await fileState(dest, f)) === 'ok') {
      log(`fetch-model: ${f.path} present and verified`);
      continue;
    }
    await mkdir(dirname(dest), { recursive: true });
    const part = `${dest}.part`;
    await rm(part, { force: true });
    const res = await doFetch(modelFileUrl(f), { redirect: 'follow' });
    if (!res.ok || !res.body) throw new ModelFetchError(`fetch-model: ${f.path}: HTTP ${res.status}`);
    await pipeline(Readable.fromWeb(res.body as WebReadableStream<Uint8Array>), createWriteStream(part, { mode: 0o644 }));
    const state = await fileState(part, f);
    if (state !== 'ok') {
      await rm(part, { force: true });
      throw new ModelFetchError(`fetch-model: ${f.path}: size or sha256 differs from the pin; refused`);
    }
    await rename(part, dest);
    log(`fetch-model: ${f.path} downloaded and verified (${f.size} bytes)`);
  }
  const all = await verifyModelFiles(dir, files);
  if (!all.ok) throw new ModelFetchError(`fetch-model: ${all.file}: ${all.code}`);
}

async function main(argv: string[]): Promise<number> {
  const mode = argv[0] === '--verify' ? 'verify' : argv[0] === '--smoke' ? 'smoke' : 'fetch';
  const dir = mode === 'fetch' ? argv[0] : argv[1];
  if (!dir || dir.startsWith('-')) {
    process.stderr.write('usage: node scripts/fetch-model.ts [--verify|--smoke] <models dir>\n');
    return 2;
  }
  if (mode === 'fetch') await fetchModel(dir);
  const v = await verifyModelFiles(dir);
  if (!v.ok) {
    process.stderr.write(`fetch-model: ${v.file}: ${v.code}\n`);
    return 1;
  }
  process.stdout.write(`fetch-model: ${LOCAL_EMBED_FILES.length} files verified\n`);
  if (mode === 'smoke') {
    const { localEmbedSmoke } = await import('../src/local-embed-smoke.ts');
    const r = await localEmbedSmoke(dir);
    if (!r.ok) {
      process.stderr.write(`fetch-model: smoke FAILED (${r.code})\n`);
      return 1;
    }
    process.stdout.write(`fetch-model: smoke ok (${r.ms} ms)\n`);
  }
  return 0;
}

const isMain = (() => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (e: unknown) => {
      process.stderr.write(`${e instanceof ModelFetchError ? e.message : `fetch-model: ${e instanceof Error ? e.name : 'error'}`}\n`);
      process.exitCode = 1;
    },
  );
}
