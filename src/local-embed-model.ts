// The pinned local embedding model (docs/plans/2026-12-04-local-semantic-personal.md KTD1, KTD4). ONE module holds the
// pins: the image build (scripts/fetch-model.ts), the worker's check before it loads anything
// (src/local-embed-worker.ts) and the tests read them from here.
//
// bge-small-en-v1.5, int8 (onnx/model_quantized.onnx: dynamic QInt8, per channel, reduce_range), 384 dims, CLS pooling,
// L2 normalised, at most 512 tokens. Chosen over multilingual-e5-small by the owner's rule (RSS increase > 300 MB:
// measured about 700 MB loaded, the plan's Measurements table).
//
// Changing ANY value here, the query instruction, the pooling or the quantisation scheme must change LOCAL_EMBED_ID:
// a stored vector of another id is ignored and backfilled, never compared with a vector of this model.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { join } from 'node:path';

export const LOCAL_EMBED_REPO = 'Xenova/bge-small-en-v1.5';
export const LOCAL_EMBED_REVISION = 'ea104dacec62c0de699686887e3f920caeb4f3e3';
export const LOCAL_EMBED_DIMS = 384;
/** Inputs are truncated to this many tokens (tokenizer_config.json model_max_length). */
export const LOCAL_EMBED_MAX_TOKENS = 512;
/** The bge retrieval instruction, prepended to queries only; passages get no prefix. */
export const LOCAL_EMBED_QUERY_INSTRUCTION = 'Represent this sentence for searching relevant passages: ';
/** The models directory of the image (Dockerfile); ZEUSI_LOCAL_EMBED_DIR overrides it. */
export const LOCAL_EMBED_DEFAULT_DIR = '/app/models';

export interface PinnedFile {
  /** Repo-relative path inside the model repo (and inside <dir>/<repo>/). */
  readonly path: string;
  readonly size: number;
  readonly sha256: string;
}

/** Every file the runtime loads, with its exact size and sha256 at LOCAL_EMBED_REVISION. Nothing else is fetched. */
export const LOCAL_EMBED_FILES: readonly PinnedFile[] = Object.freeze([
  { path: 'config.json', size: 683, sha256: 'fa73f90bf92c8cace1fbcb709626306f2bdbc9ea3e5b5f94b440df9b6aa56350' },
  { path: 'tokenizer.json', size: 711396, sha256: 'd241a60d5e8f04cc1b2b3e9ef7a4921b27bf526d9f6050ab90f9267a1f9e5c66' },
  { path: 'tokenizer_config.json', size: 366, sha256: '9261e7d79b44c8195c1cada2b453e55b00aeb81e907a6664974b4d7776172ab3' },
  { path: 'onnx/model_quantized.onnx', size: 34014426, sha256: '6c9c6101a956d62dfb5e7190c538226c0c5bb9cb27b651234b6df063ee7dbfe4' },
].map((f) => Object.freeze(f)));

/** model @ revision @ dims @ pooling @ quantisation scheme (KTD4). Stored with every vector section and the manifest. */
export const LOCAL_EMBED_ID = `bge-small-en-v1.5@${LOCAL_EMBED_REVISION.slice(0, 8)}@${LOCAL_EMBED_DIMS}@cls@q8s1`;

/** The download URL of one pinned file at the pinned revision (image build only; the server never fetches). */
export function modelFileUrl(f: PinnedFile): string {
  return `https://huggingface.co/${LOCAL_EMBED_REPO}/resolve/${LOCAL_EMBED_REVISION}/${f.path}`;
}

/** Where a pinned file lives under a models directory (the layout transformers.js reads with localModelPath). */
export function modelFilePath(dir: string, f: PinnedFile): string {
  return join(dir, ...LOCAL_EMBED_REPO.split('/'), ...f.path.split('/'));
}

/** Why a models directory was refused. A code only: never a path, a size or a digest. */
export type ModelFilesRefusal = 'missing' | 'size' | 'checksum';

/** sha256 of a file, streamed (the model file is 34 MB; never read whole). */
export async function sha256File(path: string): Promise<string> {
  const h = createHash('sha256');
  await new Promise<void>((resolve, reject) => {
    createReadStream(path).on('data', (d) => h.update(d)).on('error', reject).on('end', () => resolve());
  });
  return h.digest('hex');
}

/** Check every pinned file under `dir`: present, exact size, exact sha256. The first failure wins. */
export async function verifyModelFiles(
  dir: string,
  files: readonly PinnedFile[] = LOCAL_EMBED_FILES,
): Promise<{ ok: true } | { ok: false; code: ModelFilesRefusal; file: string }> {
  for (const f of files) {
    const p = modelFilePath(dir, f);
    let size: number;
    try {
      size = (await stat(p)).size;
    } catch {
      return { ok: false, code: 'missing', file: f.path };
    }
    if (size !== f.size) return { ok: false, code: 'size', file: f.path };
    if ((await sha256File(p)) !== f.sha256) return { ok: false, code: 'checksum', file: f.path };
  }
  return { ok: true };
}
