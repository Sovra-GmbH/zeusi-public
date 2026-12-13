// The image smoke (docs/plans/2026-12-04-local-semantic-personal.md KTD13): the real worker loads the pinned files and
// embeds one fixed sample (a query, a matching passage, an unrelated passage). The Dockerfile runs it in both stages
// (build: scripts/fetch-model.ts --smoke; runtime: node dist/local-embed-smoke.js), so an image whose model, native
// modules or pruning is broken fails to build instead of shipping a server whose meaning search is unavailable.
// It prints a code or a time only; the sample is fixed text, never workspace data. The server never imports this file.
import { realpathSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { pathToFileURL } from 'node:url';
import { createLocalEmbedder, passageInput, scoreQ, type LocalEmbedder } from './local-embed.ts';
import { LOCAL_EMBED_DEFAULT_DIR } from './local-embed-model.ts';

const SAMPLE = {
  query: 'who signs off on time off',
  match: passageInput('Team handbook', 'Leave', 'Vacation requests are approved by the team lead at least two weeks ahead.'),
  other: passageInput('Operations', null, 'The build cache is cleared every Sunday night.'),
};

/** One embed of the fixed sample. ok = both passages and the query embedded and the match ranks above the other. */
export async function localEmbedSmoke(
  dir: string,
  make: (dir: string, log: (line: string) => void) => LocalEmbedder = (d, log) => createLocalEmbedder({ dir: d, log }),
): Promise<{ ok: true; ms: number } | { ok: false; code: string }> {
  const lines: string[] = [];
  const e = make(dir, (line) => lines.push(line));
  const t0 = performance.now();
  try {
    const q = await e.embedQuery(SAMPLE.query);
    if (!(q instanceof Float32Array)) return { ok: false, code: smokeCode(lines, q) };
    const { vectors } = await e.embedPassages([SAMPLE.match, SAMPLE.other], 60_000);
    const [m, o] = vectors;
    if (!m || typeof m === 'string' || !o || typeof o === 'string') {
      q.fill(0);
      return { ok: false, code: smokeCode(lines, typeof m === 'string' ? m : 'error') };
    }
    const rankOk = scoreQ(m.q, 0, m.scale, q) > scoreQ(o.q, 0, o.scale, q);
    q.fill(0);
    return rankOk ? { ok: true, ms: Math.round(performance.now() - t0) } : { ok: false, code: 'rank' };
  } finally {
    await e.close();
  }
}

/** The embedder's latch code when there is one (its line holds a code only), else the miss. */
function smokeCode(lines: readonly string[], miss: string): string {
  for (const l of lines) {
    const m = /\(([a-z]{1,16})\)/.exec(l);
    if (m) return m[1]!;
  }
  return miss;
}

const isMain = (() => {
  try {
    return !!process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
})();

if (isMain) {
  localEmbedSmoke(process.argv[2] ?? LOCAL_EMBED_DEFAULT_DIR).then(
    (r) => {
      if (r.ok) process.stdout.write(`local-embed-smoke: ok (${r.ms} ms)\n`);
      else {
        process.stderr.write(`local-embed-smoke: FAILED (${r.code})\n`);
        process.exitCode = 1;
      }
    },
    () => {
      process.stderr.write('local-embed-smoke: FAILED (crash)\n');
      process.exitCode = 1;
    },
  );
}
