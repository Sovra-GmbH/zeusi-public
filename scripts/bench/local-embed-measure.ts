// Local meaning-search measurements (docs/plans/2026-12-04-local-semantic-personal.md "Measurements", U8): the SHIPPED
// embedder (src/local-embed.ts createLocalEmbedder + src/local-embed-worker.ts, one inference thread, batch 1) over a
// verified model directory. A BENCH ONLY: no database, no key, no network (the worker refuses it), nothing written.
// Synthetic English and German text only; never a real note.
//
// Prints a table and ONE JSON line:
//   M2 load_ms     first query = worker start + file check + library import + model load + one inference
//   M3 rss_load    process RSS increase after the load (the worker thread lives in this process)
//   M4 rss_steady / rss_peak   RSS increase after 300 passages / the process's max RSS during them
//   M5 ms per passage at three lengths (median of the worker's own timing), exact token counts
//   M7 query_ms    warm query embedding, median of 20
//   M8 loop_delay  this (main) thread's event-loop delay while the worker embeds (max, p99)
//   M6 pairs       cosine of each query with its right passage and with an unrelated one (int8 + scale, as stored)
// Run: node --expose-gc scripts/bench/local-embed-measure.ts <model dir>   (default /app/models)
import { monitorEventLoopDelay, performance } from 'node:perf_hooks';
import { createLocalEmbedder, LOCAL_EMBED_BOUNDS, passageInput, scoreQ, type LocalVector } from '../../src/local-embed.ts';
import { LOCAL_EMBED_ID, LOCAL_EMBED_REPO, verifyModelFiles } from '../../src/local-embed-model.ts';

const dir = process.argv[2] ?? '/app/models';
const MiB = 1024 * 1024;
const gc = (): void => { const g = (globalThis as { gc?: () => void }).gc; if (g) { g(); g(); } };
const rss = (): number => process.memoryUsage().rss;
const median = (xs: number[]): number => {
  const s = [...xs].sort((a, b) => a - b);
  return s.length === 0 ? NaN : s[Math.floor((s.length - 1) / 2)]!;
};
const round = (x: number, d = 1): number => Math.round(x * 10 ** d) / 10 ** d;

// Synthetic passages at three lengths (words; exact token counts are taken at the end).
const WORDS = (
  'the team reviewed the release plan and agreed that the staging deploy runs every tuesday after the build cache is cleared '
  + 'while the support rota covers weekends and the pricing page waits for the finance review of the new quarterly tiers before '
  + 'anything is announced to customers or partners in the newsletter that goes out at the start of each month with a summary of '
  + 'changes fixes and known issues so that nobody is surprised by a change they did not hear about in advance from their contact '
).split(' ').filter(Boolean);
const passage = (n: number, seed: number): string => Array.from({ length: n }, (_, i) => WORDS[(i * 7 + seed * 13) % WORDS.length]).join(' ');
const LENGTHS = [{ label: 'short', words: 50 }, { label: 'medium', words: 228 }, { label: 'long', words: 480 }] as const;

const PAIRS: Array<{ id: string; query: string; right: string; other: string }> = [
  { id: 'EN 1', query: 'who signs off on time off', right: passageInput('Team handbook', 'Leave', 'Vacation requests are approved by the team lead at least two weeks ahead.'), other: passageInput('Operations', null, 'The build cache is cleared every Sunday night.') },
  { id: 'EN 2', query: 'when do prices go up', right: passageInput('Pricing', null, 'The pricing adjustment is planned for the next quarter.'), other: passageInput('Garden', null, 'The tomatoes need water twice a week in summer.') },
  { id: 'EN 3', query: 'how much warning must a renter give before leaving', right: passageInput('Lease', 'Moving out', 'Tenants must give notice three months before they move out.'), other: passageInput('Builds', null, 'The staging deploy runs every Tuesday.') },
  { id: 'DE-DE', query: 'wer genehmigt Urlaub', right: passageInput('Handbuch', 'Ferien', 'Urlaubsanträge werden von der Teamleitung freigegeben.'), other: passageInput('Betrieb', null, 'Der Build-Cache wird jeden Sonntag geleert.') },
  { id: 'DE-EN', query: 'wer genehmigt Urlaub', right: passageInput('Team handbook', 'Leave', 'Vacation requests are approved by the team lead at least two weeks ahead.'), other: passageInput('Operations', null, 'The build cache is cleared every Sunday night.') },
  { id: 'EN-DE', query: 'who approves vacation', right: passageInput('Handbuch', 'Ferien', 'Urlaubsanträge werden von der Teamleitung freigegeben.'), other: passageInput('Betrieb', null, 'Der Build-Cache wird jeden Sonntag geleert.') },
];

async function main(): Promise<void> {
  const v = await verifyModelFiles(dir);
  if (!v.ok) {
    process.stderr.write(`local-embed-measure: model files: ${v.file}: ${v.code}\n`);
    process.exit(1);
  }
  const lines: string[] = [];
  const embedder = createLocalEmbedder({
    dir, log: (l) => lines.push(l),
    // A bench: no process cap and long item timeouts, so every passage is measured.
    bounds: { processBusyMsPerMinute: Number.MAX_SAFE_INTEGER, itemTimeoutMs: 120_000 },
  });
  gc();
  const rss0 = rss();

  // M2 / M3: the first query loads everything.
  const t0 = performance.now();
  const first = await embedder.embedQuery('warm up');
  const loadMs = performance.now() - t0;
  if (!(first instanceof Float32Array)) throw new Error(`first query: ${first} ${lines.join(' | ')}`);
  gc();
  const rssLoad = rss() - rss0;

  // M7: warm query latency.
  const q: number[] = [];
  for (let i = 0; i < 20; i++) {
    const s = performance.now();
    const r = await embedder.embedQuery(`query number ${i} about the release plan`);
    q.push(performance.now() - s);
    if (r instanceof Float32Array) r.fill(0);
  }

  // M4 / M5 / M8: 300 passages (100 per length), one at a time as the write hook sends them; the main loop is watched.
  const perLen = new Map<string, number[]>();
  const loop = monitorEventLoopDelay({ resolution: 10 });
  let peak = rss();
  const sampler = setInterval(() => { peak = Math.max(peak, rss()); }, 25);
  loop.enable();
  for (let i = 0; i < 100; i++) {
    for (const l of LENGTHS) {
      const out = await embedder.embedPassages([passage(l.words, i)], 60_000);
      const vec = out.vectors[0];
      if (!vec || typeof vec === 'string') throw new Error(`passage: ${String(vec)}`);
      vec.q.fill(0);
      const xs = perLen.get(l.label) ?? [];
      xs.push(out.ms);
      perLen.set(l.label, xs);
    }
  }
  loop.disable();
  clearInterval(sampler);
  peak = Math.max(peak, rss());
  gc();
  const rssSteady = rss() - rss0;

  // M6: pairs, scored as stored (int8 + scale) against a float query.
  const pairs: Array<{ id: string; right: number; other: number; ok: boolean }> = [];
  for (const p of PAIRS) {
    const qv = await embedder.embedQuery(p.query);
    const out = await embedder.embedPassages([p.right, p.other], 60_000);
    if (!(qv instanceof Float32Array)) throw new Error(`pair query: ${qv}`);
    const [r, o] = out.vectors as LocalVector[];
    const right = scoreQ(r!.q, 0, r!.scale, qv);
    const other = scoreQ(o!.q, 0, o!.scale, qv);
    pairs.push({ id: p.id, right: round(right, 3), other: round(other, 3), ok: right > other });
  }
  await embedder.close();

  // Exact token counts of the three lengths (after every memory reading: the tokenizer here would skew them).
  const tf = await import('@huggingface/transformers');
  tf.env.allowRemoteModels = false;
  tf.env.localModelPath = `${dir}/`;
  tf.env.logLevel = tf.LogLevel.NONE;
  const tok = await tf.AutoTokenizer.from_pretrained(LOCAL_EMBED_REPO, { local_files_only: true });
  const tokens = Object.fromEntries(LENGTHS.map((l) => [l.label, Math.min(512, (tok.encode(passage(l.words, 0)) as number[]).length)]));

  const out = {
    embedder: LOCAL_EMBED_ID, node: process.version, arch: process.arch, threads: 1,
    load_ms: round(loadMs, 0), rss_load_mib: round(rssLoad / MiB), rss_steady_mib: round(rssSteady / MiB), rss_peak_mib: round((peak - rss0) / MiB),
    ms_per_passage: Object.fromEntries(LENGTHS.map((l) => [`${l.label}_${tokens[l.label]}tok`, round(median(perLen.get(l.label) ?? []))])),
    query_ms_p50: round(median(q)), loop_delay_ms: { max: round(loop.max / 1e6), p99: round(loop.percentile(99) / 1e6) },
    pairs, budget_tx_ms: LOCAL_EMBED_BOUNDS.txBudgetMs, log_lines: lines.length,
  };
  process.stdout.write(`${JSON.stringify(out)}\n`);
}

main().catch((e: unknown) => {
  process.stderr.write(`local-embed-measure: ${e instanceof Error ? e.message : 'failed'}\n`);
  process.exit(1);
});
