// Invented fixtures for the web dashboard (docs/plans/2026-12-03-memory-dashboard.md U2, U6): notes with folders and
// wiki-links, their chunks, ingest runs, and withheld-class rows. Rows are planted as the owner (PGlite superuser);
// withheld-class rows with the wall triggers off, as test/helpers/tenant-fixture.ts plantWork does, so they exist the
// way a row stored before a wall rule would. Never real content: the private hard terms and the credential and host
// shapes are built from fragments at runtime, never spelled in a file.
import type { Db } from '../../src/db.ts';
import { asOwner, SHA, WALLED } from './tenant-fixture.ts';

/** The single-n variant of the walled name (the name signal's variants catch it). */
export const WALLED_VARIANT = ['Plaan', 'kiva'].join('');
/** A credential-shaped string (the serve-time secret check catches it). */
export const CRED_TITLE = ['pass', 'word=', 'hunter2hunter2xyz'].join('');
/** A database host name (the wall's host rule catches it). Invented. */
export const DB_HOST = ['ep-fake-888', '-pooler.eu-central-1.aws.neon.tech'].join('');
export { WALLED };

export interface FixtureNote {
  path: string;
  title: string;
  body: string;
  mtime: Date;
  scope?: string;
  frontmatter?: Record<string, unknown>;
  status?: 'active' | 'deleted';
  noteDate?: string | null;
  /** Chunk texts (chunk_index 0..n-1), each with heading `heading` (default the title). */
  chunks?: string[];
  heading?: string;
}

export interface FixtureRun {
  importer: string;
  host: string;
  mode?: 'full' | 'incremental' | 'agent' | 'manual';
  status: 'running' | 'ok' | 'ok_partial' | 'failed';
  started: Date;
  finished?: Date | null;
  counts?: Record<string, unknown>;
}

const ident = (s: string) => {
  if (!/^[a-z_][a-z0-9_]*$/.test(s)) throw new Error('bad schema name');
  return s;
};

/** Ingest runs in `schema` (default zeusi), as the owner. Returns their ids in order. */
export async function plantRuns(db: Db, runs: FixtureRun[], schema = 'zeusi'): Promise<number[]> {
  const s = ident(schema);
  return asOwner(db, async () => {
    const ids: number[] = [];
    for (const r of runs) {
      ids.push((await db.query<{ id: number }>(
        `INSERT INTO ${s}.ingest_runs (importer, host, mode, status, started_at, finished_at, counts)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb) RETURNING id::int AS id`,
        [r.importer, r.host, r.mode ?? 'incremental', r.status, r.started.toISOString(), r.finished ? r.finished.toISOString() : null, JSON.stringify(r.counts ?? {})])).rows[0]!.id);
    }
    return ids;
  });
}

/**
 * Notes (and their chunks) in `schema` (default zeusi), as the owner, all under one ingest run: `run` (one of
 * plantRuns'), else a new manual one stamped now. With `bypassWall` the wall triggers on notes and chunks are off for
 * exactly this insert (withheld-class rows). Returns the note ids.
 */
export async function plantNotes(db: Db, notes: FixtureNote[], o: { schema?: string; bypassWall?: boolean; run?: number } = {}): Promise<number[]> {
  const s = ident(o.schema ?? 'zeusi');
  return asOwner(db, async () => {
    const run = o.run ?? (await db.query<{ id: number }>(
      `INSERT INTO ${s}.ingest_runs (importer, host, mode, status, finished_at) VALUES ('test', 'mini', 'manual', 'ok', now()) RETURNING id::int AS id`)).rows[0]!.id;
    if (o.bypassWall) await db.exec(`ALTER TABLE ${s}.notes DISABLE TRIGGER zeusi_90_wall; ALTER TABLE ${s}.chunks DISABLE TRIGGER zeusi_90_wall`);
    try {
      const ids: number[] = [];
      for (const n of notes) {
        const uri = `test:dashboard/${n.path}`;
        const id = (await db.query<{ id: number }>(
          `INSERT INTO ${s}.notes (vault_path, title, note_date, frontmatter, body, file_mtime, status, scope, source_kind, source_uri, source_ts, source_sha256, ingest_run_id)
           VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8, 'vault_note', $9, $6, decode($10, 'hex'), $11) RETURNING id::int AS id`,
          [n.path, n.title, n.noteDate ?? null, JSON.stringify(n.frontmatter ?? {}), n.body, n.mtime.toISOString(), n.status ?? 'active', n.scope ?? 'work', uri, SHA, run])).rows[0]!.id;
        ids.push(id);
        let i = 0;
        for (const text of n.chunks ?? []) {
          await db.query(
            `INSERT INTO ${s}.chunks (note_id, chunk_index, heading_path, text, text_sha256, token_count, source_uri)
             VALUES ($1, $2, $3, $4, sha256(convert_to($4, 'UTF8')), 8, $5)`, [id, i, n.heading ?? n.title, text, `${uri}#c${i}`]);
          i++;
        }
      }
      return ids;
    } finally {
      if (o.bypassWall) await db.exec(`ALTER TABLE ${s}.notes ENABLE TRIGGER zeusi_90_wall; ALTER TABLE ${s}.chunks ENABLE TRIGGER zeusi_90_wall`);
    }
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// An invented vault for the screenshots and the fixture test (docs/plans/2026-12-03-memory-dashboard.md U6): about 260
// notes in two scopes (work, product; never the third non-personal scope, which the shots must not show),
// folder clusters, hub notes and cross-links, bursts of activity, a sync history, and a few withheld-class rows that
// must vanish. Seeded: the same seed gives the same vault.

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

interface ClusterSpec { folder: string; scope: string; titles: string[]; n: number }

const CLUSTERS: ClusterSpec[] = [
  { folder: 'Work/10-ops', scope: 'work', n: 34, titles: ['Deploy checklist', 'Rollback drill', 'On-call handbook', 'Release train', 'Backup restore test', 'Rate limit tuning', 'Status page wording', 'Incident review: queue backlog', 'Incident review: slow search', 'Runbook: rotate keys', 'Runbook: scale workers', 'Alert thresholds', 'Error budget', 'Uptime report', 'Capacity plan', 'Log retention', 'Cron inventory', 'Disaster recovery', 'Maintenance window', 'Health checks', 'Cold start notes', 'Region failover', 'Dependency upgrades', 'Patch Tuesday', 'Postmortem template', 'Pager rotation', 'Escalation ladder', 'Runbook: clear cache', 'Load test results', 'Secrets inventory process', 'Canary rollout', 'Smoke tests', 'Change freeze', 'Ops weekly'] },
  { folder: 'Work/20-product', scope: 'work', n: 38, titles: ['Product principles', 'Onboarding flow', 'Pricing page draft', 'Roadmap Q1', 'Roadmap Q2', 'Search relevance', 'Memory timeline idea', 'Constellation view', 'Import from folders', 'Sharing model', 'Notifications', 'Empty states', 'Copy guidelines', 'Feature flags', 'Beta feedback', 'Churn interviews', 'Activation metric', 'North star', 'Weekly product review', 'Launch plan', 'Waitlist emails', 'Changelog', 'Accessibility pass', 'Keyboard shortcuts', 'Mobile layout', 'Dark theme', 'Settings page', 'Billing flow', 'Trial limits', 'Usage dashboard', 'Help center outline', 'FAQ draft', 'Tooltips', 'Command palette', 'Saved searches', 'Tags vs folders', 'Daily digest', 'Inbox zero for notes'] },
  { folder: 'Work/30-engineering', scope: 'work', n: 40, titles: ['Architecture overview', 'Keyset pagination', 'Read-only sessions', 'Wall design', 'Chunking strategy', 'Embedding cache', 'Lexical search', 'Hybrid ranking', 'Schema migrations', 'Row level security', 'Connection pooling', 'Test harness', 'Hermetic tests', 'CI pipeline', 'Code review checklist', 'Type strictness', 'Error classes', 'Request logging', 'Rate limiter', 'Session store', 'Cookie rules', 'CSP notes', 'Static bundle', 'Canvas rendering', 'Force layout', 'Spatial grid', 'Label placement', 'Markdown renderer', 'Wiki-link resolver', 'Importer design', 'Vault watcher', 'Quarantine flow', 'Sync scheduler', 'Retry policy', 'Backpressure', 'Profiling notes', 'Memory budget', 'Node upgrade', 'Dependency audit', 'Build times'] },
  { folder: 'Work/40-research', scope: 'work', n: 22, titles: ['Spaced repetition', 'Personal knowledge graphs', 'Zettelkasten notes', 'Graph layout papers', 'Retrieval evaluation', 'Query intent', 'Note decay', 'Recency weighting', 'Link prediction', 'Clustering folders', 'Reading list', 'User study plan', 'Interview synthesis', 'Competitive scan', 'Assistant memory survey', 'Context windows', 'Summaries that hold', 'Forgetting curves', 'Visual metaphors', 'Night sky palettes', 'Motion guidelines', 'Typography for data'] },
  { folder: 'Work/50-meetings', scope: 'work', n: 28, titles: [] },
  { folder: 'Work/60-decisions', scope: 'work', n: 18, titles: ['ADR-001 One read gate', 'ADR-002 Keyset pagination', 'ADR-003 Lexical first', 'ADR-004 Cookie sessions', 'ADR-005 No client storage', 'ADR-006 Canvas over SVG', 'ADR-007 Seeded layouts', 'ADR-008 Wall before serve', 'ADR-009 One resolver', 'ADR-010 Static bundle', 'ADR-011 Memory-only sessions', 'ADR-012 Escape-first markdown', 'ADR-013 Counts not text in logs', 'ADR-014 Same-origin API', 'ADR-015 Limits per session', 'ADR-016 Fail closed', 'ADR-017 Reduced motion', 'ADR-018 Phone sheet'] },
  { folder: 'Roadmap', scope: 'product', n: 30, titles: ['Tape library sync', 'Barcode scanning', 'Shelf view', 'Offline mode', 'Bulk relabel', 'Audit trail', 'Vault rotation', 'Retention rules', 'Export to CSV', 'Operator app', 'Tablet layout', 'Label printer support', 'Scheduling v2', 'Alerts for overdue tapes', 'Multi-site', 'Role permissions', 'API v1', 'Webhooks', 'Search by job', 'Restore requests', 'Chain of custody', 'Courier handoff', 'Damage reports', 'Inventory count', 'Spare media', 'Library health', 'Firmware notes', 'Drive cleaning', 'Media lifecycle', 'Q3 themes'] },
  { folder: 'Design', scope: 'product', n: 24, titles: ['Design system', 'Icon set', 'Color tokens', 'Type scale', 'Table patterns', 'Form patterns', 'Empty shelf state', 'Scanner overlay', 'Error banners', 'Toasts', 'Dark mode', 'Print styles', 'Motion spec', 'Onboarding tour', 'Tape card', 'Shelf map', 'Map legend', 'Filters panel', 'Bulk actions bar', 'Confirm dialogs', 'Responsive grid', 'Illustrations', 'Sound cues', 'Design review notes'] },
  { folder: 'Support', scope: 'product', n: 22, titles: ['Support playbook', 'Known issues', 'Macro library', 'Escalation path', 'Ticket tags', 'Weekly support digest', 'Top questions', 'Refund policy', 'Onsite visit checklist', 'Remote session guide', 'Bug triage', 'Release notes for support', 'Customer health score', 'SLA targets', 'Training plan', 'Feedback loop', 'Install guide', 'Upgrade guide', 'Troubleshooting drives', 'Barcode issues', 'Login problems', 'Data export requests'] },
];

/** Meeting note titles: weekly syncs (invented dates). */
function meetingTitles(now: Date, n: number): string[] {
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const d = new Date(now.getTime() - i * 3.4 * 86_400_000);
    out.push(`${['Weekly sync', 'Planning', 'Retro', 'Design crit'][i % 4]} ${d.toISOString().slice(0, 10)}`);
  }
  return out;
}

const SENTENCES = [
  'Keep the first version small and measure before adding more.',
  'The open question is what we drop when the week runs short.',
  'This builds on the earlier notes and replaces the parts that went stale.',
  'Write down the decision and the reason, not only the outcome.',
  'Two options are on the table; the cheaper one wins unless it blocks the launch.',
  'Check the numbers again after the next sync finishes.',
  'Most of the work is naming things so the next person finds them.',
  'Link the related notes so the trail stays visible.',
];

export interface SyntheticVault {
  served: FixtureNote[];
  withheld: FixtureNote[];
  runs: FixtureRun[];
  /** Unique tokens of the withheld rows: none may ever appear in an answer. */
  heldTokens: string[];
}

/** The invented vault, relative to `now`. */
export function syntheticVault(now: Date, seed = 20261203): SyntheticVault {
  const r = rng(seed);
  const pick = <T>(a: readonly T[]) => a[Math.floor(r() * a.length)]!;
  const ago = (days: number) => new Date(now.getTime() - days * 86_400_000);
  const served: FixtureNote[] = [];
  const byCluster: Array<Array<{ title: string; path: string; hub: number }>> = [];
  // Bursts: an import and two busy weeks give the horizon its shape.
  const burstDays = [52, 18, 17, 16, 6, 5, 2];
  CLUSTERS.forEach((c, ci) => {
    const titles = c.titles.length ? c.titles : meetingTitles(now, c.n);
    const mine: Array<{ title: string; path: string; hub: number }> = [];
    for (let i = 0; i < c.n; i++) {
      const title = titles[i % titles.length]! + (i >= titles.length ? ` ${Math.floor(i / titles.length) + 1}` : '');
      const slug = title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
      const path = `${c.folder}/${slug}.md`;
      const age = r() < 0.32 ? pick(burstDays) + r() * 0.9 : Math.min(150, -Math.log(1 - r() * 0.995) * 24);
      // Preferential attachment: earlier notes in the cluster collect links (hubs).
      const links: string[] = [];
      const want = mine.length === 0 ? 0 : 1 + Math.floor(r() * 2.6);
      for (let k = 0; k < want; k++) {
        const total = mine.reduce((a, m) => a + m.hub + 1, 0);
        let x = r() * total;
        for (const m of mine) {
          x -= m.hub + 1;
          if (x <= 0) {
            if (!links.includes(m.title)) {
              links.push(m.title);
              m.hub++;
            }
            break;
          }
        }
      }
      // Across clusters: now and then a link to another cluster's hub.
      if (ci > 0 && r() < 0.22) {
        const other = byCluster[Math.floor(r() * byCluster.length)]!;
        const hub = [...other].sort((a, b) => b.hub - a.hub)[Math.floor(r() * Math.min(3, other.length))];
        if (hub && !links.includes(hub.title)) {
          links.push(hub.title);
          hub.hub++;
        }
      }
      if (r() < 0.05) links.push(pick(['Someday maybe', 'Ideas inbox', 'Parking lot']));
      const body = [
        `# ${title}`,
        '',
        (() => {
          const first = pick(SENTENCES);
          return `${first} ${pick(SENTENCES.filter((x) => x !== first))}`;
        })(),
        '',
        ...(links.length ? ['Related:', ...links.map((l) => `- [[${l}]]`), ''] : []),
        r() < 0.4 ? `> ${pick(SENTENCES)}` : `- [x] ${pick(['Draft', 'Review', 'Share'])} the first pass\n- [ ] ${pick(['Follow up', 'Measure', 'Decide'])} next week`,
      ].join('\n');
      served.push({
        path, title, body, scope: c.scope, mtime: ago(age), frontmatter: { links },
        // One chunk under the note's heading (the title), as the importer cuts it: the section text without the heading.
        chunks: [body.split('\n').slice(2).join(' ').replace(/[#>[\]-]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 400)],
      });
      mine.push({ title, path, hub: 0 });
    }
    byCluster.push(mine);
  });
  // A showcase note for the drawer: a hub with headings, a list, code, a table and links in and out.
  served.push({
    path: 'Work/30-engineering/memory-dashboard.md', title: 'Memory dashboard', scope: 'work', mtime: ago(0.08),
    frontmatter: { links: ['Constellation view', 'Force layout', 'Label placement', 'Markdown renderer', 'Wiki-link resolver', 'Session store', 'Night sky palettes'] },
    body: [
      '# Memory dashboard',
      '',
      'A signed-in page that shows what Zeusi remembers: notes as stars, links as lines, folders as faint nebulae. It reads through the same gate as the assistant tools and serves only what passes the wall.',
      '',
      '## How it is built',
      '',
      '- [[Constellation view]] on a 2D canvas, laid out by a small [[Force layout]]',
      '- [[Label placement]] keeps titles from overlapping',
      '- Note bodies go through the [[Markdown renderer]]; links resolve with the [[Wiki-link resolver]]',
      '- Sign-in reuses GitHub; sessions live in the [[Session store]]',
      '',
      '## Budget',
      '',
      '| Part | Target |',
      '|---|---|',
      '| Stars on screen | 2,000 |',
      '| Frame time | under 16 ms |',
      '',
      '```',
      'GET /app/api/graph -> nodes, edges, clusters',
      '```',
      '',
      '> Palette ideas live in [[Night sky palettes]].',
    ].join('\n'),
    chunks: ['Memory dashboard: notes as stars, links as lines, folders as nebulae; constellation, force layout, label placement.'],
  });
  for (const t of ['Constellation view', 'Night sky palettes', 'Force layout']) {
    const n = served.find((x) => x.title === t);
    if (n) (n.frontmatter!['links'] as string[]).push('Memory dashboard');
  }
  // A note full of markup that must stay text (the browser check reads it).
  served.push({
    path: 'Work/30-engineering/markdown-edge-cases.md', title: 'Markdown edge cases', scope: 'work', mtime: ago(9),
    frontmatter: { links: ['Markdown renderer'] },
    body: [
      'Raw markup must show as text: <script>window.__pwned = 1</script> and <img src=x onerror="window.__pwned = 2">.',
      '',
      `A [bad link](${['java', 'script:'].join('')}window.__pwned=3) stays text; a [good one](https://example.org/docs) opens in a new tab.`,
      '',
      'See [[Markdown renderer]].',
    ].join('\n'),
    chunks: ['Markdown edge cases: raw markup must show as text.'],
  });
  // Withheld-class rows: each must vanish from every answer (only counted). Linked FROM served notes, so the
  // edges to them must vanish too.
  const heldTokens = ['quillheldone', 'quillheldtwo', 'quillheldthree', 'quillheldfour'];
  const withheld: FixtureNote[] = [
    { path: 'Work/10-ops/offsite-contacts.md', title: 'Offsite contacts quillheldone', scope: 'work', mtime: ago(3), body: `Call ${WALLED} about the venue. quillheldone`, frontmatter: { links: ['Ops weekly'] }, chunks: [`offsite ${WALLED} quillheldone`] },
    { path: 'Work/30-engineering/vendor-login.md', title: CRED_TITLE, scope: 'work', mtime: ago(4), body: 'vendor login quillheldtwo', frontmatter: { links: [] }, chunks: ['vendor login quillheldtwo'] },
    { path: 'Work/20-product/handover.md', title: 'Handover quillheldthree', scope: 'work', mtime: ago(5), body: 'Handover quillheldthree', frontmatter: { links: [`${WALLED_VARIANT} notes`, 'Launch plan'] }, chunks: ['handover quillheldthree'] },
    { path: 'Work/30-engineering/replica-hosts.md', title: 'Replica hosts quillheldfour', scope: 'work', mtime: ago(2), body: `Primary at ${DB_HOST}. quillheldfour`, frontmatter: { links: ['Connection pooling'] }, chunks: [`replica quillheldfour ${DB_HOST}`] },
  ];
  for (const [from, to] of [['Ops weekly', 'Offsite contacts quillheldone'], ['Launch plan', 'Work/20-product/handover'], ['Connection pooling', 'replica-hosts']] as const) {
    const n = served.find((x) => x.title === from);
    if (n) (n.frontmatter!['links'] as string[]).push(to);
  }
  // Sync history: the vault every 12 hours for 40 days, a few partial runs and one failure; hq-sync daily; one
  // onboarding import; one run on a walled host (withheld, with its counts).
  const runs: FixtureRun[] = [];
  for (let h = 1.4; h < 40 * 24; h += 12) {
    const failed = Math.abs(h - 9 * 24) < 6;
    const partial = !failed && r() < 0.08;
    runs.push({
      importer: 'vault', host: 'mini', mode: 'incremental', status: failed ? 'failed' : partial ? 'ok_partial' : 'ok',
      started: new Date(now.getTime() - h * 3_600_000 - 90_000), finished: new Date(now.getTime() - h * 3_600_000),
      counts: { inserted: Math.floor(r() * 6), updated: Math.floor(r() * 14), skipped: 280 + Math.floor(r() * 30), quarantined: partial ? 1 + Math.floor(r() * 2) : 0 },
    });
  }
  for (let d = 0.6; d < 30; d += 1) {
    runs.push({ importer: 'hq-sync', host: 'box', mode: 'incremental', status: 'ok', started: ago(d + 0.01), finished: ago(d), counts: { inserted: Math.floor(r() * 3), updated: Math.floor(r() * 5), skipped: 40 } });
  }
  runs.push({ importer: 'onboard-import', host: 'cloud', mode: 'full', status: 'ok', started: ago(52.05), finished: ago(52), counts: { inserted: 96, updated: 0, skipped: 0, quarantined: 3 } });
  runs.push({ importer: 'onboard-import', host: DB_HOST, mode: 'full', status: 'ok', started: ago(20.05), finished: ago(20), counts: { inserted: 7 } });
  return { served, withheld, runs, heldTokens };
}

/** Plant the invented vault (and a deleted note) into schema zeusi. Returns the served notes' ids by title. */
export async function plantSyntheticVault(db: Db, v: SyntheticVault): Promise<Map<string, number>> {
  const runIds = await plantRuns(db, v.runs);
  const run = runIds[0]!;
  const ids = await plantNotes(db, v.served, { run });
  await plantNotes(db, v.withheld, { run, bypassWall: true });
  await plantNotes(db, [{ path: 'Work/10-ops/old-draft.md', title: 'Old draft quillgone', scope: 'work', mtime: v.served[0]!.mtime, status: 'deleted', body: 'quillgone' }], { run });
  return new Map(v.served.map((n, i) => [n.title, ids[i]!]));
}
