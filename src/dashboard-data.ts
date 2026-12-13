// Web dashboard data (docs/plans/2026-12-03-memory-dashboard.md U2; KTD2, KTD4-KTD8). Read-only, no new store.
//
// The read gate, per request, exactly as the MCP read tools (src/mcp-server.ts):
//   work     openWorkRead: a read-only login only (else refused before any connection); RLS as that login, so
//             scope personal is never visible.
//   personal  the catalog's status + enc_state first (TenantRoutes.encState); not active -> unavailable. Then the ONE
//             read-route rule (src/read-route.ts readRouteFor): plain -> the router's checked session bound to exactly
//             that workspace (TenantRoutes.open); sealed -> `locked` (KTD2: the dashboard holds no key, so nothing is
//             read and no count is given); any other state -> `changing`.
//   none      the identity has no workspace yet: `no_workspace`, nothing read.
// Then assertReadOnlySession and BEGIN READ ONLY ... ROLLBACK (sqlReadSource), the statements below, close.
//
// The wall (KTD4, src/mcp-wall.ts, "served-is-checked"): ONE verdict per note over every string the dashboard can
// serve for it (title, path, scope, folder label, body as served and in full, every link target), through the MCP
// output wall (wallFilter / guardString: the wall, then the serve-time secret check; a throw withholds). A withheld
// note is withheld everywhere: no graph node, no edge to or from it, no timeline count, no search hit, no detail. Only
// a count leaves (`withheld`); nothing is rewritten. Search snippets, sync-run strings and the health answer's scope
// rows are guarded as served too.
//
// Graph (KTD5): active notes, newest first, at most NOTE_SCAN_CAP scanned; edges are wiki-links (storedNoteLinks, the
// importers' own rule) resolved by ONE resolver (LinkResolver); unresolved targets are dropped and counted. At most
// GRAPH_NODE_CAP nodes (the newest half, then the highest degree), and the answer says so. No body text in it.
//
// Index cache: the served index of a workspace (ids, titles, paths, labels, links: never a body) is kept for
// INDEX_TTL_MS so a click on a note does not rescan. It is only ever reached AFTER this request's gate passed, and a
// gate answer other than plain (locked, changing, unavailable) drops the workspace's entry. The graph and timeline
// serve the index's own checked strings; the reader re-reads and re-checks its note (noteVerdict) and search checks
// each chunk as served, so a note rewritten since the index was built is never served on the index's word alone.

import type { Db } from './db.ts';
import { storedNoteLinks } from './importers/vault.ts';
import { defaultServeCheck, guardString, wallFilter, type ServeCheck } from './mcp-wall.ts';
import { openWorkRead, type McpDeps, type McpState } from './mcp-server.ts';
import type { TenantRoutes } from './mcp-hosted.ts';
import { readRouteFor, ReadRouteRefused, sqlReadSource } from './read-route.ts';
import { assertReadOnlySession, defaultLedgerPath, QueryLedger, search, type SearchResult } from './search.ts';
import type { WebWorkspace } from './dashboard-session.ts';

export const NOTE_SCAN_CAP = 5000;
export const GRAPH_NODE_CAP = 2000;
const SCAN_PAGE = 500;
/** Links read per note (a note listing thousands of links does not grow the graph without bound). */
export const LINKS_PER_NOTE = 200;
/** The detail view serves at most this many characters of a body (and says so); the wall checks the served string. */
export const BODY_SERVE_CAP = 100_000;
export const SNIPPET_CHARS = 240;
export const SEARCH_LIMIT = 20;
export const TIMELINE_DAYS = 90;
export const INDEX_TTL_MS = 60_000;
const INDEX_CACHE_MAX = 16;
const LABEL_MAX = 40;
/** KTD7 badge: green under 26 h since the last good sync, amber under 72 h, red beyond (or the last run failed). */
export const BADGE_HOURS = { green: 26, amber: 72 } as const;

type Row = Record<string, unknown>;
export type GateState = 'no_workspace' | 'locked' | 'changing' | 'unavailable';
/** One endpoint answer: HTTP status, JSON body, and counts for the request log (never text). */
export interface DashboardAnswer {
  status: number;
  body: Record<string, unknown>;
  hits: number;
  withheld: number;
  secretWithheld: number;
}

const stateAnswer = (s: GateState): DashboardAnswer => ({ status: s === 'unavailable' ? 503 : 200, body: { state: s }, hits: 0, withheld: 0, secretWithheld: 0 });
const ok = (body: Record<string, unknown>, hits: number, withheld: number, secretWithheld: number): DashboardAnswer => ({
  status: 200, body: { state: 'ok', ...body }, hits, withheld, secretWithheld,
});

// ---------------------------------------------------------------------------
// Pure parts

/** A stored path without a storage prefix (`hq:`, `import:`): what folders and wiki-links are matched against. */
export function relPath(path: string): string {
  return path.replace(/^[a-z][a-z0-9+.-]*:/i, '');
}

const norm = (s: string) => s.trim().replace(/\\/g, '/').replace(/^\.\//, '').replace(/\.md$/i, '').toLowerCase();

interface NoteRef { id: number; path: string; title: string }

/**
 * KTD5: the ONE wiki-link resolver (graph edges and the detail view). A target matches, in this order: a note's whole
 * path (no `.md`, case-insensitive), a path ending in `/<target>`, a file name, a title. Ties go to the shortest path
 * (without its storage prefix), then the lowest id. Built over every scanned note, withheld ones included, so a link to a withheld note resolves to
 * it (and is then dropped) instead of to another note with the same name.
 */
export class LinkResolver {
  private readonly full = new Map<string, NoteRef[]>();
  private readonly base = new Map<string, NoteRef[]>();
  private readonly title = new Map<string, NoteRef[]>();

  constructor(notes: Iterable<NoteRef>) {
    const add = (m: Map<string, NoteRef[]>, k: string, n: NoteRef) => {
      if (k === '') return;
      const a = m.get(k);
      if (a) a.push(n);
      else m.set(k, [n]);
    };
    for (const n of notes) {
      const f = norm(relPath(n.path));
      add(this.full, f, n);
      add(this.base, f.slice(f.lastIndexOf('/') + 1), n);
      add(this.title, norm(n.title), n);
    }
  }

  private static best(c: NoteRef[] | undefined): number | null {
    if (!c || c.length === 0) return null;
    const len = (n: NoteRef) => relPath(n.path).length;
    let b = c[0]!;
    for (const n of c) if (len(n) < len(b) || (len(n) === len(b) && n.id < b.id)) b = n;
    return b.id;
  }

  resolve(target: string): number | null {
    const t = norm(target);
    if (t === '') return null;
    const exact = LinkResolver.best(this.full.get(t));
    if (exact !== null) return exact;
    const slash = t.lastIndexOf('/');
    if (slash >= 0) {
      const cands = (this.base.get(t.slice(slash + 1)) ?? []).filter((n) => norm(relPath(n.path)).endsWith(`/${t}`));
      return LinkResolver.best(cands);
    }
    return LinkResolver.best(this.base.get(t)) ?? LinkResolver.best(this.title.get(t));
  }
}

/** "20-notes" -> "notes", "product_ideas" -> "product ideas"; capped. */
function prettyFolder(seg: string): string {
  const s = seg.replace(/^\d+[-_ .]+/, '').replace(/[-_]+/g, ' ').trim();
  return (s === '' ? seg : s).slice(0, LABEL_MAX);
}

/**
 * KTD5: a note's cluster = its top vault folder. When one top folder holds at least half of the notes and has
 * sub-folders (a vault rooted in one folder), its notes cluster by the folder below it. A note with no folder falls
 * back to its scope.
 */
export function clusterLabeler(paths: readonly string[]): (path: string, scope: string) => string {
  const tops = new Map<string, { n: number; subs: Set<string> }>();
  for (const p of paths) {
    const segs = relPath(p).split('/');
    if (segs.length < 2) continue;
    const e = tops.get(segs[0]!) ?? { n: 0, subs: new Set<string>() };
    e.n++;
    if (segs.length >= 3) e.subs.add(segs[1]!);
    tops.set(segs[0]!, e);
  }
  const roots = new Set([...tops].filter(([, e]) => e.n * 2 >= paths.length && e.subs.size >= 2).map(([k]) => k));
  return (path, scope) => {
    const segs = relPath(path).split('/');
    if (segs.length < 2) return scope;
    if (roots.has(segs[0]!) && segs.length >= 3) return prettyFolder(segs[1]!);
    return prettyFolder(segs[0]!);
  };
}

/** The part of a body the detail view serves. */
export function servedBody(body: string): { text: string; truncated: boolean } {
  return body.length > BODY_SERVE_CAP ? { text: body.slice(0, BODY_SERVE_CAP), truncated: true } : { text: body, truncated: false };
}

/** Every string the dashboard can serve for a note (plus the full body), as one item for the MCP output wall. */
export interface NoteStrings {
  title: string;
  path: string;
  scope: string;
  body: string;
  served_body: string;
  links: string[];
}

export interface NoteVerdict {
  served: boolean;
  /** Withheld by the serve-time secret check (the request log's redacted count). */
  secret: boolean;
}

/** The first half of the note verdict: the note's strings through the MCP output wall (wall, then the secret check; a throw withholds). */
export function stringsVerdict(n: NoteStrings, check: ServeCheck): NoteVerdict {
  const W = wallFilter([n], check);
  return W.withheld > 0 ? { served: false, secret: W.secretWithheld > 0 } : { served: true, secret: false };
}

/** The second half: a note whose strings pass is served only when its folder label (guardString's verdict) passes too. */
export function withLabel(v: NoteVerdict, label: ReturnType<typeof guardString>): NoteVerdict {
  if (!v.served) return v;
  return label.text === null ? { served: false, secret: label.secretWithheld > 0 } : { served: true, secret: false };
}

/**
 * KTD4: the ONE note verdict, stringsVerdict then withLabel. The reader runs it whole; the index runs the same two
 * halves (the label once the folder layout of the whole scan is known), and graph, timeline and search serve only what
 * the index serves.
 */
export function noteVerdict(n: NoteStrings, label: string, check: ServeCheck): NoteVerdict {
  const v = stringsVerdict(n, check);
  return v.served ? withLabel(v, guardString(label, check)) : v;
}

/** KTD7: the sync badge from the newest run and the newest good run. */
export function syncBadge(lastRunStatus: string | null, lastOkFinished: Date | null, now: Date): 'green' | 'amber' | 'red' | 'none' {
  if (lastRunStatus === null) return 'none';
  if (lastRunStatus === 'failed' || lastOkFinished === null) return 'red';
  const h = (now.getTime() - lastOkFinished.getTime()) / 3_600_000;
  return h < BADGE_HOURS.green ? 'green' : h < BADGE_HOURS.amber ? 'amber' : 'red';
}

// ---------------------------------------------------------------------------
// The served index of one workspace

interface NoteMeta {
  id: number;
  title: string;
  path: string;
  scope: string;
  /** file_mtime, ms since the epoch. */
  mtime: number;
  noteDate: string | null;
  links: string[];
  label: string;
  served: boolean;
}

interface WorkspaceIndex {
  built: number;
  /** Served notes, newest first. */
  served: NoteMeta[];
  byId: Map<number, NoteMeta>;
  /** Ids the scan withheld (a later detail request for one stays withheld until the index is rebuilt). */
  withheldIds: Set<number>;
  label: (path: string, scope: string) => string;
  resolver: LinkResolver;
  /** Directed edges between served notes, by note id (deduplicated, no self links). */
  out: Map<number, number[]>;
  into: Map<number, number[]>;
  withheld: number;
  secretWithheld: number;
  unresolved: number;
  scanned: number;
  scanCapped: boolean;
}

const isoDate = (v: unknown): string | null => (v === null || v === undefined ? null : new Date(v as string).toISOString());
const dayOf = (ms: number) => new Date(ms).toISOString().slice(0, 10);

export interface DashboardDataOptions {
  /** The hosted base deps: the Sovra read gate's inputs (readService, env, home, connectRead seam), searchFn, serveCheck. */
  deps: McpDeps;
  /** Personal workspaces (the hosted handler's router). Unset: a personal session gets `unavailable`. */
  tenants?: TenantRoutes | undefined;
  /** The process's MCP state (its query ledger; the dashboard search never embeds, so it never spends). */
  state?: McpState | undefined;
  now?: (() => Date) | undefined;
  indexTtlMs?: number | undefined;
}

type Gate = { kind: 'state'; state: GateState } | { kind: 'open'; key: string; open: () => Promise<Db> };

export class DashboardData {
  private readonly o: DashboardDataOptions;
  private readonly check: ServeCheck;
  private readonly cache = new Map<string, WorkspaceIndex>();
  private readonly building = new Map<string, Promise<WorkspaceIndex>>();

  constructor(o: DashboardDataOptions) {
    this.o = o;
    this.check = o.deps.serveCheck ?? defaultServeCheck;
  }

  private now(): Date {
    return this.o.now?.() ?? new Date();
  }

  /** This request's gate (see the header). Never throws. */
  private async gate(ws: WebWorkspace): Promise<Gate> {
    if (ws.kind === 'none') return { kind: 'state', state: 'no_workspace' };
    if (ws.kind === 'work') return { kind: 'open', key: 'work', open: () => openWorkRead(this.o.deps) };
    const t = this.o.tenants;
    const drop = (state: GateState): Gate => {
      this.cache.delete(ws.tenant);
      return { kind: 'state', state };
    };
    if (!t) return drop('unavailable');
    try {
      const st = await t.encState(ws.tenant);
      if (st.status !== 'active') return drop('unavailable');
      if (readRouteFor(st.encState) !== 'plain') return drop('locked');
    } catch (e) {
      return drop(e instanceof ReadRouteRefused ? 'changing' : 'unavailable');
    }
    return { kind: 'open', key: ws.tenant, open: () => t.open(ws.tenant) };
  }

  /** Run `fn` in one read-only transaction on the gate's session. Throws on any failure (the caller answers 503). */
  private async read<T>(open: () => Promise<Db>, fn: (db: Db) => Promise<T>): Promise<T> {
    const db = await open();
    try {
      const src = sqlReadSource(db, this.o.deps.searchFn ?? search);
      await assertReadOnlySession(db);
      await src.begin();
      try {
        return await fn(db);
      } finally {
        await src.end();
      }
    } finally {
      await db.close().catch(() => {});
    }
  }

  /** The gate, then `fn`; a gate state or any failure becomes its answer (503 `unavailable`, never the cause). */
  private async answer(ws: WebWorkspace, fn: (g: Extract<Gate, { kind: 'open' }>) => Promise<DashboardAnswer>): Promise<DashboardAnswer> {
    const g = await this.gate(ws);
    if (g.kind === 'state') return stateAnswer(g.state);
    try {
      return await fn(g);
    } catch {
      return stateAnswer('unavailable');
    }
  }

  /** The served index of the gate's workspace: cached for INDEX_TTL_MS, built once at a time. */
  private async index(g: Extract<Gate, { kind: 'open' }>): Promise<WorkspaceIndex> {
    const hit = this.cache.get(g.key);
    if (hit && Date.now() - hit.built < (this.o.indexTtlMs ?? INDEX_TTL_MS)) return hit;
    const running = this.building.get(g.key);
    if (running) return running;
    const p = this.read(g.open, (db) => this.buildIndex(db)).then((ix) => {
      this.cache.delete(g.key);
      this.cache.set(g.key, ix);
      while (this.cache.size > INDEX_CACHE_MAX) this.cache.delete(this.cache.keys().next().value!);
      return ix;
    }).finally(() => this.building.delete(g.key));
    this.building.set(g.key, p);
    return p;
  }

  private async buildIndex(db: Db): Promise<WorkspaceIndex> {
    const notes: Array<NoteMeta & { pass: NoteVerdict }> = [];
    let cursor: { mtime: string; id: string } | null = null;
    let scanCapped = false;
    // Keyset pages, newest first: one body page in memory at a time; each body is checked, then dropped.
    while (notes.length < NOTE_SCAN_CAP) {
      const want = Math.min(SCAN_PAGE, NOTE_SCAN_CAP - notes.length);
      const rows: Row[] = (await db.query<Row>(
        `SELECT id::bigint::text AS id, vault_path, title, scope::text AS scope, file_mtime, file_mtime::text AS mtime_key, note_date::text AS note_date,
                frontmatter, body
           FROM zeusi.notes
          WHERE status = 'active' AND ($2::timestamptz IS NULL OR (file_mtime, id) < ($2::timestamptz, $3::bigint))
          ORDER BY file_mtime DESC, id DESC LIMIT $1`,
        [want, cursor?.mtime ?? null, cursor?.id ?? null])).rows;
      for (const r of rows) {
        const body = String(r['body'] ?? '');
        const links = storedNoteLinks(r['frontmatter'], body).slice(0, LINKS_PER_NOTE);
        const n = {
          id: Number(r['id']), title: String(r['title'] ?? ''), path: String(r['vault_path'] ?? ''), scope: String(r['scope'] ?? ''),
          mtime: new Date(r['file_mtime'] as string).getTime(), noteDate: (r['note_date'] as string | null) ?? null, links, label: '', served: false,
        };
        const sb = servedBody(body);
        // The label half of the verdict runs below, once the folder layout of the whole scan is known.
        notes.push({ ...n, pass: stringsVerdict({ title: n.title, path: n.path, scope: n.scope, body, served_body: sb.text, links }, this.check) });
      }
      if (rows.length < want) break;
      const last: Row = rows[rows.length - 1]!;
      cursor = { mtime: String(last['mtime_key']), id: String(last['id']) };
      if (notes.length >= NOTE_SCAN_CAP) {
        const more = await db.query<Row>(
          `SELECT 1 FROM zeusi.notes WHERE status = 'active' AND (file_mtime, id) < ($1::timestamptz, $2::bigint) LIMIT 1`, [cursor.mtime, cursor.id]);
        scanCapped = more.rows.length > 0;
      }
    }
    const label = clusterLabeler(notes.map((n) => n.path));
    const labelVerdict = new Map<string, ReturnType<typeof guardString>>();
    let withheld = 0;
    let secretWithheld = 0;
    for (const n of notes) {
      n.label = label(n.path, n.scope);
      let L = labelVerdict.get(n.label);
      if (!L) {
        L = guardString(n.label, this.check);
        labelVerdict.set(n.label, L);
      }
      const v = withLabel(n.pass, L);
      n.served = v.served;
      if (!v.served) {
        withheld++;
        if (v.secret) secretWithheld++;
      }
    }
    const resolver = new LinkResolver(notes);
    const byId = new Map<number, NoteMeta>();
    const withheldIds = new Set<number>();
    const served: NoteMeta[] = [];
    for (const { pass: _pass, ...n } of notes) {
      if (!n.served) {
        withheldIds.add(n.id);
        continue;
      }
      byId.set(n.id, n);
      served.push(n);
    }
    const out = new Map<number, number[]>();
    const into = new Map<number, number[]>();
    let unresolved = 0;
    for (const n of served) {
      const seen = new Set<number>();
      for (const target of n.links) {
        const to = resolver.resolve(target);
        if (to === null || !byId.has(to)) {
          // Unresolved, or the target is withheld: the edge is dropped (counted only when nothing matched).
          if (to === null) unresolved++;
          continue;
        }
        if (to === n.id || seen.has(to)) continue;
        seen.add(to);
        (out.get(n.id) ?? out.set(n.id, []).get(n.id)!).push(to);
        (into.get(to) ?? into.set(to, []).get(to)!).push(n.id);
      }
    }
    return { built: Date.now(), served, byId, withheldIds, label, resolver, out, into, withheld, secretWithheld, unresolved, scanned: notes.length, scanCapped };
  }

  // ---------------------------------------------------------------------------
  // Endpoints

  /** GET /app/api/graph (KTD5). */
  async graph(ws: WebWorkspace): Promise<DashboardAnswer> {
    return this.answer(ws, async (g) => {
      const ix = await this.index(g);
      const degree = (id: number) => new Set([...(ix.out.get(id) ?? []), ...(ix.into.get(id) ?? [])]).size;
      // The newest half first, then the highest degree (ties: newer), at most GRAPH_NODE_CAP.
      const half = Math.floor(GRAPH_NODE_CAP / 2);
      const pick = new Set(ix.served.slice(0, half).map((n) => n.id));
      if (ix.served.length > half) {
        const rest = ix.served.slice(half).map((n) => ({ n, d: degree(n.id) })).sort((a, b) => b.d - a.d || b.n.mtime - a.n.mtime);
        for (const { n } of rest) {
          if (pick.size >= GRAPH_NODE_CAP) break;
          pick.add(n.id);
        }
      }
      const nodes = ix.served.filter((n) => pick.has(n.id));
      const at = new Map(nodes.map((n, i) => [n.id, i]));
      const clusters: Array<{ label: string; scope: string; count: number }> = [];
      const clusterAt = new Map<string, number>();
      const scopeVotes = new Map<number, Map<string, number>>();
      for (const n of nodes) {
        let c = clusterAt.get(n.label);
        if (c === undefined) {
          c = clusters.length;
          clusterAt.set(n.label, c);
          clusters.push({ label: n.label, scope: n.scope, count: 0 });
          scopeVotes.set(c, new Map());
        }
        clusters[c]!.count++;
        const v = scopeVotes.get(c)!;
        v.set(n.scope, (v.get(n.scope) ?? 0) + 1);
      }
      for (const [c, v] of scopeVotes) clusters[c]!.scope = [...v].sort((a, b) => b[1] - a[1])[0]![0];
      const edges: Array<[number, number]> = [];
      for (const n of nodes) for (const to of ix.out.get(n.id) ?? []) {
        const j = at.get(to);
        if (j !== undefined) edges.push([at.get(n.id)!, j]);
      }
      const size = (d: number) => (d === 0 ? 0 : d <= 2 ? 1 : d <= 6 ? 2 : d <= 15 ? 3 : 4);
      return ok({
        workspace: ws.kind, generated_at: this.now().toISOString(),
        nodes: nodes.map((n) => {
          const d = degree(n.id);
          return { id: n.id, title: n.title, scope: n.scope, cluster: clusterAt.get(n.label)!, mtime: new Date(n.mtime).toISOString(), degree: d, size: size(d) };
        }),
        edges, clusters,
        counts: {
          served: ix.served.length, shown: nodes.length, scanned: ix.scanned, scan_capped: ix.scanCapped, node_cap: GRAPH_NODE_CAP,
          capped: ix.served.length > nodes.length || ix.scanCapped, unresolved_links: ix.unresolved,
        },
        withheld: ix.withheld,
      }, nodes.length, ix.withheld, ix.secretWithheld);
    });
  }

  /** The newest ingest runs (any importer), guarded as served: a run whose strings trip the wall is withheld and counted. */
  private async runs(db: Db, limit: number): Promise<{ runs: Row[]; withheld: number; secretWithheld: number }> {
    const rows = (await db.query<Row>(
      `SELECT importer, host, mode, status, started_at, finished_at, counts FROM zeusi.ingest_runs ORDER BY started_at DESC, id DESC LIMIT $1`, [limit])).rows;
    const view = rows.map((r) => ({
      importer: String(r['importer'] ?? ''), host: String(r['host'] ?? ''), mode: String(r['mode'] ?? ''), status: String(r['status'] ?? ''),
      started_at: isoDate(r['started_at']), finished_at: isoDate(r['finished_at']), counts: runCounts(r['counts']),
    }));
    const W = wallFilter(view, this.check);
    return { runs: W.kept, withheld: W.withheld, secretWithheld: W.secretWithheld };
  }

  /** GET /app/api/timeline (KTD6): served notes per UTC day by file_mtime over TIMELINE_DAYS, and the sync runs. */
  async timeline(ws: WebWorkspace): Promise<DashboardAnswer> {
    return this.answer(ws, async (g) => {
      const ix = await this.index(g);
      const now = this.now();
      const to = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
      const from = to - (TIMELINE_DAYS - 1) * 86_400_000;
      const counts = new Map<string, number>();
      for (const n of ix.served) if (n.mtime >= from && n.mtime < to + 86_400_000) counts.set(dayOf(n.mtime), (counts.get(dayOf(n.mtime)) ?? 0) + 1);
      const days: Array<{ day: string; notes: number }> = [];
      for (let t = from; t <= to; t += 86_400_000) days.push({ day: dayOf(t), notes: counts.get(dayOf(t)) ?? 0 });
      const R = await this.read(g.open, (db) => this.runs(db, 500));
      const runs = R.runs
        .filter((r) => r['started_at'] !== null && Date.parse(String(r['started_at'])) >= from)
        .map((r) => ({ at: r['finished_at'] ?? r['started_at'], importer: r['importer'], status: r['status'] }));
      return ok({ from: dayOf(from), to: dayOf(to), days, runs, withheld: R.withheld }, days.length, R.withheld, R.secretWithheld);
    });
  }

  /** GET /app/api/health (KTD7). */
  async health(ws: WebWorkspace): Promise<DashboardAnswer> {
    return this.answer(ws, (g) => this.read(g.open, async (db) => {
      const now = this.now();
      const R = await this.runs(db, 200);
      const counts = (await db.query<{ status: string; scope: string; n: number }>(
        `SELECT status, scope::text AS scope, count(*)::int AS n FROM zeusi.notes GROUP BY status, scope ORDER BY scope`)).rows;
      const notes = { total: 0, active: 0, deleted: 0 };
      const scopes = new Map<string, number>();
      for (const c of counts) {
        notes.total += Number(c.n);
        if (c.status === 'active') {
          notes.active += Number(c.n);
          scopes.set(c.scope, (scopes.get(c.scope) ?? 0) + Number(c.n));
        } else notes.deleted += Number(c.n);
      }
      const done = (r: Row) => r['status'] === 'ok' || r['status'] === 'ok_partial';
      const lastRun = R.runs[0] ?? null;
      // The vault importer is the sync that matters when it exists (KTD7); otherwise the newest good run of any importer.
      const vaultRuns = R.runs.filter((r) => r['importer'] === 'vault');
      const lastOk = (vaultRuns.length > 0 ? vaultRuns : R.runs).find((r) => done(r) && r['finished_at'] !== null) ?? null;
      const lastOkAt = lastOk ? new Date(String(lastOk['finished_at'])) : null;
      const sources = new Map<string, { importer: unknown; last_status: unknown; last_at: unknown; last_ok_at: unknown; runs: number }>();
      for (const r of R.runs) {
        const k = String(r['importer']);
        const e = sources.get(k) ?? { importer: r['importer'], last_status: r['status'], last_at: r['finished_at'] ?? r['started_at'], last_ok_at: null, runs: 0 };
        e.runs++;
        if (e.last_ok_at === null && done(r)) e.last_ok_at = r['finished_at'];
        sources.set(k, e);
      }
      const monthAgo = now.getTime() - 30 * 86_400_000;
      const quarantinedRecent = R.runs
        .filter((r) => r['started_at'] !== null && Date.parse(String(r['started_at'])) >= monthAgo)
        .reduce((a, r) => a + ((r['counts'] as Record<string, number>)['quarantined'] ?? 0), 0);
      // Each scope row as served: a row whose scope trips the guard is left out and counted in the request log (the
      // body's `withheld` counts sync runs, as the page says).
      const S = wallFilter([...scopes].map(([scope, active]) => ({ scope, active })), this.check);
      return ok({
        generated_at: now.toISOString(),
        badge: syncBadge(lastRun ? String(lastRun['status']) : null, lastOkAt, now),
        last_ok: lastOk && lastOkAt ? { ...lastOk, age_hours: Math.max(0, Math.round(((now.getTime() - lastOkAt.getTime()) / 3_600_000) * 10) / 10) } : null,
        last_run: lastRun,
        sources: [...sources.values()].slice(0, 8),
        notes,
        scopes: S.kept,
        quarantined_30d: quarantinedRecent,
        withheld: R.withheld,
      }, R.runs.length, R.withheld + S.withheld, R.secretWithheld + S.secretWithheld);
    }));
  }

  /**
   * GET /app/api/search?q= (KTD8): the MCP search function (sqlReadSource.search) with NO embeddings client (lexical):
   * the query-embedding cap is per process and shared with the assistants' searches. A hit is served only when its
   * chunk (heading, snippet as served, full text) passes the guard AND its note is served (in the index).
   */
  async search(ws: WebWorkspace, query: string): Promise<DashboardAnswer> {
    return this.answer(ws, async (g) => {
      const ix = await this.index(g);
      const r = await this.read(g.open, async (db): Promise<{ res: SearchResult; noteOf: Map<number, number> }> => {
        // No client: the ledger is never read or written (src/search.ts), so the dashboard spends nothing.
        const path = this.o.deps.queryLedgerPath ?? defaultLedgerPath(this.o.deps.home);
        const ledger = this.o.state ? (this.o.state.ledger ??= new QueryLedger(path)) : new QueryLedger(path);
        const res = await sqlReadSource(db, this.o.deps.searchFn ?? search).search({ db, query, limit: SEARCH_LIMIT, client: null, ledger, workspace: ws.kind === 'personal' ? 'personal' : 'work', ...(this.o.now ? { now: this.o.now } : {}) });
        const ids = res.hits.map((h) => h.chunkId);
        const noteOf = new Map<number, number>();
        if (ids.length > 0) {
          const rows = (await db.query<{ id: string; note_id: string | null }>(
            `SELECT id::bigint::text AS id, note_id::bigint::text AS note_id FROM zeusi.chunks WHERE id = ANY($1::bigint[])`, [ids])).rows;
          for (const x of rows) if (x.note_id !== null) noteOf.set(Number(x.id), Number(x.note_id));
        }
        return { res, noteOf };
      });
      let withheld = 0;
      let secretWithheld = 0;
      // One answer per note: its first matching chunk decides (a later chunk of a note already served or withheld is skipped).
      const seen = new Set<number>();
      const hits: Array<Record<string, unknown>> = [];
      for (const h of r.res.hits) {
        const noteId = r.noteOf.get(h.chunkId);
        // Not a note chunk (a fact, decision or episode): the dashboard lists notes.
        if (noteId === undefined || seen.has(noteId)) continue;
        const note = ix.byId.get(noteId);
        if (!note) {
          // Withheld by the note verdict: counted. Outside the index for another reason (newer than it, past the scan
          // cap): not served and not counted, as the graph does not show it either.
          if (ix.withheldIds.has(noteId)) {
            seen.add(noteId);
            withheld++;
          }
          continue;
        }
        const snippet = h.text.length > SNIPPET_CHARS ? `${h.text.slice(0, SNIPPET_CHARS - 1)}…` : h.text;
        const item = { heading: h.headingPath ?? null, snippet, text: h.text };
        const W = wallFilter([item], this.check);
        seen.add(noteId);
        if (W.withheld > 0) {
          // The chunk as served trips the guard: the note is withheld from this answer, counted once.
          withheld++;
          secretWithheld += W.secretWithheld;
          continue;
        }
        hits.push({ id: noteId, title: note.title, scope: note.scope, heading: item.heading, snippet, mtime: new Date(note.mtime).toISOString() });
      }
      // The query is not echoed: every string served is a checked one (the client knows what it asked).
      return ok({ mode: 'lexical', hits, withheld }, hits.length, withheld, secretWithheld);
    });
  }

  /** GET /app/api/note?id= : one active note, re-read and re-checked as served (KTD4), with its served neighbours. */
  async note(ws: WebWorkspace, id: number): Promise<DashboardAnswer> {
    return this.answer(ws, async (g) => {
      const ix = await this.index(g);
      const row = await this.read(g.open, async (db) => (await db.query<Row>(
        `SELECT id::bigint::text AS id, vault_path, title, scope::text AS scope, file_mtime, note_date::text AS note_date, frontmatter, body
           FROM zeusi.notes WHERE id = $1 AND status = 'active'`, [id])).rows[0] ?? null);
      if (!row) return { status: 404, body: { state: 'not_found' }, hits: 0, withheld: 0, secretWithheld: 0 };
      const body = String(row['body'] ?? '');
      const sb = servedBody(body);
      const title = String(row['title'] ?? '');
      const path = String(row['vault_path'] ?? '');
      const scope = String(row['scope'] ?? '');
      const links = storedNoteLinks(row['frontmatter'], body).slice(0, LINKS_PER_NOTE);
      const label = ix.label(path, scope);
      const v = noteVerdict({ title, path, scope, body, served_body: sb.text, links }, label, this.check);
      // The index's verdict counts too (a note withheld when the index was built stays withheld until it is rebuilt).
      if (!v.served || ix.withheldIds.has(id)) {
        return { status: 200, body: { state: 'withheld', withheld: 1 }, hits: 0, withheld: 1, secretWithheld: v.secret ? 1 : 0 };
      }
      const ref = (to: number) => {
        const m = ix.byId.get(to);
        return m ? { id: m.id, title: m.title, scope: m.scope } : null;
      };
      // Resolved by the one resolver: a served target is a node, an unresolved one stays text (it was checked with the
      // note), a self link is skipped and a link to a withheld note is dropped (KTD4).
      const outLinks: Array<{ target: string; id: number | null; title?: string; scope?: string }> = [];
      for (const target of links) {
        if (outLinks.length >= 50) break;
        const to = ix.resolver.resolve(target);
        if (to === null) outLinks.push({ target, id: null });
        else if (to !== id) {
          const m = ref(to);
          if (m) outLinks.push({ target, ...m });
        }
      }
      const backlinks = (ix.into.get(id) ?? []).map(ref).filter((x) => x !== null).slice(0, 50);
      return ok({
        note: {
          id, title, path, scope, cluster: label, mtime: isoDate(row['file_mtime']), note_date: (row['note_date'] as string | null) ?? null,
          body: sb.text, body_truncated: sb.truncated, links: outLinks, backlinks,
        },
      }, 1, 0, 0);
    });
  }
}

/** The numbers of an ingest run's counts (never its by_scope / by_rule keys). */
function runCounts(v: unknown): Record<string, number> {
  const c = v && typeof v === 'object' && !Array.isArray(v) ? v as Record<string, unknown> : {};
  const out: Record<string, number> = {};
  for (const k of ['inserted', 'updated', 'skipped', 'quarantined', 'deleted', 'errors'] as const) {
    const n = c[k];
    out[k] = typeof n === 'number' && Number.isFinite(n) && n >= 0 ? Math.round(n) : 0;
  }
  return out;
}
