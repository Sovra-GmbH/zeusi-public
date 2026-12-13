// The sealed read source (C7b + C7c, docs/plans/2026-11-19-c7-read-path.md KTD7, KTD9, KTD11): the ReadSource of a
// workspace on the sealed read route (src/read-route.ts). ONE algorithm for every read tool:
//
//   1. the tool's transaction: BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY (one snapshot for the coverage
//      check, the visibility metadata and the served rows), as the workspace read role (SELECT only);
//   2. the database's coverage of the five tables and the manifest generation (numbers only); a row of another
//      key_version than this request's proof refuses the call (WORKSPACE_READ_CHANGING);
//   3. the B1 cache (src/b1-cache.ts) with this request's wrap proof; on a miss the persisted index is opened, or
//      built from rows (both shapes) when it is missing, does not open or does not match;
//   4. visibility from the database, metadata only: decisions_current / facts_current ids with their plain
//      metadata, active note ids, chunk scope; the 0001 views stay the one owner of "current";
//   5. the answer in memory: the lexer (src/b1-lexer.ts, Postgres `simple` parity) over the index; the same
//      ordering, ties and limits as the SQL; one in-memory rule for "this note is the source of that uri" (both
//      row shapes; the database gets note ids only);
//   6. the served chunk rows are fetched by id and opened (openedRow; a tag failure fails the call closed).
//
// No query, task, term, uri or other user text is ever a statement text or parameter here: parameters are
// ids, scopes, kinds, caps, `days` and key_version. Nothing is written (no INSERT / UPDATE / DELETE, no nextval,
// no index persist: a rebuilt index lives in the cache until the next sealed write persists it). No embeddings
// API client is ever called.
//
// Meaning search (docs/plans/2026-12-04-local-semantic-personal.md KTD11): with the route's local embedder on, search
// fills up to 32 passages that lack a vector into the leased packed copy (rows opened with this request's key; in
// memory only, written only while the proof is live), embeds the query in-process, ranks the packed vectors and
// serves the hits through the SAME row fetch as word hits (scope filter, by id, openedRow), then the same wall and
// guard. Hybrid when `hybrid` is true (zeusi_search's default): meaning top 50 + word top 50, RRF k = 60 (search.ts
// rrfFuse); meaning-only when false. When it cannot run, word search with a notice (src/local-embed-copy.ts).
// Decisions stay word-matched.

import { aboutHit, type AboutHit, type AboutSection } from './about.ts';
import { CacheVersionChanged } from './b1-cache.ts';
import {
  chunksOf, dbCoverage, loadPacked, manifestGeneration, positionsOf, recordsOf, termIndex,
  type DecisionEntry, type FactEntry, type IndexRecords, type LinkEntry, type NoteEntry, type Packed,
} from './b1-index.ts';
import {
  MEANING_NONE_INDEXED_NOTICE, MEANING_OFF_NOTICE, MEANING_QUERY_FAILED_NOTICE, MEANING_UNAVAILABLE_NOTICE, meaningPartialNotice, meaningQueryTooLongNotice,
} from './local-embed-copy.ts';
import { LOCAL_EMBED_BOUNDS, passageInput, scoreQ, type LocalEmbedder } from './local-embed.ts';
import { LOCAL_EMBED_DIMS } from './local-embed-model.ts';
import { lookupOf, queryLexemes, toTsvector, tsMatch, tsRankCd, websearchToTsquery, type TsQuery } from './b1-lexer.ts';
import { MAX_CANDIDATES, TERM_MIN, tokens, type CandidateRow } from './context-for-task.ts';
import type { Db } from './db.ts';
import { hasDecisionLinks, linksOf, MAX_LINKS, type DecisionLinkItem, type LinkTargetKind } from './decision-links.ts';
import { LIFECYCLE_KEYS, LOCK_NOTES_CAP, resolveLockLifecycle, type LockNoteInput } from './lock-lifecycle.ts';
import { emptinessCounts, noteLockItemCount, onboardingCounts } from './onboarding.ts';
import { ReadRouteRefused, WORKSPACE_PERSON_HANDLE_SQL, type ReadRoute, type ReadSource, type SearchCoverage } from './read-route.ts';
import {
  assertReadOnlySession, HYBRID_DEPTH, PHRASE_MIN_CHARS, phraseText, QUERY_CAPS, rrfFuse, searchArgs, type DecisionHit, type SearchHit, type SearchResult,
} from './search.ts';
import { openedRow, RowKeyVersionMismatch } from './workspace-seal.ts';

type Row = Record<string, unknown>;
type SealedRoute = Extract<ReadRoute, { kind: 'sealed' }>;

const iso = (v: unknown): string | null => (v === null || v === undefined ? null : new Date(v as string).toISOString());
const ms = (v: unknown): number => new Date(v as string).getTime();

/** Postgres `\s` (ASCII white space) runs to one space, after lower(): the phrase fallback's haystack. */
function phraseHay(s: string): string {
  return s.toLowerCase().replace(/[ \t\n\v\f\r]+/g, ' ');
}
/** regexp_split_to_array(lower(x), '[^[:alnum:]]+') (context_for_task, parity class: ASCII). */
function alnumSplit(s: string): string[] {
  return s.toLowerCase().split(/[^\p{L}\p{N}]+/u);
}
/** btrim(regexp_replace(lower(a), '[^[:alnum:]]+', ' ', 'g')). */
function alnumNorm(s: string): string {
  return s.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, ' ').replace(/^ +| +$/g, '');
}
/** split_part(uri, '#', 1). */
const uriBase = (u: string) => u.split('#')[0]!;
/** substr(x, 7) in characters. */
const substr7 = (x: string) => [...x].slice(6).join('');

/** Map any failure of the sealed route to its served class: a key_version change -> changing; else the error. */
function classify(e: unknown): never {
  if (e instanceof RowKeyVersionMismatch || e instanceof CacheVersionChanged) throw new ReadRouteRefused('changing');
  throw e;
}

/** Rank chunks of the packed index for a query: every matching chunk ordinal with its ts_rank_cd, best first, ties by id. */
export function rankChunks(p: Packed, q: TsQuery): Array<{ id: number; score: number }> {
  if (q === null) return [];
  const words = queryLexemes(q);
  const tix = new Map(words.map((w) => [w, termIndex(p, w)] as const));
  const lookupAt = (ord: number) => (w: string) => {
    const t = tix.get(w);
    return t === undefined || t < 0 ? undefined : positionsOf(p, t, ord);
  };
  const cands = new Set<number>();
  if (tsMatch(() => undefined, q)) for (let i = 0; i < p.chunkIds.length; i++) cands.add(i);
  else for (const t of tix.values()) if (t >= 0) for (const ord of chunksOf(p, t)) cands.add(ord);
  const out: Array<{ id: number; score: number }> = [];
  for (const ord of cands) {
    const lk = lookupAt(ord);
    if (tsMatch(lk, q)) out.push({ id: p.chunkIds[ord]!, score: tsRankCd(lk, q) });
  }
  return out.sort((a, b) => b.score - a.score || a.id - b.id);
}

/**
 * Rank the packed copy's meaning vectors against a unit query vector (KTD5: scale x dot), best first, ties by id.
 * Only chunks with a vector take part.
 */
export function rankVectors(p: Packed, q: Float32Array): Array<{ id: number; score: number }> {
  const out: Array<{ id: number; score: number }> = [];
  for (let i = 0; i < p.vecHas.length; i++) {
    if (p.vecHas[i] === 1) out.push({ id: p.chunkIds[i]!, score: scoreQ(p.vecQ, i * LOCAL_EMBED_DIMS, p.vecScale[i]!, q) });
  }
  return out.sort((a, b) => b.score - a.score || a.id - b.id);
}

/**
 * The meaning-ranked passages one search may fetch (best first): the row fetch reads 50 per statement and skips another
 * scope, so a scoped query that matches few passages stops after 20 statements, not after every passage of the
 * workspace. A passage ranked below this is never a meaning hit; word search still finds it in hybrid mode.
 */
export const MEANING_CANDIDATES = 1000;

/** Passages of the packed copy, and those with a meaning vector (numbers only). */
export function meaningCoverage(p: Packed): SearchCoverage {
  let indexed = 0;
  for (let i = 0; i < p.vecHas.length; i++) indexed += p.vecHas[i]!;
  return { passages: p.chunkIds.length, indexed };
}

/** The ReadSource of one tool call on the sealed route (one per call: its index lease ends with the proof). */
export function sealedReadSource(db: Db, route: SealedRoute): ReadSource {
  const { proof, cache } = route;
  // Meaning search is on for this call when the route carries an embedder whose state is on (KTD3).
  const embed: LocalEmbedder | null = route.embed && route.embed.state() === 'on' ? route.embed : null;
  const log = route.log ?? ((line: string) => { process.stderr.write(`${line}\n`); });
  let index: Promise<{ packed: Packed }> | null = null;
  let recs: { all: IndexRecords; notes: Map<number, NoteEntry>; facts: Map<number, FactEntry>; decisions: Map<number, DecisionEntry> } | null = null;

  /** Steps 2-3: the coverage check and the cached (or loaded) index of this request's key_version. */
  const ensure = () => {
    index ??= (async () => {
      const kv = proof.keyVersion;
      const { coverage, otherKeyVersion } = await dbCoverage(db, kv);
      if (otherKeyVersion > 0) throw new ReadRouteRefused('changing');
      const generation = await manifestGeneration(db, kv);
      const packed = await cache.use(proof, { generation, coverage }, (key) => loadPacked(db, key, coverage, embed ? { embedder: embed.id } : undefined)).catch(classify);
      return { packed };
    })();
    return index;
  };
  const records = async () => {
    if (!recs) {
      const all = recordsOf((await ensure()).packed);
      recs = {
        all, notes: new Map(all.notes.map((n) => [n.id, n])), facts: new Map(all.facts.map((f) => [f.id, f])),
        decisions: new Map(all.decisions.map((d) => [d.id, d])),
      };
    }
    return recs;
  };
  const need = <T>(v: T | undefined): T => {
    if (v === undefined) throw new Error('the workspace index does not cover a visible row');
    return v;
  };

  /**
   * KTD11, one rule for both row shapes: the ACTIVE note whose source_uri equals the uri without its #fragment
   * and whose vault_path is that uri or the uri minus its 6-character scheme (sourceNoteJoin), highest id.
   * The database is asked for note ids only.
   */
  const notesForUris = async (uris: readonly string[]): Promise<Map<string, { note: NoteEntry; sourceTs: string } | null>> => {
    const r = await records();
    const out = new Map<string, { note: NoteEntry; sourceTs: string } | null>();
    const want = new Map<string, NoteEntry[]>();
    for (const u of uris) {
      const base = uriBase(u);
      if (want.has(base)) continue;
      want.set(base, r.all.notes.filter((n) => n.sourceUri === base && (n.vaultPath === base || n.vaultPath === substr7(base))));
    }
    const ids = [...new Set([...want.values()].flat().map((n) => n.id))];
    const active = new Map<number, unknown>();
    if (ids.length > 0) {
      for (const row of (await db.query<{ id: number; source_ts: unknown }>(
        `SELECT n.id::int AS id, n.source_ts FROM zeusi.notes n WHERE n.status = 'active' AND n.id = ANY($1::bigint[])`, [ids])).rows) active.set(Number(row.id), row.source_ts);
    }
    for (const [base, cands] of want) {
      const best = cands.filter((n) => active.has(n.id)).sort((a, b) => b.id - a.id)[0];
      out.set(base, best ? { note: best, sourceTs: iso(active.get(best.id))! } : null);
    }
    return out;
  };

  /** LINK_COLS of one decision (linked_repo from the index, linked_pr plain, the source note). */
  const linkCols = (d: DecisionEntry, linkedPr: unknown, sn: { note: NoteEntry; sourceTs: string } | null | undefined): Row => ({
    linked_repo: d.linkedRepo, linked_pr: linkedPr ?? null,
    ...(sn ? { sn_uri: sn.note.sourceUri, sn_title: sn.note.title, sn_ts: sn.sourceTs } : { sn_uri: null, sn_title: null, sn_ts: null }),
  });

  const decisionLinks = async (ids: readonly number[]): Promise<Map<number, DecisionLinkItem[]>> => {
    const out = new Map<number, DecisionLinkItem[]>();
    if (ids.length === 0 || !(await hasDecisionLinks(db))) return out;
    const r = await records();
    const want = new Set(ids.map(Number));
    const per = new Map<number, LinkEntry[]>();
    for (const l of r.all.links) if (want.has(l.decisionId)) per.set(l.decisionId, [...(per.get(l.decisionId) ?? []), l]);
    const chosen = [...per.entries()].sort(([a], [b]) => a - b).flatMap(([, ls]) => ls.sort((a, b) => a.id - b.id).slice(0, MAX_LINKS));
    const notes = await notesForUris(chosen.filter((l) => l.targetKind === 'note').map((l) => l.targetUri));
    for (const l of chosen) {
      const sn = l.targetKind === 'note' ? notes.get(uriBase(l.targetUri)) : null;
      const item: DecisionLinkItem = sn
        ? { target_kind: l.targetKind as LinkTargetKind, target_uri: l.targetUri, resolved: true, title: sn.note.title }
        : { target_kind: l.targetKind as LinkTargetKind, target_uri: l.targetUri, resolved: false };
      out.set(l.decisionId, [...(out.get(l.decisionId) ?? []), item]);
    }
    return out;
  };

  /** The current decisions (metadata from decisions_current, content from the index), optionally of one scope. */
  const currentDecisions = async (scope: string | null, extra = '', params: unknown[] = []) => {
    const r = await records();
    const rows = (await db.query<Row>(
      `SELECT d.id::int AS id, d.kind::text AS kind, p.handle AS who, d.said_at, d.exact_words_verbatim, d.expires_at, d.scope::text AS scope,
              d.source_ts, d.linked_pr
       FROM zeusi.decisions_current d LEFT JOIN zeusi.people p ON p.id = d.who_id
       WHERE ($1::text IS NULL OR d.scope::text = $1::text)${extra}`, [scope, ...params])).rows;
    return rows.map((m) => ({ m, d: need(r.decisions.get(Number(m['id']))) }));
  };

  const lockLifecycle = async (now: Date) => {
    const r = await records();
    const cands = r.all.notes.filter((n) => n.fm !== null && LIFECYCLE_KEYS.some((k) => Object.prototype.hasOwnProperty.call(n.fm, k)));
    const rows = cands.length === 0 ? [] : (await db.query<{ id: number; scope: string; source_ts: unknown }>(
      `SELECT n.id::int AS id, n.scope::text AS scope, n.source_ts FROM zeusi.notes n
       WHERE n.status = 'active' AND n.id = ANY($1::bigint[]) ORDER BY n.source_ts DESC, n.id DESC LIMIT $2`,
      [cands.map((n) => n.id), LOCK_NOTES_CAP + 1])).rows;
    const capped = rows.length > LOCK_NOTES_CAP;
    const notes: LockNoteInput[] = rows.slice(0, LOCK_NOTES_CAP).map((x) => {
      const n = need(r.notes.get(Number(x.id)));
      const fm = n.fm ?? {};
      return {
        noteId: n.id, vaultPath: n.vaultPath, title: n.title, scope: String(x.scope), sourceUri: n.sourceUri, sourceTs: iso(x.source_ts)!,
        locks: fm['locks'] ?? null, supersedes: fm['supersedes'] ?? null, lockUntil: fm['lock_until'] ?? null, until: fm['until'] ?? null,
        standingLocks: fm['standing_locks'] ?? null,
      };
    });
    return { ...resolveLockLifecycle(notes, now), capped };
  };

  const factRows = async (kind: string, cap: number, withId: boolean) => {
    const r = await records();
    const rows = (await db.query<Row>(
      `SELECT f.id::bigint::text AS id, f.scope::text AS scope, f.source_ts FROM zeusi.facts_current f
       WHERE f.kind = $1 ORDER BY f.source_ts DESC, f.id DESC LIMIT $2`, [kind, cap])).rows;
    return rows.map((m) => {
      const f = need(r.facts.get(Number(m['id'])));
      return { ...(withId ? { id: m['id'] } : {}), subject: f.subject, text: f.text, scope: m['scope'], source_uri: f.sourceUri, source_ts: m['source_ts'] };
    });
  };

  /**
   * The served chunk hits of a ranked list, word or meaning (ONE rule): fetched by id with the scope filter (another
   * scope, or a row gone under this snapshot, is skipped), opened with this request's key, up to `depth`.
   */
  const servedHits = async (ranked: ReadonlyArray<{ id: number; score: number }>, depth: number, which: 'vector' | 'lexical', scope: string | null): Promise<SearchHit[]> => {
    const key = proof.key;
    const hits: SearchHit[] = [];
    const batch = Math.max(depth, 50);
    for (let i = 0; i < ranked.length && hits.length < depth; i += batch) {
      const slice = ranked.slice(i, i + batch);
      const rows = new Map((await db.query<Row>(
        `SELECT c.id::bigint AS id, c.scope::text AS scope, c.source_ts, c.key_version, c.heading_path, c.text, c.source_uri,
                c.heading_path_ct, c.text_ct, c.source_uri_ct
         FROM zeusi.chunks c WHERE c.id = ANY($1::bigint[]) AND ($2::text IS NULL OR c.scope::text = $2::text)`,
        [slice.map((h) => h.id), scope])).rows.map((r) => [Number(r['id']), r]));
      for (const h of slice) {
        const r = rows.get(h.id);
        if (!r) continue; // another scope (or gone under this snapshot)
        let v: Row;
        try {
          v = openedRow(key, 'chunks', r, ['heading_path', 'text', 'source_uri']);
        } catch (e) {
          classify(e);
        }
        const rank = hits.length + 1;
        hits.push({
          chunkId: h.id, sourceUri: String(v['source_uri']), sourceTs: iso(r['source_ts'])!, scope: String(r['scope']),
          headingPath: (v['heading_path'] as string | null) ?? null, text: String(v['text']), score: h.score,
          ranks: which === 'vector' ? { vector: rank } : { lexical: rank },
        });
        if (hits.length >= depth) break;
      }
    }
    return hits;
  };

  /**
   * KTD11 step 1: embed up to readFillMax passages of the leased copy that lack a vector (newest first, within
   * readFillMs), from rows opened with this request's key. Memory only (SELECT only, nothing persisted); a result is
   * written into the copy only while this request's proof is live, and its transient array is zero-filled either way.
   * A row that does not open is skipped (review r1 P2-1): it gets no vector, so it is never a meaning hit, and as a
   * word hit it still fails closed in servedHits. One line with a code and a count, never text, a query or a vector.
   */
  const fill = async (packed: Packed, e: LocalEmbedder): Promise<void> => {
    if (packed.embedder !== e.id || packed.vecHas.length !== packed.chunkIds.length) return;
    const ords: number[] = [];
    for (let i = packed.vecHas.length - 1; i >= 0 && ords.length < LOCAL_EMBED_BOUNDS.readFillMax; i--) if (packed.vecHas[i] === 0) ords.push(i);
    if (ords.length === 0) return;
    const rows = new Map((await db.query<Row>(
      `SELECT c.id::bigint AS id, c.note_id::bigint AS note_id, c.key_version, c.heading_path, c.text, c.heading_path_ct, c.text_ct
       FROM zeusi.chunks c WHERE c.id = ANY($1::bigint[])`, [ords.map((i) => packed.chunkIds[i]!)])).rows.map((r) => [Number(r['id']), r]));
    const notes = (await records()).notes;
    const key = proof.key;
    const inputs: string[] = [];
    const at: number[] = [];
    let skipped = 0;
    let code: 'open' | 'key-version' = 'open';
    for (const ord of ords) {
      const r = rows.get(packed.chunkIds[ord]!);
      const n = r ? notes.get(Number(r['note_id'])) : undefined;
      if (!r || !n) continue;
      let v: Row;
      try {
        v = openedRow(key, 'chunks', r, ['heading_path', 'text']);
      } catch (err) {
        skipped++;
        if (err instanceof RowKeyVersionMismatch) code = 'key-version';
        continue;
      }
      inputs.push(passageInput(n.title, (v['heading_path'] as string | null) ?? null, String(v['text'])));
      at.push(ord);
    }
    if (skipped > 0) log(`zeusi-mcp: meaning fill skipped ${skipped} passage(s) that did not open (${code}); they get no meaning index.`);
    if (inputs.length === 0) return;
    const out = await e.embedPassages(inputs, LOCAL_EMBED_BOUNDS.readFillMs);
    out.vectors.forEach((v, k) => {
      if (typeof v === 'string') return;
      if (!proof.disposed) {
        const ord = at[k]!;
        packed.vecQ.set(v.q, ord * LOCAL_EMBED_DIMS);
        packed.vecScale[ord] = v.scale;
        packed.vecHas[ord] = 1;
      }
      v.q.fill(0);
    });
  };

  /** KTD11 steps 1-3: the meaning-ranked list and its coverage, or the notice that says why word search runs instead. */
  const meaningRanked = async (packed: Packed, query: string): Promise<{ ranked: Array<{ id: number; score: number }>; coverage: SearchCoverage } | { notice: string }> => {
    if (!route.embed || route.embed.state() === 'off') return { notice: MEANING_OFF_NOTICE };
    if (!embed || embed.state() !== 'on' || packed.embedder !== embed.id) return { notice: MEANING_UNAVAILABLE_NOTICE };
    // The query cap every route shares (src/search.ts): a longer query is word-matched only.
    if ([...query].length > QUERY_CAPS.maxQueryChars) return { notice: meaningQueryTooLongNotice(QUERY_CAPS.maxQueryChars) };
    await fill(packed, embed);
    const coverage = meaningCoverage(packed);
    if (coverage.indexed === 0) return { notice: MEANING_NONE_INDEXED_NOTICE };
    const q = await embed.embedQuery(query);
    if (!(q instanceof Float32Array)) return { notice: q === 'error' ? MEANING_QUERY_FAILED_NOTICE : MEANING_UNAVAILABLE_NOTICE };
    try {
      return { ranked: rankVectors(packed, q).slice(0, MEANING_CANDIDATES), coverage };
    } finally {
      q.fill(0);
    }
  };

  const decisionMatch = (query: string) => {
    const phrase = [...query.trim()].length >= PHRASE_MIN_CHARS ? phraseText(query) : null;
    const q = websearchToTsquery(query);
    return (d: DecisionEntry) => {
      const v = lookupOf(toTsvector(`${d.exactWords} ${d.appliesTo.join(' ')}`));
      const ph = phrase !== null && (phraseHay(d.exactWords).includes(phrase) || d.appliesTo.some((a) => phraseHay(a).includes(phrase)));
      return { phrase: ph, fmatch: tsMatch(v, q), fts: tsRankCd(v, q) };
    };
  };

  const source: ReadSource = {
    begin: () => db.exec('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY'),
    end: async () => {
      await db.exec('ROLLBACK').catch(() => {});
    },
    factRules: (cap) => factRows('rule', cap, true),
    facts: (kind, cap) => factRows(kind, cap, false),
    lockLifecycle,
    recentDecisions: async (days, cap) => {
      const rows = (await currentDecisions(null, ` AND d.said_at >= now() - make_interval(days => $2::int)`, [days]))
        .sort((a, b) => ms(b.m['said_at']) - ms(a.m['said_at']) || Number(b.m['id']) - Number(a.m['id'])).slice(0, cap);
      const sn = await notesForUris(rows.map((x) => x.d.sourceUri));
      return rows.map(({ m, d }) => ({
        ...m, exact_words: d.exactWords, applies_to: d.appliesTo, source_uri: d.sourceUri, ...linkCols(d, m['linked_pr'], sn.get(uriBase(d.sourceUri))),
      }));
    },
    decisionLinks,
    emptiness: (scope) => emptinessCounts(db, scope),
    knowsPerson: async () => (await db.query<{ n: number }>(WORKSPACE_PERSON_HANDLE_SQL.sql, [...WORKSPACE_PERSON_HANDLE_SQL.params])).rows[0]?.n === 1,

    search: async (o): Promise<SearchResult & { coverage?: SearchCoverage }> => {
      const { query, limit, scope } = searchArgs(o);
      await assertReadOnlySession(db);
      await db.exec('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
      try {
        const { packed } = await ensure();
        const lexical = rankChunks(packed, websearchToTsquery(query));
        const meaning = await meaningRanked(packed, query);
        let mode: SearchResult['mode'];
        let hits: SearchHit[];
        let notice: string | undefined;
        let coverage: SearchCoverage | undefined;
        if ('notice' in meaning) {
          mode = 'lexical';
          hits = await servedHits(lexical, limit, 'lexical', scope);
          notice = meaning.notice;
        } else {
          coverage = meaning.coverage;
          if (o.hybrid) { // the same mode rule as search() (src/search.ts); zeusi_search passes DEFAULT_SEARCH_HYBRID = true when absent
            mode = 'hybrid';
            hits = rrfFuse(await servedHits(meaning.ranked, HYBRID_DEPTH, 'vector', scope), await servedHits(lexical, HYBRID_DEPTH, 'lexical', scope)).slice(0, limit);
          } else {
            mode = 'vector';
            hits = await servedHits(meaning.ranked, limit, 'vector', scope);
          }
          if (coverage.indexed < coverage.passages) notice = meaningPartialNotice(coverage.indexed, coverage.passages);
        }
        const match = decisionMatch(query);
        const scored = (await currentDecisions(scope)).map((x) => ({ ...x, ...match(x.d) })).filter((x) => x.phrase || x.fmatch)
          .map((x) => ({ ...x, s: x.fts + (x.phrase ? 1 : 0) }))
          .sort((a, b) => b.s - a.s || ms(b.m['said_at']) - ms(a.m['said_at']) || Number(b.m['id']) - Number(a.m['id'])).slice(0, limit);
        const links = await decisionLinks(scored.map((x) => Number(x.m['id'])));
        const sn = await notesForUris(scored.map((x) => x.d.sourceUri));
        const decisions: DecisionHit[] = scored.map(({ m, d, s, phrase }) => ({
          type: 'decision', decisionId: Number(m['id']), kind: String(m['kind']), who: (m['who'] as string | null) ?? null, saidAt: iso(m['said_at'])!,
          exactWords: d.exactWords, exactWordsVerbatim: Boolean(m['exact_words_verbatim']), appliesTo: d.appliesTo, scope: String(m['scope']),
          sourceUri: d.sourceUri, sourceTs: iso(m['source_ts'])!, score: s, match: phrase ? 'phrase' : 'fulltext',
          links: linksOf(linkCols(d, m['linked_pr'], sn.get(uriBase(d.sourceUri))), links.get(Number(m['id']))),
        }));
        return { mode, hits, decisions, ...(notice !== undefined ? { notice } : {}), ...(coverage ? { coverage } : {}) };
      } finally {
        await db.exec('ROLLBACK').catch(() => {});
      }
    },

    about: async (query, limit, sections) => sealedAbout(query, limit, sections),

    taskCandidates: async (terms, task, scope): Promise<CandidateRow[]> => {
      if (terms.length === 0) return [];
      const normTask = tokens(task).join(' ');
      const pad = ` ${normTask} `;
      const rows = (await currentDecisions(scope)).map((x) => {
        const toks = new Set(alnumSplit(`${x.d.exactWords} ${x.d.appliesTo.join(' ')}`));
        const nTerms = new Set(terms.filter((t) => toks.has(t))).size;
        const aHit = x.d.appliesTo.some((a) => {
          const na = alnumNorm(a);
          return [...na].length >= TERM_MIN && pad.includes(` ${na} `);
        });
        return { ...x, nTerms, aHit };
      }).filter((x) => x.nTerms > 0 || x.aHit)
        .sort((a, b) => b.nTerms - a.nTerms || ms(b.m['said_at']) - ms(a.m['said_at']) || Number(b.m['id']) - Number(a.m['id'])).slice(0, MAX_CANDIDATES);
      const links = await decisionLinks(rows.map((x) => Number(x.m['id'])));
      const sn = await notesForUris(rows.map((x) => x.d.sourceUri));
      return rows.map(({ m, d }) => ({
        id: Number(m['id']), kind: String(m['kind']), who: (m['who'] as string | null) ?? null, saidAt: iso(m['said_at'])!,
        exactWords: d.exactWords, exactWordsVerbatim: Boolean(m['exact_words_verbatim']), appliesTo: d.appliesTo, expiresAt: iso(m['expires_at']),
        scope: String(m['scope']), sourceUri: d.sourceUri, sourceTs: iso(m['source_ts'])!,
        links: linksOf(linkCols(d, m['linked_pr'], sn.get(uriBase(d.sourceUri))), links.get(Number(m['id']))),
      }));
    },

    onboarding: (scope, now) => onboardingCounts(db, scope, undefined, now, {
      lockLifecycle,
      noteLockItems: async (sc, cap) => {
        const r = await records();
        const cands = r.all.notes.filter((n) => n.fm !== null && Object.prototype.hasOwnProperty.call(n.fm, 'locks'));
        const active = cands.length === 0 ? [] : (await db.query<{ id: number }>(
          `SELECT n.id::int AS id FROM zeusi.notes n WHERE n.status = 'active' AND n.id = ANY($1::bigint[]) AND ($2::text IS NULL OR n.scope::text = $2::text)`,
          [cands.map((n) => n.id), sc])).rows;
        const total = active.reduce((a, x) => a + noteLockItemCount(need(r.notes.get(Number(x.id))).fm?.['locks']), 0);
        const n = Math.min(total, cap + 1);
        return { n: Math.min(n, cap), capped: n > cap };
      },
    }),
  };
  // Every entry point maps a key_version change to the served refusal (CHANGING); anything else fails closed.
  const guarded = {} as ReadSource;
  for (const [k, fn] of Object.entries(source) as Array<[keyof ReadSource, (...a: unknown[]) => Promise<unknown>]>) {
    (guarded as unknown as Record<string, unknown>)[k] = (...a: unknown[]) => fn(...a).catch(classify);
  }
  return guarded;
}

/**
 * zeusi_search `about` on the sealed route: src/about.ts searchAbout's rule in memory (the query never reaches
 * Postgres): to_tsvector(heading \n body) @@ websearch_to_tsquery, or the whitespace-normalised lower-case
 * substring (>= 3 characters); ordered by (phrase ? 1 : 0) + ts_rank_cd, then section order.
 */
export function sealedAbout(query: string, limit: number, sections: readonly AboutSection[]): AboutHit[] {
  const q = query.trim();
  if (q === '') return [];
  const phrase = [...q].length >= 3 ? q.toLowerCase().replace(/\s+/g, ' ') : null;
  const tq = websearchToTsquery(q);
  const out: Array<{ i: number; s: number }> = [];
  sections.forEach((sec, i) => {
    const doc = `${sec.heading}\n${sec.body}`;
    const v = lookupOf(toTsvector(doc));
    const like = phrase !== null && phraseHay(doc).includes(phrase);
    if (tsMatch(v, tq) || like) out.push({ i, s: (like ? 1 : 0) + tsRankCd(v, tq) });
  });
  return out.sort((a, b) => b.s - a.s || a.i - b.i).slice(0, limit).map((x) => aboutHit(sections[x.i]!));
}
