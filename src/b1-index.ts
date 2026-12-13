// The B1 index of an encrypted workspace (C7a, docs/plans/2026-11-19-c7-read-path.md KTD5, KTD6, KTD8; parent
// plan docs/plans/2026-11-18-zeusi-workspace-encryption.md §2.2, §3B; C0 docs/plans/2026-11-18-c0-results.md §2).
//
// What it holds, built ONLY from opened rows (openedRow, src/workspace-seal.ts; one rule for both row shapes):
//   note      id, title, vault_path, source_uri and the lifecycle frontmatter keys (src/lock-lifecycle.ts
//             LIFECYCLE_KEYS + standing_locks), nothing of the body;
//   chunk     id, note id and the lexemes of coalesce(heading_path,'') || ' ' || text WITH positions
//             (src/b1-lexer.ts), never the chunk text (snippets come from opening the served rows);
//   fact      id, subject, text, source_uri;   decision  id, exact_words, applies_to, source_uri, linked_repo;
//   link      id, decision id, target kind, target uri.
// Visibility (note status, chunk scope, decisions_current / facts_current, expiry) is NEVER taken from here:
// the read path asks the database for it in the request (KTD7).
//
// Storage: tenant table <schema>.b1_index (src/tenant-overlay.ts b1IndexStatements), one key_version at a time:
//   manifest  (shard_no 0)  sealed JSON: generation, coverage (per table: row count, max id, sum of ids), the
//                           listed base shards and segments with their generation and plain size;
//   base      (shard_no n)  notes + chunks of note ids [500n, 500n+500); facts / decisions / links in their own
//                           number ranges (RECORD_SHARD_BASE);
//   segment   (shard_no n)  ONE per sealed write transaction: that transaction's entries plus tombstones.
// Every object is sealed under C1's index AAD (tenant, kind, object number, key_version) by WorkspaceKey.sealIndex,
// and carries a plain header (kind, number, generation, key_version) checked against its row and the manifest
// after opening, so a copied, renumbered, replayed or foreign object never loads (the read path rebuilds).
// Compaction (more than COMPACT_SEGMENTS segments or COMPACT_BYTES of segment plaintext) merges the segments
// into the base shards they touch, in the same transaction, under the same lock.
//
// Write side (KTD8): b1IndexHook(key) is the IndexHook of the sealed write route (an IndexHookFactory). The C6
// call sites tell it which ids a transaction wrote / removed; at beforeCommit (index lock held, src/write-route.ts
// sealedTx) it reads those rows back, opens them, and appends one segment, after checking that the stored
// coverage plus this transaction's delta equals the database's (one aggregate statement). A mismatch (a writer
// that bypassed the hook) or a missing / unopenable manifest rebuilds the whole index from rows instead.
//
// Read side: loadPacked() opens the manifest and every listed object, checks coverage against the database and
// packs the result; anything that does not open or does not match -> buildPacked() from rows (read role, SELECT
// only, nothing written). The packed form is Buffers and typed arrays only (C0: never a JS Map of terms).
//
// Meaning vectors (docs/plans/2026-12-04-local-semantic-personal.md KTD5-KTD9): a chunk's local-model vector (int8 +
// one scale + the 16-byte digest of the passage input it came from) lives ONLY in the vector section of a sealed v2
// layer ('B1L2', header v 2) and, unlocked, in the packed copy's typed arrays. Vectors are kept apart from chunks:
// a tombstone removes both, a vector record never creates a chunk, a vector without its chunk (an orphan) is never
// packed or persisted, and coverage counts chunks only. Manifests are v 2 with vec = { embedder, todo }: todo lists
// the chunk-id ranges that may lack a vector of that embedder (every live chunk outside them has one). A v 1 layer
// still loads (no vectors); an old image never opens a v 2 manifest (readManifest v !== 1 -> rebuild) or layer (the
// magic). A rebuild from rows carries a stored vector over only when its digest equals the rebuilt passage's.
// The write hook embeds the transaction's passages, reuses unchanged ones by digest and backfills older ones within
// LOCAL_EMBED_BOUNDS; a model miss is a count (HookStats), never a failed write.
//
// Never logs, returns in an error, or renders a key, a term, an id list, a vector or a value.

import type { Db } from './db.ts';
import { LOCAL_EMBED_BOUNDS, passageDigest, passageInput, type LocalEmbedBounds, type LocalEmbedder } from './local-embed.ts';
import { LOCAL_EMBED_DIMS, LOCAL_EMBED_ID } from './local-embed-model.ts';
import { LIFECYCLE_KEYS, STANDING_MARKER_KEY } from './lock-lifecycle.ts';
import { B1_INDEX_TABLE } from './tenant-ddl.ts';
import { openedRow, type B1Object, type WorkspaceKey } from './workspace-seal.ts';
import type { IndexHook } from './write-route.ts';
import { toTsvector, type TsVector } from './b1-lexer.ts';

export const NOTE_SHARD_SIZE = 500;
export const RECORD_SHARD_SIZE = 2000;
/** Base shard numbers of the record tables (notes + chunks use 0 .. RECORD_SHARD_BASE.facts - 1). */
export const RECORD_SHARD_BASE = { facts: 1_000_000, decisions: 2_000_000, decision_links: 3_000_000 } as const;
/** Compaction thresholds: segment count [estimate, plan KTD6] and plain segment bytes (C0: 1 MiB delta). */
export const COMPACT_SEGMENTS = 64;
export const COMPACT_BYTES = 1024 * 1024;
/** Rows read per statement by a build from rows. */
export const BUILD_BATCH = 1000;
const LAYER_MAGIC_V1 = Buffer.from('B1L1', 'ascii');
/** v 2 layers (KTD6): the v 1 body + a vector section. An old decoder refuses the magic (IndexStale), never a misparse. */
const LAYER_MAGIC_V2 = Buffer.from('B1L2', 'ascii');
/** Bytes of a stored passage digest (sha256 prefix, src/local-embed.ts passageDigest). */
export const VECTOR_DIGEST_BYTES = 16;
const INDEX_TABLES = ['notes', 'chunks', 'facts', 'decisions', 'decision_links'] as const;
export type IndexTable = (typeof INDEX_TABLES)[number];
/** The frontmatter keys the index keeps (the lock lifecycle's, plus the standing marker). */
export const INDEX_FM_KEYS: readonly string[] = [...LIFECYCLE_KEYS, STANDING_MARKER_KEY];

export interface NoteEntry { id: number; title: string; vaultPath: string; sourceUri: string; fm: Record<string, unknown> | null }
export interface FactEntry { id: number; subject: string | null; text: string; sourceUri: string }
export interface DecisionEntry { id: number; exactWords: string; appliesTo: string[]; sourceUri: string; linkedRepo: string | null }
export interface LinkEntry { id: number; decisionId: number; targetKind: string; targetUri: string }
/** A chunk's lexemes, encoded (see encodeVector); kept as bytes until the index is packed. */
interface ChunkEntry { id: number; noteId: number; vec: Buffer }
/**
 * A chunk's meaning vector (KTD5-KTD7): int8 values of the unit vector, its one scale, and the digest of the passage
 * input it was computed from. Kept apart from the chunk: it never creates one.
 */
export interface VectorEntry { id: number; digest: Buffer; scale: number; q: Int8Array }
/** The vector section of a v 2 layer: whose vectors, their size and count. */
interface VecMeta { embedder: string; dims: number; n: number }

export interface TableCoverage { n: number; max: number; sum: string }
export type Coverage = Record<IndexTable, TableCoverage>;

/** A chunk removed by a transaction: its id and its note (the base shard it lives in). */
export interface ChunkTomb { id: number; note: number }

interface LayerHeader {
  v: 1 | 2;
  kind: 'base' | 'segment';
  no: number;
  generation: number;
  keyVersion: number;
  notes: NoteEntry[];
  facts: FactEntry[];
  decisions: DecisionEntry[];
  links: LinkEntry[];
  tomb: { chunks: ChunkTomb[] };
  nChunks: number;
  /** v 2: the vector section after the chunk records (null or absent: none). */
  vec?: VecMeta | null;
}

/** A decoded layer. `plain` is the opened buffer the entries point into (zero-filled by the caller after use). */
interface Layer { h: LayerHeader; chunks: ChunkEntry[]; vectors: VectorEntry[]; vecEmbedder: string | null; plain: Buffer }

/** Sorted, disjoint, inclusive chunk-id ranges. */
export type IdRanges = Array<[number, number]>;

interface ListedObject { no: number; generation: number; bytes: number }
export interface Manifest {
  v: 1 | 2;
  kind: 'manifest';
  generation: number;
  keyVersion: number;
  coverage: Coverage;
  base: ListedObject[];
  segments: ListedObject[];
  nextSegment: number;
  /** v 2 (KTD6): the embedder of the stored vectors and the chunk-id ranges that may lack one of its vectors. */
  vec?: { embedder: string; todo: IdRanges };
}

/** The index could not be used (missing, does not open, does not match the rows): rebuild from rows. */
export class IndexStale extends Error {
  override name = 'IndexStale';
}

// ---------------------------------------------------------------------------
// Encoding

/** One chunk's vector as bytes: u32 nTerms, then per term u16 byte length, UTF-8 bytes, u16 nPos, u16 positions. */
export function encodeVector(v: TsVector): Buffer {
  const parts: Buffer[] = [];
  const head = Buffer.alloc(4);
  head.writeUInt32LE(v.length);
  parts.push(head);
  for (const [w, pos] of v) {
    const wb = Buffer.from(w, 'utf8');
    if (wb.length > 0xffff || pos.length > 0xffff) throw new IndexStale('lexeme too long');
    const b = Buffer.alloc(4 + wb.length + 2 * pos.length);
    b.writeUInt16LE(wb.length, 0);
    wb.copy(b, 2);
    b.writeUInt16LE(pos.length, 2 + wb.length);
    pos.forEach((p, i) => b.writeUInt16LE(p, 4 + wb.length + 2 * i));
    parts.push(b);
  }
  return Buffer.concat(parts);
}

/** Visit each term of an encoded vector: (term bytes, positions offset in `b`, count). */
function eachTerm(b: Buffer, fn: (term: Buffer, posAt: number, nPos: number) => void): void {
  const n = b.readUInt32LE(0);
  let o = 4;
  for (let i = 0; i < n; i++) {
    const len = b.readUInt16LE(o);
    const term = b.subarray(o + 2, o + 2 + len);
    const nPos = b.readUInt16LE(o + 2 + len);
    fn(term, o + 4 + len, nPos);
    o += 4 + len + 2 * nPos;
  }
  if (o !== b.length) throw new IndexStale('vector does not parse');
}

/** The vectors a layer carries: whose, and which (empty: no section). */
interface VecSection { embedder: string; entries: readonly VectorEntry[] }

/** Bytes of one vector record: f64 chunk id, the digest, f32 scale, `dims` int8 values. */
const vectorRecordBytes = (dims: number) => 8 + VECTOR_DIGEST_BYTES + 4 + dims;

/** A v 2 layer: magic, u32 header length, JSON header, the chunk records, then the vector records (KTD6). */
function encodeLayer(h: LayerHeader, chunks: readonly ChunkEntry[], vec: VecSection | null): Buffer {
  const meta: VecMeta | null = vec && vec.entries.length > 0 ? { embedder: vec.embedder, dims: LOCAL_EMBED_DIMS, n: vec.entries.length } : null;
  const header = Buffer.from(JSON.stringify({ ...h, v: 2, nChunks: chunks.length, vec: meta }), 'utf8');
  const parts: Buffer[] = [LAYER_MAGIC_V2, Buffer.alloc(4), header];
  parts[1]!.writeUInt32LE(header.length);
  for (const c of chunks) {
    const b = Buffer.alloc(20);
    b.writeDoubleLE(c.id, 0);
    b.writeDoubleLE(c.noteId, 8);
    b.writeUInt32LE(c.vec.length, 16);
    parts.push(b, c.vec);
  }
  // One buffer for the whole vector section, zero-filled once it has been copied into the layer.
  const vb = meta ? Buffer.alloc(meta.n * vectorRecordBytes(meta.dims)) : null;
  if (vb && meta) {
    vec!.entries.forEach((e, i) => {
      if (e.digest.length !== VECTOR_DIGEST_BYTES || e.q.length !== meta.dims) throw new IndexStale('a vector has the wrong shape');
      const o = i * vectorRecordBytes(meta.dims);
      vb.writeDoubleLE(e.id, o);
      e.digest.copy(vb, o + 8);
      vb.writeFloatLE(e.scale, o + 8 + VECTOR_DIGEST_BYTES);
      vb.set(new Uint8Array(e.q.buffer, e.q.byteOffset, e.q.length), o + 8 + VECTOR_DIGEST_BYTES + 4);
    });
    parts.push(vb);
  }
  try {
    return Buffer.concat(parts);
  } finally {
    vb?.fill(0);
  }
}

/** A v 1 ('B1L1') or v 2 ('B1L2') layer; the whole buffer must parse. The entries point into `b`. */
function decodeLayer(b: Buffer): Layer {
  if (b.length < 8) throw new IndexStale('not an index layer');
  const magic = b.subarray(0, 4);
  const v = magic.equals(LAYER_MAGIC_V2) ? 2 : magic.equals(LAYER_MAGIC_V1) ? 1 : 0;
  if (v === 0) throw new IndexStale('not an index layer');
  const hl = b.readUInt32LE(4);
  if (8 + hl > b.length) throw new IndexStale('layer does not parse');
  let h: LayerHeader;
  try {
    h = JSON.parse(b.subarray(8, 8 + hl).toString('utf8')) as LayerHeader;
  } catch {
    throw new IndexStale('layer does not parse');
  }
  if (h.v !== v || (v === 1 && h.vec != null)) throw new IndexStale('layer version does not match its magic');
  const chunks: ChunkEntry[] = [];
  let o = 8 + hl;
  for (let i = 0; i < h.nChunks; i++) {
    if (o + 20 > b.length) throw new IndexStale('layer does not parse');
    const id = b.readDoubleLE(o);
    const noteId = b.readDoubleLE(o + 8);
    const len = b.readUInt32LE(o + 16);
    if (o + 20 + len > b.length) throw new IndexStale('layer does not parse');
    chunks.push({ id, noteId, vec: b.subarray(o + 20, o + 20 + len) });
    o += 20 + len;
  }
  const vectors: VectorEntry[] = [];
  const meta = h.vec ?? null;
  if (meta) {
    if (typeof meta.embedder !== 'string' || !Number.isInteger(meta.dims) || meta.dims < 1 || meta.dims > 4096 || !Number.isInteger(meta.n) || meta.n < 0
      || o + meta.n * vectorRecordBytes(meta.dims) > b.length) throw new IndexStale('layer does not parse');
    for (let i = 0; i < meta.n; i++) {
      const id = b.readDoubleLE(o);
      const digest = b.subarray(o + 8, o + 8 + VECTOR_DIGEST_BYTES);
      const scale = b.readFloatLE(o + 8 + VECTOR_DIGEST_BYTES);
      const at = o + 8 + VECTOR_DIGEST_BYTES + 4;
      vectors.push({ id, digest, scale, q: new Int8Array(b.buffer, b.byteOffset + at, meta.dims) });
      o += vectorRecordBytes(meta.dims);
    }
  }
  if (o !== b.length) throw new IndexStale('layer does not parse');
  return { h, chunks, vectors, vecEmbedder: meta ? meta.embedder : null, plain: b };
}

// ---------------------------------------------------------------------------
// The merged state (load, compaction, build): plain values in memory, keyed by row id.

export class Merged {
  readonly notes = new Map<number, NoteEntry>();
  readonly chunks = new Map<number, ChunkEntry>();
  readonly facts = new Map<number, FactEntry>();
  readonly decisions = new Map<number, DecisionEntry>();
  readonly links = new Map<number, LinkEntry>();
  /** KTD7: meaning vectors of `embedder` by chunk id, apart from the chunks (a vector never creates a chunk). */
  readonly vectors = new Map<number, VectorEntry>();
  /** Opened layer buffers the entries point into (zero-filled by wipe). */
  readonly #plains: Buffer[] = [];

  /** Whose vectors this state keeps; null keeps none (meaning search off on this path). */
  readonly embedder: string | null;

  constructor(embedder: string | null = null) {
    this.embedder = embedder;
  }

  apply(
    h: Pick<LayerHeader, 'notes' | 'facts' | 'decisions' | 'links' | 'tomb'>, chunks: readonly ChunkEntry[],
    vectors: readonly VectorEntry[] = [], vecEmbedder: string | null = null,
  ): void {
    for (const t of h.tomb.chunks) {
      this.chunks.delete(t.id);
      this.vectors.delete(t.id);
    }
    for (const n of h.notes) this.notes.set(n.id, n);
    for (const c of chunks) this.chunks.set(c.id, c);
    for (const f of h.facts) this.facts.set(f.id, f);
    for (const d of h.decisions) this.decisions.set(d.id, d);
    for (const l of h.links) this.links.set(l.id, l);
    // A vector of another embedder (a model change) is never kept, so it is never compared with this one's.
    if (this.embedder !== null && vecEmbedder === this.embedder) for (const v of vectors) this.vectors.set(v.id, v);
  }

  /** Merge one opened layer and keep its buffer for wipe(). */
  applyLayer(l: Layer): void {
    this.track(l.plain);
    this.apply(l.h, l.chunks, l.vectors, l.vecEmbedder);
  }

  /** Keep an opened buffer whose entries this state may point to, for wipe(). */
  track(plain: Buffer): void {
    this.#plains.push(plain);
  }

  /** The vector of a LIVE chunk (an orphan vector, whose chunk is gone, is never packed or persisted). */
  liveVector(id: number): VectorEntry | undefined {
    return this.chunks.has(id) ? this.vectors.get(id) : undefined;
  }

  /** Zero-fill what this state holds from opened rows and layers (lexemes, vectors, digests). Best effort; the
   * state must not be used afterwards. */
  wipe(): void {
    for (const b of this.#plains) b.fill(0);
    this.#plains.length = 0;
    for (const c of this.chunks.values()) c.vec.fill(0);
    for (const v of this.vectors.values()) {
      v.q.fill(0);
      v.digest.fill(0);
    }
  }

  coverage(): Coverage {
    const cov = (ids: Iterable<number>): TableCoverage => {
      let n = 0;
      let max = 0;
      let sum = 0n;
      for (const id of ids) {
        n++;
        if (id > max) max = id;
        sum += BigInt(id);
      }
      return { n, max, sum: sum.toString() };
    };
    return {
      notes: cov(this.notes.keys()), chunks: cov(this.chunks.keys()), facts: cov(this.facts.keys()),
      decisions: cov(this.decisions.keys()), decision_links: cov(this.links.keys()),
    };
  }
}

export function sameCoverage(a: Coverage, b: Coverage): boolean {
  return INDEX_TABLES.every((t) => a[t].n === b[t].n && a[t].max === b[t].max && a[t].sum === b[t].sum);
}

const noteShard = (noteId: number) => Math.floor(noteId / NOTE_SHARD_SIZE);
const recordShard = (table: 'facts' | 'decisions' | 'decision_links', id: number) => RECORD_SHARD_BASE[table] + Math.floor(id / RECORD_SHARD_SIZE);

// ---------------------------------------------------------------------------
// Rows -> entries (the ONE rule; the hook and the build both use it)

const num = (v: unknown) => Number(v);
const str = (v: unknown) => (v === null || v === undefined ? null : String(v));

/** The lifecycle frontmatter keys of one note (absent keys stay absent: `?|` tests presence). */
function fmOf(v: unknown): Record<string, unknown> | null {
  if (v === null || v === undefined || typeof v !== 'object' || Array.isArray(v)) return null;
  const out: Record<string, unknown> = {};
  for (const k of INDEX_FM_KEYS) if (Object.prototype.hasOwnProperty.call(v, k)) out[k] = (v as Record<string, unknown>)[k];
  return Object.keys(out).length > 0 ? out : null;
}

type Sel = readonly number[] | 'all';
const where = (sel: Sel, after: number) => (sel === 'all' ? { sql: 'id > $1', params: [after] as unknown[] } : { sql: 'id = ANY($1::bigint[]) AND id > $2', params: [[...sel], after] as unknown[] });

async function batched(db: Db, sel: Sel, sql: (w: string) => string, each: (r: Record<string, unknown>) => void): Promise<void> {
  if (sel !== 'all' && sel.length === 0) return;
  let after = 0;
  for (;;) {
    const w = where(sel, after);
    const rows = (await db.query<Record<string, unknown>>(`${sql(w.sql)} ORDER BY id LIMIT ${BUILD_BATCH}`, w.params)).rows;
    for (const r of rows) each(r);
    if (rows.length < BUILD_BATCH) return;
    after = num(rows[rows.length - 1]!['id']);
  }
}

/** The opened fields of one chunk that its passage input needs besides the note title (KTD9 step 1; transient). */
export interface PassageFields { noteId: number; headingPath: string | null; text: string }

/**
 * Read the selected rows of both shapes (SELECT only), open them with `key` and add them to `m`. With `passages`,
 * also collect each opened chunk's passage fields (the same opened row: one rule for lexemes and vectors).
 */
export async function entriesFromRows(
  db: Db, key: WorkspaceKey, sel: Partial<Record<IndexTable, Sel>>, m: Merged = new Merged(), passages?: Map<number, PassageFields>,
): Promise<Merged> {
  const both = (cols: readonly string[]) => [...cols, ...cols.map((c) => `${c}_ct`)].join(', ');
  if (sel.notes) {
    const cols = ['title', 'vault_path', 'source_uri', 'frontmatter'];
    await batched(db, sel.notes, (w) => `SELECT id::bigint AS id, key_version, ${both(cols)} FROM zeusi.notes WHERE ${w}`, (r) => {
      const o = openedRow(key, 'notes', r, cols);
      m.notes.set(num(r['id']), { id: num(r['id']), title: String(o['title']), vaultPath: String(o['vault_path']), sourceUri: String(o['source_uri']), fm: fmOf(o['frontmatter']) });
    });
  }
  if (sel.chunks) {
    const cols = ['heading_path', 'text'];
    await batched(db, sel.chunks, (w) => `SELECT id::bigint AS id, note_id::bigint AS note_id, key_version, ${both(cols)} FROM zeusi.chunks WHERE ${w}`, (r) => {
      const o = openedRow(key, 'chunks', r, cols);
      // Exactly the tsv expression of migrations/0001_core.sql:242-243 (coalesce(heading_path,'') || ' ' || text).
      const vec = encodeVector(toTsvector(`${str(o['heading_path']) ?? ''} ${String(o['text'])}`));
      m.chunks.set(num(r['id']), { id: num(r['id']), noteId: num(r['note_id']), vec });
      passages?.set(num(r['id']), { noteId: num(r['note_id']), headingPath: str(o['heading_path']), text: String(o['text']) });
    });
  }
  if (sel.facts) {
    const cols = ['subject', 'text', 'source_uri'];
    await batched(db, sel.facts, (w) => `SELECT id::bigint AS id, key_version, ${both(cols)} FROM zeusi.facts WHERE ${w}`, (r) => {
      const o = openedRow(key, 'facts', r, cols);
      m.facts.set(num(r['id']), { id: num(r['id']), subject: str(o['subject']), text: String(o['text']), sourceUri: String(o['source_uri']) });
    });
  }
  if (sel.decisions) {
    const cols = ['exact_words', 'applies_to', 'source_uri', 'linked_repo'];
    await batched(db, sel.decisions, (w) => `SELECT id::bigint AS id, key_version, ${both(cols)} FROM zeusi.decisions WHERE ${w}`, (r) => {
      const o = openedRow(key, 'decisions', r, cols);
      const a = o['applies_to'];
      m.decisions.set(num(r['id']), {
        id: num(r['id']), exactWords: String(o['exact_words']), appliesTo: Array.isArray(a) ? a.map(String) : [], sourceUri: String(o['source_uri']), linkedRepo: str(o['linked_repo']),
      });
    });
  }
  if (sel.decision_links) {
    const cols = ['target_uri'];
    const has = (await db.query<{ ok: boolean }>(`SELECT to_regclass('zeusi.decision_links') IS NOT NULL AS ok`)).rows[0]?.ok === true;
    if (has) {
      await batched(db, sel.decision_links, (w) => `SELECT id::bigint AS id, decision_id::bigint AS decision_id, target_kind::text AS target_kind, key_version, ${both(cols)} FROM zeusi.decision_links WHERE ${w}`, (r) => {
        const o = openedRow(key, 'decision_links', r, cols);
        m.links.set(num(r['id']), { id: num(r['id']), decisionId: num(r['decision_id']), targetKind: String(r['target_kind']), targetUri: String(o['target_uri']) });
      });
    }
  }
  return m;
}

/** Every row of the five tables (both shapes), opened: the full index (vectors: see carryVectors). */
export function buildFromRows(db: Db, key: WorkspaceKey, embedder: string | null = null, passages?: Map<number, PassageFields>): Promise<Merged> {
  return entriesFromRows(db, key, { notes: 'all', chunks: 'all', facts: 'all', decisions: 'all', decision_links: 'all' }, new Merged(embedder), passages);
}

// ---------------------------------------------------------------------------
// Passages and vectors (KTD5-KTD9)

/** A chunk's passage: its embed input (passageInput, the one rule) and that input's digest. Transient. */
export interface Passage { id: number; noteId: number; input: string; digest: Buffer }

/** The passages of `ids` from collected fields and the notes' titles in `m` (a chunk whose note is absent is skipped). */
export function passagesOf(m: Merged, fields: ReadonlyMap<number, PassageFields>, ids: Iterable<number>): Passage[] {
  const out: Passage[] = [];
  for (const id of ids) {
    const f = fields.get(id);
    const n = f ? m.notes.get(f.noteId) : undefined;
    if (!f || !n) continue;
    const input = passageInput(n.title, f.headingPath, f.text);
    out.push({ id, noteId: f.noteId, input, digest: passageDigest(input) });
  }
  return out;
}

/** Sort and merge (overlapping or adjacent) inclusive id ranges. */
export function rangesNormalize(r: Iterable<readonly [number, number]>): IdRanges {
  const sorted = [...r].filter(([lo, hi]) => lo <= hi).map(([lo, hi]) => [lo, hi] as [number, number]).sort((a, b) => a[0] - b[0]);
  const out: IdRanges = [];
  for (const [lo, hi] of sorted) {
    const last = out[out.length - 1];
    if (last && lo <= last[1] + 1) last[1] = Math.max(last[1], hi);
    else out.push([lo, hi]);
  }
  return out;
}

/** r plus single ids. */
export function rangesAdd(r: IdRanges, ids: Iterable<number>): IdRanges {
  return rangesNormalize([...r, ...[...ids].map((id) => [id, id] as [number, number])]);
}

/** r minus the spans of `cut`. */
export function rangesSubtract(r: IdRanges, cut: Iterable<readonly [number, number]>): IdRanges {
  let out = rangesNormalize(r);
  for (const [clo, chi] of rangesNormalize(cut)) {
    const next: IdRanges = [];
    for (const [lo, hi] of out) {
      if (hi < clo || lo > chi) next.push([lo, hi]);
      else {
        if (lo < clo) next.push([lo, clo - 1]);
        if (hi > chi) next.push([chi + 1, hi]);
      }
    }
    out = next;
  }
  return out;
}

/** The exact todo of a full state: runs of live chunks (ascending ids) without a vector, as ranges. */
export function exactTodo(m: Merged): IdRanges {
  const out: IdRanges = [];
  let start = -1;
  let last = -1;
  for (const id of [...m.chunks.keys()].sort((a, b) => a - b)) {
    if (m.vectors.has(id)) {
      if (start >= 0) out.push([start, last]);
      start = -1;
      continue;
    }
    if (start < 0) start = id;
    last = id;
  }
  if (start >= 0) out.push([start, last]);
  return out;
}

/** The manifest's todo for `embedder`: its own list, or every chunk id when it holds another embedder (or v 1). */
export function todoOf(m: Manifest, embedder: string): IdRanges {
  if (m.vec && m.vec.embedder === embedder) return rangesNormalize(m.vec.todo);
  return m.coverage.chunks.max > 0 ? [[1, m.coverage.chunks.max]] : [];
}

const digestKey = (id: number, d: Buffer) => `${id}:${d.toString('hex')}`;

/**
 * KTD7 carry-over: every vector of `embedder` in any object of key.keyVersion that still opens under the key, by
 * (chunk id, digest). An object that does not open or parse is skipped. Generations are not checked: a vector is
 * used only when its digest equals the digest of the passage rebuilt from the current row (carryVectors).
 */
async function carryCandidates(db: Db, key: WorkspaceKey, embedder: string, keep: Merged): Promise<Map<string, VectorEntry>> {
  const out = new Map<string, VectorEntry>();
  const rows = (await db.query<{ kind: 'base' | 'segment'; shard_no: number; blob_ct: Uint8Array }>(
    `SELECT kind, shard_no, blob_ct FROM zeusi.${B1_INDEX_TABLE} WHERE key_version = $1 AND kind IN ('base', 'segment') ORDER BY kind, shard_no`,
    [key.keyVersion])).rows;
  for (const r of rows) {
    let l: Layer;
    try {
      l = decodeLayer(key.openIndex({ kind: r.kind, no: r.shard_no }, r.blob_ct));
    } catch {
      continue;
    }
    keep.track(l.plain);
    if (l.vecEmbedder !== embedder || l.h.kind !== r.kind || l.h.no !== r.shard_no || l.h.keyVersion !== key.keyVersion) continue;
    for (const v of l.vectors) out.set(digestKey(v.id, v.digest), v);
  }
  return out;
}

/** Set m.vectors from the candidates whose digest equals the rebuilt passage's (KTD7). Returns how many. */
function carryVectors(m: Merged, passages: readonly Passage[], cands: ReadonlyMap<string, VectorEntry>): number {
  let n = 0;
  for (const p of passages) {
    const v = cands.get(digestKey(p.id, p.digest));
    if (v) {
      m.vectors.set(p.id, v);
      n++;
    }
  }
  return n;
}

/**
 * The database's coverage of the five tables (row count, max id, sum of ids) and the number of rows of
 * ANOTHER key_version than `kv` (a rotation this session predates). Ids and counts only.
 */
export async function dbCoverage(db: Db, kv: number): Promise<{ coverage: Coverage; otherKeyVersion: number }> {
  const hasLinks = (await db.query<{ ok: boolean }>(`SELECT to_regclass('zeusi.decision_links') IS NOT NULL AS ok`)).rows[0]?.ok === true;
  const tables = INDEX_TABLES.filter((t) => t !== 'decision_links' || hasLinks);
  const r = (await db.query<Record<string, string>>(
    `SELECT ${tables.map((t) => `(SELECT count(*)::text FROM zeusi.${t}) AS ${t}_n, (SELECT coalesce(max(id), 0)::text FROM zeusi.${t}) AS ${t}_max,
            (SELECT coalesce(sum(id), 0)::text FROM zeusi.${t}) AS ${t}_sum`).join(', ')},
            (${tables.map((t) => `(SELECT count(*) FROM zeusi.${t} WHERE key_version IS NOT NULL AND key_version <> $1::smallint)`).join(' + ')})::int AS other_kv`,
    [kv])).rows[0]!;
  const z: TableCoverage = { n: 0, max: 0, sum: '0' };
  const coverage = Object.fromEntries(INDEX_TABLES.map((t) => [t, tables.includes(t) ? { n: Number(r[`${t}_n`]), max: Number(r[`${t}_max`]), sum: String(r[`${t}_sum`]) } : z])) as Coverage;
  return { coverage, otherKeyVersion: Number(r['other_kv']) };
}

// ---------------------------------------------------------------------------
// Sealed objects on b1_index

export async function hasIndexTable(db: Db): Promise<boolean> {
  return (await db.query<{ ok: boolean }>(`SELECT to_regclass('zeusi.${B1_INDEX_TABLE}') IS NOT NULL AS ok`)).rows[0]?.ok === true;
}

function sealLayer(key: WorkspaceKey, h: LayerHeader, chunks: readonly ChunkEntry[], vec: VecSection | null): { blob: Buffer; bytes: number } {
  const plain = encodeLayer(h, chunks, vec);
  try {
    return { blob: key.sealIndex({ kind: h.kind, no: h.no }, plain), bytes: plain.length };
  } finally {
    plain.fill(0);
  }
}

function openLayer(key: WorkspaceKey, obj: { kind: 'base' | 'segment'; no: number }, blob: Uint8Array, expect: ListedObject): Layer {
  let plain: Buffer;
  try {
    plain = key.openIndex(obj, blob);
  } catch {
    throw new IndexStale('an index object does not open');
  }
  let l: Layer;
  try {
    l = decodeLayer(plain);
  } catch (e) {
    plain.fill(0);
    throw e;
  }
  if (l.h.kind !== obj.kind || l.h.no !== obj.no || l.h.generation !== expect.generation || l.h.keyVersion !== key.keyVersion) {
    plain.fill(0);
    throw new IndexStale('an index object does not match its manifest');
  }
  return l;
}

/** A manifest's vec field: absent (v 1), or { embedder, todo } with well-formed ranges. */
function vecOk(m: Manifest): boolean {
  if (m.v === 1) return m.vec === undefined;
  const v = m.vec;
  return typeof v === 'object' && v !== null && typeof v.embedder === 'string' && Array.isArray(v.todo)
    && v.todo.every((r) => Array.isArray(r) && r.length === 2 && Number.isSafeInteger(r[0]) && Number.isSafeInteger(r[1]) && r[0] <= r[1]);
}

/** The manifest of `key`'s key_version, opened and checked against its row, or null when there is none. */
export async function readManifest(db: Db, key: WorkspaceKey): Promise<{ manifest: Manifest | null; rowGeneration: number }> {
  const r = (await db.query<{ generation: string; blob_ct: Uint8Array }>(
    `SELECT generation::text AS generation, blob_ct FROM zeusi.${B1_INDEX_TABLE} WHERE key_version = $1 AND kind = 'manifest' AND shard_no = 0`, [key.keyVersion])).rows[0];
  if (!r) return { manifest: null, rowGeneration: 0 };
  const gen = Number(r.generation);
  try {
    const m = JSON.parse(key.openIndex({ kind: 'manifest' }, r.blob_ct).toString('utf8')) as Manifest;
    if ((m.v !== 1 && m.v !== 2) || !vecOk(m) || m.kind !== 'manifest' || m.generation !== gen || m.keyVersion !== key.keyVersion) return { manifest: null, rowGeneration: gen };
    return { manifest: m, rowGeneration: gen };
  } catch {
    return { manifest: null, rowGeneration: gen };
  }
}

/**
 * Open every object the manifest lists and merge them (base shards, then segments in order), keeping the vectors of
 * `embedder` (null: none). Throws IndexStale (after zero-filling what it opened).
 */
export async function loadMerged(db: Db, key: WorkspaceKey, m: Manifest, embedder: string | null = null): Promise<Merged> {
  const rows = (await db.query<{ kind: 'base' | 'segment'; shard_no: number; generation: string; blob_ct: Uint8Array }>(
    `SELECT kind, shard_no, generation::text AS generation, blob_ct FROM zeusi.${B1_INDEX_TABLE} WHERE key_version = $1 AND kind IN ('base', 'segment')`,
    [key.keyVersion])).rows;
  const byKey = new Map(rows.map((r) => [`${r.kind}:${r.shard_no}`, r]));
  const merged = new Merged(embedder);
  const one = (kind: 'base' | 'segment', o: ListedObject) => {
    const r = byKey.get(`${kind}:${o.no}`);
    if (!r || Number(r.generation) !== o.generation) throw new IndexStale('a listed index object is missing');
    merged.applyLayer(openLayer(key, { kind, no: o.no }, r.blob_ct, o));
  };
  try {
    for (const o of m.base) one('base', o);
    for (const o of [...m.segments].sort((a, b) => a.no - b.no)) one('segment', o);
    if (!sameCoverage(merged.coverage(), m.coverage)) throw new IndexStale('the index does not match its manifest');
  } catch (e) {
    merged.wipe();
    throw e;
  }
  return merged;
}

/** One base shard to write: its header, chunks and the vectors of those chunks. */
interface BaseShard { h: LayerHeader; chunks: ChunkEntry[]; vectors: VectorEntry[] }

/** The base-shard layers of a merged state, restricted to `only` (undefined: every shard). Live vectors only. */
function baseLayers(m: Merged, generation: number, keyVersion: number, only?: ReadonlySet<number>): BaseShard[] {
  const shards = new Map<number, BaseShard>();
  const at = (no: number) => {
    let s = shards.get(no);
    if (!s) {
      s = { h: { v: 2, kind: 'base', no, generation, keyVersion, notes: [], facts: [], decisions: [], links: [], tomb: { chunks: [] }, nChunks: 0 }, chunks: [], vectors: [] };
      shards.set(no, s);
    }
    return s;
  };
  for (const n of m.notes.values()) at(noteShard(n.id)).h.notes.push(n);
  for (const c of m.chunks.values()) {
    const s = at(noteShard(c.noteId));
    s.chunks.push(c);
    const v = m.liveVector(c.id);
    if (v) s.vectors.push(v);
  }
  for (const f of m.facts.values()) at(recordShard('facts', f.id)).h.facts.push(f);
  for (const d of m.decisions.values()) at(recordShard('decisions', d.id)).h.decisions.push(d);
  for (const l of m.links.values()) at(recordShard('decision_links', l.id)).h.links.push(l);
  if (only) for (const no of only) at(no); // a touched shard that is now empty is rewritten empty
  return [...shards.values()].filter((s) => !only || only.has(s.h.no)).sort((a, b) => a.h.no - b.h.no);
}

async function putObject(db: Db, kv: number, kind: 'base' | 'segment' | 'manifest', no: number, generation: number, blob: Buffer): Promise<void> {
  await db.query(
    `INSERT INTO zeusi.${B1_INDEX_TABLE} (key_version, kind, shard_no, generation, blob_ct) VALUES ($1, $2, $3, $4, $5::bytea)
     ON CONFLICT (key_version, kind, shard_no) DO UPDATE SET generation = EXCLUDED.generation, blob_ct = EXCLUDED.blob_ct, updated_at = now()`,
    [kv, kind, no, generation, blob]);
}

function sealManifest(key: WorkspaceKey, m: Manifest): Buffer {
  const plain = Buffer.from(JSON.stringify(m), 'utf8');
  try {
    return key.sealIndex({ kind: 'manifest' }, plain);
  } finally {
    plain.fill(0);
  }
}

/** The vector section of `vectors` under `m`'s embedder (null when it keeps none or there are none). */
function vecSection(embedder: string | null, vectors: readonly VectorEntry[]): VecSection | null {
  return embedder !== null && vectors.length > 0 ? { embedder, entries: vectors } : null;
}

/**
 * Replace the whole index of key.keyVersion with `merged` as base shards (a build, or a repair). The manifest is
 * v 2 with the embedder of merged's vectors (LOCAL_EMBED_ID when it keeps none) and its exact todo.
 */
export async function persistFull(db: Db, key: WorkspaceKey, merged: Merged, generation: number): Promise<Manifest> {
  const kv = key.keyVersion;
  await db.query(`DELETE FROM zeusi.${B1_INDEX_TABLE} WHERE key_version = $1`, [kv]);
  const base: ListedObject[] = [];
  for (const l of baseLayers(merged, generation, kv)) {
    const s = sealLayer(key, l.h, l.chunks, vecSection(merged.embedder, l.vectors));
    await putObject(db, kv, 'base', l.h.no, generation, s.blob);
    base.push({ no: l.h.no, generation, bytes: s.bytes });
  }
  const coverage = merged.coverage();
  const todo: IdRanges = merged.embedder !== null ? exactTodo(merged) : coverage.chunks.max > 0 ? [[1, coverage.chunks.max]] : [];
  const m: Manifest = {
    v: 2, kind: 'manifest', generation, keyVersion: kv, coverage, base, segments: [], nextSegment: 0, vec: { embedder: merged.embedder ?? LOCAL_EMBED_ID, todo },
  };
  await putObject(db, kv, 'manifest', 0, generation, sealManifest(key, m));
  return m;
}

// ---------------------------------------------------------------------------
// The write hook (KTD8)

/** What one sealed transaction changed, as the C6 call sites report it. */
interface Pending {
  notes: Set<number>;
  chunks: Set<number>;
  tomb: Map<number, number>;
  facts: Set<number>;
  decisions: Set<number>;
  links: Set<number>;
  unknown: boolean;
}
const emptyPending = (): Pending => ({ notes: new Set(), chunks: new Set(), tomb: new Map(), facts: new Set(), decisions: new Set(), links: new Set(), unknown: false });

/** Observable counts for tests and the PR's figures (never ids or values). */
export interface HookStats {
  segments: number;
  rebuilds: number;
  compactions: number;
  skippedNoTable: number;
  /** Passages of the transaction embedded / reused by digest / backfilled (older passages) / left without a vector. */
  vectorsEmbedded: number;
  vectorsReused: number;
  vectorsBackfilled: number;
  vectorsMissed: number;
  /** Embedding time charged to the write (ms). */
  embedMs: number;
}
export const emptyHookStats = (): HookStats => ({
  segments: 0, rebuilds: 0, compactions: 0, skippedNoTable: 0, vectorsEmbedded: 0, vectorsReused: 0, vectorsBackfilled: 0, vectorsMissed: 0, embedMs: 0,
});

/** The meaning side of the write hook (KTD9, KTD10): the process embedder and, for tests, other bounds. */
export interface HookEmbed { embedder: LocalEmbedder; bounds?: Partial<LocalEmbedBounds> }

/** One write call's embedding state: the embedder, its id, the bounds and the call budget left. */
interface EmbedCtx { embedder: LocalEmbedder | null; id: string; bounds: LocalEmbedBounds; callLeftMs: number }

/**
 * The real IndexHook of the sealed write route, bound to that route's session key (an IndexHookFactory for
 * src/workspace-write.ts). Stages ids during the transaction; writes at beforeCommit (lock held). With `embed`, it
 * also embeds within one budget per hook instance (= per write call); without, it persists no new vector.
 */
export function b1IndexHook(key: WorkspaceKey, stats?: HookStats, embed?: HookEmbed): IndexHook {
  let p = emptyPending();
  const bounds = { ...LOCAL_EMBED_BOUNDS, ...(embed?.bounds ?? {}) };
  const ctx: EmbedCtx = { embedder: embed?.embedder ?? null, id: embed?.embedder.id ?? LOCAL_EMBED_ID, bounds, callLeftMs: bounds.callBudgetMs };
  return {
    onNoteWritten: async (_tx, n) => {
      p.notes.add(n.noteId);
      for (const c of n.chunks) p.chunks.add(c.id);
      for (const id of n.removedChunkIds) p.tomb.set(id, n.noteId);
    },
    onNoteRemoved: async (_tx, noteId, removed) => {
      p.notes.add(noteId);
      if (removed === undefined) p.unknown = true;
      else for (const id of removed) p.tomb.set(id, noteId);
    },
    onRecordWritten: async (_tx, r) => {
      (r.table === 'facts' ? p.facts : r.table === 'decisions' ? p.decisions : p.links).add(r.id);
    },
    afterRollback: () => {
      p = emptyPending();
    },
    beforeCommit: async (tx) => {
      const staged = p;
      p = emptyPending();
      if (!staged.unknown && staged.notes.size + staged.chunks.size + staged.tomb.size + staged.facts.size + staged.decisions.size + staged.links.size === 0) return;
      if (!(await hasIndexTable(tx))) {
        // A workspace prepared before C7 that has not converged yet (writerIn creates the table at sign-in):
        // nothing to persist into; the read path builds the index from rows.
        if (stats) stats.skippedNoTable++;
        return;
      }
      await persistSegment(tx, key, staged, ctx, stats);
    },
  };
}

/** Coverage after this transaction, from the manifest's and the staged ids (ids come from nextval under the lock). */
function expectedCoverage(before: Coverage, p: Pending): Coverage {
  const out = structuredClone(before);
  const add = (t: IndexTable, id: number) => {
    out[t].n++;
    out[t].max = Math.max(out[t].max, id);
    out[t].sum = (BigInt(out[t].sum) + BigInt(id)).toString();
  };
  const drop = (t: IndexTable, id: number) => {
    out[t].n--;
    out[t].sum = (BigInt(out[t].sum) - BigInt(id)).toString();
  };
  // A note id above the stored max is a new row; at or below it is an update of an existing row.
  for (const id of p.notes) if (id > before.notes.max) add('notes', id);
  for (const id of p.tomb.keys()) if (!p.chunks.has(id)) drop('chunks', id);
  for (const id of p.chunks) if (!p.tomb.has(id)) add('chunks', id);
  for (const id of p.facts) add('facts', id);
  for (const id of p.decisions) add('decisions', id);
  for (const id of p.links) add('decision_links', id);
  // max after removals: only recomputable from the rows; a removal of the max chunk is caught by the DB compare.
  return out;
}

/** The time one sealed transaction may spend embedding (KTD10): its own budget, capped by the call's. */
class TxBudget {
  #left: number;
  readonly #ctx: EmbedCtx;
  constructor(ctx: EmbedCtx) {
    this.#ctx = ctx;
    this.#left = ctx.bounds.txBudgetMs;
  }
  left(): number {
    return Math.max(0, Math.min(this.#left, this.#ctx.callLeftMs));
  }
  charge(ms: number): void {
    this.#left -= ms;
    this.#ctx.callLeftMs -= ms;
  }
}

/**
 * Embed `ps` within the budget. A miss (switch off, model unavailable or failing, budget or process cap) is a
 * count and an id, never a throw (R12).
 */
async function embedAll(ctx: EmbedCtx, ps: readonly Passage[], budget: TxBudget, stats?: HookStats): Promise<{ vectors: VectorEntry[]; missed: number[] }> {
  if (ps.length === 0) return { vectors: [], missed: [] };
  if (!ctx.embedder || ctx.embedder.state() !== 'on' || budget.left() <= 0) return { vectors: [], missed: ps.map((x) => x.id) };
  let r: Awaited<ReturnType<LocalEmbedder['embedPassages']>>;
  try {
    r = await ctx.embedder.embedPassages(ps.map((x) => x.input), budget.left());
  } catch {
    return { vectors: [], missed: ps.map((x) => x.id) };
  }
  budget.charge(r.ms);
  if (stats) stats.embedMs += r.ms;
  const vectors: VectorEntry[] = [];
  const missed: number[] = [];
  ps.forEach((x, i) => {
    const v = r.vectors[i];
    if (v && typeof v !== 'string' && v.q.length === LOCAL_EMBED_DIMS && Number.isFinite(v.scale)) vectors.push({ id: x.id, digest: x.digest, scale: v.scale, q: v.q });
    else missed.push(x.id);
  });
  return { vectors, missed };
}

/**
 * KTD9 step 2: vectors of `embedder` for the chunks this transaction tombstoned, by digest, read only from those
 * chunks' base shards and the listed segments. An object that does not open is skipped (no reuse, no failure).
 */
async function reusable(tx: Db, key: WorkspaceKey, m: Manifest, tomb: ReadonlyMap<number, number>, embedder: string, keep: Merged): Promise<Map<string, VectorEntry>> {
  const out = new Map<string, VectorEntry>();
  if (tomb.size === 0 || m.vec?.embedder !== embedder) return out;
  const shards = [...new Set([...tomb.values()].map(noteShard))];
  const rows = (await tx.query<{ kind: 'base' | 'segment'; shard_no: number; generation: string; blob_ct: Uint8Array }>(
    `SELECT kind, shard_no, generation::text AS generation, blob_ct FROM zeusi.${B1_INDEX_TABLE}
     WHERE key_version = $1 AND ((kind = 'base' AND shard_no = ANY($2::int[])) OR kind = 'segment')`, [key.keyVersion, shards])).rows;
  const listed = (r: { kind: 'base' | 'segment'; shard_no: number }) => (r.kind === 'base' ? m.base : m.segments).find((o) => o.no === r.shard_no);
  for (const r of rows.sort((a, b) => (a.kind === b.kind ? a.shard_no - b.shard_no : a.kind === 'base' ? -1 : 1))) {
    const o = listed(r);
    if (!o || Number(r.generation) !== o.generation) continue;
    let l: Layer;
    try {
      l = openLayer(key, { kind: r.kind, no: r.shard_no }, r.blob_ct, o);
    } catch {
      continue;
    }
    keep.track(l.plain);
    if (l.vecEmbedder !== embedder) continue;
    for (const v of l.vectors) if (tomb.has(v.id)) out.set(v.digest.toString('hex'), v);
  }
  return out;
}

/**
 * Open `ids` of one table into `m` (chunks: also `fields`) as entriesFromRows does; when the batch fails, one row at a
 * time, so one row that does not open does not stop the others (review r1 P2-1). What the failed batch had opened is
 * dropped first (its lexeme buffers zero-filled). Returns the ids that did not open.
 */
async function openEach(
  tx: Db, key: WorkspaceKey, table: 'chunks' | 'notes', ids: readonly number[], m: Merged, fields?: Map<number, PassageFields>,
): Promise<Set<number>> {
  const sel = (x: number[]) => (table === 'chunks' ? { chunks: x } : { notes: x });
  const failed = new Set<number>();
  try {
    await entriesFromRows(tx, key, sel([...ids]), m, fields);
    return failed;
  } catch {
    for (const id of ids) {
      if (table === 'chunks') {
        m.chunks.get(id)?.vec.fill(0);
        m.chunks.delete(id);
        fields?.delete(id);
      } else m.notes.delete(id);
    }
  }
  for (const id of ids) {
    try {
      await entriesFromRows(tx, key, sel([id]), m, fields);
    } catch {
      failed.add(id);
    }
  }
  return failed;
}

/**
 * KTD9 step 4: up to bounds.backfillMax older passages from the top of `todo`, newest first (one SELECT of ids per
 * range), opened with this transaction's key and embedded within what is left of the budget. Returns the vectors and
 * the todo without the spans it covered, plus the ids it could not embed. A row that does not open (a changed
 * ciphertext, a row of another key_version) is skipped and left out of the todo, so later writes do not open it again;
 * a full rebuild from rows (rebuildIndex, also after a rotation) queues every passage without a vector again.
 */
async function backfill(tx: Db, key: WorkspaceKey, todo: IdRanges, ctx: EmbedCtx, budget: TxBudget, skip: ReadonlySet<number>, stats?: HookStats): Promise<{ vectors: VectorEntry[]; todo: IdRanges }> {
  const want = ctx.bounds.backfillMax;
  const cand: number[] = [];
  const covered: IdRanges = [];
  for (let i = todo.length - 1; i >= 0 && cand.length < want; i--) {
    const [lo, hi] = todo[i]!;
    const need = want - cand.length;
    // ORDER BY the column (c.id), not the text alias: newest first by number.
    const ids = (await tx.query<{ id: string }>(
      `SELECT c.id::text AS id FROM zeusi.chunks c WHERE c.id BETWEEN $1 AND $2 ORDER BY c.id DESC LIMIT $3`, [lo, hi, need])).rows.map((r) => Number(r.id));
    for (const id of ids) if (!skip.has(id)) cand.push(id);
    covered.push(ids.length < need ? [lo, hi] : [ids[ids.length - 1]!, hi]);
  }
  if (cand.length === 0) return { vectors: [], todo: rangesSubtract(todo, covered) };
  const fields = new Map<number, PassageFields>();
  const m = new Merged(null);
  try {
    // Backfill is optional, the user's write is not: a row that does not open is skipped, the others are embedded.
    const unopened = await openEach(tx, key, 'chunks', cand, m, fields);
    const notesUnopened = await openEach(tx, key, 'notes', [...new Set([...fields.values()].map((f) => f.noteId))], m);
    for (const [id, f] of fields) if (notesUnopened.has(f.noteId)) unopened.add(id);
    const ps = passagesOf(m, fields, cand.filter((id) => !unopened.has(id)));
    const r = await embedAll(ctx, ps, budget, stats);
    const got = new Set(r.vectors.map((v) => v.id));
    if (stats) stats.vectorsBackfilled += r.vectors.length;
    // Every covered id without a new vector stays to do (a miss, a cut), except a row that did not open.
    return { vectors: r.vectors, todo: rangesAdd(rangesSubtract(todo, covered), cand.filter((id) => !got.has(id) && !unopened.has(id))) };
  } finally {
    m.wipe();
  }
}

/** KTD9: embed the transaction's own passages (reusing unchanged ones), then backfill older ones. */
async function vectorsForSegment(
  tx: Db, key: WorkspaceKey, manifest: Manifest, p: Pending, delta: Merged, fields: ReadonlyMap<number, PassageFields>, ctx: EmbedCtx, stats?: HookStats,
): Promise<{ vectors: VectorEntry[]; todo: IdRanges }> {
  const own = passagesOf(delta, fields, delta.chunks.keys());
  const budget = new TxBudget(ctx);
  const keep = new Merged(null);
  try {
    const reuse = await reusable(tx, key, manifest, p.tomb, ctx.id, keep);
    const vectors: VectorEntry[] = [];
    const rest: Passage[] = [];
    for (const x of own) {
      const v = reuse.get(x.digest.toString('hex'));
      if (v) vectors.push({ id: x.id, digest: x.digest, scale: v.scale, q: Int8Array.from(v.q) });
      else rest.push(x);
    }
    if (stats) stats.vectorsReused += vectors.length;
    const e = await embedAll(ctx, rest, budget, stats);
    vectors.push(...e.vectors);
    if (stats) {
      stats.vectorsEmbedded += e.vectors.length;
      stats.vectorsMissed += e.missed.length + (delta.chunks.size - own.length);
    }
    const ownIds = new Set(delta.chunks.keys());
    const done = new Set(vectors.map((v) => v.id));
    const unembedded = [...ownIds].filter((id) => !done.has(id));
    // Removed ids stay in todo: a range over deleted ids costs one empty SELECT, cutting it would fragment the list.
    let todo = todoOf(manifest, ctx.id);
    // Backfill only when this transaction's own passages all embedded (a failing model is not asked 256 more times).
    if (unembedded.length === 0 && ctx.embedder?.state() === 'on' && budget.left() > 0) {
      const b = await backfill(tx, key, todo, ctx, budget, ownIds, stats);
      vectors.push(...b.vectors);
      todo = b.todo;
    }
    return { vectors, todo: rangesAdd(todo, unembedded) };
  } finally {
    keep.wipe();
  }
}

/**
 * A full rebuild from rows (no manifest, an unknown removal, a coverage mismatch): carry stored vectors over by digest,
 * embed what lacks one (this transaction's passages first, then the newest others, up to backfillMax) within the
 * budget, persist with the exact todo.
 */
async function rebuildIndex(tx: Db, key: WorkspaceKey, p: Pending, ctx: EmbedCtx, generation: number, stats?: HookStats): Promise<void> {
  const fields = new Map<number, PassageFields>();
  const merged = await buildFromRows(tx, key, ctx.id, fields);
  try {
    const all = passagesOf(merged, fields, merged.chunks.keys());
    carryVectors(merged, all, await carryCandidates(tx, key, ctx.id, merged));
    const lacking = all.filter((x) => !merged.vectors.has(x.id));
    const own = lacking.filter((x) => p.chunks.has(x.id));
    const others = lacking.filter((x) => !p.chunks.has(x.id)).sort((a, b) => b.id - a.id).slice(0, ctx.bounds.backfillMax);
    const budget = new TxBudget(ctx);
    const e = await embedAll(ctx, own, budget, stats);
    for (const v of e.vectors) merged.vectors.set(v.id, v);
    if (stats) {
      stats.vectorsEmbedded += e.vectors.length;
      stats.vectorsMissed += e.missed.length;
    }
    if (e.missed.length === 0 && ctx.embedder?.state() === 'on' && budget.left() > 0) {
      const b = await embedAll(ctx, others, budget, stats);
      for (const v of b.vectors) merged.vectors.set(v.id, v);
      if (stats) stats.vectorsBackfilled += b.vectors.length;
    }
    await persistFull(tx, key, merged, generation);
    if (stats) stats.rebuilds++;
  } finally {
    merged.wipe();
  }
}

async function persistSegment(tx: Db, key: WorkspaceKey, p: Pending, ctx: EmbedCtx, stats?: HookStats): Promise<void> {
  const kv = key.keyVersion;
  const { manifest, rowGeneration } = await readManifest(tx, key);
  const actual = (await dbCoverage(tx, kv)).coverage;
  if (!manifest || p.unknown) return rebuildIndex(tx, key, p, ctx, rowGeneration + 1, stats);
  const expected = expectedCoverage(manifest.coverage, p);
  // max ids cannot shrink by a removal in `expected`; compare counts and sums, and max only when no chunk left.
  const covOk = INDEX_TABLES.every((t) => expected[t].n === actual[t].n && expected[t].sum === actual[t].sum
    && (t === 'chunks' && p.tomb.size > 0 ? true : expected[t].max === actual[t].max));
  if (!covOk) return rebuildIndex(tx, key, p, ctx, rowGeneration + 1, stats);
  const fields = new Map<number, PassageFields>();
  const delta = await entriesFromRows(tx, key, {
    notes: [...p.notes], chunks: [...p.chunks].filter((id) => !p.tomb.has(id)), facts: [...p.facts], decisions: [...p.decisions], decision_links: [...p.links],
  }, new Merged(ctx.id), fields);
  try {
    const vec = await vectorsForSegment(tx, key, manifest, p, delta, fields, ctx, stats);
    const generation = manifest.generation + 1;
    const no = manifest.nextSegment;
    const h: LayerHeader = {
      v: 2, kind: 'segment', no, generation, keyVersion: kv, notes: [...delta.notes.values()], facts: [...delta.facts.values()],
      decisions: [...delta.decisions.values()], links: [...delta.links.values()], tomb: { chunks: [...p.tomb].map(([id, note]) => ({ id, note })) }, nChunks: 0,
    };
    const s = sealLayer(key, h, [...delta.chunks.values()], vecSection(ctx.id, vec.vectors));
    for (const v of vec.vectors) v.q.fill(0);
    await putObject(tx, kv, 'segment', no, generation, s.blob);
    const next: Manifest = {
      ...manifest, v: 2, generation, coverage: actual, segments: [...manifest.segments, { no, generation, bytes: s.bytes }], nextSegment: no + 1,
      vec: { embedder: ctx.id, todo: vec.todo },
    };
    if (stats) stats.segments++;
    if (next.segments.length > COMPACT_SEGMENTS || next.segments.reduce((a, x) => a + x.bytes, 0) > COMPACT_BYTES) {
      await compact(tx, key, next, ctx.id);
      if (stats) stats.compactions++;
      return;
    }
    await putObject(tx, kv, 'manifest', 0, generation, sealManifest(key, next));
  } finally {
    delta.wipe();
  }
}

/** Merge every segment into the base shards it touches (vector records touch their chunk's shard); rewrite only those. */
async function compact(tx: Db, key: WorkspaceKey, m: Manifest, embedder: string): Promise<void> {
  const kv = key.keyVersion;
  const merged = await loadMerged(tx, key, m, embedder);
  try {
    const touched = new Set<number>();
    const segRows = (await tx.query<{ shard_no: number; generation: string; blob_ct: Uint8Array }>(
      `SELECT shard_no, generation::text AS generation, blob_ct FROM zeusi.${B1_INDEX_TABLE} WHERE key_version = $1 AND kind = 'segment'`, [kv])).rows;
    for (const r of segRows) {
      const listed = m.segments.find((s) => s.no === r.shard_no);
      if (!listed) continue;
      const l = openLayer(key, { kind: 'segment', no: r.shard_no }, r.blob_ct, listed);
      try {
        for (const n of l.h.notes) touched.add(noteShard(n.id));
        for (const c of l.chunks) touched.add(noteShard(c.noteId));
        for (const t of l.h.tomb.chunks) touched.add(noteShard(t.note));
        for (const f of l.h.facts) touched.add(recordShard('facts', f.id));
        for (const d of l.h.decisions) touched.add(recordShard('decisions', d.id));
        for (const x of l.h.links) touched.add(recordShard('decision_links', x.id));
        for (const v of l.vectors) {
          const c = merged.chunks.get(v.id);
          if (c) touched.add(noteShard(c.noteId));
        }
      } finally {
        l.plain.fill(0);
      }
    }
    const generation = m.generation;
    const base = new Map(m.base.map((b) => [b.no, b]));
    for (const l of baseLayers(merged, generation, kv, touched)) {
      const s = sealLayer(key, l.h, l.chunks, vecSection(merged.embedder, l.vectors));
      await putObject(tx, kv, 'base', l.h.no, generation, s.blob);
      base.set(l.h.no, { no: l.h.no, generation, bytes: s.bytes });
    }
    await tx.query(`DELETE FROM zeusi.${B1_INDEX_TABLE} WHERE key_version = $1 AND kind = 'segment'`, [kv]);
    const next: Manifest = { ...m, base: [...base.values()].sort((a, b) => a.no - b.no), segments: [], nextSegment: m.nextSegment };
    await putObject(tx, kv, 'manifest', 0, generation, sealManifest(key, next));
  } finally {
    merged.wipe();
  }
}

// ---------------------------------------------------------------------------
// The packed form (the B1 cache value): Buffers and typed arrays only.

export interface IndexRecords { notes: NoteEntry[]; facts: FactEntry[]; decisions: DecisionEntry[]; links: LinkEntry[] }

export interface Packed {
  /** The manifest generation this copy matches (0: no persisted manifest). */
  readonly generation: number;
  readonly coverage: Coverage;
  /** Chunk ids ascending, and each chunk's note id. */
  readonly chunkIds: Float64Array;
  readonly chunkNotes: Float64Array;
  /** Distinct lexemes, UTF-8, sorted bytewise; termOff has n+1 offsets. */
  readonly terms: Buffer;
  readonly termOff: Uint32Array;
  /**
   * Postings of term t: postStart[t] .. postStart[t+1]; posting g = chunk ordinal postChunk[g] (16-bit while the
   * workspace has <= 65535 chunks) with postNPos[g] positions (<= 255: the tsvector cap). Positions are laid out in
   * posting order; the offset of posting g = postPosSample[g >> 6] + the counts of the postings before g in its
   * block of 64 (a sampled prefix sum: about 1.06 bytes per posting instead of 4).
   */
  readonly postStart: Uint32Array;
  readonly postChunk: Uint16Array | Uint32Array;
  readonly postNPos: Uint8Array;
  readonly postPosSample: Uint32Array;
  readonly positions: Uint16Array;
  /** notes / facts / decisions / links as UTF-8 JSON. */
  readonly records: Buffer;
  /**
   * KTD8, meaning vectors of `embedder` by chunk ordinal: vecQ[i * LOCAL_EMBED_DIMS ..] int8 values, vecScale[i],
   * vecHas[i] = 1 when present. Allocated for every chunk when meaning search is on (a read-side fill writes into
   * them, so the accounted bytes never change); empty and `embedder` null when it is off.
   */
  readonly embedder: string | null;
  readonly vecQ: Int8Array;
  readonly vecScale: Float32Array;
  readonly vecHas: Uint8Array;
  /** Plain bytes of all the above (the cache accounts bytes x 1.25). */
  readonly bytes: number;
}

/**
 * Pack a merged state (transient term interning; the result holds no Map). With `meaning`, the vector arrays are
 * allocated for every chunk and hold m's live vectors.
 */
export function pack(m: Merged, generation: number, meaning = false): Packed {
  const chunks = [...m.chunks.values()].sort((a, b) => a.id - b.id);
  const chunkIds = new Float64Array(chunks.length);
  const chunkNotes = new Float64Array(chunks.length);
  const intern = new Map<string, number>();
  const termBytes: Buffer[] = [];
  const nPost: number[] = [];
  const nPos: number[] = [];
  chunks.forEach((c, i) => {
    chunkIds[i] = c.id;
    chunkNotes[i] = c.noteId;
    eachTerm(c.vec, (term, _at, np) => {
      const k = term.toString('latin1');
      let t = intern.get(k);
      if (t === undefined) {
        t = termBytes.length;
        intern.set(k, t);
        termBytes.push(Buffer.from(term));
        nPost.push(0);
        nPos.push(0);
      }
      nPost[t]!++;
      nPos[t]! += np;
    });
  });
  const order = termBytes.map((_, i) => i).sort((a, b) => Buffer.compare(termBytes[a]!, termBytes[b]!));
  const rank = new Uint32Array(order.length);
  order.forEach((t, r) => { rank[t] = r; });
  const termOff = new Uint32Array(order.length + 1);
  const postStart = new Uint32Array(order.length + 1);
  const posOfTerm = new Uint32Array(order.length + 1);
  order.forEach((t, r) => {
    termOff[r + 1] = termOff[r]! + termBytes[t]!.length;
    postStart[r + 1] = postStart[r]! + nPost[t]!;
    posOfTerm[r + 1] = posOfTerm[r]! + nPos[t]!;
  });
  const terms = Buffer.alloc(termOff[order.length]!);
  order.forEach((t, r) => termBytes[t]!.copy(terms, termOff[r]!));
  const totalPost = postStart[order.length]!;
  const postChunk = chunks.length <= 0xffff ? new Uint16Array(totalPost) : new Uint32Array(totalPost);
  const postNPos = new Uint8Array(totalPost);
  const positions = new Uint16Array(posOfTerm[order.length]!);
  const postCur = postStart.slice(0, order.length);
  const posCur = posOfTerm.slice(0, order.length);
  chunks.forEach((c, i) => {
    eachTerm(c.vec, (term, at, np) => {
      if (np > 0xff) throw new IndexStale('more positions than the tsvector cap');
      const r = rank[intern.get(term.toString('latin1'))!]!;
      const slot = postCur[r]!++;
      postChunk[slot] = i;
      postNPos[slot] = np;
      for (let j = 0; j < np; j++) positions[posCur[r]! + j] = c.vec.readUInt16LE(at + 2 * j);
      posCur[r]! += np;
    });
  });
  // Postings and their positions are both in term-major order, so one running sum gives every block start.
  const postPosSample = new Uint32Array((totalPost >> 6) + 1);
  for (let g = 0, off = 0; g < totalPost; g++) {
    if ((g & 63) === 0) postPosSample[g >> 6] = off;
    off += postNPos[g]!;
  }
  intern.clear();
  const records = Buffer.from(JSON.stringify({
    notes: [...m.notes.values()].sort((a, b) => a.id - b.id), facts: [...m.facts.values()].sort((a, b) => a.id - b.id),
    decisions: [...m.decisions.values()].sort((a, b) => a.id - b.id), links: [...m.links.values()].sort((a, b) => a.id - b.id),
  } satisfies IndexRecords), 'utf8');
  const withVec = meaning && m.embedder !== null;
  const n = withVec ? chunks.length : 0;
  const vecQ = new Int8Array(n * LOCAL_EMBED_DIMS);
  const vecScale = new Float32Array(n);
  const vecHas = new Uint8Array(n);
  if (withVec) {
    chunks.forEach((c, i) => {
      const v = m.liveVector(c.id);
      if (!v || v.q.length !== LOCAL_EMBED_DIMS) return;
      vecQ.set(v.q, i * LOCAL_EMBED_DIMS);
      vecScale[i] = v.scale;
      vecHas[i] = 1;
    });
  }
  const bytes = chunkIds.byteLength + chunkNotes.byteLength + terms.length + termOff.byteLength + postStart.byteLength + postChunk.byteLength
    + postNPos.byteLength + postPosSample.byteLength + positions.byteLength + records.length + vecQ.byteLength + vecScale.byteLength + vecHas.byteLength;
  return {
    generation, coverage: m.coverage(), chunkIds, chunkNotes, terms, termOff, postStart, postChunk, postNPos, postPosSample, positions, records,
    embedder: withVec ? m.embedder : null, vecQ, vecScale, vecHas, bytes,
  };
}

/**
 * Zero every buffer of a packed copy (eviction; best effort, parent §4.3 step 3). Generic over every ArrayBuffer view
 * the object holds, so an array added later is never missed (KTD8).
 */
export function wipePacked(p: Packed): void {
  for (const v of Object.values(p)) if (ArrayBuffer.isView(v) && !(v instanceof DataView)) (v as Uint8Array).fill(0);
}

/** The term index of `word`, or -1. */
export function termIndex(p: Packed, word: string): number {
  const w = Buffer.from(word, 'utf8');
  let lo = 0;
  let hi = p.termOff.length - 2;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const c = Buffer.compare(p.terms.subarray(p.termOff[mid]!, p.termOff[mid + 1]!), w);
    if (c === 0) return mid;
    if (c < 0) lo = mid + 1;
    else hi = mid - 1;
  }
  return -1;
}

/** Positions of term `t` in the chunk with ordinal `ord`, or undefined. */
export function positionsOf(p: Packed, t: number, ord: number): number[] | undefined {
  let lo = p.postStart[t]!;
  let hi = p.postStart[t + 1]! - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const c = p.postChunk[mid]!;
    if (c === ord) {
      let off = p.postPosSample[mid >> 6]!;
      for (let g = mid & ~63; g < mid; g++) off += p.postNPos[g]!;
      return Array.from(p.positions.subarray(off, off + p.postNPos[mid]!));
    }
    if (c < ord) lo = mid + 1;
    else hi = mid - 1;
  }
  return undefined;
}

/** Chunk ordinals that hold term `t`. */
export function chunksOf(p: Packed, t: number): Uint16Array | Uint32Array {
  return p.postChunk.subarray(p.postStart[t]!, p.postStart[t + 1]!);
}

/** The records (decoded per request; never kept beside the packed copy). */
export function recordsOf(p: Packed): IndexRecords {
  return JSON.parse(p.records.toString('utf8')) as IndexRecords;
}

// ---------------------------------------------------------------------------
// Read side: the persisted index, or a build from rows

export interface LoadOutcome { packed: Packed; rebuilt: boolean }

/**
 * The packed index of key.keyVersion for a read: the persisted one when its manifest opens, every listed
 * object opens and matches, and its coverage equals `dbCov`; otherwise a build from rows (nothing written).
 * `meaning` (search on): keep and pack the vectors of that embedder; a build from rows carries the stored ones over
 * by digest (KTD7). Without it, no vector is kept in memory.
 */
export async function loadPacked(db: Db, key: WorkspaceKey, dbCov: Coverage, meaning?: { embedder: string }): Promise<LoadOutcome> {
  const embedder = meaning?.embedder ?? null;
  const hasTable = await hasIndexTable(db);
  let generation = 0;
  if (hasTable) {
    const { manifest, rowGeneration } = await readManifest(db, key);
    generation = rowGeneration;
    if (manifest && sameCoverage(manifest.coverage, dbCov)) {
      try {
        const merged = await loadMerged(db, key, manifest, embedder);
        try {
          return { packed: pack(merged, manifest.generation, embedder !== null), rebuilt: false };
        } finally {
          merged.wipe();
        }
      } catch (e) {
        if (!(e instanceof IndexStale)) throw e;
      }
    }
  }
  const fields = embedder !== null ? new Map<number, PassageFields>() : undefined;
  const merged = await buildFromRows(db, key, embedder, fields);
  try {
    if (embedder !== null && fields && hasTable) carryVectors(merged, passagesOf(merged, fields, merged.chunks.keys()), await carryCandidates(db, key, embedder, merged));
    return { packed: pack(merged, generation, embedder !== null), rebuilt: true };
  } finally {
    merged.wipe();
  }
}

/** The manifest row's generation (0 when none): the cache freshness key, read in the request (still sealed). */
export async function manifestGeneration(db: Db, kv: number): Promise<number> {
  if (!(await hasIndexTable(db))) return 0;
  const r = (await db.query<{ g: string }>(`SELECT generation::text AS g FROM zeusi.${B1_INDEX_TABLE} WHERE key_version = $1 AND kind = 'manifest' AND shard_no = 0`, [kv])).rows[0];
  return r ? Number(r.g) : 0;
}
