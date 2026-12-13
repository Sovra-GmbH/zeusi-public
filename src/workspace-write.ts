// Writes into a caller's OWN personal workspace (docs/plans/2026-11-18-workspace-write-import-plan.md
// KTD5, KTD6; R4, R5, R6). Three actions, each for one (tenant, grant) taken from the authenticated
// principal by the hosted handler (src/mcp-hosted.ts), never from the request:
//
//   preview   the request's documents -> a private inbox (0700 dir, 0600 files) -> prepareImport
//             (src/import-run.ts, UNCHANGED pipeline: adapters -> runExportFilter -> importer dry pass
//             with the seed wall: soft wall + quarantine counted). The pipeline is offline; the workspace's
//             own write session is read only for its room and for which record handles are its people
//             (structuredFate: which decision / rule / focus entries would stay notes). The prepared
//             run (filtered text only; the inbox is removed at once; sealed, see Disk) is kept under an opaque 256-bit
//             preview id bound to (tenant, grant), TTL 30 min. Returns counts and, for ADMITTED notes
//             only, a title and first line (each through the serve wall); never quarantined text.
//   commit    exactly that prepared run, once, into the caller's schema through a TenantWriter
//             session (src/tenants.ts): executeImport with IMPORT_PROFILE renamed per workspace (own
//             advisory lock, own ingest_runs rows). A second commit is a no-op that returns the first
//             result. Unknown, expired, another tenant's or another grant's preview: one static refusal.
//   upload    (docs/plans/2026-12-01-bulk-import-preview.md) many markdown notes over several calls, each note
//             with its relative path: each call runs the same pipeline on its notes (keepPaths: the note
//             keeps its folder, stored at import:<project>/<path>; one run per scope from the vault's folder
//             rules) and keeps only the sealed filtered runs ("parts") in an upload bound to (tenant, grant),
//             for at most uploadTtlMs (24 h). previewUpload turns the whole upload into ONE preview (same
//             TTL) that commit saves like any other: parts of one scope are unsealed into one run.
//   sync      an incremental batch. Two layouts, one key function (syncStoredPath):
//             * the HQ export (`<project>/YYYY-MM-DD-<slug>.md`) is staged and filtered exactly as
//               before, then importVault with HQ_PROFILE renamed per workspace;
//             * any other relative `.md` path (uploadPathProblem, folders kept) goes through the
//               same markdown adapter, export filter and seed wall as an upload (keepPaths), then
//               importVault with that profile's kind and `hq:` prefix (deletes: false). A path the
//               wall drops is counted and not stored. Project follows the vault folder rules
//               (uploadScope); kind, date and title come from frontmatter when they are present,
//               else the file name and the sync time. Two paths that would be stored as the same
//               note, or a folder spelled two ways in one batch, refuse the batch before any write.
//             Then ONLY the paths the batch lists as gone are marked deleted (the importer's own
//             statements, under its DELETE_GUARD), and only when the row is a zeus_memory note at
//             that same path key, in the caller's schema only.
//
// Caps (WORKSPACE_WRITE_CAPS) are checked before anything is written; refusals are actionable and
// never echo content. Counts only leave this module (and go to the audit, src/workspace-audit.ts).
//
// Routing (C6, docs/plans/2026-11-19-c6-write-path.md KTD1-KTD4, KTD9): commit and sync take the
// profile's importer lock on the writer session FIRST, then read the workspace's enc_state
// (TenantRouter.encState through `encState`; any failure refuses with WRITES_OFF), then pick the route
// with writeRouteFor (src/write-route.ts) and do ALL the work under that lock (importVault re-enters it,
// the active check, the structured writes, the sync deletions). Plain route (off / enrolled): today's
// SQL, unchanged. Sealed route (verified / on): the session key comes from the caller's `unlock` (the
// request's C4 session wrap, src/mcp-hosted.ts), only then, and is disposed in `finally`; a call with
// any row of another shape or key_version is refused (WORKSPACE_CHANGING). Other states are refused
// before anything is read or written.
//
// Disk (review P1-1 of #32): a preview keeps its prepared run on disk for up to 30 minutes, one
// file per note (a tiny-conversation chat export of 783 KB became 6 973 files, about 28 MB
// allocated). C2 (docs/plans/2026-11-18-c2-log-disk-hygiene.md KTD3-KTD5): the kept run is SEALED
// (src/preview-seal.ts): every file AES-256-GCM under a per-preview key held in memory only, under a
// neutral name; the relative paths stay in memory too. The inbox uses neutral names (`001.md`; the
// former name is the markdown adapter's logical name, in memory). Plain text exists on the work disk
// only inside the preview call (inbox, staging, filtered: removed before it returns) and inside the
// commit call (the run unsealed into a fresh private dir, removed in `finally`); removal does not
// overwrite, so freed disk blocks can keep those bytes until reused. This is staging hygiene, not
// workspace encryption. The work root therefore lives OFF the data volume that holds mcp-oauth.json and the
// ledgers (src/mcp.ts workspaceWriteSetup refuses a work root on the same filesystem), a preview is
// capped at previewNotes notes (staging stops at the cap) and at the workspace's remaining room, and
// every kept preview is charged its MEASURED allocated bytes against a per-preview, a per-workspace
// and a global budget, plus a free-space floor on the work filesystem.

import { createHash, randomBytes } from 'node:crypto';
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, statfsSync, utimesSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, relative, sep } from 'node:path';
import type { Db } from './db.ts';
import { runExportFilter, WITHHELD_MARKER } from './hq-export.ts';
import {
  executeImport, FILTERED_DIR, keptImport, prepareImport, SCOPE_PROJECT, STAGING_DIR, structuredPreview, type ImportRealResult, type ImportScope, type KeptImport,
  type PreparedImport,
} from './import-run.ts';
import { folderPrefixes, normalizeUploadPath, parseBundles, uploadPathKey, uploadPathProblem, uploadScope, UploadRefused, type UploadNote } from './import-upload.ts';
import { freshString } from './fresh-string.ts';
import { ABOUT_URI, PERSONAL_DECISIONS_HANDLE, PERSONAL_DECISIONS_PENDING } from './about.ts';
import { ImportInputError, ImportNotesCapError, type ImportInput } from './importers/onboard.ts';
import { KEPT_AS_NOTE_REASONS, type KeptAsNoteReason } from './importers/structured.ts';
import { HQ_FILE_RE, HQ_PROFILE, HQ_PROJECT_RE, IMPORT_PROFILE, IMPORT_TREE_PROFILE, importTreeFormatProblem, type ImportProfile } from './importers/profile.ts';
import { DELETE_GUARD, importVault, parseNoteDate, scopeFor, splitNote } from './importers/vault.ts';
import { tryLockImporter, unlockImporter } from './ingest-run.ts';
import { defaultServeCheck, withheld, type ServeCheck } from './mcp-wall.ts';
import { loadWall, seedWall } from './wall.ts';
import { destroySealed, readSealed, relocateSealed, sealRun, unsealInto, unsealRun, type SealedRun } from './preview-seal.ts';
import { gatedRunDir, runDirGate } from './run-dir.ts';
import type { SourcesConfig } from './sources.ts';
import { assertTenantId, TENANT_ID_RE } from './tenant-ddl.ts';
import { sealedDigestReady } from './tenant-overlay.ts';
import { MAX_TENANTS, WORKSPACE_PERSON_HANDLE } from './tenants.ts';
import type { WsAuditAction, WsAuditCounts, WsAuditOutcome, WsAuditSink } from './workspace-audit.ts';
import { mixedShape, SEALED_BODY_BYTES_SQL, SealRefused, sealedSoFar, WorkspaceKey, type UnlockedKey } from './workspace-seal.ts';
import { PLAIN_ROUTE, sealedTx, writeRouteFor, WriteRouteRefused, type IndexHook, type IndexHookFactory, type WriteRoute } from './write-route.ts';

/** Size caps [estimate] (OD7). The hosted body cap (src/mcp-hosted.ts MAX_BODY_BYTES, 1 MiB) comes first. */
export const WORKSPACE_WRITE_CAPS = {
  previewDocuments: 50,
  /** Non-markdown documents (decision logs, chat exports): one importer input each. */
  previewFileDocuments: 10,
  documentBytes: 256 * 1024,
  previewTotalBytes: 900 * 1000,
  syncItems: 100,
  syncItemBytes: 256 * 1024,
  syncDeleted: 200,
  /*
   * Vault upsert (zeusi_vault_upsert) [estimate]: the sync's batch limits, and a bytes-per-call bound below the
   * hosted body cap (1 MiB after JSON escaping), as for an upload call.
   */
  vaultItems: 100,
  vaultItemBytes: 256 * 1024,
  vaultDeleted: 200,
  vaultCallBytes: 700_000,
  workspaceNotes: 5000,
  /** Note rows of any status (removed notes keep a row, with their text blanked). */
  workspaceRows: 20_000,
  workspaceBytes: 50 * 1024 * 1024,
  /** Pending previews kept per workspace (the oldest is dropped) and in total. */
  previewsPerTenant: 3,
  /**
   * Open previews (those still holding prepared text on disk) in total. At least MAX_TENANTS x
   * previewsPerTenant (review P2-7 of #31): other workspaces filling their own allowance can never
   * refuse this workspace's previews by COUNT. The disk is bounded by the byte budgets below, not by
   * this count: request bytes say little about disk use (review P1-1 of #32: one 783 KB export of
   * tiny conversations staged 6 973 notes, one file each, about 28 MB allocated at 4 KiB per file).
   */
  previewsTotal: MAX_TENANTS * 3,
  /**
   * Notes one preview may stage (staging stops at the cap; nothing is kept). Also never more than the
   * workspace's remaining room (workspaceNotes / workspaceRows minus what it holds): a preview that
   * could never be committed keeps no files.
   */
  previewNotes: 1000,
  /**
   * MEASURED allocated bytes (st_blocks x 512, every file and directory of the prepared run) one kept
   * preview may hold. 1000 notes at the 4 KiB minimum allocation are about 4 MiB, plus the filtered
   * text (at most about 1 MB from 900 KB of documents) and directories.
   */
  previewDiskBytes: 8 * 1024 * 1024,
  /** Measured bytes of one workspace's open previews together (its own oldest go first to fit). */
  tenantDiskBytes: 16 * 1024 * 1024,
  /**
   * Measured bytes of all open previews together: MAX_TENANTS x tenantDiskBytes (3.2 GiB), so no
   * workspace's own allowance is refused by others (P2-7). The free-space floor below protects the
   * work filesystem when it is smaller than that.
   */
  diskBytesTotal: MAX_TENANTS * 16 * 1024 * 1024,
  /** A preview is refused when the work filesystem would have less than this free afterwards. */
  workDiskFloorBytes: 512 * 1024 * 1024,
  /** Items shown in a preview (titles / first lines of admitted notes). */
  previewItemsShown: 20,
  /*
   * Uploads (docs/plans/2026-12-01-bulk-import-preview.md KTD10) [estimate]. The hosted body cap (1 MiB,
   * JSON escaping included) binds a call first; these bound the in-process API too.
   */
  /** UTF-8 bytes of the bundles of one upload call. */
  uploadCallBytes: 1_000_000,
  /** Notes one upload (and so its one preview) holds. */
  uploadNotes: 2_500,
  /** UTF-8 bytes of the note texts of one upload. */
  uploadBytes: 25_000_000,
  /**
   * Review r1 P1-2: UTF-8 bytes of the paths of one upload's notes, and the distinct folders (folder prefixes) of one
   * upload. They bound the memory an upload holds for its paths, whatever the pipeline admits.
   */
  uploadPathBytes: 500_000,
  uploadFolders: 5_000,
  /**
   * Review r2 P1: decision, rule and focus entries (the records the headed `## <time> <handle>` entries of the admitted
   * notes parse into, ImportPreview.structured.records) of one upload. The upload preview counts them all again, sends
   * their handles to the workspace in one query and keeps that handle map across the query; the commit writes them one
   * by one. The smallest such entry is 48 bytes, so 25 MB of text could hold about 500,000 (a documents preview, 900 KB:
   * about 18,000).
   */
  uploadRecords: 10_000,
  /** Open uploads per workspace (a new one replaces the older) and upload previews per workspace (likewise). */
  uploadsPerTenant: 1,
  uploadPreviewsPerTenant: 1,
  /**
   * Review r1 P1-2 (memory, decision of 1 Dec 2026): open uploads plus upload previews still holding parts, over every
   * workspace together. A new upload is refused while they are this many (retry later); documents previews do not count.
   * Re-derived in review r3 P1 [measured, this Mac, Node 26; docs/plans/2026-12-01-bulk-import-preview.md KTD17]. No kept
   * answer holds a slice of a note any more (freshString, the tombstone's JSON). So one slot at its worst (2,500 notes,
   * 5,000 folders, 500 KB of paths, each path a two-byte string, 10,000 entries with as many handles) retains about
   * 3.2 MiB as an open upload and 2.1 MiB as an upload preview, plus about 3.7 MiB while that preview waits for its people
   * query. Large notes whose titles and first lines have no whitespace (25 calls of one 950 KB note) retain about 0.1 MiB
   * a slot; review r3 measured 16.5 MiB for 20 such notes of 900 KB at dd1cd75. At 4 MiB per slot, 16 slots are 64 MiB.
   */
  uploadsOpenTotal: 16,
  /**
   * Review r3 P1: committed upload previews. They hold no slot and only answer a repeat (the commit's result, and through
   * the upload's tombstone the preview's answer, kept serialized). A workspace keeps its newest uploadCommittedPerTenant
   * and the store its newest uploadCommittedTotal (older commits go first, with their tombstones), each at most
   * UPLOAD_COMMITTED_TTL_MS after its commit. One holds at most about 0.1 MiB [measured: 93 KiB for the largest answer,
   * 20 items with 767-byte paths and control-character titles and first lines, scaled to 1,024-byte paths: about 0.1 MiB],
   * so 64 hold at most about 6.5 MiB.
   */
  uploadCommittedPerTenant: 2,
  uploadCommittedTotal: 64,
  /** MEASURED allocated bytes of one upload's sealed parts (and so of the preview that takes them over). */
  uploadDiskBytes: 64 * 1024 * 1024,
  /** One workspace's open upload and upload preview together. Documents previews have their own budget. */
  uploadTenantDiskBytes: 128 * 1024 * 1024,
  /**
   * Every open upload and upload preview of every workspace together: MAX_TENANTS x uploadTenantDiskBytes (review r1
   * P2-4, as diskBytesTotal for documents previews), so other workspaces filling their own allowance never refuse this
   * workspace's. The free-space floor (workDiskFloorBytes) and uploadsOpenTotal are the real bounds.
   */
  uploadDiskBytesTotal: MAX_TENANTS * 128 * 1024 * 1024,
  /** Folders listed in an upload preview (admitted notes per top folder). */
  previewFoldersShown: 20,
} as const;
export const PREVIEW_TTL_MS = 30 * 60_000;
/** An upload and the preview made from it last this long by default, and never longer (KTD6). */
export const UPLOAD_TTL_MS = 24 * 3600_000;
export const UPLOAD_TTL_MIN_MS = 30 * 60_000;
export const UPLOAD_TTL_MAX_MS = 24 * 3600_000;
/** Review r3 P1: a committed upload preview (and its upload's tombstone) lasts at most this long after its final commit. */
export const UPLOAD_COMMITTED_TTL_MS = 30 * 60_000;
/** How often the expiry sweep runs without any call (KTD6). */
export const SWEEP_EVERY_MS = 60_000;
export const PREVIEW_ID_RE = /^[A-Za-z0-9_-]{43}$/;
export const WS_HOST = 'zeusi-mcp';
/** Scope of imported items inside a workspace (OD2: the pipeline's default import scope; it means "this workspace"). */
export const WS_SCOPE = 'work';

/** A deliberate refusal: safe, actionable text (no content, no path, no id of anyone else's). */
export class WorkspaceWriteRefused extends Error {
  override name = 'WorkspaceWriteRefused';
}

export const PREVIEW_UNKNOWN =
  'Unknown or expired preview_id: nothing was saved. Previews last 30 minutes (a preview of an upload: up to 24 hours) and belong to the connection that made them. '
  + 'Run zeusi_import_preview again, show the user the new preview, and commit only after they say yes.';
/** Unknown, expired, replaced, another workspace's or another grant's upload: one static text (KTD6). */
export const UPLOAD_UNKNOWN =
  'Unknown or expired upload_id: nothing was added. An upload lasts up to 24 hours, belongs to the connection that started it, and a newer upload of the same workspace replaces it. '
  + 'Start a new upload: call zeusi_import_upload without upload_id.';
export const UPLOAD_USED =
  'This upload was already turned into a preview: nothing was added. Call zeusi_import_preview with the same upload_id to see that preview again, or start a new upload without upload_id.';
export const UPLOAD_TENANT_FULL =
  'Your workspace already holds an upload or an upload preview that uses its room for large uploads; nothing was added from this call. '
  + 'Commit or let that preview expire (up to 24 hours), or preview the upload you have, then upload the rest.';
export const UPLOAD_DISK_FULL =
  'Zeusi has no room for another large upload right now; nothing was added from this call. '
  + 'Retry later: an upload is kept up to 24 hours before the preview and up to 24 hours after it (48 hours at most).';
/** Review r1 P1-2: uploadsOpenTotal open uploads and upload previews are held already (all workspaces together). */
export const UPLOAD_STORE_FULL =
  'Zeusi is holding too many open uploads right now; nothing was added from this call. '
  + 'Retry later: an upload is kept up to 24 hours before the preview and up to 24 hours after it (48 hours at most).';
export const WRITES_OFF =
  'Filling your memory is not available on this server right now: nothing was read or saved. Your workspace and everything in it are unchanged. Try again later.';
export const WRITE_BUSY =
  'Another write into your workspace is running right now: nothing was saved by this call. Retry in a minute.';
/** C6 KTD14: the workspace is moving between states (encrypting, decrypting, ...), or holds rows of another shape. */
export const WORKSPACE_CHANGING =
  'Your workspace is in the middle of a change you started; nothing was saved. Try again in a few minutes.';
/** C6 KTD14: the workspace needs this connection's key and it is not available (no or another session wrap). */
export const WORKSPACE_LOCKED =
  'This connection cannot write to your workspace right now; nothing was saved. Sign in to Zeusi again from your assistant, then retry.';
export const PREVIEW_DISK_FULL =
  'Zeusi has no room for more open previews right now; nothing was saved. Retry in a few minutes (open previews expire after 30 minutes).';

/** Who is writing: from the authenticated principal only (src/mcp-hosted.ts). */
export interface WorkspaceCaller {
  tenantId: string;
  grantId: string;
  subject: string | null;
  requestId: string | null;
  /**
   * C6 KTD4: the session DEK of THIS request (src/mcp-hosted.ts: the request's bearer and its C4 session
   * wrap, src/workspace-keys.ts openSessionDek). Called only when the workspace is verified or on, at
   * most once per call; its tenant and grant must equal the caller's or it is dropped (zeroed). No
   * other unlock path.
   */
  unlock?: (() => UnlockedSessionKey | null) | undefined;
}

/** What `unlock` returns: the unwrapped DEK and the grant it was wrapped for. */
export interface UnlockedSessionKey extends UnlockedKey {
  tenant: string;
  grantId: string;
}

/** A refusal that is already audited (the caller's catch must not audit it again). */
class AuditedRefusal extends WorkspaceWriteRefused {}

export type PreviewDocument =
  /** `path` (an upload): the note's relative path, its logical inbox name; `mtime` stands in for the file time. */
  | { kind: 'markdown'; text: string; title?: string | undefined; path?: string | undefined; mtime?: Date | null | undefined }
  | { kind: 'decision-log'; text: string; format?: 'markdown' | 'jsonl' | undefined }
  | { kind: 'claude-export' | 'chatgpt-export'; text: string };

export interface SyncItem { path: string; text: string }

export interface WorkspaceWritesOptions {
  /** Private parent of every inbox / run dir (created 0700; emptied at start: previews are memory-only). */
  workRoot: string;
  /** A TenantWriter session for exactly this workspace (src/tenants.ts). */
  openWrite: (tenantId: string) => Promise<Db>;
  /**
   * C6 KTD2: the workspace's catalog status and enc_state, uncached (TenantRouter.encState). Any throw
   * refuses the write (WRITES_OFF, audit `refused`). Required: there is no default route.
   */
  encState: (tenantId: string) => Promise<{ status: string; encState: string }>;
  /** C6 KTD10: the B1 index hook of sealed writes (default NO_INDEX_HOOK); C7: src/b1-index.ts b1IndexHook (a factory). */
  indexHook?: IndexHook | IndexHookFactory | undefined;
  audit?: WsAuditSink | undefined;
  now?: (() => number) | undefined;
  serveCheck?: ServeCheck | undefined;
  /** TEST seam: free bytes on the work filesystem (default statfs). */
  freeBytes?: ((path: string) => number | null) | undefined;
  /** TEST seam: the random name of each run / sync work dir (src/run-dir.ts), so a test can force a walled name first. */
  runName?: (() => string) | undefined;
  /** TEST seam: the random preview id candidates (servablePreviewId), so a test can force a withheld one first. */
  previewIdSource?: (() => string) | undefined;
  /** How long an upload, and a preview made from it, lasts (KTD6): default UPLOAD_TTL_MS, 30 min to 24 h. */
  uploadTtlMs?: number | undefined;
  /** TEST seam: the period of the expiry sweep that runs without any call (default SWEEP_EVERY_MS). */
  sweepEveryMs?: number | undefined;
}

export const PREVIEW_ID_ATTEMPTS = 50;

/**
 * A random preview id that the serve guard passes. The whole preview result is served through the guard
 * (src/mcp-server.ts writeResult: wallFilter over every string), so an id that trips it (about 1 random
 * 43-character id in 80 000 spells a walled term or a credential shape) withholds the whole preview at
 * random. Re-roll such an id; never weaken the guard. Throws after PREVIEW_ID_ATTEMPTS refusals.
 */
export function servablePreviewId(check: ServeCheck, source: () => string = () => randomBytes(32).toString('base64url')): string {
  for (let i = 0; i < PREVIEW_ID_ATTEMPTS; i++) {
    const id = source();
    if (PREVIEW_ID_RE.test(id) && !withheld([id], check)) return id;
  }
  throw new Error('preview: no preview id the serve guard passes');
}

/**
 * A kept preview's run: the pipeline's metadata (its paths are dead; review r2 P1: never the per-handle map) and the
 * sealed files with their key.
 */
interface KeptRun {
  meta: KeptImport;
  /** The filtered folder's path relative to the run (where the importer reads). */
  filteredRel: string;
  sealed: SealedRun;
  /** The run's scope (one prepareImport per scope; its notes live under SCOPE_PROJECT[scope]/). */
  scope: ImportScope;
}

/** `documents`: one pasted-documents run (30 min). `upload`: the parts of one upload (uploadTtlMs). */
type PreviewKind = 'documents' | 'upload';

interface PreviewEntry {
  kind: PreviewKind;
  tenantId: string;
  grantId: string;
  expires: number;
  /** The runs a commit imports; null once a commit saved every note (their files are gone then). */
  runs: KeptRun[] | null;
  bytes: number;
  /** Measured allocated bytes of the runs on disk (0 once their files are gone). */
  disk: number;
  notes: number;
  result: CommitResult | null;
  running: Promise<CommitOutcome> | null;
  /** Review r3 P1: an upload preview's place in the order of final commits (retireUploadPreview); null before, and for documents. */
  committed: number | null;
}

/** A commit's answer, and whether it is final (every note saved): a partial one keeps the runs for a retry. */
interface CommitOutcome {
  result: CommitResult;
  final: boolean;
}

/** A workspace's active notes, note rows of any status and stored body bytes (WorkspaceWrites.usage). */
interface Usage {
  notes: number;
  rows: number;
  bytes: number;
}

/** Running counts of an upload (numbers only). */
interface UploadCounts {
  admitted: number;
  quarantined: number;
  withheld_entries: number;
  dropped_files: number;
  errors: number;
  deduped: number;
  skipped: Record<string, number>;
}

/**
 * An open upload (KTD6): its sealed parts, and what it knows of its paths (in memory only). Review r1 P1-2: the two maps
 * hold fixed-size hashes (pathHash), never a path, and are cleared once a preview takes the parts over.
 */
interface UploadEntry {
  tenantId: string;
  grantId: string;
  expires: number;
  parts: KeptRun[];
  /** Hash of the path key (NFC, lower case) -> hash of the text: duplicate refusal and the resend no-op. */
  paths: Map<string, string>;
  /** Hash of a folder prefix key -> hash of its one spelling in this upload. */
  folders: Map<string, string>;
  /** UTF-8 bytes of the paths of the notes uploaded (uploadPathBytes). */
  pathBytes: number;
  /** Review r2 P1: decision, rule and focus entries of the admitted notes (uploadRecords); a count, never a handle. */
  records: number;
  notes: number;
  bytes: number;
  calls: number;
  disk: number;
  counts: UploadCounts;
  /**
   * Set once a preview took the parts over: that preview's id and answer, replayed until the preview is gone. Review r3
   * P1: the answer is kept serialized (JSON), never as the object built from the notes.
   */
  used: { previewId: string; answer: string } | null;
}

/** Review r1 P1-2: what an upload keeps of a path, a folder or a text: 22 base64url characters of its sha256. */
const pathHash = (s: string): string => createHash('sha256').update(s, 'utf8').digest('base64url').slice(0, 22);

const emptyUploadCounts = (): UploadCounts => ({ admitted: 0, quarantined: 0, withheld_entries: 0, dropped_files: 0, errors: 0, deduped: 0, skipped: {} });
function addUploadCounts(a: UploadCounts, b: UploadCounts): void {
  a.admitted += b.admitted;
  a.quarantined += b.quarantined;
  a.withheld_entries += b.withheld_entries;
  a.dropped_files += b.dropped_files;
  a.errors += b.errors;
  a.deduped += b.deduped;
  for (const [k, v] of Object.entries(b.skipped)) a.skipped[k] = (a.skipped[k] ?? 0) + v;
}
/** `24 hours`, `90 minutes`: how long an upload preview waits (in the answer's `next`). */
const ttlWords = (ms: number): string => (ms % 3600_000 === 0 ? `${ms / 3600_000} hour${ms === 3600_000 ? '' : 's'}` : `${Math.round(ms / 60_000)} minutes`);

export interface CommitResult {
  status: 'ok' | 'ok_partial';
  notes: { inserted: number; updated: number; unchanged: number; quarantined: number; errors: number; chunks: number };
  rules: number;
  focus: number;
  decisions: number;
  note_locks: number;
  /**
   * Headed decision / rule / focus entries saved only as notes (their handle is not a person of the
   * workspace). Present whenever the preview had such entries; 0 when all were stored.
   */
  decisions_kept_as_notes?: number;
  decisions_note?: string;
  /** Present when some notes could not be saved (KTD9): the preview stays open and a repeat retries them. */
  retry?: string;
}

/**
 * The preview's "why did this stay a note" block (live finding 2026-11-18): per reason a count and a
 * short static text from the parser's rules; null when every headed entry parsed (or there was none).
 */
export function keptAsNotes(by: Partial<Record<KeptAsNoteReason, number>>): {
  entries: number; reasons: Array<{ reason: KeptAsNoteReason; count: number; why: string }>; format: string;
} | null {
  const reasons = (Object.keys(KEPT_AS_NOTE_REASONS) as KeptAsNoteReason[])
    .filter((k) => (by[k] ?? 0) > 0).map((k) => ({ reason: k, count: by[k]!, why: KEPT_AS_NOTE_REASONS[k] }));
  if (reasons.length === 0) return null;
  return {
    entries: reasons.reduce((a, r) => a + r.count, 0), reasons,
    format: `These headed entries are saved as notes, not as decisions. The accepted decision format, with examples: ${ABOUT_URI}#decision-format.`,
  };
}

/** Per-workspace importer names: own advisory lock key and own ingest_runs rows (KTD6). */
export function workspaceImportProfile(tenantId: string): ImportProfile {
  assertTenantId(tenantId);
  return { ...IMPORT_PROFILE, importer: `workspace-import:${tenantId}` };
}
export function workspaceSyncProfile(tenantId: string): ImportProfile {
  assertTenantId(tenantId);
  return { ...HQ_PROFILE, importer: `workspace-sync:${tenantId}`, deletes: false };
}

/**
 * The HQ export layout, unchanged: exactly `<project>/YYYY-MM-DD-<slug>.md` after NFC. Those notes stay
 * on the original sync pipeline so an already-stored note keeps its path and its bytes.
 */
export function isLegacyHqPath(path: string): boolean {
  const parts = path.split('/');
  if (parts.length !== 2) return false;
  const [project, file] = parts;
  return !!project && !!file && HQ_PROJECT_RE.test(project) && HQ_FILE_RE.test(file);
}

/**
 * The vault_path a sync stores for this client path, and the only key a later delete of it matches.
 * HQ layout: `hq:<path>` (what every existing synced note already uses). Anything else: `hq:<scope
 * project>/<path>`, with one extra folder when that would land on an HQ key (a vault-root file named
 * like an HQ export). The scope project is uploadScope, the same folder rule as an upload.
 */
export function syncStoredPath(path: string): string {
  const p = normalizeUploadPath(path);
  if (isLegacyHqPath(p)) return `${HQ_PROFILE.storedPrefix}${p}`;
  const project = SCOPE_PROJECT[uploadScope(p)];
  const rel = `${project}/${p}`;
  if (isLegacyHqPath(rel)) return `${HQ_PROFILE.storedPrefix}${project}/zeusi-sync-root/${p}`;
  return `${HQ_PROFILE.storedPrefix}${rel}`;
}

/** Date for a note with no frontmatter date: the `YYYY-MM-DD` filename prefix when it is a real day, else the sync time. File mtime is not on the request. */
function syncNoteMtime(path: string, nowMs: number): Date {
  const base = path.split('/').pop() ?? '';
  const day = /^(\d{4}-\d{2}-\d{2})(?:-|\.md$)/i.exec(base)?.[1];
  if (day && parseNoteDate(day)) return new Date(`${day}T00:00:00Z`);
  return new Date(nowMs);
}

/**
 * Vault upsert: IMPORT_TREE_PROFILE (notes keep their path, stored at import:<project>/<path>, `deletes: false`) under its
 * own per-workspace importer name, so it takes its own advisory lock and ingest_runs rows (never the import's or the sync's).
 */
export function workspaceVaultProfile(tenantId: string): ImportProfile {
  assertTenantId(tenantId);
  return { ...IMPORT_TREE_PROFILE, importer: `workspace-vault:${tenantId}` };
}

/** One note of a vault upsert batch: its path below the vault root and its text (frontmatter included). */
export interface VaultItem {
  path: string;
  text: string;
  mtime?: string | undefined;
}

const utf8Bytes = (s: string) => Buffer.byteLength(s, 'utf8');
const oneLine = (s: string, max: number) => {
  const t = s.replace(/[\r\n\t]+/g, ' ').replace(/\s+/g, ' ').trim();
  return t.length > max ? `${t.slice(0, max - 1).trimEnd()}…` : t;
};
const slug = (s: string) => s.toLowerCase().normalize('NFKD').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60);

/**
 * Allocated bytes of a directory tree as stored (st_blocks x 512 for every entry, the directory itself
 * included; never through a symlink). Falls back to st_size where st_blocks is not reported.
 */
export function diskUsage(path: string): { bytes: number; files: number } {
  let bytes = 0;
  let files = 0;
  const walk = (p: string) => {
    const st = lstatSync(p);
    bytes += typeof st.blocks === 'number' && st.blocks > 0 ? st.blocks * 512 : st.size;
    if (st.isDirectory()) for (const n of readdirSync(p)) walk(join(p, n));
    else files++;
  };
  walk(path);
  return { bytes, files };
}

/** Free bytes for this process on the filesystem holding `path` (null if not reported). */
function freeBytes(path: string): number | null {
  try {
    const f = statfsSync(path);
    return Number(f.bavail) * Number(f.bsize);
  } catch {
    return null;
  }
}

/**
 * Writes a preview's raw documents into `inbox` (a fresh 0700 dir) and returns the importer inputs.
 * Neutral names on disk (C2 KTD5): notes are `notes/NNN.md`, other documents `<kind>-<i>.<ext>`. A
 * note's former name (it carried the title) stays in memory only, as the file's logical name, so
 * titles, path gates and the imported notes are unchanged. Exported so the on-disk names are pinned
 * (test/c2-inbox-names.test.ts): the inbox lives only inside the preview call.
 */
export function writeInbox(inbox: string, docs: readonly PreviewDocument[]): ImportInput[] {
  const inputs: ImportInput[] = [];
  const notes = docs.filter((d) => d.kind === 'markdown');
  if (notes.length > 0) {
    const dir = freshDir(join(inbox, 'notes'));
    const names = new Map<string, string>();
    notes.forEach((d, i) => {
      const n = String(i + 1).padStart(3, '0');
      // An uploaded note's logical name is its relative path (the adapter's checks see that path; KTD4).
      names.set(`${n}.md`, d.path ?? `${n}${d.title && slug(d.title) ? `-${slug(d.title)}` : '-note'}.md`);
      writeFileSync(join(dir, `${n}.md`), d.text, { mode: 0o600, flag: 'wx' });
      if (d.mtime) utimesSync(join(dir, `${n}.md`), d.mtime, d.mtime);
    });
    inputs.push({ kind: 'markdown', path: dir, names });
  }
  docs.forEach((d, i) => {
    if (d.kind === 'markdown') return;
    const ext = d.kind === 'decision-log' ? (d.format === 'jsonl' ? 'jsonl' : 'md') : 'json';
    const file = join(inbox, `${d.kind}-${i + 1}.${ext}`);
    writeFileSync(file, d.text, { mode: 0o600, flag: 'wx' });
    inputs.push({ kind: d.kind, path: file });
  });
  return inputs;
}

/** A 0700 directory created fresh (never through an existing entry). */
function freshDir(path: string): string {
  mkdirSync(path, { recursive: false, mode: 0o700 });
  const st = lstatSync(path);
  if (st.isSymbolicLink() || !st.isDirectory()) throw new WorkspaceWriteRefused('internal work directory problem; nothing was saved');
  return path;
}

/** The answer's hint when some notes of a commit could not be saved (KTD9). */
export const COMMIT_RETRY =
  'Some notes could not be saved (a temporary problem). Commit the same preview_id again to save them; notes already saved are skipped.';

/** Runs grouped by scope, in first-seen order (an upload's parts of one scope become one commit run, KTD9). */
function byScope(runs: readonly KeptRun[]): KeptRun[][] {
  const m = new Map<ImportScope, KeptRun[]>();
  for (const k of runs) {
    const g = m.get(k.scope);
    if (g) g.push(k);
    else m.set(k.scope, [k]);
  }
  return [...m.values()];
}

/** One run for several runs of one scope: the first run's preview and layout, every run's staged notes. */
function mergedMeta(group: readonly KeptRun[]): KeptImport {
  const first = group[0]!.meta;
  return { ...first, staged: group.flatMap((k) => k.meta.staged), admitted: group.flatMap((k) => k.meta.admitted) };
}

/** The results of one commit's runs, added up (the first failed or locked status wins). */
function sumImports(rs: readonly ImportRealResult[]): ImportRealResult {
  const add = <T extends Record<string, number>>(key: (r: ImportRealResult) => T): T => {
    const out = { ...key(rs[0]!) };
    for (const r of rs.slice(1)) for (const k of Object.keys(out) as Array<keyof T>) (out[k] as number) += key(r)[k] as number;
    return out;
  };
  const bad = rs.find((r) => r.status === 'failed' || r.status === 'locked');
  return {
    status: bad ? bad.status : rs.some((r) => r.status === 'ok_partial') ? 'ok_partial' : 'ok',
    runId: rs[0]!.runId, structuredRunId: rs[0]!.structuredRunId,
    notes: add((r) => r.notes),
    targets: { ...add((r) => ({ notes: r.targets.notes, chunks: r.targets.chunks, note_locks: r.targets.note_locks, rules: r.targets.rules, focus: r.targets.focus, decisions: r.targets.decisions })), decisions_by_kind: {} },
    structured: add((r) => r.structured as unknown as Record<string, number>) as unknown as ImportRealResult['structured'],
  };
}

export class WorkspaceWrites {
  private readonly o: WorkspaceWritesOptions;
  private readonly now: () => number;
  private readonly previews = new Map<string, PreviewEntry>();
  private readonly uploads = new Map<string, UploadEntry>();
  private readonly uploadTtl: number;
  private readonly timer: ReturnType<typeof setInterval>;
  private readonly root: string;
  private readonly freeBytes: (path: string) => number | null;
  /** One write (commit or sync) per workspace at a time in this process: the size check and the write never interleave. */
  private readonly lanes = new Map<string, Promise<unknown>>();
  /**
   * Review r1 P2-3: grants whose session ended (endSession) -> when, so a call of that grant still running keeps nothing.
   * Dropped by the expiry sweep after uploadTtl (no call runs that long).
   */
  private readonly endedGrants = new Map<string, number>();
  /** Review r3 P1: final commits of upload previews so far (their order, PreviewEntry.committed). */
  private commits = 0;

  constructor(o: WorkspaceWritesOptions) {
    this.o = o;
    this.now = o.now ?? Date.now;
    this.freeBytes = o.freeBytes ?? freeBytes;
    this.root = o.workRoot;
    if (basename(this.root) !== 'workspace-import') throw new Error('workspace writes: the work root must be a dedicated workspace-import directory');
    const ttl = o.uploadTtlMs ?? UPLOAD_TTL_MS;
    if (!Number.isFinite(ttl) || ttl < UPLOAD_TTL_MIN_MS || ttl > UPLOAD_TTL_MAX_MS) throw new Error('workspace writes: uploadTtlMs must be between 30 minutes and 24 hours');
    this.uploadTtl = ttl;
    // Previews live in memory: whatever an earlier process left on disk is unreachable; remove it.
    rmSync(this.root, { recursive: true, force: true });
    mkdirSync(join(this.root, 'runs'), { recursive: true, mode: 0o700 });
    mkdirSync(join(this.root, 'inbox'), { recursive: true, mode: 0o700 });
    // KTD7: sealed runs that wait up to uploadTtlMs live here, outside the pipeline's 6-hour stale-run sweep of runs/.
    mkdirSync(join(this.root, 'kept'), { recursive: true, mode: 0o700 });
    // KTD6: expired uploads and previews lose their files and keys even when no call arrives.
    this.timer = setInterval(() => {
      try {
        this.sweep();
        this.sweepUploads();
      } catch { /* the sweep never throws out of the timer */ }
    }, o.sweepEveryMs ?? SWEEP_EVERY_MS);
    this.timer.unref();
  }

  private audit(c: WorkspaceCaller, action: WsAuditAction, outcome: WsAuditOutcome, counts?: WsAuditCounts): void {
    try {
      this.o.audit?.({ requestId: c.requestId, subject: c.subject, tenantId: c.tenantId, grantId: c.grantId, action, outcome, counts });
    } catch { /* the audit never changes a result */ }
  }

  private drop(id: string): void {
    const e = this.previews.get(id);
    this.previews.delete(id);
    for (const r of e?.runs ?? []) {
      try { destroySealed(r.sealed); } catch { /* best effort */ }
    }
  }

  private dropUpload(id: string): void {
    const u = this.uploads.get(id);
    this.uploads.delete(id);
    for (const r of u?.parts ?? []) {
      try { destroySealed(r.sealed); } catch { /* best effort */ }
    }
  }

  /** Measured bytes held by open documents previews: all of them, or one workspace's (uploads have their own budget, KTD8). */
  private diskHeld(tenantId?: string): number {
    let n = 0;
    for (const e of this.previews.values()) if (e.kind === 'documents' && e.runs && (!tenantId || e.tenantId === tenantId)) n += e.disk;
    return n;
  }

  /** Measured bytes held by open uploads and upload previews: all of them, or one workspace's (KTD8). */
  private uploadDiskHeld(tenantId?: string): number {
    let n = 0;
    for (const u of this.uploads.values()) if (!tenantId || u.tenantId === tenantId) n += u.disk;
    for (const e of this.previews.values()) if (e.kind === 'upload' && e.runs && (!tenantId || e.tenantId === tenantId)) n += e.disk;
    return n;
  }

  /** Global byte budget and the free-space floor (`add`: the bytes about to be kept). */
  private assertDiskRoom(c: WorkspaceCaller, add: number): void {
    const caps = WORKSPACE_WRITE_CAPS;
    const free = this.freeBytes(this.root);
    if (this.diskHeld() + add > caps.diskBytesTotal || (free !== null && free - add < caps.workDiskFloorBytes)) {
      this.audit(c, 'import_preview', 'busy');
      throw new WorkspaceWriteRefused(PREVIEW_DISK_FULL);
    }
  }

  /** The workspace's own oldest open previews go first so the new one fits its byte budget. */
  private fitTenantDisk(c: WorkspaceCaller, add: number): void {
    const mine = [...this.previews].filter(([, e]) => e.kind === 'documents' && e.tenantId === c.tenantId && e.runs && !e.running && !e.result);
    while (mine.length > 0 && this.diskHeld(c.tenantId) + add > WORKSPACE_WRITE_CAPS.tenantDiskBytes) this.drop(mine.shift()![0]);
    if (this.diskHeld(c.tenantId) + add > WORKSPACE_WRITE_CAPS.tenantDiskBytes) {
      // Only previews being committed right now are left: they free their files when done.
      this.audit(c, 'import_preview', 'busy');
      throw new WorkspaceWriteRefused(WRITE_BUSY);
    }
  }

  /**
   * Expired previews go (their filtered text with them); a workspace keeps at most previewsPerTenant
   * documents previews (its own oldest go first; upload previews are never evicted by them, KTD8). Another
   * workspace's preview is never evicted: when the store is full, a new preview is refused instead (busy, retry later).
   */
  private sweep(tenantId?: string): void {
    const t = this.now();
    for (const [id, e] of [...this.previews]) if (e.expires <= t && !e.running) this.drop(id);
    if (tenantId) {
      const mine = [...this.previews].filter(([, e]) => e.kind === 'documents' && e.tenantId === tenantId && !e.running && !e.result);
      while (mine.length >= WORKSPACE_WRITE_CAPS.previewsPerTenant) this.drop(mine.shift()![0]);
    }
  }

  /**
   * KTD6: an open upload goes (files and key) at its expiry; a used one (a tombstone, no files) once the preview
   * it became is gone.
   */
  private sweepUploads(): void {
    const t = this.now();
    for (const [id, u] of [...this.uploads]) {
      if (u.used ? !this.previews.has(u.used.previewId) : u.expires <= t) this.dropUpload(id);
    }
    for (const [g, at] of [...this.endedGrants]) if (at + this.uploadTtl <= t) this.endedGrants.delete(g);
  }

  /**
   * Review r3 P1: an upload preview whose commit was final holds no slot, so it is bounded here. It goes at most
   * UPLOAD_COMMITTED_TTL_MS after this commit (sooner if it expired sooner). A workspace keeps its uploadCommittedPerTenant
   * newest committed upload previews, the store its uploadCommittedTotal newest; older commits go first, and their
   * uploads' tombstones with them (sweepUploads).
   */
  private retireUploadPreview(e: PreviewEntry): void {
    const caps = WORKSPACE_WRITE_CAPS;
    e.committed = ++this.commits;
    e.expires = Math.min(e.expires, this.now() + UPLOAD_COMMITTED_TTL_MS);
    const done = [...this.previews].filter(([, x]) => x.kind === 'upload' && typeof x.committed === 'number').sort((a, b) => a[1].committed! - b[1].committed!);
    const mine = done.filter(([, x]) => x.tenantId === e.tenantId);
    while (mine.length > caps.uploadCommittedPerTenant) this.drop(mine.shift()![0]);
    const left = done.filter(([id]) => this.previews.has(id));
    while (left.length > caps.uploadCommittedTotal) this.drop(left.shift()![0]);
    this.sweepUploads();
  }

  /**
   * Review r1 P2-3: a session ended (src/mcp.ts sessionEndHook: revoke, client revoke, revokeAll, the delete tool's
   * revokeTenant, a reused refresh). That grant's uploads and previews go at once, with their files and keys; a preview
   * being committed right now goes as soon as its commit ends; an upload or preview call of that grant still running keeps
   * nothing.
   */
  endSession(grantId: string): void {
    this.endedGrants.set(grantId, this.now());
    for (const [id, u] of [...this.uploads]) if (u.grantId === grantId) this.dropUpload(id);
    for (const [id, e] of [...this.previews]) {
      if (e.grantId !== grantId) continue;
      if (e.running) e.expires = 0; // the sweep drops it once the commit is done
      else this.drop(id);
    }
  }

  /**
   * Review r1 P1-2 (memory): a new upload needs a slot among uploadsOpenTotal (open uploads plus upload previews still
   * holding parts, every workspace). It replaces this workspace's open upload (KD3), whose slot is then free.
   */
  private assertUploadSlot(c: WorkspaceCaller): void {
    let open = 0;
    let mine = 0;
    for (const o of this.uploads.values()) {
      if (o.used) continue;
      open++;
      if (o.tenantId === c.tenantId) mine++;
    }
    for (const e of this.previews.values()) if (e.kind === 'upload' && e.runs) open++;
    const kept = Math.min(mine, WORKSPACE_WRITE_CAPS.uploadsPerTenant - 1);
    if (open - mine + kept + 1 > WORKSPACE_WRITE_CAPS.uploadsOpenTotal) {
      this.audit(c, 'import_upload', 'busy');
      throw new AuditedRefusal(UPLOAD_STORE_FULL);
    }
  }

  private assertStoreRoom(c: WorkspaceCaller): void {
    // Committed previews keep only their small result (for the no-op repeat), no text: they hold no slot. Review r1 P2-4:
    // upload previews hold an upload slot (uploadsOpenTotal) instead, so neither kind refuses the other by count.
    let open = 0;
    for (const e of this.previews.values()) if (e.kind === 'documents' && e.runs) open++;
    if (open >= WORKSPACE_WRITE_CAPS.previewsTotal) {
      this.audit(c, 'import_preview', 'busy');
      throw new WorkspaceWriteRefused('Zeusi is holding too many open previews right now; nothing was saved. Retry in a few minutes.');
    }
  }

  private serial<T>(tenantId: string, fn: () => Promise<T>): Promise<T> {
    const prev = this.lanes.get(tenantId) ?? Promise.resolve();
    const run = prev.catch(() => {}).then(fn);
    const tail = run.catch(() => {});
    this.lanes.set(tenantId, tail);
    void tail.then(() => { if (this.lanes.get(tenantId) === tail) this.lanes.delete(tenantId); });
    return run;
  }

  /** Pending previews (tests / ops). */
  pending(): number {
    this.sweep();
    return this.previews.size;
  }

  /** Open uploads (tests / ops; used ones not counted). */
  pendingUploads(): number {
    this.sweep();
    this.sweepUploads();
    return [...this.uploads.values()].filter((u) => !u.used).length;
  }

  /** The workspace's active notes and their body bytes, read in the caller's own write session. */
  /**
   * Active notes, note rows of any status, and the bytes of every stored note body (active or not:
   * a removed note's text is blanked by sync, so bytes cannot pile up behind deletions).
   */
  private static async usage(db: Db, route: WriteRoute = PLAIN_ROUTE): Promise<Usage> {
    // C6 KTD9: on the sealed route a body is ciphertext; its plain length is the ciphertext length minus 29.
    const bytes = route.kind === 'sealed' ? SEALED_BODY_BYTES_SQL : 'octet_length(body)';
    const r = (await db.query<{ n: number; all: number; b: string | number }>(
      `SELECT count(*) FILTER (WHERE status = 'active')::int AS n, count(*)::int AS all, coalesce(sum(${bytes}), 0)::bigint AS b FROM zeusi.notes`)).rows[0];
    return { notes: Number(r?.n ?? 0), rows: Number(r?.all ?? 0), bytes: Number(r?.b ?? 0) };
  }

  /**
   * C6 KTD1-KTD4 (one owner of the state and key step: routeFor, and assertWritable before an upload keeps
   * anything): the workspace's state, then the route; sealed: this request's key, opened only now. Every
   * refusal is audited here as `refused`. The caller disposes route.key.
   */
  private async stateRoute(c: WorkspaceCaller, action: WsAuditAction, counts?: WsAuditCounts): Promise<WriteRoute> {
    const refuse = (msg: string): never => {
      this.audit(c, action, 'refused', counts);
      throw new AuditedRefusal(msg);
    };
    let st: { status: string; encState: string };
    try {
      st = await this.o.encState(c.tenantId);
    } catch {
      return refuse(WRITES_OFF);
    }
    if (st.status !== 'active') return refuse(WRITES_OFF);
    let route: WriteRoute;
    try {
      route = writeRouteFor(st.encState, () => {
        const u = c.unlock?.() ?? null;
        if (!u) return null;
        if (u.tenant !== c.tenantId || u.grantId !== c.grantId) {
          u.dek.fill(0);
          return null;
        }
        return WorkspaceKey.fromUnlocked(u, c.tenantId);
      }, { tenantId: c.tenantId, index: this.o.indexHook });
    } catch (e) {
      if (e instanceof WriteRouteRefused) return refuse(e.reason === 'locked' ? WORKSPACE_LOCKED : WORKSPACE_CHANGING);
      return refuse(WRITES_OFF);
    }
    return route;
  }

  /**
   * KTD6: can this connection write into its workspace now (active, and on the sealed route its key opens)?
   * Checked at an upload's first call and at its preview, so a connection that cannot commit learns it
   * before it uploads (signing in again makes a new grant, and an upload belongs to its grant).
   */
  private async assertWritable(c: WorkspaceCaller, action: WsAuditAction, counts?: WsAuditCounts): Promise<void> {
    const route = await this.stateRoute(c, action, counts);
    if (route.kind === 'sealed') route.key.dispose();
  }

  /**
   * C6 KTD1-KTD4, KTD9, KTD11 (call this with the importer lock held): the state, then the route. Sealed:
   * the session key (only now), the mixed-shape guard and the seal counter. Every refusal is audited
   * here as `refused` and nothing has been written. The caller disposes route.key in `finally`.
   */
  private async routeFor(c: WorkspaceCaller, db: Db, action: WsAuditAction, counts?: WsAuditCounts): Promise<WriteRoute> {
    const refuse = (msg: string): never => {
      this.audit(c, action, 'refused', counts);
      throw new AuditedRefusal(msg);
    };
    const route = await this.stateRoute(c, action, counts);
    if (route.kind === 'sealed') {
      let problem: string | null = null;
      try {
        // C8-0 KTD-A "Presence": a workspace prepared before C8-0 has no sealed digest column until it converges
        // (its next sign-in, or backfill-writers --real); refuse before any statement names it (never a 42703).
        if (!(await sealedDigestReady(db, c.tenantId))) problem = WORKSPACE_CHANGING;
        else if (await mixedShape(db, route.key.keyVersion)) problem = WORKSPACE_CHANGING;
        else {
          route.key.startCounter(await sealedSoFar(db, route.key.keyVersion));
          if (route.key.mustRotate) problem = WRITES_OFF;
        }
      } catch {
        problem = WRITES_OFF;
      }
      if (problem) {
        route.key.dispose();
        return refuse(problem);
      }
    }
    return route;
  }

  private static assertRoom(u: { notes: number; rows: number; bytes: number }, add: { notes: number; bytes: number }): void {
    const c = WORKSPACE_WRITE_CAPS;
    if (u.notes + add.notes > c.workspaceNotes || u.rows + add.notes > c.workspaceRows || u.bytes + add.bytes > c.workspaceBytes) {
      throw new WorkspaceWriteRefused(
        `Your workspace would go over its size limit (${c.workspaceNotes} notes or ${Math.round(c.workspaceBytes / 1024 / 1024)} MiB of text; `
        + `it holds ${u.notes} notes now). Nothing was saved. Import fewer or shorter notes.`);
    }
  }

  // -------------------------------------------------------------------------
  // Preview

  async preview(c: WorkspaceCaller, docs: readonly PreviewDocument[]) {
    assertTenantId(c.tenantId);
    const caps = WORKSPACE_WRITE_CAPS;
    const total = docs.reduce((a, d) => a + utf8Bytes(d.text), 0);
    const refuse = (msg: string, outcome: WsAuditOutcome = 'too_large'): never => {
      this.audit(c, 'import_preview', outcome, { documents: docs.length, bytes: total });
      throw new WorkspaceWriteRefused(msg);
    };
    if (docs.length === 0) refuse('Give at least one document (pasted notes, a decision log, or a chat export). Nothing was saved.', 'refused');
    if (docs.length > caps.previewDocuments) refuse(`At most ${caps.previewDocuments} documents per preview; split them into several previews. Nothing was saved.`);
    if (docs.filter((d) => d.kind !== 'markdown').length > caps.previewFileDocuments) {
      refuse(`At most ${caps.previewFileDocuments} decision logs or chat exports per preview; split them. Nothing was saved.`);
    }
    if (docs.some((d) => utf8Bytes(d.text) > caps.documentBytes)) {
      refuse(`A document is larger than ${caps.documentBytes / 1024} KiB; split it into smaller documents. Nothing was saved.`);
    }
    if (total > caps.previewTotalBytes) refuse(`The documents add up to more than ${Math.round(caps.previewTotalBytes / 1000)} KB; split them into several previews. Nothing was saved.`);

    this.sweep(c.tenantId);
    this.assertStoreRoom(c);
    this.assertDiskRoom(c, 0);
    // Notes this preview may hold: the per-preview cap and the workspace's remaining room. A preview
    // that could never be committed is refused here or below, and keeps no files.
    const room = await this.noteRoom(c.tenantId);
    const maxNotes = Math.min(caps.previewNotes, room ?? caps.workspaceNotes);
    if (maxNotes <= 0) refuse(this.fullMessage(), 'too_large');
    // Every input path under it is gated (src/importers/onboard.ts, seed wall): a random name that passes (src/run-dir.ts).
    const inbox = gatedRunDir(join(this.root, 'inbox'), '', runDirGate([seedWall()], this.root, ['notes']), this.o.runName);
    let prepared: PreparedImport;
    try {
      const inputs = writeInbox(inbox, docs);
      prepared = await prepareImport({
        inputs, scope: WS_SCOPE, workRoot: join(this.root, 'runs'), home: this.root, stagedNotes: caps.previewNotes, ...(this.o.runName ? { runName: this.o.runName } : {}),
        // A strictly valid standing_locks marker of a note is carried into the caller's own workspace only.
        standingLocks: true,
      });
    } catch (e) {
      if (e instanceof ImportNotesCapError) {
        // prepareImport removed its work dir; the inbox goes in finally.
        this.audit(c, 'import_preview', 'too_large', { documents: docs.length, bytes: total });
        throw new WorkspaceWriteRefused(this.notesCapMessage());
      }
      const msg = e instanceof ImportInputError
        ? `${e.message.replace(/^import:\s*/, '')}. Nothing was saved.`
        : 'The documents could not be prepared (an internal problem); nothing was saved. Retry, or send fewer documents.';
      this.audit(c, 'import_preview', 'refused', { documents: docs.length, bytes: total });
      throw new WorkspaceWriteRefused(msg);
    } finally {
      // The raw (unfiltered) text is not needed any more; the filtered run is sealed below before the call returns.
      rmSync(inbox, { recursive: true, force: true });
    }

    const p = prepared.preview;
    const counts = {
      notes: p.targets.notes, chunks: p.targets.chunks, rules: p.targets.rules, note_lock_rules: p.targets.note_locks, focus: p.targets.focus,
      decisions: p.targets.decisions, quarantined: p.importer.quarantined + p.structured.would_quarantine,
      withheld_entries: p.filter.entries_withheld, dropped_files: p.filter.files_dropped, errors: p.importer.errors,
    };
    const auditCounts = {
      documents: docs.length, bytes: total, admitted: prepared.admitted.length, notes: counts.notes, chunks: counts.chunks,
      quarantined: counts.quarantined, withheld: counts.withheld_entries, dropped: counts.dropped_files, errors: counts.errors,
    };
    if (p.error || p.filter.status !== 'ok') {
      prepared.cleanup();
      this.audit(c, 'import_preview', 'refused', auditCounts);
      throw new WorkspaceWriteRefused('The safety filter refused these documents as a whole (they look like they contain content Zeusi never stores). Nothing was saved. Remove that content and try again.');
    }
    if (prepared.admitted.length === 0) {
      prepared.cleanup();
      this.audit(c, 'import_preview', 'empty', auditCounts);
      return {
        status: 'nothing_to_import' as const, counts,
        message: 'Nothing in these documents can be imported (empty, filtered out, or quarantined). Nothing was saved and there is nothing to commit.',
      };
    }

    let items: ReturnType<WorkspaceWrites['previewItems']>;
    let structured: Awaited<ReturnType<WorkspaceWrites['structuredFate']>>;
    let disk: number;
    let kept: KeptRun | null = null;
    try {
      // Admitted notes over the room: this preview could never be committed, so it keeps nothing.
      if (Math.max(prepared.admitted.length, counts.notes) > maxNotes) {
        this.audit(c, 'import_preview', 'too_large', auditCounts);
        throw new WorkspaceWriteRefused(maxNotes < caps.previewNotes ? this.fullMessage() : this.notesCapMessage());
      }
      // Sealed before anything else (and before any await): from here on the kept run holds no plain
      // text and no note name on disk (C2 KTD3). Review r2 P1: the kept run holds no per-handle map; this call
      // reads prepared.handles below, and the map goes with the call.
      kept = { meta: keptImport(prepared), filteredRel: relative(prepared.workDir, prepared.filteredDir).split(sep).join('/'), sealed: sealRun(prepared.workDir), scope: WS_SCOPE };
      // The run's real size on disk (allocated blocks), not the request size.
      disk = diskUsage(kept.sealed.dir).bytes;
      if (disk > caps.previewDiskBytes) {
        this.audit(c, 'import_preview', 'too_large', auditCounts);
        throw new WorkspaceWriteRefused(
          `These documents take too much space as a preview (more than ${Math.round(caps.previewDiskBytes / 1024 / 1024)} MiB once split into notes). `
          + 'Nothing was saved. Split them into several smaller previews.');
      }
      items = this.previewItems([kept]);
      structured = await this.structuredFate(c.tenantId, prepared.handles);
      // Review r1 P2-3: this connection's session ended during the call: it keeps nothing.
      if (this.endedGrants.has(c.grantId)) {
        this.audit(c, 'import_preview', 'refused', auditCounts);
        throw new WorkspaceWriteRefused(WORKSPACE_LOCKED);
      }
      // Re-check after the await: concurrent previews of one workspace (a JSON-RPC batch) stay within its caps.
      this.sweep(c.tenantId);
      this.assertStoreRoom(c);
      this.fitTenantDisk(c, disk);
      this.assertDiskRoom(c, disk);
    } catch (err) {
      if (kept) destroySealed(kept.sealed);
      prepared.cleanup();
      throw err;
    }
    const id = servablePreviewId(this.o.serveCheck ?? defaultServeCheck, this.o.previewIdSource);
    const expires = this.now() + PREVIEW_TTL_MS;
    this.previews.set(id, {
      kind: 'documents', tenantId: c.tenantId, grantId: c.grantId, expires, runs: [kept], bytes: total, disk, notes: counts.notes, result: null, running: null, committed: null,
    });
    this.audit(c, 'import_preview', 'ok', auditCounts);
    const asNotes = keptAsNotes(p.structured.kept_as_note);
    return {
      status: 'preview' as const,
      preview_id: id,
      expires_at: new Date(expires).toISOString(),
      saved: false,
      counts,
      ...(asNotes ? { kept_as_notes: asNotes } : {}),
      // A headed decision / rule / focus entry is written only for a handle the workspace knows
      // (structured.ts writeStructured, unknown_person): checked against the workspace's people now.
      ...structured,
      items: items.shown,
      more_items: items.more,
      next: 'Nothing is saved yet. Show the user these counts and items. Only if they clearly say yes, call zeusi_import_commit with this preview_id and confirm: true. '
        + 'If they say no, do nothing: the preview expires by itself in 30 minutes.',
    };
  }

  /**
   * Which of the preview's structured records (decision / rule / focus entries, per handle) the commit
   * would keep as notes: those whose handle is not a person of this workspace (writeStructured
   * unknown_person). Read in the workspace's own write session (SELECT on people only). {} when there
   * is no record or every handle is known; the honest note when not (PERSONAL_DECISIONS_PENDING when
   * the workspace does not know its own person `me` yet); the static rule alone when it cannot be read.
   */
  private async structuredFate(tenantId: string, handles: ReadonlyMap<string, number>): Promise<{ decisions_kept_as_notes?: number; decisions_note?: string }> {
    if (handles.size === 0) return {};
    let db: Db;
    try {
      db = await this.o.openWrite(tenantId);
    } catch {
      return { decisions_note: PERSONAL_DECISIONS_HANDLE };
    }
    try {
      const known = new Set((await db.query<{ handle: string }>(
        'SELECT handle FROM zeusi.people WHERE handle = ANY($1::text[])', [[...new Set([...handles.keys(), WORKSPACE_PERSON_HANDLE])]])).rows.map((r) => r.handle));
      const kept = [...handles].reduce((a, [h, n]) => a + (known.has(h) ? 0 : n), 0);
      if (kept === 0) return {};
      return { decisions_kept_as_notes: kept, decisions_note: known.has(WORKSPACE_PERSON_HANDLE) ? PERSONAL_DECISIONS_HANDLE : PERSONAL_DECISIONS_PENDING };
    } catch {
      return { decisions_note: PERSONAL_DECISIONS_HANDLE };
    } finally {
      await db.close().catch(() => {});
    }
  }

  /** Does this workspace know its own person (`me`)? null when it cannot be read. */
  private static async knowsPerson(db: Db): Promise<boolean | null> {
    try {
      return (await db.query<{ n: number }>('SELECT count(*)::int AS n FROM zeusi.people WHERE handle = $1', [WORKSPACE_PERSON_HANDLE])).rows[0]?.n === 1;
    } catch {
      return null;
    }
  }

  /**
   * Notes the workspace can still take (active-note and row caps minus what it holds), read in the
   * workspace's own write session; null when it cannot be read now (the per-preview cap still bounds
   * the files, and commit checks the room again before writing).
   */
  private async noteRoom(tenantId: string): Promise<number | null> {
    let db: Db;
    try {
      db = await this.o.openWrite(tenantId);
    } catch {
      return null;
    }
    try {
      const u = await WorkspaceWrites.usage(db);
      const c = WORKSPACE_WRITE_CAPS;
      return Math.max(0, Math.min(c.workspaceNotes - u.notes, c.workspaceRows - u.rows));
    } catch {
      return null;
    } finally {
      await db.close().catch(() => {});
    }
  }

  private fullMessage(): string {
    return `Your workspace has no room for this many notes (it holds at most ${WORKSPACE_WRITE_CAPS.workspaceNotes} notes). `
      + 'Nothing was saved. Import fewer notes.';
  }

  private notesCapMessage(): string {
    return `One preview holds at most ${WORKSPACE_WRITE_CAPS.previewNotes} notes (a chat export becomes one note per conversation). `
      + 'Nothing was saved. Split the documents into several previews, or send fewer conversations at a time.';
  }

  /**
   * Title and first line of each ADMITTED note of the runs (in order), from the filtered text (opened in memory),
   * each through the serve wall; with `withPath` (an upload) also the note's path (KTD4), through the wall too.
   */
  private previewItems(runs: readonly KeptRun[], withPath = false): { shown: Array<{ title: string; first_line: string; path?: string }>; more: number } {
    const check = this.o.serveCheck ?? defaultServeCheck;
    const shown: Array<{ title: string; first_line: string; path?: string }> = [];
    let total = 0;
    for (const k of runs) {
      total += k.meta.admitted.length;
      for (const rel of k.meta.admitted) {
        if (shown.length >= WORKSPACE_WRITE_CAPS.previewItemsShown) break;
        let title = '(untitled)';
        let first = '';
        try {
          const text = readSealed(k.sealed, `${k.filteredRel}/${rel}`);
          if (text === null) throw new Error('missing');
          const { fm, body } = splitNote(text.toString('utf8'));
          const t = fm?.['title'];
          // Review r3 P1: a title or line cut from the note is a V8 slice that keeps the whole note text alive, and the
          // items go into the answer, so each is a fresh copy (src/fresh-string.ts).
          if (typeof t === 'string' && t.trim() !== '') title = freshString(oneLine(t, 80));
          const line = body.split('\n').map((l) => l.trim()).find((l) => l !== '' && l !== WITHHELD_MARKER && !/^-{3,}$/.test(l));
          first = line ? freshString(oneLine(line.replace(/^#+\s*/, ''), 120)) : '';
        } catch { /* shown as untitled */ }
        if (withheld([title], check)) title = '(title withheld)';
        if (withheld([first], check)) first = '(withheld)';
        let path: string | undefined;
        if (withPath) {
          path = freshString(rel.slice(rel.indexOf('/') + 1));
          if (withheld([path], check)) path = '(path withheld)';
        }
        shown.push({ title, first_line: first, ...(path !== undefined ? { path } : {}) });
      }
    }
    return { shown, more: Math.max(0, total - shown.length) };
  }

  // -------------------------------------------------------------------------
  // Upload (docs/plans/2026-12-01-bulk-import-preview.md)

  /**
   * One upload call (KTD1, KTD3, KTD6): the bundles' notes go through the SAME pipeline as a documents preview
   * (prepareImport with keepPaths, one run per scope), and only the sealed filtered runs are kept, as parts of an
   * upload bound to (tenant, grant). Without `uploadId` a new upload starts (the workspace's older open upload
   * goes, KD3). Nothing is saved in the workspace. Runs in the workspace's lane (with commit and sync).
   */
  upload(c: WorkspaceCaller, bundles: ReadonlyArray<{ name: string; text: string }>, uploadId?: string) {
    assertTenantId(c.tenantId);
    return this.serial(c.tenantId, () => this.runUpload(c, bundles, uploadId));
  }

  private async runUpload(c: WorkspaceCaller, bundles: ReadonlyArray<{ name: string; text: string }>, uploadId: string | undefined) {
    const caps = WORKSPACE_WRITE_CAPS;
    const callBytes = bundles.reduce((a, b) => a + utf8Bytes(b.text), 0);
    const base: WsAuditCounts = { documents: bundles.length, bytes: callBytes };
    const refuse = (msg: string, outcome: WsAuditOutcome = 'refused', counts: WsAuditCounts = base): never => {
      this.audit(c, 'import_upload', outcome, counts);
      throw new AuditedRefusal(msg);
    };
    if (bundles.length === 0) refuse('Give at least one bundle of notes. Nothing was added.');
    if (callBytes > caps.uploadCallBytes) {
      refuse(`One call holds at most ${caps.uploadCallBytes / 1000} KB of bundles; send fewer notes per call. Nothing from this call was added.`, 'too_large');
    }
    let notes: UploadNote[] = [];
    try {
      notes = parseBundles(bundles, this.now());
    } catch (e) {
      if (e instanceof UploadRefused) refuse(e.message);
      throw e;
    }
    if (notes.length === 0) refuse('The bundles hold no note (one {"path": ..., "text": ...} object per line). Nothing was added.');
    this.sweep();
    this.sweepUploads();
    let u: UploadEntry | undefined;
    if (uploadId !== undefined) {
      const e = PREVIEW_ID_RE.test(uploadId) ? this.uploads.get(uploadId) : undefined;
      // Unknown, expired, replaced, another workspace's or another grant's: one static text (nothing confirms it exists).
      if (!e || e.tenantId !== c.tenantId || e.grantId !== c.grantId || (!e.used && e.expires <= this.now())) refuse(UPLOAD_UNKNOWN);
      if (e!.used) refuse(UPLOAD_USED);
      u = e;
    }
    // KTD6: a resent note (same path, same text) is skipped; the same path with other text, a path twice in one call,
    // or a folder spelled with other upper / lower case than earlier in this upload is refused. Review r1 P1-2: compared
    // by hash (pathHash), and bounded: uploadFolders folders and uploadPathBytes bytes of paths per upload.
    const known = u?.paths ?? new Map<string, string>();
    const folders = new Map(u?.folders ?? []);
    const inCall = new Set<string>();
    const fresh: Array<UploadNote & { key: string; sha: string }> = [];
    let already = 0;
    let pathBytes = 0;
    for (const n of notes) {
      const key = pathHash(uploadPathKey(n.path));
      const sha = pathHash(n.text);
      if (inCall.has(key)) refuse(`${n.where}: this path is twice in this call. Nothing from this call was added.`);
      inCall.add(key);
      const prior = known.get(key);
      if (prior !== undefined) {
        if (prior === sha) {
          already++;
          continue;
        }
        refuse(`${n.where}: this path is already in this upload with other text. Nothing from this call was added.`);
      }
      for (const [k, exact] of folderPrefixes(n.path)) {
        const fk = pathHash(k);
        const spelling = pathHash(exact);
        const was = folders.get(fk);
        if (was !== undefined && was !== spelling) {
          refuse(`${n.where}: a folder of this path is written with other upper or lower case than earlier in this upload; use one spelling. Nothing from this call was added.`);
        }
        folders.set(fk, spelling);
        if (folders.size > caps.uploadFolders) {
          refuse(`One upload holds notes in at most ${caps.uploadFolders} folders; preview this upload first and start another for the rest. Nothing from this call was added.`, 'too_large');
        }
      }
      pathBytes += utf8Bytes(n.path);
      fresh.push({ ...n, key, sha });
    }
    const freshBytes = fresh.reduce((a, n) => a + utf8Bytes(n.text), 0);
    if ((u?.notes ?? 0) + fresh.length > caps.uploadNotes) {
      refuse(`One upload holds at most ${caps.uploadNotes} notes; preview this upload first and start another for the rest. Nothing from this call was added.`, 'too_large');
    }
    if ((u?.bytes ?? 0) + freshBytes > caps.uploadBytes) {
      refuse(`One upload holds at most ${caps.uploadBytes / 1_000_000} MB of notes; preview this upload first and start another for the rest. Nothing from this call was added.`, 'too_large');
    }
    if ((u?.pathBytes ?? 0) + pathBytes > caps.uploadPathBytes) {
      refuse(`The paths of one upload's notes add up to at most ${caps.uploadPathBytes / 1000} KB; preview this upload first and start another for the rest, or use shorter folder names. Nothing from this call was added.`, 'too_large');
    }
    if (u && uploadId !== undefined && fresh.length === 0) {
      // Every note of this call is already in the upload (a resent call whose answer was lost): nothing changes.
      this.audit(c, 'import_upload', 'duplicate', { ...base, items: 0 });
      return this.uploadAnswer(uploadId, u, { ...emptyUploadCounts(), notes: 0, already_uploaded: already }, null);
    }
    // Review r1 P1-2: a new upload needs one of the open-upload slots; checked before anything runs and again below.
    if (!u) this.assertUploadSlot(c);
    // KTD6: a connection that cannot write learns it before anything is kept (checked once per upload, again at preview).
    if (!u) await this.assertWritable(c, 'import_upload', base);
    this.assertUploadDiskRoom(c, 0, !u);
    const room = await this.noteRoom(c.tenantId);
    const maxNotes = Math.min(caps.uploadNotes, room ?? caps.workspaceNotes);
    if (maxNotes <= 0) refuse(this.fullMessage(), 'too_large');

    // KTD5: one run per scope, in upload order; the scope comes from the vault's folder rules only.
    const groups = new Map<ImportScope, typeof fresh>();
    for (const n of fresh) {
      const scope = uploadScope(n.path);
      const g = groups.get(scope);
      if (g) g.push(n);
      else groups.set(scope, [n]);
    }
    const counts = emptyUploadCounts();
    const parts: KeptRun[] = [];
    let disk = 0;
    let records = 0;
    try {
      for (const [scope, list] of groups) {
        // Every input path under it is gated (src/importers/onboard.ts, seed wall): a random name that passes (src/run-dir.ts).
        const inbox = gatedRunDir(join(this.root, 'inbox'), '', runDirGate([seedWall()], this.root, ['notes']), this.o.runName);
        let prepared: PreparedImport | undefined;
        try {
          const inputs = writeInbox(inbox, list.map((n) => ({ kind: 'markdown' as const, text: n.text, path: n.path, mtime: n.mtime })));
          prepared = await prepareImport({
            inputs, scope, workRoot: join(this.root, 'runs'), home: this.root, stagedNotes: caps.uploadNotes, ...(this.o.runName ? { runName: this.o.runName } : {}),
            // The note keeps its path (KTD4); a strictly valid standing_locks marker is carried into this workspace only.
            keepPaths: true, standingLocks: true,
          });
        } catch (e) {
          if (e instanceof ImportNotesCapError) refuse(this.uploadNotesCapMessage(), 'too_large');
          refuse(e instanceof ImportInputError
            ? `${e.message.replace(/^import:\s*/, '')}. Nothing from this call was added.`
            : 'The notes could not be prepared (an internal problem); nothing from this call was added. Retry, or send fewer notes per call.');
        } finally {
          // The raw (unfiltered) text is not needed any more; the filtered run is sealed below before the call returns.
          rmSync(inbox, { recursive: true, force: true });
        }
        const pr = prepared!;
        const p = pr.preview;
        counts.admitted += pr.admitted.length;
        records += p.structured.records;
        counts.quarantined += p.importer.quarantined;
        counts.withheld_entries += p.filter.entries_withheld;
        counts.dropped_files += p.filter.files_dropped;
        counts.errors += p.importer.errors;
        for (const ic of p.inputs) {
          counts.deduped += ic.deduped;
          for (const [k, v] of Object.entries(ic.skipped)) if (v > 0) counts.skipped[k] = (counts.skipped[k] ?? 0) + v;
        }
        if (p.error || p.filter.status !== 'ok') {
          pr.cleanup();
          refuse('The safety filter refused the notes of this call as a whole (they look like they contain content Zeusi never stores). '
            + 'Nothing from this call was added. Remove that content and send the call again.');
        }
        if (pr.admitted.length === 0) {
          pr.cleanup();
          continue;
        }
        // Sealed at once (C2 KTD3: no plain text and no note name on disk from here on), then moved out of the
        // pipeline's stale-run sweep (KTD7).
        let sealed: SealedRun;
        try {
          sealed = sealRun(pr.workDir);
        } catch (e) {
          pr.cleanup();
          throw e;
        }
        // Review r2 P1: a part holds no per-handle map (it grows with the text); the upload preview counts the handles again.
        const kept: KeptRun = { meta: keptImport(pr), filteredRel: relative(pr.workDir, pr.filteredDir).split(sep).join('/'), sealed, scope };
        parts.push(kept);
        relocateSealed(kept.sealed, join(this.root, 'kept'));
        disk += diskUsage(kept.sealed.dir).bytes;
      }
      // Nothing below awaits. Review r1 P2-5, P2-3: the upload and the session are still live, else this call's parts go.
      this.assertUploadLive(c, 'import_upload', base, uploadId, u);
      // Review r1 P1-2: the slot again (new uploads of other workspaces may have taken the last ones meanwhile).
      if (!u) this.assertUploadSlot(c);
      if ((u?.counts.admitted ?? 0) + counts.admitted > maxNotes) {
        refuse(maxNotes < caps.uploadNotes ? this.fullMessage() : this.uploadNotesCapMessage(), 'too_large');
      }
      // Review r2 P1: the structured work of the whole upload (its preview and its commit) is bounded too.
      if ((u?.records ?? 0) + records > caps.uploadRecords) {
        refuse(`One upload holds at most ${caps.uploadRecords} decision, rule or focus entries (headed entries of its notes); `
          + 'preview this upload first and start another for the rest, and send fewer notes per call if one call holds more. Nothing from this call was added.', 'too_large');
      }
      if ((u?.disk ?? 0) + disk > caps.uploadDiskBytes) {
        refuse(`This upload takes too much space (more than ${Math.round(caps.uploadDiskBytes / 1024 / 1024)} MiB once split into notes). `
          + 'Nothing from this call was added. Preview what is uploaded so far, and start another upload for the rest.', 'too_large');
      }
      this.assertUploadDiskRoom(c, disk, !u);
    } catch (err) {
      for (const k of parts) {
        try { destroySealed(k.sealed); } catch { /* best effort */ }
      }
      throw err;
    }

    let id = uploadId;
    let replaced: number | null = null;
    if (!u) {
      // KD3: at most uploadsPerTenant open uploads per workspace: its own oldest go (files and key), and the answer says so.
      const mine = [...this.uploads].filter(([, o]) => o.tenantId === c.tenantId && !o.used);
      while (mine.length >= caps.uploadsPerTenant) {
        const [oid, o] = mine.shift()!;
        replaced = (replaced ?? 0) + o.notes;
        this.dropUpload(oid);
      }
      id = servablePreviewId(this.o.serveCheck ?? defaultServeCheck, this.o.previewIdSource);
      u = {
        tenantId: c.tenantId, grantId: c.grantId, expires: this.now() + this.uploadTtl, parts: [], paths: new Map(), folders: new Map(), pathBytes: 0,
        records: 0, notes: 0, bytes: 0, calls: 0, disk: 0, counts: emptyUploadCounts(), used: null,
      };
      this.uploads.set(id, u);
    }
    u.parts.push(...parts);
    for (const n of fresh) u.paths.set(n.key, n.sha);
    u.folders = folders;
    u.pathBytes += pathBytes;
    u.records += records;
    u.notes += fresh.length;
    u.bytes += freshBytes;
    u.calls++;
    u.disk += disk;
    addUploadCounts(u.counts, counts);
    this.audit(c, 'import_upload', 'ok', {
      ...base, items: fresh.length, admitted: counts.admitted, quarantined: counts.quarantined, withheld: counts.withheld_entries,
      dropped: counts.dropped_files, errors: counts.errors,
    });
    return this.uploadAnswer(id!, u, { ...counts, notes: fresh.length, already_uploaded: already }, replaced);
  }

  /** The answer of an upload call: numbers only (no path, no title), plus the id and what to do next. */
  private uploadAnswer(id: string, u: UploadEntry, call: UploadCounts & { notes: number; already_uploaded: number }, replaced: number | null) {
    const caps = WORKSPACE_WRITE_CAPS;
    return {
      status: 'uploaded' as const,
      upload_id: id,
      expires_at: new Date(u.expires).toISOString(),
      saved: false as const,
      this_call: call,
      upload: { calls: u.calls, notes: u.notes, admitted: u.counts.admitted, bytes: u.bytes },
      limits: { notes: caps.uploadNotes, bytes: caps.uploadBytes, call_bytes: caps.uploadCallBytes },
      ...(replaced !== null ? { replaced_upload: { notes: replaced } } : {}),
      next: 'Nothing is saved yet. Send the next notes with this upload_id. When every note is uploaded, call zeusi_import_preview with this upload_id and show the user that preview.',
    };
  }

  /**
   * KTD8: the upload budgets (this workspace's open upload and upload preview together; every upload together) and the
   * free-space floor. `replacing`: a new upload is about to replace the workspace's open one, whose bytes then go.
   */
  private assertUploadDiskRoom(c: WorkspaceCaller, add: number, replacing: boolean): void {
    const caps = WORKSPACE_WRITE_CAPS;
    let gone = 0;
    if (replacing) for (const o of this.uploads.values()) if (o.tenantId === c.tenantId && !o.used) gone += o.disk;
    if (this.uploadDiskHeld(c.tenantId) - gone + add > caps.uploadTenantDiskBytes) {
      this.audit(c, 'import_upload', 'too_large');
      throw new AuditedRefusal(UPLOAD_TENANT_FULL);
    }
    const free = this.freeBytes(this.root);
    if (this.uploadDiskHeld() - gone + add > caps.uploadDiskBytesTotal || (free !== null && free - add < caps.workDiskFloorBytes)) {
      this.audit(c, 'import_upload', 'busy');
      throw new AuditedRefusal(UPLOAD_DISK_FULL);
    }
  }

  /**
   * Review r1 P2-5, P2-3: what an upload call (after its last await) and an upload preview (after each await) check. Its
   * upload, if any, is still the one it started with (the expiry sweep, a session end or close may have dropped it, files
   * and key), unused and unexpired; and this connection's session has not ended.
   */
  private assertUploadLive(c: WorkspaceCaller, action: WsAuditAction, counts: WsAuditCounts, uploadId?: string, u?: UploadEntry): void {
    let msg: string | null = null;
    if (u && (this.uploads.get(uploadId!) !== u || u.used !== null || u.expires <= this.now())) msg = UPLOAD_UNKNOWN;
    else if (this.endedGrants.has(c.grantId)) msg = WORKSPACE_LOCKED;
    if (msg !== null) {
      this.audit(c, action, 'refused', counts);
      throw new AuditedRefusal(msg);
    }
  }

  private uploadNotesCapMessage(): string {
    return `One upload holds at most ${WORKSPACE_WRITE_CAPS.uploadNotes} notes. Nothing from this call was added. Preview this upload first, and start another upload for the rest.`;
  }

  /**
   * KTD6, KD2: turn an upload into ONE preview. The parts move into the preview (nothing is prepared again); the
   * structured entries are counted over every admitted note (one owner: structuredPreview, per scope, each file opened
   * in memory); the upload stays as a tombstone that replays this answer until the preview is gone.
   */
  previewUpload(c: WorkspaceCaller, uploadId: string) {
    assertTenantId(c.tenantId);
    return this.serial(c.tenantId, () => this.runPreviewUpload(c, uploadId));
  }

  private async runPreviewUpload(c: WorkspaceCaller, uploadId: string): Promise<Record<string, unknown>> {
    const caps = WORKSPACE_WRITE_CAPS;
    this.sweep();
    this.sweepUploads();
    const u = typeof uploadId === 'string' && PREVIEW_ID_RE.test(uploadId) ? this.uploads.get(uploadId) : undefined;
    if (!u || u.tenantId !== c.tenantId || u.grantId !== c.grantId || (!u.used && u.expires <= this.now())) {
      this.audit(c, 'import_preview', 'refused');
      throw new AuditedRefusal(UPLOAD_UNKNOWN);
    }
    if (u.used) {
      this.audit(c, 'import_preview', 'duplicate', { notes: 0 });
      return { ...(JSON.parse(u.used.answer) as Record<string, unknown>), already_previewed: true };
    }
    const base: WsAuditCounts = { documents: u.calls, items: u.notes, bytes: u.bytes, admitted: u.counts.admitted };
    const skipped = Object.values(u.counts.skipped).reduce((a, n) => a + n, 0);
    const received = {
      notes: u.notes, admitted: u.counts.admitted, quarantined_notes: u.counts.quarantined, skipped, skipped_by_reason: { ...u.counts.skipped },
      deduped: u.counts.deduped, dropped_by_filter: u.counts.dropped_files, errors: u.counts.errors,
    };
    if (u.counts.admitted === 0 || u.parts.length === 0) {
      this.dropUpload(uploadId);
      this.audit(c, 'import_preview', 'empty', base);
      return {
        status: 'nothing_to_import' as const, received,
        message: 'Nothing in this upload can be imported (empty, filtered out, or quarantined). Nothing was saved and there is nothing to commit.',
      };
    }
    await this.assertWritable(c, 'import_preview', base);
    const room = await this.noteRoom(c.tenantId);
    // Review r1 P2-5: the upload must still be this one, unexpired, before its parts are read (the expiry sweep or a
    // session end may have dropped it, with its files, during the awaits).
    this.assertUploadLive(c, 'import_preview', base, uploadId, u);
    const maxNotes = Math.min(caps.uploadNotes, room ?? caps.workspaceNotes);
    if (u.counts.admitted > maxNotes) {
      this.audit(c, 'import_preview', 'too_large', base);
      throw new AuditedRefusal(this.fullMessage());
    }

    // Structured entries and lock items over every admitted note, per scope (its project folder), in memory.
    const sp = { note_locks: 0, rules: 0, focus: 0, decisions: 0, would_quarantine: 0, kept_as_note: {} as Partial<Record<KeptAsNoteReason, number>>, handles: new Map<string, number>() };
    const scopes: Record<string, number> = {};
    const folders = new Map<string, number>();
    let chunks = 0;
    for (const group of byScope(u.parts)) {
      const scope = group[0]!.scope;
      const s = structuredPreview((function* () {
        for (const k of group) {
          const origin = new Map(k.meta.staged.map((x) => [x.rel, x.origin]));
          for (const rel of k.meta.admitted) {
            const t = readSealed(k.sealed, `${k.filteredRel}/${rel}`);
            if (t !== null) yield { origin: origin.get(rel) ?? 'markdown', text: t.toString('utf8') };
          }
        }
      })(), SCOPE_PROJECT[scope], scope);
      sp.note_locks += s.note_locks;
      sp.rules += s.rules;
      sp.focus += s.focus;
      sp.decisions += s.decisions;
      sp.would_quarantine += s.would_quarantine;
      for (const [k, v] of Object.entries(s.kept_as_note) as Array<[KeptAsNoteReason, number]>) sp.kept_as_note[k] = (sp.kept_as_note[k] ?? 0) + v;
      for (const [h, v] of s.handles) sp.handles.set(h, (sp.handles.get(h) ?? 0) + v);
      for (const k of group) {
        chunks += k.meta.preview.targets.chunks;
        for (const rel of k.meta.admitted) {
          // The scope the importer stores (its own rule on the stored path) and the note's top folder.
          const st = scopeFor(rel, [{ spec: { scope } }]);
          scopes[st] = (scopes[st] ?? 0) + 1;
          const path = rel.slice(rel.indexOf('/') + 1);
          const top = path.includes('/') ? path.slice(0, path.indexOf('/')) : '(top level)';
          folders.set(top, (folders.get(top) ?? 0) + 1);
        }
      }
    }
    const items = this.previewItems(u.parts, true);
    const structured = await this.structuredFate(c.tenantId, sp.handles);
    // Review r1 P2-5: again after the last await, before the parts move into the preview.
    this.assertUploadLive(c, 'import_preview', base, uploadId, u);
    const check = this.o.serveCheck ?? defaultServeCheck;
    const byCount = [...folders].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const shownFolders: Array<{ folder: string; notes: number }> = [];
    let withheldFolders = 0;
    for (const [folder, n] of byCount) {
      if (withheld([folder], check)) withheldFolders += n;
      // Review r3 P1: a folder name is a slice of a note's path; the answer keeps a fresh copy (src/fresh-string.ts).
      else if (shownFolders.length < caps.previewFoldersShown) shownFolders.push({ folder: freshString(folder), notes: n });
    }
    if (withheldFolders > 0) shownFolders.push({ folder: '(folder withheld)', notes: withheldFolders });
    const counts = {
      notes: u.counts.admitted, chunks, rules: sp.rules, note_lock_rules: sp.note_locks, focus: sp.focus, decisions: sp.decisions,
      quarantined: u.counts.quarantined + sp.would_quarantine, withheld_entries: u.counts.withheld_entries, dropped_files: u.counts.dropped_files, errors: u.counts.errors,
    };

    // KTD8: the workspace's older uncommitted upload preview goes (documents previews never evict it). Review r1 P2-4: the
    // preview takes over the upload's slot (uploadsOpenTotal); it takes no documents preview slot (previewsTotal).
    this.sweep();
    const mine = [...this.previews].filter(([, e]) => e.kind === 'upload' && e.tenantId === c.tenantId && !e.running && !e.result);
    while (mine.length >= caps.uploadPreviewsPerTenant) this.drop(mine.shift()![0]);
    const id = servablePreviewId(this.o.serveCheck ?? defaultServeCheck, this.o.previewIdSource);
    const expires = this.now() + this.uploadTtl;
    this.previews.set(id, {
      kind: 'upload', tenantId: c.tenantId, grantId: c.grantId, expires, runs: u.parts, bytes: u.bytes, disk: u.disk, notes: u.counts.admitted, result: null, running: null, committed: null,
    });
    u.parts = [];
    u.disk = 0;
    // Review r1 P1-2: the tombstone only replays the answer; it keeps nothing of the paths.
    u.paths.clear();
    u.folders.clear();
    const asNotes = keptAsNotes(sp.kept_as_note);
    const answer: Record<string, unknown> = {
      status: 'preview' as const,
      preview_id: id,
      expires_at: new Date(expires).toISOString(),
      saved: false,
      counts,
      received,
      scopes,
      folders: shownFolders,
      more_folders: Math.max(0, byCount.length - shownFolders.length),
      ...(asNotes ? { kept_as_notes: asNotes } : {}),
      ...structured,
      items: items.shown,
      more_items: items.more,
      next: 'Nothing is saved yet. Show the user these counts, folders and items. Only if they clearly say yes, call zeusi_import_commit with this preview_id and confirm: true. '
        + `If they say no, do nothing: the preview expires by itself in ${ttlWords(this.uploadTtl)}.`,
    };
    // Review r3 P1: the tombstone keeps the answer as one serialized string (it references nothing, and its size is its length).
    u.used = { previewId: id, answer: JSON.stringify(answer) };
    this.audit(c, 'import_preview', 'ok', {
      ...base, notes: counts.notes, chunks, quarantined: counts.quarantined, withheld: counts.withheld_entries, dropped: counts.dropped_files, errors: counts.errors,
    });
    return answer;
  }

  // -------------------------------------------------------------------------
  // Commit

  async commit(c: WorkspaceCaller, previewId: string): Promise<CommitResult & { already_committed: boolean; saved: true }> {
    assertTenantId(c.tenantId);
    this.sweep();
    const e = typeof previewId === 'string' && PREVIEW_ID_RE.test(previewId) ? this.previews.get(previewId) : undefined;
    // Unknown, expired, another workspace's or another grant's: the same static refusal (nothing confirms it exists).
    if (!e || e.tenantId !== c.tenantId || e.grantId !== c.grantId || (e.expires <= this.now() && !e.result && !e.running)) {
      this.audit(c, 'import_commit', 'refused');
      throw new WorkspaceWriteRefused(PREVIEW_UNKNOWN);
    }
    if (e.result) {
      this.audit(c, 'import_commit', 'duplicate', { notes: 0 });
      return { ...e.result, already_committed: true, saved: true };
    }
    if (e.running) {
      const o = await e.running.catch(() => null);
      if (!o) throw new WorkspaceWriteRefused(WRITE_BUSY);
      this.audit(c, 'import_commit', 'duplicate', { notes: 0 });
      // A partial outcome (KTD9) is not final: this caller saw the same run, and a later repeat retries.
      return { ...o.result, already_committed: o.final, saved: true };
    }
    const run = this.serial(c.tenantId, () => this.runCommit(c, e));
    e.running = run;
    try {
      const o = await run;
      if (o.final) e.result = o.result;
      return { ...o.result, already_committed: false, saved: true };
    } finally {
      e.running = null;
    }
  }

  private async runCommit(c: WorkspaceCaller, e: PreviewEntry): Promise<CommitOutcome> {
    const runs = e.runs!;
    let db: Db;
    try {
      db = await this.o.openWrite(c.tenantId);
    } catch (err) {
      this.audit(c, 'import_commit', 'failed');
      throw err;
    }
    const results: ImportRealResult[] = [];
    let knowsPerson: boolean | null = null;
    let open: { workDir: string; cleanup: () => void } | null = null;
    const profile = workspaceImportProfile(c.tenantId);
    let locked = false;
    let route: WriteRoute = PLAIN_ROUTE;
    let before: Usage | null = null;
    try {
      // C6 KTD3: the importer lock first, then the state, then all the work under it.
      if (!(await tryLockImporter(db, profile.importer))) {
        this.audit(c, 'import_commit', 'busy');
        throw new AuditedRefusal(WRITE_BUSY);
      }
      locked = true;
      route = await this.routeFor(c, db, 'import_commit');
      before = await WorkspaceWrites.usage(db, route);
      WorkspaceWrites.assertRoom(before, { notes: e.notes, bytes: e.bytes });
      // The importer reads a real folder: the runs are unsealed into a fresh private dir for this call only. Its
      // random name must pass the importer's root gate (the live wall, plus the seed wall), or the whole run fails.
      const gate = runDirGate([seedWall(), await loadWall(db)], this.root, [...new Set(runs.map((k) => k.filteredRel))]);
      // KTD9: every run of one scope (an upload's parts) is unsealed into ONE dir and imported once.
      for (const group of byScope(runs)) {
        const first = group[0]!;
        open = unsealRun(first.sealed, join(this.root, 'runs'), gate, this.o.runName);
        for (const k of group.slice(1)) unsealInto(k.sealed, open.workDir);
        const meta = group.length === 1 ? first.meta : mergedMeta(group);
        const r = await executeImport({ ...meta, workDir: open.workDir, filteredDir: join(open.workDir, ...first.filteredRel.split('/')), cleanup: open.cleanup }, db, {
          host: WS_HOST, home: this.root, profile, ...(route.kind === 'sealed' ? { route } : {}),
        });
        open.cleanup();
        open = null;
        results.push(r);
        if (r.status === 'locked' || r.status === 'failed') break;
      }
      if (results.some((r) => r.structured.unknown_person > 0)) knowsPerson = await WorkspaceWrites.knowsPerson(db);
    } catch (err) {
      if (!(err instanceof AuditedRefusal)) this.audit(c, 'import_commit', err instanceof WorkspaceWriteRefused ? 'too_large' : 'failed');
      throw err;
    } finally {
      try { open?.cleanup(); } catch { /* best effort */ }
      // Review r1 P2-2, r2 P2-2: whenever the attempt read the usage first, also when it threw after inserting notes.
      if (before) await this.creditStored(c, e, db, route, before);
      if (locked) await unlockImporter(db, profile.importer).catch(() => {});
      if (route.kind === 'sealed') route.key.dispose();
      await db.close().catch(() => {});
    }
    const r = sumImports(results);
    if (r.status === 'locked') {
      this.audit(c, 'import_commit', 'busy');
      throw new WorkspaceWriteRefused(WRITE_BUSY);
    }
    const counts = {
      notes: r.notes.inserted + r.notes.updated, unchanged: r.notes.skipped, chunks: r.notes.chunks_written, quarantined: r.notes.quarantined + r.structured.quarantined,
      errors: r.notes.errors, decisions: r.structured.decisions_inserted, rules: r.structured.rules_inserted, focus: r.structured.focus_inserted,
    };
    if (r.status === 'failed') {
      // Nothing is marked committed: notes are written one transaction each and a retry skips what is
      // already there (same uri + sha), so the user can simply commit the same preview again.
      this.audit(c, 'import_commit', 'failed', counts);
      throw new WorkspaceWriteRefused('Saving did not complete (a temporary problem). Anything already saved stays; commit the same preview_id again to finish.');
    }
    // KTD9: the importer answers ok even when single notes failed; such a commit is not final. The runs stay so a
    // repeat retries those notes (notes already saved are skipped by uri + sha256).
    const final = r.notes.errors === 0;
    const result: CommitResult = {
      status: final ? r.status as 'ok' | 'ok_partial' : 'ok_partial',
      notes: {
        inserted: r.notes.inserted, updated: r.notes.updated, unchanged: r.notes.skipped, quarantined: r.notes.quarantined, errors: r.notes.errors, chunks: r.notes.chunks_written,
      },
      rules: r.structured.rules_inserted, focus: r.structured.focus_inserted, decisions: r.structured.decisions_inserted, note_locks: r.targets.note_locks,
      // Headed entries whose handle the workspace does not know stay notes (structured.ts unknown_person): said, never
      // silent. Present whenever the preview had such entries: 0 when every one was stored as a decision / rule / focus.
      // Review r2 P1: the runs keep the count of handles their entries name, not the handles.
      ...(r.structured.unknown_person > 0 || runs.some((k) => k.meta.preview.structured.handles_named > 0) ? { decisions_kept_as_notes: r.structured.unknown_person } : {}),
      ...(r.structured.unknown_person > 0 ? { decisions_note: knowsPerson === false ? PERSONAL_DECISIONS_PENDING : PERSONAL_DECISIONS_HANDLE } : {}),
      ...(final ? {} : { retry: COMMIT_RETRY }),
    };
    if (final) {
      // The sealed runs and their keys are not needed after a final commit; the id stays (TTL) so a repeat is a no-op.
      for (const k of runs) {
        try { destroySealed(k.sealed); } catch { /* best effort */ }
      }
      e.runs = null;
      e.disk = 0;
      if (e.kind === 'upload') this.retireUploadPreview(e);
    }
    this.audit(c, 'import_commit', result.status === 'ok' ? 'ok' : 'partial', counts);
    return { result, final };
  }

  /**
   * Review r1 P2-2, r2 P2-2: what a commit attempt stored is in the workspace now (its usage minus `before`), whatever the
   * attempt answered (ok_partial, failed, or a throw after its inserts): the preview's charge drops by it, so a retry is
   * charged only the rest. Read in the attempt's own session, or in a fresh one when that session is gone (a dropped
   * connection); when neither can read it, the charge stays (fail closed).
   */
  private async creditStored(c: WorkspaceCaller, e: PreviewEntry, db: Db, route: WriteRoute, before: Usage): Promise<void> {
    let after: Usage | null = null;
    try {
      after = await WorkspaceWrites.usage(db, route);
    } catch {
      try {
        const again = await this.o.openWrite(c.tenantId);
        try {
          after = await WorkspaceWrites.usage(again, route);
        } finally {
          await again.close().catch(() => {});
        }
      } catch { /* the charge stays */ }
    }
    if (!after) return;
    e.notes = Math.max(0, e.notes - Math.max(0, after.notes - before.notes));
    e.bytes = Math.max(0, e.bytes - (after.bytes - before.bytes));
  }

  // -------------------------------------------------------------------------
  // Nightly sync

  sync(c: WorkspaceCaller, items: readonly SyncItem[], deleted: readonly string[]) {
    assertTenantId(c.tenantId);
    return this.serial(c.tenantId, () => this.runSync(c, items, deleted));
  }

  private async runSync(c: WorkspaceCaller, items: readonly SyncItem[], deleted: readonly string[]) {
    const caps = WORKSPACE_WRITE_CAPS;
    const bytes = items.reduce((a, x) => a + utf8Bytes(x.text), 0);
    const base = { items: items.length, bytes };
    const refuse = (msg: string, outcome: WsAuditOutcome = 'refused'): never => {
      this.audit(c, 'sync', outcome, base);
      throw new WorkspaceWriteRefused(msg);
    };
    if (items.length === 0 && deleted.length === 0) refuse('An empty batch: give items to add or update, or paths that are gone. Nothing was changed.');
    if (items.length > caps.syncItems) refuse(`At most ${caps.syncItems} items per batch; send several batches. Nothing was changed.`, 'too_large');
    if (deleted.length > caps.syncDeleted) refuse(`At most ${caps.syncDeleted} deleted paths per batch; send several batches. Nothing was changed.`, 'too_large');
    if (items.some((x) => utf8Bytes(x.text) > caps.syncItemBytes)) refuse(`An item is larger than ${caps.syncItemBytes / 1024} KiB; split that note. Nothing was changed.`, 'too_large');
    const PATH_REFUSAL = 'A path is not a relative .md vault path (no absolute path, no "..", no backslash or control character). Nothing was changed.';
    const FILTER_REFUSAL = 'The safety filter refused this batch as a whole. Nothing was changed. Remove the content Zeusi never stores and send it again.';
    // One path rule (uploadPathProblem). NFC is the form the key, the file and a later delete all use.
    const normItems = items.map((x) => ({ path: typeof x.path === 'string' ? normalizeUploadPath(x.path) : '', text: x.text }));
    const normDeleted = deleted.map((p) => typeof p === 'string' ? normalizeUploadPath(p) : '');
    for (const p of [...normItems.map((x) => x.path), ...normDeleted]) {
      if (uploadPathProblem(p) !== null) refuse(PATH_REFUSAL);
    }
    const itemKeys = normItems.map((x) => uploadPathKey(x.path));
    if (new Set(itemKeys).size !== itemKeys.length) refuse('A path appears twice in items; send each note once. Nothing was changed.');
    const itemKeySet = new Set(itemKeys);
    if (normDeleted.some((p) => itemKeySet.has(uploadPathKey(p)))) refuse('A path is both in items and in deleted; send it in one of them. Nothing was changed.');
    // One spelling of each folder in the batch (the upload's folderPrefixes rule), and one stored key.
    // A vault-root file is stored under zeusi-sync-root, so its key can collide with another path only
    // after that move; comparing the stored keys here refuses that before any write, on any filesystem.
    const spellings = new Map<string, string>();
    // HQ paths are a fixed lowercase layout and are staged apart from vault folders, so a vault
    // folder `Sovra` and an HQ project `work` are not one spelling. Vault paths are.
    for (const p of [...normItems.map((x) => x.path), ...normDeleted]) {
      if (isLegacyHqPath(p)) continue;
      for (const [k, exact] of folderPrefixes(p)) {
        const was = spellings.get(k);
        if (was !== undefined && was !== exact) refuse('A folder is written with other upper or lower case than another path in this batch. Nothing was changed.');
        spellings.set(k, exact);
      }
    }
    const storedKeys = new Set<string>();
    for (const p of normItems.map((x) => x.path)) {
      const key = syncStoredPath(p).toLowerCase();
      if (storedKeys.has(key)) refuse('Two paths in this batch would be stored as the same note. Nothing was changed.');
      storedKeys.add(key);
    }
    const hqItems = normItems.filter((x) => isLegacyHqPath(x.path));
    const vaultItems = normItems.filter((x) => !isLegacyHqPath(x.path));

    // The random name must pass the gates applied under it (export filter on staging/ and filtered/, the importer
    // on filtered/; seed wall): src/run-dir.ts.
    const inboxes = [...new Set(Object.values(SCOPE_PROJECT))].map((p) => `in-${p}/notes`);
    const work = gatedRunDir(join(this.root, 'runs'), 'sync-', runDirGate([seedWall()], this.root, [STAGING_DIR, FILTERED_DIR, ...inboxes]), this.o.runName);
    try {
      // Nested vault paths: the upload's adapter and export filter, offline, before any database write.
      // A path the wall skips is dropped; a filter that refuses the run refuses the batch.
      const vaultRuns: Array<{ prepared: PreparedImport; dropped: number }> = [];
      let vaultWithheld = 0;
      try {
        const byScope = new Map<ImportScope, Array<{ path: string; text: string }>>();
        for (const x of vaultItems) {
          const scope = uploadScope(x.path);
          const g = byScope.get(scope);
          if (g) g.push(x);
          else byScope.set(scope, [x]);
        }
        for (const [scope, list] of byScope) {
          const inbox = freshDir(join(work, `in-${SCOPE_PROJECT[scope]}`));
          const inputs = writeInbox(inbox, list.map((n) => ({ kind: 'markdown' as const, text: n.text, path: n.path, mtime: syncNoteMtime(n.path, this.now()) })));
          const prepared = await prepareImport({
            inputs, scope, workRoot: work, home: this.root, keepPaths: true, standingLocks: true,
            honorFrontmatterKind: true, ...(this.o.runName ? { runName: this.o.runName } : {}),
          });
          vaultWithheld += prepared.preview.filter.entries_withheld;
          vaultRuns.push({ prepared, dropped: list.length - prepared.preview.filter.files_kept });
          if (prepared.preview.filter.status !== 'ok' || prepared.preview.error) refuse(FILTER_REFUSAL);
        }
      } catch (e) {
        if (e instanceof WorkspaceWriteRefused) throw e;
        if (e instanceof ImportInputError) refuse(FILTER_REFUSAL);
        throw e;
      }

      const staging = freshDir(join(work, STAGING_DIR));
      const filtered = join(work, FILTERED_DIR);
      const projects = [...new Set(hqItems.map((x) => x.path.split('/')[0]!))].sort();
      for (const p of projects) freshDir(join(staging, p));
      for (const x of hqItems) writeFileSync(join(staging, x.path), x.text, { mode: 0o600, flag: 'wx' });
      let filterKept = 0;
      let withheldEntries = vaultWithheld;
      if (hqItems.length > 0) {
        const f = runExportFilter({ inDir: staging, outDir: filtered, projects });
        rmSync(staging, { recursive: true, force: true });
        withheldEntries += f.counts.entries_withheld;
        filterKept = f.counts.files_kept;
        if (f.status !== 'ok') refuse(FILTER_REFUSAL);
      }

      const db = await this.o.openWrite(c.tenantId);
      const profile = workspaceSyncProfile(c.tenantId);
      let locked = false;
      let route: WriteRoute = PLAIN_ROUTE;
      try {
        // C6 KTD3: the importer lock first, then the state, then all the work (import AND deletions) under it.
        if (!(await tryLockImporter(db, profile.importer))) refuse(WRITE_BUSY, 'busy');
        locked = true;
        route = await this.routeFor(c, db, 'sync', base);
        const u = await WorkspaceWrites.usage(db, route);
        try {
          WorkspaceWrites.assertRoom(u, { notes: items.length, bytes });
        } catch (e) {
          refuse((e as Error).message, 'too_large');
        }
        // The importer's deletion guard, on this workspace's own active synced notes (HQ and nested vault
        // notes are both source_kind zeus_memory under hq:). Sealed (C6 KTD9): the path is not readable in
        // SQL, so the kind alone counts them.
        const activeHq = Number((await db.query<{ n: number }>(route.kind === 'sealed'
          ? `SELECT count(*)::int AS n FROM zeusi.notes WHERE status = 'active' AND source_kind = 'zeus_memory'::zeusi.source_kind`
          : `SELECT count(*)::int AS n FROM zeusi.notes WHERE status = 'active' AND source_kind = 'zeus_memory'::zeusi.source_kind AND vault_path LIKE 'hq:%'`)).rows[0]?.n ?? 0);
        const limit = Math.max(DELETE_GUARD.min, Math.floor(DELETE_GUARD.fraction * activeHq));
        if (deleted.length > limit) {
          refuse(`Deletion guard: this batch would delete ${deleted.length} of ${activeHq} synced notes (limit ${limit}). Nothing was changed. Send fewer deletions per batch.`);
        }

        let imported = { inserted: 0, updated: 0, skipped: 0, quarantined: 0, errors: 0, chunks: 0 };
        const take = async (config: SourcesConfig, vaultProfile: ImportProfile = profile) => {
          const r = await importVault({
            db, config, mode: 'full', profile: vaultProfile, home: this.root, host: WS_HOST, logPaths: false, ...(route.kind === 'sealed' ? { route } : {}),
          });
          if (r.status === 'locked') refuse(WRITE_BUSY, 'busy');
          if (r.status === 'failed') {
            this.audit(c, 'sync', 'failed', { ...base, errors: r.counts.errors });
            throw new WorkspaceWriteRefused('The sync did not complete (a temporary problem). Notes already saved stay; send the same batch again.');
          }
          imported.inserted += r.counts.inserted;
          imported.updated += r.counts.updated;
          imported.skipped += r.counts.skipped;
          imported.quarantined += r.counts.quarantined;
          imported.errors += r.counts.errors;
          imported.chunks += r.counts.chunks_written;
        };
        if (hqItems.length > 0 && filterKept > 0) {
          await take({
            sources: projects.map((p) => ({ name: `workspace-sync-${p}`, kind: 'zeus_memory' as const, scope: WS_SCOPE, root: filtered, include: [`${p}/*.md`], exclude: [], project: p })),
            github: { org: '', repos: [], northbankRepos: [] },
          });
        }
        // Nested notes: same importer and sealed write as the HQ lane, tree layout, still zeus_memory under hq:.
        const vaultProfile: ImportProfile = { ...profile, formatProblem: importTreeFormatProblem };
        for (const run of vaultRuns) {
          if (run.prepared.preview.filter.files_kept === 0) continue;
          const project = run.prepared.preview.project;
          const scope = run.prepared.preview.scope;
          for (const s of run.prepared.staged) {
            if (!s.path) continue;
            const fromRel = `${project}/${s.path}`;
            const wantRel = syncStoredPath(s.path).slice(HQ_PROFILE.storedPrefix.length);
            if (wantRel === fromRel) continue;
            const src = join(run.prepared.filteredDir, ...fromRel.split('/'));
            if (!existsSync(src)) continue;
            const dest = join(run.prepared.filteredDir, ...wantRel.split('/'));
            // A case-insensitive volume already has this name under another spelling. Refuse rather than overwrite.
            if (lstatSync(dest, { throwIfNoEntry: false })) refuse('Two paths in this batch would be stored as the same note. Nothing was changed.');
            mkdirSync(dirname(dest), { recursive: true, mode: 0o700 });
            renameSync(src, dest);
          }
          await take({
            sources: [{ name: `workspace-sync-vault-${scope}`, kind: 'zeus_memory' as const, scope, root: run.prepared.filteredDir, include: [`${project}/**/*.md`], exclude: [], project }],
            github: { org: '', repos: [], northbankRepos: [] },
          }, vaultProfile);
        }

        // Deletions: ONLY the listed paths, ONLY synced (hq:) notes of this workspace's own schema.
        let removed = 0;
        let notFound = 0;
        for (const p of normDeleted) {
          const stored = syncStoredPath(p);
          if (route.kind === 'sealed') {
            // C6 KTD9: by vault_path_hmac; the blanked body is sealed ('' under the note's own AAD); index lock + hook.
            const sr = route;
            try {
              const hit = await sealedTx(db, sr, async () => {
                const ids = (await db.query<{ id: number }>(
                  `SELECT id::int AS id FROM zeusi.notes WHERE vault_path_hmac = $1::bytea AND status = 'active'
                     AND source_kind = 'zeus_memory'::zeusi.source_kind FOR UPDATE`, [sr.key.indexHmac('vault_path', stored)])).rows;
                for (const h of ids) {
                  const id = Number(h.id);
                  await db.query(`UPDATE zeusi.notes SET status = 'deleted', deleted_seen_at = now(), body_ct = $2::bytea WHERE id = $1`, [id, sr.key.seal('notes', 'body', id, '')]);
                  // C7 KTD8: the hook gets the ids it removed (exact index tombstones).
                  const gone = (await db.query<{ id: number }>(`DELETE FROM zeusi.chunks WHERE note_id = $1 RETURNING id::int AS id`, [id])).rows.map((r) => Number(r.id));
                  await sr.index.onNoteRemoved(db, id, gone);
                }
                return ids.length;
              });
              if (hit > 0) removed++;
              else notFound++;
            } catch (e) {
              if (e instanceof SealRefused) throw e;
              imported.errors++;
            }
            continue;
          }
          try {
            await db.exec('BEGIN');
            const hit = (await db.query<{ id: string }>(
              // The importer's deletion (status + chunks), and the stored text blanked so removed notes
              // never hold storage (a later sync of the same path rewrites it in full).
              `UPDATE zeusi.notes SET status = 'deleted', deleted_seen_at = now(), body = ''
                WHERE vault_path = $1 AND status = 'active' AND source_kind = 'zeus_memory'::zeusi.source_kind RETURNING id`, [stored])).rows;
            for (const h of hit) await db.query(`DELETE FROM zeusi.chunks WHERE note_id = $1`, [h.id]);
            await db.exec('COMMIT');
            if (hit.length > 0) removed++;
            else notFound++;
          } catch {
            await db.exec('ROLLBACK').catch(() => {});
            imported.errors++;
          }
        }
        const counts = {
          inserted: imported.inserted, updated: imported.updated, unchanged: imported.skipped, quarantined: imported.quarantined,
          withheld_entries: withheldEntries, dropped_by_filter: (hqItems.length - filterKept) + vaultRuns.reduce((a, r) => a + r.dropped, 0), deleted: removed, deleted_not_found: notFound,
          chunks: imported.chunks, errors: imported.errors,
        };
        this.audit(c, 'sync', imported.errors > 0 ? 'partial' : 'ok', {
          ...base, notes: imported.inserted + imported.updated, unchanged: imported.skipped, quarantined: imported.quarantined,
          withheld: withheldEntries, dropped: counts.dropped_by_filter, deleted: removed, chunks: imported.chunks, errors: imported.errors,
        });
        return { status: imported.errors > 0 ? 'ok_partial' as const : 'ok' as const, saved: true as const, counts };
      } finally {
        if (locked) await unlockImporter(db, profile.importer).catch(() => {});
        if (route.kind === 'sealed') route.key.dispose();
        await db.close().catch(() => {});
      }
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  }

  // -------------------------------------------------------------------------
  // Vault upsert

  /**
   * zeusi_vault_upsert: an unattended, idempotent batch of vault notes, each with its path, into the caller's own
   * workspace. NO preview step (the user's own scheduled routine). One rule per step, owned elsewhere: the path and
   * bundle rules are parseBundles / uploadPathProblem (src/import-upload.ts), the scope is uploadScope, the filters are
   * prepareImport (adapters, export filter, secret detector, importer dry pass with the wall: exactly what
   * zeusi_import_upload runs), the write is executeImport with the tree profile under a per-workspace importer lock.
   * A note unchanged since its last write (same uri + sha256) is skipped; a changed one is updated in place. `deleted`
   * paths mark ONLY the note at that vault path (an import: note of this workspace) removed, under the deletion guard.
   */
  vaultUpsert(c: WorkspaceCaller, items: readonly VaultItem[], deleted: readonly string[]) {
    assertTenantId(c.tenantId);
    return this.serial(c.tenantId, () => this.runVaultUpsert(c, items, deleted));
  }

  private async runVaultUpsert(c: WorkspaceCaller, items: readonly VaultItem[], deleted: readonly string[]) {
    const caps = WORKSPACE_WRITE_CAPS;
    const bytes = items.reduce((a, x) => a + utf8Bytes(typeof x.text === 'string' ? x.text : ''), 0);
    const base: WsAuditCounts = { items: items.length, deleted: deleted.length, bytes };
    const refuse = (msg: string, outcome: WsAuditOutcome = 'refused'): never => {
      this.audit(c, 'vault_upsert', outcome, base);
      throw new WorkspaceWriteRefused(msg);
    };
    if (items.length === 0 && deleted.length === 0) refuse('An empty batch: give notes to add or update, or paths that are gone. Nothing was changed.');
    if (items.length > caps.vaultItems) refuse(`At most ${caps.vaultItems} notes per batch; send several batches. Nothing was changed.`, 'too_large');
    if (deleted.length > caps.vaultDeleted) refuse(`At most ${caps.vaultDeleted} deleted paths per batch; send several batches. Nothing was changed.`, 'too_large');
    if (items.some((x) => utf8Bytes(x.text) > caps.vaultItemBytes)) refuse(`A note is larger than ${caps.vaultItemBytes / 1024} KiB; split that note. Nothing was changed.`, 'too_large');
    if (bytes > caps.vaultCallBytes) refuse(`One batch holds at most ${caps.vaultCallBytes / 1000} KB of notes; send fewer notes per batch. Nothing was changed.`, 'too_large');

    let notes: UploadNote[] = [];
    try {
      notes = items.length === 0 ? [] : parseBundles([{ name: 'items', text: items.map((x) => JSON.stringify({ path: x.path, text: x.text, ...(x.mtime !== undefined ? { mtime: x.mtime } : {}) })).join('\n') }], this.now());
    } catch (e) {
      if (e instanceof UploadRefused) refuse(e.message.replace(/Nothing from this call was kept; fix that line and send the call again\.$/, 'Nothing was changed.'));
      throw e;
    }
    const gone: string[] = [];
    for (const raw of deleted) {
      const p = typeof raw === 'string' ? normalizeUploadPath(raw) : '';
      if (uploadPathProblem(p) !== null) refuse('A deleted path is not a vault path (a relative .md path with / between folders). Nothing was changed.');
      gone.push(p);
    }
    const keys = new Set<string>();
    for (const n of notes) {
      const k = uploadPathKey(n.path);
      if (keys.has(k)) refuse(`${n.where}: this path is twice in this batch; send each note once. Nothing was changed.`);
      keys.add(k);
    }
    const goneKeys = new Set<string>();
    for (const p of gone) {
      const k = uploadPathKey(p);
      if (keys.has(k)) refuse('A path is both in notes and in deleted; send it in one of them. Nothing was changed.');
      goneKeys.add(k);
    }
    const goneList = [...new Map(gone.map((p) => [uploadPathKey(p), p])).values()];
    await this.assertWritable(c, 'vault_upsert', base);

    // The filters first (offline: no workspace session), one run per scope from the vault's folder rules (never the client).
    const groups = new Map<ImportScope, UploadNote[]>();
    for (const n of notes) {
      const scope = uploadScope(n.path);
      const g = groups.get(scope);
      if (g) g.push(n);
      else groups.set(scope, [n]);
    }
    const prepared: PreparedImport[] = [];
    const cleanupAll = () => {
      for (const pr of prepared.splice(0)) {
        try { pr.cleanup(); } catch { /* best effort */ }
      }
    };
    let withheldEntries = 0;
    let droppedFiles = 0;
    let admitted = 0;
    try {
      for (const [scope, list] of groups) {
        const inbox = gatedRunDir(join(this.root, 'inbox'), '', runDirGate([seedWall()], this.root, ['notes']), this.o.runName);
        let made: PreparedImport | undefined;
        try {
          const inputs = writeInbox(inbox, list.map((n) => ({ kind: 'markdown' as const, text: n.text, path: n.path, mtime: n.mtime })));
          made = await prepareImport({
            inputs, scope, workRoot: join(this.root, 'runs'), home: this.root, stagedNotes: caps.vaultItems, ...(this.o.runName ? { runName: this.o.runName } : {}),
            keepPaths: true, standingLocks: true,
          });
        } catch (e) {
          if (e instanceof ImportNotesCapError) refuse(`At most ${caps.vaultItems} notes per batch; send several batches. Nothing was changed.`, 'too_large');
          refuse(e instanceof ImportInputError
            ? `${e.message.replace(/^import:\s*/, '')}. Nothing was changed.`
            : 'The notes could not be prepared (an internal problem); nothing was changed. Retry, or send fewer notes per batch.');
        } finally {
          rmSync(inbox, { recursive: true, force: true });
        }
        const pr = made!;
        prepared.push(pr);
        withheldEntries += pr.preview.filter.entries_withheld;
        droppedFiles += pr.preview.filter.files_dropped;
        if (pr.preview.error || pr.preview.filter.status !== 'ok') {
          refuse('The safety filter refused this batch as a whole (it looks like it contains content Zeusi never stores). Nothing was changed. Remove that content and send it again.');
        }
        admitted += pr.admitted.length;
      }

      const db = await this.o.openWrite(c.tenantId);
      const profile = workspaceVaultProfile(c.tenantId);
      let locked = false;
      let route: WriteRoute = PLAIN_ROUTE;
      try {
        // C6 KTD3: the importer lock first, then the state, then all the work (import AND deletions) under it.
        if (!(await tryLockImporter(db, profile.importer))) refuse(WRITE_BUSY, 'busy');
        locked = true;
        route = await this.routeFor(c, db, 'vault_upsert', base);
        const u = await WorkspaceWrites.usage(db, route);
        try {
          WorkspaceWrites.assertRoom(u, { notes: admitted, bytes });
        } catch (e) {
          refuse((e as Error).message, 'too_large');
        }
        // The importer's deletion guard, on this workspace's own active imported notes (the path is sealed on the
        // sealed route: the kind alone counts them, as for the sync).
        const activeImported = Number((await db.query<{ n: number }>(route.kind === 'sealed'
          ? `SELECT count(*)::int AS n FROM zeusi.notes WHERE status = 'active' AND source_kind = 'manual'::zeusi.source_kind`
          : `SELECT count(*)::int AS n FROM zeusi.notes WHERE status = 'active' AND source_kind = 'manual'::zeusi.source_kind AND vault_path LIKE 'import:%'`)).rows[0]?.n ?? 0);
        const limit = Math.max(DELETE_GUARD.min, Math.floor(DELETE_GUARD.fraction * activeImported));
        if (goneList.length > limit) {
          refuse(`Deletion guard: this batch would delete ${goneList.length} of ${activeImported} imported notes (limit ${limit}). Nothing was changed. Send fewer deletions per batch.`);
        }

        const sum = { inserted: 0, updated: 0, skipped: 0, quarantined: 0, errors: 0, chunks: 0 };
        for (const pr of prepared.splice(0)) {
          try {
            if (pr.admitted.length === 0) continue;
            const r = await executeImport(pr, db, { host: WS_HOST, home: this.root, profile, ...(route.kind === 'sealed' ? { route } : {}) });
            if (r.status === 'locked') refuse(WRITE_BUSY, 'busy');
            if (r.status === 'failed') {
              this.audit(c, 'vault_upsert', 'failed', { ...base, errors: r.notes.errors });
              throw new WorkspaceWriteRefused('The upsert did not complete (a temporary problem). Notes already saved stay; send the same batch again.');
            }
            sum.inserted += r.notes.inserted; sum.updated += r.notes.updated; sum.skipped += r.notes.skipped;
            sum.quarantined += r.notes.quarantined; sum.errors += r.notes.errors; sum.chunks += r.notes.chunks_written;
          } finally {
            try { pr.cleanup(); } catch { /* best effort */ }
          }
        }

        // Deletions: ONLY the listed paths, ONLY imported (import:) notes of this workspace's own schema.
        let removed = 0;
        let notFound = 0;
        for (const p of goneList) {
          const stored = `${IMPORT_PROFILE.storedPrefix}${SCOPE_PROJECT[uploadScope(p)]}/${p}`;
          if (route.kind === 'sealed') {
            const sr = route;
            try {
              const hit = await sealedTx(db, sr, async () => {
                const ids = (await db.query<{ id: number }>(
                  `SELECT id::int AS id FROM zeusi.notes WHERE vault_path_hmac = $1::bytea AND status = 'active'
                     AND source_kind = 'manual'::zeusi.source_kind FOR UPDATE`, [sr.key.indexHmac('vault_path', stored)])).rows;
                for (const h of ids) {
                  const id = Number(h.id);
                  await db.query(`UPDATE zeusi.notes SET status = 'deleted', deleted_seen_at = now(), body_ct = $2::bytea WHERE id = $1`, [id, sr.key.seal('notes', 'body', id, '')]);
                  const rm = (await db.query<{ id: number }>(`DELETE FROM zeusi.chunks WHERE note_id = $1 RETURNING id::int AS id`, [id])).rows.map((r) => Number(r.id));
                  await sr.index.onNoteRemoved(db, id, rm);
                }
                return ids.length;
              });
              if (hit > 0) removed++;
              else notFound++;
            } catch (e) {
              if (e instanceof SealRefused) throw e;
              sum.errors++;
            }
            continue;
          }
          try {
            await db.exec('BEGIN');
            const hit = (await db.query<{ id: string }>(
              // The importer's deletion (status + chunks), and the stored text blanked so removed notes never hold storage
              // (a later upsert of the same path rewrites it in full).
              `UPDATE zeusi.notes SET status = 'deleted', deleted_seen_at = now(), body = ''
                WHERE vault_path = $1 AND status = 'active' AND source_kind = 'manual'::zeusi.source_kind RETURNING id`, [stored])).rows;
            for (const h of hit) await db.query(`DELETE FROM zeusi.chunks WHERE note_id = $1`, [h.id]);
            await db.exec('COMMIT');
            if (hit.length > 0) removed++;
            else notFound++;
          } catch {
            await db.exec('ROLLBACK').catch(() => {});
            sum.errors++;
          }
        }
        const counts = {
          inserted: sum.inserted, updated: sum.updated, unchanged: sum.skipped, quarantined: sum.quarantined,
          withheld_entries: withheldEntries, not_admitted: notes.length - admitted, dropped_by_filter: droppedFiles,
          deleted: removed, deleted_not_found: notFound, chunks: sum.chunks, errors: sum.errors,
        };
        this.audit(c, 'vault_upsert', sum.errors > 0 ? 'partial' : 'ok', {
          ...base, notes: sum.inserted + sum.updated, unchanged: sum.skipped, quarantined: sum.quarantined,
          withheld: withheldEntries, dropped: droppedFiles, deleted: removed, chunks: sum.chunks, errors: sum.errors,
        });
        return { status: sum.errors > 0 ? 'ok_partial' as const : 'ok' as const, saved: true as const, counts };
      } finally {
        if (locked) await unlockImporter(db, profile.importer).catch(() => {});
        if (route.kind === 'sealed') route.key.dispose();
        await db.close().catch(() => {});
      }
    } finally {
      cleanupAll();
    }
  }

  /** Remove every pending preview and upload and their files, and stop the expiry sweep (shutdown, tests). */
  close(): void {
    clearInterval(this.timer);
    for (const id of [...this.previews.keys()]) this.drop(id);
    for (const id of [...this.uploads.keys()]) this.dropUpload(id);
    this.endedGrants.clear();
  }
}

/** Tenant id shape check for callers outside this module (re-export, one place). */
export const isWorkspaceId = (t: unknown): t is string => typeof t === 'string' && TENANT_ID_RE.test(t);
