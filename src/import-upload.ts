// Input rules of the hosted workspace upload (`zeusi_import_upload`; docs/plans/2026-12-01-bulk-import-preview.md
// KTD1, KTD2, KTD5). Pure functions, no I/O, no wall: the wall, the private hard-term rules and every other
// path and content filter stay with the import pipeline (src/import-run.ts, src/importers/onboard.ts), which
// runs on every uploaded note exactly as on a pasted one.
//
//   bundle    JSONL: every non-blank line is one JSON object with the string keys `path` and `text` and an
//             optional `mtime` (ISO 8601 date or date-time with offset). Nothing else is accepted.
//   path      the note's relative path below the user's vault or export root, NFC-normalized; KTD2 says
//             which paths are accepted. It decides where the note is stored (import:<project>/<path>).
//   scope     from the vault's own folder rules, never from the client (uploadScope).
//
// Refusals are safe text: a bundle name and a line number, never a path, a title or text.

import { partHoldsHash, clientComponent } from './importers/onboard.ts';
import { scopeFor } from './importers/vault.ts';
import type { ImportScope } from './import-run.ts';

/** KTD2 limits (review r1 P1-2 of #69: 16 parts, first 32; every part adds path work and folder entries). */
export const UPLOAD_PATH_LIMITS = { segments: 16, segmentBytes: 255, pathBytes: 1024 } as const;
/** `mtime` bounds: not before this day, and at most this far ahead of the server clock. */
export const UPLOAD_MTIME_MIN = Date.parse('1990-01-01T00:00:00Z');
export const UPLOAD_MTIME_AHEAD_MS = 24 * 3600 * 1000;

/** One uploaded note, as validated. `path` is NFC-normalized. */
export interface UploadNote {
  path: string;
  text: string;
  mtime: Date | null;
  /** Where the note came from (`bundle_2 line 7`), for a refusal that must not name the path. */
  where: string;
}

/** A refused upload call: safe, actionable text (a bundle name and a line number at most). */
export class UploadRefused extends Error {
  override name = 'UploadRefused';
}

const utf8Bytes = (s: string) => Buffer.byteLength(s, 'utf8');
/** A lone UTF-16 surrogate (no Unicode scalar value): such a string has no exact UTF-8 form. Code-unit regex, no `u` flag. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
/** True when the string is well-formed UTF-16 (String.prototype.isWellFormed, which this TS lib target lacks). */
export const wellFormed = (s: string): boolean => !LONE_SURROGATE.test(s);
/** Control (Cc) and format (Cf: zero-width, bidi, soft hyphen) characters, a backslash, `#` and `:`. */
const BAD_PATH_CHAR = /[\p{Cc}\p{Cf}\\#:]/u;
/** The stager's own staged-note names (src/importers/onboard.ts createStager): `YYYY-MM-DD-<kind>-<8 hex>.md`. */
const STAGED_NAME = /^\d{4}-\d{2}-\d{2}-(?:chat|memory|decision)-[0-9a-f]{8}\.md$/i;

/** NFC form of an uploaded path (the one form every rule, key and stored path uses). */
export function normalizeUploadPath(path: string): string {
  return path.normalize('NFC');
}

/**
 * KTD2: why this (NFC) path is not accepted, or null. Shape only: relative, `/` between folders, 1-16 parts,
 * each part 1-255 UTF-8 bytes, not starting with `.`, without a control or format character, `\`, `#` or `:`;
 * at most 1,024 bytes; no part whose percent-decoding holds `#` (`%23`; review r2 P2-1 of #69: the wall cuts a uri's
 * path there, as at `#`); a `.md` file (any case); never a top-level name in the stager's own pattern.
 */
export function uploadPathProblem(path: string): string | null {
  if (!wellFormed(path)) return 'the path is not valid text';
  if (BAD_PATH_CHAR.test(path)) return 'the path holds a character Zeusi does not accept (a control or invisible character, a backslash, # or :)';
  if (path.startsWith('/')) return 'the path must be relative (no leading /)';
  const parts = path.split('/');
  if (parts.length > UPLOAD_PATH_LIMITS.segments) return `the path has more than ${UPLOAD_PATH_LIMITS.segments} parts`;
  if (parts.some((p) => p === '')) return 'a folder or file name in the path is empty';
  if (parts.some((p) => p.startsWith('.'))) return 'a folder or file name in the path starts with a dot';
  if (parts.some((p) => utf8Bytes(p) > UPLOAD_PATH_LIMITS.segmentBytes)) return `a folder or file name is longer than ${UPLOAD_PATH_LIMITS.segmentBytes} bytes`;
  if (utf8Bytes(path) > UPLOAD_PATH_LIMITS.pathBytes) return `the path is longer than ${UPLOAD_PATH_LIMITS.pathBytes} bytes`;
  if (parts.some((p) => partHoldsHash(p))) return 'the path holds an encoded # (%23), which Zeusi does not accept';
  if (!/\.md$/i.test(parts[parts.length - 1]!)) return 'the file must end in .md';
  if (parts.length === 1 && STAGED_NAME.test(path)) return 'a top-level file may not be named like Zeusi\'s own staged notes (YYYY-MM-DD-<kind>-<8 hex>.md); put it in a folder';
  return null;
}

/** The key two paths collide on (NFC, lower case): the same note on a case-insensitive disk. */
export function uploadPathKey(path: string): string {
  return normalizeUploadPath(path).toLowerCase();
}

/** The folder prefixes of a path as (key, exact spelling): `A/b/c.md` gives [`a`, `A`], [`a/b`, `A/b`]. */
export function folderPrefixes(path: string): Array<[string, string]> {
  const parts = path.split('/').slice(0, -1);
  return parts.map((_, i) => {
    const exact = parts.slice(0, i + 1).join('/');
    return [exact.toLowerCase(), exact];
  });
}

/**
 * KTD5: the scope of an uploaded note, from the vault's folder rules only. A CLIENT folder component (the rule
 * componentRefused applies under any other scope) gives client; the vault's Northbank folders (scopeFor) give
 * product; anything else is work ("this workspace", OD2).
 */
export function uploadScope(path: string): ImportScope {
  if (clientComponent(path)) return 'client';
  return scopeFor(path, []) === 'product' ? 'product' : 'work';
}

const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;
const ISO_DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:\d{2})$/;

/** A real calendar day `YYYY-MM-DD` (2026-02-30 is not). */
function realDay(d: string): boolean {
  const t = Date.parse(`${d}T00:00:00Z`);
  return !Number.isNaN(t) && new Date(t).toISOString().slice(0, 10) === d;
}

/** KTD1 `mtime`: an ISO 8601 day or date-time with an offset, from 1990-01-01 to one day ahead of `now`; else null. */
export function parseUploadMtime(v: unknown, now: number): Date | null {
  if (typeof v !== 'string' || !(ISO_DATE.test(v) || ISO_DATE_TIME.test(v)) || !realDay(v.slice(0, 10))) return null;
  const t = Date.parse(ISO_DATE.test(v) ? `${v}T00:00:00Z` : v);
  return !Number.isNaN(t) && t >= UPLOAD_MTIME_MIN && t <= now + UPLOAD_MTIME_AHEAD_MS ? new Date(t) : null;
}

const KEYS = new Set(['path', 'text', 'mtime']);

/**
 * Parse the bundles of one call (in order). Every non-blank line must be a valid note; the first bad line refuses
 * the whole call, naming the bundle and the 1-based line only.
 */
export function parseBundles(bundles: ReadonlyArray<{ name: string; text: string }>, now: number): UploadNote[] {
  const out: UploadNote[] = [];
  for (const b of bundles) {
    const lines = b.text.split(/\r\n|\n|\r/);
    lines.forEach((line, i) => {
      if (line.trim() === '') return;
      const where = `${b.name} line ${i + 1}`;
      const refuse = (why: string): never => {
        throw new UploadRefused(`${where}: ${why}. Nothing from this call was kept; fix that line and send the call again.`);
      };
      let v: unknown;
      try {
        v = JSON.parse(line);
      } catch {
        return refuse('not valid JSON (one {"path": ..., "text": ...} object per line)');
      }
      if (typeof v !== 'object' || v === null || Array.isArray(v)) return refuse('not a JSON object with path and text');
      const o = v as Record<string, unknown>;
      if (Object.keys(o).some((k) => !KEYS.has(k))) return refuse('only the keys path, text and mtime are accepted');
      if (typeof o['path'] !== 'string' || typeof o['text'] !== 'string') return refuse('path and text must both be strings');
      const text = o['text'];
      if (text === '') return refuse('text is empty');
      if (!wellFormed(text)) return refuse('text is not valid text (a lone surrogate)');
      const path = normalizeUploadPath(o['path']);
      const problem = uploadPathProblem(path);
      if (problem) return refuse(problem);
      let mtime: Date | null = null;
      if (o['mtime'] !== undefined) {
        mtime = parseUploadMtime(o['mtime'], now);
        if (!mtime) return refuse('mtime must be an ISO 8601 day or date-time with an offset, from 1990-01-01 to tomorrow');
      }
      out.push({ path, text, mtime, where });
    });
  }
  return out;
}
