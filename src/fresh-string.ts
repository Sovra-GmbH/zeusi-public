// Review r3 P1 of #69 (docs/plans/2026-12-01-bulk-import-preview.md KTD17). V8 keeps a string cut out of a longer one
// (split, slice, trim, a regex match or capture, a replace that matched nothing, a concatenation not yet flattened) as a
// reference into the WHOLE string it came from. So a short title, first line or handle kept from a note keeps the
// note's full text alive for as long as it is kept. Measured on this Mac (Node 26 and 22): 20 first lines of 400 KB
// notes, cut with split, held 7.25 MiB; the same lines through freshString held 0.

/**
 * A fresh, flat copy of `s` that shares no storage with any string it was cut from. Every string that a preview
 * answer, an upload's tombstone or a map held across an await keeps, and that is cut from a note's text or path,
 * goes through this (src/workspace-write.ts previewItems and the upload preview's folders; src/import-run.ts
 * structuredPreview's handles). A JSON round trip: exact for every string, lone surrogates included.
 */
export const freshString = (s: string): string => JSON.parse(JSON.stringify(s)) as string;
