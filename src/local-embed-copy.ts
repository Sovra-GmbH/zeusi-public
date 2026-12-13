// The served copy of meaning search in encrypted personal workspaces (docs/plans/2026-12-04-local-semantic-personal.md
// R4, R5, KTD12). Every string here reaches the assistant as zeusi_search `notice`; it passes the serve-time guard
// like every other notice (src/mcp-server.ts guardString) and the overclaim scan (test/helpers/overclaim.ts
// serverCopy). Plain words only: what happened, never a key, a privacy or an encryption claim, never a value.

/** Meaning search is switched off on this server (ZEUSI_LOCAL_EMBED=off, or not configured). */
export const MEANING_OFF_NOTICE = 'notice: meaning search is switched off on this server, so this is a word (full-text) search.';

/** The local model could not be loaded or stopped answering (the server says why in its own log). */
export const MEANING_UNAVAILABLE_NOTICE = 'notice: meaning search is not available on this server right now, so this is a word (full-text) search.';

/** No passage of the workspace has a meaning index yet (it is built as notes are saved). */
export const MEANING_NONE_INDEXED_NOTICE =
  'notice: no passage of this workspace has a meaning index yet (it is built as notes are saved), so this is a word (full-text) search.';

/** The query is longer than the cap every route shares (src/search.ts QUERY_CAPS.maxQueryChars). */
export const meaningQueryTooLongNotice = (maxChars: number): string =>
  `notice: a query longer than ${maxChars} characters is matched by words only, so this is a word (full-text) search.`;

/** The query's meaning could not be computed this time. */
export const MEANING_QUERY_FAILED_NOTICE = 'notice: the meaning of this query could not be computed, so this is a word (full-text) search.';

/** Some passages have no meaning index yet; numbers only (the same two numbers as `coverage`). */
export const meaningPartialNotice = (indexed: number, passages: number): string =>
  `notice: meaning search covers ${indexed} of ${passages} passages so far (the rest get a meaning index as notes are saved); word search covers all of them.`;
