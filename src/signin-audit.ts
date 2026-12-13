// Sign-in audit for the hosted OAuth flow (docs/plans/2026-11-18-open-signup-workspaces-plan.md
// KTD11, R15; docs/plans/2026-11-23-oauth-token-audit.md). One JSON line per sign-in STEP: the GitHub callback,
// a Sovra member's workspace pick on the consent page (docs/plans/2026-11-22-oauth-workspace-chooser.md KTD10),
// a refused sign-in page (callback or consent), and every /token request that is not a refresh. Built ONLY
// from these fields, in this order:
//
//   ts, request_id, github_id, login, tenant_id, action, outcome
//
//   action    signin (a Sovra member picked the Sovra workspace), signup (a new personal workspace
//             was asked for), reuse (a returning personal workspace), denied, error,
//             callback / consent (that page refused the POST or reload as expired or not valid: txn_invalid;
//             a callback with no sign-in cookie at all: no_cookie; a duplicate callback load that got the
//             first load's page back: replayed),
//             token (a /token request other than a refresh: ok, or the ONE check that refused it, so a
//             failed client exchange is told apart from a stale click),
//             web (a sign-in to the web dashboard, docs/plans/2026-12-03-memory-dashboard.md KTD1: ok, no_workspace
//             (signed in, no workspace yet), disabled, unavailable, cancelled, failed)
//   outcome   ok, created, rate_limited, cap_reached, disabled, unavailable, failed, cancelled,
//             txn_invalid, no_cookie, replayed, invalid_request, unsupported_grant_type, invalid_client, invalid_target,
//             unknown_code (unknown or expired), replay, client_mismatch, redirect_mismatch, pkce_failed,
//             client_inactive, no_workspace (token `failed`: a store read or write threw; the response is the same 503/500)
//
// Never an email, a GitHub token, an OAuth code / token / state / verifier, a client id or secret, a
// redirect URI, an IP address or free text: every field is shape-checked and anything off-shape becomes
// "unknown" (or null). Lines go to stderr (Fly logs) and, on the hosted server, are appended to a 0600 file
// on the volume so they outlive log retention; a refused step that names no account (login null on a
// callback, consent or token line) goes to stderr only, so unauthenticated requests never grow the volume.
// Writing the audit never changes a sign-in result.

import { appendFileSync, chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { TENANT_REF_RE } from './tenant-ddl.ts';

export const AUDIT_FIELDS = ['ts', 'request_id', 'github_id', 'login', 'tenant_id', 'action', 'outcome'] as const;
export const AUDIT_ACTIONS = ['signin', 'signup', 'reuse', 'denied', 'error', 'callback', 'consent', 'token', 'web'] as const;
/** Actions whose line goes to stderr only when it names no account (an unauthenticated refusal). */
export const STDERR_ONLY_ANONYMOUS: readonly AuditAction[] = ['callback', 'consent', 'token', 'web'];
export const AUDIT_OUTCOMES = [
  'ok', 'created', 'rate_limited', 'cap_reached', 'disabled', 'unavailable', 'failed', 'cancelled',
  'txn_invalid', 'no_cookie', 'replayed', 'invalid_request', 'unsupported_grant_type', 'invalid_client', 'invalid_target', 'unknown_code', 'replay', 'client_mismatch', 'redirect_mismatch',
  'pkce_failed', 'client_inactive', 'no_workspace',
] as const;
/** The /token outcomes (action `token`): one per check, in the order /token runs them, plus `failed`. */
export const TOKEN_AUDIT_OUTCOMES = [
  'ok', 'invalid_request', 'unsupported_grant_type', 'invalid_client', 'invalid_target', 'unknown_code', 'replay', 'client_mismatch', 'redirect_mismatch', 'pkce_failed',
  'client_inactive', 'failed',
] as const satisfies readonly AuditOutcome[];
export type TokenAuditOutcome = (typeof TOKEN_AUDIT_OUTCOMES)[number];
export type AuditAction = (typeof AUDIT_ACTIONS)[number];
export type AuditOutcome = (typeof AUDIT_OUTCOMES)[number];

export interface SigninAuditEvent {
  ts?: string | undefined;
  requestId: string | null;
  githubId: number | null;
  login: string | null;
  tenantId: string | null;
  action: AuditAction;
  outcome: AuditOutcome;
}

export type AuditSink = (e: SigninAuditEvent) => void;

const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;
const UUIDISH = /^[0-9a-f-]{1,64}$/i;
const LOGIN_RE = /^[A-Za-z0-9-]{1,39}$/;

export function buildAuditLine(e: SigninAuditEvent): string {
  const shaped = (v: unknown, re: RegExp): string | null => (v === null || v === undefined ? null : typeof v === 'string' && re.test(v) ? v : 'unknown');
  const out: Record<(typeof AUDIT_FIELDS)[number], unknown> = {
    ts: typeof e.ts === 'string' && ISO.test(e.ts) ? e.ts : new Date().toISOString(),
    request_id: shaped(e.requestId, UUIDISH),
    github_id: typeof e.githubId === 'number' && Number.isSafeInteger(e.githubId) && e.githubId >= 0 ? e.githubId : null,
    login: shaped(e.login, LOGIN_RE),
    tenant_id: shaped(e.tenantId, TENANT_REF_RE),
    action: (AUDIT_ACTIONS as readonly string[]).includes(e.action) ? e.action : 'error',
    outcome: (AUDIT_OUTCOMES as readonly string[]).includes(e.outcome) ? e.outcome : 'failed',
  };
  return JSON.stringify(out, [...AUDIT_FIELDS]);
}

/**
 * A sink writing each line to `log` (default stderr) and, when `file` is set, appending it to that
 * file (mode 0600, directory 0700). Never throws.
 */
export function auditSink(o: { log?: ((line: string) => void) | undefined; file?: string | undefined } = {}): AuditSink {
  const log = o.log ?? ((line: string) => { process.stderr.write(`${line}\n`); });
  return (e) => {
    let line: string;
    try {
      line = buildAuditLine(e);
    } catch {
      return;
    }
    try { log(line); } catch { /* never changes a sign-in */ }
    if (!o.file) return;
    if (e.login === null && STDERR_ONLY_ANONYMOUS.includes(e.action)) return;
    try {
      const dir = dirname(o.file);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      chmodSync(dir, 0o700);
      appendFileSync(o.file, `${line}\n`, { mode: 0o600 });
    } catch { /* the stderr line stands */ }
  };
}
