// Workspace-key audit (C4, docs/plans/2026-11-18-c4-enroll.md KTD4; parent plan §4.4 "audited by count
// only", §7 item 8). One JSON line per enroll / unlock outcome on the consent page, built ONLY from these
// fields, in this order:
//
//   ts, request_id, tenant_id, action, outcome, count, reason, attach, transport
//
//   action    enroll, unlock_passkey, unlock_recovery
//   outcome   ok, failed, already, rate_limited, unavailable
//   count     recovery attempts of this workspace in the current hour (unlock_recovery only), else null
//   reason    why the browser's passkey step failed on the unlock page, as the page's script classified it
//             (docs/plans/2026-12-04-unlock-failure-diagnostics.md): one of UNLOCK_FAIL_REASONS. Set on the
//             unlock_passkey `failed` line of a page report (POST /oauth/unlock-report) and on the unlock_recovery
//             line of a recovery submit made after such a failure. A failure the SERVER found at the consent POST
//             (an assertion it refused) carries the gate that refused it instead, one of UNLOCK_REFUSALS (a different
//             closed set from UNLOCK_FAIL_REASONS; with no attach or transport). null everywhere else.
//   attach    with a reason only: how the passkey was reached (UNLOCK_ATTACH), else null
//   transport with a reason only: one transport hint (UNLOCK_TRANSPORTS), else null
//
// Never a DEK, PRF output, credential id, challenge, signature, recovery code (or any part or hash of it), token,
// IP, browser error text or other free text: every field is shape-checked against a closed set or a fixed
// pattern. Lines go to stderr and, on the hosted server, are appended to a 0600 file on the volume. Writing the
// audit never changes a sign-in.

import { appendFileSync, chmodSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { TENANT_ID_RE } from './tenant-ddl.ts';
import { WEBAUTHN_REFUSALS } from './webauthn.ts';

export const ENROLL_AUDIT_FIELDS = ['ts', 'request_id', 'tenant_id', 'action', 'outcome', 'count', 'reason', 'attach', 'transport'] as const;
export const ENROLL_AUDIT_ACTIONS = ['enroll', 'unlock_passkey', 'unlock_recovery'] as const;
export const ENROLL_AUDIT_OUTCOMES = ['ok', 'failed', 'already', 'rate_limited', 'unavailable'] as const;
export type EnrollAuditAction = (typeof ENROLL_AUDIT_ACTIONS)[number];
export type EnrollAuditOutcome = (typeof ENROLL_AUDIT_OUTCOMES)[number];

/**
 * Why a passkey step failed in the browser (the unlock page's script, src/mcp-oauth-views.ts CONSENT_SCRIPT): the
 * DOMException name of a rejected navigator.credentials.get() as a fixed category (other_error for any other
 * error), `prf_missing` when get() resolved without a PRF result, `no_webauthn` when the browser has no WebAuthn.
 */
export const UNLOCK_FAIL_REASONS = [
  'not_allowed', 'security', 'invalid_state', 'not_supported', 'abort', 'constraint', 'other_error', 'prf_missing', 'no_webauthn',
] as const;
/**
 * The gate that refused a passkey unlock at the consent POST (src/mcp-oauth.ts unlockWithPasskeyAtConsent), in the order
 * the server checks them: the form lacked the PRF / credential / assertion fields (`fields_missing`), the challenge expired
 * (`late`), no wrap holds this credential (`no_wrap`), the wrap predates WebAuthn verification (`legacy`), the assertion
 * failed verification (`verify_<WEBAUTHN_REFUSALS>`, incl. `verify_counter`), the counter compare-and-swap lost
 * (`counter_cas`), the PRF output did not open the wrap (`unwrap`), or the form offered no passkey at all on a page that
 * requires one (`not_submitted`). Names only: never a value, id, key or signature.
 */
export const UNLOCK_REFUSALS = [
  'fields_missing', 'late', 'no_wrap', 'legacy', 'counter_cas', 'unwrap', 'not_submitted',
  ...WEBAUTHN_REFUSALS.map((r) => `verify_${r}` as const),
] as const;
export type UnlockRefusal = (typeof UNLOCK_REFUSALS)[number];

/** credential.authenticatorAttachment of a get() that resolved; `unknown` otherwise. */
export const UNLOCK_ATTACH = ['platform', 'cross-platform', 'unknown'] as const;
/** The first known value of response.getTransports() where the browser offers it; `unknown` otherwise. */
export const UNLOCK_TRANSPORTS = ['internal', 'hybrid', 'usb', 'nfc', 'ble', 'unknown'] as const;
export type UnlockFailReason = (typeof UNLOCK_FAIL_REASONS)[number];
export type UnlockAttach = (typeof UNLOCK_ATTACH)[number];
export type UnlockTransport = (typeof UNLOCK_TRANSPORTS)[number];
export interface UnlockDiagnosis { reason: UnlockFailReason; attach: UnlockAttach; transport: UnlockTransport }

/** `v` when it is exactly one of `set`, else null. */
function known<T extends string>(set: readonly T[], v: unknown): T | null {
  return typeof v === 'string' && (set as readonly string[]).includes(v) ? (v as T) : null;
}

/**
 * The one reading of a passkey failure the browser sent (the `reason`, `attach` and `transport` fields of
 * POST /oauth/unlock-report and of the recovery-code form): null when no reason was sent (absent or empty);
 * otherwise each value from its closed set, an unknown reason as `other_error` and an unknown hint as `unknown`.
 * The sent string itself is never kept.
 */
export function unlockDiagnosis(form: ReadonlyMap<string, string>): UnlockDiagnosis | null {
  const reason = form.get('reason');
  if (reason === undefined || reason === '') return null;
  return {
    reason: known(UNLOCK_FAIL_REASONS, reason) ?? 'other_error',
    attach: known(UNLOCK_ATTACH, form.get('attach')) ?? 'unknown',
    transport: known(UNLOCK_TRANSPORTS, form.get('transport')) ?? 'unknown',
  };
}

export interface EnrollAuditEvent {
  ts?: string | undefined;
  requestId: string | null;
  tenantId: string;
  action: EnrollAuditAction;
  outcome: EnrollAuditOutcome;
  count?: number | null | undefined;
  /** A browser-side passkey failure (reason + hints); kept only on unlock_passkey `failed` and unlock_recovery lines. */
  diag?: UnlockDiagnosis | null | undefined;
  /** The gate that refused a passkey unlock at the consent POST; kept only on unlock_passkey `failed` lines without a diag. */
  refusal?: UnlockRefusal | null | undefined;
}

export type EnrollAuditSink = (e: EnrollAuditEvent) => void;

const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z$/;
const UUIDISH = /^[0-9a-f-]{1,64}$/i;

export function buildEnrollAuditLine(e: EnrollAuditEvent): string {
  const action = (ENROLL_AUDIT_ACTIONS as readonly string[]).includes(e.action) ? e.action : 'enroll';
  const outcome = (ENROLL_AUDIT_OUTCOMES as readonly string[]).includes(e.outcome) ? e.outcome : 'failed';
  // A reason belongs only to a failed passkey unlock (the page's report) or a recovery submit; its hints only to a reason.
  const diag = action === 'unlock_recovery' || (action === 'unlock_passkey' && outcome === 'failed') ? e.diag : null;
  const browserReason = diag ? known(UNLOCK_FAIL_REASONS, diag.reason) : null;
  const gate = action === 'unlock_passkey' && outcome === 'failed' && browserReason === null ? known(UNLOCK_REFUSALS, e.refusal) : null;
  const reason = browserReason ?? gate;
  const out: Record<(typeof ENROLL_AUDIT_FIELDS)[number], unknown> = {
    ts: typeof e.ts === 'string' && ISO.test(e.ts) ? e.ts : new Date().toISOString(),
    request_id: typeof e.requestId === 'string' && UUIDISH.test(e.requestId) ? e.requestId : null,
    tenant_id: typeof e.tenantId === 'string' && TENANT_ID_RE.test(e.tenantId) ? e.tenantId : 'unknown',
    action,
    outcome,
    count: typeof e.count === 'number' && Number.isSafeInteger(e.count) && e.count >= 0 && e.count <= 1000 ? e.count : null,
    reason,
    attach: browserReason !== null ? known(UNLOCK_ATTACH, diag!.attach) : null,
    transport: browserReason !== null ? known(UNLOCK_TRANSPORTS, diag!.transport) : null,
  };
  return JSON.stringify(out, [...ENROLL_AUDIT_FIELDS]);
}

export function enrollAuditSink(o: { log?: ((line: string) => void) | undefined; file?: string | undefined } = {}): EnrollAuditSink {
  const log = o.log ?? ((line: string) => { process.stderr.write(`${line}\n`); });
  return (e) => {
    let line: string;
    try {
      line = buildEnrollAuditLine(e);
    } catch {
      return;
    }
    try { log(line); } catch { /* never changes a sign-in */ }
    if (!o.file) return;
    try {
      const dir = dirname(o.file);
      mkdirSync(dir, { recursive: true, mode: 0o700 });
      chmodSync(dir, 0o700);
      appendFileSync(o.file, `${line}\n`, { mode: 0o600 });
    } catch { /* the stderr line stands */ }
  };
}
