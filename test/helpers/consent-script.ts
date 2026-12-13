// The consent page's script (src/mcp-oauth-views.ts CONSENT_SCRIPT) on a fake page in a VM: #zeusi-keys with the given data
// attributes, the consent form, optionally the recovery-code form, a fake navigator.credentials and fetch. Shared by
// test/unlock-report.test.ts (docs/plans/2026-12-04-unlock-failure-diagnostics.md) and test/unlock-prf-form.test.ts
// (docs/plans/2026-12-04-signin-ux-round-2.md). softGet turns a SoftAuthenticator into the browser side of a passkey
// unlock, so a test can post what the served script built to the real server. Every value here is a TEST value.
import { runInNewContext } from 'node:vm';
import { CONSENT_SCRIPT, UNLOCK_FAIL_MESSAGES } from '../../src/mcp-oauth-views.ts';
import type { SoftAuthenticator } from './soft-webauthn.ts';

export const TXN = 'T'.repeat(43);
export const CSRF = 'C'.repeat(43);
export const PLANTED = 'planted-browser-error-text';
export const ab = (b: Buffer) => b.buffer.slice(b.byteOffset, b.byteOffset + b.length);
export const b64u = (b: Buffer) => b.toString('base64url');
export const CRED_A = Buffer.from('cred-a');
export const SALT_A = Buffer.alloc(32, 7);
/** An unlock page (required) with ONE stored passkey, `cred-a`. */
export const UNLOCK_ATTRS = { 'data-mode': 'unlock', 'data-rp': 'mcp.zeusi.dev', 'data-challenge': b64u(Buffer.alloc(32, 2)), 'data-creds': `${b64u(CRED_A)}.${b64u(SALT_A)}`, 'data-required': 'yes' };
export const RAW_ID = Buffer.from('test-raw-credential-id');
export const CDJ = Buffer.from('{"type":"webauthn.get","challenge":"test"}');
export const ADATA = Buffer.alloc(37, 5);
export const SIG = Buffer.from('test-signature-bytes');

export interface Report { url: unknown; init: { method?: unknown; keepalive?: unknown; credentials?: unknown; body?: unknown } }
export interface Run {
  status: { textContent: string; hidden: boolean };
  go: { disabled: boolean };
  submitted: unknown;
  consent: Record<string, { value: string }>;
  recover: Record<string, { value: string }> | null;
  reports: Report[];
  /** The options of every navigator.credentials.get() call, in order. */
  calls: unknown[];
  /** The status line as it was right after each get() call began (what the page says while the prompt is open). */
  statusAtCall: string[];
  clicked: boolean;
  click: () => Promise<void>;
}

export async function settle(): Promise<void> {
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
}

/** CONSENT_SCRIPT on a fake page: #zeusi-keys with `attrs`, the consent form, optionally the recovery form; fake WebAuthn and fetch. */
export async function runScript(o: {
  attrs: Record<string, string>; get?: (opts: unknown) => Promise<unknown>; webauthn?: boolean; recoverForm?: boolean;
  fetch?: 'ok' | 'missing' | 'throws' | 'rejects'; txn?: string; csrf?: string; script?: string;
}): Promise<Run> {
  const consent: Record<string, { value: string }> = Object.fromEntries(['txn', 'csrf', 'enc', 'cred', 'prf', 'att', 'cdj', 'acdj', 'ad', 'sig'].map((k) => [k, { value: '' }]));
  consent.txn!.value = o.txn ?? TXN;
  consent.csrf!.value = o.csrf ?? CSRF;
  const recover = o.recoverForm === false ? null : Object.fromEntries(['txn', 'csrf', 'enc', 'reason', 'attach', 'transport', 'recovery'].map((k) => [k, { value: '' }])) as Record<string, { value: string }>;
  const handler: { click: (() => void) | null } = { click: null };
  const go = { disabled: false, addEventListener: (_: string, f: () => void) => { handler.click = f; } };
  const status = { textContent: '', hidden: true };
  const approve = { id: 'zeusi-approve' };
  const out: Run = {
    status, go, submitted: null, consent, recover, reports: [], calls: [], statusAtCall: [], clicked: false,
    click: async () => { handler.click!(); await settle(); },
  };
  const els: Record<string, unknown> = {
    'zeusi-keys': { getAttribute: (n: string) => o.attrs[n] ?? null },
    'zeusi-consent': { elements: { namedItem: (n: string) => consent[n] }, requestSubmit: (b: unknown) => { out.submitted = b; } },
    ...(recover ? { 'zeusi-recover': { elements: { namedItem: (n: string) => recover[n] } } } : {}),
    'zeusi-keys-go': go, 'zeusi-approve': approve, 'zeusi-keys-status': status,
  };
  const fetchMode = o.fetch ?? 'ok';
  const fakeFetch = (url: unknown, init: Report['init']) => {
    out.reports.push({ url, init });
    if (fetchMode === 'throws') throw new TypeError('offline');
    return fetchMode === 'rejects' ? Promise.reject(new TypeError('offline')) : Promise.resolve({ status: 204 });
  };
  const webauthn = o.webauthn !== false;
  const get = o.get ?? (async () => { throw new Error('get not set'); });
  const recorded = (opts: unknown) => {
    out.calls.push(opts);
    out.statusAtCall.push(status.hidden ? '' : status.textContent);
    return get(opts);
  };
  runInNewContext(o.script ?? CONSENT_SCRIPT, {
    document: { getElementById: (id: string) => els[id] ?? null },
    navigator: { credentials: webauthn ? { get: recorded } : undefined },
    window: webauthn ? { PublicKeyCredential: function PKC() {} } : {},
    atob: globalThis.atob, btoa: globalThis.btoa, Uint8Array, String, JSON, URLSearchParams,
    ...(fetchMode === 'missing' ? {} : { fetch: fakeFetch }),
  });
  await settle();
  out.clicked = handler.click !== null;
  return out;
}

/** The fields of one report, as the server reads them. */
export function fieldsOf(r: Report): Record<string, string> {
  return Object.fromEntries(new URLSearchParams(String(r.init.body)));
}

/** A get() that resolves like a browser (assertion response), with or without a PRF result. */
export function resolved(o: { prf: boolean; attachment?: unknown; transports?: unknown; rawId?: Buffer }): () => Promise<unknown> {
  return async () => ({
    rawId: ab(o.rawId ?? RAW_ID),
    ...(o.attachment === undefined ? {} : { authenticatorAttachment: o.attachment }),
    response: {
      clientDataJSON: ab(CDJ), authenticatorData: ab(ADATA), signature: ab(SIG), userHandle: ab(Buffer.from('user-handle')),
      ...(o.transports === undefined ? {} : { getTransports: () => o.transports }),
    },
    getClientExtensionResults: () => (o.prf ? { prf: { results: { first: ab(Buffer.alloc(32, 0x44)) } } } : { prf: {} }),
  });
}
export const rejected = (e: unknown) => async () => { throw e; };
/** A category's whole message on a required page with the recovery-code form (no switch pending). */
export const full = (r: keyof typeof UNLOCK_FAIL_MESSAGES) => UNLOCK_FAIL_MESSAGES[r][0] + UNLOCK_FAIL_MESSAGES[r][1];

/** The PRF request form of one get() call's options: 'eval', 'evalByCredential', or 'none' (no prf input). */
export function prfForm(opts: unknown): 'eval' | 'evalByCredential' | 'none' {
  const prf = (opts as { publicKey?: { extensions?: { prf?: Record<string, unknown> } } }).publicKey?.extensions?.prf ?? {};
  const keys = Object.keys(prf);
  if (keys.length === 1 && keys[0] === 'eval') return 'eval';
  if (keys.length === 1 && keys[0] === 'evalByCredential') return 'evalByCredential';
  return 'none';
}

/** allowCredentials of one get() call, as base64url ids. */
export function allowedIds(opts: unknown): string[] {
  const list = (opts as { publicKey: { allowCredentials: Array<{ type: string; id: Uint8Array }> } }).publicKey.allowCredentials;
  // Array.from: the script's array belongs to the VM's realm; deepStrictEqual compares prototypes.
  return Array.from(list, (c) => {
    if (c.type !== 'public-key') throw new Error('not a public-key descriptor');
    return Buffer.from(c.id).toString('base64url');
  });
}

/**
 * The browser and a passkey app answering navigator.credentials.get() with `auth`: the request must name auth's credential
 * (else NotAllowedError, as a browser with no matching passkey); the PRF is evaluated with the salt the request gives that
 * credential (prf.eval, or its own evalByCredential entry), and the assertion is signed over the request's challenge for
 * `origin`. `answers(form)` says whether this passkey app returns a PRF result for that request form (default: both); a
 * form it does not answer resolves without one, like a passkey app that has no PRF there.
 */
export function softGet(auth: SoftAuthenticator, origin: string, answers: (form: 'eval' | 'evalByCredential') => boolean = () => true): {
  get: (opts: unknown) => Promise<unknown>; forms: string[];
} {
  const forms: string[] = [];
  const get = async (opts: unknown): Promise<unknown> => {
    const pk = (opts as { publicKey: { rpId: string; challenge: Uint8Array; userVerification: string; allowCredentials: Array<{ id: Uint8Array }>; extensions: { prf: { eval?: { first: Uint8Array }; evalByCredential?: Record<string, { first: Uint8Array }> } } } }).publicKey;
    const form = prfForm(opts);
    forms.push(form);
    const mine = auth.credentialId.toString('base64url');
    if (!allowedIds(opts).includes(mine) || pk.userVerification !== 'required') throw new DOMException('no matching passkey', 'NotAllowedError');
    const input = form === 'eval' ? pk.extensions.prf.eval : form === 'evalByCredential' ? pk.extensions.prf.evalByCredential?.[mine] : undefined;
    const g = auth.get({ rpId: pk.rpId, origin, challenge: Buffer.from(pk.challenge).toString('base64url') });
    const prf = input && form !== 'none' && answers(form) ? auth.prf(Buffer.from(input.first)) : null;
    return {
      rawId: ab(auth.credentialId), authenticatorAttachment: 'platform',
      response: { clientDataJSON: ab(g.acdj), authenticatorData: ab(g.ad), signature: ab(g.sig), userHandle: ab(Buffer.from('user-handle')) },
      getClientExtensionResults: () => (prf ? { prf: { results: { first: ab(prf) } } } : { prf: {} }),
    };
  };
  return { get, forms };
}
