// HTML for the hosted MCP OAuth flow: consent, access denied, sign-up limited / unavailable, error.
// Self-contained (inline CSS only, no third-party asset, no external request). Every dynamic value is
// HTML-escaped. Nothing here ever carries a token, an OAuth code, a secret, the Sovra member list or a
// workspace id.
//
// Workspace chooser (docs/plans/2026-11-22-oauth-workspace-chooser.md KTD9): a Sovra member's consent page asks
// which workspace the app may use, with two required radios on the same form. Their values are the kinds
// `work` and `personal` (src/mcp-oauth-store.ts WORKSPACE_KINDS), never a personal workspace id; the server
// resolves the workspace itself. Nothing is checked the first time; Deny needs no pick (formnovalidate). No
// script, no new style: every page without a chooser keeps its bytes.
//
// Script: none, EXCEPT the one constant inline CONSENT_SCRIPT on a consent page for a personal
// workspace while ZEUSI_WORKSPACE_ENCRYPTION=enroll (C4, docs/plans/2026-11-18-c4-enroll.md KTD8).
// The server pins it by hash in the CSP (CONSENT_SCRIPT_HASH). It calls WebAuthn and fills hidden fields of the
// same-origin consent form. With the flag off the consent page is byte-for-byte what it was before C4. It also
// posts the WebAuthn attestation / assertion the server verifies (docs/plans/2026-11-19-c4-webauthn-verify.md).
// Its one request of its own (docs/plans/2026-12-04-unlock-failure-diagnostics.md): when a passkey step fails
// on the UNLOCK page, it posts the fixed failure category and two fixed hints to the same origin
// (POST /oauth/unlock-report; the page's CSP adds `connect-src 'self'` for it, nothing else) and puts them into
// hidden fields of the recovery-code form. Never an error text, credential id, PRF output, challenge, signature
// or client data. No page ever echoes a PRF output or a submitted recovery code; the recovery code is shown
// once, on recoveryCodePage only. The unlock page asks the PRF with `prf.eval` for a single stored passkey and with
// `prf.evalByCredential` for more, and switches form once, on the next click, after a refusal or a missing PRF result
// (docs/plans/2026-12-04-signin-ux-round-2.md).

import { createHash } from 'node:crypto';
import type { WorkspaceKind } from './mcp-oauth-store.ts';
import { UNLOCK_ATTACH, UNLOCK_TRANSPORTS, type UnlockFailReason } from './enroll-audit.ts';

export function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]!));
}

const STYLE = `
:root{color-scheme:dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#10141d;color:#fef7ed;
font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:30rem;padding:2rem;border:1px solid #2a3142;border-radius:12px;background:#151a25}
h1{font-size:1.4rem;margin:0 0 1rem}
code{background:#0c0f16;padding:.1rem .35rem;border-radius:4px}
.big{display:block;margin:.25rem 0 .1rem;padding:.5rem .75rem;font-size:1.25rem;font-weight:600;overflow-wrap:anywhere}
.label{margin:1rem 0 0;font-size:.85rem;text-transform:uppercase;letter-spacing:.06em;color:#b9b2a6}
.note{margin:0;color:#b9b2a6;font-size:.95rem}
ul{padding-left:1.2rem}
.warn{color:#f5c27a}
.row{display:flex;gap:.75rem;margin-top:1.5rem}
button{font:inherit;padding:.6rem 1.2rem;border-radius:8px;border:1px solid #3a4256;background:#1d2331;color:#fef7ed;cursor:pointer}
button.primary{background:#4f5d42;border-color:#4f5d42}
`;

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>${esc(title)} · zeusi</title><style>${STYLE}</style></head>
<body><main>${body}</main></body></html>
`;
}

/**
 * Who asks. CIMD: the host of the client_id URL (proven: Zeusi fetched the document from it)
 * plus the client_name that host declares. DCR: only a name the app chose for itself.
 */
export type ClientLabel = { kind: 'cimd'; host: string; name: string | null } | { kind: 'dcr'; name: string | null };

/**
 * Only verified identities get the prominent style: a CIMD client_id host (here) and the
 * redirect host (in consentPage, checked against the allowlist). A DCR client's name is
 * whatever it typed at /register (it could say "chatgpt.com"), so it is shown small and muted,
 * never in `.big` or `<strong>`.
 */
function who(c: ClientLabel): string {
  if (c.kind === 'cimd') {
    const name = c.name ? `<p class="note">Calls itself <strong>${esc(c.name)}</strong> (declared by <code>${esc(c.host)}</code>).</p>` : '';
    return `<p class="label">App asking</p>\n<code class="big">${esc(c.host)}</code>${name}`;
  }
  return c.name
    ? `<p class="note">Name it gave itself: &quot;${esc(c.name)}&quot; (not verified). This app registered itself; Zeusi cannot verify who made it.</p>`
    : `<p class="note">The app registered itself without a name (not verified).</p>`;
}

/** What every consent page shows of the sign-in: who asks, where access goes, as whom, and this page's txn + CSRF. */
export interface ConsentPageBase {
  clientLabel: ClientLabel;
  /** Host of the redirect URI the code goes to. */
  redirectHost: string;
  /**
   * true when the code ends up with a program on this computer: a loopback redirect, or
   * https://vscode.dev/redirect / https://insiders.vscode.dev/redirect (they hand the code on
   * to a local VS Code via loopback or vscode://).
   */
  local: boolean;
  /**
   * true when isLoopbackRedirect accepts the redirect URI (http, localhost or 127.0.0.1, an allowlisted path): the browser ends on a page that may not
   * load (the app is not on this device, or only listens for a moment), and the page says what to do then (LOOPBACK_HINT).
   */
  loopback?: boolean | undefined;
  login: string;
  txn: string;
  csrf: string;
}

/** The workspace chooser of a Sovra member's consent page (KTD9). */
export interface ConsentChooserView {
  /** The checked radio (src/mcp-oauth.ts chooserPreselect); null: none is checked (the first time). */
  preselect: WorkspaceKind | null;
  /** What the callback's read-only lookup found of the member's own workspace; only `none` says "new, empty". */
  personal: 'active' | 'none' | 'unknown';
  /** Workspace writes are on for this server: the personal option lists the write line. */
  write: boolean;
}

export type ConsentView =
  | (ConsentPageBase & {
    /** C4, flag `enroll` and a personal workspace only. Absent: the page is exactly the pre-C4 page. */
    keys?: ConsentKeysView | undefined;
    /**
     * Personal workspace (open sign-up) only: whether it was just created. Absent for a Sovra member's chooser page
     * (`chooser`, which offers the personal workspace as one of two options instead).
     */
    personal?: { created: boolean; write?: boolean | undefined } | undefined;
    chooser?: undefined;
  })
  | (ConsentPageBase & {
    /** A Sovra member: the page asks which workspace the app may use; no personal block, no keys. */
    chooser: ConsentChooserView;
    keys?: undefined;
    personal?: undefined;
  });

/** Hosted redirect pages that forward the code to a program on this computer. */
export const LOCAL_HANDOFF_HOSTS: ReadonlySet<string> = new Set(['vscode.dev', 'insiders.vscode.dev']);

/** The personal-workspace block of the consent page (absent for a Sovra member's chooser page). No id is shown. */
function personal(p: ConsentView['personal']): string {
  if (!p) return '';
  return `<p class="label">Workspace</p>
<p><strong>Your personal workspace</strong>${p.created ? ' (new, empty)' : ''}. It is separate from every other Zeusi workspace: nothing in it is shared, and nothing from anyone else's workspace is visible in it.</p>
`;
}

/**
 * The passkey block of a flag-on consent page (C4). Every value is base64url or the GitHub login; none
 * is secret (the PRF salts and credential ids are public by design; the challenge is random).
 */
export type ConsentKeysView =
  | {
    mode: 'enroll'; rpId: string; userId: string; userName: string; challenge: string; salt: string;
    /** The challenge of the get() fallback (docs/plans/2026-11-19-c4-webauthn-verify.md KTD3). */
    challenge2: string;
    /** KTD7: flag `on`, born encrypted, no wrap: no approve without a passkey. */
    required: boolean;
  }
  | {
    mode: 'unlock'; rpId: string; challenge: string; creds: Array<{ id: string; salt: string }>; recovery: boolean;
    /** KTD7 (unlock): the workspace is read on the sealed route: no approve without unlocking. */
    required: boolean;
  };

/**
 * docs/plans/2026-12-04-unlock-failure-diagnostics.md: the DOMException name of a rejected navigator.credentials.get()
 * on the unlock page -> its fixed category (src/enroll-audit.ts UNLOCK_FAIL_REASONS); any other error is
 * `other_error`. The script never reads an error's message.
 */
export const DOM_ERROR_REASONS: Readonly<Record<string, UnlockFailReason>> = {
  NotAllowedError: 'not_allowed', SecurityError: 'security', InvalidStateError: 'invalid_state', NotSupportedError: 'not_supported',
  AbortError: 'abort', ConstraintError: 'constraint',
};

/** The recovery-code clause that ends most unlock-failure messages. */
const OR_RECOVERY = ', or use your recovery code below.';

/**
 * What the unlock page says when its passkey step fails, per category: [the message up to its last clause, the
 * recovery-code clause that ends it]. On a page without the recovery-code form the message ends at the first part
 * (with a period); on a page where unlocking is not required, UNLOCK_APPROVE_WITHOUT follows (as before: only such a
 * page offers approve without unlocking). Plain words, no encryption claim (test/helpers/overclaim.ts), and none
 * blames the user.
 */
export const UNLOCK_FAIL_MESSAGES: Readonly<Record<UnlockFailReason, readonly [string, string]>> = {
  prf_missing: ["Your passkey app (like 1Password) can't unlock Zeusi. Use the passkey saved in Apple Passwords or Google Password Manager", ', or your recovery code below.'],
  not_allowed: ['The passkey prompt was closed, timed out or refused. Try again, choose Other options in the prompt to pick another passkey or your phone', OR_RECOVERY],
  security: ['This browser blocked the passkey on this page; start the sign-in again in another browser', OR_RECOVERY],
  invalid_state: ['The passkey prompt could not start; close any other passkey prompt and try again', OR_RECOVERY],
  not_supported: ['This browser or device cannot use your passkey here; try another passkey or device', OR_RECOVERY],
  abort: ['The passkey prompt stopped before it finished; try again', OR_RECOVERY],
  constraint: ['This passkey cannot check your screen lock or PIN here; try another passkey or device', OR_RECOVERY],
  other_error: ['The passkey step did not complete; try again', OR_RECOVERY],
  no_webauthn: ['This browser cannot use passkeys; start the sign-in again in a browser that can', OR_RECOVERY],
};
export const UNLOCK_APPROVE_WITHOUT = ' You can also approve without unlocking.';
/**
 * The PRF request form of the unlock page (docs/plans/2026-12-04-signin-ux-round-2.md KTD1-KTD3). With exactly one stored
 * passkey the page asks `prf.eval` with that passkey's salt and names only that passkey in allowCredentials; with more it
 * asks `prf.evalByCredential` (each passkey with its own salt). Both forms give the same PRF output for the same passkey
 * and salt, so the server is unchanged. Some passkey apps answer only one of the forms, so after a failure of the first
 * form in one of these categories the NEXT click (never an automatic prompt) asks with the other form, once per page.
 */
export const UNLOCK_SWITCH_REASONS: readonly UnlockFailReason[] = ['not_allowed', 'prf_missing'];
/** Ends the failure message when the next click will ask with the other form. */
export const UNLOCK_NEXT_TRY_OTHER_WAY = ' Press the passkey button again to try another way.';
/** The status line while that click's passkey prompt is open. */
export const UNLOCK_TRYING_OTHER_WAY = 'Trying again another way.';
/** The report route of the unlock page's script (src/mcp-oauth.ts PATHS.unlockReport); a same-origin path. */
export const UNLOCK_REPORT_PATH = '/oauth/unlock-report';
/** The only fields of a report: the script sends exactly these, the server (src/mcp-oauth.ts) refuses any other. */
export const UNLOCK_REPORT_FIELDS = ['txn', 'csrf', 'reason', 'attach', 'transport'] as const;
/** The most reports one page sends (the server caps each sign-in at the same number, src/mcp-oauth.ts). */
export const UNLOCK_REPORTS_PER_TXN = 3;

/**
 * The one script (KTD8). Reads its inputs from #zeusi-keys data attributes; on click it creates (enroll)
 * or asserts (unlock) a passkey with the PRF extension and submits the consent form with the PRF output
 * and credential id in hidden fields. Enroll without a PRF result from create() calls get() at once
 * with the same salt (parent plan §4.1).
 * Unlock page only (docs/plans/2026-12-04-unlock-failure-diagnostics.md): a failed passkey step (get() rejected, or
 * resolved without a PRF result) gets its category's message, the button back for another try, the category and the
 * two hints in the recovery-code form's hidden fields, and one report to UNLOCK_REPORT_PATH (form-encoded, exactly
 * UNLOCK_REPORT_FIELDS; at most UNLOCK_REPORTS_PER_TXN per page). A browser without WebAuthn gets the same at
 * load (`no_webauthn`), with the button left off. A report that fails changes nothing on the page. The enroll page
 * keeps its messages and sends nothing.
 * The unlock page's PRF request form (docs/plans/2026-12-04-signin-ux-round-2.md): `prf.eval` for exactly one stored
 * passkey, `prf.evalByCredential` for more; after a first-form failure in UNLOCK_SWITCH_REASONS the next click asks with
 * the other form, once per page. `eval` always names exactly one passkey, with its own salt (the one passkey stored, or
 * the passkey a get() without a PRF result returned); with more than one passkey and no known passkey there is no switch.
 * get() is always called inside the click handler, with nothing awaited first (Safari needs the click for the prompt).
 */
export const CONSENT_SCRIPT = `(function () {
  'use strict';
  var box = document.getElementById('zeusi-keys');
  var form = document.getElementById('zeusi-consent');
  var go = document.getElementById('zeusi-keys-go');
  var approve = document.getElementById('zeusi-approve');
  var status = document.getElementById('zeusi-keys-status');
  var recover = document.getElementById('zeusi-recover');
  if (!box || !form || !go || !approve) return;
  function fromB64u(s) {
    s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = atob(s); var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function toB64u(buf) {
    var b = new Uint8Array(buf); var s = '';
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  }
  function say(msg) { if (status) { status.textContent = msg; status.hidden = false; } }
  function prfOf(c) {
    var ext = c && typeof c.getClientExtensionResults === 'function' ? c.getClientExtensionResults() : {};
    var r = ext && ext.prf && ext.prf.results;
    return r && r.first ? r.first : null;
  }
  function asserted(a) {
    return { id: a.rawId, prf: prfOf(a), acdj: toB64u(a.response.clientDataJSON), ad: toB64u(a.response.authenticatorData), sig: toB64u(a.response.signature) };
  }
  var mode = box.getAttribute('data-mode');
  var rp = box.getAttribute('data-rp');
  var required = box.getAttribute('data-required') === 'yes';
  var NAMES = ${JSON.stringify(DOM_ERROR_REASONS)};
  var ATTACH = ${JSON.stringify(UNLOCK_ATTACH.filter((x) => x !== 'unknown'))};
  var TRANSPORTS = ${JSON.stringify(UNLOCK_TRANSPORTS.filter((x) => x !== 'unknown'))};
  var MSG = ${JSON.stringify(UNLOCK_FAIL_MESSAGES)};
  var FIELDS = ${JSON.stringify(UNLOCK_REPORT_FIELDS)};
  var SWITCH = ${JSON.stringify(UNLOCK_SWITCH_REASONS)};
  var NONE = { attach: 'unknown', transport: 'unknown' };
  var sent = 0;
  var pairs = String(box.getAttribute('data-creds') || '').split(' ').filter(Boolean).map(function (x) {
    var y = x.split('.'); return { id: y[0], salt: y[1] };
  });
  // A PRF request form: { one: a passkey } asks prf.eval for exactly that passkey; { one: null } asks evalByCredential.
  var primary = { one: pairs.length === 1 ? pairs[0] : null };
  var pending = null;
  var switched = false;
  function unlockRequest(f) {
    var prf;
    if (f.one) prf = { eval: { first: fromB64u(f.one.salt) } };
    else { var by = {}; pairs.forEach(function (c) { by[c.id] = { first: fromB64u(c.salt) }; }); prf = { evalByCredential: by }; }
    return { publicKey: {
      rpId: rp, challenge: fromB64u(box.getAttribute('data-challenge')), userVerification: 'required',
      allowCredentials: (f.one ? [f.one] : pairs).map(function (c) { return { type: 'public-key', id: fromB64u(c.id) }; }),
      extensions: { prf: prf }
    } };
  }
  function otherForm(reason, used, rawId) {
    if (switched || SWITCH.indexOf(reason) < 0) return null;
    if (used.one) return { one: null };
    var id = rawId ? toB64u(rawId) : '';
    for (var i = 0; i < pairs.length; i++) if (pairs[i].id === id) return { one: pairs[i] };
    return null;
  }
  function reasonOf(e) {
    var n = e && typeof e.name === 'string' ? e.name : '';
    return Object.prototype.hasOwnProperty.call(NAMES, n) ? NAMES[n] : 'other_error';
  }
  function hintsOf(c) {
    var h = { attach: 'unknown', transport: 'unknown' };
    try {
      if (ATTACH.indexOf(c.authenticatorAttachment) >= 0) h.attach = c.authenticatorAttachment;
      var t = c.response && typeof c.response.getTransports === 'function' ? c.response.getTransports() : null;
      for (var i = 0; t && i < t.length; i++) if (TRANSPORTS.indexOf(t[i]) >= 0) { h.transport = t[i]; break; }
    } catch (e) { /* the hints stay unknown */ }
    return h;
  }
  function failed(reason, h, used, rawId) {
    pending = used ? otherForm(reason, used, rawId) : null;
    if (pending) switched = true;
    var m = MSG[reason];
    say(m[0] + (recover ? m[1] : '.') + (pending ? ${JSON.stringify(UNLOCK_NEXT_TRY_OTHER_WAY)} : '') + (required ? '' : ${JSON.stringify(UNLOCK_APPROVE_WITHOUT)}));
    var v = { reason: reason, attach: h.attach, transport: h.transport };
    if (recover) Object.keys(v).forEach(function (k) { recover.elements.namedItem(k).value = v[k]; });
    if (sent >= ${UNLOCK_REPORTS_PER_TXN} || typeof fetch !== 'function') return;
    sent++;
    try {
      var all = { txn: form.elements.namedItem('txn').value, csrf: form.elements.namedItem('csrf').value, reason: reason, attach: h.attach, transport: h.transport };
      var body = new URLSearchParams();
      FIELDS.forEach(function (k) { body.append(k, all[k]); });
      fetch(${JSON.stringify(UNLOCK_REPORT_PATH)}, { method: 'POST', body: body, keepalive: true, credentials: 'same-origin' }).then(null, function () {});
    } catch (e) { /* a report never changes the page */ }
  }
  if (typeof window.PublicKeyCredential === 'undefined' || !navigator.credentials) {
    go.disabled = true;
    if (mode === 'unlock') { failed('no_webauthn', NONE); return; }
    say(required
      ? 'This sign-in needs a passkey, and this browser cannot use one here. Start the sign-in again on a device or browser that supports passkeys.'
      : 'This browser cannot use a passkey here. You can still approve.');
    return;
  }
  go.addEventListener('click', function () {
    go.disabled = true;
    var p;
    var used = null;
    if (mode === 'enroll') {
      var salt = fromB64u(box.getAttribute('data-salt'));
      var name = box.getAttribute('data-name');
      p = navigator.credentials.create({ publicKey: {
        rp: { id: rp, name: 'Zeusi' },
        user: { id: fromB64u(box.getAttribute('data-user')), name: name, displayName: name },
        challenge: fromB64u(box.getAttribute('data-challenge')),
        pubKeyCredParams: [{ type: 'public-key', alg: -8 }, { type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
        attestation: 'none',
        extensions: { prf: { eval: { first: salt } } }
      } }).then(function (c) {
        var reg = { id: c.rawId, prf: prfOf(c), att: toB64u(c.response.attestationObject), cdj: toB64u(c.response.clientDataJSON) };
        if (reg.prf) return reg;
        return navigator.credentials.get({ publicKey: {
          rpId: rp, challenge: fromB64u(box.getAttribute('data-challenge2')), userVerification: 'required',
          allowCredentials: [{ type: 'public-key', id: c.rawId }],
          extensions: { prf: { eval: { first: salt } } }
        } }).then(function (a) { var r = asserted(a); r.att = reg.att; r.cdj = reg.cdj; return r; });
      });
    } else {
      used = pending || primary;
      if (pending) { pending = null; say(${JSON.stringify(UNLOCK_TRYING_OTHER_WAY)}); }
      p = navigator.credentials.get(unlockRequest(used)).then(function (a) { var r = asserted(a); r.hints = hintsOf(a); return r; });
    }
    p.then(function (r) {
      if (!r || !r.prf) {
        go.disabled = false;
        if (mode === 'unlock') { failed('prf_missing', r && r.hints ? r.hints : NONE, used, r ? r.id : null); return; }
        say(required
          ? 'This passkey cannot be used for this sign-in. Try another passkey or device.'
          : 'This passkey cannot do this here. You can still approve.');
        return;
      }
      var v = { enc: mode, cred: toB64u(r.id), prf: toB64u(r.prf), att: r.att || '', cdj: r.cdj || '', acdj: r.acdj || '', ad: r.ad || '', sig: r.sig || '' };
      Object.keys(v).forEach(function (k) { form.elements.namedItem(k).value = v[k]; });
      form.requestSubmit(approve);
    }, function (e) {
      go.disabled = false;
      if (mode === 'unlock') { failed(reasonOf(e), NONE, used, null); return; }
      say(required ? 'The passkey step did not complete. You can try again.' : 'The passkey step did not complete. You can try again, or approve without it.');
    });
  });
})();`;

/** The CSP source that pins CONSENT_SCRIPT ('sha256-<base64>'). */
export const CONSENT_SCRIPT_HASH = `'sha256-${createHash('sha256').update(CONSENT_SCRIPT, 'utf8').digest('base64')}'`;

function keysBlock(k: ConsentKeysView): string {
  if (k.mode === 'enroll') {
    const attrs = `data-mode="enroll" data-rp="${esc(k.rpId)}" data-user="${esc(k.userId)}" data-name="${esc(k.userName)}" data-challenge="${esc(k.challenge)}" data-challenge2="${esc(k.challenge2)}" data-salt="${esc(k.salt)}"`;
    if (k.required) {
      return `<section id="zeusi-keys" ${attrs} data-required="yes">
<p class="label">Passkey (needed)</p>
<p>This workspace needs a passkey before an app can use it. Set one up now to finish signing in.</p>
<p class="note">You will see a recovery code once. Keep it somewhere safe: it is the way back in if you lose every passkey.</p>
<p class="note warn" id="zeusi-keys-status" hidden></p>
</section>
`;
    }
    return `<section id="zeusi-keys" ${attrs}>
<p class="label">Passkey (optional)</p>
<p>You can set up a passkey for this workspace now. It prepares a protection feature that is not switched on yet: today nothing changes in how your workspace is stored.</p>
<p class="note">You will see a recovery code once. Keep it somewhere safe: once the protection is on, it is the way back in if you lose every passkey.</p>
<p class="note warn" id="zeusi-keys-status" hidden></p>
</section>
`;
  }
  const unlockAttrs = `data-mode="unlock" data-rp="${esc(k.rpId)}" data-challenge="${esc(k.challenge)}" data-creds="${esc(k.creds.map((c) => `${c.id}.${c.salt}`).join(' '))}"`;
  if (k.required) {
    return `<section id="zeusi-keys" ${unlockAttrs} data-required="yes">
<p class="label">Passkey (needed)</p>
<p>This workspace needs to be unlocked before an app can use it. Unlock it with your passkey${k.recovery ? ' or your recovery code' : ''} to finish signing in.</p>
<p class="note warn" id="zeusi-keys-status" hidden></p>
</section>
`;
  }
  return `<section id="zeusi-keys" ${unlockAttrs}>
<p class="label">Passkey</p>
<p>This workspace has a passkey set up. Unlock it with your passkey${k.recovery ? ' or your recovery code' : ''}, or approve without unlocking.</p>
<p class="note warn" id="zeusi-keys-status" hidden></p>
</section>
`;
}

/**
 * What a consent covers (docs/plans/2026-11-18-workspace-write-import-plan.md KTD2): a personal workspace with writes on
 * is read AND written into, nothing else; every other consent is read-only. One text for the consent page and for each
 * option of the chooser (KTD9).
 */
export const WRITE_SCOPE = `<ul>
<li>Read: search, standing rules and current decisions in your workspace, with citations.</li>
<li>Write: only into your own workspace. Filling your memory is only after it shows you a preview and you say yes. A nightly sync you set up adds, updates and removes the listed notes with no preview step.</li>
<li>It can never change anyone else's workspace, and it cannot log Sovra decisions.</li>
</ul>`;
export const READ_ONLY_SCOPE = `<ul>
<li>Read-only: search, standing rules and current decisions, with citations.</li>
<li>It cannot log decisions or change anything in Zeusi.</li>
</ul>`;

/** The hint on a loopback sign-in: where it ends, a browser that cannot open the address shows an error page. */
export const LOOPBACK_HINT = "If your browser says it can't connect, copy the full address from the address bar and paste it only into the app that started this sign-in. Never paste it into a website or send it to anyone. Don't start the sign-in again.";
const loopbackHint = (loopback: boolean | undefined): string => (loopback ? `<p class="note" id="zeusi-loopback-hint">${esc(LOOPBACK_HINT)}</p>` : '');

/** The warning when access goes to a program on this computer (empty for a web redirect); a loopback sign-in adds the hint. */
function localWarning(v: ConsentPageBase): string {
  if (!v.local) return '';
  return loopbackHint(v.loopback) + (LOCAL_HANDOFF_HOSTS.has(v.redirectHost)
    ? `<p class="warn">This sign-in is handed to an app on this computer through <code>${esc(v.redirectHost)}</code>. Approve only if you just started this sign-in from an app on this computer that you trust.</p>`
    : `<p class="warn">This sends access to a program on this computer (<code>${esc(v.redirectHost)}</code>). Approve only if you just started this sign-in from an app on this computer that you trust.</p>`);
}

/**
 * A Sovra member's consent page (KTD9): which workspace the app may use, as two required radios on the one consent form.
 * The team option is read-only; the personal option is read-only, or read and write when this server has writes on.
 * "new, empty" only when the member has no personal workspace yet. No <strong>, no .big: only verified identities are
 * prominent. Deny skips the required pick (formnovalidate).
 */
function chooserPage(v: ConsentPageBase, c: ConsentChooserView): string {
  const checked = (k: WorkspaceKind) => (c.preselect === k ? ' checked' : '');
  return page('Allow access', `
<h1>Allow access to Zeusi?</h1>
<p class="label">Access is sent to</p>
<code class="big">${esc(v.redirectHost)}</code>
${who(v.clientLabel)}
<p>It asks to use Zeusi as <code>${esc(v.login)}</code>.</p>
${localWarning(v)}
<form method="post" action="/oauth/consent">
<input type="hidden" name="txn" value="${esc(v.txn)}">
<input type="hidden" name="csrf" value="${esc(v.csrf)}">
<p class="label" id="zeusi-workspace-label">Choose the workspace this app may use</p>
<div role="radiogroup" aria-labelledby="zeusi-workspace-label">
<p><label><input type="radio" name="workspace" value="work" required${checked('work')}> The Sovra team workspace</label></p>
${READ_ONLY_SCOPE}
<p><label><input type="radio" name="workspace" value="personal" required${checked('personal')}> Your personal workspace${c.personal === 'none' ? ' (new, empty: created when you approve)' : ''}</label></p>
${c.write ? WRITE_SCOPE : READ_ONLY_SCOPE}
<p class="note">Your personal workspace is separate from every other Zeusi workspace: nothing in it is shared, and nothing from anyone else's workspace is visible in it.</p>
</div>
<div class="row">
<button class="primary" type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny" formnovalidate>Deny</button>
</div>
</form>`);
}

export function consentPage(v: ConsentView): string {
  if (v.chooser) return chooserPage(v, v.chooser);
  const local = localWarning(v);
  const write = v.personal?.write === true;
  const scope = write ? WRITE_SCOPE : READ_ONLY_SCOPE;
  const head = `
<h1>${write ? 'Allow access to your Zeusi workspace?' : 'Allow read-only access to Zeusi?'}</h1>
<p class="label">Access is sent to</p>
<code class="big">${esc(v.redirectHost)}</code>
${who(v.clientLabel)}
<p>It asks to use Zeusi as <code>${esc(v.login)}</code>.</p>
${personal(v.personal)}${scope}
${local}`;
  const k = v.keys;
  if (!k) {
    return page('Allow access', `${head}
<form method="post" action="/oauth/consent">
<input type="hidden" name="txn" value="${esc(v.txn)}">
<input type="hidden" name="csrf" value="${esc(v.csrf)}">
<div class="row">
<button class="primary" type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</div>
</form>`);
  }
  const goLabel = k.mode === 'enroll' ? 'Set up a passkey and approve' : 'Unlock with your passkey and approve';
  // docs/plans/2026-11-19-c4-webauthn-verify.md KTD7: no visible approve without a passkey (the server refuses it
  // too); the hidden submitter only carries the script's requestSubmit after a verified passkey step.
  const required = k.required;
  // reason / attach / transport stay empty until the script fills them after a failed passkey step
  // (docs/plans/2026-12-04-unlock-failure-diagnostics.md); the server reads them only into the unlock_recovery audit line.
  const recovery = k.mode === 'unlock' && k.recovery
    ? `
<form method="post" action="/oauth/consent" id="zeusi-recover">
<p class="label">Or use your recovery code</p>
<input type="hidden" name="txn" value="${esc(v.txn)}">
<input type="hidden" name="csrf" value="${esc(v.csrf)}">
<input type="hidden" name="enc" value="recover">
<input type="hidden" name="reason" value="">
<input type="hidden" name="attach" value="">
<input type="hidden" name="transport" value="">
<input name="recovery" aria-label="Recovery code" autocomplete="off" autocapitalize="characters" spellcheck="false" maxlength="64" required>
<div class="row">
<button type="submit" name="decision" value="approve">Unlock with the recovery code and approve</button>
</div>
</form>`
    : '';
  return page('Allow access', `${head}
${keysBlock(k)}<form method="post" action="/oauth/consent" id="zeusi-consent">
<input type="hidden" name="txn" value="${esc(v.txn)}">
<input type="hidden" name="csrf" value="${esc(v.csrf)}">
<input type="hidden" name="enc" value="">
<input type="hidden" name="cred" value="">
<input type="hidden" name="prf" value="">
<input type="hidden" name="att" value="">
<input type="hidden" name="cdj" value="">
<input type="hidden" name="acdj" value="">
<input type="hidden" name="ad" value="">
<input type="hidden" name="sig" value="">
<div class="row">
<button class="primary" type="button" id="zeusi-keys-go">${goLabel}</button>
</div>
<div class="row">
${required
    ? '<button type="submit" name="decision" value="approve" id="zeusi-approve" hidden>Approve</button>'
    : `<button type="submit" name="decision" value="approve" id="zeusi-approve">Approve${k.mode === 'enroll' ? ' without a passkey' : ' without unlocking'}</button>`}
<button type="submit" name="decision" value="deny">Deny</button>
</div>
</form>${recovery}
<script>${CONSENT_SCRIPT}</script>`);
}

/**
 * Shown once, right after enrollment (C4 KTD2): the recovery code in its display form and a
 * continuation form that finishes the sign-in. No script. The code is never shown again by Zeusi.
 * The warning follows the workspace's real state (src/mcp-oauth.ts enrollAtConsent, offer.born):
 * - born encrypted (enc_state `on`, C5 KTD11; the enroll keeps `on`): its content is sealed, and a sign-in
 *   unlocks it only with a passkey or this code (C7 KTD7: a grant without the key is locked).
 * - otherwise (enc_state `off` -> `enrolled`, flag `enroll` or `on`): only the key is set up; the content
 *   stays plain, so the warning names the key, not the workspace.
 * Either way the key's only wraps are the passkeys and this code (src/tenants.ts KEY_WRAP_KINDS; per-grant
 * session wraps exist only under that grant's live tokens), so Zeusi cannot get it back. No encryption
 * wording: this page is under the server-copy over-claim ban (test/helpers/overclaim.ts overclaims).
 */
export const RECOVERY_WARNING_BORN =
  'You need this code or one of your passkeys to unlock this workspace when you sign in. If you lose all of them, Zeusi cannot get it back for you.';
export const RECOVERY_WARNING_KEY =
  'You need this code or one of your passkeys to unlock your workspace key when you sign in. If you lose all of them, Zeusi cannot get the key back for you.';
export function recoveryCodePage(v: { code: string; txn: string; csrf: string; born: boolean; loopback?: boolean | undefined }): string {
  return page('Your recovery code', `
<h1>Your recovery code</h1>
<p>Your passkey is set up. Write this recovery code down now and keep it somewhere safe. It is shown only this once.</p>
<p class="label">Recovery code</p>
<code class="big" id="zeusi-recovery-code">${esc(v.code)}</code>
<p class="note warn">${esc(v.born ? RECOVERY_WARNING_BORN : RECOVERY_WARNING_KEY)}</p>
${loopbackHint(v.loopback)}<form method="post" action="/oauth/consent">
<input type="hidden" name="txn" value="${esc(v.txn)}">
<input type="hidden" name="csrf" value="${esc(v.csrf)}">
<div class="row">
<button class="primary" type="submit" name="decision" value="approve">I saved it, continue</button>
</div>
</form>`);
}

/** 429 for recovery-code attempts (C4 KTD4). Says nothing about the code or counts. */
export function recoveryLimitedPage(): string {
  return page('Try again later', `
<h1>Too many recovery attempts</h1>
<p>This workspace had too many recovery-code attempts in the last hour. Nothing was shared.</p>
<p>Try again later from the app you were connecting.</p>`);
}

export function deniedPage(): string {
  return page('Access denied', `
<h1>Access denied</h1>
<p>This account is not allowed to use Zeusi. Nothing was shared.</p>`);
}

/** 429: the new-workspace limit was reached. Static; says nothing about other users or counts. */
export function signupLimitedPage(): string {
  return page('Try again later', `
<h1>Too many new workspaces right now</h1>
<p>Zeusi limits how many new workspaces are created. Nothing was created and nothing was shared.</p>
<p>Try again later from the app you were connecting.</p>`);
}

/** 503: this server does not create personal workspaces (not configured, or the directory is down). */
export function signupUnavailablePage(): string {
  return page('Not available', `
<h1>New workspaces are not available</h1>
<p>This Zeusi server is not creating personal workspaces right now. Nothing was created and nothing was shared.</p>
<p>Try again later from the app you were connecting.</p>`);
}

/** A sign-in step that genuinely failed or was refused; `message` says what happened. */
export function errorPage(message: string): string {
  return page('Sign-in failed', `
<h1>Sign-in failed</h1>
<p>${esc(message)}</p>
<p>Start again from the app you were connecting.</p>`);
}

/**
 * docs/plans/2026-12-04-signin-ux-round-2.md KTD4: the page for a sign-in this browser can no longer use, at the GitHub
 * callback and at the consent POST (src/mcp-oauth.ts usedSignin, audit `txn_invalid` / `no_cookie`). The usual cause is
 * a step taken twice: a second click or a reload after Approve, a second load of the GitHub callback after its page was
 * used, the Back button after signing in. The same page answers an expired sign-in (10 minutes) and one this browser did
 * not start: the server keeps no record of a spent sign-in, so it cannot tell these apart, and the way on is the same.
 * Nothing on it depends on the request (static: no oracle for which check refused).
 */
export const SIGNIN_USED_HEADING = 'This sign-in was already used';
export const SIGNIN_USED_TEXT = 'Go back to your app and connect again.';
export function signinUsedPage(): string {
  return page(SIGNIN_USED_HEADING, `
<h1>${esc(SIGNIN_USED_HEADING)}</h1>
<p>${esc(SIGNIN_USED_TEXT)}</p>`);
}
