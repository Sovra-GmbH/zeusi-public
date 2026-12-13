// The unlock page's PRF request form (docs/plans/2026-12-04-signin-ux-round-2.md KTD1-KTD3): with ONE stored passkey the
// page asks `prf.eval` with that passkey's salt and names only that passkey; with two or more it asks
// `prf.evalByCredential`. After a failure of the first form that is a refusal (not_allowed) or a get() without a PRF result
// (prf_missing), the NEXT press asks with the other form, once per page, and the page says so; it never prompts by itself.
// The page script (src/mcp-oauth-views.ts CONSENT_SCRIPT) runs in a VM with a fake navigator.credentials
// (test/helpers/consent-script.ts). The real server side is in test/unlock-report.test.ts section D. Every value is a TEST value.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { UNLOCK_FAIL_REASONS } from '../src/enroll-audit.ts';
import { UNLOCK_FAIL_MESSAGES, UNLOCK_NEXT_TRY_OTHER_WAY, UNLOCK_SWITCH_REASONS, UNLOCK_TRYING_OTHER_WAY } from '../src/mcp-oauth-views.ts';
import {
  allowedIds, b64u, CRED_A, fieldsOf, full, PLANTED, prfForm, RAW_ID, rejected, resolved, runScript, SALT_A, UNLOCK_ATTRS, type Run,
} from './helpers/consent-script.ts';
import { overclaims } from './helpers/overclaim.ts';

const CRED_B = Buffer.from('cred-b');
const SALT_B = Buffer.alloc(32, 9);
/** An unlock page with TWO stored passkeys (a, b), each with its own salt. */
const TWO = { ...UNLOCK_ATTRS, 'data-creds': `${b64u(CRED_A)}.${b64u(SALT_A)} ${b64u(CRED_B)}.${b64u(SALT_B)}` };
const NOT_ALLOWED = () => new DOMException(PLANTED, 'NotAllowedError');

type Pk = { publicKey: { rpId: string; challenge: Uint8Array; userVerification: string; extensions: { prf: { eval?: { first: Uint8Array }; evalByCredential?: Record<string, { first: Uint8Array }> } } } };
const pk = (opts: unknown) => (opts as Pk).publicKey;
const evalSalt = (opts: unknown) => Buffer.from(pk(opts).extensions.prf.eval!.first);
/** A get() that answers each call in turn from `steps` (a thrown value rejects; anything else resolves). */
function seq(...steps: Array<() => Promise<unknown>>): (opts: unknown) => Promise<unknown> {
  let i = 0;
  return () => {
    const step = steps[Math.min(i, steps.length - 1)]!;
    i++;
    return step();
  };
}
const forms = (run: Run) => run.calls.map(prfForm);

test('one stored passkey: one get() with prf.eval and that passkey\'s salt, allowCredentials exactly that passkey; the challenge, rpId and userVerification as before', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: resolved({ prf: true, rawId: CRED_A }) });
  await run.click();
  assert.equal(run.calls.length, 1);
  assert.deepEqual(forms(run), ['eval'], 'mutant: evalByCredential for one passkey -> red');
  const o = pk(run.calls[0]);
  assert.deepEqual(Object.keys(o.extensions.prf), ['eval'], 'only eval, never both forms in one request');
  assert.deepEqual(Object.keys(o.extensions.prf.eval!), ['first']);
  assert.deepEqual(evalSalt(run.calls[0]), SALT_A);
  assert.deepEqual(allowedIds(run.calls[0]), [b64u(CRED_A)]);
  assert.deepEqual(Buffer.from(o.challenge), Buffer.alloc(32, 2));
  assert.deepEqual([o.rpId, o.userVerification], ['mcp.zeusi.dev', 'required']);
  assert.equal((run.submitted as { id?: string } | null)?.id, 'zeusi-approve', 'success unchanged: the form is submitted');
  assert.equal(run.reports.length, 0);
});

test('two stored passkeys: evalByCredential with each passkey\'s own salt, allowCredentials both, no eval', async () => {
  const run = await runScript({ attrs: TWO, get: resolved({ prf: true, rawId: CRED_B }) });
  await run.click();
  assert.deepEqual(forms(run), ['evalByCredential'], 'mutant: eval for two passkeys -> red');
  const by = pk(run.calls[0]).extensions.prf.evalByCredential!;
  assert.deepEqual(Object.keys(by).sort(), [b64u(CRED_A), b64u(CRED_B)].sort());
  assert.deepEqual(Buffer.from(by[b64u(CRED_A)]!.first), SALT_A);
  assert.deepEqual(Buffer.from(by[b64u(CRED_B)]!.first), SALT_B);
  assert.deepEqual(allowedIds(run.calls[0]), [b64u(CRED_A), b64u(CRED_B)]);
  assert.equal((run.submitted as { id?: string } | null)?.id, 'zeusi-approve');
});

test('switch (one passkey): a refused eval -> the message ends with the note, the button is back, no second prompt; the next press asks evalByCredential once, saying it is trying again another way; then the plain message and eval again, never a third switch', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(NOT_ALLOWED()) });
  await run.click();
  assert.equal(run.status.textContent, full('not_allowed') + UNLOCK_NEXT_TRY_OTHER_WAY, 'mutant: no note -> red');
  assert.equal(run.go.disabled, false);
  assert.equal(run.calls.length, 1, 'never prompts by itself (mutant: the other form asked at once -> red)');
  await run.click();
  assert.deepEqual(forms(run), ['eval', 'evalByCredential'], 'mutant: no switch after not_allowed -> red');
  assert.equal(run.statusAtCall[1], UNLOCK_TRYING_OTHER_WAY, 'mutant: no "trying again another way" at the switch press -> red');
  assert.deepEqual(Buffer.from(pk(run.calls[1]).extensions.prf.evalByCredential![b64u(CRED_A)]!.first), SALT_A, 'the same salt');
  assert.deepEqual(allowedIds(run.calls[1]), [b64u(CRED_A)]);
  assert.equal(run.status.textContent, full('not_allowed'), 'after the switch: the plain message, no note');
  for (let i = 0; i < 3; i++) await run.click();
  assert.deepEqual(forms(run), ['eval', 'evalByCredential', 'eval', 'eval', 'eval'], 'once per page (mutant: switch every time -> red)');
  assert.equal(run.calls.length, 5, 'one get() per press');
  assert.ok(run.statusAtCall.slice(2).every((x) => x !== UNLOCK_TRYING_OTHER_WAY));
  assert.deepEqual(run.reports.map((r) => fieldsOf(r).reason), ['not_allowed', 'not_allowed', 'not_allowed'], 'reports unchanged: one per failure, at most 3');
});

test('switch (one passkey): eval resolves without a PRF result -> prf_missing with the note; the next press asks evalByCredential and a PRF result then submits the form (no report for the success)', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: seq(resolved({ prf: false, rawId: CRED_A }), resolved({ prf: true, rawId: CRED_A })) });
  await run.click();
  assert.equal(run.status.textContent, full('prf_missing') + UNLOCK_NEXT_TRY_OTHER_WAY);
  assert.equal(run.submitted, null);
  await run.click();
  assert.deepEqual(forms(run), ['eval', 'evalByCredential'], 'mutant: no switch after prf_missing -> red');
  assert.equal((run.submitted as { id?: string } | null)?.id, 'zeusi-approve');
  assert.equal(run.consent.enc!.value, 'unlock');
  assert.equal(run.consent.cred!.value, b64u(CRED_A));
  assert.deepEqual(run.reports.map((r) => fieldsOf(r).reason), ['prf_missing'], 'only the failure is reported');
});

test('no switch after the other categories: the next press asks the same form, no note; a later refusal of the first form still switches, once', async () => {
  for (const reason of UNLOCK_FAIL_REASONS.filter((r) => !(UNLOCK_SWITCH_REASONS as readonly string[]).includes(r) && r !== 'no_webauthn' && r !== 'other_error')) {
    const name = Object.entries({ security: 'SecurityError', invalid_state: 'InvalidStateError', not_supported: 'NotSupportedError', abort: 'AbortError', constraint: 'ConstraintError' })
      .find(([r]) => r === reason)![1];
    const run = await runScript({ attrs: UNLOCK_ATTRS, get: seq(rejected(new DOMException(PLANTED, name)), rejected(NOT_ALLOWED()), rejected(NOT_ALLOWED())) });
    await run.click();
    assert.equal(run.status.textContent, full(reason), `${reason}: no note (mutant: switch after every failure -> red)`);
    await run.click();
    assert.deepEqual(forms(run), ['eval', 'eval'], reason);
    assert.equal(run.status.textContent, full('not_allowed') + UNLOCK_NEXT_TRY_OTHER_WAY, `${reason}: then not_allowed switches`);
    await run.click();
    assert.deepEqual(forms(run), ['eval', 'eval', 'evalByCredential'], reason);
  }
  const other = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(new TypeError(PLANTED)) });
  await other.click();
  await other.click();
  assert.deepEqual(forms(other), ['eval', 'eval'], 'other_error: no switch');
});

test('switch (two passkeys): evalByCredential without a PRF result -> the next press asks prf.eval naming ONLY the passkey that answered, with ITS salt; a refusal (no passkey known) or an unknown passkey -> no switch, no note', async () => {
  const run = await runScript({ attrs: TWO, get: seq(resolved({ prf: false, rawId: CRED_B }), resolved({ prf: true, rawId: CRED_B })) });
  await run.click();
  assert.equal(run.status.textContent, full('prf_missing') + UNLOCK_NEXT_TRY_OTHER_WAY);
  await run.click();
  assert.deepEqual(forms(run), ['evalByCredential', 'eval']);
  assert.deepEqual(allowedIds(run.calls[1]), [b64u(CRED_B)], 'mutant: eval naming every passkey (or the first) -> red');
  assert.deepEqual(evalSalt(run.calls[1]), SALT_B, 'mutant: the first passkey\'s salt -> red');
  assert.equal((run.submitted as { id?: string } | null)?.id, 'zeusi-approve');
  // A refusal tells the page no passkey: eval could only guess a salt, so the page asks evalByCredential again.
  const refused = await runScript({ attrs: TWO, get: rejected(NOT_ALLOWED()) });
  await refused.click();
  assert.equal(refused.status.textContent, full('not_allowed'), 'no note (mutant: switch to eval with a guessed passkey -> red)');
  await refused.click();
  assert.deepEqual(forms(refused), ['evalByCredential', 'evalByCredential']);
  // A get() result naming a passkey this page does not list: no switch.
  const stray = await runScript({ attrs: TWO, get: resolved({ prf: false, rawId: RAW_ID }) });
  await stray.click();
  assert.equal(stray.status.textContent, full('prf_missing'));
  await stray.click();
  assert.deepEqual(forms(stray), ['evalByCredential', 'evalByCredential']);
});

test('each press calls get() at once inside the click handler (Safari needs the press for the prompt), the switch press too', async () => {
  const run = await runScript({ attrs: UNLOCK_ATTRS, get: rejected(NOT_ALLOWED()) });
  for (let i = 1; i <= 3; i++) {
    const pressed = run.click();
    assert.equal(run.calls.length, i, `press ${i}: get() was called before the handler returned (mutant: get() after an await -> red)`);
    await pressed;
  }
  assert.deepEqual(forms(run), ['eval', 'evalByCredential', 'eval']);
});

test('the two new texts: exact, plain, no claim, no blame; the switch categories are exactly not_allowed and prf_missing', () => {
  assert.equal(UNLOCK_NEXT_TRY_OTHER_WAY, ' Press the passkey button again to try another way.');
  assert.equal(UNLOCK_TRYING_OTHER_WAY, 'Trying again another way.');
  assert.deepEqual([...UNLOCK_SWITCH_REASONS], ['not_allowed', 'prf_missing']);
  for (const m of [UNLOCK_NEXT_TRY_OTHER_WAY, UNLOCK_TRYING_OTHER_WAY, full('prf_missing') + UNLOCK_NEXT_TRY_OTHER_WAY]) {
    assert.deepEqual(overclaims(m), [], m);
    assert.doesNotMatch(m, /PRF|WebAuthn|DOMException|credential|authenticator|error|extension|\bRP\b|origin|eval/i, `no jargon: ${m}`);
    assert.doesNotMatch(m, /\byou (?:did|made|entered|typed|chose|picked)\b|\bwrong\b|mistake|\bfault\b|incorrect|invalid|failed to/i, `blames no one: ${m}`);
  }
  // The owner's two texts stay word for word; the note only follows them.
  assert.ok(UNLOCK_FAIL_MESSAGES.prf_missing[0].startsWith('Your passkey app (like 1Password)'));
  assert.ok(UNLOCK_FAIL_MESSAGES.not_allowed[0].startsWith('The passkey prompt was closed'));
});
