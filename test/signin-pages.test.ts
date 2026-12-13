// Sign-in round 2 (docs/plans/2026-12-04-signin-ux-round-2.md), the words of the pages, as units: the static page of a
// sign-in this browser can no longer use (KTD4; served by src/mcp-oauth.ts usedSignin at the GitHub callback and the
// consent POST, end to end in test/oauth-callback-duplicate.test.ts and test/oauth-token-audit.test.ts), and the words of
// a passkey step the server refused (KTD6; end to end in test/c4-webauthn.test.ts). Genuine failures keep "Sign-in failed".
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PASSKEY_LATE, passkeyUnlockRefusal, RECOVERY_NEXT_TIME, TXN_TTL_MS, UNLOCK_NEEDED } from '../src/mcp-oauth.ts';
import { errorPage, SIGNIN_USED_HEADING, SIGNIN_USED_TEXT, signinUsedPage } from '../src/mcp-oauth-views.ts';
import { WEBAUTHN_CHALLENGE_TTL_MS } from '../src/webauthn.ts';
import { overclaims } from './helpers/overclaim.ts';

const JARGON = /PRF|WebAuthn|DOMException|credential|authenticator|\berror\b|extension|\bRP\b|origin|\btxn\b|transaction|token|CSRF|cookie/i;
const BLAME = /\byou (?:did|made|entered|typed|chose|picked)\b|\bwrong\b|mistake|\bfault\b|incorrect|failed to/i;

test('the "already used" page: exactly the owner\'s heading and line, its own title, no "Sign-in failed", nothing to post or run, the same bytes every time', () => {
  assert.equal(SIGNIN_USED_HEADING, 'This sign-in was already used');
  assert.equal(SIGNIN_USED_TEXT, 'Go back to your app and connect again.');
  const p = signinUsedPage();
  assert.ok(p.includes('<h1>This sign-in was already used</h1>\n<p>Go back to your app and connect again.</p>'));
  assert.match(p, /<title>This sign-in was already used · zeusi<\/title>/);
  assert.doesNotMatch(p, /Sign-in failed|expired or is not valid|Start again/, 'mutant: errorPage for a spent sign-in -> red');
  assert.doesNotMatch(p, /<form|<script|<input|href=/, 'static: no form, script or link');
  assert.equal(signinUsedPage(), p, 'nothing on it depends on the request');
  assert.deepEqual(overclaims(p), []);
  assert.doesNotMatch(`${SIGNIN_USED_HEADING} ${SIGNIN_USED_TEXT}`, JARGON);
  assert.doesNotMatch(`${SIGNIN_USED_HEADING} ${SIGNIN_USED_TEXT}`, BLAME);
});

test('a genuine failure keeps "Sign-in failed" with its message and the way on, unchanged', () => {
  const p = errorPage('GitHub sign-in did not complete.');
  assert.ok(p.includes('<h1>Sign-in failed</h1>\n<p>GitHub sign-in did not complete.</p>\n<p>Start again from the app you were connecting.</p>'));
  assert.match(p, /<title>Sign-in failed · zeusi<\/title>/);
  assert.doesNotMatch(p, /already used/);
});

test('a refused passkey unlock names its cause: late (no recovery hint), legacy, or not unlocked; the recovery code only where the workspace has one', () => {
  assert.equal(WEBAUTHN_CHALLENGE_TTL_MS, 5 * 60_000);
  assert.ok(TXN_TTL_MS > WEBAUTHN_CHALLENGE_TTL_MS, 'the sign-in outlives the passkey step: a late passkey step needs its own words');
  assert.equal(PASSKEY_LATE, 'The passkey step has to finish within 5 minutes of opening the page.');
  assert.equal(RECOVERY_NEXT_TIME, ' You can use your recovery code when you sign in again.');
  const cases: Array<[{ late: boolean; legacy: boolean; recovery: boolean }, string]> = [
    [{ late: false, legacy: false, recovery: false }, 'The passkey did not unlock this workspace. Nothing was shared.'],
    [{ late: false, legacy: false, recovery: true }, 'The passkey did not unlock this workspace. Nothing was shared. You can use your recovery code when you sign in again.'],
    [{ late: false, legacy: true, recovery: false }, 'This passkey cannot unlock this workspace. Nothing was shared.'],
    [{ late: false, legacy: true, recovery: true }, 'This passkey cannot unlock this workspace. Nothing was shared. You can use your recovery code when you sign in again.'],
    [{ late: true, legacy: false, recovery: false }, 'The passkey step has to finish within 5 minutes of opening the page. Nothing was shared.'],
    [{ late: true, legacy: false, recovery: true }, 'The passkey step has to finish within 5 minutes of opening the page. Nothing was shared.'],
    [{ late: true, legacy: true, recovery: true }, 'The passkey step has to finish within 5 minutes of opening the page. Nothing was shared.'],
  ];
  // Mutants: the hint without the recovery check, or the late case dropped, or the legacy case dropped -> red.
  for (const [o, want] of cases) assert.equal(passkeyUnlockRefusal(o), want, JSON.stringify(o));
  for (const [o] of cases) {
    const m = passkeyUnlockRefusal(o);
    assert.deepEqual(overclaims(m), []);
    assert.doesNotMatch(m, JARGON, m);
    assert.doesNotMatch(m, BLAME, m);
    assert.doesNotMatch(m, /set up again/, 'nothing in the product sets a passkey up again');
  }
});

test('a required unlock approved without unlocking: one way on (the error page\'s), not two', () => {
  assert.equal(UNLOCK_NEEDED, 'This workspace needs to be unlocked with your passkey or recovery code to finish signing in. Nothing was shared.');
  const p = errorPage(UNLOCK_NEEDED);
  assert.equal(p.match(/start (?:the sign-in )?again/gi)?.length, 1, 'mutant: the old "Start the sign-in again from your app." back -> red');
  assert.deepEqual(overclaims(p), []);
});
