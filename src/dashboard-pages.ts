// The web dashboard's server-rendered pages (docs/plans/2026-12-03-memory-dashboard.md KTD1, KTD9): the sign-in page,
// static notices and the app shell. No page carries note data: the shell loads it from /app/api after sign-in.
// Every dynamic value is HTML-escaped. No third-party asset, no external request, no inline script on any page;
// the sign-in page and the notices style themselves inline (style-src 'unsafe-inline', as the OAuth pages do), the
// shell only from /app/assets (style-src 'self'). The shell also carries the first-run intro (introDialog,
// docs/plans/2026-12-08-what-zeusi-is.md): its copy comes from src/about.ts; src/dashboard/intro.js opens it.

import { INTRO_CONNECT, introPanels } from './about.ts';
import { esc } from './mcp-oauth-views.ts';
import type { WebWorkspace } from './dashboard-session.ts';

export const APP_PATH = '/app';
export const SIGNIN_PATH = '/app/signin';
export const SIGNIN_GITHUB_PATH = '/app/signin/github';
export const LOGOUT_PATH = '/app/logout';

/** CSP of the sign-in page and the notices: nothing loads, inline style only, forms post to this origin. */
export const PAGE_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
/** CSP of the app shell: script, style, images and fetches from this origin only; no inline script, no frames. */
export const SHELL_CSP =
  "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/** The Zeusi wordmark (site/logo.svg paths), coloured by currentColor. */
export const LOGO_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 0 194 62" class="logo" aria-hidden="true" focusable="false">
<g fill="none" stroke="currentColor"><path stroke-width="9.5" d="M0.5 24.75H32L1.5 55.25H33M42.75 40H74.25A15.75 15.25 0 1 0 70.2 50.2M88.75 20V40A15.25 15.25 0 0 0 119.25 40M119.25 20V60M156.55 27.68A12.75 7.63 0 1 0 146.5 40A12.75 7.63 0 1 1 136.45 52.32M173.75 20V60"/>
<path stroke-width="3" stroke-linecap="round" stroke-linejoin="round" d="M161.75 15C160.15 10 161.15 5 163.75 1.8C166.25 4.6 168.75 6.6 170.55 7.3Q173.75 8.2 176.95 7.3C178.75 6.6 181.25 4.6 183.75 1.8C186.35 5 187.35 10 185.75 15"/></g></svg>`;

const PAGE_STYLE = `
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;color:#eef0f4;
font:16px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-font-smoothing:antialiased;
background-color:#0b0e15;
background-image:radial-gradient(1200px 700px at 72% 18%,rgb(108 92 231/.18),transparent 60%),
radial-gradient(900px 600px at 15% 85%,rgb(56 189 248/.10),transparent 60%),
radial-gradient(1.2px 1.2px at 20% 30%,#fff8,transparent),radial-gradient(1px 1px at 80% 60%,#fff6,transparent),
radial-gradient(1px 1px at 45% 75%,#fff5,transparent),radial-gradient(1.4px 1.4px at 65% 35%,#fff7,transparent),
radial-gradient(1px 1px at 30% 55%,#fff4,transparent),radial-gradient(1.1px 1.1px at 88% 22%,#fff6,transparent)}
main{width:min(26rem,calc(100vw - 2.5rem));padding:2.4rem 2.2rem 2rem;border:1px solid rgb(255 255 255/.08);border-radius:18px;
background:rgb(17 21 32/.78);box-shadow:0 30px 80px rgb(0 0 0/.45),inset 0 1px 0 rgb(255 255 255/.05)}
.logo{display:block;height:2.2rem;width:auto;color:#fef7ed;margin-bottom:1.6rem}
h1{margin:0 0 .5rem;font-size:1.55rem;line-height:1.2;font-weight:650;letter-spacing:-.015em;color:#fff}
p{margin:0 0 1rem;color:#c3c8d2}
.btn{display:flex;align-items:center;justify-content:center;gap:.6rem;margin-top:1.6rem;padding:.8rem 1.1rem;border-radius:12px;
border:1px solid rgb(255 255 255/.14);background:#fef7ed;color:#10141d;font-weight:600;text-decoration:none}
.btn:hover{background:#fff}
.btn:focus-visible{outline:2px solid #d98b45;outline-offset:3px}
.fine{margin:1.4rem 0 0;font-size:.82rem;color:#8b92a3}
`;

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><meta name="color-scheme" content="dark"><title>${esc(title)} · zeusi</title>
<link rel="icon" href="/favicon.svg" type="image/svg+xml"><style>${PAGE_STYLE}</style></head>
<body><main>${LOGO_SVG}${body}</main></body></html>
`;
}

/** GET /app/signin: who may sign in is decided after GitHub; this page names no account and no workspace. */
export function signinPage(signedOut = false): string {
  return page('Sign in', `
<h1>${signedOut ? 'You are signed out' : 'See what Zeusi remembers'}</h1>
<p>Your notes as a constellation: the links between them, what changed lately, and how your syncs are doing.</p>
<a class="btn" href="${SIGNIN_GITHUB_PATH}">Continue with GitHub</a>
<p class="fine">Zeusi reads your GitHub login and verified email addresses to know which workspace is yours.</p>`);
}

/** A static notice (sign-in refused or not available). Says nothing about other accounts or workspaces. */
export function noticePage(title: string, text: string): string {
  return page(title, `
<h1>${esc(title)}</h1>
<p>${esc(text)}</p>
<a class="btn" href="${SIGNIN_PATH}">Back to sign-in</a>`);
}

export const NOTICES = {
  cancelled: { title: 'Sign-in cancelled', text: 'GitHub did not finish the sign-in. Nothing was opened.' },
  failed: { title: 'Sign-in failed', text: 'GitHub sign-in did not complete. Try again in a moment.' },
  unavailable: { title: 'Not available right now', text: 'Zeusi cannot open workspaces right now. Try again in a few minutes.' },
  disabled: { title: 'Access denied', text: 'This account cannot open the dashboard.' },
  signinOff: { title: 'Sign-in is not available', text: 'This Zeusi server has no GitHub sign-in configured.' },
} as const;

/** What the shell says about the session's workspace (never a workspace id). */
export function workspaceLabel(ws: WebWorkspace): string {
  return ws.kind === 'work' ? 'Sovra workspace' : ws.kind === 'personal' ? 'Your workspace' : 'No workspace yet';
}

export interface ShellView {
  /** The asset version (a content hash): /app/assets/<version>/... */
  version: string;
  /** The logout form's CSRF value for this session. */
  csrf: string;
  /** The signed-in GitHub login (shape-checked by GitHub sign-in: [A-Za-z0-9-]{1,39}). */
  login: string;
  workspace: WebWorkspace;
}

/** The header button that opens the intro again, and the intro dialog's name. */
export const INTRO_OPEN_LABEL = 'What is Zeusi?';

/** The intro's story panels (src/about.ts introPanels) and its connect step (INTRO_CONNECT). Parameters: tests pass hostile copy. */
export type IntroStory = ReadonlyArray<{ id: string; heading: string; lines: readonly string[] }>;
export type IntroConnect = { readonly heading: string; readonly text: string; readonly url: string; readonly linkLabel: string; readonly href: string };

/**
 * The first-run intro (docs/plans/2026-12-08-what-zeusi-is.md KTD4): a native modal <dialog>, closed in the markup, with
 * the story's panels (the sentences of WHAT_ZEUSI_IS by number) and the connect step. Every text is escaped here.
 * src/dashboard/intro.js opens it on this browser's first visit, or from the "What is Zeusi?" button, and steps it.
 */
export function introDialog(story: IntroStory = introPanels(), connect: IntroConnect = INTRO_CONNECT): string {
  const panels = [
    ...story.map((p) => ({ id: p.id, heading: p.heading, body: p.lines.map((l) => `<p>${esc(l)}</p>`).join('') })),
    {
      id: 'connect', heading: connect.heading,
      body: `<p>${esc(connect.text)}</p><p class="intro-url"><code>${esc(connect.url)}</code></p>`
        + `<p><a class="intro-link" href="${esc(connect.href)}" target="_blank" rel="noopener noreferrer">${esc(connect.linkLabel)}</a></p>`,
    },
  ];
  const sections = panels.map((p, i) => `<section class="intro-panel" data-panel="${esc(p.id)}" aria-labelledby="intro-h-${esc(p.id)}"${i === 0 ? '' : ' hidden'}>
<div class="intro-orb" aria-hidden="true"></div>
<h2 id="intro-h-${esc(p.id)}" tabindex="-1">${esc(p.heading)}</h2>
${p.body}
</section>`).join('\n');
  return `<dialog id="intro" aria-label="${esc(INTRO_OPEN_LABEL)}" data-step="0">
<div class="intro-top"><span class="intro-step" id="intro-step">1 of ${panels.length}</span><button type="button" class="ghost small" id="intro-skip">Skip</button></div>
<div class="intro-panels" aria-live="polite">
${sections}
</div>
<div class="intro-nav"><button type="button" class="ghost" id="intro-back" disabled>Back</button><span class="intro-dots" aria-hidden="true">${'<i></i>'.repeat(panels.length)}</span><button type="button" class="btn" id="intro-next">Next</button><button type="button" class="btn" id="intro-done" hidden>Done</button></div>
</dialog>`;
}

/** GET /app with a session: the empty frame app.js fills from /app/api, and the intro dialog (closed). No note data. */
export function shellPage(v: ShellView): string {
  const a = (name: string) => `/app/assets/${esc(v.version)}/${name}`;
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex"><meta name="color-scheme" content="dark"><meta name="referrer" content="no-referrer">
<title>Your memory · zeusi</title><link rel="icon" href="/favicon.svg" type="image/svg+xml">
<link rel="stylesheet" href="${a('app.css')}"><script type="module" src="${a('app.js')}"></script></head>
<body class="is-loading" data-workspace="${v.workspace.kind}">
<canvas id="sky" role="img" aria-label="Your notes as a constellation of linked stars"></canvas>
<header id="top">
  <a class="brand" href="${APP_PATH}" aria-label="Zeusi dashboard">${LOGO_SVG}</a>
  <span class="ws-label">${esc(workspaceLabel(v.workspace))}</span>
  <div class="search" role="search">
    <svg class="search-icon" viewBox="0 0 20 20" aria-hidden="true"><circle cx="8.5" cy="8.5" r="5.5" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M13 13l4.5 4.5" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>
    <input id="q" type="search" placeholder="Search your memory" autocomplete="off" spellcheck="false" aria-label="Search notes" aria-controls="results">
    <kbd class="kbd">/</kbd>
    <ol id="results" role="listbox" aria-label="Search results" hidden></ol>
  </div>
  <div class="account">
    <button type="button" class="ghost intro-open" id="intro-open" aria-haspopup="dialog" aria-controls="intro"><span class="intro-open-mark" aria-hidden="true">?</span><span class="intro-open-label">${esc(INTRO_OPEN_LABEL)}</span></button>
    <span class="who">@${esc(v.login)}</span>
    <form method="post" action="${LOGOUT_PATH}"><input type="hidden" name="csrf" value="${esc(v.csrf)}"><button type="submit" class="ghost">Sign out</button></form>
  </div>
</header>
<aside id="rail" aria-label="Sync health and legend"></aside>
<section id="horizon" aria-label="Timeline of recent changes"></section>
<aside id="drawer" aria-label="Note" hidden></aside>
<div id="state" role="status" aria-live="polite"></div>
<div id="tip" role="tooltip" hidden></div>
<nav id="sheet-tabs" aria-label="Panels"></nav>
${introDialog()}
</body></html>
`;
}
