# zeusi.ai landing page

Static HTML + CSS for the zeusi.ai landing page, plus two small same-origin scripts (`connect.js`, `wow.js`) that only enhance it. No build step, no tracking, no third-party requests (the film and its poster are same-origin files).

**Live at <https://zeusi.ai>.** The site is deployed to Vercel as static files straight from `site/` (no build step). This `README.md` is not uploaded.

## Deploy order: the MCP server first, then the site

**Deploy the MCP server (with workspace writes on) before the site, never the site first.** The site quotes the server word for word, so a site that goes live ahead of its server promises text the server does not send yet:

1. Deploy the MCP server release this site matches, with workspace writes on (filling enabled). The startup strip (`#first-run-demo`) shows the "filling on" reply (form B: "Want me to fill your memory now? I'll show a preview first."). With writes off the server sends the read-only reply (form A), and the strip would not match. The welcome's "another user's Zeusi sign-in cannot read it" also ships with that server release; until then the live server still sends the older wording.
2. Smoke-check on a brand-new account: `zeusi_startup` returns the same `message` and `welcome` as the strip (`test/site-terminal.test.ts` runs the same check against the real handler in CI).
3. Then deploy the site.

## Open it locally

```sh
npx serve site            # or: python3 -m http.server 8080 --directory site
```

Opening `site/index.html` directly in a browser also works.

## Files

- `index.html`: hero (the logo strip; then the film, a full-bleed 16:9 band that starts playing at once because it is the first thing on screen; directly under the picture a clear controls strip with the one "Connect your AI" button, "Watch with sound" and "Pause preview"; then the words in two columns: the headline on the left, the owner-approved supporting line, the three subhead sentences and a secondary "View on GitHub" button (https://github.com/Sovra-GmbH/zeusi-public, new tab, rel=noopener) on the right, stacked on a phone. The film carries its own captions, so no control or text is ever laid over the picture), the `#first-run-demo` startup terminal, the `#connect` section, the `#first-5-minutes` guide, the `#remembers` example cards and the `#about` section.
  - **Connect your AI**: one line on MCP (the open standard for AI connectors), the server URL `https://mcp.zeusi.dev/mcp` in a large field with a Copy button, and an app picker with exact steps for Grok Bot (first, and selected by default), Claude (web & Desktop), Claude Code, ChatGPT, Cursor, VS Code, Gemini CLI and any MCP client. For every app except Grok Bot, the steps and UI labels come from that vendor's official docs (listed in `docs/hosting.md`, "OAuth for MCP clients"). For Grok Bot, x.ai's docs describe two ways to add a server by URL: ask a Bot in chat, or, in the desktop app, **Add a custom connector** under **Connect apps** (type **Remote HTTPS**, then the **Server URL**). The site shows the chat path, in its own words. Grok Bot has no row of its own in that list, but a production sign-in through the chat path worked on 22 Nov 2026: Grok Bot registered itself (DCR) with the same two redirect URIs as the Cursor row, which Zeusi already accepts (details in `docs/mcp.md`, "Any MCP client / Grok Bot"). Then "What happens when you sign in" (any GitHub account; most get their own empty personal workspace, and a Sovra member picks the Sovra team workspace or their personal workspace; Zeusi shows which app asks and where access goes; team-workspace access is always read-only, and a personal workspace can also be written into: filling your memory is only after a preview you approve, and a nightly sync you set up adds, updates and removes the listed notes with no preview step) and three example prompts.
  - Client names are plain text; no vendor logos. No token (only the `$ZEUSI_READ_TOKEN` placeholder), database host or infrastructure id, and no local `dist/mcp.js` path.
  - The steps assume the "any client" OAuth release of the hosted server is deployed; deploy the site after it.
  - **Your first 5 minutes** (`#first-5-minutes`): five numbered steps: add the one URL as a connector (the app steps above), sign in with GitHub (no invite; your own empty workspace, which another user's Zeusi sign-in cannot read; if Zeusi asks which workspace to use, pick the personal one), "Run zeusi_startup" (you see "Hello, I'm Zeusi"), "What can Zeusi do?" (reads `zeusi://about`), and "Fill your memory" (preview first, nothing saved until you say yes; how a rule and a decision come about; never paste secrets or private client details). The wording follows the welcome in `src/about.ts`; `test/site.test.ts` pins both. Deploy the site after the server release that serves the welcome.
- **Footer** (every page): the operator line "Zeusi is run by Sovra GmbH, Cham, Switzerland." and links to `/privacy`, `/terms` and `/security`. Same markup on all four pages (the current page carries `aria-current="page"`).
- `privacy/index.html`, `terms/index.html`, `security/index.html`: the Privacy, Terms and Security pages, served at `https://zeusi.ai/privacy`, `/terms` and `/security`. Each is a directory index on purpose: Vercel serves `site/<page>/index.html` at `/<page>` from the static files with no `vercel.json` and no project setting (a flat `privacy.html` would answer only at `/privacy.html` without `cleanUrls`). They use `../styles.css` and `../favicon.svg`, no script. The draft status was removed on Privacy and Terms by owner decision (21 Nov 2026): the visible "Draft — under review" line and the "Draft" at the start of their meta descriptions are gone, and `test/site-pages.test.ts` fails if the word "draft" comes back in any page's title, meta description or visible text. The earlier open questions (an EU representative, contracts and transfers, retention, Fly.io disk snapshots, and pre-delete database copies) are answered with the current facts on the Privacy page (3 December 2026). The legal wording uses the owner's defaults of 21 Nov 2026 and, on Privacy, the structure and wording of counsel's v0.1 privacy-policy template, cut down to what Zeusi does. Facts are sourced from the code, the live servers, sovra.ch and the owner's Neon read; `test/site-pages.test.ts` pins the footer, the routing, the no-name / wall / over-claim / no-pricing checks on every page and the facts the pages quote. On that topic they carry only the landing page's one allowed negative sentence (`test/helpers/overclaim.ts`), with the owner's TODO HTML comment beside it on Privacy and Security (the one exact exemption in that file; replace it only after the owner approves new wording).
- `connect.js`: progressive enhancement, loaded with `defer`. Shows the Copy buttons (Clipboard API, with a select-the-text fallback; "Copied" is announced through an `aria-live` region) and turns the stacked panels into WAI-ARIA tabs (roving tabindex; Left / Right / Home / End). No network, no `innerHTML`, no `eval`. Without it, every panel shows with its own heading and the URL and commands stay selectable.
- `wow.js`: progressive enhancement, loaded with `defer` (no request of its own, no `innerHTML`, no `eval`):
  - **Film** (`#film`): see "The hero film" below.
  - **Startup terminal** (`#first-run-demo`): the static `<pre class="term-full">` shows your request, a summary of three fields of the reply (`workspace`, `empty`, `rules_served`), and then the `message` and `welcome` of the server's `zeusi_startup` reply for a brand-new, empty personal workspace with filling on, copied word for word and line for line. The reply has more fields, which the strip does not show; the lead above the strip says so. It is the text screen readers read and it reserves the box size. On scroll-in, `wow.js` types the same lines into an `aria-hidden` overlay; under `prefers-reduced-motion` nothing is typed. `test/site-terminal.test.ts` boots the real hosted handler and fails if the site drifts from the live reply: when the server wording changes, regenerate the lines (one `<span class="tl">` per line, rendering rule in `test/helpers/site-terminal.ts`).
  - **Paw prints**: a light trail behind a mouse or pen anywhere on the page; on touch, every tap (not a scroll) flashes one paw with a soft amber glow at the tap point. Never under reduced motion. Every listener is passive and only reads the event, so taps, links, focus and scrolling work as before. One fixed, `pointer-events: none`, `aria-hidden` layer; at most 12 prints, each removed when its fade ends.
  - **What Zeusi remembers** (`#remembers`): three example cards (decision, lock, source), visibly labelled "Example — not real data". Values are the server's own documented examples (`src/about.ts` `DECISION_EXAMPLE_*`, `RULE_EXAMPLE_*`) and the field names are the wire names. They flip in on scroll; without JS or under reduced motion they are simply shown.
- `test/site.test.ts` pins the labels, the URL, the steps per app, the script rules and the secret-free posture.
- `styles.css`: all styles. System font stack, no web fonts.
- `logo.svg`: the zeusi wordmark (cat-ear mark on the i), redrawn from the light mockup. Strokes use `currentColor`; the file defaults to forest green `#4f5d42` for light surfaces. The page inlines the same paths and colours them cream `#fef7ed` on the dark hero.
- `favicon.svg`: the eared "i" from the wordmark on the hero navy. The hosted MCP server serves the same file at `https://mcp.zeusi.dev/favicon.svg`.
- `logo-512.png`: the same mark rasterized at 512×512 (RGBA, transparent rounded corners, cream `#fef7ed` on navy `#10141d`). Used as the connector / plugin listing icon. Live at `https://zeusi.ai/logo-512.png` and at `https://mcp.zeusi.dev/favicon.png`.
- `.well-known/mcp-registry-auth`: the public HTTP proof for the official MCP Registry domain `zeusi.ai` (text/plain, no redirect). Live at `https://zeusi.ai/.well-known/mcp-registry-auth`. It holds only the public key record; the matching private key is not in this repo.
- `assets/film/`: the five film files (poster, the muted 24-second loop as WebM, MP4 and a light 720p MP4 for phones, the 40-second film with sound); see "The hero film" below.

## The hero film

The film (made with GPT-6.3 Astra, 12 Dec 2026) is in `site/assets/film/` (five files), all plain same-origin static files. **The one config point** is the `data-*-src` attributes on the `#film` element in `index.html`:

```html
<div class="film" id="film"
     data-poster-src="assets/film/zeusi-hero-poster.jpg"
     data-loop-mp4-small-src="assets/film/zeusi-hero-web-720p.mp4"
     data-loop-webm-src="assets/film/zeusi-hero-web.webm"
     data-loop-mp4-src="assets/film/zeusi-hero-web.mp4"
     data-sound-src="assets/film/zeusi-hero-x.mp4"
     data-captions-src="" data-captions-lang="en" data-captions-label="English">
```

| Attribute | File | What it does |
|---|---|---|
| `data-poster-src` | `zeusi-hero-poster.jpg` (1920×1080, the film's first frame, ~220 KB) | The poster of both videos. The visible `<img class="film-poster">` uses the same path, eager and `fetchpriority="high"`, and `index.html` preloads it: it is the first thing on screen. `test/site.test.ts` checks the paths agree. |
| `data-loop-mp4-small-src` | `zeusi-hero-web-720p.mp4` (H.264, 1280×720, 3.9 MB, muted) | The preview for phones: listed first with `media="(max-width: 820px)"`. |
| `data-loop-webm-src` | `zeusi-hero-web.webm` (VP9, 1080p, 5.5 MB, muted) | The muted looping preview on larger screens. |
| `data-loop-mp4-src` | `zeusi-hero-web.mp4` (H.264, 1080p, 7.4 MB, muted) | The preview's fallback for browsers without WebM. |
| `data-sound-src` | `zeusi-hero-x.mp4` (H.264 + AAC, 1080p, 40 s, 24 MB) | The film with sound (also cut for X). **Loaded only when "Watch with sound" is pressed**, never on page load, on scroll or during the preview. Empty = no button, "Film coming soon". |
| `data-captions-src` (optional) | a `.vtt` | Captions for the film with sound; `data-captions-lang` / `data-captions-label` name it. Empty today (the film burns its captions into the picture). |

All paths must be same-origin relative paths under `assets/film/`; `test/site.test.ts` pins them and refuses any absolute, `//` or third-party URL on `#film`.

**The film with sound is a static file, not a Blob object.** Until 12 Dec 2026 the 70-second explainer was served from a public Vercel Blob object, because a same-origin Vercel **rewrite** to it let the CDN cache one byte-range slice (no `Vary: Range`) and replay it for every later Range request (`206 Content-Range: bytes 0-1/39406821`), so iOS Safari rejected `play()` with `NotSupportedError` and desktop Chrome broke the same way. **A same-origin rewrite or proxy to Blob must not ship** (no `vercel.json` rewrite, no edge proxy): `test/site.test.ts` fails if any deploy config appears in `site/`. A file in `site/` served directly by Vercel answers every Range exactly, so the new film needs no Blob host. The old Blob object stays where it is; nothing deletes it. **After a deploy, check:** on an iPhone (or Playwright WebKit iPhone emulation) and in desktop Chromium, press "Watch with sound" and confirm the film plays with sound past the first seconds, and that a `Range: bytes=0-1` request to `/assets/film/zeusi-hero-x.mp4` answers `206` with `Content-Range: bytes 0-1/<size>`.

**Swapping a film file:** replace the file in `site/assets/film/` with a new one **under the same name** (drop-in; no HTML change). Keep the poster 1920×1080 (or change the `<img>` `width`/`height`) so nothing shifts. A new name means changing the attribute (and, for the poster, the `<img>` `src` and the preload) and the file list in `test/site.test.ts`. The 24 MB film stays a normal git file (under GitHub's 100 MB limit; no Git LFS).

**Deploy the film after the server too:** see "Deploy order" above (the MCP server with workspace writes on first, then the site).

How it behaves (`wow.js`, section 1):

- **Layout:** the picture is a 16:9 box (`.film-frame`, reserved by `aspect-ratio`, `object-fit: contain`, never cropped), as wide as the screen allows but no taller than what leaves room for the logo strip above and the controls strip below on the first screen. The controls strip (`.film-bar`) sits **under** the picture, never over it, because the film has its own captions.
- **Before anything is played:** the poster shows (and is preloaded). No video file is requested: there is no `<video>` in the markup and no preload of a film file.
- **Muted preview:** a `<video muted loop playsinline preload="none">` with `<source>` children (phone MP4 for `max-width: 820px`, then WebM, then MP4), made as soon as the film is at least 35% on screen (immediately on load: it is above the fold) AND `prefers-reduced-motion` is not set AND the browser does not ask to save data. It pauses when the film leaves the screen. It never carries the film with sound. While it runs, a "Pause preview" / "Play preview" button is always visible in the controls strip (WCAG 2.2.2); a preview the user paused stays paused when the film scrolls back in. If the preview cannot load, it is removed and the poster stays.
- **"Watch with sound":** does not unmute the preview (the preview is a short loop, not the film). It stops and removes the preview and makes a second `<video>` whose `src` is `data-sound-src`, so the 24 MB file is requested for the first time then. It plays with sound and native controls, gets focus, and "Playing the film with sound." is announced. The "Connect your AI" button stays in the strip. If the film cannot load, "The film could not be loaded." is shown and announced.
- **Style:** "Connect your AI" is the one primary (orange) button in the hero; "Watch with sound", "Pause preview" and "View on GitHub" are secondary (dark fill, orange outline). On a phone the three controls stack at full width under the picture.
- **Reduced motion / Save-Data:** no preview at all; the poster and "Watch with sound" show; the film with sound still loads only on the button.
- **Without JavaScript:** the poster and "Turn on JavaScript to play the film." show; no media request.

## Content Security Policy

No deploy config is shipped for the site (and none may rewrite the film to Blob; see "The hero film"). The page works under:

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; media-src 'self'; font-src 'none';
connect-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
```

(no inline script, inline handler, `eval`, or `style=` attribute; `wow.js` sets only CSS custom properties through the CSSOM, which `style-src 'self'` allows).
