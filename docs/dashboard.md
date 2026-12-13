# The memory dashboard (`/app`)

A signed-in web page on the hosted Zeusi origin that shows what Zeusi remembers: notes as a constellation (stars by
scope, folder clusters as nebulae, wiki-links as arcs), a 90-day timeline of changes and sync runs, sync health, search
and a note reader. Plan: `docs/plans/2026-12-03-memory-dashboard.md`. Hosting details (routes, limits, startup line):
`docs/hosting.md`, "Web dashboard".

**Status at this commit: in the code, not deployed.** It is on when the hosted server runs with OAuth on and finds the
bundle (startup line `dashboard on`). Nothing here was probed live.

## Who sees what

- **Sign-in:** GitHub only, through the same OAuth server and the same registered callback as MCP sign-in (a web
  sign-in transaction with its own `__Host-` binding cookie). No new GitHub client, scope or redirect URI.
- **Session:** cookie `__Host-zeusi_session` (HttpOnly, Secure, SameSite=Lax, Path=/). 8 h absolute, 1 h idle, at most
  2048 sessions, held in memory as HMACs of the ids (a restart signs everyone out). `POST /app/logout` (a CSRF value
  bound to the session) forgets it. The cookie opens nothing at `/mcp`, and an MCP bearer token opens nothing under
  `/app`.
- **Workspace:** chosen by the server at sign-in from its own records: a Sovra member gets the Sovra workspace;
  anyone else gets their existing personal workspace (looked up, never created by the dashboard). No parameter, header
  or cookie value selects it. No workspace yet: a "nothing here yet" page and no data.
- **Sealed workspaces:** the dashboard holds no key, so a sealed personal workspace shows "locked" with no count; a
  workspace whose encryption is changing shows "changing". Nothing is read in either case.

## How it reads

The same read gate as the MCP read tools, per request: the Sovra read login (`openWorkRead`) or the one read-route
rule for a personal workspace (`readRouteFor`), then `assertReadOnlySession` and a `READ ONLY` transaction that is
rolled back. No new store, table or migration.

The output wall (`src/mcp-wall.ts`) runs on exactly what is served: one verdict per note over its title, path, scope,
folder label, body (as served and in full) and every link target. A withheld note is gone everywhere (no star, no edge
to or from it, no timeline count, no search hit, no reader) and only counts as `withheld`. Search hits (heading and
snippet), sync-run strings and the health answer's scope rows are checked as served too.

| Route | Answer |
|---|---|
| `GET /app/api/graph` | Active notes, newest first, at most 5000 scanned; at most 2000 stars (the newest half, then the most linked), and the answer says when it capped. Per star: id, title, scope, folder cluster, last change, link count. Edges are resolved wiki-links (`storedNoteLinks`, then one resolver); unresolved targets are counted, not shown. No body text. |
| `GET /app/api/timeline` | Notes changed per day for the last 90 days and the sync runs in that window. |
| `GET /app/api/health` | Last good sync (the vault importer when it exists), the last run's counts, sources, note totals, active notes per scope, and quarantined items over 30 days. Quarantine figures come from `ingest_runs.counts`: the read roles cannot read `zeusi.quarantine`. Badge: green under 26 h since the last good sync, amber under 72 h, red beyond or when the last run failed. |
| `GET /app/api/search?q=` | The MCP search function with no embeddings client (lexical), at most 20 hits, one per note, snippets of at most 240 characters. `q` is 1 to 200 characters and is not echoed back. |
| `GET /app/api/note?id=` | One note: title, path, scope, folder, dates, body (at most 100,000 characters, `body_truncated` says when cut), its resolved links and up to 50 notes that link to it. |

## The page

`src/dashboard/` holds the whole bundle: `app.js`, `sky.js` (the canvas constellation and its layout),
`markdown.js` (the note renderer), `intro.js` (the first-run intro's controller) and `app.css`. It is served from
memory under a content version (`/app/assets/<version>/<file>`), only with a session. No build step, no third-party
script, font, image or request: the only fetches go to `/app/api/*` on the same origin, and the shell's CSP allows
nothing else. The only thing the page keeps in the browser is the intro's "seen" flag (below).

- Notes render through `markdown.js`, which returns a tree of known tags. `app.js` builds DOM from it with
  `textContent` only: markup in a note shows as text, links are http(s) only and open in a new tab with `rel="noopener noreferrer nofollow"`,
  images show their alt text and load nothing, `[[wiki links]]` open the linked note when it resolves.
- Keyboard: `/` search, `Esc` close, arrows move between linked stars, `+` / `-` / `0` zoom and fit. Reduced motion
  shows a settled layout with no animation.
- Phone: the sky fills the screen; Timeline and Health are bottom sheets; the reader is a sheet over the sky.
- Scopes: the bundle names only Sovra, Northbank product and Personal (`sky.js`). Notes in any other scope are still
  drawn, counted and readable, in a neutral colour, and their scope shows as "Other".
- **First-run intro** (`docs/plans/2026-12-08-what-zeusi-is.md`): on the first visit in a browser, a dialog with four
  short panels opens over the page: what Zeusi is, what it does for you, how your AI assistants use it, and the next
  step (connect an assistant: the server address and a link to the site's connect steps). The first three panels are
  the sentences of `WHAT_ZEUSI_IS` in `src/about.ts`, the same text every connected assistant gets; the first panel
  carries the why (each AI assistant keeps its own memory; Zeusi is one shared memory, so you can stop repeating
  yourself). The shell renders it (escaped, closed); `intro.js` opens it, steps it (Next and Back, the arrow keys,
  Skip, Done, Escape), moves focus in and back, and keeps one flag in this browser's local storage:
  `zeusi:intro-seen:v1` = `1`, set before the intro opens by itself, so it opens by itself only once per browser (not
  per account: a new browser or cleared storage shows it again). When storage is blocked or full it never opens by
  itself. The "What is Zeusi?" button in the top bar (a "?" on a phone) opens it at any time. While it is open, the
  page's own keys do nothing. No route, cookie or table was added for it. The storage never leaves `intro.js`:
  `app.js` imports only `createIntro`, which reads the storage itself, and no other bundle file may name it. The intro
  is optional: `app.js` starts loading the data first, and if the intro's markup is missing or the browser cannot show
  the dialog, the dashboard loads all the same.

## Screenshots (local, invented data only)

`scripts/dashboard-shots.ts` runs the real hosted handler over HTTPS on 127.0.0.1 against PGlite with the invented
vault from `test/helpers/dashboard-fixture.ts` (258 notes in 9 folder clusters across two scopes, plus withheld-class
rows that must never show), signs in through the real `/app/signin/github` flow against the tests' fake GitHub, and
saves PNGs and `checks.json`. The browser resolves no host but 127.0.0.1 and every off-origin request is aborted and
listed. The views are shot in a browser that has seen the first-run intro; the intro is shot in fresh browsers (each
panel at 1440x900 and 390x844, then the dashboard on the next load), with its keys, focus and flag checked in the page.

```sh
PLAYWRIGHT_DIR=<a directory with node_modules/playwright> node scripts/dashboard-shots.ts <out-dir>
```

Never point it at real data.

## Tests

- `test/dashboard-gate.test.ts`: anonymous and expired sessions, the cookie at `/mcp`, a bearer (an MCP token or the
  session id) at `/app/api`, the workspace by parameter, header or cookie, a disabled workspace with a warm cache, CSRF
  on logout, limits (and a limiter error: 429), headers and the exact CSP, `/mcp` unchanged.
- `test/dashboard-data.test.ts`: withheld notes, edges, search hits and the reader; a note or a chunk heading
  rewritten after the index was built (the reader and search re-check it); a folder label or a scope that trips the
  check; deleted notes; locked and changing workspaces; link resolution; the invented screenshot vault through every
  route without a withheld token.
- `test/dashboard-bundle.test.ts`: hostile markdown, what the bundle may contain, the copy (overclaim guard, and no
  claim beyond what the dashboard itself withholds), the scope names, asset loading, and the Dockerfile line that ships
  the bundle.
- `test/dashboard-intro.test.ts`: the intro in the shell (from `src/about.ts`, escaped, closed, no CSP change), its
  one browser flag, the controller against fakes (first visit only, blocked storage, steps, focus, keys), and how
  `app.js` wires it.

## Not in this version

Unlocking a sealed workspace from the page, writing from the page, a Sovra member viewing their own personal
workspace (a member always gets the Sovra workspace), sharing.
