// The web dashboard's HTTP routes under /app (docs/plans/2026-12-03-memory-dashboard.md KTD1, KTD3, U3). Mounted by
// src/mcp-hosted.ts next to the OAuth routes; /mcp is untouched.
//
//   GET  /app                 the app shell with a session; else 302 to /app/signin. No note data in it.
//   GET  /app/signin          the sign-in page (static: names no account, no workspace, no count).
//   GET  /app/signin/github   starts GitHub sign-in through the OAuth server (src/mcp-oauth.ts startWebSignin).
//   GET  /app/assets/<v>/<f>  the static bundle (src/dashboard/), session only, immutable, exact names only.
//   GET  /app/api/{graph,timeline,health,search,note}   JSON (src/dashboard-data.ts), session only: else a bare 401.
//   POST /app/logout          forgets the session (form CSRF value bound to it), clears the cookie.
//
// Auth: ONLY the __Host-zeusi_session cookie (src/dashboard-session.ts). No Authorization header is read here, so an
// MCP bearer token opens nothing under /app; and /mcp reads only the Authorization header, so the cookie opens nothing
// there. The workspace comes from the session (the server's records at sign-in), never from a parameter, header or
// cookie value: the API reads exactly `q` (search) and `id` (note), nothing else.
//
// Limits (the /mcp limiter family, src/rate-limit.ts): every /app request per client IP, every API call per session as
// well; over a limit (or if the limiter throws: fail closed) HTTP 429 + Retry-After, nothing read. A cross-site API
// call or logout (Sec-Fetch-Site other than same-origin / none) is refused.
//
// Headers: pages and the shell carry a strict CSP (src/dashboard-pages.ts), X-Frame-Options DENY, nosniff,
// Referrer-Policy no-referrer, no-store; the API adds `default-src 'none'; frame-ancestors 'none'` and no-store.

import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { readBody } from './http-body.ts';
import type { ErrorClass } from './mcp-log.ts';
import { SlidingWindowLimiter } from './rate-limit.ts';
import type { DashboardAnswer, DashboardData } from './dashboard-data.ts';
import { APP_PATH, LOGOUT_PATH, NOTICES, noticePage, SHELL_CSP, shellPage, SIGNIN_GITHUB_PATH, SIGNIN_PATH, signinPage } from './dashboard-pages.ts';
import { CLEAR_SESSION_COOKIE, sendPage, type DashboardSessions, type WebSession } from './dashboard-session.ts';

export const API_PREFIX = '/app/api/';
export const ASSETS_PREFIX = '/app/assets/';
/** The bundle's files: exactly these names are served (src/dashboard/). intro.js: the first-run intro's controller. */
export const ASSET_FILES = ['app.js', 'sky.js', 'markdown.js', 'intro.js', 'app.css'] as const;

export interface DashboardLimits {
  /** Every /app request per client IP per minute. */
  perIp: number;
  /** API calls per session per minute. */
  perSession: number;
}
export const DASHBOARD_LIMITS: DashboardLimits = { perIp: 240, perSession: 120 };
export const MAX_QUERY_CHARS = 200;
const MAX_LOGOUT_BYTES = 4096;
const LOGOUT_TIMEOUT_MS = 10_000;

export interface AssetBundle {
  /** A content hash of every file: the path segment that makes the URLs immutable. */
  version: string;
  files: ReadonlyMap<string, { body: Buffer; type: string }>;
}

const TYPES: Record<string, string> = { js: 'text/javascript; charset=utf-8', css: 'text/css; charset=utf-8' };

/**
 * The bundle from src/dashboard (a checkout or a local dist/) or /app/dashboard (the Fly image: the Dockerfile copies the
 * files). null when a file is missing: the dashboard then answers 503 and /mcp is unaffected.
 */
export function loadAssets(dirs?: readonly string[]): AssetBundle | null {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = dirs ?? [join(here, '..', 'dashboard'), join(here, 'dashboard'), join(here, '..', 'src', 'dashboard')];
  for (const dir of candidates) {
    try {
      const files = new Map<string, { body: Buffer; type: string }>();
      const h = createHash('sha256');
      for (const name of ASSET_FILES) {
        const body = readFileSync(join(dir, name));
        h.update(name).update('\0').update(body);
        files.set(name, { body, type: TYPES[name.slice(name.lastIndexOf('.') + 1)]! });
      }
      return { version: h.digest('hex').slice(0, 16), files };
    } catch {
      // the next location
    }
  }
  return null;
}

export interface DashboardOptions {
  sessions: DashboardSessions;
  data: DashboardData;
  /** Start GitHub sign-in (the OAuth server's startWebSignin). Unset (OAuth off): the sign-in page says it is not available. */
  signin?: ((req: IncomingMessage, res: ServerResponse, ip: string) => Promise<ErrorClass | null>) | undefined;
  /** The static bundle; null: every /app route answers 503 (default: loadAssets()). */
  assets?: AssetBundle | null | undefined;
  limits?: Partial<DashboardLimits> | undefined;
  now?: (() => number) | undefined;
}

/** Counts for the hosted request log (never text). */
export interface DashboardLogCounts {
  hits: number | null;
  withheld: number | null;
  redacted: number | null;
}

export interface Dashboard {
  /** Answer one /app request; returns the log error class (null on success). Never throws for a bad request. */
  handle(path: string, req: IncomingMessage, res: ServerResponse, ip: string, log: (c: DashboardLogCounts) => void): Promise<ErrorClass | null>;
}

const API_HEADERS = {
  'cache-control': 'no-store', pragma: 'no-cache', 'content-type': 'application/json; charset=utf-8', 'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer', 'x-frame-options': 'DENY', 'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
} as const;

function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>, extra: Record<string, string> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { ...API_HEADERS, ...extra });
  res.end(JSON.stringify(body));
}

/** A bare status (no body, no hint), with the API headers. */
function bare(res: ServerResponse, status: number, extra: Record<string, string> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { ...API_HEADERS, ...extra, 'content-length': '0' });
  res.end();
}

function redirect(res: ServerResponse, status: 302 | 303, location: string, extra: Record<string, string | string[]> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, { 'cache-control': 'no-store', pragma: 'no-cache', 'referrer-policy': 'no-referrer', ...extra, location });
  res.end();
}

/** Single-valued query parameters; null when any key repeats. */
function query(req: IncomingMessage): Map<string, string> | null {
  const out = new Map<string, string>();
  for (const [k, v] of new URL(req.url ?? '/', 'http://x').searchParams) {
    if (out.has(k)) return null;
    out.set(k, v);
  }
  return out;
}

/** A same-origin request (or a direct navigation): Sec-Fetch-Site absent, same-origin or none. */
function sameSite(req: IncomingMessage): boolean {
  const s = req.headers['sec-fetch-site'];
  return s === undefined || s === 'same-origin' || s === 'none';
}

export function createDashboard(o: DashboardOptions): Dashboard {
  const limits: DashboardLimits = { ...DASHBOARD_LIMITS, ...(o.limits ?? {}) };
  const limiter = new SlidingWindowLimiter({ maxKeys: 8192 });
  const now = o.now ?? Date.now;
  const assets = o.assets === undefined ? loadAssets() : o.assets;

  /** Count one event against every key, or answer 429 (fail closed: a limiter error is a 429 too). */
  function limited(checks: Array<[string, number]>): number {
    try {
      const t = now();
      const retry = Math.max(0, ...checks.map(([k, lim]) => limiter.retryAfter(k, lim, 1, t)));
      if (retry > 0) return retry;
      for (const [k] of checks) limiter.add(k, 1, t);
      return 0;
    } catch {
      return 60;
    }
  }

  function shell(res: ServerResponse, s: WebSession, head: boolean): void {
    const html = shellPage({ version: assets!.version, csrf: o.sessions.csrf(s), login: s.login, workspace: s.workspace });
    if (res.headersSent) return;
    res.writeHead(200, {
      'cache-control': 'no-store', pragma: 'no-cache', 'content-type': 'text/html; charset=utf-8', 'content-security-policy': SHELL_CSP,
      'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
    });
    res.end(head ? undefined : html);
  }

  async function api(name: string, req: IncomingMessage, res: ServerResponse, s: WebSession, log: (c: DashboardLogCounts) => void): Promise<ErrorClass | null> {
    const q = query(req);
    if (!q) {
      sendJson(res, 400, { error: 'bad_request' });
      return 'bad_request';
    }
    let a: DashboardAnswer;
    switch (name) {
      case 'graph':
        a = await o.data.graph(s.workspace);
        break;
      case 'timeline':
        a = await o.data.timeline(s.workspace);
        break;
      case 'health':
        a = await o.data.health(s.workspace);
        break;
      case 'search': {
        const text = (q.get('q') ?? '').trim();
        if (text === '' || [...text].length > MAX_QUERY_CHARS) {
          sendJson(res, 400, { error: 'bad_request' });
          return 'bad_request';
        }
        a = await o.data.search(s.workspace, text);
        break;
      }
      case 'note': {
        const id = q.get('id') ?? '';
        if (!/^[1-9][0-9]{0,14}$/.test(id)) {
          sendJson(res, 400, { error: 'bad_request' });
          return 'bad_request';
        }
        a = await o.data.note(s.workspace, Number(id));
        break;
      }
      default:
        bare(res, 404);
        return 'bad_request';
    }
    log({ hits: a.hits, withheld: a.withheld, redacted: a.secretWithheld });
    sendJson(res, a.status, a.body);
    return a.status >= 500 ? 'not_configured' : null;
  }

  async function logout(req: IncomingMessage, res: ServerResponse, s: WebSession | null): Promise<ErrorClass | null> {
    if (req.method !== 'POST') {
      sendPage(res, 405, noticePage('Unsupported request', 'Use the Sign out button.'), { allow: 'POST' });
      return 'bad_request';
    }
    const ct = String(req.headers['content-type'] ?? '').split(';')[0]!.trim().toLowerCase();
    if (!sameSite(req) || ct !== 'application/x-www-form-urlencoded') {
      sendPage(res, 403, noticePage('Not signed out', 'This sign-out did not come from the dashboard.'));
      return 'forbidden';
    }
    const raw = await readBody(req, MAX_LOGOUT_BYTES, LOGOUT_TIMEOUT_MS);
    if (raw === 'timeout' || raw === null) {
      sendPage(res, raw === null ? 413 : 408, noticePage('Not signed out', 'The request was not valid.'), { connection: 'close' });
      if (raw === 'timeout') req.destroy();
      return raw === null ? 'payload_too_large' : 'bad_request';
    }
    const f = new URLSearchParams(raw.toString('utf8'));
    if (s && (f.getAll('csrf').length !== 1 || !o.sessions.csrfOk(s, f.get('csrf') ?? undefined))) {
      sendPage(res, 403, noticePage('Not signed out', 'This sign-out did not come from the dashboard.'));
      return 'forbidden';
    }
    if (s) o.sessions.end(s);
    redirect(res, 303, `${SIGNIN_PATH}?out=1`, { 'set-cookie': CLEAR_SESSION_COOKIE });
    return null;
  }

  return {
    async handle(path, req, res, ip, log) {
      const isApi = path.startsWith(API_PREFIX);
      const retryIp = limited([[`app:ip:${ip}`, limits.perIp]]);
      if (retryIp > 0) {
        if (isApi) sendJson(res, 429, { error: 'rate_limited' }, { 'retry-after': String(retryIp) });
        else sendPage(res, 429, noticePage('Slow down', 'Too many requests. Try again in a minute.'), { 'retry-after': String(retryIp) });
        return 'rate_limited';
      }
      if (!assets) {
        if (isApi) sendJson(res, 503, { error: 'not_configured' });
        else sendPage(res, 503, noticePage(NOTICES.unavailable.title, NOTICES.unavailable.text));
        return 'not_configured';
      }
      const method = req.method ?? 'GET';
      const getLike = method === 'GET' || method === 'HEAD';
      if (path === SIGNIN_PATH) {
        if (!getLike) {
          sendPage(res, 405, noticePage('Unsupported request', 'Open the sign-in page.'), { allow: 'GET, HEAD' });
          return 'bad_request';
        }
        if (o.sessions.get(req)) {
          redirect(res, 302, APP_PATH);
          return null;
        }
        sendPage(res, 200, o.signin ? signinPage(query(req)?.get('out') === '1') : noticePage(NOTICES.signinOff.title, NOTICES.signinOff.text));
        return null;
      }
      if (path === SIGNIN_GITHUB_PATH) {
        if (!o.signin) {
          sendPage(res, 503, noticePage(NOTICES.signinOff.title, NOTICES.signinOff.text));
          return 'not_configured';
        }
        return o.signin(req, res, ip);
      }
      const s = o.sessions.get(req);
      if (path === LOGOUT_PATH) return logout(req, res, s);
      if (path === APP_PATH || path === `${APP_PATH}/`) {
        if (!getLike) {
          sendPage(res, 405, noticePage('Unsupported request', 'Open the dashboard.'), { allow: 'GET, HEAD' });
          return 'bad_request';
        }
        if (!s) {
          redirect(res, 302, SIGNIN_PATH);
          return 'unauthorized';
        }
        shell(res, s, method === 'HEAD');
        return null;
      }
      if (isApi) {
        if (!s) {
          bare(res, 401);
          return 'unauthorized';
        }
        if (method !== 'GET') {
          bare(res, 405, { allow: 'GET' });
          return 'bad_request';
        }
        if (!sameSite(req)) {
          bare(res, 403);
          return 'forbidden';
        }
        const retry = limited([[`app:session:${s.key}`, limits.perSession]]);
        if (retry > 0) {
          sendJson(res, 429, { error: 'rate_limited' }, { 'retry-after': String(retry) });
          return 'rate_limited';
        }
        try {
          return await api(path.slice(API_PREFIX.length), req, res, s, log);
        } catch {
          sendJson(res, 503, { state: 'unavailable' });
          return 'internal';
        }
      }
      if (path.startsWith(ASSETS_PREFIX)) {
        if (!s) {
          bare(res, 401);
          return 'unauthorized';
        }
        if (!getLike) {
          bare(res, 405, { allow: 'GET, HEAD' });
          return 'bad_request';
        }
        const rest = path.slice(ASSETS_PREFIX.length).split('/');
        const f = rest.length === 2 && rest[0] === assets.version ? assets.files.get(rest[1]!) : undefined;
        if (!f) {
          bare(res, 404);
          return 'bad_request';
        }
        if (res.headersSent) return null;
        res.writeHead(200, {
          'content-type': f.type, 'content-length': String(f.body.length), 'cache-control': 'private, max-age=31536000, immutable',
          'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
        });
        res.end(method === 'HEAD' ? undefined : f.body);
        return null;
      }
      bare(res, 404);
      return 'bad_request';
    },
  };
}
