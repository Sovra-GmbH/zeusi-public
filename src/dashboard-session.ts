// Web dashboard sessions (docs/plans/2026-12-03-memory-dashboard.md KTD1, KTD2).
//
//   sign-in   GitHub only, through the OAuth server's one GitHub callback (src/mcp-oauth.ts startWebSignin /
//             webCallback): the same exchange, identity check and Sovra member rule as an MCP sign-in. webSignin()
//             below is what runs after it: it decides the workspace and mints the session.
//   workspace ONLY from the server's own records, never from the request: a Sovra member reads `work`; anyone else
//             reads their OWN personal workspace, found in the catalog by GitHub user id (TenantSignup.lookup). The
//             dashboard never creates a workspace: no workspace yet is a state of its own (`none`), with no data.
//             A disabled workspace refuses the sign-in.
//   session   a random 256-bit id in the __Host-zeusi_session cookie (HttpOnly, Secure, SameSite=Lax, Path=/). The
//             server keeps only an HMAC of it (a per-process random key), in memory: 8 h absolute, 1 h idle, at most
//             MAX_SESSIONS (the oldest goes first). A restart signs everyone out. Logout forgets it.
//   not MCP   the session is not an MCP access token: /mcp reads only the Authorization header, and /app/api reads only
//             this cookie (src/dashboard-routes.ts). Neither accepts the other.
//
// Never logged: the session id, its HMAC, the GitHub token. The sign-in audit (action `web`) records the outcome and
// the workspace bound, like every other sign-in step (src/signin-audit.ts).

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { ErrorClass } from './mcp-log.ts';
import type { GithubIdentity } from './mcp-oauth-github.ts';
import type { TenantSignup, WebSignin } from './mcp-oauth.ts';
import { APP_PATH, NOTICES, noticePage, PAGE_CSP } from './dashboard-pages.ts';
import { WORK_TENANT, TENANT_ID_RE } from './tenant-ddl.ts';

export const SESSION_COOKIE = '__Host-zeusi_session';
export const SESSION_ABSOLUTE_MS = 8 * 60 * 60_000;
export const SESSION_IDLE_MS = 60 * 60_000;
export const MAX_SESSIONS = 2048;
/** A session id: 32 random bytes, unpadded base64url. */
const SESSION_ID_RE = /^[A-Za-z0-9_-]{43}$/;

/** The workspace a web session reads, decided at sign-in from the server's records (never a request value). */
export type WebWorkspace =
  | { readonly kind: 'work' }
  | { readonly kind: 'personal'; readonly tenant: string }
  | { readonly kind: 'none' };

export interface WebSession {
  /** `github:<id>`. */
  readonly subject: string;
  readonly login: string;
  readonly workspace: WebWorkspace;
  readonly created: number;
  seen: number;
  /** HMAC of the session id: the store key and the rate-limit key. Never the id. */
  readonly key: string;
}

/** The one cookie value named `name`; null when absent or when the header carries it more than once. */
export function singleCookie(req: IncomingMessage, name: string): string | null {
  const raw = req.headers.cookie;
  if (typeof raw !== 'string') return null;
  let found: string | null = null;
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i <= 0 || part.slice(0, i).trim() !== name) continue;
    if (found !== null) return null;
    found = part.slice(i + 1).trim();
  }
  return found;
}

export class DashboardSessions {
  private readonly key = randomBytes(32);
  private readonly sessions = new Map<string, WebSession>();
  private readonly now: () => number;

  constructor(o: { now?: (() => number) | undefined } = {}) {
    this.now = o.now ?? Date.now;
  }

  private hmac(purpose: string, value: string): string {
    return createHmac('sha256', this.key).update(`${purpose}:${value}`, 'utf8').digest('base64url');
  }

  private alive(s: WebSession, t: number): boolean {
    return t - s.created < SESSION_ABSOLUTE_MS && t - s.seen < SESSION_IDLE_MS;
  }

  sweep(): void {
    const t = this.now();
    for (const [k, s] of this.sessions) if (!this.alive(s, t)) this.sessions.delete(k);
    while (this.sessions.size > MAX_SESSIONS) this.sessions.delete(this.sessions.keys().next().value!);
  }

  /** A new session for `who` reading `workspace`; returns the Set-Cookie value (the id is never kept). */
  mint(who: Pick<GithubIdentity, 'id' | 'login'>, workspace: WebWorkspace): string {
    const id = randomBytes(32).toString('base64url');
    const t = this.now();
    const key = this.hmac('session', id);
    this.sessions.set(key, { subject: `github:${who.id}`, login: who.login, workspace, created: t, seen: t, key });
    this.sweep();
    return `${SESSION_COOKIE}=${id}; Path=/; Max-Age=${SESSION_ABSOLUTE_MS / 1000}; HttpOnly; Secure; SameSite=Lax`;
  }

  /** The live session of this request's cookie (its idle clock restarts), or null. */
  get(req: IncomingMessage): WebSession | null {
    const id = singleCookie(req, SESSION_COOKIE);
    if (id === null || !SESSION_ID_RE.test(id)) return null;
    const key = this.hmac('session', id);
    const s = this.sessions.get(key);
    if (!s) return null;
    const t = this.now();
    if (!this.alive(s, t)) {
      this.sessions.delete(key);
      return null;
    }
    s.seen = t;
    return s;
  }

  /** Forget this session (logout). */
  end(s: WebSession): void {
    this.sessions.delete(s.key);
  }

  /** The logout form's CSRF value of a session. */
  csrf(s: WebSession): string {
    return this.hmac('csrf', s.key);
  }

  csrfOk(s: WebSession, value: string | undefined): boolean {
    if (typeof value !== 'string') return false;
    const a = Buffer.from(value);
    const b = Buffer.from(this.csrf(s));
    return a.length === b.length && timingSafeEqual(a, b);
  }

  size(): number {
    return this.sessions.size;
  }
}

export const CLEAR_SESSION_COOKIE = `${SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`;

/**
 * Principal -> workspace (KTD1), from the server's records only: a Sovra member reads `work`; anyone else reads the
 * personal workspace the catalog holds for their GitHub user id, or nothing yet. Never provisions.
 */
export async function webWorkspaceFor(
  who: Pick<GithubIdentity, 'id'>, member: boolean, tenants: Pick<TenantSignup, 'lookup'> | undefined,
): Promise<WebWorkspace | 'disabled' | 'unavailable'> {
  if (member) return { kind: 'work' };
  if (!tenants) return { kind: 'none' };
  let found: Awaited<ReturnType<TenantSignup['lookup']>>;
  try {
    found = await tenants.lookup(`github:${who.id}`);
  } catch {
    return 'unavailable';
  }
  if (found === null) return { kind: 'none' };
  if (found.status !== 'active' || !TENANT_ID_RE.test(found.tenantId)) return 'disabled';
  return { kind: 'personal', tenant: found.tenantId };
}

/** A static page with the dashboard's page headers. */
export function sendPage(res: ServerResponse, status: number, html: string, extra: Record<string, string | string[]> = {}): void {
  if (res.headersSent) return;
  res.writeHead(status, {
    'cache-control': 'no-store', pragma: 'no-cache', ...extra, 'content-type': 'text/html; charset=utf-8',
    'content-security-policy': PAGE_CSP, 'x-frame-options': 'DENY', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer',
  });
  res.end(html);
}

/** The step after GitHub (src/mcp-oauth.ts webCallback): decide the workspace, mint the session, back to /app. */
export function webSignin(sessions: DashboardSessions, tenants: Pick<TenantSignup, 'lookup'> | undefined): WebSignin {
  return {
    async signedIn(res, who, member, audit, clear): Promise<ErrorClass | null> {
      const ws = await webWorkspaceFor(who, member, tenants);
      if (ws === 'unavailable') {
        audit('unavailable', null);
        sendPage(res, 503, noticePage(NOTICES.unavailable.title, NOTICES.unavailable.text), clear);
        return 'not_configured';
      }
      if (ws === 'disabled') {
        audit('disabled', null);
        sendPage(res, 403, noticePage(NOTICES.disabled.title, NOTICES.disabled.text), clear);
        return 'forbidden';
      }
      const cookie = sessions.mint(who, ws);
      audit(ws.kind === 'none' ? 'no_workspace' : 'ok', ws.kind === 'work' ? WORK_TENANT : ws.kind === 'personal' ? ws.tenant : null);
      if (!res.headersSent) {
        res.writeHead(302, {
          location: APP_PATH, 'set-cookie': [clear['set-cookie']!, cookie], 'cache-control': 'no-store', pragma: 'no-cache', 'referrer-policy': 'no-referrer',
        });
        res.end();
      }
      return null;
    },
    refused(res, reason, clear) {
      const n = NOTICES[reason];
      sendPage(res, reason === 'cancelled' ? 400 : 502, noticePage(n.title, n.text), clear);
      return 'unauthorized';
    },
  };
}
