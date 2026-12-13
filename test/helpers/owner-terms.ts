// The site's no-contact-leak check, public form. The private repo's version also bans its owner's personal name and
// mail domains; the public tree has no owner name to ban, so here it is the team-address rule alone, with the same
// exports, so every test that imports it reads the same.

/**
 * The one role address the site may show (owner decision, 21 Nov 2026): the only mailto on the live
 * sovra.ch. Every other address at the team's domain (a personal one, or an invented security@) stays banned.
 */
export const ROLE_EMAIL = 'hello@sovra.ch';

/** Any address at the team's mail domain except exactly ROLE_EMAIL (the local part must be exactly "hello"). */
const TEAM_ADDRESS = String.raw`(?:^|[^A-Za-z0-9._%+-])(?!hello@)[A-Za-z0-9._%+-]*@sovra\.ch`;

/** Matches an address at the team's mail domain other than ROLE_EMAIL. */
export const OWNER_TERMS_RE = new RegExp(TEAM_ADDRESS, 'i');

/** Addresses the pattern must catch, so a test can prove it is not vacuous. */
export const OWNER_TERM_SAMPLES: readonly string[] = ['someone@sovra.ch', 'x.hello@sovra.ch', 'info@sovra.ch', 'owner@sovra.ch'];
