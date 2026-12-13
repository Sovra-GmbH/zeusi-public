// What Zeusi is (docs/plans/2026-12-08-what-zeusi-is.md): the ONE plain-English story (src/about.ts WHAT_ZEUSI_IS),
// what it may and may not say, and every MCP surface that serves it: the instructions (every connection form), the
// zeusi://about resource, the about entries of zeusi_search, and the what_zeusi_is field of zeusi_startup (through
// the output wall). Real server through the SDK Client + InMemoryTransport against PGlite: a Sovra read path and a
// personal workspace through the real tenant router. Synthetic fixtures only (invent=NO). No network.
import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { Db } from '../src/db.ts';
import {
  ABOUT_SOURCE_TS, ABOUT_URI, aboutMarkdown, aboutSections, CONTEXT_NOT_PERMISSION, INTRO_CONNECT, INTRO_PANELS, introPanels, MCP_URL,
  personalAboutSections, SITE_URL, storySentences, WHAT_ZEUSI_IS, WHAT_ZEUSI_IS_HEADING, WHAT_ZEUSI_IS_SLUG, WHAT_ZEUSI_IS_USE, whatZeusiIsJson,
  whatZeusiIsLines, whatZeusiIsSection,
} from '../src/about.ts';
import { createMcpState, createZeusiMcpServer, mcpInstructions, type McpDeps, type ToolObservation } from '../src/mcp-server.ts';
import { guardString, stringsOf, withheld, wallFilter } from '../src/mcp-wall.ts';
import { c6Fixture, callerOf, newWorkspace, type C6Fixture } from './helpers/c6-fixture.ts';
import { overclaims } from './helpers/overclaim.ts';
import { OWNER_TERM_SAMPLES, OWNER_TERMS_RE } from './helpers/owner-terms.ts';
import { safeMkdtemp } from './helpers/safe-tmp.ts';

const WALL_PROBE = ['Plan', 'kiva synthetic wall probe'].join('');
const FAKE_HOST = ['ep-fake-808', '-pooler.eu-central-1.aws.neon.tech'].join('');
/** The third, non-personal scope name, built from fragments (the story is true on every connection, so it names none). */
const THIRD_SCOPE_RE = new RegExp(String.raw`\b${['client', 'co'].join('')}\b`, 'i');
/** AI vendors, apps and models: the story works with whichever one the user connects, so it names none of them. */
const VENDOR_RE = /claude|chat ?gpt|openai|anthropic|grok|gemini|cursor|copilot|mistral|llama|perplexity|\bwork\b/i;
/** Words a non-technical reader should not meet in the story (internal terms, protocol and database words). */
const JARGON_RE = /\bMCP\b|model-agnostic|invent=NO|zeusi_|source_uri|source_ts|\bdigs?\b|tenant|schema|OAuth|token|\bscopes?\b|connector|workspace|\bAPI\b|server|JSON|endpoint|vector|embedding|\bRLS\b|postgres|database|\bquer(?:y|ies)\b/i;
/** American spellings (the copy is British English). */
const AMERICAN_RE = /\b(?:colors?|behaviors?|organiz\w*|recogniz\w*|analyz\w*|apologiz\w*|prioritiz\w*|summariz\w*|centers?|favor\w*|honor\w*|catalogs?|gray|traveled|canceled|labeled|modeled)\b/i;
/** No safety superlatives in the story or anything derived from it (lane prompt: no private / safe / secure claims). */
const SUPERLATIVE_RE = /\b(?:private|privacy|privately|safe|safely|safer|safest|safety|secure|securely|security|protect\w*|guarantee\w*)\b/i;
/**
 * No protection claim either (review r1 P3-1): the story says what Zeusi withholds from an assistant, never that notes
 * are sealed, encrypted or unreadable to anyone (PR #79 r1 rated "sealed" in served copy P1). Without this, only the
 * c7 golden's byte pin caught "it cannot open your notes", and a golden is regenerated whenever the text changes.
 */
const PROTECTION_RE = /\bseal(?:ed|s)?\b|\bcannot (?:open|read|see)\b|\bonly you\b|\bno ?one else\b|\bnobody\b|\bencrypt\w*/i;

/** Every string derived from the story, exactly as a surface serves it. */
function derivedCopy(): Array<[string, string]> {
  const panels = introPanels().flatMap((p) => [[`panel ${p.id} heading`, p.heading], ...p.lines.map((l, i): [string, string] => [`panel ${p.id} line ${i}`, l])] as Array<[string, string]>);
  return [
    ['WHAT_ZEUSI_IS', WHAT_ZEUSI_IS], ['WHAT_ZEUSI_IS_USE', WHAT_ZEUSI_IS_USE],
    ...whatZeusiIsLines().map((l, i): [string, string] => [`instructions line ${i + 1}`, l]),
    ['about section', `## ${whatZeusiIsSection().heading}\n\n${whatZeusiIsSection().body}`],
    ['startup field', JSON.stringify(whatZeusiIsJson())],
    ...panels,
    ['connect heading', INTRO_CONNECT.heading], ['connect text', INTRO_CONNECT.text], ['connect url', INTRO_CONNECT.url], ['connect link', INTRO_CONNECT.linkLabel],
  ];
}

// ---------------------------------------------------------------------------
// The text

test('what zeusi is: one text of 5 to 8 short sentences, split and joined back exactly; a sentence starts upper case and ends with a full stop', () => {
  const s = storySentences();
  assert.ok(s.length >= 5 && s.length <= 8, `5 to 8 sentences, got ${s.length}`);
  assert.equal(s.join(' '), WHAT_ZEUSI_IS, 'the sentences are the whole text, nothing lost or added');
  assert.doesNotMatch(WHAT_ZEUSI_IS, /\n|\s{2}/, 'one paragraph, single spaces');
  const words = s.map((x) => x.split(/\s+/).length);
  for (const [i, x] of s.entries()) {
    assert.match(x, /^[A-Z][^]*\.$/, `sentence ${i}: upper case start, full stop end`);
    assert.ok(words[i]! <= 22, `sentence ${i} has ${words[i]} words (at most 22): ${x}`);
  }
  assert.ok(words.reduce((a, b) => a + b, 0) / s.length <= 20, 'short on average (at most 20 words)');
});

test('what zeusi is: it says Zeusi is more than a shared memory (rules, locks, decisions, focus, notes, sources, walls, a record, binding rules instead of guessing)', () => {
  for (const phrase of [
    'shared memory and rulebook',
    'Every assistant connected to it reads the same standing rules, locks, decisions, current focus and notes', 'whichever AI model',
    'Each item keeps its source',
    'walled off', 'never hands a walled item to your assistant', 'only counts how many it held back',
    'records every import and sync', 'who decided what and when',
    'check it before each task', 'follow the binding rules instead of guessing',
    'says so instead of making something up',
    'context, not permission', 'still needs a fresh, explicit yes',
  ]) assert.ok(WHAT_ZEUSI_IS.includes(phrase), `the story says: ${phrase}`);
});

/** "Every assistant you connect" (self-review F1: a Sovra member picks a workspace per connection) and "every AI you use" (an AI app that cannot connect cannot read it). */
const EVERY_YOU_RE = /\bevery (?:AI assistant|assistant|AI) you (?:connect|use)\b/i;

test('what zeusi is: it opens with the why (the problem: each AI assistant keeps its own memory; the answer: one shared memory and rulebook, so you can stop repeating yourself), and the intro\'s first panel carries it', () => {
  const s = storySentences();
  assert.ok(s[0]!.startsWith('Each AI assistant keeps its own memory') && s[0]!.includes('the same things to every one of them'), `sentence 1 is the problem: ${s[0]}`);
  assert.ok(s[1]!.startsWith('Zeusi is one shared memory and rulebook') && s[1]!.endsWith('so you can stop repeating yourself.'), `sentence 2 is the answer and the why: ${s[1]}`);
  assert.ok(s[2]!.startsWith('Every assistant connected to it reads the same '), `sentence 3: every connected assistant reads the same: ${s[2]}`);
  const [first] = introPanels();
  assert.equal(first?.heading, WHAT_ZEUSI_IS_HEADING);
  assert.deepEqual(first?.lines, s.slice(0, 3), 'the first panel ("What Zeusi is") is the problem, the answer and the same memory for every connected assistant');
  assert.doesNotMatch(WHAT_ZEUSI_IS, EVERY_YOU_RE, 'invent=NO: never "every assistant you connect" or "every AI you use"');
  // Not vacuous.
  assert.match('Every assistant you connect reads it.', EVERY_YOU_RE);
  assert.match('one memory every AI you use can read', EVERY_YOU_RE);
});

test('what zeusi is: plain British English for the person at the keyboard: no internal terms, no American spelling, no vendor or scope name', () => {
  const plain = [WHAT_ZEUSI_IS, WHAT_ZEUSI_IS_USE, WHAT_ZEUSI_IS_HEADING, ...INTRO_PANELS.map((p) => p.heading), INTRO_CONNECT.heading, INTRO_CONNECT.linkLabel];
  for (const t of plain) {
    assert.doesNotMatch(t, JARGON_RE, t);
    assert.doesNotMatch(t, AMERICAN_RE, t);
  }
  for (const [label, t] of derivedCopy()) {
    assert.doesNotMatch(t, VENDOR_RE, label);
    assert.doesNotMatch(t, THIRD_SCOPE_RE, label);
  }
  // Not vacuous.
  assert.match('connect the MCP server', JARGON_RE);
  assert.match('the colour and the color', AMERICAN_RE);
  assert.match(`scope ${['Client', 'Co'].join('')} only`, THIRD_SCOPE_RE);
});

test('what zeusi is: no overclaim, no safety superlative, no protection claim, no walled term, no secret shape and no name, on every derived string exactly as served', () => {
  for (const [label, t] of derivedCopy()) {
    assert.deepEqual(overclaims(t).map(String), [], `${label}: overclaim`);
    assert.doesNotMatch(t, SUPERLATIVE_RE, `${label}: safety superlative`);
    assert.doesNotMatch(t, PROTECTION_RE, `${label}: protection claim (sealed, encrypted, cannot open, only you, no one else, nobody)`);
    assert.doesNotMatch(t, /every answer/i, `${label}: "every answer" (an answer can lack a source)`);
    assert.equal(withheld([t]), false, `${label}: the wall or the secret check would withhold it`);
    assert.equal(guardString(t).text, t, `${label}: served unchanged`);
    assert.doesNotMatch(t, OWNER_TERMS_RE, `${label}: owner name`);
  }
  // Not vacuous: each check fires on a probe built from fragments.
  assert.equal(withheld([`${WHAT_ZEUSI_IS} ${WALL_PROBE}`]), true);
  assert.equal(guardString(`${WHAT_ZEUSI_IS} ${WALL_PROBE}`).text, null);
  assert.notDeepEqual(overclaims(`${WHAT_ZEUSI_IS} Only you can read it.`), []);
  assert.match(`${WHAT_ZEUSI_IS} Your notes are safe.`, SUPERLATIVE_RE);
  // The review's two survivors (R4: "it cannot open your notes", R4b: "in sealed storage"), then one probe per
  // alternative of the protection ban.
  for (const probe of ['and it cannot open your notes', 'Each item keeps its source in sealed storage.', 'Zeusi cannot read them.', 'Zeusi cannot see them.',
    'It seals each note.', 'Only you hold the key.', 'No one else reads it.', 'Noone else reads it.', 'Nobody else gets in.', 'Your notes stay encrypted.']) {
    assert.match(`${WHAT_ZEUSI_IS} ${probe}`, PROTECTION_RE, probe);
  }
  assert.match(`by ${OWNER_TERM_SAMPLES[0]}`, OWNER_TERMS_RE);
});

test('what zeusi is: the use line tells the model when to give the text and to add no claim of its own', () => {
  for (const phrase of ['If the user asks what Zeusi is', 'on first connect when nothing else is known', `"${WHAT_ZEUSI_IS_HEADING}" text`,
    'as it is or in your own words', 'do not add claims that are not in it']) {
    assert.ok(WHAT_ZEUSI_IS_USE.includes(phrase), phrase);
  }
  assert.deepEqual(whatZeusiIsLines(), [`${WHAT_ZEUSI_IS_HEADING}, for the user: ${WHAT_ZEUSI_IS}`, WHAT_ZEUSI_IS_USE]);
  assert.deepEqual(whatZeusiIsSection(), { slug: WHAT_ZEUSI_IS_SLUG, heading: WHAT_ZEUSI_IS_HEADING, body: `${WHAT_ZEUSI_IS}\n\n${WHAT_ZEUSI_IS_USE}` });
  assert.deepEqual(whatZeusiIsJson(), {
    text: WHAT_ZEUSI_IS, use: WHAT_ZEUSI_IS_USE, source_uri: `${ABOUT_URI}#${WHAT_ZEUSI_IS_SLUG}`, source_ts: ABOUT_SOURCE_TS,
    cite: `${ABOUT_URI}#${WHAT_ZEUSI_IS_SLUG} @ ${ABOUT_SOURCE_TS}`,
  });
});

test('what zeusi is: one copy: no other shipped file (src/, the dashboard bundle, site/) restates a sentence of the story', () => {
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const n of readdirSync(dir)) {
      const p = join(dir, n);
      if (statSync(p).isDirectory()) walk(p);
      else if (/\.(?:ts|js|css|html|md|json|txt)$/.test(n)) files.push(p);
    }
  };
  walk('src');
  walk('site');
  assert.ok(files.includes(join('src', 'about.ts')) && files.length > 20, 'the walk found the shipped files');
  const probes = storySentences().map((s) => s.slice(0, 48));
  for (const f of files) {
    if (f === join('src', 'about.ts')) continue;
    const body = readFileSync(f, 'utf8');
    for (const p of probes) assert.ok(!body.includes(p), `${f} restates "${p}"`);
  }
  const own = readFileSync(join('src', 'about.ts'), 'utf8');
  for (const p of probes) assert.equal(own.split(p).length - 1, 1, `src/about.ts types "${p}" once`);
});

// ---------------------------------------------------------------------------
// The dashboard intro's copy (the shell renders it: test/dashboard-intro.test.ts)

test('what zeusi is: the intro panels use every sentence of the story exactly once, in order, and nothing else of it; the last panel is the connect step', () => {
  const n = storySentences().length;
  assert.deepEqual(INTRO_PANELS.flatMap((p) => [...p.sentences]), Array.from({ length: n }, (_, i) => i));
  assert.equal(introPanels().flatMap((p) => p.lines).join(' '), WHAT_ZEUSI_IS);
  assert.ok(introPanels().every((p) => p.lines.length > 0), 'no empty panel');
  assert.ok(INTRO_PANELS.length + 1 >= 2 && INTRO_PANELS.length + 1 <= 4, '2 to 4 panels with the connect step');
  assert.deepEqual(introPanels().map((p) => p.heading), ['What Zeusi is', 'What it does for you', 'How your AI assistants use it']);
  assert.equal(INTRO_CONNECT.href, `${SITE_URL}/#connect`);
  assert.equal(INTRO_CONNECT.url, MCP_URL, 'the connect step shows the server address');
  // The link target exists on the site (its connect section has the steps for each app).
  assert.match(readFileSync(join('site', 'index.html'), 'utf8'), /\sid="connect"/);
});

// ---------------------------------------------------------------------------
// Served over MCP

let f: C6Fixture;
let home: string;
let tenant: string;

function asRole(role: string): (service: string) => Promise<Db> {
  return async () => {
    await f.db.exec(`SET ROLE ${role}`);
    return { label: `pglite as ${role}`, query: f.db.query.bind(f.db), exec: f.db.exec.bind(f.db), close: async () => { await f.db.exec('RESET ROLE; RESET search_path; RESET default_transaction_read_only'); } };
  };
}

interface Harness { client: Client; close: () => Promise<void> }
type CallResult = { isError?: boolean; content: Array<{ type: string; text?: string }> };

async function connect(over: Partial<McpDeps>): Promise<Harness> {
  const deps: McpDeps = {
    home, readService: 'zeusi_ro', connectRead: asRole('zeusi_box_ro'), connectWrite: asRole('zeusi_box_rw'),
    embeddings: () => null, feedbackPath: join(home, '.zeusi', 'fb.jsonl'), queryLedgerPath: join(home, '.zeusi', 'ql.json'),
    ...over,
    env: { HOME: home, ...(over.env ?? {}) },
  };
  const server = createZeusiMcpServer(deps, createMcpState());
  const [a, b] = InMemoryTransport.createLinkedPair();
  const client = new Client({ name: 'what-zeusi-is-test', version: '0' });
  await Promise.all([server.connect(a), client.connect(b)]);
  return { client, close: async () => { await client.close(); await server.close(); } };
}

const jsonOf = (r: CallResult) => JSON.parse(r.content.map((c) => c.text ?? '').join('\n')) as Record<string, unknown>;
const callJson = async (h: Harness, name: string, args: Record<string, unknown> = {}) => {
  const r = (await h.client.callTool({ name, arguments: args })) as CallResult;
  assert.notEqual(r.isError, true, `${name}: ${r.content.map((c) => c.text ?? '').join('\n').slice(0, 200)}`);
  return jsonOf(r);
};
const resourceText = async (h: Harness, uri: string) => ((await h.client.readResource({ uri })).contents[0] as { text: string }).text;

before(async () => {
  home = safeMkdtemp(join(tmpdir(), 'zeusi-what-is-'));
  const svc = (name: string, user: string) => `[${name}]\nhost=${FAKE_HOST}\nport=5432\ndbname=zeusi\nuser=${user}\nsslmode=verify-full\nsslrootcert=system\nchannel_binding=require\n`;
  writeFileSync(join(home, '.pg_service.conf'), [svc('zeusi_ro', 'zeusi_box_ro'), svc('zeusi_rw', 'zeusi_box_rw')].join('\n'));
  f = await c6Fixture();
  tenant = await newWorkspace(f, 'off');
});
after(async () => f.close());

/** Every connection form: Sovra (read, write, hosted read class) and a personal workspace (read, fill, reconnect, writes off). */
function forms(): Array<{ label: string; over: Partial<McpDeps>; canWrite: boolean; personal: boolean; canFill: boolean }> {
  const tenantRead = () => f.router.open(tenant);
  const personal = { workspace: 'personal' as const, tenantRead, toolClass: 'read' as const, tokenId: 'grant-what-is' };
  return [
    { label: 'Sovra, read only', over: {}, canWrite: false, personal: false, canFill: false },
    { label: 'Sovra, write service', over: { writeService: 'zeusi_rw' }, canWrite: true, personal: false, canFill: false },
    { label: 'Sovra, hosted read class + write service', over: { toolClass: 'read', writeService: 'zeusi_rw' }, canWrite: false, personal: false, canFill: false },
    { label: 'personal, read grant', over: personal, canWrite: false, personal: true, canFill: false },
    { label: 'personal, fill (write grant, writer on)', over: { ...personal, workspaceWrite: { caller: callerOf(tenant), writes: f.ww } }, canWrite: false, personal: true, canFill: true },
    { label: 'personal, reconnect to fill', over: { ...personal, workspaceWritesOn: true }, canWrite: false, personal: true, canFill: false },
    { label: 'personal, write grant, writer off', over: { ...personal, workspaceWrite: { caller: callerOf(tenant), writes: null } }, canWrite: false, personal: true, canFill: false },
  ];
}

/** The instructions' wall line: the last line of the every-session block. The story and the use line come right after it. */
const isWallLine = (l: string) => l.startsWith('Walled content is never returned;');
/** The F5 line of the instructions ("A Zeusi decision is context, not permission. ..."). */
const isF5Line = (l: string) => l.startsWith(CONTEXT_NOT_PERMISSION);
/** The two lines right after the wall line of an instructions text. */
function afterWall(ins: string): string[] {
  const lines = ins.split('\n');
  const i = lines.findIndex(isWallLine);
  assert.ok(i > 0, 'the instructions have the wall line');
  return lines.slice(i + 1, i + 3);
}

test('what zeusi is: every form of the MCP instructions carries the story and the use line once, after the every-session steps and the F5, "cannot force" and wall lines, right before "First run"', () => {
  for (const w of [true, false]) for (const ws of ['work', 'personal'] as const) for (const fill of [true, false]) {
    const label = `mcpInstructions(${w}, ${ws}, ${fill})`;
    const lines = mcpInstructions(w, ws, fill).split('\n');
    assert.deepEqual(afterWall(lines.join('\n')), whatZeusiIsLines(), label);
    const at = lines.indexOf(whatZeusiIsLines()[0]);
    assert.ok(lines[at + 2]?.startsWith('First run: '), `${label}: right before "First run"`);
    const ahead = lines.slice(0, at);
    const numbered = (l: string) => /^\d\. /.test(l);
    assert.deepEqual(ahead.filter(numbered), lines.filter(numbered), `${label}: every numbered step comes first`);
    assert.deepEqual(ahead.filter(numbered).map((l) => l[0]).slice(0, 4), ['1', '2', '3', '4'], label);
    assert.ok(ahead.some(isF5Line) && ahead.some((l) => l.startsWith('Zeusi cannot force you to call a tool;')), `${label}: the F5 and "cannot force" lines come first`);
    assert.equal(lines.filter((l) => l.includes(WHAT_ZEUSI_IS)).length, 1, 'once');
  }
});

/**
 * Claude Code passes a model only the first 2,048 characters of each MCP server's instructions (and of each tool
 * description) and cuts the rest without a sign in /mcp: anthropics/claude-code#43474, where a collaborator confirmed
 * the per-server cap and the documented advice to "put critical details near the start" (review r1 P1-1). Measured in
 * UTF-8 bytes, which are never fewer than characters or UTF-16 units.
 */
const INSTRUCTIONS_CAP = 2048;
/** Where a line of the instructions ends (or `phrase` inside it), in UTF-8 bytes from the start. */
function endOf(ins: string, pick: (l: string) => boolean, phrase?: string): number {
  const lines = ins.split('\n');
  const i = lines.findIndex(pick);
  assert.ok(i >= 0, 'the line is there');
  const line = lines[i]!;
  assert.ok(phrase === undefined || line.includes(phrase), `the line has "${phrase}"`);
  const upTo = phrase === undefined ? line : line.slice(0, line.indexOf(phrase) + phrase.length);
  return Buffer.byteLength([...lines.slice(0, i), upTo].join('\n'), 'utf8');
}

test('what zeusi is: the story costs the every-session steps nothing under the 2,048-character cut: on every connection form the numbered steps and the F5 line end within it (the personal fill form: steps 1 to 4 and its commit rule; its 701-character step 5 crossed the cut before the story existed)', () => {
  const step = (n: number) => (l: string) => l.startsWith(`${n}. `);
  for (const c of forms()) {
    const ins = mcpInstructions(c.canWrite, c.personal ? 'personal' : 'work', c.canFill);
    // Steps 1 to 4, then step 5 (log a decision, or fill this workspace) or, on a read form, the read-only line.
    assert.deepEqual(ins.split('\n').filter((l) => /^\d\. /.test(l)).map((l) => l[0]), c.canWrite || c.canFill ? ['1', '2', '3', '4', '5'] : ['1', '2', '3', '4'], c.label);
    for (const n of [1, 2, 3, 4]) assert.ok(endOf(ins, step(n)) <= INSTRUCTIONS_CAP, `${c.label}: step ${n} ends at ${endOf(ins, step(n))}`);
    const lines = ins.split('\n');
    assert.equal(lines.findIndex(isF5Line), lines.findIndex(step(4)) + 2, `${c.label}: step 4, the step-5 slot, then the F5 line`);
    if (!c.canFill) {
      // The F5 line comes after every step and the step-5 slot, so all of them end within the cut too.
      assert.ok(endOf(ins, isF5Line) <= INSTRUCTIONS_CAP, `${c.label}: the F5 line ends at ${endOf(ins, isF5Line)}`);
    } else {
      // The one known exception, the same at 0181ba1, before the story existed: the fill form's lead, workspace note and
      // step 5 are long, so the cut falls inside step 5. Its commit rule still ends within the cut (and the lead itself
      // says a commit comes only after a preview the user approves). Trimming step 5 is a wording follow-up; once the F5
      // line fits, the second check fails on purpose: then drop this exception.
      const commit = 'zeusi_import_commit with confirm: true only after the user says yes.';
      assert.ok(endOf(ins, step(5), commit) <= INSTRUCTIONS_CAP, `${c.label}: the commit rule ends at ${endOf(ins, step(5), commit)}`);
      assert.ok(endOf(ins, isF5Line) > INSTRUCTIONS_CAP, `${c.label}: the F5 line fits now (ends at ${endOf(ins, isF5Line)}): drop this exception`);
    }
  }
});

test('what zeusi is: on every connection form the client receives it in the instructions, zeusi://about, the about entries of zeusi_search and the startup field', async () => {
  for (const c of forms()) {
    const h = await connect(c.over);
    try {
      const ins = h.client.getInstructions() ?? '';
      assert.equal(ins, mcpInstructions(c.canWrite, c.personal ? 'personal' : 'work', c.canFill), c.label);
      assert.deepEqual(afterWall(ins), whatZeusiIsLines(), `${c.label}: instructions, after the every-session steps`);
      assert.equal(withheld([ins]), false, `${c.label}: the instructions as received pass the wall and the secret check`);

      const about = await resourceText(h, ABOUT_URI);
      assert.equal(about, aboutMarkdown(c.canWrite, c.personal ? 'personal' : 'work', c.canFill), `${c.label}: about served whole`);
      assert.ok(about.includes(`## ${WHAT_ZEUSI_IS_HEADING}\n\n${WHAT_ZEUSI_IS}\n\n${WHAT_ZEUSI_IS_USE}\n`), `${c.label}: about carries the story and the use line`);

      const startup = await callJson(h, 'zeusi_startup');
      assert.deepEqual(startup['what_zeusi_is'], whatZeusiIsJson(), `${c.label}: startup field`);
      assert.equal(startup['withheld'], 0, c.label);

      const search = await callJson(h, 'zeusi_search', { query: 'what is zeusi' });
      const hits = search['about'] as Array<{ source_uri: string; text: string; heading: string }>;
      assert.equal(hits[0]?.source_uri, `${ABOUT_URI}#${WHAT_ZEUSI_IS_SLUG}`, `${c.label}: "what is zeusi" finds the story first`);
      assert.equal(hits[0]?.text, whatZeusiIsSection().body, c.label);

      const sections = c.personal ? personalAboutSections(c.canFill) : aboutSections(c.canWrite);
      assert.equal(sections.filter((s) => s.slug === WHAT_ZEUSI_IS_SLUG).length, 1, `${c.label}: one story section`);
      if (c.personal) {
        // The cite of the startup field resolves on a personal connection (the lookup template).
        assert.equal(await resourceText(h, `${ABOUT_URI}#${WHAT_ZEUSI_IS_SLUG}`), `## ${WHAT_ZEUSI_IS_HEADING}\n\n${whatZeusiIsSection().body}`, c.label);
      } else {
        assert.equal(sections[0]?.slug, WHAT_ZEUSI_IS_SLUG, `${c.label}: the story is the first Sovra section`);
      }
    } finally {
      await h.close();
    }
  }
});

test('what zeusi is: the startup field passes the output wall as served: a check that trips on any one of its values (text, use, source_uri, source_ts, cite) withholds the field whole and counts it', async () => {
  const seen: ToolObservation[] = [];
  const field = whatZeusiIsJson();
  // Review r1 P3-2: a check that trips only on `text` left a wall over `{ text }` alone (serving the rest) green. One
  // check per value of the field, each tripping on exactly that value and on nothing else the startup result checks.
  const trips: Array<[string, (s: string) => boolean]> = [
    ['text (a word of it)', (s) => s.includes('rulebook')],
    ...Object.entries(field).map(([k, v]): [string, (s: string) => boolean] => [k, (s) => s === v]),
  ];
  assert.deepEqual(trips.map(([k]) => k), ['text (a word of it)', 'text', 'use', 'source_uri', 'source_ts', 'cite']);
  for (const [key, trip] of trips) for (const over of [{}, { workspace: 'personal' as const, tenantRead: () => f.router.open(tenant), toolClass: 'read' as const }]) {
    const label = `${key}, ${'workspace' in over ? 'personal' : 'Work'}`;
    seen.length = 0;
    const h = await connect({ ...over, serveCheck: trip, observe: (o) => seen.push(o) });
    try {
      const startup = await callJson(h, 'zeusi_startup');
      assert.equal('what_zeusi_is' in startup, false, `${label}: withheld whole, never rewritten`);
      assert.equal(startup['withheld'], 1, `${label}: counted`);
      const served = stringsOf(startup);
      for (const part of ['rulebook', field.use, field.cite, field.source_uri]) assert.equal(served.some((s) => s.includes(part)), false, `${label}: no part of it is served`);
      const o = seen.find((x) => x.tool === 'zeusi_startup');
      assert.equal(o?.withheld, 1, label);
      assert.equal(o?.secretWithheld, 1, `${label}: the secret check withheld it (not the wall)`);
    } finally {
      await h.close();
    }
  }
  // The same item through the real check is kept unchanged (the field above is exactly this item).
  assert.deepEqual(wallFilter([whatZeusiIsJson()]).kept, [whatZeusiIsJson()]);
});
