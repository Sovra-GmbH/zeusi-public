// Escape-first markdown for the note drawer (docs/plans/2026-12-03-memory-dashboard.md KTD9).
//
// parse(text) returns a small tree, never markup: a node is a string (text) or { t, c } with t one of TAGS below.
// The app builds DOM from it with createElement + textContent only, so nothing in a note is ever read as HTML:
// a <script> or an <img onerror> in a note is shown as the text it is. Links keep an http(s) URL only (anything
// else stays plain text); images become their alt text ({ t: 'imgalt' }: nothing loads); [[wiki links]] become { t: 'wiki', target }
// for the app to resolve against the note's own resolved links.

export const TAGS = Object.freeze([
  'p', 'h3', 'h4', 'h5', 'ul', 'ol', 'li', 'blockquote', 'pre', 'code', 'em', 'strong', 'del', 'a', 'hr', 'br',
  'table', 'thead', 'tbody', 'tr', 'th', 'td', 'wiki', 'imgalt', 'tag', 'task',
]);
/** Longest input parsed (the server serves at most 100,000 characters of a body). */
export const MAX_INPUT = 120_000;
const MAX_DEPTH = 6;
const SAFE_URL = /^https?:\/\/[^\s<>"'`]+$/i;

/** An http(s) URL, or null. */
export function safeUrl(url) {
  const u = String(url ?? '').trim();
  return SAFE_URL.test(u) ? u : null;
}

const node = (t, c, extra) => (extra ? { t, c, ...extra } : { t, c });

/** Inline markdown -> nodes. */
export function inline(text, depth = 0) {
  const s = String(text ?? '');
  if (depth > MAX_DEPTH) return s ? [s] : [];
  const out = [];
  let buf = '';
  const flush = () => {
    if (buf) out.push(buf);
    buf = '';
  };
  let i = 0;
  while (i < s.length) {
    const ch = s[i];
    const rest = s.slice(i);
    let m;
    if (ch === '\\' && i + 1 < s.length && /[\\`*_{}\[\]()#+\-.!|~<>]/.test(s[i + 1])) {
      buf += s[i + 1];
      i += 2;
      continue;
    }
    if (ch === '`' && (m = /^(`+)([\s\S]*?[^`])\1(?!`)/.exec(rest))) {
      flush();
      out.push(node('code', [m[2].trim() === '' ? m[2] : m[2].replace(/^ (.*) $/, '$1')]));
      i += m[0].length;
      continue;
    }
    if (ch === '!' && (m = /^!\[\[([^\]\n]{1,300})\]\]/.exec(rest))) {
      flush();
      const [target, alias] = m[1].split('|');
      out.push(node('wiki', [(alias ?? target).trim()], { target: target.split('#')[0].trim() }));
      i += m[0].length;
      continue;
    }
    if (ch === '[' && (m = /^\[\[([^\]\n]{1,300})\]\]/.exec(rest))) {
      flush();
      const [target, alias] = m[1].split('|');
      out.push(node('wiki', [(alias ?? target).trim()], { target: target.split('#')[0].trim() }));
      i += m[0].length;
      continue;
    }
    if (ch === '!' && (m = /^!\[([^\]\n]{0,300})\]\(([^)\s]{0,2048})(?:\s+"[^"]*")?\)/.exec(rest))) {
      flush();
      out.push(node('imgalt', [m[1] || 'image']));
      i += m[0].length;
      continue;
    }
    if (ch === '[' && (m = /^\[([^\]\n]{1,500})\]\(([^)\s]{0,2048})(?:\s+"[^"]*")?\)/.exec(rest))) {
      flush();
      const href = safeUrl(m[2]);
      const label = inline(m[1], depth + 1);
      if (href) out.push(node('a', label, { href }));
      else out.push(...label);
      i += m[0].length;
      continue;
    }
    if (ch === '<' && (m = /^<(https?:\/\/[^\s<>]{1,2048})>/i.exec(rest))) {
      flush();
      const href = safeUrl(m[1]);
      if (href) out.push(node('a', [href], { href }));
      else buf += m[0];
      i += m[0].length;
      continue;
    }
    if ((ch === 'h' || ch === 'H') && /[\s(]$|^$/.test(s.slice(Math.max(0, i - 1), i)) && (m = /^https?:\/\/[^\s<>()]{2,2048}/i.exec(rest))) {
      flush();
      const raw = m[0].replace(/[.,;:!?'"]+$/, '');
      const href = safeUrl(raw);
      if (href) out.push(node('a', [raw], { href }));
      else buf += raw;
      i += raw.length;
      continue;
    }
    // Strong: the nearest closer only (the content holds no other pair); `__` not inside a word, as in CommonMark.
    if ((ch === '*' && (m = /^\*\*(?=\S)((?:(?!\*\*)[\s\S])*?\S)\*\*/.exec(rest)) && (m = [m[0], '**', m[1]]))
      || (ch === '_' && !/\w/.test(s[i - 1] ?? '') && (m = /^__(?=\S)((?:(?!__)[\s\S])*?\S)__(?!\w)/.exec(rest)) && (m = [m[0], '__', m[1]]))) {
      flush();
      out.push(node('strong', inline(m[2], depth + 1)));
      i += m[0].length;
      continue;
    }
    // Emphasis: the nearest closer (no delimiter inside); `_` not inside a word.
    if ((ch === '*' && (m = /^\*(?![*\s])([^*]*?[^*\s])\*(?!\*)/.exec(rest)) && (m = [m[0], '*', m[1]]))
      || (ch === '_' && !/\w/.test(s[i - 1] ?? '') && (m = /^_(?![_\s])([^_]*?[^_\s])_(?!\w)/.exec(rest)) && (m = [m[0], '_', m[1]]))) {
      flush();
      out.push(node('em', inline(m[2], depth + 1)));
      i += m[0].length;
      continue;
    }
    if (ch === '~' && (m = /^~~(?=\S)([\s\S]*?\S)~~/.exec(rest))) {
      flush();
      out.push(node('del', inline(m[1], depth + 1)));
      i += m[0].length;
      continue;
    }
    if (ch === '#' && /(^|\s)$/.test(s.slice(Math.max(0, i - 1), i)) && (m = /^#[A-Za-z][\w/-]{0,60}/.exec(rest))) {
      flush();
      out.push(node('tag', [m[0]]));
      i += m[0].length;
      continue;
    }
    buf += ch;
    i++;
  }
  flush();
  return out;
}

const isFence = (l) => /^\s{0,3}(```|~~~)/.exec(l);
const isHr = (l) => /^\s{0,3}([-*_])(\s*\1){2,}\s*$/.test(l);
const isHeading = (l) => /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/.exec(l);
const isQuote = (l) => /^\s{0,3}>\s?/.test(l);
const isItem = (l) => /^(\s*)([-*+]|\d{1,9}[.)])\s+(.*)$/.exec(l);
const isTableSep = (l) => /^\s*\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?\s*$/.test(l) && l.includes('-');
const cells = (l) => {
  let t = l.trim();
  if (t.startsWith('|')) t = t.slice(1);
  if (t.endsWith('|') && !t.endsWith('\\|')) t = t.slice(0, -1);
  return t.split(/(?<!\\)\|/).map((c) => c.trim());
};

/** Block markdown -> nodes. */
export function parse(text, depth = 0) {
  const src = String(text ?? '').slice(0, MAX_INPUT).replace(/\r\n?/g, '\n');
  const lines = src.split('\n');
  const out = [];
  let i = 0;
  let para = [];
  const endPara = () => {
    if (para.length) out.push(node('p', inline(para.join(' ').trim(), 0)));
    para = [];
  };
  while (i < lines.length) {
    const line = lines[i];
    let m;
    if (line.trim() === '') {
      endPara();
      i++;
      continue;
    }
    if ((m = isFence(line))) {
      endPara();
      const fence = m[1];
      const body = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith(fence)) body.push(lines[i++]);
      i++;
      out.push(node('pre', [node('code', [body.join('\n')])]));
      continue;
    }
    if ((m = isHeading(line))) {
      endPara();
      const level = m[1].length;
      out.push(node(level === 1 ? 'h3' : level === 2 ? 'h4' : 'h5', inline(m[2])));
      i++;
      continue;
    }
    if (isHr(line) && para.length === 0) {
      out.push(node('hr', []));
      i++;
      continue;
    }
    if (isQuote(line)) {
      endPara();
      const body = [];
      while (i < lines.length && isQuote(lines[i])) body.push(lines[i++].replace(/^\s{0,3}>\s?/, ''));
      out.push(node('blockquote', depth < MAX_DEPTH ? parse(body.join('\n'), depth + 1) : [body.join(' ')]));
      continue;
    }
    if ((m = isItem(line))) {
      endPara();
      const ordered = /\d/.test(m[2]);
      const items = [];
      while (i < lines.length) {
        const it = isItem(lines[i]);
        if (!it || /\d/.test(it[2]) !== ordered) {
          // A continuation line (indented, not blank) belongs to the item above.
          if (!it && items.length && /^\s{2,}\S/.test(lines[i])) {
            items[items.length - 1].push(lines[i].trim());
            i++;
            continue;
          }
          break;
        }
        items.push([it[1].length >= 2 ? ` ${it[3]}` : it[3]]);
        i++;
      }
      out.push(node(ordered ? 'ol' : 'ul', items.map((parts) => {
        const textOf = parts.join(' ');
        const task = /^( )?\[( |x|X)\]\s+(.*)$/.exec(textOf);
        if (task) return node('li', [node('task', [task[2] === ' ' ? 'open' : 'done']), ...inline(`${task[1] ?? ''}${task[3]}`)]);
        return node('li', inline(textOf));
      })));
      continue;
    }
    if (line.includes('|') && i + 1 < lines.length && isTableSep(lines[i + 1])) {
      endPara();
      const head = cells(line);
      i += 2;
      const rows = [];
      while (i < lines.length && lines[i].includes('|') && lines[i].trim() !== '') rows.push(cells(lines[i++]));
      out.push(node('table', [
        node('thead', [node('tr', head.map((c) => node('th', inline(c))))]),
        node('tbody', rows.map((r) => node('tr', head.map((_, k) => node('td', inline(r[k] ?? '')))))),
      ]));
      continue;
    }
    para.push(line.trim());
    i++;
  }
  endPara();
  return out;
}

/** Every wiki-link target in a parsed tree, in order. */
export function wikiTargets(tree) {
  const out = [];
  const walk = (n) => {
    if (typeof n === 'string') return;
    if (n.t === 'wiki') out.push(n.target);
    for (const c of n.c ?? []) walk(c);
  };
  for (const n of tree) walk(n);
  return out;
}
