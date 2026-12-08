// A small, safe markdown subset for displaying agent messages.
//
// parse(text) returns a plain AST; app.js turns it into DOM with
// createElement/textContent only. Nothing here produces HTML, so raw HTML in
// a message is just text. Links survive only if they parse as http(s) URLs.
//
// Block nodes:
//   { type: "para", children: Inline[] }
//   { type: "heading", level: 1..3, children: Inline[] }
//   { type: "code", lang: string, text: string }
//   { type: "quote", children: Block[] }
//   { type: "list", ordered: bool, start: number, items: Block[][] }
//   { type: "hr" }
// Inline nodes:
//   { type: "text", text } | { type: "code", text } | { type: "br" }
//   { type: "strong", children } | { type: "em", children }
//   { type: "link", href, children }
//
// The parser is meant to stay roughly linear: delimiter searches are cached
// (see Finder), and nesting depth is capped.

const MAX_BLOCK_DEPTH = 8;
const MAX_INLINE_DEPTH = 6;

/** Returns the URL string if `raw` is an absolute http(s) URL, else null. */
export function safeHref(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    return null;
  }
  return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
}

export function parse(text) {
  const lines = String(text ?? "").replace(/\r\n?/g, "\n").split("\n");
  return parseBlocks(lines, 0);
}

// ---------------------------------------------------------------- blocks

const FENCE = /^ {0,3}(`{3,}|~{3,})[ \t]*([^\s`]*)/;
const HEADING = /^ {0,3}(#{1,6})(?:[ \t]+|$)/;
const HR = /^ {0,3}([-*_])[ \t]*(?:\1[ \t]*){2,}$/;
const QUOTE = /^ {0,3}> ?/;
const BULLET = /^( {0,3})([-*+])([ \t]+|$)/;
const ORDERED = /^( {0,3})(\d{1,9})([.)])([ \t]+|$)/;

const isBlank = (l) => l.trim() === "";
const indentOf = (l) => l.length - l.trimStart().length;

function listMarker(line) {
  let m = BULLET.exec(line);
  if (m && !HR.test(line)) return { ordered: false, kind: m[2], start: 1, width: m[0].length, rest: line.slice(m[0].length) };
  m = ORDERED.exec(line);
  if (m) return { ordered: true, kind: m[3], start: Number(m[2]), width: m[0].length, rest: line.slice(m[0].length) };
  return null;
}

// Does this line start a non-paragraph block (so it ends a paragraph)?
function interrupts(line) {
  if (FENCE.test(line) || HEADING.test(line) || HR.test(line) || QUOTE.test(line)) return true;
  const lm = listMarker(line);
  return !!lm && lm.rest.trim() !== "" && (!lm.ordered || lm.start === 1);
}

function parseBlocks(lines, depth) {
  const out = [];
  if (depth >= MAX_BLOCK_DEPTH) {
    // Too deep: show the rest as plain text rather than recursing further.
    out.push({ type: "para", children: [{ type: "text", text: lines.join("\n") }] });
    return out;
  }
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (isBlank(line)) {
      i++;
      continue;
    }

    let m = FENCE.exec(line);
    if (m) {
      const fence = m[1];
      const lang = /^[\w+#.-]{1,32}$/.test(m[2]) ? m[2] : "";
      const body = [];
      i++;
      while (i < lines.length) {
        const t = lines[i].trim();
        if (t.length >= fence.length && t[0] === fence[0] && t === fence[0].repeat(t.length)) {
          i++;
          break;
        }
        body.push(lines[i]);
        i++;
      }
      // An unterminated fence runs to the end of the message.
      out.push({ type: "code", lang, text: body.join("\n") });
      continue;
    }

    m = HEADING.exec(line);
    if (m) {
      let rest = line.slice(m[0].length).trim();
      // Drop a closing run of #s ("## Title ##").
      let j = rest.length;
      while (j > 0 && rest[j - 1] === "#") j--;
      if (j === 0 || rest[j - 1] === " " || rest[j - 1] === "\t") rest = rest.slice(0, j).trimEnd();
      out.push({ type: "heading", level: Math.min(m[1].length, 3), children: parseInline(rest) });
      i++;
      continue;
    }

    if (HR.test(line)) {
      out.push({ type: "hr" });
      i++;
      continue;
    }

    if (QUOTE.test(line)) {
      const inner = [];
      while (i < lines.length && QUOTE.test(lines[i])) {
        inner.push(lines[i].replace(QUOTE, ""));
        i++;
      }
      out.push({ type: "quote", children: parseBlocks(inner, depth + 1) });
      continue;
    }

    const lm = listMarker(line);
    if (lm) {
      const list = { type: "list", ordered: lm.ordered, start: lm.start, items: [] };
      while (i < lines.length) {
        const cur = listMarker(lines[i]);
        if (!cur || cur.ordered !== lm.ordered || cur.kind !== lm.kind) break;
        const item = [cur.rest];
        i++;
        // Continuation: indented lines, and blank lines followed by indented lines.
        while (i < lines.length) {
          const l = lines[i];
          if (isBlank(l)) {
            let k = i;
            while (k < lines.length && isBlank(lines[k])) k++;
            if (k < lines.length && indentOf(lines[k]) >= 2) {
              for (; i < k; i++) item.push("");
              continue;
            }
            break;
          }
          if (indentOf(l) >= 2) {
            item.push(l.slice(Math.min(indentOf(l), cur.width)));
            i++;
            continue;
          }
          // Lazy continuation of the item's paragraph.
          if (!interrupts(l) && !listMarker(l)) {
            item.push(l);
            i++;
            continue;
          }
          break;
        }
        list.items.push(parseBlocks(item, depth + 1));
        // Allow blank lines between sibling items.
        let k = i;
        while (k < lines.length && isBlank(lines[k])) k++;
        const next = k < lines.length ? listMarker(lines[k]) : null;
        if (k > i && next && next.ordered === lm.ordered && next.kind === lm.kind) i = k;
      }
      out.push(list);
      continue;
    }

    // Paragraph: consecutive lines until a blank line or another block.
    const para = [line.trim()];
    i++;
    while (i < lines.length && !isBlank(lines[i]) && !interrupts(lines[i])) {
      para.push(lines[i].trim());
      i++;
    }
    out.push({ type: "para", children: parseInline(para.join("\n")) });
  }
  return out;
}

// ---------------------------------------------------------------- inline

const PUNCT = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
const isSpace = (c) => c === undefined || c === " " || c === "\t" || c === "\n";
const isWord = (c) => c !== undefined && /[\p{L}\p{N}_]/u.test(c);

// Finder caches "next position >= from where pred holds" per key. Because the
// predicates don't depend on `from`, a cached hit at or after `from` is still
// the right answer and a cached miss stays a miss for any later `from`. This
// keeps repeated failed searches (e.g. "[[[[[" or "*****") linear overall.
class Finder {
  constructor(s) {
    this.s = s;
    this.cache = new Map();
  }
  find(key, from, needle, pred) {
    const c = this.cache.get(key);
    if (c && c.from <= from && (c.pos === -1 || c.pos >= from)) return c.pos;
    let p = from;
    for (;;) {
      p = this.s.indexOf(needle, p);
      if (p === -1 || !pred || pred(p)) break;
      p++;
    }
    this.cache.set(key, { from, pos: p });
    return p;
  }
}

export function parseInline(s, depth = 0, inLink = false) {
  const out = [];
  let buf = "";
  const flush = () => {
    if (buf) out.push({ type: "text", text: buf });
    buf = "";
  };
  if (depth >= MAX_INLINE_DEPTH) {
    s.split("\n").forEach((part, k) => {
      if (k > 0) out.push({ type: "br" });
      if (part) out.push({ type: "text", text: part });
    });
    return out;
  }
  const f = new Finder(s);
  let i = 0;
  while (i < s.length) {
    const c = s[i];

    if (c === "\\" && i + 1 < s.length && PUNCT.includes(s[i + 1])) {
      buf += s[i + 1];
      i += 2;
      continue;
    }

    if (c === "\n") {
      flush();
      out.push({ type: "br" });
      i++;
      continue;
    }

    if (c === "`") {
      let n = 1;
      while (s[i + n] === "`") n++;
      const tick = "`".repeat(n);
      const close = f.find(`code${n}`, i + n, tick, (p) => s[p - 1] !== "`" && s[p + n] !== "`");
      if (close !== -1) {
        flush();
        let code = s.slice(i + n, close).replace(/\n/g, " ");
        if (code.length > 2 && code[0] === " " && code.at(-1) === " " && code.trim()) code = code.slice(1, -1);
        out.push({ type: "code", text: code });
        i = close + n;
      } else {
        buf += tick;
        i += n;
      }
      continue;
    }

    if (c === "*" || c === "_") {
      const strong = s[i + 1] === c;
      const d = strong ? c + c : c;
      const n = d.length;
      // Opener must be followed by non-space; "_" must not be inside a word.
      const canOpen = !isSpace(s[i + n]) && (c === "*" || !isWord(s[i - 1]));
      if (canOpen) {
        const close = f.find(`em${d}`, i + n + 1, d, (p) => {
          if (isSpace(s[p - 1])) return false;
          if (c === "_" && isWord(s[p + n])) return false;
          // A single delimiter must not be half of a double one.
          if (!strong && (s[p + 1] === c || s[p - 1] === c)) return false;
          return true;
        });
        if (close !== -1) {
          flush();
          out.push({ type: strong ? "strong" : "em", children: parseInline(s.slice(i + n, close), depth + 1, inLink) });
          i = close + n;
          continue;
        }
      }
      buf += d;
      i += n;
      continue;
    }

    if (c === "[" && !inLink) {
      const link = matchLink(s, i, f);
      if (link) {
        const href = safeHref(link.url);
        if (href) {
          flush();
          out.push({ type: "link", href, children: parseInline(link.label, depth + 1, true) });
        } else {
          buf += s.slice(i, link.end); // unsafe or invalid URL: show as typed
        }
        i = link.end;
        continue;
      }
    }

    buf += c;
    i++;
  }
  flush();
  return out;
}

// [label](url) starting at s[i] === "[". No nested brackets in the label and
// no ")" in the URL; that's enough for what agents write.
function matchLink(s, i, f) {
  const rb = f.find("]", i + 1, "]");
  if (rb === -1 || s[rb + 1] !== "(") return null;
  // A "[" between i and rb means this isn't the innermost label.
  const lb = f.find("[", i + 1, "[");
  if (lb !== -1 && lb < rb) return null;
  const rp = f.find(")", rb + 2, ")");
  if (rp === -1) return null;
  const url = s.slice(rb + 2, rp).trim();
  if (!url || /\s/.test(url)) return null;
  return { label: s.slice(i + 1, rb), url, end: rp + 1 };
}
