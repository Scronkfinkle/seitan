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
//   { type: "list", ordered: bool, start: number, items: Block[][],
//     tasks: (null | bool)[] }   tasks[k]: null, or whether item k is checked
//   { type: "table", align: ("left"|"center"|"right"|null)[],
//     head: Inline[][], rows: Inline[][][] }   every row has align.length cells
//   { type: "hr" }
//   { type: "note", text }   a remark from the renderer itself (not message
//     content), e.g. that a table was too big and the rest follows as text
// Inline nodes:
//   { type: "text", text } | { type: "code", text } | { type: "br" }
//   { type: "strong", children } | { type: "em", children }
//   { type: "del", children }
//   { type: "link", href, children }   (also bare and <angle> http(s) autolinks)
//
// The parser is meant to stay roughly linear: delimiter searches are cached
// (see Finder), code spans use a one-pass index of backtick runs, and nesting
// depth is capped. Output size is bounded too: tables get a cell budget per
// table and per message (each cell becomes DOM nodes, and padding short rows
// would otherwise let "|\n" lines turn into 64 cells each).

const MAX_BLOCK_DEPTH = 8;
const MAX_INLINE_DEPTH = 6;
const MAX_TABLE_COLS = 64;
const MAX_TABLE_ROWS = 500;
export const MAX_TABLE_CELLS = 2_500; // per table, header included
export const MAX_MESSAGE_CELLS = 5_000; // all tables in one message
const MAX_AUTOLINK = 2048;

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
  return parseBlocks(lines, 0, { cells: MAX_MESSAGE_CELLS });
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

// ---------------------------------------------------------------- tables

// splitRow splits a table row on unescaped pipes, dropping one optional
// leading and trailing pipe. "\|" becomes a literal "|" in the cell (also
// inside code spans, as in GFM). Returns null if the line has no unescaped
// pipe at all, or more than `max` cells.
function splitRow(line, max = MAX_TABLE_COLS) {
  const s = line.trim();
  const cells = [];
  let cur = "";
  let pipes = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === "\\" && s[i + 1] === "|") {
      cur += "|";
      i++;
    } else if (c === "|") {
      pipes++;
      if (i > 0) {
        cells.push(cur.trim());
        if (cells.length > max) return null;
      }
      cur = "";
    } else {
      cur += c;
    }
  }
  if (!pipes) return null;
  // A trailing pipe closes the last cell; otherwise the rest is a cell.
  if (cur.trim() !== "" || s.at(-1) !== "|" || s.at(-2) === "\\") cells.push(cur.trim());
  return cells.length > max ? null : cells;
}

const DELIM_CELL = /^:?-+:?$/;

// tableStart returns the header cells and column alignments if lines[i] and
// lines[i+1] are a GFM table header and delimiter row, else null.
function tableStart(lines, i) {
  const head = lines[i];
  const delim = lines[i + 1];
  if (delim === undefined || !head.includes("|") || !delim.includes("-")) return null;
  if (indentOf(head) > 3 || indentOf(delim) > 3) return null;
  const d = splitRow(delim);
  if (!d || !d.every((c) => DELIM_CELL.test(c))) return null;
  const h = splitRow(head);
  if (!h || h.length !== d.length) return null;
  const align = d.map((c) => {
    const l = c[0] === ":";
    const r = c.at(-1) === ":";
    return l && r ? "center" : r ? "right" : l ? "left" : null;
  });
  return { head: h, align };
}

// Code blocks holding table text that went over the cell budget, so that
// adjacent over-budget tables share one block (and one note).
const overflow = new WeakSet();
function overflowBlock(text) {
  const b = { type: "code", lang: "", text };
  overflow.add(b);
  return b;
}

// tableRow returns the cells of lines[i] if it continues a table body (has a
// pipe; not blank, another block, or a new table), else null. Over-wide rows
// are split in full here and cut to the header's width by the caller.
function tableRow(lines, i) {
  const l = lines[i];
  if (isBlank(l) || (interrupts(l) && !l.trimStart().startsWith("|")) || tableStart(lines, i)) return null;
  return splitRow(l, Infinity);
}

// tableEnd returns the index just past the table body rows starting at
// lines[i], taking at most max rows.
function tableEnd(lines, i, max) {
  let j = i;
  while (j < lines.length && j - i < max && tableRow(lines, j)) j++;
  return j;
}

// Does this line start a non-paragraph block (so it ends a paragraph)?
function interrupts(line) {
  if (FENCE.test(line) || HEADING.test(line) || HR.test(line) || QUOTE.test(line)) return true;
  const lm = listMarker(line);
  return !!lm && lm.rest.trim() !== "" && (!lm.ordered || lm.start === 1);
}

// budget.cells: table cells this message may still produce (shared by nested
// blocks).
function parseBlocks(lines, depth, budget) {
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
      out.push({ type: "quote", children: parseBlocks(inner, depth + 1, budget) });
      continue;
    }

    const t = tableStart(lines, i);
    if (t) {
      const n = t.align.length;
      const fit = (cells) => {
        const row = cells.slice(0, n);
        while (row.length < n) row.push("");
        return row.map((c) => parseInline(c));
      };
      // Every row costs n cells (short rows are padded), header included.
      let room = Math.min(MAX_TABLE_CELLS, budget.cells);
      if (room < n) {
        // No cells left for this message: show the whole table as text,
        // in the same block as the overflow just before it, if any.
        const end = tableEnd(lines, i + 2, MAX_TABLE_ROWS);
        const text = lines.slice(i, end).join("\n");
        const last = out.at(-1);
        if (overflow.has(last)) last.text += `\n${text}`;
        else {
          out.push({ type: "note", text: "Too many table cells in this message: the rest of its tables are shown as plain text." });
          out.push(overflowBlock(text));
        }
        i = end;
        continue;
      }
      const table = { type: "table", align: t.align, head: fit(t.head), rows: [] };
      room -= n;
      i += 2;
      // Body rows: lines with a pipe, up to a blank line or another block.
      while (i < lines.length && table.rows.length < MAX_TABLE_ROWS && room >= n) {
        const cells = tableRow(lines, i);
        if (!cells) break;
        table.rows.push(fit(cells));
        room -= n;
        i++;
      }
      budget.cells -= n * (table.rows.length + 1);
      out.push(table);
      if (room < n && table.rows.length < MAX_TABLE_ROWS) {
        // Out of cells: the rest of this table's rows follow as plain text.
        const end = tableEnd(lines, i, MAX_TABLE_ROWS - table.rows.length);
        if (end > i) {
          const k = end - i;
          out.push({ type: "note", text: `Table too large to show in full: the remaining ${k} row${k === 1 ? " is" : "s are"} below as plain text.` });
          out.push(overflowBlock(lines.slice(i, end).join("\n")));
          i = end;
        }
      }
      continue;
    }

    const lm = listMarker(line);
    if (lm) {
      const list = { type: "list", ordered: lm.ordered, start: lm.start, items: [], tasks: [] };
      while (i < lines.length) {
        const cur = listMarker(lines[i]);
        if (!cur || cur.ordered !== lm.ordered || cur.kind !== lm.kind) break;
        // GFM task list item: "- [ ] todo" / "- [x] done".
        const task = /^\[([ xX])\](?:[ \t]+|$)/.exec(cur.rest);
        list.tasks.push(task ? task[1] !== " " : null);
        const item = [task ? cur.rest.slice(task[0].length) : cur.rest];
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
        list.items.push(parseBlocks(item, depth + 1, budget));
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
    while (i < lines.length && !isBlank(lines[i]) && !interrupts(lines[i]) && !tableStart(lines, i)) {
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

// TickRuns indexes every maximal run of backticks in s in one pass, grouped
// by run length. next(n, from) returns the start of the first run of exactly
// n backticks at or after `from`, or -1. Callers ask with non-decreasing
// `from`, so each length's cursor only moves forward: linear overall, where
// searching the string once per distinct run length was ~O(n^1.5).
class TickRuns {
  constructor(s) {
    this.runs = new Map(); // length -> { starts: number[], k: cursor }
    for (let p = s.indexOf("`"); p !== -1; ) {
      let q = p + 1;
      while (s[q] === "`") q++;
      const len = q - p;
      let r = this.runs.get(len);
      if (!r) this.runs.set(len, (r = { starts: [], k: 0 }));
      r.starts.push(p);
      p = s.indexOf("`", q);
    }
  }
  next(n, from) {
    const r = this.runs.get(n);
    if (!r) return -1;
    while (r.k < r.starts.length && r.starts[r.k] < from) r.k++;
    return r.k < r.starts.length ? r.starts[r.k] : -1;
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
  let ticks = null; // TickRuns, built on the first backtick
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
      // The closer is the next maximal run of exactly n backticks.
      ticks ??= new TickRuns(s);
      const close = ticks.next(n, i + n);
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

    // ~~strikethrough~~: exactly two tildes. A single "~" (as in "~5 min")
    // and runs of three or more stay literal.
    if (c === "~") {
      let n = 1;
      while (s[i + n] === "~") n++;
      if (n === 2 && !isSpace(s[i + 2])) {
        const close = f.find("del", i + 3, "~~", (p) => !isSpace(s[p - 1]) && s[p - 1] !== "~" && s[p + 2] !== "~");
        if (close !== -1) {
          flush();
          out.push({ type: "del", children: parseInline(s.slice(i + 2, close), depth + 1, inLink) });
          i = close + 2;
          continue;
        }
      }
      buf += "~".repeat(n);
      i += n;
      continue;
    }

    // Autolinks: <https://...>, and bare http(s):// URLs at the start of a
    // line, after whitespace, or after "*_~(" or a quote (as in GFM; but not
    // the "(" of a "[label](" that didn't make a link).
    if (!inLink && (c === "<" || (c === "h" && AUTOLINK_AFTER.test(s[i - 1] ?? " ") && s.slice(i - 2, i) !== "]("))) {
      const auto = matchAutolink(s, i);
      if (auto) {
        if (auto.href) {
          flush();
          out.push({ type: "link", href: auto.href, children: [{ type: "text", text: auto.text }] });
        } else {
          buf += s.slice(i, auto.end); // not a valid URL: skip past it as text
        }
        i = auto.end;
        continue;
      }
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

const URL_START = /^https?:\/\//i;
const AUTOLINK_AFTER = /[\s*_~("']/;

// matchAutolink recognises "<http(s)://...>" or a bare "http(s)://..." at
// s[i]. A bare URL ends at whitespace or "<", minus trailing punctuation and
// any ")" without a matching "(" (so "(see https://x.y)" works). href is
// null if the URL doesn't pass safeHref; the caller then shows the text as
// typed. Scanning is capped at MAX_AUTOLINK chars.
function matchAutolink(s, i) {
  if (s[i] === "<") {
    if (!URL_START.test(s.slice(i + 1, i + 9))) return null;
    let j = i + 1;
    const lim = Math.min(s.length, i + 1 + MAX_AUTOLINK);
    while (j < lim && s[j] !== ">" && s[j] !== "<" && !isSpace(s[j])) j++;
    if (s[j] !== ">") return null;
    const text = s.slice(i + 1, j);
    return { href: safeHref(text), text, end: j + 1 };
  }
  if (!URL_START.test(s.slice(i, i + 8))) return null;
  let j = i;
  let open = 0;
  let close = 0;
  const lim = Math.min(s.length, i + MAX_AUTOLINK);
  for (; j < lim && s[j] !== "<" && !isSpace(s[j]); j++) {
    if (s[j] === "(") open++;
    else if (s[j] === ")") close++;
  }
  // Trim trailing punctuation and unbalanced closing parens.
  for (;;) {
    const last = s[j - 1];
    if (".,:;!?'\"*_~".includes(last)) j--;
    else if (last === ")" && close > open) {
      j--;
      close--;
    } else break;
  }
  const text = s.slice(i, j);
  return { href: /^https?:\/\/[^/?#]/i.test(text) ? safeHref(text) : null, text, end: j };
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
