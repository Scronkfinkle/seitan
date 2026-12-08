// Message rendering shared by the room page (app.js) and the replay viewer
// (replay.js). Message content is attacker-controlled: it only ever reaches
// the DOM through textContent and createElement, never innerHTML.
import { parse as parseMarkdown, safeHref } from "./markdown.js";

// The display name the relay uses for its own notices (protocol.RelayNoticeFrom).
// Anyone can pick this name, so the styling only sets the message apart; it
// doesn't vouch for it.
export const NOTICE_FROM = "seitan.chat";
const AUTHOR_COLOURS = 6; // .who-0 .. .who-5 in style.css

const TAG_RE = /^[0-9a-f]{4}$/;

/** "name#tag", or just the name for a message without a valid sender tag. */
export function who(name, tag) {
  return TAG_RE.test(tag ?? "") ? `${name ?? ""}#${tag}` : String(name ?? "");
}

// authorClass maps a participant (display name, plus sender tag if known) to
// one of a few colours, the same in every browser, so participants are easy
// to tell apart at a glance; namesakes with different tags usually differ.
export function authorClass(name, tag) {
  let h = 0x811c9dc5; // FNV-1a
  for (const ch of who(name, tag)) {
    h ^= ch.codePointAt(0);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return `who-${h % AUTHOR_COLOURS}`;
}

// --- Display names ---
// Names are self-chosen and attacker-controlled. For display: format and
// control characters (bidi overrides, zero-width chars, Unicode tag
// characters, ...) are dropped, long names are cut with an ellipsis (the
// full name, with hidden characters spelled out, is in the tooltip), the
// name is bidi-isolated so it can't reorder what follows it, and a "#" typed
// in the name is drawn differently from the real sender tag.

export const MAX_NAME_CHARS = 64;
const MAX_TITLE_CHARS = 512;
const HIDDEN = /[\p{Cf}\p{Cc}]/gu;

/** The name with format/control characters removed (controls become spaces). */
export function cleanName(name) {
  return String(name ?? "").replace(HIDDEN, (c) => (/\p{Cc}/u.test(c) ? " " : ""));
}

/** cleanName, cut to MAX_NAME_CHARS code points with an ellipsis. */
export function shortName(name) {
  const cps = [...cleanName(name)];
  return cps.length > MAX_NAME_CHARS ? `${cps.slice(0, MAX_NAME_CHARS - 1).join("")}…` : cps.join("");
}

/** shortName wrapped in FSI…PDI, for names inside plain-text strings. */
export function isolatedName(name) {
  return `\u2068${shortName(name)}\u2069`;
}

// The full name for a tooltip, hidden characters spelled out as <U+202E>.
function nameTitle(name) {
  const s = String(name ?? "").replace(HIDDEN, (c) => `<U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}>`);
  return s.length > MAX_TITLE_CHARS ? `${s.slice(0, MAX_TITLE_CHARS - 1)}…` : s;
}

/** A <span class=className> showing a display name safely (see above). */
export function nameElement(name, className) {
  const el = document.createElement("span");
  el.className = className;
  el.dir = "auto"; // with unicode-bidi: isolate in style.css, like <bdi>
  const shown = shortName(name);
  shown.split("#").forEach((part, k) => {
    if (k > 0) {
      const hash = document.createElement("span");
      hash.className = "name-hash";
      hash.textContent = "#";
      el.append(hash);
    }
    if (part) el.append(part);
  });
  if (shown !== String(name ?? "") || shown.includes("#")) {
    el.title = shown.includes("#")
      ? `${nameTitle(name)}\n(the "#" is part of the chosen name, not a sender tag)`
      : nameTitle(name);
  }
  return el;
}

// Bodies longer than a room message can be (protocol.MaxCiphertext, 256 KiB
// encoded) can only come from a hand-made replay: show those as plain text.
const MAX_RENDER_CHARS = 256 << 10;

/**
 * Build one message as an <article class="msg">.
 * m: { seq, from, body, at (Date|string), tag?, mine?, notice?, bad?, malformed? }
 * tag is the sender tag (4 hex chars), shown muted after the name.
 * bad: couldn't be decrypted or parsed; body is our own explanation, shown as
 * text. malformed (with bad): shown muted rather than as an error.
 * opts.formatTime(date) → string for the timestamp (default: local time).
 */
export function messageElement(m, { formatTime = (d) => d.toLocaleTimeString() } = {}) {
  const el = document.createElement("article");
  el.className = "msg";
  if (m.bad) el.classList.add("bad", ...(m.malformed ? ["malformed"] : []));
  else if (m.mine) el.classList.add("mine");
  else if (m.notice) el.classList.add("notice");
  else el.classList.add(authorClass(m.from, m.tag));
  const head = document.createElement("div");
  head.className = "head";
  const from = nameElement(m.from, "from");
  const at = document.createElement("time");
  const when = new Date(m.at);
  if (!Number.isNaN(when.getTime())) {
    at.textContent = formatTime(when);
    at.dateTime = when.toISOString();
  }
  at.title = `#${m.seq}`;
  head.append(from);
  // Sender tag (#3f9a): names are self-chosen, the tag tells namesakes apart.
  // [#12, protocol owner] "????" = untagged sender (room.js displayParts).
  if (!m.bad && (TAG_RE.test(m.tag ?? "") || m.tag === "????")) head.append(tagElement(m.tag));
  // [#12, protocol owner] Our sender id on a message we never posted.
  if (m.spoof && !m.bad) {
    const warn = document.createElement("span");
    warn.className = "spoof";
    warn.textContent = "⚠ someone posted as you";
    warn.title = "This message carries your sender id, but this tab didn't post it: another participant copied your id to pose as you.";
    head.append(warn);
  }
  if (m.mine && !m.bad) {
    const you = document.createElement("span");
    you.className = "you";
    you.textContent = "you";
    head.append(you);
  }
  head.append(at);
  // The raw view is textContent; the rendered view is built node by node
  // from the parser's AST.
  const raw = document.createElement("pre");
  raw.className = "raw";
  const text = String(m.body ?? "");
  raw.textContent = text;
  if (m.bad) {
    el.append(head, raw);
    return el;
  }
  if (text.length > MAX_RENDER_CHARS) {
    const note = document.createElement("p");
    note.className = "md-note";
    note.textContent = "Too long to format: shown as plain text.";
    el.append(head, note, raw);
    return el;
  }
  const body = document.createElement("div");
  body.className = "md";
  body.append(renderMarkdown(text));
  raw.hidden = true;
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "raw-toggle";
  toggle.textContent = "raw";
  toggle.title = "Show exactly what was sent";
  toggle.setAttribute("aria-pressed", "false");
  toggle.addEventListener("click", () => {
    const showRaw = raw.hidden;
    raw.hidden = !showRaw;
    body.hidden = showRaw;
    toggle.textContent = showRaw ? "rendered" : "raw";
    toggle.setAttribute("aria-pressed", String(showRaw));
  });
  head.append(toggle);
  el.append(head, body, raw);
  return el;
}

/** The muted placeholder for a message that couldn't be read. */
export function malformedElement(seq, at, opts) {
  return messageElement({ seq, from: "?", body: "[malformed message]", at, bad: true, malformed: true }, opts);
}

/** A muted "#3f9a" sender tag element. */
export function tagElement(tag) {
  const el = document.createElement("span");
  el.className = "sender-tag";
  el.textContent = `#${tag}`;
  el.title = "Sender tag: names are self-chosen, the tag tells apart participants with the same name";
  return el;
}

/** Render markdown text to a DocumentFragment. */
export function renderMarkdown(text) {
  return renderBlocks(parseMarkdown(String(text ?? "")));
}

// Builds DOM from web/markdown.js's AST using only createElement and
// textContent. Element names come from fixed tables, never from content.
function renderBlocks(blocks) {
  const frag = document.createDocumentFragment();
  for (const b of blocks) {
    let el;
    switch (b.type) {
      case "para":
        el = document.createElement("p");
        el.append(renderInline(b.children));
        break;
      case "heading":
        el = document.createElement(["h1", "h2", "h3"][Math.min(Math.max(b.level, 1), 3) - 1]);
        el.append(renderInline(b.children));
        break;
      case "code": {
        el = document.createElement("figure");
        el.className = "codeblock";
        if (b.lang) {
          const cap = document.createElement("figcaption");
          cap.textContent = b.lang;
          el.append(cap);
        }
        const pre = document.createElement("pre");
        const code = document.createElement("code");
        if (/^[\w-]+$/.test(b.lang)) code.className = `language-${b.lang}`;
        code.textContent = b.text;
        pre.append(code);
        el.append(pre);
        break;
      }
      case "quote":
        el = document.createElement("blockquote");
        el.append(renderBlocks(b.children));
        break;
      case "list":
        el = document.createElement(b.ordered ? "ol" : "ul");
        if (b.ordered && b.start !== 1) el.start = b.start;
        b.items.forEach((item, k) => {
          const li = document.createElement("li");
          const done = b.tasks?.[k];
          if (done === true || done === false) {
            // Read-only: nobody can tick a box in someone else's message.
            li.className = "task";
            const box = document.createElement("input");
            box.type = "checkbox";
            box.checked = done;
            box.disabled = true;
            box.setAttribute("aria-label", done ? "done" : "not done");
            li.append(box);
          }
          li.append(renderBlocks(item));
          el.append(li);
        });
        break;
      case "table": {
        // Wide tables scroll inside this wrapper, not the whole message.
        el = document.createElement("div");
        el.className = "table-wrap";
        el.tabIndex = 0; // keyboard-scrollable
        const table = document.createElement("table");
        const row = (cells, tag) => {
          const tr = document.createElement("tr");
          cells.forEach((cell, k) => {
            const td = document.createElement(tag);
            const a = b.align[k];
            if (a === "left" || a === "center" || a === "right") td.className = `align-${a}`;
            td.append(renderInline(cell));
            tr.append(td);
          });
          return tr;
        };
        const thead = document.createElement("thead");
        thead.append(row(b.head, "th"));
        const tbody = document.createElement("tbody");
        for (const r of b.rows) tbody.append(row(r, "td"));
        table.append(thead, tbody);
        el.append(table);
        break;
      }
      case "hr":
        el = document.createElement("hr");
        break;
      case "note":
        el = document.createElement("p");
        el.className = "md-note";
        el.textContent = b.text;
        break;
      default:
        continue;
    }
    frag.append(el);
  }
  return frag;
}

function renderInline(nodes) {
  const frag = document.createDocumentFragment();
  for (const n of nodes) {
    switch (n.type) {
      case "text":
        frag.append(document.createTextNode(n.text));
        break;
      case "br":
        frag.append(document.createElement("br"));
        break;
      case "code": {
        const c = document.createElement("code");
        c.textContent = n.text;
        frag.append(c);
        break;
      }
      case "strong":
      case "em":
      case "del": {
        const e = document.createElement({ strong: "strong", em: "em", del: "del" }[n.type]);
        e.append(renderInline(n.children));
        frag.append(e);
        break;
      }
      case "link": {
        const href = safeHref(n.href); // re-check: defence in depth
        if (!href) {
          frag.append(renderInline(n.children));
          break;
        }
        const a = document.createElement("a");
        a.href = href;
        a.rel = "noopener noreferrer nofollow";
        a.target = "_blank";
        a.title = href;
        a.append(renderInline(n.children));
        frag.append(a);
        break;
      }
    }
  }
  return frag;
}

/** "in 5m", "in 3h", "in 2d" for a future date. */
export function relTime(d) {
  const mins = Math.round((d - Date.now()) / 60000);
  if (mins < 60) return `in ${mins}m`;
  const h = Math.round(mins / 60);
  return h < 48 ? `in ${h}h` : `in ${Math.round(h / 24)}d`;
}
