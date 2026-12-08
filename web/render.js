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

/**
 * Build one message as an <article class="msg">.
 * m: { seq, from, body, at (Date|string), tag?, mine?, notice?, bad? }
 * tag is the sender tag (4 hex chars), shown muted after the name.
 * opts.formatTime(date) → string for the timestamp (default: local time).
 */
export function messageElement(m, { formatTime = (d) => d.toLocaleTimeString() } = {}) {
  const el = document.createElement("article");
  el.className = "msg";
  if (m.bad) el.classList.add("bad");
  else if (m.mine) el.classList.add("mine");
  else if (m.notice) el.classList.add("notice");
  else el.classList.add(authorClass(m.from, m.tag));
  const head = document.createElement("div");
  head.className = "head";
  const from = document.createElement("span");
  from.className = "from";
  from.textContent = m.from;
  const at = document.createElement("time");
  const when = new Date(m.at);
  if (!Number.isNaN(when.getTime())) {
    at.textContent = formatTime(when);
    at.dateTime = when.toISOString();
  }
  at.title = `#${m.seq}`;
  head.append(from);
  // Sender tag (#3f9a): names are self-chosen, the tag tells namesakes apart.
  if (!m.bad && TAG_RE.test(m.tag ?? "")) head.append(tagElement(m.tag));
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
  raw.textContent = m.body;
  if (m.bad) {
    el.append(head, raw);
    return el;
  }
  const body = document.createElement("div");
  body.className = "md";
  body.append(renderMarkdown(m.body));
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
