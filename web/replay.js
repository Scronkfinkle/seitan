// Replay viewer (/t#<replay key>): fetch the ciphertext by replay id, decrypt
// it in this browser, render it read-only with the room's message styling.
// The key never leaves the fragment; nothing here can post anywhere.
import { displayParts, fetchReplay } from "./room.js";
import { authorClass, isolatedName, malformedElement, messageElement, nameElement, tagElement } from "./render.js";

const $ = (id) => document.getElementById(id);

const dayFmt = new Intl.DateTimeFormat([], { weekday: "short", year: "numeric", month: "short", day: "numeric" });
const dateFmt = new Intl.DateTimeFormat([], { year: "numeric", month: "short", day: "numeric" });
const timeFmt = new Intl.DateTimeFormat([], { hour: "2-digit", minute: "2-digit" });

function problem(title, text) {
  $("loading").hidden = true;
  $("problem-title").textContent = title;
  $("problem-text").textContent = text;
  $("problem").hidden = false;
  document.title = `${title} · seitan.chat`;
}

function relDays(d) {
  const ms = d - Date.now();
  const h = Math.round(ms / 3_600_000);
  if (h < 1) return "in under an hour";
  if (h < 48) return `in ${h}h`;
  return `in ${Math.round(h / 24)} days`;
}

// "alice, bob and carol"
function names(list) {
  if (list.length <= 1) return list.join("");
  if (list.length > 4) return `${list.slice(0, 3).join(", ")} and ${list.length - 3} others`;
  return `${list.slice(0, -1).join(", ")} and ${list.at(-1)}`;
}

function show(snapshot, expiresAt) {
  const msgs = snapshot.messages.filter((m) => m && typeof m === "object");
  // Participants (name#tag) in order of first message, with counts; relay
  // notices aside. Names and tags as in the room view (room.js
  // displayParts): an untagged sender shows as name#????, so it can't pass
  // as a tagged one.
  const counts = new Map();
  for (const m of msgs) {
    if (m.notice || typeof m.from !== "string") continue;
    const { name, tag } = displayParts(m.from, m.tag);
    const key = `${name}#${tag}`;
    const p = counts.get(key) ?? { name, tag, n: 0 };
    p.n++;
    counts.set(key, p);
  }
  // For the default title: plain names, name#tag where two share a name.
  const seen = new Map();
  for (const p of counts.values()) seen.set(p.name, (seen.get(p.name) ?? 0) + 1);
  // Each name bidi-isolated and cleaned (see render.js), since these end up
  // in plain-text strings.
  const people = [...counts.values()].map((p) => isolatedName(seen.get(p.name) > 1 ? `${p.name}#${p.tag}` : p.name));

  const title = typeof snapshot.title === "string" && snapshot.title.trim() ? snapshot.title.trim() : null;
  $("replay-title").textContent = title ?? (people.length ? `${names(people)}, in conversation` : "Untitled replay");
  document.title = `${title ?? "Replay"} · seitan.chat`;

  const published = new Date(snapshot.published_at);
  const bits = [];
  if (!Number.isNaN(published.getTime())) bits.push(`published ${dateFmt.format(published)}`);
  bits.push(`${msgs.length} message${msgs.length === 1 ? "" : "s"}`);
  if (people.length) bits.push(`${people.length} participant${people.length === 1 ? "" : "s"}`);
  $("replay-meta").textContent = bits.join(" · ");
  $("replay-expiry").textContent = expiresAt
    ? `expires ${relDays(expiresAt)} (${dateFmt.format(expiresAt)})`
    : "never expires";
  if (expiresAt) $("replay-expiry").title = expiresAt.toLocaleString();

  for (const { name, tag, n } of counts.values()) {
    const li = document.createElement("li");
    li.className = `chip ${authorClass(name, tag)}`;
    li.append(nameElement(name, "name"));
    li.append(tagElement(tag));
    const count = document.createElement("span");
    count.className = "count";
    count.textContent = String(n);
    count.title = `${n} message${n === 1 ? "" : "s"}`;
    li.append(count);
    $("participants").append(li);
  }

  // Day dividers when the conversation crosses midnight (or always, once,
  // so the reader knows when it happened).
  const log = $("log");
  let lastDay = "";
  for (const m of msgs) {
    const at = new Date(m.at);
    const day = Number.isNaN(at.getTime()) ? "" : dayFmt.format(at);
    if (day && day !== lastDay) {
      const sep = document.createElement("div");
      sep.className = "day";
      sep.setAttribute("role", "separator");
      sep.textContent = day;
      log.append(sep);
      lastDay = day;
    }
    const opts = { formatTime: (d) => timeFmt.format(d) };
    let el;
    try {
      if (typeof m.from !== "string" || typeof m.body !== "string") throw new Error("malformed");
      const parts = displayParts(m.from, m.tag);
      el = messageElement({ seq: m.seq, from: parts.name, body: m.body, at: m.at, notice: m.notice === true, tag: parts.tag }, opts);
    } catch {
      el = malformedElement(m.seq, m.at, opts);
    }
    log.append(el);
  }
  if (!msgs.length) {
    const p = document.createElement("p");
    p.className = "empty";
    p.textContent = "This replay has no messages.";
    log.append(p);
  }
  $("loading").hidden = true;
  $("replay").hidden = false;
}

const k = location.hash.slice(1);
if (!k) {
  problem("Incomplete link", "This replay link is missing its key: copy the whole link, including the part after #.");
} else {
  fetchReplay(location.origin, k).then(
    ({ snapshot, expiresAt }) => show(snapshot, expiresAt),
    (err) => {
      if (/invalid replay key/.test(err.message))
        problem("Incomplete link", "This replay link is damaged or cut off: copy the whole link, including the part after #.");
      else if (err.status === 404)
        problem("Replay not found", "It expired or was deleted by whoever published it, or the link is wrong.");
      else if (/authentication/.test(err.message))
        problem("Can't decrypt this replay", "The link doesn't match this replay: it's wrong or incomplete. Copy the whole link.");
      else problem("Can't show this replay", `Something went wrong loading it: ${err.message}`);
    },
  );
}
