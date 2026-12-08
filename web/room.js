// Browser/Node implementation of internal/protocol. Must stay byte-compatible.
// Uses only WebCrypto, so it runs unchanged in browsers and Node >= 20.

const enc = new TextEncoder();
// fatal: invalid UTF-8 is an error, as in Go's parseEnvelope (utf8.Valid).
// ignoreBOM: keep a leading BOM so JSON.parse rejects it, as Go does.
const dec = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const subtle = globalThis.crypto.subtle;

export function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/**
 * Strict base64url decoding, like Go's RawURLEncoding.Strict() (decodeB64):
 * only [A-Za-z0-9_-], no padding or whitespace, no length ≡ 1 (mod 4), and
 * unused trailing bits must be zero (the encoding is canonical).
 */
export function unb64url(str) {
  str = String(str);
  if (!/^[A-Za-z0-9_-]*$/.test(str) || str.length % 4 === 1) throw new Error("invalid base64url");
  const s = atob(str.replaceAll("-", "+").replaceAll("_", "/"));
  const out = Uint8Array.from(s, (c) => c.charCodeAt(0));
  if (b64url(out) !== str) throw new Error("invalid base64url: non-canonical");
  return out;
}

// --- Strict JSON (protocol/strict.go) ---
// Envelopes are exactly {"sid":string,"from":string,"body":string,"at":RFC3339}
// and replay snapshots have a fixed shape too. Anything else is rejected, so
// the browser and the Go clients can never read different senders or bodies
// out of the same plaintext.
//
// JSON.parse silently keeps the last of duplicate keys. To catch duplicates
// we count key tokens in the raw text (a string literal followed by ':'; the
// text already passed JSON.parse, so every such string is an object key) and
// compare with the number of own keys in the parsed result, summed over every
// object. Any duplicate key anywhere makes the raw count larger.

function countKeyTokens(text) {
  let n = 0;
  for (let i = 0; i < text.length; i++) {
    if (text[i] !== '"') continue;
    for (i++; text[i] !== '"'; i++) if (text[i] === "\\") i++;
    let j = i + 1;
    while (" \t\n\r".includes(text[j]) && j < text.length) j++;
    if (text[j] === ":") n++;
  }
  return n;
}

function countKeys(v) {
  if (Array.isArray(v)) return v.reduce((n, x) => n + countKeys(x), 0);
  if (v === null || typeof v !== "object") return 0;
  return Object.keys(v).reduce((n, k) => n + 1 + countKeys(v[k]), 0);
}

/** JSON.parse that throws on duplicate keys at any depth. */
function parseStrictJSON(text) {
  const v = JSON.parse(text);
  if (countKeyTokens(text) !== countKeys(v)) throw new Error("duplicate key");
  return v;
}

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** Throws unless obj has all of `required`, nothing outside required ∪ optional (case-sensitive). */
function checkKeys(obj, required, optional = []) {
  if (!isObject(obj)) throw new Error("not a JSON object");
  for (const k of Object.keys(obj)) {
    if (!required.includes(k) && !optional.includes(k)) throw new Error(`unexpected key ${JSON.stringify(k)}`);
  }
  for (const k of required) if (!Object.hasOwn(obj, k)) throw new Error(`missing key ${JSON.stringify(k)}`);
}

function checkString(obj, k) {
  if (typeof obj[k] !== "string") throw new Error(`"${k}" must be a string`);
}

const RFC3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d{1,9})?(Z|[+-](\d{2}):(\d{2}))$/;

/** Same syntax and range checks as protocol.parseTime. */
export function isRFC3339(s) {
  const m = typeof s === "string" && RFC3339.exec(s);
  if (!m) return false;
  const [y, mo, d, h, mi, sec] = m.slice(1, 7).map(Number);
  const leap = y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][mo - 1];
  if (!days || d < 1 || d > days || h > 23 || mi > 59 || sec > 59) return false;
  return m[8] === "Z" || (Number(m[9]) <= 23 && Number(m[10]) <= 59);
}

function checkTime(obj, k) {
  if (!isRFC3339(obj[k])) throw new Error(`"${k}" must be an RFC 3339 timestamp`);
}

/**
 * Parse an envelope plaintext (string) strictly; protocol.parseEnvelope.
 * Returns { sid, from, body, at } or throws.
 */
export function parseEnvelope(text) {
  const env = parseStrictJSON(text);
  checkKeys(env, ["sid", "from", "body", "at"]);
  for (const k of ["sid", "from", "body"]) checkString(env, k);
  checkTime(env, "at");
  return { sid: env.sid, from: env.from, body: env.body, at: env.at };
}

/** Parse a replay snapshot plaintext strictly; protocol.parseSnapshot. */
export function parseSnapshot(text) {
  const snap = parseStrictJSON(text);
  checkKeys(snap, ["v", "title", "published_at", "messages"], ["room_created_at"]);
  if (snap.v !== 1) throw new Error(`replay snapshot version ${snap.v} not supported`);
  if (snap.title !== null && typeof snap.title !== "string") throw new Error('"title" must be a string or null');
  checkTime(snap, "published_at");
  if (Object.hasOwn(snap, "room_created_at")) checkTime(snap, "room_created_at");
  if (!Array.isArray(snap.messages)) throw new Error('"messages" must be an array');
  snap.messages.forEach((m, i) => {
    try {
      checkKeys(m, ["seq", "from", "body", "at", "notice"], ["tag"]);
      if (!Number.isSafeInteger(m.seq)) throw new Error('"seq" must be an integer');
      for (const k of ["from", "body"]) checkString(m, k);
      checkTime(m, "at");
      if (typeof m.notice !== "boolean") throw new Error('"notice" must be a boolean');
      if (Object.hasOwn(m, "tag")) checkString(m, "tag");
    } catch (err) {
      throw new Error(`message ${i}: ${err.message}`);
    }
  });
  return snap;
}

// --- Display names (protocol.DisplayName, protocol.ReservedName) ---

/** The relay's notice sender name (protocol.RelayNoticeFrom); reserved. */
export const RESERVED_NAME = "seitan.chat";

const TAG_RE = /^[0-9a-f]{4}$/;
// Whitespace as in protocol.isNameSpace: JS \s plus U+0085 (Go's unicode.IsSpace).
const SPACE_RE = /[\s\u0085]/u;
const asciiLower = (s) => s.replace(/[A-Z]/g, (c) => c.toLowerCase());
const trimNameSpace = (s) => s.replace(/^[\s\u0085]+|[\s\u0085]+$/gu, "");

/** Whether `name` is the reserved relay notice name (trimmed, ASCII case-insensitive). */
export function isReservedName(name) {
  return asciiLower(trimNameSpace(String(name ?? ""))) === RESERVED_NAME;
}

/**
 * The parts of a sender's label, for renderers that draw name and tag
 * separately (render.js nameElement + tagElement): { name, tag, untagged }.
 * tag is "????" when the sender had no (or a malformed) tag, so an untagged
 * "alice#3f9a" can't pass as a tagged alice. env: an envelope or a name.
 */
export function displayParts(env, tag) {
  const untagged = !TAG_RE.test(tag ?? "");
  return { name: typeof env === "string" ? env : String(env?.from ?? ""), tag: untagged ? "????" : tag, untagged };
}

/**
 * Whose message is this, from our point of view: "mine" if it carries our
 * sender id and we posted its seq; "spoof" if it carries our sender id but we
 * never posted it (someone copied our id to pose as us); else "other".
 * posted: a Set (or anything with .has) of the seqs we posted.
 * Matches client.DecryptPosted.
 */
export function ownership(env, seq, mySid, posted) {
  if (!mySid || env?.sid !== mySid) return "other";
  return posted?.has(seq) ? "mine" : "spoof";
}

/**
 * name#tag for display, exactly as protocol.DisplayName: names that could be
 * mistaken for part of a label (empty, leading/trailing space, '#', '＃', '﹟',
 * '"' or "(you)") are quoted with \ and " escaped; a missing or malformed tag
 * shows as #????. `env` is an envelope ({ from }) or a plain name string.
 */
export function displayName(env, tag) {
  let name = typeof env === "string" ? env : String(env?.from ?? "");
  const chars = [...name];
  if (
    name === "" ||
    /[#＃﹟"]/u.test(name) ||
    asciiLower(name).includes("(you)") ||
    SPACE_RE.test(chars[0]) ||
    SPACE_RE.test(chars[chars.length - 1])
  ) {
    name = `"${name.replaceAll("\\", "\\\\").replaceAll('"', '\\"')}"`;
  }
  return `${name}#${TAG_RE.test(tag ?? "") ? tag : "????"}`;
}

async function hkdf(secret, info, bytes) {
  const key = await subtle.importKey("raw", secret, "HKDF", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: enc.encode(info) },
    key,
    bytes * 8,
  );
  return new Uint8Array(bits);
}

export function newSecret() {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));
}

export function newSenderId() {
  return b64url(crypto.getRandomValues(new Uint8Array(9)));
}

function parseSecret(secretB64) {
  let secret;
  try {
    secret = unb64url(String(secretB64));
  } catch {
    throw new Error("invalid room secret");
  }
  if (secret.length !== 32) throw new Error("invalid room secret");
  return secret;
}

/**
 * Export the raw values derived from the base64url room secret, all
 * base64url: { roomId, accessToken, messageKey }. Matches protocol.Secret.Keys
 * in Go. Used by the hosted-MCP consent page, which hands these (never the
 * secret) to the relay.
 */
export async function deriveKeys(secretB64) {
  const secret = parseSecret(secretB64);
  return {
    roomId: b64url(await hkdf(secret, "seitan/v1/id", 16)),
    accessToken: b64url(await hkdf(secret, "seitan/v1/access", 32)),
    messageKey: b64url(await hkdf(secret, "seitan/v1/message", 32)),
  };
}

/** Lowercase hex SHA-256 of a token string: what the relay stores (protocol.HashToken). */
export async function hashToken(token) {
  return [...new Uint8Array(await subtle.digest("SHA-256", enc.encode(token)))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Short stable tag for a sender id (protocol.SenderTag): first 4 lowercase
 * hex chars of SHA-256(sid as UTF-8); "" for no sid.
 */
export async function senderTag(sid) {
  if (!sid) return "";
  return (await hashToken(String(sid))).slice(0, 4);
}

/**
 * name, or the first free name-2, name-3, … if another participant already
 * uses it (client.FreeName). taken: display names of other senders;
 * compared case-insensitively. The reserved relay name counts as taken.
 */
export function freeName(name, taken) {
  const used = new Set([...taken].map((n) => String(n).trim().toLowerCase()));
  const free = (n) => !used.has(n.toLowerCase()) && !isReservedName(n);
  if (free(name)) return name;
  for (let i = 2; ; i++) if (free(`${name}-${i}`)) return `${name}-${i}`;
}

/** Shortest close password accepted for a new room (protocol.MinClosePasswordLen), in code points after NFC. */
export const MIN_CLOSE_PASSWORD_LEN = 12;

/** "" if `password` is acceptable as a new room's close password, else why not (protocol.CheckClosePassword). */
export function closePasswordProblem(password) {
  const n = [...String(password).normalize("NFC")].length;
  return n < MIN_CLOSE_PASSWORD_LEN
    ? `The close password is too short (${n} characters): use at least ${MIN_CLOSE_PASSWORD_LEN}, e.g. a few random words.`
    : "";
}

/**
 * Close token for a room's close password (protocol.CloseToken):
 * base64url(PBKDF2-HMAC-SHA256(NFC(password), "seitan/v1/close:" + roomId, 600000, 32 bytes)).
 * The password never leaves the browser; the relay stores hashToken(closeToken).
 */
export async function closeToken(password, roomId) {
  const key = await subtle.importKey("raw", enc.encode(String(password).normalize("NFC")), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(`seitan/v1/close:${roomId}`), iterations: 600000 },
    key,
    256,
  );
  return b64url(new Uint8Array(bits));
}

/** Derive everything a client needs from the base64url room secret. */
export async function openRoom(secretB64) {
  const { roomId, accessToken, messageKey } = await deriveKeys(secretB64);
  const tokenHash = await hashToken(accessToken);
  const aesKey = await subtle.importKey("raw", unb64url(messageKey), "AES-GCM", false, ["encrypt", "decrypt"]);
  const aad = enc.encode(roomId);

  return {
    roomId,
    accessToken,
    tokenHash,
    async sealBytes(pt) {
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, aesKey, pt));
      const out = new Uint8Array(12 + ct.length);
      out.set(nonce);
      out.set(ct, 12);
      return b64url(out);
    },
    /** Seal { sid, from, body, at }. Refuses the reserved relay name. */
    async seal(envelope) {
      if (isReservedName(envelope.from)) throw new Error(`"${RESERVED_NAME}" is reserved for relay notices; pick another name`);
      const { sid, from, body, at } = envelope; // exactly these keys, in protocol order
      return this.sealBytes(enc.encode(JSON.stringify({ sid, from, body, at })));
    },
    /** Decrypt and strictly parse an envelope; throws if either fails. */
    async open(ct) {
      const raw = unb64url(ct);
      if (raw.length < 12) throw new Error("malformed ciphertext");
      const pt = await subtle.decrypt(
        { name: "AES-GCM", iv: raw.slice(0, 12), additionalData: aad },
        aesKey,
        raw.slice(12),
      );
      return parseEnvelope(dec.decode(pt));
    },
  };
}

// --- Invites (protocol/invite.go) ---
// An invite secret K lives in the fragment of {origin}/i#<K>. The relay only
// ever sees the invite id and the room secret encrypted under the invite key.

export const newInviteSecret = newSecret;

function parseInviteSecret(kB64) {
  try {
    return parseSecret(kB64);
  } catch {
    throw new Error("invalid invite secret");
  }
}

async function inviteKeys(kB64) {
  const k = parseInviteSecret(kB64);
  const id = b64url(await hkdf(k, "seitan/v1/invite-id", 16));
  const raw = await hkdf(k, "seitan/v1/invite-key", 32);
  const key = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  return { id, key };
}

/** The public invite id for the base64url invite secret. */
export async function inviteId(kB64) {
  return (await inviteKeys(kB64)).id;
}

/** Encrypt the base64url room secret for an invite; returns { inviteId, ciphertext }. */
export async function sealInvite(kB64, roomSecretB64) {
  const room = parseSecret(roomSecretB64);
  const { id, key } = await inviteKeys(kB64);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: enc.encode(id) }, key, room));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce);
  out.set(ct, 12);
  return { inviteId: id, ciphertext: b64url(out) };
}

/** Decrypt an invite payload back to the base64url room secret. */
export async function openInvite(kB64, ciphertext) {
  const { id, key } = await inviteKeys(kB64);
  const raw = unb64url(ciphertext);
  const pt = new Uint8Array(
    await subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: enc.encode(id) }, key, raw.slice(12)),
  );
  if (pt.length !== 32) throw new Error("invalid invite payload");
  return b64url(pt);
}

/**
 * Redeem an invite on the relay at `base` and return the base64url room
 * secret. Spends one use. Errors carry .status: 410 already used, 404
 * expired or unknown.
 */
export async function redeemInvite(base, kB64) {
  const id = await inviteId(kB64);
  const res = await fetch(`${base}/api/invites/${id}/redeem`, { method: "POST" });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = new Error(data.error ?? res.statusText);
    err.status = res.status;
    throw err;
  }
  return openInvite(kB64, data.ciphertext);
}

// --- Replays (protocol/replay.go) ---
// A replay key K lives in the fragment of {origin}/t#<K>. The relay only
// ever sees the replay id and the snapshot encrypted under the content key.

export const newReplayKey = newSecret;

async function replayKeys(kB64) {
  let k;
  try {
    k = parseSecret(kB64);
  } catch {
    throw new Error("invalid replay key");
  }
  const id = b64url(await hkdf(k, "seitan/v1/replay-id", 16));
  const raw = await hkdf(k, "seitan/v1/replay-key", 32);
  const key = await subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
  return { id, key };
}

/** The public replay id for the base64url replay key. */
export async function replayId(kB64) {
  return (await replayKeys(kB64)).id;
}

/** Encrypt a snapshot (object, or raw UTF-8 bytes); returns { replayId, ciphertext }. */
export async function sealReplay(kB64, snapshot) {
  const { id, key } = await replayKeys(kB64);
  const pt = snapshot instanceof Uint8Array ? snapshot : enc.encode(JSON.stringify(snapshot));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: enc.encode(id) }, key, pt));
  const out = new Uint8Array(12 + ct.length);
  out.set(nonce);
  out.set(ct, 12);
  return { replayId: id, ciphertext: b64url(out) };
}

/** Decrypt a replay ciphertext to its snapshot object. Throws on a wrong key or unknown version. */
export async function openReplay(kB64, ciphertext) {
  const { id, key } = await replayKeys(kB64);
  const raw = unb64url(ciphertext);
  let pt;
  try {
    pt = await subtle.decrypt({ name: "AES-GCM", iv: raw.slice(0, 12), additionalData: enc.encode(id) }, key, raw.slice(12));
  } catch {
    throw new Error("replay failed authentication: the link is wrong or incomplete");
  }
  try {
    return parseSnapshot(dec.decode(pt));
  } catch (err) {
    throw new Error(`replay snapshot: ${err.message}`);
  }
}

async function checked(res) {
  if (res.ok) return res.status === 204 ? null : res.json();
  let msg = res.statusText;
  try {
    msg = (await res.json()).error ?? msg;
  } catch {}
  const err = new Error(msg);
  err.status = res.status;
  throw err;
}

/** Fetch and decrypt the replay for key `kB64` from the relay at `base`: { snapshot, expiresAt|null }. 404 → err.status. */
export async function fetchReplay(base, kB64) {
  const id = await replayId(kB64);
  const data = await fetch(`${base}/api/replays/${id}`).then(checked);
  const snapshot = await openReplay(kB64, data.ciphertext);
  return { snapshot, expiresAt: data.never_expires ? null : new Date(data.expires_at) };
}

/** Delete a published replay with its delete token. */
export function deleteReplay(base, id, deleteToken) {
  return fetch(`${base}/api/replays/${id}`, { method: "DELETE", headers: { "Seitan-Delete-Token": deleteToken } }).then(checked);
}

/** Thin HTTP client for the room API. `base` is the server origin. */
export function api(base, room) {
  const auth = { Authorization: `Bearer ${room.accessToken}` };
  const url = (p) => `${base}/api/rooms/${room.roomId}${p}`;
  const check = checked;
  return {
    /** Create the room. A non-empty closePassword makes closing it require that password. */
    async create(ttlSeconds, closePassword = "") {
      const body = { token_hash: room.tokenHash, ttl_seconds: ttlSeconds };
      const problem = closePassword ? closePasswordProblem(closePassword) : "";
      if (problem) throw new Error(problem);
      if (closePassword) body.close_hash = await hashToken(await closeToken(closePassword, room.roomId));
      return fetch(url(""), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      }).then(check);
    },
    post: (ciphertext) =>
      fetch(url("/messages"), {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({ ciphertext }),
      }).then(check),
    list: (after, wait, signal) =>
      fetch(url(`/messages?after=${after}&wait=${wait}`), { headers: auth, signal }).then(check),
    /**
     * Close the room for everyone. Rooms with a close password need it:
     * without it the relay answers 403 (err.status), 429 after too many
     * wrong guesses.
     */
    async close(closePassword = "") {
      const headers = { ...auth };
      if (closePassword) headers["Seitan-Close-Token"] = await closeToken(closePassword, room.roomId);
      return fetch(url(""), { method: "DELETE", headers }).then(check);
    },
    /**
     * Create an invite for this room. `secret` is the base64url room secret.
     * Returns { link, info } where info is the relay's InviteInfo.
     */
    async createInvite(secret, { ttlSeconds = 0, uses = 0 } = {}) {
      const k = newInviteSecret();
      const { inviteId, ciphertext } = await sealInvite(k, secret);
      const info = await fetch(url("/invites"), {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({ invite_id: inviteId, ciphertext, ttl_seconds: ttlSeconds, uses }),
      }).then(check);
      return { link: `${base}/i#${k}`, info };
    },
    listInvites: () => fetch(url("/invites"), { headers: auth }).then(check),
    /**
     * Publish a read-only replay of `snapshot` (see protocol.Snapshot).
     * ttlSeconds: 0 for the relay default, -1 for never (if allowed).
     * Returns { link, replayId, deleteToken, info }; keep deleteToken to delete it later.
     */
    async publishReplay(snapshot, ttlSeconds = 0) {
      const k = newReplayKey();
      const { replayId, ciphertext } = await sealReplay(k, snapshot);
      const deleteToken = b64url(crypto.getRandomValues(new Uint8Array(32)));
      const info = await fetch(url("/replays"), {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({ replay_id: replayId, ciphertext, ttl_seconds: ttlSeconds, delete_hash: await hashToken(deleteToken) }),
      }).then(check);
      return { link: `${base}/t#${k}`, replayId, deleteToken, info };
    },
  };
}
