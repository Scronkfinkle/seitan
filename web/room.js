// Browser/Node implementation of internal/protocol. Must stay byte-compatible.
// Uses only WebCrypto, so it runs unchanged in browsers and Node >= 20.

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

export function unb64url(str) {
  const s = atob(str.replaceAll("-", "+").replaceAll("_", "/"));
  return Uint8Array.from(s, (c) => c.charCodeAt(0));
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
 * compared case-insensitively.
 */
export function freeName(name, taken) {
  const used = new Set([...taken].map((n) => String(n).trim().toLowerCase()));
  if (!used.has(name.toLowerCase())) return name;
  for (let i = 2; ; i++) if (!used.has(`${name}-${i}`.toLowerCase())) return `${name}-${i}`;
}

/**
 * Close token for a room's close password (protocol.CloseToken):
 * base64url(PBKDF2-HMAC-SHA256(password, "seitan/v1/close:" + roomId, 210000, 32 bytes)).
 * The password never leaves the browser; the relay stores hashToken(closeToken).
 */
export async function closeToken(password, roomId) {
  const key = await subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt: enc.encode(`seitan/v1/close:${roomId}`), iterations: 210000 },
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
    async seal(envelope) {
      return this.sealBytes(enc.encode(JSON.stringify(envelope)));
    },
    async open(ct) {
      const raw = unb64url(ct);
      const pt = await subtle.decrypt(
        { name: "AES-GCM", iv: raw.slice(0, 12), additionalData: aad },
        aesKey,
        raw.slice(12),
      );
      return JSON.parse(dec.decode(pt));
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
  const snap = JSON.parse(dec.decode(pt));
  if (snap?.v !== 1 || !Array.isArray(snap.messages)) throw new Error(`replay snapshot version ${snap?.v} not supported`);
  return snap;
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
