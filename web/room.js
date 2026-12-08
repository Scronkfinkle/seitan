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

/** Derive everything a client needs from the base64url room secret. */
export async function openRoom(secretB64) {
  const { roomId, accessToken, messageKey } = await deriveKeys(secretB64);
  const tokenHash = [...new Uint8Array(await subtle.digest("SHA-256", enc.encode(accessToken)))]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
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

/** Thin HTTP client for the room API. `base` is the server origin. */
export function api(base, room) {
  const auth = { Authorization: `Bearer ${room.accessToken}` };
  const url = (p) => `${base}/api/rooms/${room.roomId}${p}`;
  async function check(res) {
    if (res.ok) return res.status === 204 ? null : res.json();
    let msg = res.statusText;
    try {
      msg = (await res.json()).error ?? msg;
    } catch {}
    const err = new Error(msg);
    err.status = res.status;
    throw err;
  }
  return {
    create: (ttlSeconds) =>
      fetch(url(""), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token_hash: room.tokenHash, ttl_seconds: ttlSeconds }),
      }).then(check),
    post: (ciphertext) =>
      fetch(url("/messages"), {
        method: "POST",
        headers: { ...auth, "Content-Type": "application/json" },
        body: JSON.stringify({ ciphertext }),
      }).then(check),
    list: (after, wait, signal) =>
      fetch(url(`/messages?after=${after}&wait=${wait}`), { headers: auth, signal }).then(check),
    close: () => fetch(url(""), { method: "DELETE", headers: auth }).then(check),
  };
}
