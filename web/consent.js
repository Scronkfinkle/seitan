// Consent page for the hosted MCP endpoint's OAuth flow (/oauth/authorize).
// The pasted room link never leaves this page: only the room id, access token
// and message key derived from it are posted to the relay, in a JSON body.
// An invite link is redeemed here first (the relay sees only the invite id)
// and the room secret it unwraps is used exactly like a pasted room link.
import { api, deriveKeys, redeemInvite } from "./room.js";

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
// Echo the authorization request back; the relay validates it again.
const authRequest = Object.fromEntries(
  [
    "client_id",
    "redirect_uri",
    "response_type",
    "state",
    "code_challenge",
    "code_challenge_method",
    "resource",
    "scope",
  ].map((k) => [k, params.get(k) ?? ""]),
);

function setError(msg) {
  $("consent-error").textContent = msg ?? "";
  $("consent-error").hidden = !msg;
}

function busy(on) {
  for (const el of $("consent-form").querySelectorAll("button, input")) el.disabled = on;
}

/** The secret is the link's fragment; a bare secret is accepted too. */
function secretFromLink(text) {
  const s = text.trim();
  const i = s.indexOf("#");
  return i >= 0 ? s.slice(i + 1) : s;
}

function linkOrigin(text) {
  try {
    return new URL(text.trim()).origin;
  } catch {
    return null;
  }
}

async function send(body) {
  // application/json forces a CORS preflight on cross-site requests, which the
  // relay never allows: that is what stops other sites from posting here.
  const res = await fetch("/oauth/approve", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...authRequest, ...body }),
    credentials: "omit",
  });
  let data = {};
  try {
    data = await res.json();
  } catch {}
  if (!res.ok || !data.redirect) throw new Error(data.error_description || data.error || res.statusText);
  location.assign(data.redirect);
}

function isInviteLink(text) {
  try {
    return new URL(text.trim()).pathname.replace(/\/+$/, "") === "/i";
  } catch {
    return false;
  }
}

// A redeemed invite is spent, so remember its room secret: retrying after a
// later failure must not redeem again (and get "already used").
let redeemed = null;

/** Room secret for the pasted text: an invite link is redeemed (once) on this relay. */
async function roomSecret(text) {
  const t = text.trim();
  if (!isInviteLink(t)) return secretFromLink(t);
  if (redeemed?.text === t) return redeemed.secret;
  const other = linkOrigin(t);
  if (other && other !== location.origin)
    throw new Error(`This invite is for ${other}; add that relay's /mcp URL as the connector instead.`);
  let secret;
  try {
    secret = await redeemInvite(location.origin, secretFromLink(t));
  } catch (err) {
    if (err.status === 410)
      throw new Error("This invite was already used. If it wasn't you, someone else got it first: ask for a new invite.");
    if (err.status === 404) throw new Error("This invite has expired (or the room was closed). Ask for a new invite.");
    if (!err.status) throw new Error("That doesn't look like an invite link (https://…/i#…).");
    throw err;
  }
  redeemed = { text: t, secret };
  return secret;
}

$("consent-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setError(null);
  const text = $("room-link").value;
  if (!isInviteLink(text)) {
    try {
      await deriveKeys(secretFromLink(text));
    } catch {
      setError("That doesn't look like an invite link (https://…/i#…) or room link (https://…/r#…).");
      return;
    }
  }
  busy(true);
  try {
    const keys = await deriveKeys(await roomSecret(text));
    // Check the room exists on this relay before asking for a code.
    try {
      await api(location.origin, keys).list(Number.MAX_SAFE_INTEGER, 0);
    } catch (err) {
      const other = linkOrigin(text);
      if (err.status === 410) throw new Error("This room was closed by a participant.");
      if (other && other !== location.origin)
        throw new Error(`Room not found here. The link is for ${other}; add that relay's /mcp URL as the connector instead.`);
      if (err.status === 404) throw new Error("Room not found: it expired, was closed, or the link is wrong.");
      throw err;
    }
    await send({
      room_id: keys.roomId,
      access_token: keys.accessToken,
      message_key: keys.messageKey,
      name: $("agent-name").value.trim() || "web-agent",
    });
  } catch (err) {
    setError(err.message);
    busy(false);
  }
});

$("deny").addEventListener("click", async () => {
  setError(null);
  busy(true);
  try {
    await send({ deny: true });
  } catch (err) {
    setError(err.message);
    busy(false);
  }
});
