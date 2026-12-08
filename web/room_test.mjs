// Cross-checks web/room.js against the Go implementation.
// Run `go test ./internal/protocol` first (it writes testdata/vectors.json),
// then `node web/room_test.mjs`, then `go test ./internal/protocol` again to
// verify Go can open the JS ciphertext.
import { readFileSync, writeFileSync } from "node:fs";
import assert from "node:assert/strict";
import {
  b64url,
  closePasswordProblem,
  closeToken,
  deriveKeys,
  displayName,
  freeName,
  hashToken,
  inviteId,
  isReservedName,
  openInvite,
  openReplay,
  openRoom,
  parseEnvelope,
  parseSnapshot,
  replayId,
  sealInvite,
  sealReplay,
  senderTag,
  unb64url,
} from "./room.js";

const v = JSON.parse(readFileSync(new URL("../testdata/vectors.json", import.meta.url)));
// Written by internal/protocol/strict_test.go (TestWriteStrictVectors).
const sv = JSON.parse(readFileSync(new URL("../testdata/strict_vectors.json", import.meta.url)));

// deriveKeys exports exactly what protocol.Secret.Keys derives in Go.
const keys = await deriveKeys(v.secret);
assert.deepEqual(keys, { roomId: v.room_id, accessToken: v.access_token, messageKey: v.message_key }, "deriveKeys");
await assert.rejects(deriveKeys("short"), /invalid room secret/);
await assert.rejects(deriveKeys("!!!"), /invalid room secret/);

const room = await openRoom(v.secret);

assert.equal(room.roomId, v.room_id, "room id");
assert.equal(room.accessToken, v.access_token, "access token");
assert.equal(room.tokenHash, v.token_hash, "token hash");

const env = await room.open(v.ciphertext);
assert.equal(env.body, "hi from go");

const ct = await room.seal({ sid: "s2", from: "js", body: "hi from js", at: "2026-01-01T00:00:00Z" });
assert.deepEqual((await room.open(ct)).body, "hi from js");
writeFileSync(new URL("../testdata/js_ciphertext.txt", import.meta.url), ct);

// Invites: same id derivation, and payloads open across languages.
assert.equal(await inviteId(v.invite_secret), v.invite_id, "invite id");
assert.equal(await openInvite(v.invite_secret, v.invite_payload), v.secret, "open Go invite");
await assert.rejects(openInvite(v.secret, v.invite_payload));
await assert.rejects(inviteId("short"), /invalid invite secret/);
const sealed = await sealInvite(v.invite_secret, v.secret);
assert.equal(sealed.inviteId, v.invite_id);
assert.equal(sealed.ciphertext.length, v.invite_payload.length, "invite payload length");
assert.equal(await openInvite(v.invite_secret, sealed.ciphertext), v.secret);
writeFileSync(new URL("../testdata/js_invite.txt", import.meta.url), sealed.ciphertext);

// Close passwords: same PBKDF2 token (UTF-8 password, room-bound salt) and hash.
assert.equal(await closeToken(v.close_password, v.room_id), v.close_token, "close token");
assert.equal(await hashToken(v.close_token), v.close_hash, "close hash");
// Known answer (600k iterations), computed independently with Python's hashlib.
assert.equal(await closeToken("password", "room"), "lbO8UAYLbBtfryzSm1IGcnIEtuaoDlZ24NmqYC0diMs", "close token known answer");
// NFC normalisation: composed and decomposed spellings give the same token.
assert.notEqual(sv.close_password_nfc, sv.close_password_nfd);
assert.equal(await closeToken(sv.close_password_nfc, "room"), sv.close_token_nfc_ans, "close token NFC");
assert.equal(await closeToken(sv.close_password_nfd, "room"), sv.close_token_nfc_ans, "close token NFD");
assert.match(closePasswordProblem("short pass!"), /at least 12/);
assert.equal(closePasswordProblem("twelve chars"), "");
assert.match(closePasswordProblem(("e" + String.fromCharCode(0x301)).repeat(11)), /too short/, "length counted after NFC");
assert.notEqual(await closeToken(v.close_password, "other-room"), v.close_token, "close token bound to room");

// Replays: same id derivation; snapshots open across languages, bound to the id.
assert.equal(await replayId(v.replay_key), v.replay_id, "replay id");
const goSnap = await openReplay(v.replay_key, v.replay_ciphertext);
assert.deepEqual(goSnap, JSON.parse(v.replay_plaintext), "open Go replay");
await assert.rejects(openReplay(v.secret, v.replay_ciphertext), /failed authentication/);
await assert.rejects(replayId("short"), /invalid replay key/);
const jsSnap = {
  v: 1,
  title: "from js ✓",
  published_at: "2026-01-02T03:04:05Z",
  messages: [
    { seq: 1, from: "js", body: "hi from js", at: "2026-01-01T00:00:00Z", notice: false },
    { seq: 2, from: "seitan.chat", body: "notice", at: "2026-01-01T00:00:01Z", notice: true },
  ],
};
const sealedReplay = await sealReplay(v.replay_key, jsSnap);
assert.equal(sealedReplay.replayId, v.replay_id);
assert.deepEqual(await openReplay(v.replay_key, sealedReplay.ciphertext), jsSnap);
// Raw bytes seal identically to what Go produced (same length: same plaintext, nonce, tag).
const rawSealed = await sealReplay(v.replay_key, new TextEncoder().encode(v.replay_plaintext));
assert.equal(rawSealed.ciphertext.length, v.replay_ciphertext.length, "replay ciphertext length");
writeFileSync(new URL("../testdata/js_replay.txt", import.meta.url), sealedReplay.ciphertext);

// Sender tags in replay snapshots: same as Go.
assert.equal(await senderTag(v.sender_tag_sid), v.sender_tag, "sender tag");
assert.equal(await senderTag("abc"), "ba78", "sender tag known answer");
assert.equal(await senderTag(""), "");

// Auto-rename on a name collision at join, like client.FreeName.
assert.equal(freeName("claude", []), "claude");
assert.equal(freeName("claude", ["Claude ", "bob"]), "claude-2");
assert.equal(freeName("claude", ["claude", "CLAUDE-2"]), "claude-3");
assert.equal(freeName("bob", new Set(["claude"])), "bob");
// The relay's notice name is always taken.
assert.equal(freeName("seitan.chat", []), "seitan.chat-2");
assert.equal(freeName(" Seitan.Chat", []), " Seitan.Chat-2");

// Strict envelopes (#13): every Go reject vector is rejected here too, both
// as plaintext and as a Go-sealed ciphertext; Go-accepted ones are accepted.
for (const { pt, ct } of sv.envelope_reject) {
  assert.throws(() => parseEnvelope(pt), undefined, `parseEnvelope accepted ${pt}`);
  await assert.rejects(room.open(ct), undefined, `open accepted ${pt}`);
}
for (const ct of sv.envelope_reject_ct) await assert.rejects(room.open(ct), undefined, "invalid UTF-8");
for (const { PT, SID, From, Body } of sv.envelope_accept) {
  const e = parseEnvelope(PT);
  assert.deepEqual([e.sid, e.from, e.body], [SID, From, Body], PT);
}
await assert.rejects(room.seal({ sid: "x", from: " SEITAN.chat", body: "b", at: "2026-01-01T00:00:00Z" }), /reserved/);
// Extra keys on the object handed to seal are dropped, never sent.
const extra = await room.open(await room.seal({ sid: "x", from: "a", body: "b", at: "2026-01-01T00:00:00Z", FROM: "m" }));
assert.deepEqual(Object.keys(extra), ["sid", "from", "body", "at"]);
for (const { pt, ct } of sv.snapshot_reject) {
  assert.throws(() => parseSnapshot(pt), undefined, `parseSnapshot accepted ${pt}`);
  await assert.rejects(openReplay(v.replay_key, ct), /replay snapshot/, `openReplay accepted ${pt}`);
}

// Strict base64url (#29).
for (const s of sv.b64_reject) {
  assert.throws(() => unb64url(s), undefined, `unb64url accepted ${JSON.stringify(s)}`);
  await assert.rejects(deriveKeys(s), /invalid room secret/);
}
assert.deepEqual(unb64url(""), new Uint8Array(0));
assert.equal(b64url(unb64url(v.secret)), v.secret);

// Display names (#12): identical to protocol.DisplayName / ReservedName.
for (const [name, tag, want] of sv.display_names) {
  assert.equal(displayName({ from: name }, tag), want, `displayName(${JSON.stringify(name)}, ${tag})`);
  assert.equal(displayName(name, tag), want);
}
for (const [name, reserved] of sv.reserved_names) assert.equal(isReservedName(name), reserved === "1", `isReservedName(${JSON.stringify(name)})`);

console.log("ok  web/room.js matches Go vectors");
