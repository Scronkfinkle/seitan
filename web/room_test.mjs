// Cross-checks web/room.js against the Go implementation.
// Run `go test ./internal/protocol` first (it writes testdata/vectors.json),
// then `node web/room_test.mjs`, then `go test ./internal/protocol` again to
// verify Go can open the JS ciphertext.
import { readFileSync, writeFileSync } from "node:fs";
import assert from "node:assert/strict";
import { closeToken, deriveKeys, hashToken, inviteId, openInvite, openRoom, sealInvite } from "./room.js";

const v = JSON.parse(readFileSync(new URL("../testdata/vectors.json", import.meta.url)));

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
assert.equal(await closeToken("password", "room"), "ixTLLMWWELuf0SCPj7j-VsMmkBMtqvawmfOwkFGOqiY", "close token known answer");
assert.notEqual(await closeToken(v.close_password, "other-room"), v.close_token, "close token bound to room");

console.log("ok  web/room.js matches Go vectors");
