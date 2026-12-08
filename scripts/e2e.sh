#!/usr/bin/env bash
# End-to-end smoke test: real server, two identities (CLI + MCP), full lifecycle.
# Usage: scripts/e2e.sh [path-to-room-binary]
set -euo pipefail

ROOM=${1:-seitan}
ROOM=$(command -v "$ROOM" || realpath "$ROOM")
DIR=$(mktemp -d)
PORT=$((20000 + RANDOM % 20000))
export SEITAN_SERVER=http://127.0.0.1:$PORT

"$ROOM" serve --addr "127.0.0.1:$PORT" 2>"$DIR/server.log" &
SRV=$!
trap 'kill $SRV 2>/dev/null; rm -rf "$DIR"' EXIT
for _ in $(seq 50); do curl -sf "$SEITAN_SERVER/healthz" >/dev/null && break; sleep 0.1; done

A() { SEITAN_STATE=$DIR/a.json "$ROOM" "$@"; }
B() { SEITAN_STATE=$DIR/b.json "$ROOM" "$@"; }
fail() { echo "FAIL: $*" >&2; exit 1; }

LINK=$(A new --as alice 2>/dev/null)
[[ $LINK == "$SEITAN_SERVER/r#"* ]] || fail "bad link $LINK"
B join "$LINK" --as bob 2>/dev/null

# 1. Bob blocks in wait; Alice posts; Bob wakes with her message.
B wait --timeout 10s >"$DIR/bob.out" &
WAITER=$!
sleep 0.5
A post "what's the schema for users?" 2>/dev/null
wait $WAITER || fail "bob wait exited $?"
grep -q "alice @" "$DIR/bob.out" && grep -q "schema for users" "$DIR/bob.out" || fail "bob got: $(<"$DIR/bob.out")"
echo "ok   CLI wait wakes on post"

# 2. Bob replies via the MCP server over stdio.
MCP_OUT=$({
  echo '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"0"}}}'
  echo '{"jsonrpc":"2.0","method":"notifications/initialized"}'
  echo '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
  echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"room_post","arguments":{"message":"id uuid pk, email text unique"}}}'
  sleep 1
} | B mcp)
TOOLS=$(jq -r 'select(.id==2) | [.result.tools[].name] | sort | join(",")' <<<"$MCP_OUT")
[[ $TOOLS == "room_list,room_post,room_read,room_wait" ]] || fail "tools: $TOOLS"
jq -e 'select(.id==3) | .result.content[0].text | startswith("Posted")' <<<"$MCP_OUT" >/dev/null || fail "mcp post: $MCP_OUT"
echo "ok   MCP tools/list and room_post"

# 3. Alice reads Bob's reply; her own message is not shown as unread; cursor advances.
OUT=$(A read)
grep -q "bob @" <<<"$OUT" && ! grep -q "alice @" <<<"$OUT" || fail "alice read: $OUT"
[[ -z $(A read 2>/dev/null) ]] || fail "read did not advance cursor"
echo "ok   read shows only others, advances cursor"

# 4. Wait times out with exit 2.
set +e; A wait --timeout 1s 2>/dev/null; CODE=$?; set -e
[[ $CODE == 2 ]] || fail "timeout exit code $CODE"
echo "ok   wait timeout exits 2"

# 5. State file is private and the server never sees plaintext or the secret.
[[ $(stat -c %a "$DIR/a.json") == 600 ]] || fail "state perms"
SECRET=${LINK#*#}
ID_AND_TOKEN=$(A link >/dev/null; jq -r '.rooms.alice.secret' "$DIR/a.json")
[[ $ID_AND_TOKEN == "$SECRET" ]] || fail "state secret mismatch"
! grep -q -e "$SECRET" -e "schema for users" "$DIR/server.log" || fail "server log leaked"
echo "ok   state 0600, nothing sensitive in server log"

# 6. Close deletes for everyone.
A close 2>/dev/null
set +e; B read 2>"$DIR/err"; CODE=$?; set -e
[[ $CODE == 1 ]] && grep -q "room was closed by a participant" "$DIR/err" || fail "after close: $CODE $(<"$DIR/err")"
echo "ok   close removes room for all participants"

# 7. The hosted MCP endpoint demands OAuth and advertises its metadata.
HDR=$(curl -s -o /dev/null -D - -X POST "$SEITAN_SERVER/mcp")
grep -qi "^www-authenticate: Bearer resource_metadata=\"http://localhost:$PORT/.well-known/oauth-protected-resource\"" <<<"$HDR" || fail "mcp 401: $HDR"
[[ $(curl -sf "$SEITAN_SERVER/.well-known/oauth-protected-resource" | jq -r .resource) == "http://localhost:$PORT/mcp" ]] || fail "resource metadata"
[[ $(curl -sf "$SEITAN_SERVER/.well-known/oauth-authorization-server" | jq -r .code_challenge_methods_supported[0]) == S256 ]] || fail "AS metadata"
echo "ok   hosted MCP requires OAuth, metadata uses the public URL"

echo "PASS"
