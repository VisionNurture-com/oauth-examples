#!/usr/bin/env bash
#
# Article 015 — the Client Credentials grant (RFC 6749 §4.4) on the Memo world, with curl only.
#
# memo-batch is a background job with NO user: it authenticates as itself at the token endpoint
# and gets an access token directly — no authorization code, no redirect, no consent screen. It is
# registered for notes.read only (least privilege), so it can read the notes API but cannot write,
# and it cannot even ask for a wider scope.
#
# Prereqs: auth-server (:9000) and resource-server (:8080) running. SG-20: fictional secrets only.
set -euo pipefail

AS=http://127.0.0.1:9000
RS=http://127.0.0.1:8080
CLIENT=memo-batch
SECRET=memo-batch-secret

# --- 1. Get a token with the client-credentials grant -----------------------
echo "== 1. token request (grant_type=client_credentials, scope=notes.read) =="
TOKEN=$(curl -s -u "$CLIENT:$SECRET" \
	-d grant_type=client_credentials -d scope=notes.read \
	"$AS/oauth2/token" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
echo "access_token parts : $(awk -F. '{print NF}' <<<"$TOKEN")   # 3 — it is a JWT"
# Decode the payload (2nd part) to show there is no user: sub is the client id, and the only
# authority is the notes.read scope.
PAYLOAD=$(awk -F. '{print $2}' <<<"$TOKEN")
PAYLOAD_PAD=$(printf '%s' "$PAYLOAD" | tr '_-' '/+'); while [ $((${#PAYLOAD_PAD} % 4)) -ne 0 ]; do PAYLOAD_PAD="${PAYLOAD_PAD}="; done
echo "token payload      : $(printf '%s' "$PAYLOAD_PAD" | base64 -d 2>/dev/null)"
echo "                     # sub = memo-batch (the client itself), scope = notes.read, no user"

echo
# --- 2. Read the notes API: allowed (notes.read) ----------------------------
echo "== 2. GET /api/notes with the token =="
echo "HTTP status        : $(curl -s -o /dev/null -w '%{http_code}' \
	-H "Authorization: Bearer $TOKEN" "$RS/api/notes")   # 200 — notes.read is enough to read"

echo
# --- 3. Write is refused: memo-batch has no notes.write ----------------------
echo "== 3. POST /api/notes with the same token =="
echo "HTTP status        : $(curl -s -o /dev/null -w '%{http_code}' \
	-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
	-d '{"title":"x","body":"y"}' "$RS/api/notes")   # 403 — no notes.write (least privilege)"

echo
# --- 4. It cannot even ask for a wider scope --------------------------------
echo "== 4. token request for scope=notes.write =="
echo "response           : $(curl -s -u "$CLIENT:$SECRET" \
	-d grant_type=client_credentials -d scope=notes.write \
	"$AS/oauth2/token")"
echo "                     # invalid_scope — the client cannot widen its own privileges"
