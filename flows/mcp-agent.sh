#!/usr/bin/env bash
#
# Article 018 — MCP authorization on the Memo world, with curl only.
#
# The claim: MCP invents no new authorization. An MCP server IS an OAuth 2.1 resource server, and an
# MCP client acts on behalf of the user with authorization code + PKCE — exactly memo-web/memo-portal.
# The ONLY MCP-specific additions are:
#   (1) discovery via RFC 9728 Protected Resource Metadata, and
#   (2) audience binding via RFC 8707 Resource Indicators (the "resource" parameter -> the token's aud).
#
# This script shows BOTH additions without a browser. The full user-delegated agent flow
# (authorization code + PKCE, on behalf of alice, sending the same RFC 8707 resource) is exercised by
# the `agent` module (memo-agent on :8095) and its tests; here we drive the scriptable memo-batch
# client (client credentials) to expose the audience mechanic directly.
#
# Prereqs: auth-server (:9000) and resource-server (:8080) running. SG-20: fictional secrets only.
set -euo pipefail

AS=http://127.0.0.1:9000
RS=http://127.0.0.1:8080
OTHER_RESOURCE=http://127.0.0.1:9999   # a DIFFERENT API the token is not meant for

# Decode a JWT payload (2nd segment) so we can read the aud claim.
payload() { awk -F. '{print $2}' | { p=$(cat); p=$(printf '%s' "$p" | tr '_-' '/+'); while [ $((${#p} % 4)) -ne 0 ]; do p="${p}="; done; printf '%s' "$p" | base64 -d 2>/dev/null; }; }

# --- 1. No token: the MCP client learns WHERE to authenticate from the 401 --------------------------
echo "== 1. GET /api/notes with NO token =="
curl -s -i "$RS/api/notes" | grep -iE '^HTTP/|^WWW-Authenticate:' | sed 's/^/   /'
echo "   # 401 + WWW-Authenticate carries resource_metadata=\"...\" (RFC 9728) — the discovery entry point"

echo
# --- 2. Follow the resource_metadata link -> Protected Resource Metadata (RFC 9728) -----------------
echo "== 2. GET /.well-known/oauth-protected-resource (RFC 9728 discovery, no token needed) =="
curl -s "$RS/.well-known/oauth-protected-resource" | sed 's/^/   /'
echo
echo "   # resource = this API's id; authorization_servers = where to get a token; scopes_supported = what to ask for"

echo
# --- 3. Audience binding (RFC 8707): the "resource" parameter pins the token's aud ------------------
tok() { curl -s -u memo-batch:memo-batch-secret \
	-d grant_type=client_credentials -d scope=notes.read "$@" \
	"$AS/oauth2/token" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p'; }

echo "== 3a. token bound to THIS resource (resource=$RS) -> ACCEPTED =="
GOOD=$(tok -d resource=$RS)
echo "   aud claim   : $(printf '%s' "$GOOD" | payload | sed -n 's/.*\("aud":[^,}]*\).*/\1/p')"
echo "   HTTP status : $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $GOOD" "$RS/api/notes")   # 200 — aud includes this server"

echo
echo "== 3b. token bound to ANOTHER resource (resource=$OTHER_RESOURCE) -> REJECTED =="
BAD=$(tok -d resource=$OTHER_RESOURCE)
echo "   aud claim   : $(printf '%s' "$BAD" | payload | sed -n 's/.*\("aud":[^,}]*\).*/\1/p')"
echo "   HTTP status : $(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $BAD" "$RS/api/notes")   # 401 — aud does not include this server (RFC 8707)"

echo
echo "== full user-delegated flow =="
echo "   memo-agent (:8095) does the same with authorization code + PKCE on behalf of alice:"
echo "   it sends resource=$RS on the authorize + token requests, gets an aud-bound token, and calls"
echo "   GET $RS/api/notes. See the agent module + its tests. MCP added no new grant — only (1) and (2)."
