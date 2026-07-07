#!/usr/bin/env bash
#
# Article 012 — Token Revocation (RFC 7009) and Introspection (RFC 7662) on the Memo
# authorization server, and the core contrast between opaque and JWT access tokens:
#
#   - Revoking an OPAQUE token takes effect immediately. The resource server cannot read the
#     token itself, so it introspects on every call; once revoked, introspection says
#     active:false and the API returns 401.
#   - Revoking a JWT does NOT reach the resource server. The resource server validates a JWT
#     locally (signature + exp), so the token keeps working until it expires — even though
#     introspection at the authorization server already reports active:false.
#
# Prereqs: auth-server (:9000) and resource-server (:8080) running. SG-20: fictional secrets.
set -euo pipefail

AS=http://127.0.0.1:9000
RS=http://127.0.0.1:8080

# --- helpers ---------------------------------------------------------------
token() {   # client_id client_secret -> access_token
	curl -s -u "$1:$2" -d grant_type=client_credentials -d scope=notes.read \
		"$AS/oauth2/token" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p'
}
active() {  # client_id client_secret token -> introspection "active" field
	curl -s -u "$1:$2" -d "token=$3" "$AS/oauth2/introspect" \
		| sed -n 's/.*"active":\([a-z]*\).*/\1/p'
}
revoke() {  # client_id client_secret token
	curl -s -o /dev/null -u "$1:$2" -d "token=$3" "$AS/oauth2/revoke"
}
api() {     # token -> HTTP status of GET /api/notes
	curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $1" "$RS/api/notes"
}

# --- 1. OPAQUE token: revocation is immediate -------------------------------
echo "== opaque token (memo-opaque) =="
OPAQUE=$(token memo-opaque memo-opaque-secret)
echo "token (first 12 chars): ${OPAQUE:0:12}...   # not a JWT: no dots"
echo "introspect active : $(active memo-opaque memo-opaque-secret "$OPAQUE")"
echo "GET /api/notes    : $(api "$OPAQUE")   # 200 — resource server introspected it"
revoke memo-opaque memo-opaque-secret "$OPAQUE"
echo "-- revoked --"
echo "introspect active : $(active memo-opaque memo-opaque-secret "$OPAQUE")"
echo "GET /api/notes    : $(api "$OPAQUE")   # 401 — introspection now says active:false"

echo
# --- 2. JWT token: revocation does not reach the resource server ------------
echo "== jwt token (memo-jwt) =="
JWT=$(token memo-jwt memo-jwt-secret)
echo "token parts       : $(awk -F. '{print NF}' <<<"$JWT")   # 3 — it IS a JWT"
echo "introspect active : $(active memo-jwt memo-jwt-secret "$JWT")"
echo "GET /api/notes    : $(api "$JWT")   # 200 — resource server validated it locally"
revoke memo-jwt memo-jwt-secret "$JWT"
echo "-- revoked --"
echo "introspect active : $(active memo-jwt memo-jwt-secret "$JWT")   # false at the AS..."
echo "GET /api/notes    : $(api "$JWT")   # ...but still 200 — the JWT is valid until it expires"
