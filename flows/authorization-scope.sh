#!/usr/bin/env bash
#
# Article 017 — scope, role (RBAC) and ownership on the Memo notes API, end to end with REAL tokens.
#
# It reuses the device grant (article 016) to obtain a real user access token — so the token
# carries the `roles` claim the authorization server adds (article 017) — and then shows the three
# authorization layers the resource server enforces:
#   - scope:     the token must carry notes.read to read at all      (what the CLIENT may do)
#   - role:      only an ADMIN user may GET /api/admin/notes         (what the USER may do — RBAC)
#   - ownership: a regular user sees only their own notes; an admin sees everyone's (WHOSE data)
#
# alice is ROLE_USER; bob is ROLE_ADMIN (SG-20: fictional users, dev password only).
# Prereqs: auth-server (:9000) and resource-server (:8080) running.
set -euo pipefail

AS=http://127.0.0.1:9000
RS=http://127.0.0.1:8080
CLIENT=memo-device
DEVICE_CODE_GRANT=urn:ietf:params:oauth:grant-type:device_code

json() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }
CSRF() { grep -o 'name="_csrf"[^>]*value="[^"]*"' | sed -n 's/.*value="\([^"]*\)".*/\1/p' | head -1; }
FIELD() { grep -o "name=\"$1\"[^>]*value=\"[^\"]*\"" | sed -n 's/.*value="\([^"]*\)".*/\1/p' | head -1; }

decode_payload() {
	local p; p=$(awk -F. '{print $2}' <<<"$1" | tr '_-' '/+')
	while [ $((${#p} % 4)) -ne 0 ]; do p="${p}="; done
	printf '%s' "$p" | base64 -d 2>/dev/null
}
roles_of() { decode_payload "$1" | sed -n 's/.*"roles":\[\([^]]*\)\].*/[\1]/p'; }

# Obtain a real access token for the given user via the device grant: the user signs in on a
# second device and enters the user_code, exactly like article 016 (scripted here to run unattended).
get_user_token() {
	local user=$1 da device_code user_code jar consent tokens login_csrf
	da=$(curl -s -d client_id=$CLIENT -d scope=notes.read "$AS/oauth2/device_authorization")
	device_code=$(json device_code <<<"$da")
	user_code=$(json user_code <<<"$da")
	jar=$(mktemp)
	login_csrf=$(curl -s -c "$jar" "$AS/login" | CSRF)
	curl -s -b "$jar" -c "$jar" -o /dev/null \
		-d username="$user" -d password=password -d _csrf="$login_csrf" "$AS/login"
	consent=$(curl -s -b "$jar" -c "$jar" "$AS/oauth2/device_verification?user_code=$user_code")
	curl -s -b "$jar" -c "$jar" -o /dev/null \
		-d client_id="$(FIELD client_id <<<"$consent")" \
		-d state="$(FIELD state <<<"$consent")" \
		-d user_code="$user_code" -d scope=notes.read \
		-d _csrf="$(CSRF <<<"$consent")" \
		"$AS/oauth2/device_verification"
	rm -f "$jar"
	tokens=$(curl -s -d grant_type=$DEVICE_CODE_GRANT \
		-d device_code="$device_code" -d client_id=$CLIENT "$AS/oauth2/token")
	json access_token <<<"$tokens"
}

owners() { curl -s -H "Authorization: Bearer $1" "$RS$2" | grep -o '"owner":"[^"]*"' | sort | uniq -c; }
status() { curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $1" "$RS$2"; }

# --- alice: a regular user (ROLE_USER) --------------------------------------
echo "== alice (ROLE_USER) gets a real token via the device grant =="
ALICE=$(get_user_token alice)
echo "roles claim         : $(roles_of "$ALICE")            # the user's roles, added by the AS (article 017)"
echo "GET /api/notes      : owners returned ->"
owners "$ALICE" /api/notes | sed 's/^/                        /'
echo "                      # only alice's notes (ownership filter)"
echo "GET /api/admin/notes: HTTP $(status "$ALICE" /api/admin/notes)   # 403 — alice is not an admin (RBAC)"

echo
# --- bob: an admin (ROLE_ADMIN) ---------------------------------------------
echo "== bob (ROLE_ADMIN) gets a real token via the device grant =="
BOB=$(get_user_token bob)
echo "roles claim         : $(roles_of "$BOB")     # includes ADMIN"
echo "GET /api/notes      : owners returned ->"
owners "$BOB" /api/notes | sed 's/^/                        /'
echo "                      # everyone's notes (admin is exempt from the ownership filter)"
echo "GET /api/admin/notes: HTTP $(status "$BOB" /api/admin/notes)   # 200 — bob is an admin (RBAC)"
