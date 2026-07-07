#!/usr/bin/env bash
#
# Article 016 — the Device Authorization Grant (RFC 8628) on the Memo world, with curl only.
#
# memo-device is the Memo app on an input-constrained device (a smart TV). It cannot show a login
# form or let the user type a password, so it does NOT redirect a browser like the authorization
# code flow (articles 003/008). Instead it:
#   1. asks the authorization server for a device_code + a short user_code,
#   2. shows the user_code on screen and tells the user where to go,
#   3. POLLS the token endpoint while the user authorizes on a second device (phone/laptop),
#   4. gets its tokens once the user approves — and the token's subject is the USER (alice),
#      unlike client-credentials (article 015) where the subject was the client itself.
#
# Steps 1/3/4 are the device side (pure curl below). Step 2 is a human on a browser; this script
# SIMULATES that human with a scripted login + consent so the whole thing runs unattended.
#
# Prereqs: auth-server (:9000) and resource-server (:8080) running. SG-20: fictional users only.
set -euo pipefail

AS=http://127.0.0.1:9000
RS=http://127.0.0.1:8080
CLIENT=memo-device
DEVICE_CODE_GRANT=urn:ietf:params:oauth:grant-type:device_code

json() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }

# --- 1. The device asks for a device_code + user_code (no user, no browser) --
echo "== 1. device authorization request (client_id=memo-device, scope=notes.read) =="
DA=$(curl -s -d client_id=$CLIENT -d scope=notes.read "$AS/oauth2/device_authorization")
DEVICE_CODE=$(json device_code <<<"$DA")
USER_CODE=$(json user_code <<<"$DA")
VERIFICATION_URI=$(json verification_uri <<<"$DA")
echo "user_code          : $USER_CODE          # shown on the TV"
echo "verification_uri   : $VERIFICATION_URI"
echo "                     # the user opens the URI on their phone and enters the user_code"

echo
# --- 2. The device polls -> authorization_pending until the user approves ----
echo "== 2. poll the token endpoint BEFORE approval =="
echo "response           : $(curl -s -d grant_type=$DEVICE_CODE_GRANT \
	-d device_code="$DEVICE_CODE" -d client_id=$CLIENT "$AS/oauth2/token")"
echo "                     # authorization_pending — keep waiting, respect the interval"

echo
# --- (simulated) the user authorizes on a second device ---------------------
echo "== (simulated user on a phone) sign in as alice and approve the user_code =="
JAR=$(mktemp)
CSRF() { grep -o 'name="_csrf"[^>]*value="[^"]*"' | sed -n 's/.*value="\([^"]*\)".*/\1/p' | head -1; }
FIELD() { grep -o "name=\"$1\"[^>]*value=\"[^\"]*\"" | sed -n 's/.*value="\([^"]*\)".*/\1/p' | head -1; }
LOGIN_CSRF=$(curl -s -c "$JAR" "$AS/login" | CSRF)
curl -s -b "$JAR" -c "$JAR" -o /dev/null \
	-d username=alice -d password=password -d _csrf="$LOGIN_CSRF" "$AS/login"
CONSENT=$(curl -s -b "$JAR" -c "$JAR" "$AS/oauth2/device_verification?user_code=$USER_CODE")
curl -s -b "$JAR" -c "$JAR" -o /dev/null \
	-d client_id="$(FIELD client_id <<<"$CONSENT")" \
	-d state="$(FIELD state <<<"$CONSENT")" \
	-d user_code="$USER_CODE" -d scope=notes.read \
	-d _csrf="$(CSRF <<<"$CONSENT")" \
	"$AS/oauth2/device_verification"
rm -f "$JAR"
echo "                     # alice entered the user_code, signed in and approved notes.read"

echo
# --- 3. The device polls again -> it now gets its tokens --------------------
echo "== 3. poll the token endpoint AFTER approval =="
TOKENS=$(curl -s -d grant_type=$DEVICE_CODE_GRANT \
	-d device_code="$DEVICE_CODE" -d client_id=$CLIENT "$AS/oauth2/token")
TOKEN=$(json access_token <<<"$TOKENS")
echo "access_token parts : $(awk -F. '{print NF}' <<<"$TOKEN")   # 3 — it is a JWT"
PAYLOAD=$(awk -F. '{print $2}' <<<"$TOKEN")
PAYLOAD_PAD=$(printf '%s' "$PAYLOAD" | tr '_-' '/+'); while [ $((${#PAYLOAD_PAD} % 4)) -ne 0 ]; do PAYLOAD_PAD="${PAYLOAD_PAD}="; done
echo "token payload      : $(printf '%s' "$PAYLOAD_PAD" | base64 -d 2>/dev/null)"
echo "                     # sub = alice (the USER, not the client), scope = notes.read"

echo
# --- 4. Read the notes API with the device's token --------------------------
echo "== 4. GET /api/notes with the device token =="
echo "HTTP status        : $(curl -s -o /dev/null -w '%{http_code}' \
	-H "Authorization: Bearer $TOKEN" "$RS/api/notes")   # 200 — notes.read is enough to read"
