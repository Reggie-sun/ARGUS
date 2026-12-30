#!/usr/bin/env bash
# Safely provision authenticated self-hosted ntfy ACL (default deny-all).
# Generates random local credentials into 0600 files under data/secrets/ without printing secrets.
# Uses stdin piping (never CLI env/argv) and non-destructive idempotent updates.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SECRETS_DIR="$ROOT_DIR/data/secrets"
NTFY_CACHE="$ROOT_DIR/data/ntfy/cache"
NTFY_LIB="$ROOT_DIR/data/ntfy/lib"
TOPIC="${ARGUS_NTFY_TOPIC:-argus-intel}"

mkdir -p "$SECRETS_DIR" "$NTFY_CACHE" "$NTFY_LIB"
chmod 700 "$SECRETS_DIR"

AUTH_FILE="$SECRETS_DIR/ntfy.auth"
MOBILE_FILE="$SECRETS_DIR/ntfy-mobile.auth"

if [ ! -s "$AUTH_FILE" ]; then
  PUB_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  (umask 077 && printf 'argus_pub:%s\n' "$PUB_PASS" > "$AUTH_FILE")
fi
chmod 600 "$AUTH_FILE"

if [ ! -s "$MOBILE_FILE" ]; then
  SUB_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
  (umask 077 && printf 'argus_mobile:%s\n' "$SUB_PASS" > "$MOBILE_FILE")
fi
chmod 600 "$MOBILE_FILE"

docker compose -f "$ROOT_DIR/docker-compose.yml" up -d ntfy

for _ in $(seq 1 20); do
  if curl --noproxy '*' -fsS http://127.0.0.1:18521/v1/health | grep -q '"healthy":true'; then
    break
  fi
  sleep 1
done

provision_user() {
  local username="$1"
  local auth_file="$2"
  local perm="$3"
  local pass
  pass="$(cut -d: -f2- "$auth_file")"
  if docker exec argus-ntfy ntfy user list 2>/dev/null | grep -qE "^user ${username}\b"; then
    printf '%s\n%s\n' "$pass" "$pass" | docker exec -i argus-ntfy ntfy user change-pass "$username" >/dev/null
  else
    printf '%s\n%s\n' "$pass" "$pass" | docker exec -i argus-ntfy ntfy user add --role=user "$username" >/dev/null
  fi
  docker exec argus-ntfy ntfy access "$username" "$TOPIC" "$perm" >/dev/null
}

provision_user "argus_pub" "$AUTH_FILE" "rw"
provision_user "argus_mobile" "$MOBILE_FILE" "ro"

echo "NTFY_PROVISIONED topic=$TOPIC default_access=deny-all auth_file=data/secrets/ntfy.auth (0600)"
