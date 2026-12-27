#!/usr/bin/env bash
# Builds the container and runs it with the published compose file, changing only names, ports and
# volumes. The data volume starts out owned by root, as Docker leaves a new host folder.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
SYNC=127.0.0.1:18963
ADMIN=127.0.0.1:18964
export KEYFOLD_VERSION=test KEYFOLD_NOTIFY_URL=http://hook/keyfold

cat > "${WORK}/override.yml" <<YAML
services:
  keyfold-syncd:
    image: keyfold-syncd:test
    container_name: keyfold-syncd-test
    restart: "no"
    ports: !override ["${SYNC}:8443", "${ADMIN}:18443"]
    volumes: !override
      - {type: volume, source: data, target: /data, volume: {nocopy: true}}
      - {type: volume, source: backup, target: /backup}
  hook:
    image: alpine:3.21
    command:
      - sh
      - -c
      - |
        while :; do printf 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n' | nc -l -p 80; echo; done
volumes: {data: {}, backup: {}}
YAML
compose() { docker compose -p keyfold-test -f "${ROOT_DIR}/deploy/synology/docker-compose.yml" -f "${WORK}/override.yml" "$@"; }
cleanup() {
    status=$?
    [ "${status}" = 0 ] || compose logs --tail 40 || true
    compose down -v --timeout 1 >/dev/null 2>&1 || true
    docker image rm keyfold-syncd:test >/dev/null 2>&1 || true
    rm -rf "${WORK}"
    exit "${status}"
}
trap cleanup EXIT

ok() { echo "✓ $1"; }
fail() { echo "✗ $1" >&2; exit 1; }
expect() { [[ "$2" == *"$3"* ]] || fail "$1: expected '$3' in: $2"; ok "$1"; }
service() { compose exec -T keyfold-syncd "$@"; }
wait_ready() {
    for _ in $(seq 50); do curl -fs "http://${SYNC}/v0/health" >/dev/null 2>&1 && return; sleep 0.2; done
    fail "service did not start"
}
login() {
    curl -s -c "${WORK}/cookies" -o /dev/null -d "{\"secret\":\"$(service cat /data/admin.secret)\"}" "http://${ADMIN}/admin/api/login"
    CSRF="$(curl -s -b "${WORK}/cookies" "http://${ADMIN}/admin/api/session" | sed 's/.*"csrf_token":"\([^"]*\)".*/\1/')"
}
get() { curl -s -b "${WORK}/cookies" "http://${ADMIN}/admin/api/$1"; }
post() { curl -s -b "${WORK}/cookies" -H "X-Keyfold-CSRF: ${CSRF}" -d "$2" "http://${ADMIN}/admin/api/$1"; }
sync_status() {
    curl -s -o /dev/null -w '%{http_code}' -H "X-Forwarded-For: $1" -H "Authorization: Bearer wrong" \
        "http://${SYNC}/v0/spaces/sp_11111111111111111111111111111111/summary"
}

compose build --build-arg KEYFOLD_VERSION=test-build keyfold-syncd
compose up -d --no-build
wait_ready
ok "starts with folders owned by root"
[ -z "$(service sh -c 'cat /proc/1/status' | grep -E '^Uid:[[:space:]]+0')" ] || fail "process 1 runs as root"
ok "service does not run as root"

login
expect "console shows the version" "$(get overview)" '"version":"test-build"'
expect "settings can be changed, the port cannot" "$(get overview)" '"settings_editable":true,"address_editable":false'
expect "saves settings" "$(post settings '{"quota_mib":"777","public_url":"https://nas.home.arpa:8444"}')" '"ok":true'
expect "saves the backup plan" "$(post backup-plan '{"every_days":"7","keep":"3"}')" '"ok":true'
expect "can write to the backup folder" "$(post backups '{}')" '"ok":true'

for _ in $(seq 10); do sync_status 10.0.0.5 >/dev/null; done
expect "wrong tokens block that device" "$(sync_status 10.0.0.5)" 429
expect "other devices keep working" "$(sync_status 10.0.0.9)" 401
expect "log shows the device address" "$(get audit)" '"client_ip":"10.0.0.5"'

expect "sends a test notification" "$(post alert-test '{}')" '"ok":true'
sleep 1
expect "notification arrives" "$(compose logs hook)" "test notification"

started="$(date +%s)"
compose stop keyfold-syncd >/dev/null 2>&1
[ $(($(date +%s) - started)) -lt 5 ] || fail "stopping took too long"
ok "stops at once"
compose start keyfold-syncd >/dev/null 2>&1
wait_ready
login
expect "settings survive a restart" "$(get overview)" "\"max_space_bytes\":$((777 * 1024 * 1024))"
expect "address survives a restart" "$(get overview)" '"public_url":"https://nas.home.arpa:8444"'
expect "backup plan survives a restart" "$(get overview)" '"every_days":7,"keep":3'

expect "explains missing capabilities" "$(docker run --rm --cap-drop ALL keyfold-syncd:test 2>&1 || true)" "SETUID"
strict="$(docker run -d --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user 10001:10001 --tmpfs /data:uid=10001,mode=700 keyfold-syncd:test)"
sleep 1
expect "runs without capabilities as a chosen user" "$(docker logs "${strict}" 2>&1; docker rm -f "${strict}" >/dev/null)" "listening on"

if compose logs keyfold-syncd | grep -qE 'kfa_[0-9a-f]{8}|hook/keyfold'; then fail "a secret is in the log"; fi
ok "log has no secrets"
