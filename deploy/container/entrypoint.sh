#!/bin/sh
# Docker creates a missing host folder as root, which the service account could not write to.
# This script fixes the owner and then gives up root before the service starts.
set -eu
umask 0077

if [ "$(id -u)" = 0 ]; then
    if ! su-exec keyfold true 2>/dev/null; then
        echo "The container may not switch to its service account. Either allow the capabilities" >&2
        echo "CHOWN, DAC_OVERRIDE, SETGID and SETUID, or set a user that owns the data folder." >&2
        exit 1
    fi
    DATA="${KEYFOLD_DATA_DIR:-/data}"
    mkdir -p "${DATA}"
    find "${DATA}" ! -user keyfold -exec chown -h keyfold:keyfold {} + ||
        echo "Could not change the owner of ${DATA}. The service account needs write access to it." >&2
    # The backup folder may be a shared folder, so nothing inside it is touched.
    BACKUP="${KEYFOLD_BACKUP_DIR:-}"
    if [ -n "${BACKUP}" ] && [ -d "${BACKUP}" ] && ! su-exec keyfold test -w "${BACKUP}"; then
        chown keyfold:keyfold "${BACKUP}" ||
            echo "Could not change the owner of ${BACKUP}. Automatic backups need write access to it." >&2
    fi
    exec su-exec keyfold "$0" "$@"
fi

if [ -n "${KEYFOLD_NOTIFY_URL:-}" ]; then
    export KEYFOLD_HOOK=/usr/local/bin/keyfold-notify
fi
# tini passes the stop signal on, so stopping does not wait for the 10 second timeout.
exec /sbin/tini -- /usr/local/bin/keyfold-syncd "$@"
