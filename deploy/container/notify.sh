#!/bin/sh
# keyfold-syncd calls this with "notify" and the kind of problem. The text goes to
# KEYFOLD_NOTIFY_URL as a plain POST body, which ntfy and most webhooks accept.
set -eu

[ "${1:-}" = notify ] || exit 1
case "${2:-}" in
    backup) TEXT="Keyfold 同步中心：自动备份失败，请打开管理台查看原因。
Keyfold Sync: the automatic backup failed. Open the console for details." ;;
    data) TEXT="Keyfold 同步中心：数据检查发现损坏，请打开管理台用备份修复。
Keyfold Sync: damaged data found. Open the console to repair it from a backup." ;;
    disk) TEXT="Keyfold 同步中心：存储空间不足，写满后设备将无法上传。
Keyfold Sync: storage is running low. Devices cannot upload once it is full." ;;
    test) TEXT="Keyfold 同步中心：这是一条测试通知。
Keyfold Sync: this is a test notification." ;;
    *) exit 1 ;;
esac

# The address may contain a secret, so errors must not end up in the container log.
exec wget -q -T 15 -O /dev/null --header "Content-Type: text/plain; charset=utf-8" \
    --post-data "${TEXT}" "${KEYFOLD_NOTIFY_URL}" 2>/dev/null
