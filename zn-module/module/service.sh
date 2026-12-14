#!/system/bin/sh
MODDIR=${0%/*}
ONYX=/data/adb/modules/onyxzygisk
STATE=/data/adb/app-isolation-tools
FLAG="$STATE/zn-kernel-umount.enabled"
SYNC="$MODDIR/bin/zn-umount-sync"

if [ -e "$ONYX" ] && [ ! -e "$ONYX/disable" ] && [ ! -e "$ONYX/remove" ]; then
    exit 0
fi

# 自動登録は root が明示的に有効にした場合に限る。
[ ! -L "$STATE" ] && [ ! -L "$FLAG" ] && [ -f "$FLAG" ] || exit 0
[ "$(stat -c %u "$FLAG" 2>/dev/null)" = 0 ] || exit 0
[ -x /data/adb/ksu/bin/ksud ] && [ -x "$SYNC" ] || exit 0
exec "$SYNC" apply
