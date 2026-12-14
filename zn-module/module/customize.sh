#!/system/bin/sh
ui_print "- App Isolation Tools (Zygisk Next) を導入します"
if [ "${ARCH:-}" != arm64 ]; then
    abort "! arm64 端末のみ対応しています"
fi
if [ ! -d /data/adb/modules/zygisksu ] && [ ! -d /data/adb/modules_update/zygisksu ]; then
    ui_print "! Zygisk Next が見つかりません。動作には Zygisk Next が必要です"
fi
# インストーラーによる権限の初期化後も補助コマンドを実行可能にする。
set_perm "$MODPATH/bin/zn-umount-sync" 0 0 0755
set_perm "$MODPATH/service.sh" 0 0 0755
ui_print "- OnyxZygisk が有効な間は待機します"
ui_print "- 分離対象は /data/adb/app-isolation-tools/policy.v1 で指定します"
