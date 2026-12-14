#!/system/bin/sh
# 管理アプリの規則は残し、このモジュールの状態ファイルだけを削除する。
if [ ! -L /data/adb/app-isolation-tools ]; then
    rm -f /data/adb/app-isolation-tools/zn-companion.status \
          /data/adb/app-isolation-tools/zn-kernel-umount.status
fi
