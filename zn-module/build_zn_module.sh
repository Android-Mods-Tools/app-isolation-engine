#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022
MODULE_DIR=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(dirname "$MODULE_DIR")
BUILD="$MODULE_DIR/build"
SOURCE_COMMIT=${SOURCE_COMMIT:-$(git -C "$REPO_ROOT" rev-parse HEAD)}
VERSION_CODE=${VERSION_CODE:-10100}
VERSION=${VERSION:-1.1.0-${SOURCE_COMMIT:0:7}}

if [[ ! "$SOURCE_COMMIT" =~ ^[a-zA-Z0-9._+-]{7,128}$ || ! "$VERSION_CODE" =~ ^[0-9]+$ ||
      ! "$VERSION" =~ ^[a-zA-Z0-9._+-]{1,128}$ ]]; then
    echo "バージョンまたはコミット指定が不正です" >&2
    exit 1
fi

case "$(uname -s)" in
    Darwin) HOST_TAG=darwin-x86_64 ;;
    Linux) HOST_TAG=linux-x86_64 ;;
    *) echo "未対応のビルド環境です" >&2; exit 1 ;;
esac

find_toolchain() {
    local base ndk bin major fallback=""
    base="$HOME/Library/Android/sdk/ndk"
    # 環境変数を優先し、自動選択時は検証基準の 27 系から探す。
    for ndk in "${ANDROID_NDK_HOME:-}" "${ANDROID_NDK_ROOT:-}" \
               "$base"/27.* "$base"/* "$HOME"/Android/Sdk/ndk/*; do
        [[ -n "$ndk" ]] || continue
        bin="$ndk/toolchains/llvm/prebuilt/$HOST_TAG/bin"
        if [[ -x "$bin/aarch64-linux-android34-clang++" && -x "$bin/llvm-strip" ]]; then
            major=${ndk##*/}
            major=${major%%.*}
            if [[ "$ndk" != "${ANDROID_NDK_HOME:-}" && "$ndk" != "${ANDROID_NDK_ROOT:-}" &&
                  "$major" =~ ^[0-9]+$ && "$major" -lt 27 ]]; then
                fallback="$bin"
                continue
            fi
            printf '%s\n' "$bin"
            return 0
        fi
    done
    if [[ -n "$fallback" ]]; then
        printf '%s\n' "$fallback"
        return 0
    fi
    echo "Android NDK が見つかりません。ANDROID_NDK_HOME を設定してください" >&2
    return 1
}

sha256() {
    if command -v shasum >/dev/null; then
        shasum -a 256 "$1" | awk '{print $1}'
    else
        sha256sum "$1" | awk '{print $1}'
    fi
}

BIN=$(find_toolchain)
mkdir -p "$BUILD/zygisk" "$BUILD/bin"
WORK=$(mktemp -d "$BUILD/package.XXXXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/zygisk" "$WORK/bin"
SYNC="$WORK/bin/zn-umount-sync"
SO="$WORK/zygisk/arm64-v8a.so"
echo "使用するツールチェーン $BIN"
CXX="$BIN/aarch64-linux-android34-clang++"
FLAGS=(
    -std=c++20 -O2 -Wall -Wextra -Werror
    -static-libstdc++ -ffunction-sections -fdata-sections -Wl,-z,max-page-size=16384
    -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,--no-undefined
    "-DZN_MODULE_VERSION=\"$VERSION\"" "-DZN_MODULE_COMMIT=\"$SOURCE_COMMIT\""
)
"$CXX" "${FLAGS[@]}" -fPIC -shared -fvisibility=hidden "$MODULE_DIR/src/module.cpp" -llog -o "$SO"
"$BIN/llvm-strip" --strip-unneeded "$SO"
"$CXX" "${FLAGS[@]}" -fPIE -pie "$MODULE_DIR/src/zn_umount_sync.cpp" -o "$SYNC"
"$BIN/llvm-strip" --strip-all "$SYNC"

sed -e "s/@VERSION@/$VERSION/g" -e "s/@VERSION_CODE@/$VERSION_CODE/g" \
    "$MODULE_DIR/module/module.prop.in" > "$WORK/module.prop"
cp "$MODULE_DIR/module/"{customize,service,uninstall}.sh "$WORK/"
(
    cd "$WORK"
    chmod 0644 module.prop zygisk/arm64-v8a.so
    chmod 0755 bin/zn-umount-sync customize.sh service.sh uninstall.sh
    # 入力順と時刻を固定し、ローカルの追加属性を配布物に含めない。
    files=(bin/zn-umount-sync customize.sh module.prop service.sh uninstall.sh zygisk/arm64-v8a.so)
    touch -t 200001010000.00 "${files[@]}"
    unset ZIPOPT
    zip -q -X app_isolation_zn.zip "${files[@]}"
)
SO_HASH=$(sha256 "$SO")
SYNC_HASH=$(sha256 "$SYNC")
ZIP_HASH=$(sha256 "$WORK/app_isolation_zn.zip")
cat > "$WORK/zn.properties" <<PROPERTIES
api=1
abi=arm64-v8a
moduleId=app_isolation_zn
version=$VERSION
versionCode=$VERSION_CODE
source=$SOURCE_COMMIT
sha256.so=$SO_HASH
sha256.sync=$SYNC_HASH
sha256.zip=$ZIP_HASH
PROPERTIES
mv -f "$SYNC" "$BUILD/bin/"
mv -f "$SO" "$BUILD/zygisk/"
mv -f "$WORK/app_isolation_zn.zip" "$WORK/zn.properties" "$BUILD/"
cat "$BUILD/zn.properties"
