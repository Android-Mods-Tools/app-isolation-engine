日本語 · [English](README.en.md)

# App Isolation Engine

[app-isolation-engine](https://github.com/Android-Mods-Tools/app-isolation-engine) は、[App Isolation Tools](https://github.com/Android-Mods-Tools/AppIsolationTools) で選択したアプリを分離するための [OnyxZygisk](https://github.com/OnyxZygisk/OnyxZygisk) フォークです。ブートローダーをロックしたまま一時的に root 権限を得る環境（Locked Bootloader / 未 BLU）を想定しています。

## App Isolation Tools との連携

管理アプリは ARM64 版のローダーとデーモン、および `app_isolation_zn` を同梱し、元のファイルと SELinux ラベルを保持して配備します。変更の反映方法は、使用する Zygisk 環境によって異なります。

| 環境 | 分離の範囲 | 配備後に必要な操作 |
| --- | --- | --- |
| OnyxZygisk | Classic・FN モジュールの読み込みをすべてスキップし、StrictClean でマウントを分離 | ユーザー確認後のソフト再起動 |
| Zygisk Next | `app_isolation_zn` による StrictClean マウント分離のみ | 端末の再起動 |

### 分離の限界

この分離処理は、対象 APK の改変、対象アプリの Java・JNI・ネイティブ関数のフック、検査結果の置き換え、`/proc/self/maps` や syscall の結果の偽装を行いません。Zygote 側では既存のフックを復元し、インジェクターをアンロードする処理が残ります。

ブートローダーをアンロックした端末（BLU）のハードウェア Key Attestation などを回避する機能はなく、実機で個別アプリの検査に通ることも保証しません。

## App Isolation API 1

両環境とも、管理アプリが `/data/adb/app-isolation-tools/policy.v1` に明示したパッケージと Android ユーザーだけを対象にします。

- **ファイル** — root 所有、モード `0600`、最大 8192 バイト、最大 32 件。
- **形式** — 先頭行は `app-isolation-v1`。以降は 1 行に `<UID> <package>` を 1 件ずつ記載し、末尾にも改行を入れます。UID またはパッケージ名が重複すると、ポリシー全体が無効になります。
- **照合** — プロセス名のパッケージ部分と、UID から判定した Android ユーザーの一致が必要です。通常は UID も照合します。同じユーザーの隔離プロセスでは、隔離用 UID がアプリの UID と異なっていても対象になります。

### OnyxZygisk

[build.gradle.kts](build.gradle.kts) での設定は `verName = v1.09-isolation.1`、`verCode = 400` です。

Zygote がアプリ用にプロセスを特殊化するとき、StrictClean 名前空間が準備済みでポリシーに一致すれば、Classic・FN モジュールを一切読み込まずに StrictClean を選択します。通常プロセスに加え、名前が一致する WebView・子プロセス・隔離プロセスも対象です。root 権限を付与されたアプリと root マネージャーは分離対象から除外し、未選択のアプリでは上流 OnyxZygisk の通常動作を維持します。

ポリシーは `stat` のファイル情報を基にキャッシュし、キャッシュ利用時も所有者と権限を確認します。WebView のサービス名に複数の `:` が含まれる場合も照合できます。

### StrictClean マウント分離

通常の DenyList 処理後にも残ることがある Hybrid Mount 由来の OverlayFS（`/system/lib64`、`/vendor/lib64` など）も、分離用マウント名前空間で解除対象にします。`mountinfo` のルートが `/adb/*` のマウントでは、`/adb/hybrid-mount` や `/adb/ksu` など root 関連と識別したものを対象にします。`/data` 自体は除外します。

マウント ID は再利用されるため、数値の順序と親子関係が一致するとは限りません。StrictClean は `mountinfo` の `parent_id` をたどってツリーの深さを求め、子から親の順にアンマウントします。最大 3 回処理し、再走査で対象が残っていないことを確認します。

### Zygisk Next コンパニオン

`zn-module/` の `app_isolation_zn` は ARM64 専用の Zygisk API v4 モジュールです。バージョンは v1.1.0（`versionCode=10100`）で、[ビルドスクリプト](zn-module/build_zn_module.sh) の既定の表記は `1.1.0-<commit>` です。

- OnyxZygisk が有効な間は待機します。root 権限を付与されたアプリをスキップし、`policy.v1` に一致する要求が届くまで名前空間を作成しません。
- `fork` 後の子プロセスで `malloc` を避けるため、`execve` でヘルパーの `hold-ns` を実行します。子がすでに回収された場合の `ECHILD` も処理します。

**KernelSU のカーネルアンマウント対象への自動登録は初期状態で無効です。** root が `/data/adb/app-isolation-tools/zn-kernel-umount.enabled` を root 所有の通常ファイルとして作成し、明示的に有効にした場合のみ、[service.sh](zn-module/module/service.sh) が `zn-umount-sync` を起動します。ヘルパーは KernelSU の `kernel_umount` が有効であることを確認し、StrictClean の解除対象パスを `ksud` 経由で登録します。

## セキュリティと安定性

- **OnyxZygisk** — Zygote のファイル記述子（FD）フックによる特別処理を StrictClean 適用時に限定し、libc++ の短い文字列（SSO）の長さと終端を検証します。複数ユーザー環境では各ユーザーのアプリ ID を確認し、システム UID を除外します。
- **マウントヘルパー** — OnyxZygisk は名前空間の準備待ちを 5 秒に制限します。両実装ともパイプに `CLOEXEC` を設定し、親の終了時にヘルパーも終了するよう `PR_SET_PDEATHSIG` を使います。`poll` の残り待ち時間が 1 ミリ秒未満でも、意図せず 0 にならないよう切り上げます。
- **Zygisk Next** — `zn-umount-sync` は `mountinfo` の読み込みを 4 MiB に制限します。コンパニオンは `pipe2(O_CLOEXEC)` を使い、ヘルパーの配置先が `noexec` なら実行を見送ります。名前空間の切り替え後は作業ディレクトリ（cwd）の復元を試み、失敗時は `/` に移動します。

## ビルドとテスト

OnyxZygisk のビルドには JDK 21、Android SDK 37、Build Tools 37.0.0、NDK 27.2.12479018、CMake 3.22.1 以上を用意します。Rust は [rust-toolchain.toml](rust-toolchain.toml) で固定した 1.90.0 と Android ターゲットを使用し、`cargo-ndk` は 4.1.2 を推奨します。WebUI を含む ZIP の作成には Node.js 26 以上と pnpm 12.18.0 も必要です。

リポジトリのルートでサブモジュールを初期化し、ローダーとデーモンをビルドします。

```sh
git submodule update --init --recursive
./gradlew :loader:assembleRelease :zygiskd:buildAndStripRelease
```

| 目的 | コマンド | 出力・実行内容 |
| --- | --- | --- |
| OnyxZygisk ZIP | `./gradlew :module:zipRelease` | `module/build/outputs/release/` |
| Zygisk Next ZIP | `zn-module/build_zn_module.sh` | `zn-module/build/app_isolation_zn.zip` |
| コンパニオンのホスト単体テスト | `zn-module/run_host_tests.sh` | Clang++ でビルドし、ASan・UBSan を有効にして実行 |

`zygiskd` の Rust テストは `procfs` に依存します。Android エミュレーターの ABI 向けにクロスコンパイルし、エミュレーター上で実行してください。

## 上流 OnyxZygisk の機能と資料

- [APatch](docs/APATCH.md)・KernelSU・Magisk に対応しています。
- [WebUI](docs/WEBUI.md) で状態の確認やモジュールの管理ができます。
- [FN（Functional Node）モジュール](docs/FN.md) は、対象アプリや実行タイミングを宣言できます。
- [カスタムリンカー](docs/CUSTOM_LINKER.md) は、プロセス内で ELF を読み込む CSOLoader を使用します。

## 系譜とライセンス

上流の OnyxZygisk は NeoZygisk（GPL-3.0）をベースに、ReZygisk でも採用されている CSOLoader（AGPL-3.0）を統合しています。[NOTICE.md](NOTICE.md) に記載のとおり、GPL-3.0 §13 に基づき、結合著作物全体を [AGPL-3.0](LICENSE) で配布します。上流の著作権表示と各ファイルのライセンスは元のソースに保持しています。

## クレジット

- [Magisk / Zygisk API](https://github.com/topjohnwu/Magisk) — topjohnwu
- [Zygisk Next](https://github.com/Dr-TSNG/ZygiskNext) — Dr-TSNG
- [NeoZygisk](https://github.com/JingMatrix/NeoZygisk) — JingMatrix
- [OnyxZygisk](https://github.com/OnyxZygisk/OnyxZygisk) — Sai、Matsuzaka Yuki、[コントリビューター](https://github.com/OnyxZygisk/OnyxZygisk/graphs/contributors)
- [CSOLoader](https://github.com/ThePedroo/CSOLoader) — ThePedroo / ReZygisk
