[日本語](README.md) · English

# App Isolation Engine

[app-isolation-engine](https://github.com/Android-Mods-Tools/app-isolation-engine) is a fork of [OnyxZygisk](https://github.com/OnyxZygisk/OnyxZygisk) that isolates apps selected in [App Isolation Tools](https://github.com/Android-Mods-Tools/AppIsolationTools). It is designed for temporary root access with the bootloader locked.

## Integration with App Isolation Tools

The manager bundles the ARM64 loader and daemon binaries and `app_isolation_zn`. It preserves the original files and SELinux labels during deployment. How you activate an update depends on your Zygisk environment.

| Environment | Scope of isolation | Required after deployment |
| --- | --- | --- |
| OnyxZygisk | Skip all Classic and FN module loading and isolate mounts with StrictClean | Soft reboot after user confirmation |
| Zygisk Next | StrictClean mount isolation only, via `app_isolation_zn` | Device reboot |

### Limits of isolation

The isolation logic does not modify the target APK, hook the app’s Java, JNI or native functions, replace check results, or spoof `/proc/self/maps` or syscall results. The Zygote injector still has to restore inherited hooks and unload itself.

The engine does not bypass hardware Key Attestation or similar checks on bootloader-unlocked (BLU) devices. Passing any particular app’s checks on a physical device is not guaranteed.

## App Isolation API 1

Both environments use `/data/adb/app-isolation-tools/policy.v1` to select only the packages and Android users explicitly listed by the manager.

- **File** — Owned by root, mode `0600`, at most 8192 bytes and 32 rules.
- **Format** — The first line is `app-isolation-v1`. Each subsequent line contains one `<UID> <package>` pair. The file ends with a newline. A duplicate UID or package name invalidates the entire policy.
- **Matching** — The package portion of the process name and the Android user derived from the UID must match. Ordinarily the UID must also match. An isolated process belonging to the same user can match even if its isolated UID differs from the app’s UID.

### OnyxZygisk

[build.gradle.kts](build.gradle.kts) sets `verName = v1.09-isolation.1` and `verCode = 400`.

During Zygote app specialization, OnyxZygisk skips all Classic and FN module loading and selects StrictClean when the namespace is ready and the policy matches. This covers regular app processes as well as matching WebView, child and isolated processes. Apps granted root and the root manager are exempt. Unselected apps retain upstream OnyxZygisk behavior.

The policy cache uses file metadata from `stat` and rechecks ownership and permissions on cache hits. Process matching also handles WebView service names containing multiple `:` separators.

### StrictClean mount isolation

In the isolated mount namespace, StrictClean also targets Hybrid Mount overlays that can remain after normal DenyList processing, including OverlayFS mounts at `/system/lib64` and `/vendor/lib64`. For mounts whose root in `mountinfo` falls under `/adb/*`, it targets those identified as root-related, such as `/adb/hybrid-mount` and `/adb/ksu`. It excludes `/data` itself.

Mount IDs can be reused, so their numeric order may differ from the tree order. StrictClean follows `parent_id` in `mountinfo` to compute tree depth and unmounts children before parents. It makes up to three passes and rescans to verify that no targets remain.

### Zygisk Next companion

The `app_isolation_zn` module in `zn-module/` targets ARM64 and uses Zygisk API v4. Its version is v1.1.0 (`versionCode=10100`). The [build script](zn-module/build_zn_module.sh) uses `1.1.0-<commit>` by default.

- The companion stays idle while OnyxZygisk is enabled. It skips apps granted root and defers namespace creation until a request matches `policy.v1`.
- To avoid `malloc` in the child after `fork`, the companion uses `execve` to run the helper’s `hold-ns` command. It handles `ECHILD` when the child has already been reaped.

**Automatic registration of kernel unmount paths with KernelSU is disabled by default.** [service.sh](zn-module/module/service.sh) runs `zn-umount-sync` only when root explicitly opts in by creating `/data/adb/app-isolation-tools/zn-kernel-umount.enabled` as a regular file owned by root. The helper checks that KernelSU’s `kernel_umount` feature is enabled before registering StrictClean unmount paths through `ksud`.

## Security and reliability

- **OnyxZygisk** — Special handling in the Zygote file descriptor (FD) hook is limited to StrictClean processes. The hook validates the length and terminator of libc++ short strings (SSO). On multi-user devices, the engine checks the app ID within each user to exclude system UIDs.
- **Mount helpers** — OnyxZygisk limits the wait for namespace readiness to five seconds. Both implementations set `CLOEXEC` on pipes and use `PR_SET_PDEATHSIG` to terminate helpers when their parent exits. They round up the remaining `poll` timeout so a positive interval under one millisecond does not become zero.
- **Zygisk Next** — `zn-umount-sync` limits `mountinfo` reads to 4 MiB. The companion uses `pipe2(O_CLOEXEC)` and skips execution if the helper resides on a `noexec` mount. After switching namespaces, it tries to restore the working directory (cwd) and falls back to `/` on failure.

## Build and test

For OnyxZygisk, use JDK 21, Android SDK 37, Build Tools 37.0.0, NDK 27.2.12479018 and CMake 3.22.1 or later. Use Rust 1.90.0 and the Android targets pinned in [rust-toolchain.toml](rust-toolchain.toml). The recommended `cargo-ndk` version is 4.1.2. Building the ZIP with the WebUI also requires Node.js 26 or later and pnpm 12.18.0.

From the repository root, initialize the submodules and build the loader and daemon.

```sh
git submodule update --init --recursive
./gradlew :loader:assembleRelease :zygiskd:buildAndStripRelease
```

| Task | Command | Output or action |
| --- | --- | --- |
| OnyxZygisk ZIP | `./gradlew :module:zipRelease` | `module/build/outputs/release/` |
| Zygisk Next ZIP | `zn-module/build_zn_module.sh` | `zn-module/build/app_isolation_zn.zip` |
| Companion host unit tests | `zn-module/run_host_tests.sh` | Build with Clang++ and run with ASan and UBSan enabled |

The Rust tests for `zygiskd` depend on `procfs`. Cross-compile them for the Android emulator’s ABI and run them on the emulator.

## Upstream OnyxZygisk features and documentation

- OnyxZygisk supports [APatch](docs/APATCH.md), KernelSU and Magisk.
- The [WebUI](docs/WEBUI.md) lets you check status and manage modules.
- [FN (Functional Node) modules](docs/FN.md) can declare their target apps and when to run.
- The [custom linker](docs/CUSTOM_LINKER.md) uses CSOLoader to load ELF libraries in process.

## Lineage and license

Upstream OnyxZygisk is based on NeoZygisk (GPL-3.0) and integrates CSOLoader (AGPL-3.0), which ReZygisk also uses. As described in [NOTICE.md](NOTICE.md), the combined work is distributed under [AGPL-3.0](LICENSE) pursuant to GPL-3.0 §13. The original source files retain their upstream copyright notices and license terms.

## Credits

- [Magisk / Zygisk API](https://github.com/topjohnwu/Magisk) — topjohnwu
- [Zygisk Next](https://github.com/Dr-TSNG/ZygiskNext) — Dr-TSNG
- [NeoZygisk](https://github.com/JingMatrix/NeoZygisk) — JingMatrix
- [OnyxZygisk](https://github.com/OnyxZygisk/OnyxZygisk) — Sai, Matsuzaka Yuki and [contributors](https://github.com/OnyxZygisk/OnyxZygisk/graphs/contributors)
- [CSOLoader](https://github.com/ThePedroo/CSOLoader) — ThePedroo / ReZygisk
