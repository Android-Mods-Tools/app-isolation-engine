#include "zn_sync.hpp"

#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/file.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/wait.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>

namespace {
using namespace isolation;
using Clock = std::chrono::steady_clock;

[[gnu::used, gnu::retain]] static constexpr char kBuildMarker[] =
    "zn-umount-sync:" ZN_MODULE_VERSION ":" ZN_MODULE_COMMIT;

constexpr char kKsud[] = "/data/adb/ksu/bin/ksud";
constexpr char kStatus[] = "zn-kernel-umount.status";
constexpr size_t kStatusLimit = 64 * 1024;

int error(const char *message) {
    fprintf(stderr, "zn-umount-sync: %s\n", message);
    return 1;
}

std::optional<std::string> read_text(int fd, size_t limit) {
    std::string text;
    char buffer[16384];
    for (;;) {
        auto count = retry_interrupted([&] { return read(fd, buffer, sizeof(buffer)); });
        if (count < 0 || static_cast<size_t>(count) > limit - text.size()) return std::nullopt;
        if (!count) break;
        text.append(buffer, count);
    }
    if (!text.ends_with('\n') || text.find('\0') != text.npos) return std::nullopt;
    return text;
}

std::optional<std::vector<MountEntry>> scan_mounts(const char *path) {
    UniqueFd file(retry_interrupted([&] { return open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC); }));
    if (file.get() < 0) return std::nullopt;
    auto text = read_text(file.get(), 4 * 1024 * 1024);
    if (!text) return std::nullopt;
    auto entries = parse_mountinfo(*text);
    if (entries.empty()) return std::nullopt;
    return entries;
}

std::optional<Paths> scan_paths() {
    auto entries = scan_mounts("/proc/1/mountinfo");
    if (!entries) return std::nullopt;
    return collect_strict_mount_paths(*entries);
}

bool prepare_namespace(pid_t peer_pid) {
    UniqueFd peer(open_namespace(peer_pid));
    if (peer.get() < 0 || retry_interrupted([&] { return setns(peer.get(), CLONE_NEWNS); }) != 0)
        return false;
    peer.reset();
    if (retry_interrupted([] { return unshare(CLONE_NEWNS); }) != 0) return false;
    // 再帰的に伝播を遮断できるまでは、どのマウントにも触れない。
    if (retry_interrupted(
            [] { return mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr); }) != 0)
        return false;

    std::optional<std::string> loop;
    return clean_mounts(
        true,
        [&]() -> std::optional<Targets> {
            auto entries = scan_mounts("/proc/self/mountinfo");
            if (!entries) return std::nullopt;
            return collect_unmount_targets(*entries, true, loop);
        },
        [](const std::string &path) {
            return retry_interrupted([&] { return umount2(path.c_str(), MNT_DETACH); }) == 0
                       ? 0
                       : errno;
        });
}

int hold_namespace(const HoldArgs &args) {
    UniqueFd writer(args.ready_fd);
    if (!valid_ready_pipe(writer.get()) || is_onyx_active() || !prepare_namespace(args.peer_pid))
        return 1;
    const uint8_t ready = 0;
    if (retry_interrupted([&] { return write(writer.get(), &ready, 1); }) != 1) return 1;
    writer.reset();
    for (;;) pause();
}

std::optional<std::string> boot_id() {
    UniqueFd file(open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_NOFOLLOW | O_CLOEXEC));
    auto text = read_text(file.get(), 37);
    if (!text || text->size() != 37 || text->find('\n') != 36) return std::nullopt;
    text->pop_back();
    return text;
}

bool valid_ksud() {
    struct stat meta {};
    return lstat(kKsud, &meta) == 0 && S_ISREG(meta.st_mode) && meta.st_uid == 0 &&
           !(meta.st_mode & 0022) && access(kKsud, X_OK) == 0;
}

struct CommandResult {
    int code = -1;
    std::string output;
};

CommandResult run_ksud(std::initializer_list<const char *> args) {
    if (!valid_ksud()) return {};
    std::vector<char *> argv{const_cast<char *>(kKsud)};
    for (auto arg : args) argv.push_back(const_cast<char *>(arg));
    argv.push_back(nullptr);
    char *env[] = {nullptr};

    int ends[2];
    if (pipe2(ends, O_CLOEXEC) != 0) return {};
    UniqueFd reader(ends[0]), writer(ends[1]);
    // 複製元と複製先が同じだと dup2 は FD_CLOEXEC を解除しない。
    if (writer.get() <= STDERR_FILENO) {
        int fd = retry_interrupted([&] { return fcntl(writer.get(), F_DUPFD_CLOEXEC, 3); });
        if (fd < 0) return {};
        writer.reset(fd);
    }
    auto deadline = Clock::now() + std::chrono::seconds(5);
    const pid_t parent_pid = getpid();
    pid_t child = fork();
    if (child < 0) return {};
    if (!child) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL) != 0 || getppid() != parent_pid)
            _exit(127);
        reader.reset();
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull < 0 || dup2(devnull, STDIN_FILENO) < 0) _exit(127);
        if (devnull != STDIN_FILENO) close(devnull);
        if (dup2(writer.get(), STDOUT_FILENO) < 0 || dup2(writer.get(), STDERR_FILENO) < 0)
            _exit(127);
        writer.reset();
        execve(kKsud, argv.data(), env);
        _exit(127);
    }
    writer.reset();

    // 出力を読み切る前に待つとパイプが満杯のまま停止する。先に閉じられた場合も
    // 終了待ちに同じ期限を適用し、異常時には子を停止して必ず回収する。
    CommandResult result;
    while (Clock::now() < deadline) {
        if (reader.get() < 0) {
            int status;
            pid_t done = waitpid(child, &status, WNOHANG);
            if (done == child) {
                if (WIFEXITED(status)) result.code = WEXITSTATUS(status);
                return result;
            }
            if (done < 0 && errno == ECHILD) return {};
            if (done < 0 && errno != EINTR) break;
            poll(nullptr, 0, 1);
            continue;
        }
        auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        if (left.count() <= 0) break;
        pollfd item{reader.get(), POLLIN, 0};
        int ready = poll(&item, 1, static_cast<int>(left.count()));
        if (ready < 0 && errno == EINTR) continue;
        if (ready <= 0 || !(item.revents & (POLLIN | POLLHUP))) break;
        char buffer[4096];
        auto count = read(reader.get(), buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) break;
        if (!count) {
            reader.reset();
        } else {
            // 大量出力でも回収を続け、切り詰めた行の途中を行頭と誤認しない。
            result.output.append(buffer, count);
            if (result.output.size() > 65536) result.output.replace(0, 32768, "...");
        }
    }
    kill(child, SIGKILL);
    retry_interrupted([&] { return waitpid(child, nullptr, 0); });
    return {};
}

bool valid_status(const struct stat &meta) {
    return S_ISREG(meta.st_mode) && meta.st_uid == 0 && (meta.st_mode & 07777) == 0600 &&
           meta.st_size >= 0 && static_cast<uint64_t>(meta.st_size) <= kStatusLimit;
}

// 未作成は空の記録、読取失敗や形式不正は nullopt とし、壊れた記録を上書きしない。
std::optional<Status> read_status(int dir) {
    struct stat before {};
    struct stat meta {};
    if (retry_interrupted([&] { return fstatat(dir, kStatus, &before, AT_SYMLINK_NOFOLLOW); }) !=
        0) {
        if (errno == ENOENT) return Status{};
        return std::nullopt;
    }
    if (!valid_status(before)) return std::nullopt;
    UniqueFd file(retry_interrupted(
        [&] { return openat(dir, kStatus, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK); }));
    if (file.get() < 0 || retry_interrupted([&] { return fstat(file.get(), &meta); }) != 0 ||
        !valid_status(meta) || meta.st_dev != before.st_dev || meta.st_ino != before.st_ino)
        return std::nullopt;
    auto text = read_text(file.get(), kStatusLimit);
    if (!text || text->size() != static_cast<size_t>(meta.st_size)) return std::nullopt;
    return parse_status(*text);
}

bool write_status(int dir, std::string_view text) {
    if (text.size() > kStatusLimit) return false;
    char temp[80];
    snprintf(temp, sizeof(temp), ".%s.tmp.%d.%08x", kStatus, getpid(), arc4random());
    UniqueFd file(openat(dir, temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600));
    if (file.get() < 0) return false;
    if (fchmod(file.get(), 0600) == 0) {
        while (!text.empty()) {
            auto n = retry_interrupted([&] { return write(file.get(), text.data(), text.size()); });
            if (n <= 0) break;
            text.remove_prefix(n);
        }
        if (text.empty() && file.reset() == 0 &&
            retry_interrupted([&] { return renameat(dir, temp, dir, kStatus); }) == 0)
            return true;
    }
    unlinkat(dir, temp, 0);
    return false;
}

int apply_paths(int dir, const std::string &boot) {
    if (!valid_ksud()) return error("ksud を検証できません");
    auto feature = run_ksud({"feature", "get", "kernel_umount"});
    if (feature.code != 0 || !parse_ksud_feature_enabled(feature.output))
        return error("kernel_umount が有効であることを確認できません");
    auto paths = scan_paths();
    if (!paths) return error("マウント一覧を取得できません");

    Status status;
    status.boot = boot;
    status.total = paths->size();
    auto previous = read_status(dir);
    if (!previous) return error("既存の状態ファイルが不正です");
    auto owned = previous->owned_on(boot);
    // 全件が新規登録でも clear が読める上限を超えないことを事前に確認する。
    size_t maximum = status.encode().size() + 3 * std::to_string(status.total).size();
    for (const auto &path : *paths) maximum += path.size() + sizeof("added=");
    if (maximum > kStatusLimit) return error("状態ファイルの上限を超えます");

    // 同一ブートで自分が登録した既存パスだけを引き続き clear の対象にする。
    for (const auto &path : *paths) {
        auto result = run_ksud({"kernel", "umount", "add", "-f", "2", path.c_str()});
        status.record_add(path, result.code, result.output, owned);
    }
    if (!write_status(dir, status.encode())) return error("状態を保存できません");
    if (status.failed) return error("一部の登録に失敗しました");
    return 0;
}

int clear_paths(int dir, const std::string &boot) {
    auto status = read_status(dir);
    if (!status) return error("既存の状態ファイルが不正です");
    if (status->boot.empty()) return 0;

    bool failed = false;
    if (status->boot == boot && !status->added.empty()) {
        if (!valid_ksud()) return error("ksud を検証できません");
        for (const auto &path : status->added) {
            if (run_ksud({"kernel", "umount", "del", path.c_str()}).code != 0) failed = true;
        }
    }
    if (unlinkat(dir, kStatus, 0) != 0) return error("状態ファイルを削除できません");
    return failed ? error("一部の解除に失敗しました") : 0;
}
}  // 無名名前空間

int main(int argc, char **argv) {
    if (argc >= 2 && std::string_view(argv[1]) == "hold-ns") {
        auto args = parse_hold_args(argc, argv);
        if (!args || getuid() != 0 || geteuid() != 0) return 1;
        try {
            return hold_namespace(*args);
        } catch (...) {
            // 異常終了時は通知せず、パイプの EOF を親に伝える。
            return 1;
        }
    }
    std::string_view command = argc == 2 ? argv[1] : "";
    if (command == "list") {
        auto paths = scan_paths();
        if (!paths) return error("マウント一覧を取得できません");
        for (const auto &path : *paths)
            if (puts(path.c_str()) < 0) return 1;
        return fflush(stdout) == 0 ? 0 : 1;
    }
    if (command != "apply" && command != "clear")
        return error("使い方: zn-umount-sync list|apply|clear|hold-ns <peer_pid> <ready_fd>");
    if (getuid() != 0 || geteuid() != 0) return error("root 権限が必要です");
    if (is_onyx_active()) return 0;
    if (signal(SIGCHLD, SIG_DFL) == SIG_ERR) return error("子プロセスを監視できません");

    // 自動実行と手動実行が同じ記録を同時に更新しないようにする。
    UniqueFd dir(open(kStatusDir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
    if (dir.get() < 0) {
        if (errno == ENOENT && command == "clear") return 0;
        return error("状態ディレクトリを開けません");
    }
    struct stat meta {};
    if (fstat(dir.get(), &meta) != 0 || meta.st_uid != 0 || (meta.st_mode & 0022))
        return error("状態ディレクトリの所有者または権限が不正です");
    if (flock(dir.get(), LOCK_EX | LOCK_NB) != 0) return error("状態をロックできません");
    auto boot = boot_id();
    if (!boot) return error("起動 ID を取得できません");
    return command == "apply" ? apply_paths(dir.get(), *boot) : clear_paths(dir.get(), *boot);
}
