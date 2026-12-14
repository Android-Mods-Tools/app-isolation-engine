#include "isolation_core.hpp"
#include "zygisk.hpp"

#include <android/log.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/statvfs.h>
#include <sys/wait.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>

namespace {
using namespace isolation;
using Clock = std::chrono::steady_clock;
using Deadline = Clock::time_point;
constexpr auto kTimeout = std::chrono::seconds(5);
constexpr uint8_t kVersion = 1;
constexpr size_t kHeaderSize = 1 + sizeof(uint32_t) + sizeof(uint16_t);

[[gnu::used, gnu::retain]] static constexpr char kBuildMarker[] =
    "app_isolation_zn:" ZN_MODULE_VERSION ":" ZN_MODULE_COMMIT;

std::mutex g_mutex;
PolicyCache g_policy_cache;
int g_strict_ns_fd = -1;
enum class StrictState { Inactive, Waiting, Cached, Failed };
StrictState g_strict_state = StrictState::Inactive;
std::optional<StrictState> g_recorded_state;

constexpr char kHelper[] = "/data/adb/modules/app_isolation_zn/bin/zn-umount-sync";

bool valid_helper() {
    struct stat meta {};
    struct statvfs fs {};
    for (auto dir :
         {"/data/adb/modules/app_isolation_zn", "/data/adb/modules/app_isolation_zn/bin"}) {
        if (retry_interrupted([&] { return lstat(dir, &meta); }) != 0 || !S_ISDIR(meta.st_mode) ||
            meta.st_uid != 0 || (meta.st_mode & 0022))
            return false;
    }
    return retry_interrupted([&] { return lstat(kHelper, &meta); }) == 0 && S_ISREG(meta.st_mode) &&
           meta.st_uid == 0 && !(meta.st_mode & 0022) && (meta.st_mode & 0111) &&
           retry_interrupted([] { return access(kHelper, X_OK); }) == 0 &&
           retry_interrupted([&] { return statvfs(kHelper, &fs); }) == 0 && !(fs.f_flag & ST_NOEXEC);
}

// 短い読み書きや割り込みのたびに制限時間が延びないよう接続全体で期限を共有する。
bool wait_ready(int fd, short events, Deadline deadline) {
    pollfd item{fd, events, 0};
    for (;;) {
        auto left = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now()).count();
        if (left <= 0) return false;
        int result = poll(&item, 1, static_cast<int>(left));
        if (result < 0 && errno == EINTR) continue;
        return result == 1 && (item.revents & events) != 0;
    }
}

template <class Fn>
ssize_t socket_io(int fd, short events, Deadline deadline, Fn operation) {
    while (wait_ready(fd, events, deadline)) {
        ssize_t count = operation();
        if (count >= 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) return count;
    }
    return -1;
}

bool transfer(int fd, void *buffer, size_t length, bool sending, Deadline deadline) {
    auto *bytes = static_cast<uint8_t *>(buffer);
    while (length) {
        ssize_t count = socket_io(fd, sending ? POLLOUT : POLLIN, deadline, [&] {
            return sending ? send(fd, bytes, length, MSG_DONTWAIT | MSG_NOSIGNAL)
                           : recv(fd, bytes, length, MSG_DONTWAIT);
        });
        if (count <= 0) return false;
        bytes += count;
        length -= count;
    }
    return true;
}

bool send_response(int client, int ns_fd, Deadline deadline) {
    uint8_t status = ns_fd >= 0 ? 1 : 0;
    iovec data{&status, sizeof(status)};
    msghdr msg{};
    msg.msg_iov = &data;
    msg.msg_iovlen = 1;
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    if (status == 1) {
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        auto *header = CMSG_FIRSTHDR(&msg);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &ns_fd, sizeof(ns_fd));
    }
    return socket_io(client, POLLOUT, deadline,
                     [&] { return sendmsg(client, &msg, MSG_DONTWAIT | MSG_NOSIGNAL); }) == 1;
}

int receive_response(int fd, Deadline deadline) {
    uint8_t status = 0;
    iovec data{&status, sizeof(status)};
    alignas(cmsghdr) char control[CMSG_SPACE(sizeof(int))]{};
    msghdr msg{};
    msg.msg_iov = &data;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    ssize_t count = socket_io(fd, POLLIN, deadline, [&] {
        msg.msg_controllen = sizeof(control);
        return recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
    });
    if (count <= 0) return -1;
    bool valid = count == 1 && status == 1 && !(msg.msg_flags & (MSG_CTRUNC | MSG_TRUNC));
    UniqueFd received;
    // 余分な記述子がアラインメント用の領域に収まる場合もすべて回収する。
    for (auto *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) {
            valid = false;
            continue;
        }
        if (c->cmsg_len != CMSG_LEN(sizeof(int)) || received.get() >= 0) valid = false;
        for (size_t offset = 0; CMSG_LEN(offset + sizeof(int)) <= c->cmsg_len;
             offset += sizeof(int)) {
            int value;
            memcpy(&value, CMSG_DATA(c) + offset, sizeof(value));
            received.reset(value);
        }
    }
    return valid ? received.release() : -1;
}

int request_namespace(zygisk::Api *api, uint32_t uid, const char *name, uint16_t length) {
    UniqueFd socket(api->connectCompanion());
    if (socket.get() < 0) return -1;
    auto deadline = Clock::now() + kTimeout;
    uint8_t packet[kHeaderSize + kMaxProcessNameBytes];
    packet[0] = kVersion;
    memcpy(packet + 1, &uid, sizeof(uid));
    memcpy(packet + 1 + sizeof(uid), &length, sizeof(length));
    memcpy(packet + kHeaderSize, name, length);
    if (!transfer(socket.get(), packet, kHeaderSize + length, true, deadline)) return -1;
    return receive_response(socket.get(), deadline);
}

struct UtfChars {
    JNIEnv *env;
    jstring name;
    const char *chars;
    ~UtfChars() {
        if (chars) env->ReleaseStringUTFChars(name, chars);
    }
};

class AppIsolationZnModule final : public zygisk::ModuleBase {
public:
    void onLoad(zygisk::Api *api, JNIEnv *env) override {
        api_ = api;
        env_ = env;
    }

    void preServerSpecialize(zygisk::ServerSpecializeArgs *) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
    }

    void preAppSpecialize(zygisk::AppSpecializeArgs *args) override {
        api_->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
        if (api_->getFlags() & zygisk::PROCESS_GRANTED_ROOT) return;
        if (!args || args->uid < 0) return;
        uint32_t uid = args->uid;
        if (!app_uid(uid) && !isolated_uid(uid)) return;
        jstring name = args->nice_name;
        if (!name || env_->ExceptionCheck()) return;
        if (static_cast<size_t>(env_->GetStringLength(name)) > kMaxProcessNameBytes) return;
        jsize length = env_->GetStringUTFLength(name);
        if (length <= 0 || static_cast<size_t>(length) > kMaxProcessNameBytes) return;
        UtfChars utf{env_, name, env_->GetStringUTFChars(name, nullptr)};
        if (!utf.chars) {
            if (env_->ExceptionCheck()) env_->ExceptionClear();
            return;
        }
        UniqueFd target(request_namespace(api_, uid, utf.chars, static_cast<uint16_t>(length)));
        if (target.get() < 0) return;
        UniqueFd original(
            retry_interrupted([] { return open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC); }));
        if (original.get() < 0) return;
        UniqueFd cwd(retry_interrupted([] { return open(".", O_RDONLY | O_DIRECTORY | O_CLOEXEC); }));
        int result = retry_interrupted([&] { return setns(target.get(), CLONE_NEWNS); });
        target.reset();
        if (result != 0) return;
        // 外部ストレージを使わないプロセスでも、共有元に変更を書き込まない。
        if (retry_interrupted([] { return unshare(CLONE_NEWNS); }) != 0 &&
            retry_interrupted([&] { return setns(original.get(), CLONE_NEWNS); }) != 0) {
            __android_log_write(ANDROID_LOG_ERROR, "AppIsolationZn", "元の名前空間への復帰に失敗");
        }
        // 切り替えに成功した場合も、元の名前空間に戻した場合も作業ディレクトリを復元する。
        if (cwd.get() < 0 || retry_interrupted([&] { return fchdir(cwd.get()); }) != 0) {
            if (retry_interrupted([] { return chdir("/"); }) != 0)
                __android_log_write(ANDROID_LOG_ERROR, "AppIsolationZn", "作業ディレクトリの復元に失敗");
        }
    }

private:
    zygisk::Api *api_ = nullptr;
    JNIEnv *env_ = nullptr;
};

bool write_status_atomic(StrictState state) {
    UniqueFd dir(retry_interrupted(
        [] { return open(kStatusDir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC); }));
    struct stat meta {};
    if (dir.get() < 0 || retry_interrupted([&] { return fstat(dir.get(), &meta); }) != 0 ||
        meta.st_uid != 0 || (meta.st_mode & 0022))
        return false;
    const char *name = strrchr(kStatusPath, '/') + 1;
    if (retry_interrupted([&] { return fstatat(dir.get(), name, &meta, AT_SYMLINK_NOFOLLOW); }) ==
        0) {
        if (!S_ISREG(meta.st_mode) || meta.st_uid != 0 || (meta.st_mode & 0077)) return false;
    } else if (errno != ENOENT) {
        return false;
    }

    UniqueFd boot_file(retry_interrupted(
        [] { return open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC | O_NOFOLLOW); }));
    char boot[38]{};
    if (boot_file.get() < 0) return false;
    ssize_t count = retry_interrupted([&] { return read(boot_file.get(), boot, sizeof(boot)); });
    if (count != 37 || boot[36] != '\n') return false;
    boot[36] = '\0';
    const auto pid = getpid();
    char content[512];
    bool cached = state == StrictState::Cached;
    bool ready = cached || state == StrictState::Waiting;
    int size = snprintf(content, sizeof(content),
                        "api=1\npid=%d\nboot=%s\ncompanion_ready=1\nstrict_namespace=%d\n"
                        "strict_cached=%d\nversion=%s\ncommit=%s\n",
                        pid, boot, ready, cached, ZN_MODULE_VERSION, ZN_MODULE_COMMIT);
    if (size <= 0 || static_cast<size_t>(size) >= sizeof(content)) return false;

    char temp[80];
    snprintf(temp, sizeof(temp), ".zn-companion.status.tmp.%d.%08x", pid, arc4random());
    UniqueFd file(retry_interrupted([&] {
        return openat(dir.get(), temp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    }));
    if (file.get() < 0) return false;
    int used = 0;
    while (used < size) {
        ssize_t written =
            retry_interrupted([&] { return write(file.get(), content + used, size - used); });
        if (written <= 0) break;
        used += written;
    }
    if (file.reset() == 0 && used == size &&
        retry_interrupted([&] { return renameat(dir.get(), temp, dir.get(), name); }) == 0)
        return true;
    retry_interrupted([&] { return unlinkat(dir.get(), temp, 0); });
    return false;
}

void write_status_once(StrictState state) {
    g_strict_state = state;
    if (g_recorded_state != state && write_status_atomic(state)) g_recorded_state = state;
}

bool ensure_strict_ns(pid_t peer_pid, Deadline deadline) {
    if (!valid_helper() || Clock::now() >= deadline) return false;
    int pfd[2];
    if (retry_interrupted([&] { return pipe2(pfd, O_CLOEXEC); }) != 0) return false;
    UniqueFd reader(pfd[0]), writer(pfd[1]);
    if (writer.get() <= STDERR_FILENO) {
        int fd = retry_interrupted([&] { return fcntl(writer.get(), F_DUPFD_CLOEXEC, 3); });
        if (fd < 0) return false;
        writer.reset(fd);
    }
    const int reader_fd = reader.get(), writer_fd = writer.get();
    const pid_t parent = getpid();
    char pid_text[32], fd_text[32], command[] = "hold-ns";
    snprintf(pid_text, sizeof(pid_text), "%d", peer_pid);
    snprintf(fd_text, sizeof(fd_text), "%d", writer_fd);
    char *argv[] = {const_cast<char *>(kHelper), command, pid_text, fd_text, nullptr};
    char *envp[] = {nullptr};

    pid_t child = fork();
    if (child < 0) return false;
    if (child == 0) {
        // 他スレッドがロックを保持している可能性がある。execve まで C++ の処理を行わない。
        close(reader_fd);
        if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0UL, 0UL, 0UL) != 0 || getppid() != parent ||
            fcntl(writer_fd, F_SETFD, 0) != 0)
            _exit(1);
        execve(kHelper, argv, envp);
        _exit(127);
    }

    writer.reset();
    uint8_t ready = 1;
    UniqueFd candidate;
    if (wait_ready(reader.get(), POLLIN, deadline) &&
        retry_interrupted([&] { return read(reader.get(), &ready, 1); }) == 1 && ready == 0)
        candidate.reset(open_namespace(child));
    reader.reset();
    // execve 失敗などで既に自動回収された PID にはシグナルを送らない。
    if (candidate.get() < 0 &&
        retry_interrupted([&] { return waitpid(child, nullptr, WNOHANG); }) != 0)
        return false;
    if (retry_interrupted([&] { return kill(child, SIGKILL); }) != 0 && errno != ESRCH)
        return false;
    if (!reap_child(child)) return false;
    g_strict_ns_fd = candidate.release();
    return g_strict_ns_fd >= 0;
}

int handle_request(int client, Deadline deadline) {
    ucred cred{};
    socklen_t size = sizeof(cred);
    if (retry_interrupted(
            [&] { return getsockopt(client, SOL_SOCKET, SO_PEERCRED, &cred, &size); }) != 0 ||
        size != sizeof(cred) || cred.pid <= 0)
        return -1;
    uint8_t header[kHeaderSize];
    if (!transfer(client, header, sizeof(header), false, deadline) || header[0] != kVersion)
        return -1;
    uint32_t uid;
    uint16_t length;
    memcpy(&uid, header + 1, sizeof(uid));
    memcpy(&length, header + 1 + sizeof(uid), sizeof(length));
    char name[kMaxProcessNameBytes];
    if (!length || length > sizeof(name) || !transfer(client, name, length, false, deadline))
        return -1;

    std::lock_guard lock(g_mutex);
    if (Clock::now() >= deadline) return -1;
    if (is_onyx_active()) {
        // 待機から復帰したときは古いマウント一覧を再利用しない。
        if (g_strict_ns_fd >= 0) close(std::exchange(g_strict_ns_fd, -1));
        write_status_once(StrictState::Inactive);
        return -1;
    }
    // 初回は待機可能と通知する。作成失敗は対象外の要求で上書きしない。
    if (g_strict_state == StrictState::Inactive)
        g_strict_state = valid_helper() ? StrictState::Waiting : StrictState::Failed;
    write_status_once(g_strict_state);
    if (!g_policy_cache.selected(uid, {name, length})) return -1;
    if (g_strict_ns_fd < 0) {
        if (!ensure_strict_ns(cred.pid, deadline)) {
            write_status_once(StrictState::Failed);
            return -1;
        }
        if (is_onyx_active()) {
            close(std::exchange(g_strict_ns_fd, -1));
            write_status_once(StrictState::Inactive);
            return -1;
        }
        write_status_once(StrictState::Cached);
    }
    // 送信待ちの間はロックを保持せず、複製した記述子だけを呼出側に渡す。
    return retry_interrupted([] { return fcntl(g_strict_ns_fd, F_DUPFD_CLOEXEC, 0); });
}

void companion_handler(int client_fd) {
    auto deadline = Clock::now() + kTimeout;
    UniqueFd result;
    try {
        result.reset(handle_request(client_fd, deadline));
    } catch (...) {
        // 例外をローダーに渡さず、対象外として応答する。
    }
    if (!send_response(client_fd, result.get(), deadline))
        __android_log_write(ANDROID_LOG_WARN, "AppIsolationZn", "応答を送信できませんでした");
    // 接続自体はローダーが閉じる。
}

}  // 無名名前空間

REGISTER_ZYGISK_MODULE(AppIsolationZnModule)
REGISTER_ZYGISK_COMPANION(companion_handler)
