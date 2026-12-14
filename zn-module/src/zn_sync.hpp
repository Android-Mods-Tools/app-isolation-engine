#pragma once

#include "isolation_core.hpp"

namespace isolation {
using Paths = std::vector<std::string>;

struct HoldArgs {
    pid_t peer_pid;
    int ready_fd;
};

inline std::optional<HoldArgs> parse_hold_args(int argc, const char *const *argv) {
    HoldArgs args{};
    if (argc != 4 || std::string_view(argv[1]) != "hold-ns" || !decimal(argv[2], args.peer_pid) ||
        args.peer_pid <= 0 || !decimal(argv[3], args.ready_fd) || args.ready_fd <= STDERR_FILENO)
        return std::nullopt;
    return args;
}

inline bool valid_ready_pipe(int fd) {
    struct stat meta {};
    int flags = retry_interrupted([&] { return fcntl(fd, F_GETFL); });
    return flags >= 0 && (flags & O_ACCMODE) == O_WRONLY &&
           retry_interrupted([&] { return fstat(fd, &meta); }) == 0 && S_ISFIFO(meta.st_mode);
}

struct Status {
    std::string boot;
    size_t total = 0;
    size_t already = 0;
    size_t failed = 0;
    Paths added;

    void record_add(const std::string &path, int code, std::string_view output,
                    const std::unordered_set<std::string> &owned) {
        if (code == 0) {
            added.push_back(path);
        } else if (code > 0 && is_ksud_already_exists_error(output)) {
            if (owned.contains(path))
                added.push_back(path);
            else
                ++already;
        } else {
            ++failed;
        }
    }

    std::unordered_set<std::string> owned_on(std::string_view boot_id) const {
        if (boot != boot_id) return {};
        return {added.begin(), added.end()};
    }

    std::string encode() const {
        std::string text = "api=1\nboot=" + boot +
                           "\nversion=" ZN_MODULE_VERSION "\ncommit=" ZN_MODULE_COMMIT
                           "\ntotal_targets=" +
                           std::to_string(total) + "\nadded_count=" + std::to_string(added.size()) +
                           "\nalready_count=" + std::to_string(already) +
                           "\nfailed_count=" + std::to_string(failed) + "\n";
        for (const auto &path : added) text += "added=" + path + "\n";
        return text;
    }
};

// 不完全な記録や別形式の記録から一部だけを取り出して解除しない。
inline std::optional<Status> parse_status(std::string_view text) {
    auto field = [&](std::string_view key) -> std::string_view {
        auto end = text.find('\n');
        if (end == text.npos || !text.starts_with(key) || end < key.size()) return {};
        auto value = text.substr(key.size(), end - key.size());
        text.remove_prefix(end + 1);
        return value;
    };
    Status status;
    size_t count;
    if (field("api=") != "1") return std::nullopt;
    status.boot = field("boot=");
    if (status.boot.empty() || field("version=").empty() || field("commit=").empty() ||
        !decimal(field("total_targets="), status.total) || !decimal(field("added_count="), count) ||
        !decimal(field("already_count="), status.already) ||
        !decimal(field("failed_count="), status.failed) || count > status.total ||
        status.already > status.total - count ||
        status.failed != status.total - count - status.already)
        return std::nullopt;
    std::unordered_set<std::string_view> seen;
    while (!text.empty()) {
        auto path = field("added=");
        if (!valid_umount_path(path) || !seen.insert(path).second) return std::nullopt;
        status.added.emplace_back(path);
    }
    if (status.added.size() != count) return std::nullopt;
    return status;
}

}  // 名前空間 isolation
