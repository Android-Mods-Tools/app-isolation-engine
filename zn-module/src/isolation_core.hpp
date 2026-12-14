#pragma once

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cstdint>
#include <cstdio>
#include <numeric>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace isolation {

inline constexpr char kPolicyPath[] = "/data/adb/app-isolation-tools/policy.v1";
inline constexpr char kManagerData[] = "/data/user_de/0/dev.ryuya.appisolationtools";
inline constexpr char kStatusDir[] = "/data/adb/app-isolation-tools";
inline constexpr char kStatusPath[] = "/data/adb/app-isolation-tools/zn-companion.status";
inline constexpr char kHeader[] = "app-isolation-v1";
inline constexpr size_t kMaxBytes = 8192;
inline constexpr size_t kMaxRules = 32;
inline constexpr size_t kMaxProcessNameBytes = 401;

template <class Fn>
inline auto retry_interrupted(Fn call) {
    auto result = call();
    while (result == -1 && errno == EINTR) result = call();
    return result;
}

// SIG_IGN / SA_NOCLDWAIT では、子は waitpid を待たずに回収される。
inline bool reap_child(pid_t child) {
    pid_t result = retry_interrupted([&] { return waitpid(child, nullptr, 0); });
    return result == child || (result == -1 && errno == ECHILD);
}

inline int open_namespace(pid_t pid) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/ns/mnt", pid);
    return retry_interrupted([&] { return open(path, O_RDONLY | O_CLOEXEC); });
}

class UniqueFd {
public:
    explicit UniqueFd(int value = -1) : value_(value) {}
    UniqueFd(const UniqueFd &) = delete;
    UniqueFd &operator=(const UniqueFd &) = delete;
    ~UniqueFd() { reset(); }
    int get() const { return value_; }
    int release() { return std::exchange(value_, -1); }
    // Linux では割り込み時にも番号が再利用され得るので close は繰り返さない。
    int reset(int value = -1) {
        int old = std::exchange(value_, value);
        return old < 0 ? 0 : close(old);
    }

private:
    int value_;
};

inline bool is_onyx_active() {
    const char *path = "/data/adb/modules/onyxzygisk";
    UniqueFd dir(retry_interrupted(
        [&] { return open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW); }));
    if (dir.get() < 0) return errno != ENOENT;
    bool inactive = false;
    for (auto flag : {"disable", "remove"}) {
        struct stat meta {};
        if (retry_interrupted(
                [&] { return fstatat(dir.get(), flag, &meta, AT_SYMLINK_NOFOLLOW); }) == 0) {
            if (!S_ISREG(meta.st_mode)) return true;
            inactive = true;
        } else if (errno != ENOENT) {
            return true;
        }
    }
    return !inactive;
}

struct Rule {
    uint32_t uid;
    std::string package;
};

inline bool ascii_letter(char c) { return ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z'); }

inline bool package_valid(std::string_view name) {
    if (name.size() > 200 || name.find('.') == name.npos) return false;
    bool first = true;
    for (char c : name) {
        if (first) {
            if (!ascii_letter(c)) return false;
        } else if (!ascii_letter(c) && !(c >= '0' && c <= '9') && c != '_' && c != '.') {
            return false;
        }
        first = c == '.';
    }
    return !first;
}

inline bool suffix_valid(std::string_view suffix) {
    if (suffix.empty() || suffix.size() > 200 || suffix.front() == ':' || suffix.back() == ':' ||
        suffix.find("::") != suffix.npos || suffix.find("..") != suffix.npos)
        return false;
    return std::all_of(suffix.begin(), suffix.end(), [](char c) {
        return ascii_letter(c) || (c >= '0' && c <= '9') ||
               std::string_view("_.:-$").find(c) != std::string_view::npos;
    });
}

template <class Integer>
inline bool decimal(std::string_view text, Integer &value) {
    if (text.empty() || text.front() < '0' || text.front() > '9') return false;
    const char *end = text.data() + text.size();
    auto result = std::from_chars(text.data(), end, value, 10);
    return result.ec == std::errc{} && result.ptr == end;
}

inline bool app_uid(uint32_t uid) { return uid % 100000 >= 10000 && uid % 100000 <= 19999; }

inline bool isolated_uid(uint32_t uid) { return uid % 100000 >= 90000; }

inline std::optional<std::vector<Rule>> parse_policy(std::string_view text) {
    if (text.size() > kMaxBytes || !text.ends_with('\n')) return std::nullopt;
    for (unsigned char c : text)
        if (c != '\n' && (c < 0x20 || c >= 0x7f)) return std::nullopt;

    auto take_line = [&] {
        auto line = text.substr(0, text.find('\n'));
        text.remove_prefix(line.size() + 1);
        return line;
    };
    if (take_line() != kHeader) return std::nullopt;
    std::vector<Rule> rules;
    while (!text.empty()) {
        auto line = take_line();
        auto split = line.find(' ');
        uint32_t uid;
        if (rules.size() == kMaxRules || split == line.npos ||
            !decimal(line.substr(0, split), uid) || !app_uid(uid))
            return std::nullopt;
        auto name = line.substr(split + 1);
        if (!package_valid(name)) return std::nullopt;
        for (const auto &rule : rules)
            if (rule.uid == uid || rule.package == name) return std::nullopt;
        rules.push_back({uid, std::string(name)});
    }
    return rules;
}

inline bool matches_policy(const std::vector<Rule> &rules, uint32_t uid, std::string_view process) {
    auto split = process.find(':');
    auto name = process.substr(0, split);
    if (!package_valid(name) || (split != process.npos && !suffix_valid(process.substr(split + 1))))
        return false;
    for (const auto &rule : rules) {
        if (rule.package == name && rule.uid / 100000 == uid / 100000 &&
            (rule.uid == uid || isolated_uid(uid)))
            return true;
    }
    return false;
}

struct PolicyKey {
    dev_t dev;
    ino_t ino;
    uint64_t size;
    int64_t mtime_sec;
    int64_t mtime_nsec;
    bool operator==(const PolicyKey &) const = default;
};

class PolicyCache {
public:
    explicit PolicyCache(uid_t owner = 0) : owner_(owner) {}

    bool selected(uint32_t uid, std::string_view process) {
        // ファイルの O_NOFOLLOW だけでは直上のディレクトリの置換を検出できない。
        struct stat dir {};
        if (retry_interrupted([&] { return lstat(kStatusDir, &dir); }) != 0 ||
            !S_ISDIR(dir.st_mode) || dir.st_uid != owner_ || (dir.st_mode & 0022)) {
            key_.reset();
            rules_.clear();
            return false;
        }
        return selected_with_paths(kManagerData, kPolicyPath, uid, process);
    }

    bool selected_with_paths(const std::string &manager_data, const std::string &policy_path,
                             uint32_t uid, std::string_view process) {
        struct stat meta {};
        std::optional<PolicyKey> key;
        if (manager_data.find('\0') == std::string::npos &&
            policy_path.find('\0') == std::string::npos &&
            retry_interrupted([&] { return lstat(manager_data.c_str(), &meta); }) == 0 &&
            S_ISDIR(meta.st_mode) &&
            retry_interrupted([&] { return lstat(policy_path.c_str(), &meta); }) == 0)
            key = validated_key(meta);

        // ヒット時にも必ず所有者と権限を調べ、検証失敗時には古い規則を破棄する。
        if (!key || key != key_) {
            key_.reset();
            rules_.clear();
            if (!key) return false;
            auto rules = read_rules(policy_path, *key);
            if (!rules) return false;
            rules_ = std::move(*rules);
            key_ = key;
        }
        return matches_policy(rules_, uid, process);
    }

private:
    friend struct PolicyCacheTest;
    uid_t owner_;
    std::optional<PolicyKey> key_;
    std::vector<Rule> rules_;

    std::optional<PolicyKey> validated_key(const struct stat &meta) const {
        if (!S_ISREG(meta.st_mode) || meta.st_uid != owner_ || (meta.st_mode & 0077) != 0 ||
            meta.st_size < 0 || static_cast<uint64_t>(meta.st_size) > kMaxBytes)
            return std::nullopt;
#ifdef __APPLE__
        const auto time = meta.st_mtimespec;
#else
        const auto time = meta.st_mtim;
#endif
        return PolicyKey{meta.st_dev, meta.st_ino, static_cast<uint64_t>(meta.st_size), time.tv_sec,
                         time.tv_nsec};
    }

    std::optional<std::vector<Rule>> read_rules(const std::string &path,
                                                const PolicyKey &key) const {
        UniqueFd file(retry_interrupted(
            [&] { return open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK); }));
        auto unchanged = [&] {
            struct stat meta {};
            return retry_interrupted([&] { return fstat(file.get(), &meta); }) == 0 &&
                   validated_key(meta) == key;
        };
        if (file.get() < 0 || !unchanged()) return std::nullopt;
        std::array<char, kMaxBytes + 1> buffer;
        size_t used = 0;
        while (used < buffer.size()) {
            auto count = retry_interrupted(
                [&] { return read(file.get(), buffer.data() + used, buffer.size() - used); });
            if (count < 0) return std::nullopt;
            if (!count) break;
            used += count;
        }
        if (used != key.size || !unchanged()) return std::nullopt;
        return parse_policy({buffer.data(), used});
    }
};

struct MountEntry {
    int32_t mnt_id;
    int32_t parent_id;
    std::string root;
    std::string mount_point;
    std::string fs_type;
    std::string mount_source;
};

inline std::string unescape_mountinfo(std::string_view field) {
    std::string result;
    for (size_t i = 0; i < field.size(); ++i) {
        if (field[i] != '\\') {
            result.push_back(field[i]);
            continue;
        }
        if (field.size() - i < 4) return {};
        unsigned value = 0;
        for (int digit = 0; digit < 3; ++digit) {
            char c = field[++i];
            if (c < '0' || c > '7') return {};
            value = value * 8 + (c - '0');
        }
        if (value == 0 || value > 255) return {};
        result.push_back(static_cast<char>(value));
    }
    return result;
}

// 途中で壊れた一覧を部分採用しない。実際の名前空間には必ずルートがあり、空なら読取失敗。
inline std::vector<MountEntry> parse_mountinfo(std::string_view text) {
    std::vector<MountEntry> entries;
    if (text.find('\0') != text.npos) return {};
    while (!text.empty()) {
        auto line = text.substr(0, text.find('\n'));
        text.remove_prefix(line.size() + (line.size() < text.size()));
        auto next = [&] {
            auto token = line.substr(0, line.find(' '));
            line.remove_prefix(token.size() + (token.size() < line.size()));
            return token;
        };
        MountEntry entry{};
        if (!decimal(next(), entry.mnt_id) || !decimal(next(), entry.parent_id)) return {};
        auto device = next();
        auto sep = device.find(':');
        unsigned number;
        if (sep == device.npos || !decimal(device.substr(0, sep), number) ||
            !decimal(device.substr(sep + 1), number))
            return {};
        entry.root = unescape_mountinfo(next());
        entry.mount_point = unescape_mountinfo(next());
        if (entry.root.empty() || !entry.mount_point.starts_with('/') || next().empty()) return {};
        for (;;) {
            auto field = next();
            if (field.empty()) return {};
            if (field == "-") break;
        }
        entry.fs_type = next();
        entry.mount_source = unescape_mountinfo(next());
        if (entry.fs_type.empty() || entry.mount_source.empty() || line.empty()) return {};
        entries.push_back(std::move(entry));
    }
    return entries;
}

inline bool path_starts_with(std::string_view path, std::string_view prefix) {
    return path == prefix || (path.size() > prefix.size() && path.starts_with(prefix) &&
                              (prefix.ends_with('/') || path[prefix.size()] == '/'));
}

inline bool is_strict_unmount_target(std::string_view mount_point, std::string_view root,
                                     std::string_view fs_type) {
    if (mount_point == "/data") return false;
    if (fs_type == "overlay" || fs_type == "overlayfs") {
        for (auto base : {"/system", "/vendor", "/product", "/system_ext", "/odm"})
            if (path_starts_with(mount_point, base)) return true;
    }
    for (auto base : {"/adb/hybrid-mount", "/adb/ksu", "/adb/ap", "/adb/magisk"}) {
        if (path_starts_with(root, base) ||
            (mount_point.starts_with("/data/") && path_starts_with(mount_point.substr(5), base)))
            return true;
    }
    return false;
}

inline size_t path_component_count(std::string_view path) {
    size_t count = path.starts_with('/');
    while (!path.empty()) {
        auto part = path.substr(0, path.find('/'));
        if (!part.empty() && part != ".") ++count;
        path.remove_prefix(part.size() + (part.size() < path.size()));
    }
    return count;
}

inline std::vector<size_t> sort_unmount_indices(const std::vector<MountEntry> &entries) {
    std::unordered_map<int32_t, size_t> indices;
    std::vector<size_t> order(entries.size()), components(entries.size()), chain;
    std::vector<std::optional<size_t>> depths(entries.size());
    std::iota(order.begin(), order.end(), size_t{0});
    for (auto i : order) {
        indices[entries[i].mnt_id] = i;
        components[i] = path_component_count(entries[i].mount_point);
    }
    for (auto current : order) {
        size_t depth = 0;
        for (;;) {
            if (depths[current]) {
                depth = *depths[current];
                break;
            }
            // 親をたどる前に仮の深さを入れ、自己参照と循環を有限回で打ち切る。
            depths[current] = 0;
            chain.push_back(current);
            auto parent = indices.find(entries[current].parent_id);
            if (parent == indices.end()) break;
            current = parent->second;
        }
        while (!chain.empty()) {
            depths[chain.back()] = ++depth;
            chain.pop_back();
        }
    }
    auto key = [&](size_t i) { return std::tie(*depths[i], components[i], entries[i].mnt_id); };
    std::stable_sort(order.begin(), order.end(),
                     [&](size_t a, size_t b) { return key(a) > key(b); });
    return order;
}

using Targets = std::vector<std::pair<int32_t, std::string>>;

inline Targets collect_unmount_targets(const std::vector<MountEntry> &entries, bool strict,
                                       std::optional<std::string> &ksu_loop_source) {
    for (const auto &entry : entries) {
        if (entry.mount_point == "/data/adb/modules" &&
            entry.mount_source.starts_with("/dev/block/loop")) {
            ksu_loop_source = entry.mount_source;
            break;
        }
    }
    Targets targets;
    for (auto i : sort_unmount_indices(entries)) {
        const auto &entry = entries[i];
        const auto &source = entry.mount_source;
        if (strict && entry.mount_point == "/data") continue;
        if ((strict && is_strict_unmount_target(entry.mount_point, entry.root, entry.fs_type)) ||
            path_starts_with(entry.root, "/adb/modules") ||
            path_starts_with(entry.mount_point, "/data/adb/modules") || source == "magisk" ||
            source == "KSU" || source == "APatch" || source == "kpatch" ||
            (ksu_loop_source && source == *ksu_loop_source))
            targets.emplace_back(entry.mnt_id, entry.mount_point);
    }
    return targets;
}

// 状態ファイルと引数で同じ絶対パスを扱い、別表記による /data の指定も拒否する。
inline bool valid_umount_path(std::string_view path) {
    if (!path.starts_with('/') || path.ends_with('/') || path == "/data" ||
        path.find_first_of("\r\n\0", 0, 3) != path.npos)
        return false;
    while (!path.empty()) {
        path.remove_prefix(1);
        auto part = path.substr(0, path.find('/'));
        if (part.empty() || part == "." || part == "..") return false;
        path.remove_prefix(part.size());
    }
    return true;
}

inline std::vector<std::string> collect_strict_mount_paths(const std::vector<MountEntry> &entries) {
    std::optional<std::string> loop;
    std::unordered_set<std::string> seen;
    std::vector<std::string> paths;
    // 同じパスに複数のマウントが重なる場合は最も深いものの位置を残す。
    for (auto &[id, path] : collect_unmount_targets(entries, true, loop)) {
        if (valid_umount_path(path) && seen.insert(path).second)
            paths.push_back(std::move(path));
    }
    return paths;
}

inline bool parse_ksud_feature_enabled(std::string_view output) {
    while (!output.empty()) {
        auto line = output.substr(0, output.find('\n'));
        output.remove_prefix(line.size() + (line.size() < output.size()));
        if (line.ends_with('\r')) line.remove_suffix(1);
        if (line == "Value: 1" || line == "Status: enabled") return true;
    }
    return false;
}

inline bool is_ksud_already_exists_error(std::string_view stderr_output) {
    if (stderr_output.find("File exists") != stderr_output.npos) return true;
    constexpr std::string_view code = "os error 17";
    for (;;) {
        auto pos = stderr_output.find(code);
        if (pos == stderr_output.npos) return false;
        stderr_output.remove_prefix(pos + code.size());
        if (stderr_output.empty() || stderr_output.front() < '0' || stderr_output.front() > '9')
            return true;
    }
}

// scan の nullopt は読取失敗、空配列は対象なし。detach は成功時に 0、失敗時に errno を返す。
template <class ScanFn, class DetachFn>
bool clean_mounts(bool strict, ScanFn scan, DetachFn detach) {
    const int passes = strict ? 3 : 1;
    for (int pass = 0; pass < passes; ++pass) {
        std::optional<Targets> targets = scan();
        if (!targets) return false;
        if (targets->empty()) return true;
        for (const auto &target : *targets) {
            int error = detach(target.second);
            if (strict && (error == ENOENT || error == EINVAL)) continue;
            // Rust 版同様、他の失敗でも残りを試し、最終的な残存の有無で判定する。
        }
    }
    if (!strict) return true;
    std::optional<Targets> remaining = scan();
    return remaining && remaining->empty();
}

}  // 名前空間 isolation
