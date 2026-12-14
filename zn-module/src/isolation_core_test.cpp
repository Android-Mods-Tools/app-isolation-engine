#include "zn_sync.hpp"

#include <signal.h>

#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>

namespace isolation {
struct PolicyCacheTest {
    static void mark(PolicyCache &cache) { cache.rules_.at(0).package = "com.example.cached"; }
    static bool empty(const PolicyCache &cache) { return !cache.key_ && cache.rules_.empty(); }
};
}

namespace {
using namespace isolation;
using namespace std::string_literals;
const std::string header = "app-isolation-v1\n";

void test_policy() {
    assert(parse_policy(header).value().empty());
    for (auto text : {"", "app-isolation-v1", "other\n", "app-isolation-v1\r\n"})
        assert(!parse_policy(text));
    for (auto line : {"\n",
                      "10000 com.app",
                      "10000  com.app\n",
                      "10000 com.app \n",
                      "10000\tcom.app\n",
                      "10000 com.app\r\n",
                      "10000 com.日本\n",
                      " com.app\n",
                      "0 com.app\n",
                      "9999 com.app\n",
                      "20000 com.app\n",
                      "120000 com.app\n",
                      "90000 com.app\n",
                      "4294977296 com.app\n",
                      "4294967296 com.app\n",
                      "+10000 com.app\n",
                      "-10000 com.app\n",
                      "1e4 com.app\n",
                      "10000x com.app\n",
                      "10000 com.app\n010000 com.other\n",
                      "10000 com.app\n110000 com.app\n",
                      "10000 com.app\n\n",
                      "10000 com.app\n10001 invalid\n"})
        assert(!parse_policy(header + line));
    assert(!parse_policy(header + "10000 com.a\0pp\n"s));
    assert(!parse_policy(header + "10000 com.app\x7f\n"));
    for (auto name : {"", "app", ".app", "com.", "com..app", "_com.app", "com.0app", "com.a-b",
                      "com.$", "com.app:worker", "com.app/other", "com.app;id"})
        assert(!package_valid(name));
    const auto longest = "a." + std::string(198, 'b');
    assert(package_valid(longest) && !package_valid(longest + "c"));
    assert(package_valid("Com.A_b9.c"));
    auto rules = parse_policy(header + "010000 com.App_0\n119999 com.example.other\n").value();
    assert(rules.size() == 2 && rules[0].uid == 10000 && rules[1].uid == 119999);
    std::string text = header;
    for (int i = 0; i < 32; ++i)
        text += std::to_string(10000 + i) + " com.example.app" + std::to_string(i) + "\n";
    assert(parse_policy(text).value().size() == 32);
    assert(!parse_policy(text + "10999 com.extra\n"));
    // 先頭のゼロで有効な十進表記を保ったままバイト境界だけを検証する。
    text.insert(header.size(), kMaxBytes - text.size(), '0');
    assert(text.size() == 8192 && parse_policy(text).value().size() == 32);
    text.insert(header.size(), 1, '0');
    assert(text.size() == 8193 && !parse_policy(text));
}

void test_processes() {
    auto rules = parse_policy(header + "10991 com.example.app\n110000 com.second.app\n").value();
    const std::string name = "com.example.app";
    assert(matches_policy(rules, 10991, name));
    for (auto suffix :
         {"sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0", "worker-1",
          "Service$Worker", "WebView:org.chromium.service:1", "worker_0"}) {
        auto process = name + ":" + suffix;
        for (auto uid : {10991, 90000, 90001, 99001, 99999})
            assert(matches_policy(rules, uid, process));
        for (auto uid : {0, 10992, 89999, 100000, 110991, 190000, 199999})
            assert(!matches_policy(rules, uid, process));
    }
    for (auto suffix : {"", "a..b", "a/b", "a::b", ":b", "a:", "a b", "a\t", "日本", "a\\b"})
        assert(!matches_policy(rules, 99001, name + ":" + suffix));
    assert(!matches_policy(rules, 99001, name + ":a\0b"s));
    assert(!matches_policy(rules, 99001, name + ":" + std::string(201, 'a')));
    for (auto process :
         {"com.example.app2", "com.example", "com.Example.app", "com.example.app.more"})
        assert(!matches_policy(rules, 99001, process));
    assert(matches_policy(rules, 110000, "com.second.app"));
    assert(matches_policy(rules, 199999, "com.second.app:worker"));
    assert(!matches_policy(rules, 99999, "com.second.app:worker"));
    auto longest = "a." + std::string(198, 'b');
    auto process = longest + ":" + std::string(200, 'a');
    assert(process.size() == kMaxProcessNameBytes &&
           matches_policy({{10000, longest}}, 10000, process));
}

void test_cache() {
    namespace fs = std::filesystem;
    auto pattern = (fs::temp_directory_path() / "zn-test-XXXXXX").string();
    assert(mkdtemp(pattern.data()));
    const fs::path dir(pattern), manager = dir / "manager", policy = dir / "policy.v1";
    fs::create_directory(manager);
    auto replace = [&](std::string name) {
        auto tmp = dir / "tmp";
        std::ofstream output(tmp);
        output << header << "10991 " << name << '\n';
        output.close();
        assert(output && chmod(tmp.c_str(), 0600) == 0);
        fs::rename(tmp, policy);
    };
    PolicyCache cache(getuid());
    auto selected = [&](const char *process = "com.example.two") {
        return cache.selected_with_paths(manager, policy, 10991, process);
    };
    assert(!selected());
    replace("com.example.one");
    assert(selected("com.example.one"));
    PolicyCacheTest::mark(cache);
    assert(selected("com.example.cached") && !selected("com.example.one"));
    replace("com.example.two");
    assert(selected() && !selected("com.example.cached"));
    assert(
        !PolicyCache(getuid() ^ 1).selected_with_paths(manager, policy, 10991, "com.example.two"));
    for (auto mode : {0640, 0604, 0620, 0601}) {
        assert(chmod(policy.c_str(), mode) == 0);
        assert(!selected() && PolicyCacheTest::empty(cache));
        assert(chmod(policy.c_str(), 0600) == 0);
        assert(selected());
    }
    fs::remove(manager);
    assert(!selected() && PolicyCacheTest::empty(cache));
    fs::create_directory_symlink(dir, manager);
    assert(!selected());
    fs::remove(manager);
    fs::create_directory(manager);
    assert(selected());
    fs::rename(policy, dir / "backup");
    assert(!selected() && PolicyCacheTest::empty(cache));
    fs::create_symlink(dir / "backup", policy);
    assert(!selected());
    fs::rename(dir / "backup", policy);
    assert(selected());
    fs::resize_file(policy, kMaxBytes + 1);
    assert(!selected() && PolicyCacheTest::empty(cache));
    replace("com.example.two");
    assert(selected());
    replace("invalid");
    assert(!selected() && PolicyCacheTest::empty(cache));
    fs::remove(policy);
    assert(mkfifo(policy.c_str(), 0600) == 0);
    assert(!selected());
    fs::remove_all(dir);
}

void test_mountinfo() {
    const std::string text =
        "1 1 0:42 / / rw,relatime - ext4 /dev/root ro\n"
        "23801 1 7:8 /a\\040b /vendor/lib\\134x ro shared:4 master:2 propagate_from:1 - overlay overlay rw\n"
        "481 23801 0:2 / /system/app rw - tmpfs foo\\040bar rw,size=42\n";
    auto entries = parse_mountinfo(text);
    assert(entries.size() == 3 && entries[0].mount_point == "/");
    auto &entry = entries[1];
    assert(entry.mnt_id == 23801 && entry.parent_id == 1);
    assert(entry.root == "/a b" && entry.mount_point == "/vendor/lib\\x");
    assert(entry.fs_type == "overlay" && entry.mount_source == "overlay");
    assert(entries[2].mount_source == "foo bar");
    assert(unescape_mountinfo("a\\011b\\012c\\134040") == "a\tb\nc\\040");
    for (auto bad : {"bad\n", "2147483648 1 0:1 / / rw - ext4 a ro\n",
                     "2 1 0:1 / / rw shared:2 ext4 a ro\n", "2 1 0:1 / / rw - ext4\n",
                     "2 1 0:1 / /data\\000x rw - tmpfs a ro\n", "2 1 0:1 / / rw - ext4 a\n"})
        assert(parse_mountinfo(text + bad).empty());
}

void test_targets() {
    assert(path_starts_with("/vendor/lib", "/vendor/"));
    assert(!path_starts_with("/vendorx", "/vendor"));
    for (auto base : {"/system", "/vendor", "/product", "/system_ext", "/odm"}) {
        assert(is_strict_unmount_target(base, "/", "overlay"));
        assert(is_strict_unmount_target(std::string(base) + "/lib64", "/", "overlayfs"));
        assert(!is_strict_unmount_target(base, "/", "erofs"));
    }
    for (auto name : {"hybrid-mount", "ksu", "ap", "magisk"}) {
        auto root = "/adb/"s + name;
        assert(is_strict_unmount_target("/vendor/lib64", root + "/dir", "ext4"));
        assert(is_strict_unmount_target("/data" + root, "/", "tmpfs"));
        assert(!is_strict_unmount_target("/data", root, "overlay"));
        assert(!is_strict_unmount_target("/vendor", root + "x", "ext4"));
    }
    for (auto path : {"/system_other", "/systematic", "/data/adb/app-isolation-tools", "/data"})
        assert(!is_strict_unmount_target(path, "/", "overlay"));

    std::optional<std::string> loop;
    auto entries = parse_mountinfo(
        "1 0 0:1 / /system/lib64 rw - overlay overlay rw\n"
        "2 0 0:2 / /vendor/lib64 rw - overlay overlay rw\n"
        "3 0 0:3 / /system_other rw - overlay overlay rw\n"
        "4 0 0:4 /adb/modules /data rw - ext4 magisk rw\n"
        "5 0 0:5 / /data/adb/modules rw - ext4 /dev/block/loop9 rw\n"
        "6 0 0:6 / /data/adb/modules_extra rw - ext4 none rw\n"
        "7 0 0:7 /adb/modules2 /other rw - tmpfs none rw\n");
    auto targets = collect_unmount_targets(entries, true, loop);
    assert(
        (targets == Targets{{5, "/data/adb/modules"}, {2, "/vendor/lib64"}, {1, "/system/lib64"}}));
    assert(loop == "/dev/block/loop9");
    entries = {{8, 0, "/", "/other", "ext4", "/dev/block/loop9"},
               {9, 0, "/", "/data", "ext4", "/dev/block/loop9"},
               {10, 0, "/", "/other2", "ext4", "/dev/block/loop90"}};
    assert((collect_unmount_targets(entries, true, loop) == Targets{{8, "/other"}}));
    for (auto source : {"magisk", "KSU", "APatch", "kpatch"})
        assert(collect_unmount_targets({{1, 0, "/", "/x", "tmpfs", source}}, false, loop).size() ==
               1);
    entries = {{1, 0, "/adb/modules/a", "/x", "tmpfs", "none"},
               {2, 0, "/", "/data/adb/modules/a", "tmpfs", "none"},
               {3, 0, "/", "/system", "overlay", "overlay"}};
    assert(collect_unmount_targets(entries, false, loop).size() == 2);
}

void test_order() {
    auto entry = [](int id, int parent, const char *path) -> MountEntry {
        return {id, parent, "/", path, "tmpfs", "none"};
    };
    using Order = std::vector<size_t>;
    auto order = sort_unmount_indices(
        {entry(39673, 1, "/vendor/lib64"), entry(23801, 39673, "/vendor/lib64/soundfx"),
         entry(481, 23801, "/vendor/lib64/soundfx"), entry(1, 1, "/")});
    assert((order == Order{2, 1, 0, 3}));
    order = sort_unmount_indices({entry(1, 0, "/a/b"), entry(2, 0, "/a/b"), entry(99, 0, "/x")});
    assert((order == Order{1, 0, 2}));
    order = sort_unmount_indices({entry(10, 20, "/a"), entry(20, 10, "/b"), entry(30, 30, "/c")});
    assert((order == Order{0, 2, 1}));
    assert(sort_unmount_indices({}).empty());
}

void test_strict_mount_paths() {
    // S26U の親子関係。マウント ID は子の方が小さく、同一パスにも重なる。
    auto entries = parse_mountinfo(
        "1 1 0:1 / / rw - ext4 root ro\n"
        "39673 1 0:2 / /vendor/lib64 rw - overlay overlay rw\n"
        "23801 39673 0:3 / /vendor/lib64/soundfx rw - overlayfs overlay rw\n"
        "481 23801 0:4 /adb/hybrid-mount /vendor/lib64/soundfx rw - tmpfs none rw\n"
        "60 39673 0:5 / /system rw - overlay overlay rw\n"
        "12 1 0:6 / /system/lib64 rw - overlay overlay rw\n"
        "13 1 0:7 /adb/modules /data rw - tmpfs KSU rw\n"
        "14 1 0:8 / /vendor/lib64/bad\\012added=/x rw - overlay overlay rw\n");
    assert((collect_strict_mount_paths(entries) ==
            std::vector<std::string>{"/vendor/lib64/soundfx", "/system", "/vendor/lib64",
                                     "/system/lib64"}));
    assert(collect_strict_mount_paths({}).empty());
    for (auto path : {""s, "relative"s, "/data"s, "/data/"s, "//data"s, "/./data"s, "/x/../data"s,
                      "/vendor/a\rb"s, "/vendor/a\nb"s, "/data\0x"s})
        assert(collect_strict_mount_paths({{1, 0, "/", path, "tmpfs", "KSU"}}).empty());
    assert(valid_umount_path("/data/adb/modules/a b"));
}

void test_ksud_output() {
    assert(parse_ksud_feature_enabled("kernel_umount\nValue: 1\n"));
    assert(parse_ksud_feature_enabled("Status: enabled"));
    assert(parse_ksud_feature_enabled("Status: enabled\r\nother\r\n"));
    for (auto output : {"", "Value: 0\nStatus: disabled\n", "Value: 10", "Value: 1 extra",
                        "Old Value: 1\n", "Status: enabled=false", "Status: Enabled"})
        assert(!parse_ksud_feature_enabled(output));
    assert(is_ksud_already_exists_error("Error: File exists\n"));
    assert(is_ksud_already_exists_error("Failed (os error 17)"));
    for (auto output : {"", "os error 1", "os error 170", "Permission denied", "file exists"})
        assert(!is_ksud_already_exists_error(output));
}

void test_hold_args() {
    const char *argv[] = {"zn-umount-sync", "hold-ns", "1234", "3", "extra", nullptr};
    auto args = parse_hold_args(4, argv);
    assert(args && args->peer_pid == 1234 && args->ready_fd == 3);
    for (int argc : {0, 1, 2, 3, 5}) assert(!parse_hold_args(argc, argv));
    argv[1] = "apply";
    assert(!parse_hold_args(4, argv));
    argv[1] = "hold-ns";
    for (auto value : {"", "-1", "+1", "0", " 42", "42 ", "42x", "0x41", "2147483648",
                       "99999999999999999999999"}) {
        argv[2] = value;
        assert(!parse_hold_args(4, argv));
        argv[2] = "1234";
        argv[3] = value;
        assert(!parse_hold_args(4, argv));
        argv[3] = "3";
    }
    for (auto fd : {"1", "2"}) {
        argv[3] = fd;
        assert(!parse_hold_args(4, argv));
    }
    int fds[2];
    assert(pipe(fds) == 0);
    UniqueFd reader(fds[0]), writer(fds[1]), other(open("/dev/null", O_WRONLY));
    assert(valid_ready_pipe(writer.get()));
    assert(!valid_ready_pipe(reader.get()) && !valid_ready_pipe(-1));
    assert(other.get() >= 0 && !valid_ready_pipe(other.get()));
}

void test_reap_child() {
    struct sigaction saved {};
    struct sigaction action {};
    assert(sigaction(SIGCHLD, nullptr, &saved) == 0);
    assert(sigemptyset(&action.sa_mask) == 0);
    for (int mode = 0; mode < 3; ++mode) {
        action.sa_handler = mode == 1 ? SIG_IGN : SIG_DFL;
        action.sa_flags = mode == 2 ? SA_NOCLDWAIT : 0;
        assert(sigaction(SIGCHLD, &action, nullptr) == 0);
        pid_t child = fork();
        if (child == 0) _exit(0);
        assert(child > 0 && reap_child(child));
        // 自動回収の実装差によらず ECHILD を通す。
        assert(reap_child(child) && errno == ECHILD);
    }
    assert(sigaction(SIGCHLD, &saved, nullptr) == 0);
}

void test_apply_ownership() {
    Status first{"boot-a", 3, 1, 0, {"/system/a", "/vendor/b"}};
    auto previous = parse_status(first.encode());
    assert(previous && previous->added == first.added);
    for (auto boot : {"boot-a"s, "boot-b"s}) {
        auto owned = previous->owned_on(boot);
        Status current{boot, 6, 0, 0, {}};
        current.record_add("/system/a", 1, "File exists", owned);
        current.record_add("/vendor/b", 1, "os error 17", owned);
        current.record_add("/system/ab", 1, "File exists", owned);
        current.record_add("/new", 0, "", owned);
        current.record_add("/failed", 1, "Permission denied", owned);
        current.record_add("/timeout", -1, "File exists", owned);
        auto saved = parse_status(current.encode());
        assert(saved && saved->failed == 2);
        if (boot == first.boot) {
            assert(saved->already == 1);
            assert((saved->added == Paths{"/system/a", "/vendor/b", "/new"}));
        } else {
            assert(saved->already == 3 && saved->added == Paths{"/new"});
        }
    }
    assert(Status{}.owned_on("boot-a").empty());
    auto text = first.encode();
    assert(!parse_status(text.substr(0, text.size() - 1)));
    assert(!parse_status(text + "added=/extra\n"));
    first.added[1] = first.added[0];
    assert(!parse_status(first.encode()));
    first.added[1] = "/data";
    assert(!parse_status(first.encode()));
}

void test_cleanup() {
    Targets target{{481, "/vendor/lib64/soundfx"}};
    int scans = 0, attempts = 0;
    const int errors[] = {ENOENT, EINVAL, 0};
    assert(clean_mounts(
        true, [&] { return ++scans <= 3 ? target : Targets{}; },
        [&](const auto &path) {
            assert(path == target.front().second);
            return errors[attempts++];
        }));
    assert(scans == 4 && attempts == 3);
    scans = attempts = 0;
    assert(!clean_mounts(
        true,
        [&] {
            ++scans;
            return target;
        },
        [&](auto &) {
            ++attempts;
            return 0;
        }));
    assert(scans == 4 && attempts == 3);
    attempts = 0;
    assert(clean_mounts(
        false, [&] { return target; },
        [&](auto &) {
            ++attempts;
            return EPERM;
        }));
    assert(attempts == 1);
    scans = 0;
    assert(clean_mounts(
        true,
        [&] {
            ++scans;
            return Targets{};
        },
        [](auto &) { return EPERM; }));
    assert(scans == 1);
    scans = 0;
    assert(!clean_mounts(
        true,
        [&]() -> std::optional<Targets> {
            if (++scans == 4) return std::nullopt;
            return target;
        },
        [](auto &) { return ENOENT; }));
    assert(!clean_mounts(true, [] { return std::optional<Targets>{}; }, [](auto &) { return 0; }));
}
}

int main() {
    test_policy();
    test_processes();
    test_cache();
    test_mountinfo();
    test_targets();
    test_order();
    test_strict_mount_paths();
    test_ksud_output();
    test_hold_args();
    test_reap_child();
    test_apply_ownership();
    test_cleanup();
    puts("全 12 項目のテストに合格しました。");
}
