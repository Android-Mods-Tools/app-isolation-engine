//! Explicit per-application isolation. No scanning loop or app instrumentation.
//!
//! The manager writes this root-owned file atomically. Missing/invalid rules
//! never broaden the selection. Package and Android user boundaries are exact.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use crate::constants::{ProcessFlags, ZKSU_VERSION};
use crate::utils::UnixStreamExt;
use anyhow::{Result, bail};
use log::{debug, error, info, warn};

pub const POLICY_PATH: &str = "/data/adb/app-isolation-tools/policy.v1";
pub const MANAGER_DATA: &str = "/data/user_de/0/dev.ryuya.appisolationtools";
const HEADER: &str = "app-isolation-v1";
const MAX_BYTES: u64 = 8192;
const MAX_RULES: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub struct Rule {
    pub uid: u32,
    pub package: String,
}

fn package_valid(name: &str) -> bool {
    name.len() <= 200
        && name.contains('.')
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.as_bytes()[0].is_ascii_alphabetic()
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

pub fn parse(text: &str) -> Option<Vec<Rule>> {
    if text.len() as u64 > MAX_BYTES || !text.is_ascii() || !text.ends_with('\n') {
        return None;
    }
    let mut lines = text.lines();
    if lines.next()? != HEADER { return None; }
    let mut rules: Vec<Rule> = Vec::new();
    for line in lines {
        let (uid, package) = line.split_once(' ')?;
        let uid: u32 = uid.parse().ok()?;
        if !(10000..=19999).contains(&(uid % 100000))
            || !package_valid(package)
            || rules.iter().any(|r| r.package == package || r.uid == uid)
            || rules.len() == MAX_RULES
        { return None; }
        rules.push(Rule { uid, package: package.to_owned() });
    }
    Some(rules)
}

fn suffix_valid(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with(':')
        && !s.ends_with(':')
        && !s.contains("::")
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-' | b'$'))
}

pub fn matches(rules: &[Rule], uid: u32, process: &str) -> bool {
    let (package, suffix) = process
        .split_once(':')
        .map_or((process, None), |(p, s)| (p, Some(s)));
    if !package_valid(package) || suffix.is_some_and(|s| !suffix_valid(s)) {
        return false;
    }
    let isolated = (90000..=99999).contains(&(uid % 100000));
    rules.iter().any(|rule| {
        rule.package == package
            && rule.uid / 100000 == uid / 100000
            && (rule.uid == uid || isolated)
    })
}

// The manager replaces policy.v1 by rename. Validate permissions even on a hit.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PolicyKey {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
}

struct PolicyCache {
    owner: u32,
    key: Option<PolicyKey>,
    rules: Vec<Rule>,
}

impl PolicyCache {
    const fn new(owner: u32) -> Self {
        Self {
            owner,
            key: None,
            rules: Vec::new(),
        }
    }

    fn validated_key(&self, meta: &fs::Metadata) -> Option<PolicyKey> {
        if !meta.is_file()
            || meta.uid() != self.owner
            || meta.mode() & 0o077 != 0
            || meta.len() > MAX_BYTES
        {
            return None;
        }
        Some(PolicyKey {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        })
    }

    fn read_rules(&self, path: &Path, key: PolicyKey) -> Option<Vec<Rule>> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .ok()?;
        if self.validated_key(&file.metadata().ok()?)? != key {
            return None;
        }
        let mut text = String::with_capacity(key.len as usize);
        (&file).take(MAX_BYTES + 1).read_to_string(&mut text).ok()?;
        if text.len() as u64 != key.len || self.validated_key(&file.metadata().ok()?)? != key {
            return None;
        }
        parse(&text)
    }

    fn selected_with_paths(
        &mut self,
        manager_data: &Path,
        policy_path: &Path,
        uid: u32,
        process: &str,
    ) -> bool {
        // lstat rejects a symlink in place of either the manager directory or the policy.
        let key = fs::symlink_metadata(manager_data)
            .ok()
            .filter(|m| m.is_dir())
            .and_then(|_| fs::symlink_metadata(policy_path).ok())
            .and_then(|m| self.validated_key(&m));
        if self.key != key {
            self.key = None;
            self.rules.clear();
            let Some(key) = key else { return false };
            let Some(rules) = self.read_rules(policy_path, key) else {
                return false;
            };
            self.rules = rules;
            self.key = Some(key);
        }
        self.key.is_some() && matches(&self.rules, uid, process)
    }
}

static POLICY: Mutex<PolicyCache> = Mutex::new(PolicyCache::new(0));

pub fn selected(uid: u32, process: &str) -> bool {
    POLICY.lock().is_ok_and(|mut cache| {
        cache.selected_with_paths(
            Path::new(MANAGER_DATA),
            Path::new(POLICY_PATH),
            uid,
            process,
        )
    })
}

pub fn handle_get_policy(stream: &mut UnixStream, strict_ready: bool) -> Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let uid = stream.read_u32()?;
    let length = stream.read_usize()?;
    let mut bytes = [0u8; 401];
    if length > bytes.len() {
        bail!("Process name too long");
    }
    stream.read_exact(&mut bytes[..length])?;
    let process = std::str::from_utf8(&bytes[..length])?;
    let flags = if strict_ready && selected(uid, process) {
        info!("strict isolation selected uid={uid} process={process}");
        ProcessFlags::PROCESS_STRICT_ISOLATION.bits()
    } else {
        0
    };
    stream.write_u32(flags)
}

pub fn write_status(workdir: &str, ready: bool) {
    let dir = Path::new(workdir);
    let pid = std::process::id();
    let tmp = dir.join(format!(".isolation.status.tmp.{pid}"));
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
    let result = (|| -> std::io::Result<()> {
        // Never reuse an inode left by a previous daemon with the same PID.
        let _ = fs::remove_file(&tmp);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        writeln!(
            file,
            "api=1\npid={pid}\nboot={}\nstrict_namespace={}\nversion={ZKSU_VERSION}",
            boot.trim(),
            u8::from(ready)
        )?;
        fs::rename(&tmp, dir.join("isolation.status"))
    })();
    if let Err(error) = result {
        let _ = fs::remove_file(tmp);
        warn!("Could not record isolation status: {error}");
    }
}

pub fn is_module_mount(mount_point: &str, root: &str) -> bool {
    Path::new(root).starts_with("/adb/modules")
        || Path::new(mount_point).starts_with("/data/adb/modules")
}

pub fn is_strict_unmount_target(mount_point: &str, root: &str, fs_type: &str) -> bool {
    let path = Path::new(mount_point);
    if path == Path::new("/data") {
        return false;
    }
    let under_data = path.strip_prefix("/data").ok();
    let under_root = Path::new(root).strip_prefix("/").ok();
    (matches!(fs_type, "overlay" | "overlayfs")
        && ["/system", "/vendor", "/product", "/system_ext", "/odm"]
            .iter()
            .any(|base| path.starts_with(base)))
        || ["adb/hybrid-mount", "adb/ksu", "adb/ap", "adb/magisk"]
            .iter()
            .any(|base| {
                under_root.is_some_and(|p| p.starts_with(base))
                    || under_data.is_some_and(|p| p.starts_with(base))
            })
}

// Mount IDs are recycled. Only parent links describe the order of stacked mounts.
pub fn sort_unmount_indices(entries: &[(i32, i32, &str)]) -> Vec<usize> {
    let indices: HashMap<_, _> = entries.iter().enumerate().map(|(i, e)| (e.0, i)).collect();
    let mut depths = vec![None::<usize>; entries.len()];
    let mut chain = Vec::new();
    for start in 0..entries.len() {
        let mut current = start;
        let mut depth = loop {
            if let Some(known) = depths[current] {
                break known;
            }
            // Mark before following the parent: even a cycle visits at most N entries.
            depths[current] = Some(0);
            chain.push(current);
            let Some(&parent) = indices.get(&entries[current].1) else {
                break 0;
            };
            current = parent;
        };
        while let Some(index) = chain.pop() {
            depth += 1;
            depths[index] = Some(depth);
        }
    }
    let mut order: Vec<_> = (0..entries.len()).collect();
    order.sort_by_cached_key(|&i| {
        let (id, _, path) = entries[i];
        Reverse((depths[i], Path::new(path).components().count(), id))
    });
    order
}

pub fn clean_mounts(
    strict: bool,
    mut scan: impl FnMut() -> Result<Vec<(i32, PathBuf)>>,
    mut detach: impl FnMut(&Path) -> std::io::Result<()>,
) -> Result<()> {
    let passes = if strict { 3 } else { 1 };
    for _ in 0..passes {
        let targets = scan()?;
        if targets.is_empty() {
            return Ok(());
        }
        for (id, path) in targets {
            debug!("Unmounting {} (mnt_id: {id})", path.display());
            if let Err(e) = detach(&path) {
                // A detached parent can make this snapshot stale. Verify with a fresh scan.
                if strict && matches!(e.raw_os_error(), Some(libc::ENOENT | libc::EINVAL)) {
                    continue;
                }
                error!("Failed to unmount {}: {e}", path.display());
            }
        }
    }
    if strict {
        if let Some((id, path)) = scan()?.first() {
            bail!(
                "Strict namespace still contains {} (mnt_id: {id})",
                path.display()
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "zygiskd-isolation-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn replace_policy(path: &Path, package: &str) {
        let tmp = path.with_extension("tmp");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .unwrap();
        writeln!(f, "{HEADER}\n10991 {package}").unwrap();
        fs::rename(tmp, path).unwrap();
    }

    #[test]
    fn selects_only_exact_package_and_android_user() {
        let rules = parse("app-isolation-v1\n10991 com.ymaghsoft.dktools.deb\n").unwrap();
        for (uid, process) in [(10991, "com.ymaghsoft.dktools.deb"), (10991, "com.ymaghsoft.dktools.deb:worker"), (99001, "com.ymaghsoft.dktools.deb:marinsec_probe"), (90001, "com.ymaghsoft.dktools.deb:marinsec_probe")] {
            assert!(matches(&rules, uid, process));
        }
        for (uid, process) in [(10992, "com.ymaghsoft.dktools.deb"), (199001, "com.ymaghsoft.dktools.deb:marinsec_probe"), (99001, "com.ymaghsoft.dktools"), (10991, "com.ymaghsoft.dktools.deb.extra"), (0, "com.ymaghsoft.dktools.deb"), (99001, "com.ymaghsoft.dktools.deb:"), (99001, "com.ymaghsoft.dktools.deb:../bad")] {
            assert!(!matches(&rules, uid, process), "{uid} {process}");
        }
    }

    #[test]
    fn rejects_system_uids_for_secondary_users() {
        for user in [10, 150] {
            let system_uid = user * 100000 + 1000;
            let app_uid = user * 100000 + 10991;
            assert!(parse(&format!("{HEADER}\n{system_uid} com.example.app\n")).is_none());
            let rules = parse(&format!("{HEADER}\n{app_uid} com.example.app\n")).unwrap();
            assert!(matches(&rules, app_uid, "com.example.app"));
            assert!(!matches(&rules, system_uid, "com.example.app"));
        }
    }

    #[test]
    fn rejects_partial_duplicate_or_malformed_policy() {
        for text in ["", "app-isolation-v1", "other\n", "app-isolation-v1\n0 android\n", "app-isolation-v1\n10991 com.test.one\n10991 com.test.two\n", "app-isolation-v1\n10991 com.test.one\n10992 com.test.one\n", "app-isolation-v1\n10991 com.test.one;id\n", "app-isolation-v1\n10991 com.test.one", "app-isolation-v1\n10991 com.日本\n"] {
            assert!(parse(text).is_none(), "{text:?}");
        }
        assert!(parse("app-isolation-v1\n").unwrap().is_empty());
    }

    #[test]
    fn validates_android_service_names_and_user_boundaries() {
        let rules = parse("app-isolation-v1\n10991 com.example.app\n").unwrap();
        for suffix in [
            "sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0",
            "worker-1",
            "Service$Worker",
            &"a".repeat(200),
        ] {
            let process = format!("com.example.app:{suffix}");
            assert!(matches(&rules, 99001, &process));
            assert!(matches(&rules, 10991, &process));
            assert!(!matches(&rules, 199001, &process));
            assert!(!matches(&rules, 10992, &process));
        }
        for suffix in [
            "",
            "a..b",
            "a/b",
            "a::b",
            ":b",
            "a:",
            "a b",
            "a\t",
            "a\0",
            "日本",
            &"a".repeat(201),
        ] {
            assert!(
                !matches(&rules, 99001, &format!("com.example.app:{suffix}")),
                "{suffix:?}"
            );
        }
        assert!(!matches(&rules, 99001, "com.example.app2:worker-1"));
    }

    #[test]
    fn policy_limits_are_inclusive() {
        let mut text = format!("{HEADER}\n");
        for i in 0..MAX_RULES {
            text.push_str(&format!("{} com.example.app{i}\n", 10000 + i));
        }
        assert_eq!(parse(&text).unwrap().len(), MAX_RULES);
        text.push_str("10999 com.example.extra\n");
        assert!(parse(&text).is_none());
        assert!(parse(&"x".repeat(MAX_BYTES as usize + 1)).is_none());
    }

    #[test]
    fn cache_reuses_rules_until_atomic_replacement() {
        let dir = TempDir::new();
        let policy = dir.0.join("policy.v1");
        replace_policy(&policy, "com.example.one");
        let mut cache = PolicyCache::new(fs::metadata(&policy).unwrap().uid());
        let selected =
            |cache: &mut PolicyCache, name| cache.selected_with_paths(&dir.0, &policy, 10991, name);
        assert!(selected(&mut cache, "com.example.one"));
        // Only a cache hit can see this in-memory change.
        cache.rules[0].package = "com.example.cached".into();
        assert!(selected(&mut cache, "com.example.cached"));
        assert!(!selected(&mut cache, "com.example.one"));
        replace_policy(&policy, "com.example.two");
        assert!(selected(&mut cache, "com.example.two"));
        assert!(!selected(&mut cache, "com.example.cached"));
        replace_policy(&policy, "invalid");
        assert!(!selected(&mut cache, "com.example.two"));
        assert!(cache.key.is_none());
    }

    #[test]
    fn rechecks_manager_owner_mode_and_size_on_every_lookup() {
        let dir = TempDir::new();
        let manager = dir.0.join("manager");
        let policy = dir.0.join("policy.v1");
        fs::create_dir(&manager).unwrap();
        replace_policy(&policy, "com.example.app");
        let owner = fs::metadata(&policy).unwrap().uid();
        let selected = |c: &mut PolicyCache| {
            c.selected_with_paths(&manager, &policy, 10991, "com.example.app")
        };
        assert!(!selected(&mut PolicyCache::new(owner ^ 1)));
        let mut cache = PolicyCache::new(owner);
        assert!(selected(&mut cache));
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!selected(&mut cache));
        assert!(cache.rules.is_empty());
        fs::set_permissions(&policy, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(selected(&mut cache));
        fs::remove_dir(&manager).unwrap();
        assert!(!selected(&mut cache));
        assert!(cache.rules.is_empty());
        symlink(&dir.0, &manager).unwrap();
        assert!(!selected(&mut cache));
        fs::remove_file(&manager).unwrap();
        fs::create_dir(&manager).unwrap();
        assert!(selected(&mut cache));
        let backup = dir.0.join("backup");
        fs::rename(&policy, &backup).unwrap();
        assert!(!selected(&mut cache));
        assert!(cache.rules.is_empty());
        symlink(&backup, &policy).unwrap();
        assert!(!selected(&mut cache));
        fs::rename(&backup, &policy).unwrap();
        assert!(selected(&mut cache));
        fs::OpenOptions::new()
            .write(true)
            .open(&policy)
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
        assert!(!selected(&mut cache));
        assert!(cache.key.is_none());
    }

    #[test]
    fn sorts_nested_stacks_before_reused_parent_ids() {
        let entries = [
            (39673, 1, "/vendor/lib64"),
            (23801, 39673, "/vendor/lib64/soundfx"),
            (481, 23801, "/vendor/lib64/soundfx"),
            (1, 1, "/"),
        ];
        assert_eq!(sort_unmount_indices(&entries), [2, 1, 0, 3]);
        let tied = [(1, 0, "/a/b"), (2, 0, "/a/b"), (99, 0, "/x")];
        assert_eq!(sort_unmount_indices(&tied), [1, 0, 2]);
    }

    #[test]
    fn bounds_parent_cycles_and_visits_each_entry_once() {
        let cycle = [(10, 20, "/a"), (20, 10, "/b"), (30, 30, "/c")];
        let mut order = sort_unmount_indices(&cycle);
        order.sort_unstable();
        assert_eq!(order, [0, 1, 2]);
        assert!(sort_unmount_indices(&[]).is_empty());
    }

    #[test]
    fn module_mounts_require_path_component_boundaries() {
        use crate::constants::{PATH_APATCH_UPDATE_FLAG, PATH_MODULES_UPDATE_DIR};

        assert!(is_module_mount("/", "/adb/modules"));
        assert!(is_module_mount("/", "/adb/modules/example"));
        assert!(!is_module_mount("/", "/adb/modules_update"));
        assert!(is_module_mount("/data/adb/modules", "/"));
        assert!(is_module_mount("/data/adb/modules/example", "/"));
        assert!(!is_module_mount(PATH_MODULES_UPDATE_DIR, "/"));
        assert!(!is_module_mount(PATH_APATCH_UPDATE_FLAG, "/"));
    }

    #[test]
    fn checks_only_strict_mount_roots_and_overlay_filesystems() {
        for base in ["/system", "/system_ext", "/vendor", "/product", "/odm"] {
            assert!(is_strict_unmount_target(base, "/", "overlay"));
            assert!(is_strict_unmount_target(
                &format!("{base}/lib64"),
                "/",
                "overlayfs"
            ));
        }
        for name in ["hybrid-mount", "ksu", "ap", "magisk"] {
            let root = format!("/adb/{name}");
            assert!(is_strict_unmount_target("/vendor/lib64", &root, "ext4"));
            assert!(is_strict_unmount_target(
                "/vendor/lib64",
                &format!("{root}/dir"),
                "tmpfs"
            ));
            assert!(is_strict_unmount_target(
                &format!("/data{root}/dir"),
                "/",
                "tmpfs"
            ));
            assert!(!is_strict_unmount_target("/data", &root, "overlay"));
            assert!(!is_strict_unmount_target(
                "/vendor",
                &format!("{root}x"),
                "ext4"
            ));
        }
        for (path, fs) in [
            ("/systematic", "overlay"),
            ("/data", "overlay"),
            ("/data/adb/app-isolation-tools", "tmpfs"),
            ("/product/overlay/RRO.apk", "ext4"),
            ("/product/overlay/RRO.apk", "erofs"),
            ("/vendor/lib64", "ext4"),
        ] {
            assert!(!is_strict_unmount_target(path, "/", fs), "{path}");
        }
    }

    #[test]
    fn strict_rechecks_after_stale_snapshots_and_verifies_last_pass() {
        let target = || vec![(481, PathBuf::from("/vendor/lib64/soundfx"))];
        let mut scans = 0;
        let mut errors = [libc::ENOENT, libc::EINVAL].into_iter();
        clean_mounts(
            true,
            || {
                scans += 1;
                Ok(if scans <= 3 { target() } else { vec![] })
            },
            |_| match errors.next() {
                Some(code) => Err(std::io::Error::from_raw_os_error(code)),
                None => Ok(()),
            },
        )
        .unwrap();
        assert_eq!(scans, 4);
        let mut attempts = 0;
        assert!(
            clean_mounts(
                true,
                || Ok(target()),
                |_| {
                    attempts += 1;
                    Ok(())
                }
            )
            .is_err()
        );
        assert_eq!(attempts, 3);
        let mut attempts = 0;
        clean_mounts(
            false,
            || Ok(target()),
            |_| {
                attempts += 1;
                Err(std::io::Error::from_raw_os_error(libc::EPERM))
            },
        )
        .unwrap();
        assert_eq!(attempts, 1);
    }

    #[test]
    fn status_replaces_inode_preserves_format_and_cleans_up_on_failure() {
        let dir = TempDir::new();
        let workdir = dir.0.to_str().unwrap();
        let path = dir.0.join("isolation.status");
        let pid = std::process::id();
        let tmp = dir.0.join(format!(".isolation.status.tmp.{pid}"));
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap_or_default();
        let expected = |ready| {
            format!(
                "api=1\npid={pid}\nboot={}\nstrict_namespace={ready}\nversion={ZKSU_VERSION}\n",
                boot.trim()
            )
        };
        write_status(workdir, false);
        let mut old = fs::File::open(&path).unwrap();
        symlink(&path, &tmp).unwrap();
        write_status(workdir, true);
        let meta = fs::metadata(&path).unwrap();
        assert_ne!(old.metadata().unwrap().ino(), meta.ino());
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(fs::read_to_string(&path).unwrap(), expected(1));
        let mut previous = String::new();
        old.read_to_string(&mut previous).unwrap();
        assert_eq!(previous, expected(0));
        assert!(!tmp.exists());
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        write_status(workdir, false);
        assert!(path.is_dir());
        assert!(!tmp.exists());
    }

    #[test]
    fn policy_socket_bounds_length_and_requires_ready_namespace() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        client.write_u32(10991).unwrap();
        client.write_string(&"a".repeat(401)).unwrap();
        handle_get_policy(&mut server, false).unwrap();
        assert_eq!(server.read_timeout().unwrap(), Some(Duration::from_secs(2)));
        assert_eq!(server.write_timeout().unwrap(), Some(Duration::from_secs(2)));
        assert_eq!(client.read_u32().unwrap(), 0);
        client.write_u32(10991).unwrap();
        client.write_usize(402).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(handle_get_policy(&mut server, false).is_err());
    }
}
