//! Explicit per-application isolation. No scanning loop or app instrumentation.
//!
//! The manager writes this root-owned file atomically. Missing/invalid rules
//! never broaden the selection. Package and Android user boundaries are exact.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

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

pub fn matches(rules: &[Rule], uid: u32, process: &str) -> bool {
    let (package, suffix) = process.split_once(':').map_or((process, None), |(p, s)| (p, Some(s)));
    if !package_valid(package) || suffix.is_some_and(|s| s.is_empty() || s.len() > 200
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')) {
        return false;
    }
    rules.iter().any(|rule| {
        let isolated = (90000..=99999).contains(&(uid % 100000));
        rule.package == package && rule.uid / 100000 == uid / 100000
            && (rule.uid == uid || isolated)
    })
}

pub fn selected(uid: u32, process: &str) -> bool {
    // Uninstalling the manager deactivates stale rules, including before unlock.
    if !fs::symlink_metadata(MANAGER_DATA).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(POLICY_PATH) else { return false; };
    let Ok(meta) = file.metadata() else { return false; };
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.len() > MAX_BYTES {
        return false;
    }
    let mut text = String::new();
    if file.take(MAX_BYTES + 1).read_to_string(&mut text).is_err() { return false; }
    parse(&text).is_some_and(|rules| matches(&rules, uid, process))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn rejects_partial_duplicate_or_malformed_policy() {
        for text in ["", "app-isolation-v1", "other\n", "app-isolation-v1\n0 android\n", "app-isolation-v1\n10991 com.test.one\n10991 com.test.two\n", "app-isolation-v1\n10991 com.test.one\n10992 com.test.one\n", "app-isolation-v1\n10991 com.test.one;id\n", "app-isolation-v1\n10991 com.test.one", "app-isolation-v1\n10991 com.日本\n"] {
            assert!(parse(text).is_none(), "{text:?}");
        }
        assert!(parse("app-isolation-v1\n").unwrap().is_empty());
    }
}
