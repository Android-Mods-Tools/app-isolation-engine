// src/mount.rs

//! Manages Linux mount namespaces for the OnyxZygisk daemon.
//!
//! This module provides a unified API for caching, cleaning, and switching
//! between different mount namespaces, which is crucial for isolating Zygisk
//! modules and providing them with a clean environment.

use anyhow::{Result, bail};
use log::trace;
use procfs::process::Process;
use rustix::thread as rustix_thread;
use std::ffi::CString;
use std::fs;
use std::io::{Error, ErrorKind};
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::root_impl;

/// Represents the two types of mount namespaces the daemon manages.
#[derive(Debug, Eq, PartialEq, Copy, Clone)]
#[repr(u8)]
pub enum MountNamespace {
    /// A "clean" namespace with all root-related mounts removed.
    Clean,
    /// The root namespace of the system, as seen by Zygote.
    Root,
    /// Private view for explicitly selected apps; includes system OverlayFS.
    StrictClean,
}

impl TryFrom<u8> for MountNamespace {
    type Error = anyhow::Error;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(MountNamespace::Clean),
            1 => Ok(MountNamespace::Root),
            2 => Ok(MountNamespace::StrictClean),
            _ => anyhow::bail!("Invalid MountNamespace value: {}", value),
        }
    }
}

/// Switches the current thread into the mount namespace of a given process.
pub fn switch_mount_namespace(pid: i32) -> Result<()> {
    let cwd = std::env::current_dir()?;
    let mnt_ns_file = fs::File::open(format!("/proc/{}/ns/mnt", pid))?;
    rustix_thread::move_into_link_name_space(
        mnt_ns_file.as_fd(),
        Some(rustix_thread::LinkNameSpaceType::Mount),
    )?;
    // `setns` can change the current working directory, so we restore it.
    std::env::set_current_dir(cwd)?;
    Ok(())
}

/// Manages the lifecycle and caching of mount namespace file descriptors.
///
/// This manager is responsible for creating and holding onto file descriptors
/// that represent specific mount namespaces, preventing them from being destroyed.
pub struct MountNamespaceManager {
    clean_mnt_ns_fd: OnceLock<OwnedFd>,
    root_mnt_ns_fd: OnceLock<OwnedFd>,
    strict_mnt_ns_fd: OnceLock<OwnedFd>,
}

impl MountNamespaceManager {
    /// Creates a new, empty `MountNamespaceManager`.
    pub fn new() -> Self {
        Self {
            clean_mnt_ns_fd: OnceLock::new(),
            root_mnt_ns_fd: OnceLock::new(),
            strict_mnt_ns_fd: OnceLock::new(),
        }
    }

    fn get_namespace_storage(&self, namespace_type: MountNamespace) -> &OnceLock<OwnedFd> {
        match namespace_type {
            MountNamespace::Clean => &self.clean_mnt_ns_fd,
            MountNamespace::Root => &self.root_mnt_ns_fd,
            MountNamespace::StrictClean => &self.strict_mnt_ns_fd,
        }
    }

    /// Gets the cached file descriptor for a given namespace type, if it exists.
    pub fn get_namespace_fd(&self, namespace_type: MountNamespace) -> Option<RawFd> {
        self.get_namespace_storage(namespace_type)
            .get()
            .map(|fd| fd.as_raw_fd())
    }

    /// Caches a handle to a specific mount namespace (`Clean` or `Root`).
    ///
    /// # Arguments
    /// * `pid` - The PID of a process currently in the target mount namespace.
    /// * `namespace_type` - The type of namespace to save.
    pub fn save_mount_namespace(&self, pid: i32, namespace_type: MountNamespace) -> Result<RawFd> {
        let ns_fd_cell = self.get_namespace_storage(namespace_type);
        if let Some(fd) = ns_fd_cell.get() {
            return Ok(fd.as_raw_fd());
        }

        // Create a pipe for synchronization between parent and child.
        let (pipe_reader, pipe_writer) = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
        let parent_pid = unsafe { libc::getpid() };

        match unsafe { libc::fork() } {
            0 => {
                // --- Child Process ---
                unsafe {
                    // シグナル設定前に親が終了した場合も検出する。
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
                        || libc::getppid() != parent_pid
                    {
                        libc::_exit(1);
                    }
                }
                drop(pipe_reader); // Close the side of the pipe we don't use.
                if switch_mount_namespace(pid).is_err() {
                    unsafe { libc::_exit(1) };
                }

                if namespace_type != MountNamespace::Root {
                    // Create a new, private mount namespace for ourselves.
                    unsafe {
                        if rustix_thread::unshare_unsafe(rustix_thread::UnshareFlags::NEWNS).is_err() {
                            libc::_exit(1);
                        }
                    }
                    // Unmount all root and module mounts.
                    if namespace_type == MountNamespace::StrictClean {
                        // Detaches in this helper must never propagate to other apps.
                        let root = c"/";
                        if unsafe { libc::mount(std::ptr::null(), root.as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) } != 0 {
                            unsafe { libc::_exit(1) };
                        }
                    }
                    if Self::clean_mount_namespace(namespace_type == MountNamespace::StrictClean).is_err() {
                        unsafe { libc::_exit(1) };
                    }
                }

                // Signal to the parent that setup is complete.
                let sig: [u8; 1] = [0];
                if !matches!(rustix::io::write(pipe_writer, &sig), Ok(1)) {
                    unsafe { libc::_exit(1) };
                }

                // Wait indefinitely. The parent will kill us after it has the FD.
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(60));
                }
            }
            child_pid if child_pid > 0 => {
                // --- Parent Process ---
                drop(pipe_writer);

                let ns_file = Self::wait_for_namespace(pipe_reader).and_then(|()| {
                    trace!("Child {} finished setting up mount namespace.", child_pid);
                    fs::File::open(format!("/proc/{}/ns/mnt", child_pid))
                });

                // Reap the helper even when the pipe read or namespace open failed.
                unsafe {
                    libc::kill(child_pid, libc::SIGKILL);
                    while libc::waitpid(child_pid, std::ptr::null_mut(), 0) == -1
                        && Error::last_os_error().kind() == ErrorKind::Interrupted {}
                }

                let ns_file = ns_file?;
                let raw_fd = ns_file.as_raw_fd();
                ns_fd_cell
                    .set(ns_file.into())
                    .map_err(|_| anyhow::anyhow!("Failed to set OnceLock for namespace FD"))?;

                trace!("{:?} namespace cached as FD {}", namespace_type, raw_fd);
                Ok(raw_fd)
            }
            _ => bail!(Error::last_os_error()),
        }
    }

    fn wait_for_namespace(pipe_reader: OwnedFd) -> std::io::Result<()> {
        let mut poll_fd = libc::pollfd {
            fd: pipe_reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // シグナルで中断されても待ち時間の合計を5秒以内に収める。
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = remaining.as_nanos().div_ceil(1_000_000) as libc::c_int;
            let ready = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
            if ready == 0 || timeout_ms == 0 {
                return Err(Error::new(ErrorKind::TimedOut, "Namespace helper timed out"));
            }
            if ready > 0 {
                break;
            }
            let error = Error::last_os_error();
            if error.kind() != ErrorKind::Interrupted {
                return Err(error);
            }
        }
        if poll_fd.revents & libc::POLLIN == 0
            || rustix::io::retry_on_intr(|| rustix::io::read(&pipe_reader, &mut [0u8; 1]))? != 1
        {
            return Err(Error::other("Namespace helper failed before publishing a namespace"));
        }
        Ok(())
    }

    /// Unmounts filesystems related to root solutions from the current mount namespace.
    fn clean_mount_namespace(strict: bool) -> Result<()> {
        // Keep the loop source for verification after /data/adb/modules is detached.
        let mut ksu_source = None;
        let scan = || Self::unmount_targets(strict, &mut ksu_source);
        crate::isolation::clean_mounts(strict, scan, |path| {
            let path = CString::new(path.as_os_str().as_encoded_bytes())?;
            if unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) } == -1 {
                return Err(Error::last_os_error());
            }
            Ok(())
        })
    }

    fn unmount_targets(strict: bool, ksu_source: &mut Option<String>) -> Result<Vec<(i32, PathBuf)>> {
        let mount_infos = Process::myself()?.mountinfo()?;
        let mut unmount_targets = Vec::new();

        // The overlay source names used by the various root solutions: Magisk
        // mounts with source "magisk", KernelSU with "KSU", and APatch (being
        // KernelPatch based) may report "APatch" or "kpatch". Unmounting the
        // union keeps the clean namespace pristine regardless of which root
        // solution is active.
        let root_sources: &[&str] = &["magisk", "KSU", "APatch", "kpatch"];

        let ksu_module_source: Option<String> =
            if matches!(root_impl::get(), root_impl::RootImpl::KernelSU) {
                mount_infos
                    .iter()
                    .find(|info| info.mount_point.as_path().to_str() == Some("/data/adb/modules"))
                    .and_then(|info| info.mount_source.clone())
                    .filter(|source| source.starts_with("/dev/block/loop"))
            } else {
                None
            };

        if ksu_module_source.is_some() {
            *ksu_source = ksu_module_source;
        }

        // procfs calls the mount parent ID `pid`. Include non-target ancestors.
        let entries: Vec<_> = mount_infos.iter().map(|m| {
            (m.mnt_id, m.pid, m.mount_point.to_str().unwrap_or(""))
        }).collect();
        for index in crate::isolation::sort_unmount_indices(&entries) {
            let info = &mount_infos.0[index];
            let path_str = entries[index].2;
            let mount_source_str = info.mount_source.as_deref();

            let should_unmount = (strict
                && crate::isolation::is_strict_unmount_target(path_str, &info.root, &info.fs_type))
                || crate::isolation::is_module_mount(path_str, &info.root)
                || (mount_source_str.is_some()
                    && root_sources.contains(&mount_source_str.unwrap()))
                || (ksu_source.is_some() && info.mount_source == *ksu_source);

            if should_unmount && (!strict || path_str != "/data") {
                unmount_targets.push((info.mnt_id, info.mount_point.clone()));
            }
        }

        Ok(unmount_targets)
    }
}

impl Default for MountNamespaceManager {
    fn default() -> Self {
        Self::new()
    }
}
