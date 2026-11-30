//! Exclusive `.edge.lock` lease and fail-closed startup crash-residue self-healing.

mod mounts;

use mounts::path_has_active_mounts_or_loops;
use nix::errno::Errno;
use nix::fcntl::{Flock, FlockArg, OFlag};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write as _};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use stratabox_storage::fs_util::remove_any_entry;
use stratabox_storage::{
    gc_orphan_fallback_ext4_dirs, gc_orphan_fc_dirs, gc_orphan_fncall_pool_dirs,
    gc_orphan_stratabox_cgroups, is_locked_orphan_dir_live,
};

/// Exclusive `flock(2)` lock filename placed inside a persistent Edge `--work-dir`.
pub const WORK_DIR_OWNER_LOCK_FILE: &str = ".edge.lock";

/// RAII exclusive `flock(2)` lease on `<work_dir>/.edge.lock` protecting a persistent Edge
/// `--work-dir` from concurrent startup crash-residue sweeps by another live process.
pub struct WorkDirOwnerLock {
    _lock: Flock<File>,
    lock_path: PathBuf,
}

impl std::fmt::Debug for WorkDirOwnerLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkDirOwnerLock")
            .field("lock_path", &self.lock_path)
            .finish()
    }
}

impl WorkDirOwnerLock {
    /// Try acquiring a non-blocking exclusive `flock(2)` lease on `<work_dir>/.edge.lock`.
    ///
    /// Returns `Ok(None)` if another live process currently holds the lock (`EWOULDBLOCK`).
    pub fn try_acquire(work_dir: &Path, edge_id: &str) -> io::Result<Option<Self>> {
        fs::create_dir_all(work_dir)?;
        let lock_path = work_dir.join(WORK_DIR_OWNER_LOCK_FILE);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(OFlag::O_NOFOLLOW.bits())
            .open(&lock_path)?;

        loop {
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(mut locked) => {
                    let _ = locked.set_len(0);
                    let _ = writeln!(locked, "pid={}\nedge_id={edge_id}", std::process::id());
                    let _ = locked.flush();
                    return Ok(Some(Self {
                        _lock: locked,
                        lock_path,
                    }));
                }
                Err((returned_file, Errno::EINTR)) => {
                    file = returned_file;
                }
                Err((_returned_file, Errno::EWOULDBLOCK)) => {
                    return Ok(None);
                }
                Err((_returned_file, errno)) => {
                    return Err(io::Error::from(errno));
                }
            }
        }
    }

    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

/// Summary of startup crash-residue self-healing performed on a persistent Edge `--work-dir`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorkDirHealReport {
    /// Stale per-sandbox rootfs directories removed under `storage/mounts/sandboxes/*` or `sandboxes/*`.
    pub removed_sandbox_dirs: usize,
    /// Stale per-sandbox runtime directories / socket files removed under `runtime/*`.
    pub removed_runtime_entries: usize,
    /// Dead Unix domain sockets (e.g. stale `aether.sock` / `vsock.sock`) cleaned during healing.
    pub removed_dead_sockets: usize,
    /// Stale temporary staging entries removed under `storage/staging/*`.
    pub removed_staging_entries: usize,
    /// Orphan `stratabox-storage-ext4-*` directories reclaimed via `stratabox_storage::orphan_gc`.
    pub removed_orphan_ext4: usize,
    /// Orphan `stratabox-fncall-pool-*` directories reclaimed via `stratabox_storage::orphan_gc`.
    pub removed_orphan_fncall_pools: usize,
    /// Orphan `stratabox-fc-*` non-jailer Firecracker workdirs reclaimed via `stratabox_storage::orphan_gc`.
    pub removed_orphan_fc_dirs: usize,
    /// Empty orphan `/sys/fs/cgroup/stratabox-*` cgroups reclaimed via `stratabox_storage::orphan_gc`.
    pub removed_orphan_cgroups: usize,
    /// Entries skipped because active mounts or `/dev/loop*` backing files reference them.
    pub skipped_mounted: usize,
    /// Entries skipped because an active Unix socket listener or live `.owner.lock` was detected.
    pub skipped_active: usize,
    /// `true` when `<work_dir>/.edge.lock` is already held by another live process and healing was skipped.
    pub skipped_locked: bool,
    /// Non-fatal errors encountered during scanning or removal.
    pub errors: usize,
}

impl WorkDirHealReport {
    pub fn total_removed(&self) -> usize {
        self.removed_sandbox_dirs
            + self.removed_runtime_entries
            + self.removed_staging_entries
            + self.removed_orphan_ext4
            + self.removed_orphan_fncall_pools
            + self.removed_orphan_fc_dirs
            + self.removed_orphan_cgroups
    }
}

/// Acquire `<work_dir>/.edge.lock` and execute startup crash-residue self-healing on a persistent
/// Edge `--work-dir` without disturbing persistent data (`images/`, `layers/`, `snapshots/`,
/// `local_block_*`, `base-default.erofs`), active mounts, or live sockets.
pub fn heal_persistent_work_dir(
    edge_id: &str,
    work_dir: &Path,
) -> (Option<WorkDirOwnerLock>, WorkDirHealReport) {
    match WorkDirOwnerLock::try_acquire(work_dir, edge_id) {
        Ok(Some(lock)) => {
            let report = heal_persistent_work_dir_with_checker(
                edge_id,
                work_dir,
                true,
                path_has_active_mounts_or_loops,
            );
            (Some(lock), report)
        }
        Ok(None) => {
            tracing::warn!(
                edge_id = %edge_id,
                work_dir = %work_dir.display(),
                lock_file = WORK_DIR_OWNER_LOCK_FILE,
                "skipping persistent work_dir startup self-healing: another live process holds .edge.lock"
            );
            (
                None,
                WorkDirHealReport {
                    skipped_locked: true,
                    ..WorkDirHealReport::default()
                },
            )
        }
        Err(err) => {
            tracing::warn!(
                edge_id = %edge_id,
                work_dir = %work_dir.display(),
                error = %err,
                "skipping persistent work_dir startup self-healing: failed acquiring .edge.lock"
            );
            (
                None,
                WorkDirHealReport {
                    skipped_locked: true,
                    errors: 1,
                    ..WorkDirHealReport::default()
                },
            )
        }
    }
}

/// Internal testable startup self-healing sweep assuming exclusive ownership of `work_dir`.
///
/// Only scans known crash-residue locations (`storage/mounts/sandboxes/*`, `sandboxes/*`,
/// `runtime/*`, `storage/staging/*`), failing closed whenever `has_active_mount` reports an active
/// mount or error, or when a live socket / `.owner.lock` is detected.
pub fn heal_persistent_work_dir_with_checker<F>(
    edge_id: &str,
    work_dir: &Path,
    run_global_orphan_gc: bool,
    has_active_mount: F,
) -> WorkDirHealReport
where
    F: Fn(&Path) -> io::Result<bool>,
{
    let mut report = WorkDirHealReport::default();
    let runtime_sandboxes_dir = work_dir.join("runtime").join("sandboxes");

    for sandbox_parent in [
        work_dir.join("storage").join("mounts").join("sandboxes"),
        work_dir.join("sandboxes"),
    ] {
        sweep_residue_dir(
            &sandbox_parent,
            ResidueKind::SandboxRootfs,
            Some(&runtime_sandboxes_dir),
            &has_active_mount,
            &mut report,
        );
    }

    sweep_residue_dir(
        &work_dir.join("runtime"),
        ResidueKind::Runtime,
        Some(&runtime_sandboxes_dir),
        &has_active_mount,
        &mut report,
    );

    sweep_residue_dir(
        &work_dir.join("storage").join("staging"),
        ResidueKind::Staging,
        None,
        &has_active_mount,
        &mut report,
    );

    if run_global_orphan_gc {
        let ext4_gc = gc_orphan_fallback_ext4_dirs();
        let fncall_gc = gc_orphan_fncall_pool_dirs();
        let fc_gc = gc_orphan_fc_dirs();
        let cg_gc = gc_orphan_stratabox_cgroups();
        report.removed_orphan_ext4 = ext4_gc.removed;
        report.removed_orphan_fncall_pools = fncall_gc.removed;
        report.removed_orphan_fc_dirs = fc_gc.removed;
        report.removed_orphan_cgroups = cg_gc.removed;
        report.skipped_mounted +=
            ext4_gc.skipped_mounted + fncall_gc.skipped_mounted + fc_gc.skipped_mounted;
        report.skipped_active += ext4_gc.skipped_live
            + fncall_gc.skipped_live
            + fc_gc.skipped_live
            + cg_gc.skipped_active
            + cg_gc.skipped_populated;
        report.errors += ext4_gc.errors + fncall_gc.errors + fc_gc.errors + cg_gc.errors;
    }

    if report.total_removed() > 0
        || report.removed_dead_sockets > 0
        || report.skipped_mounted > 0
        || report.skipped_active > 0
        || report.errors > 0
    {
        tracing::info!(
            edge_id = %edge_id,
            work_dir = %work_dir.display(),
            removed_sandbox_dirs = report.removed_sandbox_dirs,
            removed_runtime_entries = report.removed_runtime_entries,
            removed_dead_sockets = report.removed_dead_sockets,
            removed_staging_entries = report.removed_staging_entries,
            removed_orphan_ext4 = report.removed_orphan_ext4,
            removed_orphan_fncall_pools = report.removed_orphan_fncall_pools,
            removed_orphan_fc_dirs = report.removed_orphan_fc_dirs,
            removed_orphan_cgroups = report.removed_orphan_cgroups,
            skipped_mounted = report.skipped_mounted,
            skipped_active = report.skipped_active,
            errors = report.errors,
            "completed persistent work_dir startup crash-residue self-healing"
        );
    } else {
        tracing::debug!(
            edge_id = %edge_id,
            work_dir = %work_dir.display(),
            "persistent work_dir startup self-healing found no crash residue"
        );
    }

    report
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResidueKind {
    SandboxRootfs,
    Runtime,
    RuntimeSandboxEntry,
    Staging,
}

fn sweep_residue_dir<F>(
    parent: &Path,
    kind: ResidueKind,
    runtime_sandboxes_dir: Option<&Path>,
    has_active_mount: &F,
    report: &mut WorkDirHealReport,
) where
    F: Fn(&Path) -> io::Result<bool>,
{
    let entries = match fs::read_dir(parent) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            tracing::warn!(
                dir = %parent.display(),
                error = %e,
                "work_dir startup self-healing: failed reading directory"
            );
            report.errors += 1;
            return;
        }
    };

    for entry_res in entries {
        let entry = match entry_res {
            Ok(e) => e,
            Err(e) => {
                tracing::warn!(
                    dir = %parent.display(),
                    error = %e,
                    "work_dir startup self-healing: failed reading directory entry"
                );
                report.errors += 1;
                continue;
            }
        };

        let candidate = entry.path();
        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                tracing::warn!(
                    path = %candidate.display(),
                    error = %e,
                    "work_dir startup self-healing: lstat failed, skipping"
                );
                report.errors += 1;
                continue;
            }
        };

        if meta.file_type().is_symlink() {
            tracing::warn!(
                path = %candidate.display(),
                "work_dir startup self-healing: skipping symlink entry"
            );
            report.skipped_active += 1;
            continue;
        }

        match has_active_mount(&candidate) {
            Ok(true) => {
                tracing::warn!(
                    path = %candidate.display(),
                    "work_dir startup self-healing: skipping entry with active mount or loop backing"
                );
                report.skipped_mounted += 1;
                continue;
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(
                    path = %candidate.display(),
                    error = %e,
                    "work_dir startup self-healing: mount safety check failed, skipping conservatively"
                );
                report.errors += 1;
                continue;
            }
        }

        if meta.file_type().is_dir() && is_locked_orphan_dir_live(&candidate) {
            tracing::debug!(
                path = %candidate.display(),
                "work_dir startup self-healing: skipping directory with active owner lock"
            );
            report.skipped_active += 1;
            continue;
        }

        if kind == ResidueKind::SandboxRootfs {
            if let (Some(rt_sbx_dir), Some(name)) = (runtime_sandboxes_dir, candidate.file_name()) {
                if rt_sbx_dir.join(name).join("state.json").is_file() {
                    report.skipped_active += 1;
                    continue;
                }
            }
        }

        if kind == ResidueKind::Runtime
            && meta.file_type().is_dir()
            && candidate.file_name().and_then(|n| n.to_str()) == Some("sandboxes")
        {
            sweep_residue_dir(
                &candidate,
                ResidueKind::RuntimeSandboxEntry,
                runtime_sandboxes_dir,
                has_active_mount,
                report,
            );
            continue;
        }

        if kind == ResidueKind::RuntimeSandboxEntry
            && meta.file_type().is_dir()
            && candidate.join("state.json").is_file()
        {
            report.skipped_active += 1;
            continue;
        }

        let mut dead_sockets = 0usize;
        if matches!(kind, ResidueKind::Runtime | ResidueKind::RuntimeSandboxEntry) {
            if meta.file_type().is_socket() {
                if is_unix_socket_live(&candidate) {
                    report.skipped_active += 1;
                    continue;
                }
                dead_sockets = 1;
            } else if meta.file_type().is_dir() {
                let (has_live, dead_count) = inspect_runtime_dir_sockets(&candidate);
                if has_live {
                    tracing::warn!(
                        path = %candidate.display(),
                        "work_dir startup self-healing: skipping runtime dir with live control socket"
                    );
                    report.skipped_active += 1;
                    continue;
                }
                dead_sockets = dead_count;
            }
        }

        match remove_any_entry(&candidate) {
            Ok(true) => {
                match kind {
                    ResidueKind::SandboxRootfs => report.removed_sandbox_dirs += 1,
                    ResidueKind::Runtime | ResidueKind::RuntimeSandboxEntry => {
                        report.removed_runtime_entries += 1;
                    }
                    ResidueKind::Staging => report.removed_staging_entries += 1,
                }
                report.removed_dead_sockets += dead_sockets;
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(
                    path = %candidate.display(),
                    error = %e,
                    "work_dir startup self-healing: failed removing stale entry"
                );
                report.errors += 1;
            }
        }
    }
}

fn is_unix_socket_live(sock_path: &Path) -> bool {
    match UnixStream::connect(sock_path) {
        Ok(_stream) => true,
        Err(e) => match e.kind() {
            io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound => false,
            io::ErrorKind::WouldBlock => true,
            _ => true,
        },
    }
}

fn inspect_runtime_dir_sockets(dir: &Path) -> (bool, usize) {
    let mut dead_count = 0usize;
    let Ok(entries) = fs::read_dir(dir) else {
        return (false, 0);
    };
    for ent in entries.flatten() {
        let p = ent.path();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_socket() {
            if is_unix_socket_live(&p) {
                return (true, dead_count);
            }
            dead_count += 1;
        } else if meta.file_type().is_dir() {
            if let Ok(sub_entries) = fs::read_dir(&p) {
                for sub in sub_entries.flatten() {
                    let sp = sub.path();
                    if let Ok(smeta) = fs::symlink_metadata(&sp) {
                        if smeta.file_type().is_socket() {
                            if is_unix_socket_live(&sp) {
                                return (true, dead_count);
                            }
                            dead_count += 1;
                        }
                    }
                }
            }
        }
    }
    (false, dead_count)
}
