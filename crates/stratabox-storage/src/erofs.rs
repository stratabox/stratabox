//! EROFS image builder (`/usr/bin/mkfs.erofs`), file-backed kernel `mount(2)` helpers,
//! `overlayfs`/`tmpfs` composition, and private bind-root mount isolation.

use crate::cow_block::gc_stale_loop_devices;
use crate::fs_util::{path_to_cstring, sha256_file};
use crate::orphan_gc::mountinfo::{read_system_mounts, MountInfoRecord};
use nix::errno::Errno;
use nix::mount::{mount, umount2, MntFlags, MsFlags};
use nix::sched::{unshare, CloneFlags};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult};

/// Path to the system `erofs-utils` image builder binary.
pub const MKFS_EROFS_BIN: &str = "/usr/bin/mkfs.erofs";

/// Options controlling `mkfs.erofs` image creation.
#[derive(Debug, Clone)]
pub struct ErofsBuildOptions {
    /// Chunk size in bytes (`ON_DEMAND_CHUNK_BYTES` = 256 KiB by default).
    pub chunk_size_bytes: usize,
    /// When `false` (`--ovlfs-strip=0`, default), preserves overlayfs whiteouts (`c 0:0` and
    /// `trusted.overlay.opaque`) inside the generated EROFS image.
    pub strip_overlayfs_meta: bool,
    /// Optional multi-device data blob output path (`--blobdev=<path>`).
    pub blobdev_path: Option<PathBuf>,
    /// Optional compressor spec (e.g., `"lz4"` or `"zstd"`). Note: `mkfs.erofs --chunksize`
    /// stores uncompressed chunk-indexed data blocks unless omitted.
    pub compressor: Option<String>,
    /// Optional deterministic build UNIX timestamp (`-T#`).
    pub fixed_timestamp: Option<u64>,
}

impl Default for ErofsBuildOptions {
    fn default() -> Self {
        Self {
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            strip_overlayfs_meta: false,
            blobdev_path: None,
            compressor: None,
            fixed_timestamp: Some(1_700_000_000),
        }
    }
}

/// Metadata about a built EROFS image (single-file or multi-device `meta.erofs` + `data.blob`).
#[derive(Debug, Clone)]
pub struct ErofsArtifact {
    pub image_path: PathBuf,
    pub blob_path: Option<PathBuf>,
    pub image_size_bytes: u64,
    pub blob_size_bytes: u64,
    pub sha256: String,
}

impl ErofsArtifact {
    /// Total on-disk bytes across primary EROFS image + optional `--blobdev` file.
    pub fn total_size_bytes(&self) -> u64 {
        self.image_size_bytes.saturating_add(self.blob_size_bytes)
    }
}

/// Thin stateless wrapper around `/usr/bin/mkfs.erofs`.
pub struct ErofsBuilder;

impl ErofsBuilder {
    /// Build an immutable EROFS image from `source_dir` into `output_image`.
    pub fn build_from_dir(
        source_dir: &Path,
        output_image: &Path,
        opts: &ErofsBuildOptions,
    ) -> ApiResult<ErofsArtifact> {
        if !source_dir.exists() {
            return Err(ApiError::not_found(format!(
                "EROFS source directory does not exist: {}",
                source_dir.display()
            )));
        }
        if let Some(parent) = output_image.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ApiError::internal(format!(
                    "failed creating EROFS output parent {}: {e}",
                    parent.display()
                ))
            })?;
        }
        if output_image.exists() {
            let _ = fs::remove_file(output_image);
        }
        if let Some(blob) = &opts.blobdev_path {
            if let Some(parent) = blob.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", parent.display())))?;
            }
            if blob.exists() {
                let _ = fs::remove_file(blob);
            }
        }

        let mut cmd = Command::new(MKFS_EROFS_BIN);
        cmd.arg("--quiet");
        cmd.arg(format!(
            "--ovlfs-strip={}",
            if opts.strip_overlayfs_meta { 1 } else { 0 }
        ));

        if let Some(comp) = &opts.compressor {
            cmd.arg(format!("-z{comp}"));
        } else if opts.chunk_size_bytes > 0 {
            cmd.arg(format!("--chunksize={}", opts.chunk_size_bytes));
        }

        if let Some(blob) = &opts.blobdev_path {
            cmd.arg(format!("--blobdev={}", blob.display()));
        }

        if let Some(ts) = opts.fixed_timestamp {
            cmd.arg(format!("-T{ts}"));
        }

        cmd.arg(output_image);
        cmd.arg(source_dir);

        let out = cmd
            .output()
            .map_err(|e| ApiError::internal(format!("failed invoking {MKFS_EROFS_BIN}: {e}")))?;

        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(ApiError::internal(format!(
                "mkfs.erofs failed (exit {:?}): stderr={} stdout={}",
                out.status.code(),
                stderr.trim(),
                stdout.trim()
            )));
        }

        let image_size_bytes = fs::metadata(output_image)
            .map_err(|e| {
                ApiError::internal(format!(
                    "failed statting built EROFS image {}: {e}",
                    output_image.display()
                ))
            })?
            .len();

        let blob_size_bytes = match &opts.blobdev_path {
            Some(blob) if blob.exists() => fs::metadata(blob).map(|m| m.len()).unwrap_or(0),
            _ => 0,
        };

        let sha256 = sha256_file(output_image)?;

        Ok(ErofsArtifact {
            image_path: output_image.to_path_buf(),
            blob_path: opts.blobdev_path.clone(),
            image_size_bytes,
            blob_size_bytes,
            sha256,
        })
    }
}

/// Place the calling single-threaded daemon process into a dedicated mount namespace
/// (`unshare(CLONE_NEWNS)`) and immediately mark `/` recursively `MS_SLAVE | MS_REC`.
///
/// Must be called before spawning any OS threads (such as `tokio::runtime::Builder::new_multi_thread()`),
/// because Linux returns `EINVAL` on `unshare(CLONE_NEWNS)` once `CLONE_THREAD` peers exist.
/// Prevents mounts created inside the daemon from propagating to the host's `shared` root mount
/// namespace, and lets the kernel tear down all `overlayfs`, `fuse.stratabox`, and `erofs`
/// mounts automatically on `SIGKILL` or OOM.
pub fn enter_private_mount_namespace() -> ApiResult<()> {
    unshare(CloneFlags::CLONE_NEWNS)
        .map_err(|e| ApiError::internal(format!("unshare(CLONE_NEWNS) failed: {e}")))?;
    mount(
        None::<&str>,
        "/",
        None::<&str>,
        MsFlags::MS_SLAVE | MsFlags::MS_REC,
        None::<&str>,
    )
    .map_err(|e| ApiError::internal(format!("mount(/, MS_SLAVE | MS_REC) failed: {e}")))?;
    Ok(())
}

/// Self-healing startup GC: scan `/proc/self/mountinfo` (falling back to `/proc/mounts`) for any
/// pre-existing mountpoints under `roots`, detach stale `/dev/loop*` devices backed by files under
/// `roots`, and `umount2(..., MNT_DETACH)` mountpoints deepest-first (`overlay` -> `fuse` -> `erofs` -> bind roots).
pub fn gc_stale_mounts_and_loops(roots: &[&Path]) -> usize {
    let mut prefixes: Vec<PathBuf> = Vec::new();
    for &r in roots {
        if r.as_os_str().is_empty() || r == Path::new("/") {
            continue;
        }
        if !prefixes.iter().any(|p| p == r) {
            prefixes.push(r.to_path_buf());
        }
        if let Ok(canon) = fs::canonicalize(r) {
            if canon != Path::new("/") && !prefixes.iter().any(|p| p == &canon) {
                prefixes.push(canon);
            }
        }
    }
    if prefixes.is_empty() {
        return 0;
    }

    let mut cleaned = gc_stale_loop_devices(&prefixes);

    let entries = collect_matching_mounts(&prefixes);
    for m in entries {
        if m.fstype.starts_with("fuse") && m.dev_major == 0 && m.dev_minor > 0 {
            let abort_ctl = format!("/sys/fs/fuse/connections/{}/abort", m.dev_minor);
            if let Ok(mut f) = OpenOptions::new().write(true).open(&abort_ctl) {
                let _ = f.write_all(b"1\n");
            }
        }
        match umount2(&m.mount_point, MntFlags::empty()) {
            Ok(()) => {
                cleaned += 1;
            }
            Err(Errno::EINVAL | Errno::ENOENT) => {}
            Err(_) => {
                if umount2(&m.mount_point, MntFlags::MNT_DETACH).is_ok() {
                    cleaned += 1;
                }
            }
        }
    }

    cleaned += gc_stale_loop_devices(&prefixes);
    cleaned
}

fn collect_matching_mounts(prefixes: &[PathBuf]) -> Vec<MountInfoRecord> {
    let Ok(all_mounts) = read_system_mounts() else {
        return Vec::new();
    };
    let mut out: Vec<MountInfoRecord> = all_mounts
        .into_iter()
        .filter(|m| prefixes.iter().any(|p| m.mount_point.starts_with(p)))
        .collect();

    // Sort deepest paths first (`overlay` -> `fuse` -> `erofs` -> loopback `scratch` -> bind roots),
    // peeling `overlay` mounts off before equal-depth underlying scratch mounts, and breaking ties
    // by reverse `mount_id` so stacked mounts on the same directory peel off top-down.
    out.sort_by(|a, b| {
        let key_a = (
            a.mount_point.components().count(),
            u8::from(a.fstype == "overlay"),
            a.mount_id,
            a.mount_point.as_os_str().len(),
        );
        let key_b = (
            b.mount_point.components().count(),
            u8::from(b.fstype == "overlay"),
            b.mount_id,
            b.mount_point.as_os_str().len(),
        );
        key_b.cmp(&key_a)
    });
    out
}

/// Attempt `init_private_mounts_root(mounts_root)`, returning `Ok(true)` when isolated eagerly,
/// or `Ok(false)` when running without `CAP_SYS_ADMIN` (`EPERM` / `EACCES`) so non-mounting
/// catalog operations (`import_directory`, `import_layer_file`, `set_layer_oci_config`) succeed
/// in unprivileged environments while real kernel mounts still enforce `MS_PRIVATE` isolation.
pub(crate) fn init_private_mounts_root_or_defer(mounts_root: &Path) -> ApiResult<bool> {
    fs::create_dir_all(mounts_root).map_err(|e| {
        ApiError::internal(format!(
            "failed creating mounts_root {}: {e}",
            mounts_root.display()
        ))
    })?;

    match mount(
        Some(mounts_root),
        mounts_root,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    ) {
        Ok(()) => {}
        Err(Errno::EPERM | Errno::EACCES | Errno::ENOSYS) => return Ok(false),
        Err(e) => {
            return Err(ApiError::internal(format!(
                "MS_BIND on mounts_root {} failed: {e}",
                mounts_root.display()
            )));
        }
    }

    if let Err(e) = mount(
        None::<&str>,
        mounts_root,
        None::<&str>,
        MsFlags::MS_PRIVATE | MsFlags::MS_REC,
        None::<&str>,
    ) {
        let _ = umount2(mounts_root, MntFlags::MNT_DETACH);
        return Err(ApiError::internal(format!(
            "MS_PRIVATE | MS_REC on mounts_root {} failed: {e}",
            mounts_root.display()
        )));
    }

    Ok(true)
}

/// Bind-mount `mounts_root` onto itself and set propagation to `MS_PRIVATE | MS_REC`.
///
/// Host `/` and `/tmp` typically use shared mount propagation. Isolating all EROFS and `overlayfs`
/// mounts inside a dedicated `MS_PRIVATE` bind mount prevents mount events from propagating across
/// peer groups and allows deterministic teardown.
pub fn init_private_mounts_root(mounts_root: &Path) -> ApiResult<()> {
    fs::create_dir_all(mounts_root).map_err(|e| {
        ApiError::internal(format!(
            "failed creating mounts_root {}: {e}",
            mounts_root.display()
        ))
    })?;

    mount(
        Some(mounts_root),
        mounts_root,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .map_err(|e| {
        ApiError::internal(format!(
            "MS_BIND on mounts_root {} failed: {e}",
            mounts_root.display()
        ))
    })?;

    if let Err(e) = mount(
        None::<&str>,
        mounts_root,
        None::<&str>,
        MsFlags::MS_PRIVATE | MsFlags::MS_REC,
        None::<&str>,
    ) {
        let _ = umount2(mounts_root, MntFlags::MNT_DETACH);
        return Err(ApiError::internal(format!(
            "MS_PRIVATE | MS_REC on mounts_root {} failed: {e}",
            mounts_root.display()
        )));
    }

    Ok(())
}

/// Mount an immutable EROFS image file directly onto `mount_dir` via file-backed EROFS
/// (`CONFIG_EROFS_FS_BACKED_BY_FILE=y`, without `/dev/loop`).
///
/// When `blob_path` is provided (`--blobdev` multi-device EROFS), passes `-o device=<blob_path>`
/// to the kernel `erofs` driver.
pub fn mount_erofs_file_backed(
    image_path: &Path,
    blob_path: Option<&Path>,
    mount_dir: &Path,
) -> ApiResult<()> {
    fs::create_dir_all(mount_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating EROFS mountpoint {}: {e}",
            mount_dir.display()
        ))
    })?;

    let opts_owned = blob_path.map(|b| format!("device={}", b.display()));
    let data_ref = opts_owned.as_deref();

    mount(
        Some(image_path),
        mount_dir,
        Some("erofs"),
        MsFlags::MS_RDONLY | MsFlags::MS_NODEV,
        data_ref,
    )
    .map_err(|e| {
        ApiError::internal(format!(
            "file-backed EROFS mount(2) failed (image={}, blob={:?}, target={}): {e}",
            image_path.display(),
            blob_path.map(|p| p.display().to_string()),
            mount_dir.display()
        ))
    })
}

/// Mount a size-bounded `tmpfs` scratch directory (`ScratchBackend::Tmpfs`).
pub fn mount_tmpfs_scratch(target_dir: &Path, size_mb: u64) -> ApiResult<()> {
    fs::create_dir_all(target_dir).map_err(|e| {
        ApiError::internal(format!(
            "failed creating tmpfs scratch dir {}: {e}",
            target_dir.display()
        ))
    })?;
    let opts = format!("size={}m,mode=0755", size_mb.max(16));
    mount(
        Some("tmpfs"),
        target_dir,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        Some(opts.as_str()),
    )
    .map_err(|e| {
        ApiError::internal(format!(
            "tmpfs scratch mount failed at {} (size={}m): {e}",
            target_dir.display(),
            size_mb
        ))
    })
}

/// Mount kernel `overlayfs` at `merged_dir` with ordered `lower_dirs` (highest priority first:
/// `toolkit_K:...:toolkit_1:workspace_N:...:workspace_1:base_top:...:base_bottom`), writable
/// `upper_dir`, and empty `work_dir`.
pub fn mount_overlayfs(
    lower_dirs: &[PathBuf],
    upper_dir: &Path,
    work_dir: &Path,
    merged_dir: &Path,
) -> ApiResult<()> {
    if lower_dirs.is_empty() {
        return Err(ApiError::invalid_argument(
            "overlayfs requires at least one lowerdir",
        ));
    }

    for dir in [upper_dir, work_dir, merged_dir] {
        fs::create_dir_all(dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating overlay dir {}: {e}",
                dir.display()
            ))
        })?;
    }

    let lower_joined = lower_dirs
        .iter()
        .map(|p| escape_overlay_opt_path(p))
        .collect::<Vec<_>>()
        .join(":");

    let opts = format!(
        "lowerdir={},upperdir={},workdir={},index=off,metacopy=off",
        lower_joined,
        escape_overlay_opt_path(upper_dir),
        escape_overlay_opt_path(work_dir),
    );

    // Ensure mount option string has no interior NULs before syscall.
    let _ = path_to_cstring(merged_dir)?;

    mount(
        Some("overlay"),
        merged_dir,
        Some("overlay"),
        MsFlags::empty(),
        Some(opts.as_str()),
    )
    .map_err(|e| {
        ApiError::internal(format!(
            "overlayfs mount failed at {} (opts={opts}): {e}",
            merged_dir.display()
        ))
    })
}

/// Cleanly unmount `target` (first attempting synchronous `umount2(0)` and falling back to
/// `MNT_DETACH` if busy; treats `EINVAL`/`ENOENT` already-unmounted states as `Ok(())`).
pub fn unmount_clean(target: &Path) -> ApiResult<()> {
    if !target.exists() {
        return Ok(());
    }
    match umount2(target, MntFlags::empty()) {
        Ok(()) => Ok(()),
        Err(Errno::EINVAL | Errno::ENOENT) => Ok(()),
        Err(_) => match umount2(target, MntFlags::MNT_DETACH) {
            Ok(()) | Err(Errno::EINVAL | Errno::ENOENT) => Ok(()),
            Err(e) => Err(ApiError::internal(format!(
                "umount2(MNT_DETACH) failed on {}: {e}",
                target.display()
            ))),
        },
    }
}

fn escape_overlay_opt_path(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let mut escaped = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == ':' || ch == ',' || ch == '\\' {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}
