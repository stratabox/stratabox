//! Guest initramfs builder (`build_vm_initramfs`), per-sandbox overlay CPIO (`/.stratabox/*`),
//! and `2 MiB`-aligned `virtio-pmem` DAX layer file preparation (`prepare_pmem_layer_file`).

mod init_script;

pub use self::init_script::render_guest_init_script;
use super::cpio::{compress_cpio_zstd, CpioInitramfsBuilder};
use super::kernel::load_guest_kernel_modules;
use super::PMEM_SUBSECTION_ALIGN;
use crate::common::proc_fs::{sibling_temp_path, writable_persistent_temp_root};
use crate::container::{sanitize_container_tenant_env, sanitize_init_dirs};
use crate::network::{render_resolv_conf, resolve_default_dns_servers, SandboxTapLink};
use crate::reclaim::{build_guest_damon_daemon_scripts, DamonReclaimConfig};
use crate::uffd::clone_file_cow_sparse;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;
use stratabox_proto::error::{ApiError, ApiResult};

type InitrdCacheKey = (PathBuf, Option<SystemTime>, PathBuf, Option<SystemTime>);
static INITRD_BYTES_CACHE: OnceLock<Mutex<BTreeMap<InitrdCacheKey, Vec<u8>>>> = OnceLock::new();

/// Format the `idx`-th `virtio-blk` disk suffix (`0 -> "vda"`, `25 -> "vdz"`, `26 -> "vdaa"`).
pub fn vd_device_name(idx: usize) -> String {
    if idx < 26 {
        format!("vd{}", (b'a' + idx as u8) as char)
    } else {
        let hi = (idx / 26) - 1;
        let lo = idx % 26;
        format!(
            "vd{}{}",
            (b'a' + (hi % 26) as u8) as char,
            (b'a' + lo as u8) as char
        )
    }
}

/// Ensure a read-only EROFS layer image file is `2 MiB` (`PMEM_SUBSECTION_ALIGN`) size-aligned so
/// Linux `nd_pmem` (`devm_memremap_pages`) maps `/dev/pmem*` with `fsdax` (`dax=always`).
pub fn prepare_pmem_layer_file(src_path: &Path) -> io::Result<(PathBuf, u64)> {
    let meta = fs::metadata(src_path)?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is not a regular file for virtio-pmem",
                src_path.display()
            ),
        ));
    }
    let orig_len = meta.len();
    if orig_len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is empty", src_path.display()),
        ));
    }

    let aligned_len = orig_len.div_ceil(PMEM_SUBSECTION_ALIGN) * PMEM_SUBSECTION_ALIGN;
    if orig_len == aligned_len {
        return Ok((src_path.to_path_buf(), aligned_len));
    }

    let cache_dir = writable_persistent_temp_root().join("stratabox-pmem-aligned");
    fs::create_dir_all(&cache_dir)?;
    let key = format!(
        "pmem-{:x}-{:x}-{:x}-{:x}.erofs",
        meta.dev(),
        meta.ino(),
        meta.mtime() as u64,
        orig_len
    );
    let cached_path = cache_dir.join(&key);
    if let Ok(cm) = fs::metadata(&cached_path) {
        if cm.len() == aligned_len {
            return Ok((cached_path, aligned_len));
        }
    }

    let lock_file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(cache_dir.join(format!("{key}.lock")))?;
    unsafe {
        let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX);
    }

    if let Ok(cm) = fs::metadata(&cached_path) {
        if cm.len() == aligned_len {
            unsafe {
                let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
            }
            return Ok((cached_path, aligned_len));
        }
    }

    let tmp_path = sibling_temp_path(&cached_path, "pmem");
    let copy_res = (|| -> io::Result<()> {
        let _ = clone_file_cow_sparse(src_path, &tmp_path)?;
        let dst_f = fs::OpenOptions::new().write(true).open(&tmp_path)?;
        dst_f.set_len(aligned_len)?;
        dst_f.sync_data()?;
        drop(dst_f);
        fs::rename(&tmp_path, &cached_path)?;
        Ok(())
    })();

    let _ = fs::remove_file(&tmp_path);
    unsafe {
        let _ = libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN);
    }
    copy_res?;
    Ok((cached_path, aligned_len))
}

/// Sanitize a token embedded into a guest kernel command line (`stratabox.user=<val>`).
pub fn sanitize_vm_cmdline_value(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':'))
        .collect();
    if cleaned.is_empty() {
        "root".to_string()
    } else {
        cleaned
    }
}

/// Build (or fetch from memory cache) a bootable `zstd`-compressed SVR4 `newc` initramfs image
/// packing `/bin/busybox`, `/bin/bash`, `/.stratabox/bin/*`, `ldd` shared libraries, and
/// `vsock` / `virtio_pmem` / `dax_pmem` / `erofs` / `overlay` / `virtio-gpu` `.ko` modules.
pub fn build_vm_initramfs(agent_bin: &Path, kernel_path: &Path) -> ApiResult<Vec<u8>> {
    let mtime = fs::metadata(agent_bin).ok().and_then(|m| m.modified().ok());
    let kernel_mtime = fs::metadata(kernel_path)
        .ok()
        .and_then(|m| m.modified().ok());
    let key = (
        agent_bin.to_path_buf(),
        mtime,
        kernel_path.to_path_buf(),
        kernel_mtime,
    );

    let cache = INITRD_BYTES_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(cached) = cache.lock().get(&key) {
        return Ok(cached.clone());
    }

    let mut builder = CpioInitramfsBuilder::new();
    for dir in [
        "bin",
        "sbin",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "proc",
        "sys",
        "sys/fs/cgroup",
        "dev",
        "dev/pts",
        "dev/shm",
        "dev/dri",
        "tmp",
        "run",
        "var/tmp",
        "var/log",
        "var/lib/docker",
        "root",
        "workspace",
        "etc",
        "modules",
        "mnt/lower",
        "mnt/rw",
        "mnt/merged",
        "mnt/disk_root",
        ".stratabox/bin",
        ".stratabox/layers",
        ".stratabox/upper",
    ] {
        builder.add_dir_all(dir, 0o755);
    }

    let busybox = Path::new("/bin/busybox");
    if busybox.is_file() {
        builder.add_binary_with_ldd(busybox, "/bin/busybox")?;
        builder.add_symlink("/bin/sh", "/bin/busybox");
    }

    let bash = fs::canonicalize("/bin/bash").unwrap_or_else(|_| PathBuf::from("/bin/bash"));
    if bash.is_file() {
        builder.add_binary_with_ldd(&bash, "/bin/bash")?;
        builder.add_binary_with_ldd(&bash, "/.stratabox/bin/bash")?;
    }

    let host_sh = fs::canonicalize("/bin/sh").unwrap_or_else(|_| PathBuf::from("/bin/busybox"));
    if host_sh.is_file() {
        builder.add_binary_with_ldd(&host_sh, "/.stratabox/bin/sh")?;
    }

    builder.add_binary_with_ldd(agent_bin, "/.stratabox/bin/stratabox-agent")?;
    if Path::new("/lib/ld-linux-aarch64.so.1").exists() {
        if let Ok(ld_bytes) = fs::read("/lib/ld-linux-aarch64.so.1") {
            builder.add_file("/lib/ld-linux-aarch64.so.1", 0o755, &ld_bytes);
        }
    } else if Path::new("/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1").exists() {
        builder.add_symlink(
            "/lib/ld-linux-aarch64.so.1",
            "/usr/lib/aarch64-linux-gnu/ld-linux-aarch64.so.1",
        );
    }

    let (damon_daemon, damon_ctl) =
        build_guest_damon_daemon_scripts(&DamonReclaimConfig::default());
    builder.add_file(
        "/.stratabox/bin/stratabox-damon-reclaimd",
        0o755,
        damon_daemon.as_bytes(),
    );
    builder.add_file(
        "/.stratabox/bin/stratabox-damon-ctl",
        0o755,
        damon_ctl.as_bytes(),
    );

    builder.add_file(
        "/etc/passwd",
        0o644,
        b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/tmp:/bin/sh\n",
    );
    builder.add_file(
        "/etc/group",
        0o644,
        b"root:x:0:\nvideo:x:44:\nrender:x:992:\nnogroup:x:65534:\n",
    );
    builder.add_file(
        "/etc/hosts",
        0o644,
        b"127.0.0.1 localhost stratabox-vm\n::1 localhost\n",
    );
    builder.add_file("/etc/hostname", 0o644, b"stratabox-vm\n");
    let default_resolv = render_resolv_conf(&resolve_default_dns_servers(&[]));
    builder.add_file("/etc/resolv.conf", 0o644, default_resolv.as_bytes());
    builder.add_file(
        "/etc/os-release",
        0o644,
        b"NAME=\"StrataBox VM Linux\"\nID=stratabox\nVERSION_ID=\"7.0\"\nPRETTY_NAME=\"StrataBox Linux 7.0\"\n",
    );
    builder.add_file(
        "/etc/mdev.conf",
        0o644,
        b"null 0:0 666\nzero 0:0 666\nfull 0:0 666\nrandom 0:0 666\nurandom 0:0 666\ntty 0:0 666\nptmx 0:0 666\n",
    );
    builder.add_symlink("/etc/mtab", "/proc/self/mounts");
    builder.add_symlink("/var/run", "/run");

    for (mod_name, mod_bytes) in load_guest_kernel_modules(kernel_path) {
        builder.add_file(&format!("/modules/{mod_name}"), 0o644, &mod_bytes);
    }

    let init_script = render_guest_init_script();
    builder.add_file("/init", 0o755, init_script.as_bytes());

    let raw_cpio = builder.finish();
    let final_bytes = compress_cpio_zstd(&raw_cpio).unwrap_or(raw_cpio);
    cache.lock().insert(key, final_bytes.clone());
    Ok(final_bytes)
}

/// Build a per-sandbox uncompressed SVR4 `newc` CPIO overlay (`< 4 KiB`) containing
/// `/.stratabox/env`, `/.stratabox/net.env`, and `/.stratabox/resolv.conf`.
pub fn build_vm_sandbox_overlay_cpio(
    env: &BTreeMap<String, String>,
    tap: Option<&SandboxTapLink>,
    dns_servers: &[String],
) -> ApiResult<Vec<u8>> {
    build_vm_sandbox_overlay_cpio_with_init_dirs(env, tap, dns_servers, &[])
}

/// Same as [`build_vm_sandbox_overlay_cpio`], additionally writing sanitized `init_dirs` to
/// `/.stratabox/init_dirs` so guest `/init` creates them with `mkdir -p` before launching `aether`.
pub fn build_vm_sandbox_overlay_cpio_with_init_dirs(
    env: &BTreeMap<String, String>,
    tap: Option<&SandboxTapLink>,
    dns_servers: &[String],
    init_dirs: &[String],
) -> ApiResult<Vec<u8>> {
    let mut overlay = CpioInitramfsBuilder::new();
    let sanitized_env = sanitize_container_tenant_env(env);
    if !sanitized_env.is_empty() {
        let env_json = serde_json::to_vec(&sanitized_env).map_err(|e| {
            ApiError::internal(format!("failed serializing VM env map to JSON: {e}"))
        })?;
        overlay.add_file("/.stratabox/env", 0o644, &env_json);
    }
    if let Some(t) = tap {
        let net_env = format!(
            "STRATABOX_GUEST_IP={}\nSTRATABOX_GUEST_PREFIX=30\nSTRATABOX_GATEWAY_IP={}\n",
            t.guest_ip, t.host_ip
        );
        overlay.add_file("/.stratabox/net.env", 0o644, net_env.as_bytes());
    }
    let sanitized_dirs = sanitize_init_dirs(init_dirs);
    if !sanitized_dirs.is_empty() {
        let mut content = sanitized_dirs.join("\n");
        content.push('\n');
        overlay.add_file("/.stratabox/init_dirs", 0o644, content.as_bytes());
    }
    let resolv = render_resolv_conf(dns_servers);
    overlay.add_file("/.stratabox/resolv.conf", 0o644, resolv.as_bytes());
    Ok(overlay.finish())
}

/// Concatenate the cached base `build_vm_initramfs` image with a 4-byte-aligned per-sandbox
/// uncompressed `newc` CPIO overlay.
pub fn build_vm_initrd_with_overlay(
    agent_bin: &Path,
    kernel_path: &Path,
    env: &BTreeMap<String, String>,
    tap: Option<&SandboxTapLink>,
    dns_servers: &[String],
) -> ApiResult<Vec<u8>> {
    build_vm_initrd_with_overlay_and_init_dirs(agent_bin, kernel_path, env, tap, dns_servers, &[])
}

/// Same as [`build_vm_initrd_with_overlay`], additionally embedding `init_dirs` into the
/// per-sandbox initramfs overlay (`/.stratabox/init_dirs`).
pub fn build_vm_initrd_with_overlay_and_init_dirs(
    agent_bin: &Path,
    kernel_path: &Path,
    env: &BTreeMap<String, String>,
    tap: Option<&SandboxTapLink>,
    dns_servers: &[String],
    init_dirs: &[String],
) -> ApiResult<Vec<u8>> {
    let mut combined = build_vm_initramfs(agent_bin, kernel_path)?;
    while !combined.len().is_multiple_of(4) {
        combined.push(0);
    }
    let overlay = build_vm_sandbox_overlay_cpio_with_init_dirs(env, tap, dns_servers, init_dirs)?;
    combined.extend_from_slice(&overlay);
    Ok(combined)
}
