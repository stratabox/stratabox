//! Guest Linux kernel release detection and `vermagic`-guarded `.ko` module loading & caching.

mod release;

pub use release::{
    parse_kernel_release_from_image, parse_kernel_release_from_modules_txt,
    parse_module_vermagic_release,
};

use self::release::extract_release_from_filename;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::sync::OnceLock;
use std::time::SystemTime;

type KernelModuleList = Vec<(String, Vec<u8>)>;
type KernelModuleCacheKey = (PathBuf, Option<SystemTime>, String);

/// Ordered guest kernel module candidates (`(initramfs_filename, relative_path_under_kernel_dir)`).
pub const GUEST_MODULE_CANDIDATES: &[(&str, &str)] = &[
    ("vsock.ko", "net/vmw_vsock/vsock.ko"),
    (
        "vmw_vsock_virtio_transport_common.ko",
        "net/vmw_vsock/vmw_vsock_virtio_transport_common.ko",
    ),
    (
        "vmw_vsock_virtio_transport.ko",
        "net/vmw_vsock/vmw_vsock_virtio_transport.ko",
    ),
    ("nd_btt.ko", "drivers/nvdimm/nd_btt.ko"),
    ("nd_pmem.ko", "drivers/nvdimm/nd_pmem.ko"),
    ("nd_virtio.ko", "drivers/nvdimm/nd_virtio.ko"),
    ("virtio_pmem.ko", "drivers/nvdimm/virtio_pmem.ko"),
    ("dax_pmem.ko", "drivers/dax/dax_pmem.ko"),
    ("erofs.ko", "fs/erofs/erofs.ko"),
    ("overlay.ko", "fs/overlayfs/overlay.ko"),
    ("virtio_dma_buf.ko", "drivers/virtio/virtio_dma_buf.ko"),
    ("virtio-gpu.ko", "drivers/gpu/drm/virtio/virtio-gpu.ko"),
    ("damon.ko", "mm/damon/damon.ko"),
    ("damon_vaddr.ko", "mm/damon/damon_vaddr.ko"),
    ("damon_paddr.ko", "mm/damon/damon_paddr.ko"),
    ("damon_sysfs.ko", "mm/damon/damon_sysfs.ko"),
    ("damon_reclaim.ko", "mm/damon/damon_reclaim.ko"),
];

static KERNEL_MODULES_CACHE: OnceLock<Mutex<BTreeMap<KernelModuleCacheKey, KernelModuleList>>> =
    OnceLock::new();

fn sibling_dirs_for_kernel(kernel_path: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen_canon = BTreeSet::new();

    let direct_parent = kernel_path.parent().map(|p| {
        if p.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            p.to_path_buf()
        }
    });
    if let Some(dir) = direct_parent {
        let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if seen_canon.insert(canon) {
            dirs.push(dir);
        }
    }

    if let Ok(canon_kernel) = fs::canonicalize(kernel_path) {
        if let Some(parent) = canon_kernel.parent() {
            let dir = parent.to_path_buf();
            let canon = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
            if seen_canon.insert(canon) {
                dirs.push(dir);
            }
        }
    }

    dirs
}

fn decompress_zst_file(zst_path: &Path) -> Option<Vec<u8>> {
    let cmd_out = StdCommand::new("zstd")
        .args(["-d", "-q", "-c"])
        .arg(zst_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if cmd_out.status.success() && !cmd_out.stdout.is_empty() {
        Some(cmd_out.stdout)
    } else {
        None
    }
}

fn read_kernel_module_file(path: &Path) -> Option<Vec<u8>> {
    if path.extension().and_then(|e| e.to_str()) == Some("zst") {
        if path.is_file() {
            return decompress_zst_file(path);
        }
        return None;
    }
    if path.is_file() {
        return fs::read(path).ok().filter(|b| !b.is_empty());
    }
    let zst = PathBuf::from(format!("{}.zst", path.display()));
    if zst.is_file() {
        return decompress_zst_file(&zst);
    }
    None
}

fn normalize_module_short_name(raw_entry: &str) -> Option<String> {
    let file_name = Path::new(raw_entry).file_name()?.to_str()?;
    let stripped = file_name.strip_suffix(".zst").unwrap_or(file_name);
    if stripped.ends_with(".ko") && stripped.len() > 3 && !stripped.contains('/') {
        Some(stripped.to_string())
    } else {
        None
    }
}

fn parse_modules_txt_entries(content: &str) -> Vec<String> {
    let mut entries = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.contains('=') {
            continue;
        }
        if let Some(tok) = trimmed.split_whitespace().next() {
            if tok.ends_with(".ko") || tok.ends_with(".ko.zst") {
                entries.push(tok.to_string());
            }
        }
    }
    entries
}

fn detect_release_from_sibling_modules_dir(modules_dir: &Path) -> Option<String> {
    let rd = fs::read_dir(modules_dir).ok()?;
    let mut ko_paths: Vec<PathBuf> = rd
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".ko") || n.ends_with(".ko.zst"))
        })
        .collect();
    ko_paths.sort();

    for p in ko_paths {
        if let Some(bytes) = read_kernel_module_file(&p) {
            if let Some(rel) = parse_module_vermagic_release(&bytes) {
                return Some(rel);
            }
        }
    }
    None
}

/// Detect the guest Linux kernel release string for `kernel_path` without falling back to host `uname -r`.
pub fn detect_guest_kernel_release(kernel_path: &Path) -> Option<String> {
    if let Some(rel) = extract_release_from_filename(kernel_path) {
        return Some(rel);
    }

    if let Ok(canon) = fs::canonicalize(kernel_path) {
        if let Some(rel) = extract_release_from_filename(&canon) {
            return Some(rel);
        }
    }

    if let Some(rel) = parse_kernel_release_from_image(kernel_path) {
        return Some(rel);
    }

    let sibling_dirs = sibling_dirs_for_kernel(kernel_path);
    for dir in &sibling_dirs {
        let manifest = dir.join("modules.txt");
        if manifest.is_file() {
            if let Ok(text) = fs::read_to_string(&manifest) {
                if let Some(rel) = parse_kernel_release_from_modules_txt(&text) {
                    return Some(rel);
                }
            }
        }
    }

    for dir in &sibling_dirs {
        let mod_dir = dir.join("modules");
        if mod_dir.is_dir() {
            if let Some(rel) = detect_release_from_sibling_modules_dir(&mod_dir) {
                return Some(rel);
            }
        }
    }

    None
}

/// Resolve the guest kernel release string for `kernel_path`, falling back to host `uname -r`
/// only as a last resort with a warning log.
pub fn resolve_guest_kernel_release(kernel_path: &Path) -> String {
    if let Some(rel) = detect_guest_kernel_release(kernel_path) {
        return rel;
    }
    let fallback = host_uname_release();
    tracing::warn!(
        kernel = %kernel_path.display(),
        fallback_release = %fallback,
        "could not determine guest kernel release from filename, kernel image, or sibling modules metadata; falling back to host uname -r"
    );
    fallback
}

fn accept_sibling_module_for_release(short_name: &str, bytes: &[u8], expected_kver: &str) -> bool {
    if let Some(mod_ver) = parse_module_vermagic_release(bytes) {
        if mod_ver != expected_kver {
            tracing::warn!(
                module = short_name,
                module_vermagic = %mod_ver,
                guest_kernel_release = %expected_kver,
                "skipping sibling kernel module with mismatched vermagic"
            );
            return false;
        }
    }
    true
}

/// Load uncompressed guest `.ko` modules for `kernel_path` using both any sibling pre-staged
/// `modules/` directory and `{system_modules_root}/{kver}/kernel/`.
pub fn load_guest_kernel_modules_with_system_root(
    kernel_path: &Path,
    system_modules_root: &Path,
) -> Vec<(String, Vec<u8>)> {
    let kver = resolve_guest_kernel_release(kernel_path);
    load_guest_kernel_modules_for_release(kernel_path, &kver, system_modules_root)
}

fn load_guest_kernel_modules_for_release(
    kernel_path: &Path,
    kver: &str,
    system_modules_root: &Path,
) -> Vec<(String, Vec<u8>)> {
    let sibling_dirs = sibling_dirs_for_kernel(kernel_path);
    let mod_base = system_modules_root.join(kver).join("kernel");

    let mut out = Vec::new();
    let mut loaded_names = BTreeSet::new();

    for dir in &sibling_dirs {
        let sib_mod_dir = dir.join("modules");
        let manifest = dir.join("modules.txt");
        if !sib_mod_dir.is_dir() || !manifest.is_file() {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&manifest) {
            for entry in parse_modules_txt_entries(&text) {
                let Some(short_name) = normalize_module_short_name(&entry) else {
                    continue;
                };
                if loaded_names.contains(&short_name) {
                    continue;
                }
                let direct_path = sib_mod_dir.join(&entry);
                let flat_path = sib_mod_dir.join(&short_name);
                let bytes = read_kernel_module_file(&direct_path)
                    .or_else(|| read_kernel_module_file(&flat_path));
                if let Some(bytes) = bytes {
                    if accept_sibling_module_for_release(&short_name, &bytes, kver) {
                        loaded_names.insert(short_name.clone());
                        out.push((short_name, bytes));
                    }
                }
            }
        }
    }

    for &(short_name, rel_no_ext) in GUEST_MODULE_CANDIDATES {
        if loaded_names.contains(short_name) {
            continue;
        }

        let mut loaded_from_sibling = false;
        for dir in &sibling_dirs {
            let sib_candidate = dir.join("modules").join(short_name);
            if let Some(bytes) = read_kernel_module_file(&sib_candidate) {
                if accept_sibling_module_for_release(short_name, &bytes, kver) {
                    loaded_names.insert(short_name.to_string());
                    out.push((short_name.to_string(), bytes));
                    loaded_from_sibling = true;
                    break;
                }
            }
        }
        if loaded_from_sibling {
            continue;
        }

        let sys_candidate = mod_base.join(rel_no_ext);
        if let Some(bytes) = read_kernel_module_file(&sys_candidate) {
            loaded_names.insert(short_name.to_string());
            out.push((short_name.to_string(), bytes));
        }
    }

    for dir in &sibling_dirs {
        let sib_mod_dir = dir.join("modules");
        let Ok(rd) = fs::read_dir(&sib_mod_dir) else {
            continue;
        };
        let mut extra_paths: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|ent| ent.path()))
            .filter(|p| p.is_file())
            .collect();
        extra_paths.sort();

        for p in extra_paths {
            let Some(file_name) = p.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(short_name) = normalize_module_short_name(file_name) else {
                continue;
            };
            if loaded_names.contains(&short_name) {
                continue;
            }
            if let Some(bytes) = read_kernel_module_file(&p) {
                if accept_sibling_module_for_release(&short_name, &bytes, kver) {
                    loaded_names.insert(short_name.clone());
                    out.push((short_name, bytes));
                }
            }
        }
    }

    out
}

/// Load (and cache) uncompressed guest `.ko` kernel modules matching `kernel_path`.
pub fn load_guest_kernel_modules(kernel_path: &Path) -> Vec<(String, Vec<u8>)> {
    let kver = resolve_guest_kernel_release(kernel_path);
    let mtime = fs::metadata(kernel_path)
        .ok()
        .and_then(|m| m.modified().ok());
    let cache_key = (kernel_path.to_path_buf(), mtime, kver.clone());

    let cache = KERNEL_MODULES_CACHE.get_or_init(|| Mutex::new(BTreeMap::new()));
    if let Some(existing) = cache.lock().get(&cache_key) {
        return existing.clone();
    }

    let out = load_guest_kernel_modules_for_release(kernel_path, &kver, Path::new("/lib/modules"));
    cache.lock().insert(cache_key, out.clone());
    out
}

pub(crate) fn host_uname_release() -> String {
    unsafe {
        let mut uts: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut uts) == 0 {
            let cstr = std::ffi::CStr::from_ptr(uts.release.as_ptr());
            return cstr.to_string_lossy().into_owned();
        }
    }
    "7.0.0-43-generic".to_string()
}
