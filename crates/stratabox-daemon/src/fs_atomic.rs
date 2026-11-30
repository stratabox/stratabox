//! Atomic filesystem helpers and writable scratch-directory discovery for `stratabox-daemon`.
//!
//! Bare-metal deployments prefer placing EROFS staging and sandbox work directories on persistent
//! `ext4` (`/var/tmp`) to avoid consuming `tmpfs` memory, whereas restricted container or CI
//! environments often mount `/var/tmp` read-only. [`default_writable_work_base_dir`] honors
//! `STRATABOX_WORK_BASE_DIR` first, probes `/var/tmp` once per process, and falls back to
//! `std::env::temp_dir()`.

use anyhow::{Context, Result};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_storage::fs_util::sha256_file;
use uuid::Uuid;

static VAR_TMP_WRITABLE: OnceLock<bool> = OnceLock::new();

fn probe_dir_writable(dir: &Path) -> bool {
    if !dir.is_dir() {
        return false;
    }
    let probe = dir.join(format!(
        ".stratabox-write-probe-{}-{}",
        std::process::id(),
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(file) => {
            drop(file);
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Return `true` if `/var/tmp` exists and permits creating files in the current environment.
pub fn is_var_tmp_writable() -> bool {
    *VAR_TMP_WRITABLE.get_or_init(|| probe_dir_writable(Path::new("/var/tmp")))
}

/// Resolve the default writable base directory for ephemeral node/cluster/layer scratch work:
/// 1. `STRATABOX_WORK_BASE_DIR` (if set, non-empty, and creatable/writable),
/// 2. `/var/tmp` (preferred on bare-metal hosts so EROFS/whiteout staging stays off `tmpfs`),
/// 3. `std::env::temp_dir()` (automatic fallback when `/var/tmp` is mounted read-only).
pub fn default_writable_work_base_dir() -> PathBuf {
    if let Some(raw) = std::env::var_os("STRATABOX_WORK_BASE_DIR") {
        let candidate = PathBuf::from(raw);
        if !candidate.as_os_str().is_empty()
            && fs::create_dir_all(&candidate).is_ok()
            && probe_dir_writable(&candidate)
        {
            return candidate;
        }
    }
    if is_var_tmp_writable() {
        PathBuf::from("/var/tmp")
    } else {
        std::env::temp_dir()
    }
}

/// Serialize `val` as pretty-printed JSON into a sibling temporary file and `rename(2)` into `path`.
pub fn write_json_atomic<T: Serialize>(path: &Path, val: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = path.with_extension(format!("json.tmp.{}", Uuid::new_v4().simple()));
    let bytes = serde_json::to_vec_pretty(val)?;
    fs::write(&tmp, bytes).with_context(|| format!("failed writing {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("failed renaming {}", path.display()))?;
    Ok(())
}

/// Copy `src` to a sibling temporary file next to `dst` and atomically `rename(2)` into `dst`.
pub fn atomic_copy_file(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp = dst.with_extension(format!("tmp.{}", Uuid::new_v4().simple()));
    fs::copy(src, &tmp)
        .with_context(|| format!("failed copying {} -> {}", src.display(), tmp.display()))?;
    fs::rename(&tmp, dst)
        .with_context(|| format!("failed renaming {} -> {}", tmp.display(), dst.display()))?;
    Ok(())
}

/// Copy `src` into `dst` atomically unless `dst` already has identical byte length and SHA-256.
pub fn atomic_copy_if_different(src: &Path, dst: &Path) -> ApiResult<()> {
    if src == dst {
        return Ok(());
    }
    if dst.is_file() {
        if let (Ok(sm), Ok(dm)) = (fs::metadata(src), fs::metadata(dst)) {
            if sm.len() == dm.len() && sm.len() > 0 {
                if let (Ok(sh), Ok(dh)) = (sha256_file(src), sha256_file(dst)) {
                    if sh == dh {
                        return Ok(());
                    }
                }
            }
        }
    }
    atomic_copy_file(src, dst).map_err(|e| ApiError::internal(format!("{e:#}")))
}

#[cfg(test)]
pub(crate) mod test_elf {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use stratabox_proto::elf::inspect_elf_linkage;

    fn write_elf64_phdr(
        buf: &mut [u8],
        p_type: u32,
        p_offset: u64,
        p_vaddr: u64,
        p_filesz: u64,
        p_memsz: u64,
    ) {
        buf[0..4].copy_from_slice(&p_type.to_le_bytes());
        buf[8..16].copy_from_slice(&p_offset.to_le_bytes());
        buf[16..24].copy_from_slice(&p_vaddr.to_le_bytes());
        buf[32..40].copy_from_slice(&p_filesz.to_le_bytes());
        buf[40..48].copy_from_slice(&p_memsz.to_le_bytes());
    }

    /// Construct a minimal valid ELF64 binary mimicking a musl `static-pie` executable:
    /// `PT_LOAD` + `PT_DYNAMIC` (with only `DT_NULL`), zero `PT_INTERP`, zero `DT_NEEDED`.
    pub(crate) fn write_synthetic_static_elf64(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let phoff = 64u64;
        let phentsize = 56u16;
        let phnum = 2u16;
        let dyn_off = phoff + (phentsize as u64) * (phnum as u64);
        let dyn_len = 16u64;
        let total_len = (dyn_off + dyn_len) as usize;

        let mut img = vec![0u8; total_len];
        img[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[32..40].copy_from_slice(&phoff.to_le_bytes());
        img[54..56].copy_from_slice(&phentsize.to_le_bytes());
        img[56..58].copy_from_slice(&phnum.to_le_bytes());

        write_elf64_phdr(
            &mut img[64..120],
            1,
            0,
            0,
            total_len as u64,
            total_len as u64,
        );
        write_elf64_phdr(&mut img[120..176], 2, dyn_off, dyn_off, dyn_len, dyn_len);

        fs::write(path, &img).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();

        let info = inspect_elf_linkage(path).expect("inspect synthetic static ELF");
        assert!(info.is_elf && info.is_static);
        assert_eq!(info.interpreter, None);
        assert!(info.needed_libs.is_empty());
    }

    /// Construct a minimal valid ELF64 binary mimicking a glibc dynamically-linked executable:
    /// `PT_INTERP = /lib64/ld-linux-x86-64.so.2` and `DT_NEEDED = [libc.so.6, ld-linux-x86-64.so.2]`.
    pub(crate) fn write_synthetic_dynamic_elf64(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        let strtab = b"\0libc.so.6\0ld-linux-x86-64.so.2\0";

        let phoff = 64u64;
        let phentsize = 56u16;
        let phnum = 3u16;
        let interp_off = phoff + (phentsize as u64) * (phnum as u64);
        let strtab_off = (interp_off + interp.len() as u64 + 7) & !7;
        let dyn_off = (strtab_off + strtab.len() as u64 + 7) & !7;
        let dyn_entries: [(i64, u64); 5] = [
            (5, strtab_off),
            (10, strtab.len() as u64),
            (1, 1),
            (1, 11),
            (0, 0),
        ];
        let dyn_len = (dyn_entries.len() * 16) as u64;
        let total_len = (dyn_off + dyn_len) as usize;

        let mut img = vec![0u8; total_len];
        img[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[32..40].copy_from_slice(&phoff.to_le_bytes());
        img[54..56].copy_from_slice(&phentsize.to_le_bytes());
        img[56..58].copy_from_slice(&phnum.to_le_bytes());

        write_elf64_phdr(
            &mut img[64..120],
            1,
            0,
            0,
            total_len as u64,
            total_len as u64,
        );
        write_elf64_phdr(
            &mut img[120..176],
            3,
            interp_off,
            interp_off,
            interp.len() as u64,
            interp.len() as u64,
        );
        write_elf64_phdr(&mut img[176..232], 2, dyn_off, dyn_off, dyn_len, dyn_len);

        img[interp_off as usize..interp_off as usize + interp.len()].copy_from_slice(interp);
        img[strtab_off as usize..strtab_off as usize + strtab.len()].copy_from_slice(strtab);
        for (i, (tag, val)) in dyn_entries.iter().enumerate() {
            let off = dyn_off as usize + i * 16;
            img[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            img[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        }

        fs::write(path, &img).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();

        let info = inspect_elf_linkage(path).expect("inspect synthetic dynamic ELF");
        assert!(info.is_elf && !info.is_static);
        assert_eq!(
            info.interpreter.as_deref(),
            Some(Path::new("/lib64/ld-linux-x86-64.so.2"))
        );
        assert_eq!(info.needed_libs, vec!["libc.so.6", "ld-linux-x86-64.so.2"]);
    }
}
