//! Architecture validation, static-linkage predicates, and zero-fork shebang/`PT_INTERP`
//! rootfs executability probes.

use super::{inspect_elf_linkage, ElfLinkageInfo, HostArch, ELF_MAGIC};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[cfg(unix)]
const POSIX_X_OK: std::ffi::c_int = 1;

#[cfg(unix)]
extern "C" {
    fn access(pathname: *const std::ffi::c_char, mode: std::ffi::c_int) -> std::ffi::c_int;
}

/// Strictly validate that `path` is a little-endian ELF binary whose `e_machine` matches `expected`
/// (`EM_X86_64 = 62` or `EM_AARCH64 = 183`).
pub fn validate_elf_arch(path: &Path, expected: HostArch) -> io::Result<ElfLinkageInfo> {
    let info = inspect_elf_linkage(path)?;
    if !info.is_elf {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} is not an ELF binary", path.display()),
        ));
    }
    if info.e_machine != expected.elf_machine() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "ELF architecture mismatch in {}: expected {:?} (e_machine={}), got e_machine={}",
                path.display(),
                expected,
                expected.elf_machine(),
                info.e_machine
            ),
        ));
    }
    Ok(info)
}

/// Returns `true` if `path` is a statically linked ELF binary (`PT_INTERP == None` and `DT_NEEDED == []`).
pub fn is_static_elf_binary(path: &Path) -> bool {
    inspect_elf_linkage(path)
        .map(|info| info.is_static)
        .unwrap_or(false)
}

/// Returns `true` if `path` is a statically linked ELF binary compatible with `expected`.
pub fn is_static_elf_binary_for_arch(path: &Path, expected: HostArch) -> bool {
    inspect_elf_linkage(path)
        .map(|info| info.is_static && info.is_compatible_with_arch(expected))
        .unwrap_or(false)
}

/// Returns `true` if `path` is an ELF binary compatible with `expected` (or a non-ELF script).
pub fn is_elf_compatible_with_arch(path: &Path, expected: HostArch) -> bool {
    inspect_elf_linkage(path)
        .map(|info| !info.is_elf || info.is_compatible_with_arch(expected))
        .unwrap_or(false)
}

/// Returns the ELF dynamic loader (`PT_INTERP`) required by `path`, if any.
pub fn elf_interpreter_path(path: &Path) -> Option<PathBuf> {
    inspect_elf_linkage(path).ok().and_then(|i| i.interpreter)
}

/// Fast zero-fork check testing whether `path` can be launched by `execve(2)` inside the current
/// root filesystem on [`HostArch::current`] (verifies `X_OK`, `e_machine` compatibility, shebang
/// interpreter availability, and ELF `PT_INTERP` presence).
pub fn is_executable_runnable_in_current_rootfs(path: &Path) -> bool {
    is_executable_runnable_for_arch(path, HostArch::current())
}

/// Architecture-parameterized variant of [`is_executable_runnable_in_current_rootfs`].
pub fn is_executable_runnable_for_arch(path: &Path, expected: HostArch) -> bool {
    is_executable_runnable_depth(path, expected, 0)
}

fn check_posix_x_ok(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        // SAFETY: `c_path` is a valid NUL-terminated C string; `access` does not retain the pointer.
        unsafe { access(c_path.as_ptr(), POSIX_X_OK) == 0 }
    }
    #[cfg(not(unix))]
    {
        path.is_file()
    }
}

fn is_executable_runnable_depth(path: &Path, expected: HostArch, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || !check_posix_x_ok(path) {
        return false;
    }

    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut head = [0u8; 256];
    let Ok(n) = f.read(&mut head) else {
        return false;
    };
    if n >= 2 && head[0] == b'#' && head[1] == b'!' {
        let line_end = head[2..n]
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
            .map(|i| i + 2)
            .unwrap_or(n);
        let shebang = String::from_utf8_lossy(&head[2..line_end]);
        let mut parts = shebang.split_whitespace();
        let Some(interp) = parts.next() else {
            return false;
        };
        return is_executable_runnable_depth(Path::new(interp), expected, depth + 1);
    }

    if n >= 4 && head[..4] == ELF_MAGIC {
        drop(f);
        let Ok(info) = inspect_elf_linkage(path) else {
            return false;
        };
        if !info.is_compatible_with_arch(expected) {
            return false;
        }
        if let Some(interp) = info.interpreter {
            if !is_executable_runnable_depth(&interp, expected, depth + 1) {
                return false;
            }
        }
    }
    true
}
