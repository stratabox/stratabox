//! Pure-Rust ELF64/ELF32 static vs dynamic linkage inspector, `EM_X86_64` / `EM_AARCH64`
//! architecture validation, and rootfs executability checks.
//!
//! Parses ELF headers directly rather than invoking `ldd`, avoiding process spawns, untrusted
//! dynamic-linker execution hazards, and locale-dependent output formatting. Keeping this parser
//! dependency-free in `stratabox-proto` allows both host crates and the statically linked guest
//! agent (`stratabox-agent`) to share a single multi-architecture implementation.

mod runnable;
#[cfg(test)]
mod tests;

pub use runnable::{
    elf_interpreter_path, is_elf_compatible_with_arch, is_executable_runnable_for_arch,
    is_executable_runnable_in_current_rootfs, is_static_elf_binary, is_static_elf_binary_for_arch,
    validate_elf_arch,
};

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub(super) const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub(super) const ELFCLASS32: u8 = 1;
pub(super) const ELFCLASS64: u8 = 2;
pub(super) const ELFDATA2LSB: u8 = 1;

/// ELF `e_machine` value indicating no specific machine (`0`, used in synthetic test headers).
pub const EM_NONE: u16 = 0;
/// ELF `e_machine` value for AMD/Intel 64-bit x86-64 (`62`).
pub const EM_X86_64: u16 = 62;
/// ELF `e_machine` value for ARM 64-bit AArch64 (`183`).
pub const EM_AARCH64: u16 = 183;

pub(super) const PT_LOAD: u32 = 1;
pub(super) const PT_DYNAMIC: u32 = 2;
pub(super) const PT_INTERP: u32 = 3;

const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;

/// Supported 64-bit Linux host/guest CPU architectures (`x86_64` and `aarch64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HostArch {
    X86_64,
    Aarch64,
}

impl HostArch {
    /// Returns the native [`HostArch`] of the compilation target.
    pub const fn current() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::X86_64
        }
    }

    /// ELF `e_machine` identifier (`EM_X86_64 = 62` or `EM_AARCH64 = 183`).
    pub const fn elf_machine(self) -> u16 {
        match self {
            Self::X86_64 => EM_X86_64,
            Self::Aarch64 => EM_AARCH64,
        }
    }

    /// Map an ELF `e_machine` value (`62` or `183`) to [`HostArch`].
    pub const fn from_elf_machine(e_machine: u16) -> Option<Self> {
        match e_machine {
            EM_X86_64 => Some(Self::X86_64),
            EM_AARCH64 => Some(Self::Aarch64),
            _ => None,
        }
    }

    /// Rust static `musl` target triple for `stratabox-agent`.
    pub const fn static_musl_target_triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-musl",
            Self::Aarch64 => "aarch64-unknown-linux-musl",
        }
    }

    /// Rust `gnu` target triple for this Linux architecture.
    pub const fn gnu_target_triple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-unknown-linux-gnu",
            Self::Aarch64 => "aarch64-unknown-linux-gnu",
        }
    }

    /// Debian/Ubuntu multiarch library directory tuple (`x86_64-linux-gnu` or `aarch64-linux-gnu`).
    pub const fn multiarch_lib_tuple(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64-linux-gnu",
            Self::Aarch64 => "aarch64-linux-gnu",
        }
    }

    /// Canonical glibc `PT_INTERP` dynamic linker path for this architecture.
    pub const fn dynamic_linker_path(self) -> &'static str {
        match self {
            Self::X86_64 => "/lib64/ld-linux-x86-64.so.2",
            Self::Aarch64 => "/lib/ld-linux-aarch64.so.1",
        }
    }

    /// Canonical OCI Image Specification `platform.architecture` string (`amd64` or `arm64`).
    pub const fn oci_arch(self) -> &'static str {
        match self {
            Self::X86_64 => "amd64",
            Self::Aarch64 => "arm64",
        }
    }

    /// Canonical QEMU system emulator binary name (`qemu-system-x86_64` or `qemu-system-aarch64`).
    pub const fn qemu_binary_name(self) -> &'static str {
        match self {
            Self::X86_64 => "qemu-system-x86_64",
            Self::Aarch64 => "qemu-system-aarch64",
        }
    }

    /// Default absolute path to the QEMU system emulator binary on Linux hosts.
    pub const fn default_qemu_binary(self) -> &'static str {
        match self {
            Self::X86_64 => "/usr/bin/qemu-system-x86_64",
            Self::Aarch64 => "/usr/bin/qemu-system-aarch64",
        }
    }
}

/// Parsed dynamic-linker and architecture metadata from an ELF executable or shared object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfLinkageInfo {
    /// Whether the file begins with `\x7fELF`.
    pub is_elf: bool,
    /// Raw ELF `e_machine` header field (`62` for `EM_X86_64`, `183` for `EM_AARCH64`, `0` if non-ELF or unset).
    pub e_machine: u16,
    /// Path in `PT_INTERP` (e.g. `/lib64/ld-linux-x86-64.so.2` or `/lib/ld-linux-aarch64.so.1`), or `None` for static/static-pie binaries.
    pub interpreter: Option<PathBuf>,
    /// Shared library SONAMEs declared via `DT_NEEDED` in `PT_DYNAMIC`.
    pub needed_libs: Vec<String>,
    /// `true` iff `is_elf && interpreter.is_none() && needed_libs.is_empty()`.
    pub is_static: bool,
}

impl ElfLinkageInfo {
    /// Recognized [`HostArch`] (`X86_64` for `62`, `Aarch64` for `183`), if any.
    pub const fn arch(&self) -> Option<HostArch> {
        if self.is_elf {
            HostArch::from_elf_machine(self.e_machine)
        } else {
            None
        }
    }

    /// Strict `e_machine` equality check (`true` iff `self.is_elf && self.e_machine == arch.elf_machine()`).
    pub const fn matches_arch(&self, arch: HostArch) -> bool {
        self.is_elf && self.e_machine == arch.elf_machine()
    }

    /// Returns `true` when `self` is an ELF binary matching `arch` (or `e_machine == EM_NONE` in
    /// synthetic test binaries), rejecting foreign-architecture binaries (`EM_X86_64` vs `EM_AARCH64`).
    pub const fn is_compatible_with_arch(&self, arch: HostArch) -> bool {
        self.is_elf && (self.e_machine == EM_NONE || self.e_machine == arch.elf_machine())
    }
}

#[derive(Clone, Copy)]
struct LoadSegment {
    vaddr: u64,
    memsz: u64,
    offset: u64,
    filesz: u64,
}

/// Inspect an executable on disk and extract its ELF `e_machine`, interpreter (`PT_INTERP`), and `DT_NEEDED` libraries.
pub fn inspect_elf_linkage(path: &Path) -> io::Result<ElfLinkageInfo> {
    let mut file = File::open(path)?;
    let mut ident = [0u8; 64];
    let n = file.read(&mut ident)?;
    if n < 52 || ident[..4] != ELF_MAGIC {
        return Ok(ElfLinkageInfo {
            is_elf: false,
            e_machine: EM_NONE,
            interpreter: None,
            needed_libs: Vec::new(),
            is_static: false,
        });
    }

    let class = ident[4];
    let endian = ident[5];
    if endian != ELFDATA2LSB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported big-endian ELF header",
        ));
    }

    match class {
        ELFCLASS64 => inspect_elf64(&mut file, &ident, n),
        ELFCLASS32 => inspect_elf32(&mut file, &ident),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown ELF EI_CLASS",
        )),
    }
}

/// Read the little-endian ELF `e_machine` field (`Some(62)` on `x86_64`, `Some(183)` on `aarch64`,
/// or `None` for non-ELF files).
pub fn inspect_elf_machine(path: &Path) -> io::Result<Option<u16>> {
    let mut file = File::open(path)?;
    let mut hdr = [0u8; 20];
    let n = file.read(&mut hdr)?;
    if n < 20 || hdr[..4] != ELF_MAGIC {
        return Ok(None);
    }
    if hdr[5] != ELFDATA2LSB {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported big-endian ELF header",
        ));
    }
    Ok(Some(u16::from_le_bytes([hdr[18], hdr[19]])))
}

fn raw_bytes_to_path_buf(raw: &[u8]) -> PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(raw))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(raw).into_owned())
    }
}

fn inspect_elf64(file: &mut File, hdr: &[u8; 64], read_len: usize) -> io::Result<ElfLinkageInfo> {
    if read_len < 64 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "truncated ELF64 header",
        ));
    }
    let e_machine = u16::from_le_bytes(hdr[18..20].try_into().unwrap());
    let phoff = u64::from_le_bytes(hdr[32..40].try_into().unwrap());
    let phentsize = u16::from_le_bytes(hdr[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(hdr[56..58].try_into().unwrap()) as usize;

    if phoff == 0 || phnum == 0 || phentsize < 56 || phnum > 4096 {
        return Ok(ElfLinkageInfo {
            is_elf: true,
            e_machine,
            interpreter: None,
            needed_libs: Vec::new(),
            is_static: true,
        });
    }

    let Some(ph_total) = phentsize.checked_mul(phnum) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ELF64 program header table size overflow",
        ));
    };
    file.seek(SeekFrom::Start(phoff))?;
    let mut ph_buf = vec![0u8; ph_total];
    file.read_exact(&mut ph_buf)?;

    let mut loads = Vec::new();
    let mut interp_range: Option<(u64, usize)> = None;
    let mut dynamic_range: Option<(u64, usize)> = None;

    for i in 0..phnum {
        let ent = &ph_buf[i * phentsize..(i + 1) * phentsize];
        let p_type = u32::from_le_bytes(ent[0..4].try_into().unwrap());
        let p_offset = u64::from_le_bytes(ent[8..16].try_into().unwrap());
        let p_vaddr = u64::from_le_bytes(ent[16..24].try_into().unwrap());
        let p_filesz = u64::from_le_bytes(ent[32..40].try_into().unwrap());
        let p_memsz = u64::from_le_bytes(ent[40..48].try_into().unwrap());

        match p_type {
            PT_LOAD => loads.push(LoadSegment {
                vaddr: p_vaddr,
                memsz: p_memsz,
                offset: p_offset,
                filesz: p_filesz,
            }),
            PT_INTERP if p_filesz > 0 && p_filesz <= 4096 => {
                interp_range = Some((p_offset, p_filesz as usize));
            }
            PT_DYNAMIC if (16..=4 * 1024 * 1024).contains(&p_filesz) => {
                dynamic_range = Some((p_offset, p_filesz as usize));
            }
            _ => {}
        }
    }

    let interpreter = if let Some((off, len)) = interp_range {
        file.seek(SeekFrom::Start(off))?;
        let mut raw = vec![0u8; len];
        file.read_exact(&mut raw)?;
        if let Some(nul) = raw.iter().position(|&b| b == 0) {
            raw.truncate(nul);
        }
        if raw.is_empty() {
            None
        } else {
            Some(raw_bytes_to_path_buf(&raw))
        }
    } else {
        None
    };

    let mut needed_libs = Vec::new();
    if let Some((dyn_off, dyn_len)) = dynamic_range {
        file.seek(SeekFrom::Start(dyn_off))?;
        let mut dyn_buf = vec![0u8; dyn_len];
        file.read_exact(&mut dyn_buf)?;

        let mut needed_offsets = Vec::new();
        let mut strtab_vaddr: Option<u64> = None;
        let mut strsz: usize = 0;

        for chunk in dyn_buf.as_chunks::<16>().0 {
            let d_tag = i64::from_le_bytes(chunk[0..8].try_into().unwrap());
            let d_val = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
            match d_tag {
                DT_NULL => break,
                DT_NEEDED => needed_offsets.push(d_val as usize),
                DT_STRTAB => strtab_vaddr = Some(d_val),
                DT_STRSZ => strsz = (d_val as usize).min(4 * 1024 * 1024),
                _ => {}
            }
        }

        if !needed_offsets.is_empty() {
            if let Some(file_off) = strtab_vaddr.and_then(|v| vaddr_to_file_offset(v, &loads)) {
                let read_sz = if strsz > 0 { strsz } else { 64 * 1024 };
                file.seek(SeekFrom::Start(file_off))?;
                let mut strtab = vec![0u8; read_sz];
                let got = file.read(&mut strtab)?;
                strtab.truncate(got);
                for off in needed_offsets {
                    if off < strtab.len() {
                        let tail = &strtab[off..];
                        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                        let name = String::from_utf8_lossy(&tail[..end]).into_owned();
                        if !name.is_empty() {
                            needed_libs.push(name);
                        }
                    } else {
                        needed_libs.push(format!("<needed@{off}>"));
                    }
                }
            } else {
                for off in needed_offsets {
                    needed_libs.push(format!("<needed@{off}>"));
                }
            }
        }
    }

    let is_static = interpreter.is_none() && needed_libs.is_empty();
    Ok(ElfLinkageInfo {
        is_elf: true,
        e_machine,
        interpreter,
        needed_libs,
        is_static,
    })
}

fn inspect_elf32(file: &mut File, hdr: &[u8; 64]) -> io::Result<ElfLinkageInfo> {
    let e_machine = u16::from_le_bytes(hdr[18..20].try_into().unwrap());
    let phoff = u32::from_le_bytes(hdr[28..32].try_into().unwrap()) as u64;
    let phentsize = u16::from_le_bytes(hdr[42..44].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(hdr[44..46].try_into().unwrap()) as usize;

    if phoff == 0 || phnum == 0 || phentsize < 32 || phnum > 4096 {
        return Ok(ElfLinkageInfo {
            is_elf: true,
            e_machine,
            interpreter: None,
            needed_libs: Vec::new(),
            is_static: true,
        });
    }

    let Some(ph_total) = phentsize.checked_mul(phnum) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ELF32 program header table size overflow",
        ));
    };
    file.seek(SeekFrom::Start(phoff))?;
    let mut ph_buf = vec![0u8; ph_total];
    file.read_exact(&mut ph_buf)?;

    let mut interpreter = None;
    let mut has_dynamic_needed = false;

    for i in 0..phnum {
        let ent = &ph_buf[i * phentsize..(i + 1) * phentsize];
        let p_type = u32::from_le_bytes(ent[0..4].try_into().unwrap());
        let p_offset = u32::from_le_bytes(ent[4..8].try_into().unwrap()) as u64;
        let p_filesz = u32::from_le_bytes(ent[16..20].try_into().unwrap()) as usize;
        if p_type == PT_INTERP && p_filesz > 0 && p_filesz <= 4096 {
            file.seek(SeekFrom::Start(p_offset))?;
            let mut raw = vec![0u8; p_filesz];
            file.read_exact(&mut raw)?;
            if let Some(nul) = raw.iter().position(|&b| b == 0) {
                raw.truncate(nul);
            }
            if !raw.is_empty() {
                interpreter = Some(raw_bytes_to_path_buf(&raw));
            }
        } else if p_type == PT_DYNAMIC && (8..=1024 * 1024).contains(&p_filesz) {
            file.seek(SeekFrom::Start(p_offset))?;
            let mut dyn_buf = vec![0u8; p_filesz];
            file.read_exact(&mut dyn_buf)?;
            for chunk in dyn_buf.as_chunks::<8>().0 {
                let tag = i32::from_le_bytes(chunk[0..4].try_into().unwrap()) as i64;
                if tag == DT_NULL {
                    break;
                }
                if tag == DT_NEEDED {
                    has_dynamic_needed = true;
                }
            }
        }
    }

    let needed_libs = if has_dynamic_needed {
        vec!["<elf32-dt-needed>".to_string()]
    } else {
        Vec::new()
    };
    let is_static = interpreter.is_none() && needed_libs.is_empty();
    Ok(ElfLinkageInfo {
        is_elf: true,
        e_machine,
        interpreter,
        needed_libs,
        is_static,
    })
}

fn vaddr_to_file_offset(vaddr: u64, loads: &[LoadSegment]) -> Option<u64> {
    for seg in loads {
        let end = seg.vaddr.saturating_add(seg.filesz.max(seg.memsz));
        if vaddr >= seg.vaddr && vaddr < end {
            let delta = vaddr - seg.vaddr;
            if delta < seg.filesz {
                return Some(seg.offset + delta);
            }
        }
    }
    None
}
