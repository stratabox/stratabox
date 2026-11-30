//! Pure-Rust ELF64/ELF32 static vs dynamic linkage inspector, `EM_X86_64` / `EM_AARCH64`
//! architecture validation, and rootfs executability checks.
//!
//! Shared from `stratabox_proto::elf` so host crates (`stratabox-runtime`) and the statically
//! linked musl guest binary (`stratabox-agent`) reuse a single implementation without pulling
//! guest-daemon dependencies into host crates.

pub use stratabox_proto::elf::{
    elf_interpreter_path, inspect_elf_linkage, inspect_elf_machine, is_elf_compatible_with_arch,
    is_executable_runnable_for_arch, is_executable_runnable_in_current_rootfs,
    is_static_elf_binary, is_static_elf_binary_for_arch, validate_elf_arch, ElfLinkageInfo,
    HostArch, EM_AARCH64, EM_NONE, EM_X86_64,
};
