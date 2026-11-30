//! Pure-Rust ELF64/ELF32 static-linkage & multi-architecture inspection (`is_static_elf_binary`,
//! `is_static_elf_binary_for_arch`) and runtime-first `stratabox-agent` binary discovery.

use std::path::{Path, PathBuf};
pub use stratabox_proto::elf::{
    is_elf_compatible_with_arch, is_static_elf_binary, is_static_elf_binary_for_arch, HostArch,
};
use stratabox_proto::error::{ApiError, ApiResult};

/// Target triple used to compile `stratabox-agent` into a glibc-independent `static-pie` ELF binary
/// on the current host architecture (`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`).
#[cfg(target_arch = "aarch64")]
pub const STATIC_AGENT_TARGET_TRIPLE: &str = "aarch64-unknown-linux-musl";
#[cfg(not(target_arch = "aarch64"))]
pub const STATIC_AGENT_TARGET_TRIPLE: &str = "x86_64-unknown-linux-musl";

/// Return the static `musl` Cargo target triple for `arch`.
pub const fn static_agent_target_triple_for_arch(arch: HostArch) -> &'static str {
    arch.static_musl_target_triple()
}

/// Return the `gnu` Cargo target triple for `arch`.
pub const fn gnu_agent_target_triple_for_arch(arch: HostArch) -> &'static str {
    arch.gnu_target_triple()
}

fn static_agent_build_hint_for_arch(arch: HostArch) -> &'static str {
    match arch {
        HostArch::X86_64 => {
            "CC_x86_64_unknown_linux_musl=gcc cargo build --locked --release --target x86_64-unknown-linux-musl -p stratabox-agent"
        }
        HostArch::Aarch64 => {
            "CC_aarch64_unknown_linux_musl=gcc cargo build --locked --release --target aarch64-unknown-linux-musl -p stratabox-agent"
        }
    }
}

fn infer_cargo_target_root_from_exe_path(exe: &Path) -> Option<PathBuf> {
    let parent = exe.parent()?;
    let parent_name = parent.file_name()?.to_str()?;
    let profile_dir = if matches!(parent_name, "debug" | "release") {
        parent
    } else if matches!(parent_name, "deps" | "examples") {
        let p = parent.parent()?;
        if matches!(p.file_name()?.to_str()?, "debug" | "release") {
            p
        } else {
            return None;
        }
    } else if parent_name == "out" {
        let build_dir = parent.parent()?.parent()?.parent()?;
        if build_dir.file_name()?.to_str()? != "build" {
            return None;
        }
        let p = build_dir.parent()?;
        if matches!(p.file_name()?.to_str()?, "debug" | "release") {
            p
        } else {
            return None;
        }
    } else {
        return None;
    };

    let maybe_target_or_triple = profile_dir.parent()?;
    if maybe_target_or_triple
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.contains("-linux-"))
    {
        maybe_target_or_triple.parent().map(Path::to_path_buf)
    } else {
        Some(maybe_target_or_triple.to_path_buf())
    }
}

fn push_unique_path(list: &mut Vec<PathBuf>, p: PathBuf) {
    if !list.iter().any(|existing| existing == &p) {
        list.push(p);
    }
}

pub(crate) fn resolve_agent_binary_with_ctx(
    explicit_config: Option<&Path>,
    env_agent_bin: Option<&Path>,
    cargo_target_dir: Option<&Path>,
    current_exe: Option<&Path>,
    cwd: Option<&Path>,
    manifest_dir: Option<&Path>,
    include_system_fallbacks: bool,
) -> ApiResult<PathBuf> {
    resolve_agent_binary_for_arch_with_ctx(
        HostArch::current(),
        explicit_config,
        env_agent_bin,
        cargo_target_dir,
        current_exe,
        cwd,
        manifest_dir,
        include_system_fallbacks,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_agent_binary_for_arch_with_ctx(
    arch: HostArch,
    explicit_config: Option<&Path>,
    env_agent_bin: Option<&Path>,
    cargo_target_dir: Option<&Path>,
    current_exe: Option<&Path>,
    cwd: Option<&Path>,
    manifest_dir: Option<&Path>,
    include_system_fallbacks: bool,
) -> ApiResult<PathBuf> {
    if let Some(explicit) = explicit_config {
        if explicit.is_file() {
            return Ok(explicit.to_path_buf());
        }
        return Err(ApiError::internal(format!(
            "configured agent_binary_path {} does not exist",
            explicit.display()
        )));
    }

    if let Some(env_p) = env_agent_bin.filter(|p| !p.as_os_str().is_empty()) {
        if env_p.is_file() {
            if !is_static_elf_binary_for_arch(env_p, arch) {
                tracing::warn!(
                    path = %env_p.display(),
                    ?arch,
                    "STRATABOX_AGENT_BIN is not a statically linked ELF binary for target arch; Alpine/musl and `FROM scratch` images may fail with ENOENT/ENOEXEC"
                );
            }
            return Ok(env_p.to_path_buf());
        }
        tracing::warn!(
            path = %env_p.display(),
            "STRATABOX_AGENT_BIN points to a missing file; falling back to automatic stratabox-agent discovery"
        );
    }

    let mut target_roots = Vec::new();
    if let Some(td) = cargo_target_dir.filter(|p| !p.as_os_str().is_empty()) {
        push_unique_path(&mut target_roots, td.to_path_buf());
    }
    if let Some(exe) = current_exe {
        if let Some(tr) = infer_cargo_target_root_from_exe_path(exe) {
            push_unique_path(&mut target_roots, tr);
        }
    }
    if let Some(c) = cwd {
        push_unique_path(&mut target_roots, c.join("target"));
        for anc in c.ancestors().skip(1) {
            if anc.join("Cargo.toml").is_file() && anc.join("target").is_dir() {
                push_unique_path(&mut target_roots, anc.join("target"));
                break;
            }
        }
    }
    if let Some(ws_root) = manifest_dir
        .and_then(|d| d.parent())
        .and_then(|p| p.parent())
    {
        push_unique_path(&mut target_roots, ws_root.join("target"));
    }

    let musl_triple = static_agent_target_triple_for_arch(arch);
    let gnu_triple = gnu_agent_target_triple_for_arch(arch);
    let mut static_first_candidates = Vec::new();
    for root in &target_roots {
        for triple in [musl_triple, gnu_triple] {
            push_unique_path(
                &mut static_first_candidates,
                root.join(triple).join("release").join("stratabox-agent"),
            );
            push_unique_path(
                &mut static_first_candidates,
                root.join(triple).join("debug").join("stratabox-agent"),
            );
        }
    }

    let mut exe_siblings = Vec::new();
    if let Some(exe) = current_exe {
        if let Some(dir) = exe.parent() {
            push_unique_path(&mut exe_siblings, dir.join("stratabox-agent"));
            if let Some(parent_dir) = dir.parent() {
                push_unique_path(&mut exe_siblings, parent_dir.join("stratabox-agent"));
            }
        }
    }
    for sib in &exe_siblings {
        push_unique_path(&mut static_first_candidates, sib.clone());
    }

    for root in &target_roots {
        push_unique_path(
            &mut static_first_candidates,
            root.join("release").join("stratabox-agent"),
        );
        push_unique_path(
            &mut static_first_candidates,
            root.join("debug").join("stratabox-agent"),
        );
    }

    if include_system_fallbacks {
        for cand in [
            "/usr/local/bin/stratabox-agent",
            "/usr/bin/stratabox-agent",
        ] {
            push_unique_path(&mut static_first_candidates, PathBuf::from(cand));
        }
    }

    for cand in &static_first_candidates {
        if cand.is_file() && is_static_elf_binary_for_arch(cand, arch) {
            return Ok(cand.clone());
        }
    }

    let hint = static_agent_build_hint_for_arch(arch);
    for cand in &static_first_candidates {
        if cand.is_file() && is_elf_compatible_with_arch(cand, arch) {
            tracing::warn!(
                path = %cand.display(),
                "no statically linked stratabox-agent found; falling back to non-static binary (Alpine/musl and `FROM scratch` images will fail with ENOENT). Build static musl agent with: `{hint}`"
            );
            return Ok(cand.clone());
        }
    }

    Err(ApiError::internal(
        "unable to locate 'stratabox-agent' binary; set SandboxRuntimeConfig::agent_binary_path or STRATABOX_AGENT_BIN",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stratabox_proto::elf::{EM_AARCH64, EM_X86_64};

    fn make_elf64(e_machine: u16, interp: Option<&[u8]>) -> Vec<u8> {
        let phoff = 64u64;
        let phentsize = 56u16;
        let phnum = if interp.is_some() { 2u16 } else { 1u16 };
        let payload_off = phoff + (phentsize as u64) * (phnum as u64);
        let interp_len = interp.map_or(0usize, <[u8]>::len);
        let total_len = (payload_off as usize) + interp_len;

        let mut img = vec![0u8; total_len];
        img[0..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[5] = 1;
        img[6] = 1;
        img[16..18].copy_from_slice(&3u16.to_le_bytes());
        img[18..20].copy_from_slice(&e_machine.to_le_bytes());
        img[32..40].copy_from_slice(&phoff.to_le_bytes());
        img[54..56].copy_from_slice(&phentsize.to_le_bytes());
        img[56..58].copy_from_slice(&phnum.to_le_bytes());

        img[64..68].copy_from_slice(&1u32.to_le_bytes());
        img[96..104].copy_from_slice(&(total_len as u64).to_le_bytes());
        img[104..112].copy_from_slice(&(total_len as u64).to_le_bytes());

        if let Some(raw_interp) = interp {
            let p2 = 120usize;
            img[p2..p2 + 4].copy_from_slice(&3u32.to_le_bytes());
            img[p2 + 8..p2 + 16].copy_from_slice(&payload_off.to_le_bytes());
            img[p2 + 32..p2 + 40].copy_from_slice(&(raw_interp.len() as u64).to_le_bytes());
            img[p2 + 40..p2 + 48].copy_from_slice(&(raw_interp.len() as u64).to_le_bytes());
            img[payload_off as usize..].copy_from_slice(raw_interp);
        }
        img
    }

    #[test]
    fn resolves_aarch64_musl_and_gnu_agent_while_skipping_x86_64_binaries() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        let arm_musl = target.join("aarch64-unknown-linux-musl/release/stratabox-agent");
        let arm_gnu = target.join("aarch64-unknown-linux-gnu/release/stratabox-agent");
        let x86_musl = target.join("x86_64-unknown-linux-musl/release/stratabox-agent");
        let host_rel = target.join("release/stratabox-agent");
        let fake_exe = target.join("aarch64-unknown-linux-gnu/release/stratabox-daemon");

        for p in [&arm_musl, &arm_gnu, &x86_musl, &host_rel, &fake_exe] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        std::fs::write(&x86_musl, make_elf64(EM_X86_64, None)).unwrap();
        std::fs::write(&host_rel, make_elf64(EM_X86_64, None)).unwrap();
        std::fs::write(
            &fake_exe,
            make_elf64(EM_AARCH64, Some(b"/lib/ld-linux-aarch64.so.1\0")),
        )
        .unwrap();
        std::fs::write(&arm_musl, make_elf64(EM_AARCH64, None)).unwrap();

        let picked_arm = resolve_agent_binary_for_arch_with_ctx(
            HostArch::Aarch64,
            None,
            None,
            None,
            Some(&fake_exe),
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(picked_arm, arm_musl);

        let picked_x86 = resolve_agent_binary_for_arch_with_ctx(
            HostArch::X86_64,
            None,
            None,
            Some(&target),
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(picked_x86, x86_musl);

        // When aarch64 musl is absent, aarch64 gnu dynamic fallback wins over x86_64 binaries.
        std::fs::remove_file(&arm_musl).unwrap();
        std::fs::write(
            &arm_gnu,
            make_elf64(EM_AARCH64, Some(b"/lib/ld-linux-aarch64.so.1\0")),
        )
        .unwrap();
        let picked_arm_gnu = resolve_agent_binary_for_arch_with_ctx(
            HostArch::Aarch64,
            None,
            None,
            Some(&target),
            None,
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(picked_arm_gnu, arm_gnu);
    }
}
