//! Static `stratabox-agent` discovery and fallback selection across Cargo target roots and system paths.

#[cfg(test)]
pub(crate) use super::agent_build::{is_trusted_binary_owner_for_euid, is_verified_static_elf};
pub(crate) use super::agent_build::{
    copy_executable, find_first_existing, infer_cargo_target_root_from_exe_path,
    infer_release_profile_from_exe_path, is_stratabox_workspace_root,
    is_trusted_auto_candidate_for_arch, is_verified_static_elf_for_arch,
    normalize_owned_cargo_output_permissions, resolve_workspace_root, warn_if_dynamic_agent,
};
pub use super::agent_build::{
    ensure_static_agent_binary, gnu_agent_target_for_arch, locate_static_shell_binary,
    stage_protected_static_shell, static_agent_cargo_cmd_for_arch, static_agent_target_for_arch,
    STATIC_AGENT_BUILD_HINT, STATIC_AGENT_CARGO_CMD, STATIC_AGENT_TARGET,
};

use anyhow::{bail, Result};
use std::path::{Path, PathBuf};
use stratabox_proto::elf::HostArch;

#[derive(Debug, Clone)]
pub(crate) struct AgentDiscoveryContext {
    pub(crate) explicit: Option<PathBuf>,
    pub(crate) env_agent_bin: Option<PathBuf>,
    pub(crate) cargo_target_dir: Option<PathBuf>,
    pub(crate) current_exe: Option<PathBuf>,
    pub(crate) manifest_workspace_root: Option<PathBuf>,
    pub(crate) current_dir: Option<PathBuf>,
    pub(crate) well_known_static_paths: Vec<PathBuf>,
    pub(crate) well_known_dynamic_paths: Vec<PathBuf>,
}

impl AgentDiscoveryContext {
    pub(crate) fn from_env(explicit: Option<&Path>) -> Self {
        Self::from_env_for_arch(HostArch::current(), explicit)
    }

    pub(crate) fn from_env_for_arch(arch: HostArch, explicit: Option<&Path>) -> Self {
        let env_agent_bin = std::env::var("STRATABOX_AGENT_BIN")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let cargo_target_dir = std::env::var("CARGO_TARGET_DIR")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let manifest_workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .map(Path::to_path_buf);
        let musl_triple = arch.static_musl_target_triple();

        // Never auto-search shared world-writable `/tmp/stratabox-*` or `/var/tmp/stratabox-*`
        // directories when `CARGO_TARGET_DIR` / `STRATABOX_AGENT_BIN` was not explicitly set.
        Self {
            explicit: explicit.map(Path::to_path_buf),
            env_agent_bin,
            cargo_target_dir,
            current_exe: std::env::current_exe().ok(),
            manifest_workspace_root,
            current_dir: std::env::current_dir().ok(),
            well_known_static_paths: vec![
                PathBuf::from("/usr/local/bin/stratabox-agent"),
                PathBuf::from(format!("target/{musl_triple}/release/stratabox-agent")),
                PathBuf::from(format!("target/{musl_triple}/debug/stratabox-agent")),
            ],
            well_known_dynamic_paths: vec![
                PathBuf::from("target/release/stratabox-agent"),
                PathBuf::from("target/debug/stratabox-agent"),
                PathBuf::from("/usr/local/bin/stratabox-agent"),
            ],
        }
    }

    fn collect_active_roots(&self) -> (Option<PathBuf>, Vec<PathBuf>) {
        let mut active_roots = Vec::new();
        if let Some(td) = &self.cargo_target_dir {
            push_unique_path(&mut active_roots, td.clone());
        }
        let exe_target_root = self
            .current_exe
            .as_deref()
            .and_then(infer_cargo_target_root_from_exe_path);
        if let Some(inferred) = &exe_target_root {
            push_unique_path(&mut active_roots, inferred.clone());
        }
        if let Some(cwd) = &self.current_dir {
            let cwd_target = cwd.join("target");
            if cwd_target.is_dir() {
                push_unique_path(&mut active_roots, cwd_target);
            }
            if let Some(ws) = resolve_workspace_root(None, None, Some(cwd)) {
                push_unique_path(&mut active_roots, ws.join("target"));
            }
        }
        if let Some(ws_root) = &self.manifest_workspace_root {
            let ws_target = ws_root.join("target");
            if ws_target.is_dir() || is_stratabox_workspace_root(ws_root) {
                push_unique_path(&mut active_roots, ws_target);
            }
        }
        (exe_target_root, active_roots)
    }

    fn find_prebuilt_static_in_active_roots(
        &self,
        arch: HostArch,
        exe_target_root: Option<&Path>,
        active_roots: &[PathBuf],
    ) -> Option<PathBuf> {
        if exe_target_root.is_none() {
            if let Some(dir) = self.current_exe.as_deref().and_then(Path::parent) {
                let direct = dir.join("stratabox-agent");
                if is_verified_static_elf_for_arch(&direct, arch) {
                    return Some(direct);
                }
            }
        }

        for root in active_roots {
            for triple in [arch.static_musl_target_triple(), arch.gnu_target_triple()] {
                for profile in ["release", "debug"] {
                    let cand = root.join(triple).join(profile).join("stratabox-agent");
                    normalize_owned_cargo_output_permissions(&cand);
                    if is_verified_static_elf_for_arch(&cand, arch) {
                        return Some(cand);
                    }
                }
            }
            for profile in ["release", "debug"] {
                let cand = root.join(profile).join("stratabox-agent");
                normalize_owned_cargo_output_permissions(&cand);
                if is_verified_static_elf_for_arch(&cand, arch) {
                    return Some(cand);
                }
            }
        }

        if let Some(dir) = self.current_exe.as_deref().and_then(Path::parent) {
            let direct = dir.join("stratabox-agent");
            if is_verified_static_elf_for_arch(&direct, arch) {
                return Some(direct);
            }
            if let Some(parent) = dir.parent() {
                let parent_cand = parent.join("stratabox-agent");
                if is_verified_static_elf_for_arch(&parent_cand, arch) {
                    return Some(parent_cand);
                }
            }
        }
        None
    }

    fn find_dynamic_fallback(&self, arch: HostArch, active_roots: &[PathBuf]) -> Option<PathBuf> {
        if let Some(dir) = self.current_exe.as_deref().and_then(Path::parent) {
            let direct = dir.join("stratabox-agent");
            if is_trusted_auto_candidate_for_arch(&direct, arch) {
                return Some(direct);
            }
            if let Some(parent) = dir.parent() {
                let parent_cand = parent.join("stratabox-agent");
                if is_trusted_auto_candidate_for_arch(&parent_cand, arch) {
                    return Some(parent_cand);
                }
            }
        }

        for root in active_roots {
            for profile in ["release", "debug"] {
                let cand = root
                    .join(arch.gnu_target_triple())
                    .join(profile)
                    .join("stratabox-agent");
                if is_trusted_auto_candidate_for_arch(&cand, arch) {
                    return Some(cand);
                }
            }
            for profile in ["release", "debug"] {
                let cand = root.join(profile).join("stratabox-agent");
                if is_trusted_auto_candidate_for_arch(&cand, arch) {
                    return Some(cand);
                }
            }
        }

        for cand in &self.well_known_dynamic_paths {
            if is_trusted_auto_candidate_for_arch(cand, arch) {
                return Some(cand.clone());
            }
        }
        None
    }
}

fn push_unique_path(list: &mut Vec<PathBuf>, path: PathBuf) {
    if !path.as_os_str().is_empty() && !list.contains(&path) {
        list.push(path);
    }
}

pub(crate) fn locate_agent_binary_with_ctx<F>(
    ctx: &AgentDiscoveryContext,
    auto_build: F,
) -> Result<PathBuf>
where
    F: FnOnce(Option<&Path>, bool) -> Result<PathBuf>,
{
    locate_agent_binary_for_arch_with_ctx(HostArch::current(), ctx, auto_build)
}

pub(crate) fn locate_agent_binary_for_arch_with_ctx<F>(
    arch: HostArch,
    ctx: &AgentDiscoveryContext,
    auto_build: F,
) -> Result<PathBuf>
where
    F: FnOnce(Option<&Path>, bool) -> Result<PathBuf>,
{
    if let Some(p) = &ctx.explicit {
        if p.is_file() {
            warn_if_dynamic_agent(p, "explicit");
            return Ok(p.clone());
        }
        bail!(
            "configured agent_binary_path '{}' does not exist",
            p.display()
        );
    }

    if let Some(p) = &ctx.env_agent_bin {
        if p.is_file() {
            warn_if_dynamic_agent(p, "STRATABOX_AGENT_BIN");
            return Ok(p.clone());
        }
        tracing::warn!(
            path = %p.display(),
            "STRATABOX_AGENT_BIN points to a missing file; falling back to static stratabox-agent auto-detection"
        );
    }

    let (exe_target_root, active_roots) = ctx.collect_active_roots();

    if let Some(found) =
        ctx.find_prebuilt_static_in_active_roots(arch, exe_target_root.as_deref(), &active_roots)
    {
        return Ok(found);
    }

    let prefer_release = ctx
        .current_exe
        .as_deref()
        .map(infer_release_profile_from_exe_path)
        .unwrap_or(!cfg!(debug_assertions));
    match auto_build(active_roots.first().map(PathBuf::as_path), prefer_release) {
        Ok(static_built) if is_verified_static_elf_for_arch(&static_built, arch) => {
            return Ok(static_built);
        }
        Ok(non_static) => {
            tracing::warn!(
                path = %non_static.display(),
                "ensure_static_agent_binary returned a non-static or mismatched binary; continuing static search (build manually with: `{STATIC_AGENT_BUILD_HINT}`)"
            );
        }
        Err(err) => {
            tracing::warn!(
                error = %err,
                "on-demand static musl stratabox-agent build unavailable; searching well-known static paths (build manually with: `{STATIC_AGENT_BUILD_HINT}`)"
            );
        }
    }

    for cand in &ctx.well_known_static_paths {
        if is_verified_static_elf_for_arch(cand, arch) {
            return Ok(cand.clone());
        }
    }

    if let Some(dyn_cand) = ctx.find_dynamic_fallback(arch, &active_roots) {
        warn_if_dynamic_agent(&dyn_cand, "dynamic_fallback");
        return Ok(dyn_cand);
    }

    bail!(
        "unable to find 'stratabox-agent' binary; build a static musl binary with `{STATIC_AGENT_BUILD_HINT}` or set STRATABOX_AGENT_BIN"
    )
}

/// Read-only `stratabox-agent` discovery used by `stratabox doctor`: follows the same
/// static-first priority order as [`locate_agent_binary`] without invoking `cargo build` or
/// emitting warning logs.
pub fn discover_existing_agent_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    let ctx = AgentDiscoveryContext::from_env(explicit);
    discover_existing_agent_binary_with_ctx(&ctx)
}

pub(crate) fn discover_existing_agent_binary_with_ctx(
    ctx: &AgentDiscoveryContext,
) -> Option<PathBuf> {
    discover_existing_agent_binary_for_arch_with_ctx(HostArch::current(), ctx)
}

pub(crate) fn discover_existing_agent_binary_for_arch_with_ctx(
    arch: HostArch,
    ctx: &AgentDiscoveryContext,
) -> Option<PathBuf> {
    if let Some(p) = &ctx.explicit {
        return p.is_file().then(|| p.clone());
    }
    if let Some(p) = &ctx.env_agent_bin {
        if p.is_file() {
            return Some(p.clone());
        }
    }

    let (exe_target_root, active_roots) = ctx.collect_active_roots();
    if let Some(found) =
        ctx.find_prebuilt_static_in_active_roots(arch, exe_target_root.as_deref(), &active_roots)
    {
        return Some(found);
    }

    for cand in &ctx.well_known_static_paths {
        if is_verified_static_elf_for_arch(cand, arch) {
            return Some(cand.clone());
        }
    }

    ctx.find_dynamic_fallback(arch, &active_roots)
}

/// Locate the compiled `stratabox-agent` binary across explicit config, `STRATABOX_AGENT_BIN`,
/// pre-built static musl outputs (`{x86_64,aarch64}-unknown-linux-musl/{release,debug}/stratabox-agent`),
/// on-demand static musl compilation (`ensure_static_agent_binary`), well-known static paths, and
/// dynamically linked fallback binaries.
pub fn locate_agent_binary(explicit: Option<&Path>) -> Result<PathBuf> {
    let ctx = AgentDiscoveryContext::from_env(explicit);
    locate_agent_binary_with_ctx(&ctx, ensure_static_agent_binary)
}
