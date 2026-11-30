//! Static `stratabox-agent` compilation, POSIX shell staging, and ELF ownership/arch checks.

use crate::fs_atomic::default_writable_work_base_dir;
use anyhow::{bail, Context, Result};
use nix::unistd::geteuid;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use stratabox_proto::elf::{inspect_elf_linkage, is_static_elf_binary_for_arch, HostArch};

/// Target triple used to compile `stratabox-agent` into a glibc-independent `static-pie` ELF binary.
#[cfg(target_arch = "aarch64")]
pub const STATIC_AGENT_TARGET: &str = "aarch64-unknown-linux-musl";
#[cfg(not(target_arch = "aarch64"))]
pub const STATIC_AGENT_TARGET: &str = "x86_64-unknown-linux-musl";

/// Cargo command to build the statically linked `musl` `stratabox-agent` binary.
#[cfg(target_arch = "aarch64")]
pub const STATIC_AGENT_CARGO_CMD: &str = "CC_aarch64_unknown_linux_musl=gcc cargo build --locked --release --target aarch64-unknown-linux-musl -p stratabox-agent";
#[cfg(not(target_arch = "aarch64"))]
pub const STATIC_AGENT_CARGO_CMD: &str = "CC_x86_64_unknown_linux_musl=gcc cargo build --locked --release --target x86_64-unknown-linux-musl -p stratabox-agent";

/// Build hint referencing both `make build-agent` and the raw `cargo` command.
#[cfg(target_arch = "aarch64")]
pub const STATIC_AGENT_BUILD_HINT: &str = "make build-agent (or: CC_aarch64_unknown_linux_musl=gcc cargo build --locked --release --target aarch64-unknown-linux-musl -p stratabox-agent)";
#[cfg(not(target_arch = "aarch64"))]
pub const STATIC_AGENT_BUILD_HINT: &str = "make build-agent (or: CC_x86_64_unknown_linux_musl=gcc cargo build --locked --release --target x86_64-unknown-linux-musl -p stratabox-agent)";

/// Architecture-parameterized static `musl` target triple for `stratabox-agent`.
pub const fn static_agent_target_for_arch(arch: HostArch) -> &'static str {
    arch.static_musl_target_triple()
}

/// Architecture-parameterized `gnu` target triple for `stratabox-agent`.
pub const fn gnu_agent_target_for_arch(arch: HostArch) -> &'static str {
    arch.gnu_target_triple()
}

/// Architecture-parameterized `cargo build` command string for static `musl` `stratabox-agent`.
pub const fn static_agent_cargo_cmd_for_arch(arch: HostArch) -> &'static str {
    match arch {
        HostArch::X86_64 => {
            "CC_x86_64_unknown_linux_musl=gcc cargo build --locked --release --target x86_64-unknown-linux-musl -p stratabox-agent"
        }
        HostArch::Aarch64 => {
            "CC_aarch64_unknown_linux_musl=gcc cargo build --locked --release --target aarch64-unknown-linux-musl -p stratabox-agent"
        }
    }
}

/// Process-wide cache of compiled static `stratabox-agent` binaries keyed by `(target_dir, release)`.
static CACHED_STATIC_AGENT_BINS: OnceLock<Mutex<HashMap<(PathBuf, bool), PathBuf>>> =
    OnceLock::new();

pub(crate) fn find_first_existing(candidates: &[&str]) -> Option<PathBuf> {
    for &c in candidates {
        let p = Path::new(c);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    None
}

pub(crate) fn copy_executable(src: &Path, dst: &Path) -> Result<()> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::copy(src, dst)
        .with_context(|| format!("failed copying {} -> {}", src.display(), dst.display()))?;
    fs::set_permissions(dst, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn strip_triple_if_present(dir: &Path) -> Option<PathBuf> {
    if dir
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|n| n.contains("-linux-"))
    {
        dir.parent().map(Path::to_path_buf)
    } else {
        Some(dir.to_path_buf())
    }
}

fn infer_cargo_profile_dir_from_exe_path(exe: &Path) -> Option<PathBuf> {
    let parent = exe.parent()?;
    let parent_name = parent.file_name()?.to_str()?;
    if matches!(parent_name, "debug" | "release") {
        return Some(parent.to_path_buf());
    }
    if matches!(parent_name, "deps" | "examples") {
        let profile_dir = parent.parent()?;
        if matches!(profile_dir.file_name()?.to_str()?, "debug" | "release") {
            return Some(profile_dir.to_path_buf());
        }
    }
    // Cargo build-dir layout: `<target>[/<triple>]/{debug,release}/build/<pkg>/<hash>/out/<bin>`
    if parent_name == "out" {
        let build_dir = parent.parent()?.parent()?.parent()?;
        if build_dir.file_name()?.to_str()? == "build" {
            let profile_dir = build_dir.parent()?;
            if matches!(profile_dir.file_name()?.to_str()?, "debug" | "release") {
                return Some(profile_dir.to_path_buf());
            }
        }
    }
    None
}

pub(crate) fn infer_cargo_target_root_from_exe_path(exe: &Path) -> Option<PathBuf> {
    let profile_dir = infer_cargo_profile_dir_from_exe_path(exe)?;
    let maybe_target_or_triple = profile_dir.parent()?;
    strip_triple_if_present(maybe_target_or_triple)
}

fn infer_cargo_target_root_from_exe() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    infer_cargo_target_root_from_exe_path(&exe)
}

pub(crate) fn infer_release_profile_from_exe_path(exe: &Path) -> bool {
    if let Some(profile_dir) = infer_cargo_profile_dir_from_exe_path(exe) {
        if let Some(name) = profile_dir.file_name().and_then(|s| s.to_str()) {
            return name == "release";
        }
    }
    !cfg!(debug_assertions)
}

pub(crate) fn is_stratabox_workspace_root(dir: &Path) -> bool {
    dir.join("Cargo.toml").is_file() && dir.join("crates/stratabox-agent/Cargo.toml").is_file()
}

pub(crate) fn resolve_workspace_root(
    target_root: Option<&Path>,
    manifest_dir: Option<&Path>,
    cwd: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(tr) = target_root {
        if let Some(parent) = tr.parent() {
            if is_stratabox_workspace_root(parent) {
                return Some(parent.to_path_buf());
            }
        }
    }
    if let Some(manifest_ws) = manifest_dir
        .and_then(|d| d.parent())
        .and_then(|p| p.parent())
    {
        if is_stratabox_workspace_root(manifest_ws) {
            return Some(manifest_ws.to_path_buf());
        }
    }
    if let Some(c) = cwd {
        for anc in c.ancestors() {
            if is_stratabox_workspace_root(anc) {
                return Some(anc.to_path_buf());
            }
        }
    }
    None
}

fn find_cargo_executable() -> Option<PathBuf> {
    if let Some(c) = std::env::var_os("CARGO") {
        let p = PathBuf::from(c);
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME") {
        let p = PathBuf::from(cargo_home).join("bin/cargo");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let p = PathBuf::from(home).join(".cargo/bin/cargo");
        if p.is_file() {
            return Some(p);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let p = dir.join("cargo");
            if p.is_file() {
                return Some(p);
            }
        }
    }
    for cand in [
        "/root/.cargo/bin/cargo",
        "/usr/bin/cargo",
        "/usr/local/bin/cargo",
    ] {
        let p = Path::new(cand);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Verify that an auto-discovered `stratabox-agent` binary is a regular file owned by `root`
/// (`uid == 0`) or the current effective UID (`uid == geteuid()`), and is not world-writable.
pub(crate) fn is_trusted_binary_owner_for_euid(path: &Path, current_euid: u32) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let owner_ok = meta.uid() == 0 || meta.uid() == current_euid;
    let not_world_writable = (meta.mode() & 0o002) == 0;
    owner_ok && not_world_writable
}

pub(crate) fn is_trusted_auto_candidate_for_arch(path: &Path, arch: HostArch) -> bool {
    if !is_trusted_binary_owner_for_euid(path, geteuid().as_raw()) {
        return false;
    }
    match inspect_elf_linkage(path) {
        Ok(info) => !info.is_elf || info.is_compatible_with_arch(arch),
        Err(_) => false,
    }
}

/// Normalize permissive `umask 0000` (`0o777`) permissions to `0o755` on Cargo build outputs
/// inside `active_roots` that are regular files owned by the current effective UID.
pub(crate) fn normalize_owned_cargo_output_permissions(path: &Path) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.file_type().is_file() {
        return;
    }
    if meta.uid() == geteuid().as_raw() && (meta.mode() & 0o022) != 0 {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o755));
    }
}

pub(crate) fn is_verified_static_elf_for_arch(path: &Path, arch: HostArch) -> bool {
    if !is_trusted_binary_owner_for_euid(path, geteuid().as_raw()) {
        return false;
    }
    match inspect_elf_linkage(path) {
        Ok(info) => {
            info.is_elf
                && info.is_compatible_with_arch(arch)
                && info.is_static
                && info.interpreter.is_none()
                && info.needed_libs.is_empty()
        }
        Err(_) => false,
    }
}

#[cfg(test)]
pub(crate) fn is_verified_static_elf(path: &Path) -> bool {
    is_verified_static_elf_for_arch(path, HostArch::current())
}

pub(crate) fn warn_if_dynamic_agent(path: &Path, source: &str) {
    match inspect_elf_linkage(path) {
        Ok(info) if info.is_elf && info.is_static => {}
        Ok(info) => {
            tracing::warn!(
                path = %path.display(),
                source = source,
                is_elf = info.is_elf,
                interpreter = ?info.interpreter,
                needed_libs = ?info.needed_libs,
                "selected stratabox-agent binary is NOT statically linked; Alpine/musl and `FROM scratch` images will fail with `errno 2` / `No such file or directory`. Build a static musl agent with: `{STATIC_AGENT_BUILD_HINT}`"
            );
        }
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                source = source,
                error = %err,
                "failed inspecting ELF linkage of selected stratabox-agent binary; build a static musl agent with: `{STATIC_AGENT_BUILD_HINT}`"
            );
        }
    }
}

fn find_musl_or_host_cc(arch: HostArch) -> &'static str {
    let arch_candidates: &[&str] = match arch {
        HostArch::X86_64 => &[
            "/usr/bin/x86_64-linux-musl-gcc",
            "/usr/local/bin/x86_64-linux-musl-gcc",
            "/usr/bin/musl-gcc",
            "/usr/local/bin/musl-gcc",
            "/usr/bin/gcc",
        ],
        HostArch::Aarch64 => &[
            "/usr/bin/aarch64-linux-musl-gcc",
            "/usr/local/bin/aarch64-linux-musl-gcc",
            "/usr/bin/musl-gcc",
            "/usr/local/bin/musl-gcc",
            "/usr/bin/gcc",
        ],
    };
    for &cand in arch_candidates {
        if Path::new(cand).is_file() {
            return cand;
        }
    }
    "gcc"
}

/// Locate a statically linked POSIX shell binary on the host (such as static `/bin/busybox`).
pub fn locate_static_shell_binary() -> Option<PathBuf> {
    let arch = HostArch::current();
    for cand in ["/bin/busybox", "/usr/bin/busybox", "/bin/sh", "/usr/bin/sh"] {
        let p = Path::new(cand);
        if p.is_file() && is_static_elf_binary_for_arch(p, arch) {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Populate protected static `/.stratabox/bin/sh` (and optional `/.stratabox/bin/stratabox-agent`)
/// inside a staged rootfs directory so minimal OCI or VM environments always have a static shell.
pub fn stage_protected_static_shell(
    rootfs_stage_dir: &Path,
    agent_bin: Option<&Path>,
) -> Result<PathBuf> {
    let arch = HostArch::current();
    let stratabox_bin_dir = rootfs_stage_dir.join(".stratabox/bin");
    fs::create_dir_all(&stratabox_bin_dir)?;
    let dst_sh = stratabox_bin_dir.join("sh");

    if let Some(static_sh) = locate_static_shell_binary() {
        copy_executable(&static_sh, &dst_sh)?;
        fs::set_permissions(&dst_sh, fs::Permissions::from_mode(0o555))?;
    } else if let Some(agent) =
        agent_bin.filter(|a| a.is_file() && is_static_elf_binary_for_arch(a, arch))
    {
        // `stratabox-agent` enters its built-in POSIX shell mode when `argv[0]` ends with `/sh`.
        copy_executable(agent, &dst_sh)?;
        fs::set_permissions(&dst_sh, fs::Permissions::from_mode(0o555))?;
    } else {
        bail!("neither static host /bin/busybox nor static stratabox-agent available for /.stratabox/bin/sh");
    }

    if let Some(agent) = agent_bin.filter(|a| a.is_file()) {
        let dst_agent = stratabox_bin_dir.join("stratabox-agent");
        copy_executable(agent, &dst_agent)?;
        fs::set_permissions(&dst_agent, fs::Permissions::from_mode(0o555))?;
    }

    Ok(dst_sh)
}

/// Build or reuse a statically linked `stratabox-agent` ELF binary (`x86_64-unknown-linux-musl` or
/// `aarch64-unknown-linux-musl`, with no `PT_INTERP` or `DT_NEEDED` shared-library dependencies).
pub fn ensure_static_agent_binary(
    target_dir_override: Option<&Path>,
    release: bool,
) -> Result<PathBuf> {
    let arch = HostArch::current();
    let musl_target = arch.static_musl_target_triple();
    let gnu_target = arch.gnu_target_triple();

    let target_root = target_dir_override
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .or_else(|| {
            std::env::var_os("CARGO_TARGET_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .or_else(infer_cargo_target_root_from_exe)
        .unwrap_or_else(|| default_writable_work_base_dir().join("stratabox-target-static-agent"));

    let cache = CACHED_STATIC_AGENT_BINS.get_or_init(|| Mutex::new(HashMap::new()));
    let key = (target_root.clone(), release);
    if let Some(cached) = cache.lock().get(&key).cloned() {
        if is_verified_static_elf_for_arch(&cached, arch) {
            return Ok(cached);
        }
    }

    let cwd = std::env::current_dir().ok();
    let workspace_root = resolve_workspace_root(
        Some(&target_root),
        Some(Path::new(env!("CARGO_MANIFEST_DIR"))),
        cwd.as_deref(),
    )
    .with_context(|| {
        format!(
            "unable to locate StrataBox workspace Cargo.toml (checked target_root={}, CARGO_MANIFEST_DIR={}, cwd={:?})",
            target_root.display(),
            env!("CARGO_MANIFEST_DIR"),
            cwd
        )
    })?;

    let cargo_bin = find_cargo_executable().context("cargo executable not found")?;
    let profile_dir = if release { "release" } else { "debug" };

    let run_cargo_static_build =
        |target_triple: &str, extra_rustflags: Option<&str>, offline: bool| {
            let mut cmd = Command::new(&cargo_bin);
            cmd.current_dir(&workspace_root)
                .env("CARGO_TARGET_DIR", &target_root)
                .arg("build")
                .arg("-p")
                .arg("stratabox-agent")
                .arg("--target")
                .arg(target_triple);
            if offline {
                cmd.arg("--offline");
            } else {
                cmd.arg("--locked");
            }
            if release {
                cmd.arg("--release");
            }
            if let Some(rf) = extra_rustflags {
                cmd.env("RUSTFLAGS", rf);
            }
            if target_triple == musl_target {
                let cc_underscore = format!("CC_{}", musl_target.replace('-', "_"));
                let cc_hyphen = format!("CC_{musl_target}");
                if std::env::var_os(&cc_underscore).is_none()
                    && std::env::var_os(&cc_hyphen).is_none()
                {
                    cmd.env(&cc_underscore, find_musl_or_host_cc(arch));
                }
            }
            cmd.output()
        };

    let out = match run_cargo_static_build(musl_target, None, true) {
        Ok(o) if o.status.success() => o,
        _ => run_cargo_static_build(musl_target, None, false).with_context(|| {
            format!(
                "failed invoking {} for static stratabox-agent",
                cargo_bin.display()
            )
        })?,
    };

    let built_path = if out.status.success() {
        target_root
            .join(musl_target)
            .join(profile_dir)
            .join("stratabox-agent")
    } else {
        // Fall back to static CRT on `<arch>-unknown-linux-gnu` if musl stdlib is unavailable.
        let gnu_out = match run_cargo_static_build(
            gnu_target,
            Some("-C target-feature=+crt-static"),
            true,
        ) {
            Ok(o) if o.status.success() => o,
            _ => run_cargo_static_build(
                gnu_target,
                Some("-C target-feature=+crt-static"),
                false,
            )?,
        };
        if !gnu_out.status.success() {
            bail!(
                "building static stratabox-agent failed (hint: run `{STATIC_AGENT_BUILD_HINT}`):\nmusl stderr: {}\ngnu +crt-static stderr: {}",
                String::from_utf8_lossy(&out.stderr).trim(),
                String::from_utf8_lossy(&gnu_out.stderr).trim()
            );
        }
        target_root
            .join(gnu_target)
            .join(profile_dir)
            .join("stratabox-agent")
    };

    if !built_path.is_file() {
        bail!(
            "static stratabox-agent build succeeded but output binary {} is missing",
            built_path.display()
        );
    }
    let _ = fs::set_permissions(&built_path, fs::Permissions::from_mode(0o755));
    let linkage = inspect_elf_linkage(&built_path).with_context(|| {
        format!(
            "failed inspecting ELF linkage of built stratabox-agent {}",
            built_path.display()
        )
    })?;
    if !linkage.is_elf
        || !linkage.is_compatible_with_arch(arch)
        || !linkage.is_static
        || linkage.interpreter.is_some()
        || !linkage.needed_libs.is_empty()
    {
        bail!(
            "built stratabox-agent {} is incompatible or dynamically linked (e_machine={}, PT_INTERP={:?}, DT_NEEDED={:?}); build a static musl agent with: `{STATIC_AGENT_BUILD_HINT}`",
            built_path.display(),
            linkage.e_machine,
            linkage.interpreter,
            linkage.needed_libs
        );
    }

    cache.lock().insert(key, built_path.clone());
    Ok(built_path)
}
