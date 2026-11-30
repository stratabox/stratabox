//! Firecracker v1.18.0 `jailer` integration & privilege drop (`pivot_root` chroot +
//! non-root UID/GID + seccomp-BPF level 2 + zero-copy hardlink / bind-mount staging).

mod inspect;
mod root;
#[cfg(test)]
mod tests;

pub use inspect::{inspect_process_jail_security, JailSecurityStatus, ThreadSecurityStatus};
pub use root::JailedSandboxRoot;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use stratabox_proto::error::{ApiError, ApiResult};

/// Default relative path to the Firecracker `jailer` binary (`v1.18.0`).
pub const DEFAULT_FIRECRACKER_JAILER_BIN: &str = "var/firecracker/jailer";

/// Default host base directory for Firecracker jailer chroots.
pub const DEFAULT_JAILER_CHROOT_BASE_DIR: &str = "/var/tmp/stratabox-jailer";

/// Default unprivileged UID (`nobody`) for jailed Firecracker processes.
pub const DEFAULT_JAILER_UID: u32 = 65_534;

/// Default unprivileged GID (`nogroup`) for jailed Firecracker processes.
pub const DEFAULT_JAILER_GID: u32 = 65_534;

/// Default `RLIMIT_NOFILE` passed to `jailer --resource-limit no-file=<n>`.
pub const DEFAULT_JAILER_NOFILE_LIMIT: u64 = 2048;

/// Default cgroup hierarchy version passed to `jailer --cgroup-version <v>`.
pub const DEFAULT_JAILER_CGROUP_VERSION: u8 = 2;

/// Hard maximum `--id` length accepted by Firecracker `jailer`.
pub const MAX_JAIL_ID_LEN: usize = 64;

/// Policy controlling whether Firecracker MicroVMs run inside Firecracker `jailer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JailerMode {
    /// Enable `jailer` automatically when `jailer_bin` exists and the process has
    /// `geteuid() == 0`; fall back to direct unjailed `firecracker` execution otherwise.
    #[default]
    Auto,
    /// Require `jailer`; return an error if `jailer_bin` is missing or not running as root.
    Required,
    /// Always run `firecracker` directly without `jailer`.
    Disabled,
}

impl fmt::Display for JailerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Required => f.write_str("required"),
            Self::Disabled => f.write_str("disabled"),
        }
    }
}

impl FromStr for JailerMode {
    type Err = ApiError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "required" | "require" | "strict" | "enabled" | "on" => Ok(Self::Required),
            "disabled" | "disable" | "off" | "none" => Ok(Self::Disabled),
            other => Err(ApiError::invalid_argument(format!(
                "invalid jailer mode '{other}'; expected one of: auto, required, disabled"
            ))),
        }
    }
}

/// Locate the default Firecracker `jailer` binary path by searching:
/// 1. `STRATABOX_FIRECRACKER_JAILER` environment variable
/// 2. `var/firecracker/jailer` (relative to current working directory or ancestor workspace root)
/// 3. `<workspace_root>/var/firecracker/jailer` (via `CARGO_MANIFEST_DIR` or `current_exe()`)
/// 4. `/usr/local/bin/jailer` and `/var/lib/stratabox/firecracker/jailer`
pub fn default_firecracker_jailer_path() -> PathBuf {
    if let Ok(env_p) = std::env::var("STRATABOX_FIRECRACKER_JAILER") {
        let p = PathBuf::from(env_p);
        if p.is_file() {
            return p;
        }
    }

    let rel = PathBuf::from(DEFAULT_FIRECRACKER_JAILER_BIN);
    if rel.is_file() {
        return rel;
    }

    if let Ok(cwd) = std::env::current_dir() {
        for anc in cwd.ancestors() {
            let cand = anc.join(DEFAULT_FIRECRACKER_JAILER_BIN);
            if cand.is_file() {
                return cand;
            }
        }
    }

    if let Some(ws_root) = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
    {
        let ws_jailer = ws_root.join(DEFAULT_FIRECRACKER_JAILER_BIN);
        if ws_jailer.is_file() {
            return ws_jailer;
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        for anc in exe.ancestors().skip(1) {
            let cand = anc.join(DEFAULT_FIRECRACKER_JAILER_BIN);
            if cand.is_file() {
                return cand;
            }
        }
    }

    for candidate in [
        "/usr/local/bin/jailer",
        "/var/lib/stratabox/firecracker/jailer",
    ] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return p;
        }
    }

    rel
}

/// Return `true` when the current process has effective root privileges (`geteuid() == 0`).
pub fn is_effective_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

/// Configuration for Firecracker `jailer` isolation and privilege drop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirecrackerJailerConfig {
    /// Enforcement policy (`Auto`, `Required`, or `Disabled`).
    pub mode: JailerMode,
    /// Path to the Firecracker `jailer` binary.
    pub jailer_bin: PathBuf,
    /// Host base directory where `<chroot_base_dir>/<exec_name>/<jail_id>/root` is created.
    pub chroot_base_dir: PathBuf,
    /// Non-root UID that `jailer` drops privileges to (default `65534` / `nobody`).
    pub uid: u32,
    /// Non-root GID that `jailer` drops privileges to (default `65534` / `nogroup`).
    pub gid: u32,
    /// Whether to pass `--new-pid-ns` to `jailer`.
    pub new_pid_ns: bool,
    /// Open file descriptor ceiling (`--resource-limit no-file=<n>`).
    pub resource_limit_nofile: u64,
    /// Optional maximum file creation size in bytes (`--resource-limit fsize=<n>`).
    pub resource_limit_fsize: Option<u64>,
    /// Cgroup hierarchy version passed to `--cgroup-version` (default `2`).
    pub cgroup_version: u8,
}

impl Default for FirecrackerJailerConfig {
    fn default() -> Self {
        Self {
            mode: JailerMode::Auto,
            jailer_bin: default_firecracker_jailer_path(),
            chroot_base_dir: PathBuf::from(DEFAULT_JAILER_CHROOT_BASE_DIR),
            uid: DEFAULT_JAILER_UID,
            gid: DEFAULT_JAILER_GID,
            new_pid_ns: false,
            resource_limit_nofile: DEFAULT_JAILER_NOFILE_LIMIT,
            resource_limit_fsize: None,
            cgroup_version: DEFAULT_JAILER_CGROUP_VERSION,
        }
    }
}

impl FirecrackerJailerConfig {
    /// Resolve whether `jailer` should be used under the configured [`JailerMode`],
    /// binary availability, and effective UID.
    pub fn should_use_jailer(&self) -> ApiResult<bool> {
        self.should_use_jailer_with_euid(is_effective_root())
    }

    /// Deterministic testable variant of [`Self::should_use_jailer`] accepting `is_root`.
    pub fn should_use_jailer_with_euid(&self, is_root: bool) -> ApiResult<bool> {
        match self.mode {
            JailerMode::Disabled => Ok(false),
            JailerMode::Auto => Ok(is_root && self.jailer_bin.is_file()),
            JailerMode::Required => {
                if !is_root {
                    return Err(ApiError::internal(
                        "Firecracker jailer mode is 'required', but current process is not root (geteuid() != 0)",
                    ));
                }
                if !self.jailer_bin.is_file() {
                    return Err(ApiError::internal(format!(
                        "Firecracker jailer mode is 'required', but jailer binary {} was not found",
                        self.jailer_bin.display()
                    )));
                }
                Ok(true)
            }
        }
    }

    /// Return `(Some(uid), Some(gid))` for TAP device ownership when `jailer` is enabled,
    /// or `(None, None)` when running unjailed.
    pub fn tap_owner(&self) -> ApiResult<(Option<u32>, Option<u32>)> {
        if self.should_use_jailer()? {
            Ok((Some(self.uid), Some(self.gid)))
        } else {
            Ok((None, None))
        }
    }
}

/// Sanitize an arbitrary identifier into a Firecracker `jailer --id`-compliant string:
/// strictly `[a-zA-Z0-9-]+`, non-empty, and at most `64` characters.
pub fn sanitize_jail_id(raw: &str) -> String {
    sanitize_jail_id_max_len(raw, MAX_JAIL_ID_LEN)
}

/// Construct a unique generation-scoped jail ID (`<sanitized_uid>-g<generation>`) so
/// every boot and `resume()` launch gets a fresh chroot root.
pub fn generation_jail_id(sandbox_uid: &str, generation: u64) -> String {
    let suffix = format!("-g{generation}");
    let max_prefix = MAX_JAIL_ID_LEN.saturating_sub(suffix.len()).min(48);
    let prefix = sanitize_jail_id_max_len(sandbox_uid, max_prefix);
    format!("{prefix}{suffix}")
}

fn sanitize_jail_id_max_len(raw: &str, max_len: usize) -> String {
    let cap = max_len.clamp(1, MAX_JAIL_ID_LEN);
    let mut cleaned = String::with_capacity(raw.len());
    let mut modified = false;

    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            cleaned.push(ch);
        } else {
            cleaned.push('-');
            modified = true;
        }
    }

    let trimmed = cleaned.trim_matches('-');
    if trimmed.len() != cleaned.len() {
        modified = true;
    }

    if trimmed.is_empty() {
        let hash = short_hash_hex(raw, 8);
        let fallback = format!("vm-{hash}");
        return fallback.chars().take(cap).collect();
    }

    if !modified && trimmed.len() <= cap {
        return trimmed.to_string();
    }

    if trimmed.len() <= cap {
        let hash = short_hash_hex(raw, 6);
        let need = 1 + hash.len();
        if trimmed.len() + need <= cap {
            return format!("{trimmed}-{hash}");
        }
    }

    let hash = short_hash_hex(raw, 8);
    if cap <= hash.len() + 1 {
        return hash.chars().take(cap).collect();
    }
    let prefix_len = cap - hash.len() - 1;
    let prefix = trimmed[..prefix_len.min(trimmed.len())].trim_end_matches('-');
    if prefix.is_empty() {
        format!("v-{hash}").chars().take(cap).collect()
    } else {
        format!("{prefix}-{hash}")
    }
}

fn short_hash_hex(input: &str, hex_chars: usize) -> String {
    let digest = Sha256::digest(input.as_bytes());
    let mut hex_str = hex::encode(digest);
    hex_str.truncate(hex_chars);
    hex_str
}

/// Mechanism used to stage a host file into a [`JailedSandboxRoot`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingMethod {
    /// Same-filesystem hardlink preserving the exact host inode (`MAP_SHARED` page cache).
    HardLink,
    /// Cross-filesystem read-only bind mount (`MS_BIND` + `MS_BIND | MS_REMOUNT | MS_RDONLY`).
    BindMountReadOnly,
    /// Cross-filesystem read-write bind mount (`MS_BIND`).
    BindMountReadWrite,
    /// Copy fallback used only for small files when neither hardlink nor bind-mount is possible.
    Copy,
}

/// Host and jail-internal paths of a file staged into a [`JailedSandboxRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedFile {
    /// Host-side absolute path (`<chroot_base_dir>/<exec>/<jail_id>/root/<rel>`).
    pub host_path: PathBuf,
    /// Jail-internal absolute path (`/<rel>`) to pass to Firecracker JSON config / HTTP API.
    pub jail_path: PathBuf,
    /// Staging mechanism actually used.
    pub method: StagingMethod,
}

/// Staged snapshot files prepared for `PUT /snapshot/load` inside a [`JailedSandboxRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedSnapshotPaths {
    /// Staged Firecracker VM state snapshot file (`snapshot_path`).
    pub snap: StagedFile,
    /// Optional staged guest memory file (`mem_backend.backend_path` when `backend_type == "File"`).
    pub mem: Option<StagedFile>,
}
