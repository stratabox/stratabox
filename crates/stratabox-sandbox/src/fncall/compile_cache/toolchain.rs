//! Compiler toolchain discovery (`rustc` sysroot, host compilers, `sccache`) and cache config types.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use super::DEFAULT_COMPILE_CACHE_MAX_BYTES;

/// Configuration for [`super::CompilerCachePool`].
#[derive(Debug, Clone)]
pub struct CompilerCacheConfig {
    pub cache_dir: PathBuf,
    pub max_bytes: u64,
    pub sccache_binary: Option<PathBuf>,
}

impl CompilerCacheConfig {
    pub fn new(cache_dir: impl Into<PathBuf>) -> Self {
        Self {
            cache_dir: cache_dir.into(),
            max_bytes: DEFAULT_COMPILE_CACHE_MAX_BYTES,
            sccache_binary: default_host_sccache_binary(),
        }
    }

    pub fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.max_bytes = max_bytes.max(1024);
        self
    }

    pub fn with_sccache_binary(mut self, sccache_binary: Option<PathBuf>) -> Self {
        self.sccache_binary = sccache_binary;
        self
    }
}

/// Point-in-time snapshot of [`super::CompilerCachePool`] counters and storage footprint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub entries: u64,
    pub total_bytes: u64,
}

/// Result of executing a compile command directly through [`super::CompilerCachePool::compile_command`].
#[derive(Debug, Clone)]
pub struct DirectCompileResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub cache_hit: bool,
    pub duration_ms: u64,
    pub cache_key: Option<String>,
}

fn is_executable_regular_file(p: &Path) -> bool {
    fs::metadata(p)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

/// Discover `/usr/bin/sccache` (or `STRATABOX_SCCACHE_BIN`) if installed and executable on the host.
pub fn default_host_sccache_binary() -> Option<PathBuf> {
    if let Ok(custom) = std::env::var("STRATABOX_SCCACHE_BIN") {
        let p = PathBuf::from(custom);
        if is_executable_regular_file(&p) {
            return Some(p);
        }
    }
    for cand in ["/usr/bin/sccache", "/usr/local/bin/sccache"] {
        let p = Path::new(cand);
        if is_executable_regular_file(p) {
            return Some(p.to_path_buf());
        }
    }
    None
}

/// Build `SCCACHE_DIR` and compiler-launcher environment variables when `sccache` is available.
pub fn build_sccache_env_vars(sccache_bin: &Path, cache_dir: &Path) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    if !is_executable_regular_file(sccache_bin) {
        return env;
    }
    let bin_str = sccache_bin.to_string_lossy().into_owned();
    let sccache_dir = cache_dir.join("sccache").to_string_lossy().into_owned();
    env.insert("SCCACHE_DIR".to_string(), sccache_dir);
    env.insert("RUSTC_WRAPPER".to_string(), bin_str.clone());
    env.insert("CMAKE_C_COMPILER_LAUNCHER".to_string(), bin_str.clone());
    env.insert("CMAKE_CXX_COMPILER_LAUNCHER".to_string(), bin_str.clone());
    env.insert("CMAKE_CUDA_COMPILER_LAUNCHER".to_string(), bin_str);
    env
}

/// Discover an installed `rustup` toolchain sysroot (e.g. `/root/.rustup/toolchains/stable-*`)
/// when `/usr/bin/rustc` is not installed as a standalone system binary.
pub fn discover_rust_toolchain_sysroot() -> Option<PathBuf> {
    static CACHED_SYSROOT: OnceLock<Option<PathBuf>> = OnceLock::new();
    CACHED_SYSROOT
        .get_or_init(|| {
            if let Ok(canon) = fs::canonicalize("/usr/bin/rustc") {
                if canon.is_file()
                    && canon
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n != "rustup")
                {
                    return None;
                }
            }

            let mut roots = Vec::new();
            if let Ok(rh) = std::env::var("RUSTUP_HOME") {
                roots.push(PathBuf::from(rh).join("toolchains"));
            }
            if let Ok(home) = std::env::var("HOME") {
                roots.push(PathBuf::from(home).join(".rustup/toolchains"));
            }
            roots.push(PathBuf::from("/root/.rustup/toolchains"));

            for tc_root in roots {
                let Ok(rd) = fs::read_dir(&tc_root) else {
                    continue;
                };
                let mut candidates: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.join("bin/rustc").is_file())
                    .collect();
                candidates.sort_by(|a, b| {
                    let a_stable = a
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| s.starts_with("stable"));
                    let b_stable = b
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|s| s.starts_with("stable"));
                    b_stable.cmp(&a_stable).then_with(|| a.cmp(b))
                });
                if let Some(best) = candidates.into_iter().next() {
                    return Some(best);
                }
            }
            None
        })
        .clone()
}

/// Resolve a compiler token (`g++`, `gcc`, `rustc`, `nvcc`, etc.) to its canonical host binary.
pub fn resolve_host_compiler_binary(compiler_token: &str) -> Option<PathBuf> {
    let token_path = Path::new(compiler_token);
    if token_path.is_absolute() {
        if let Ok(canon) = fs::canonicalize(token_path) {
            if canon.is_file() {
                return Some(canon);
            }
        }
        return None;
    }

    if compiler_token == "rustc" {
        if let Some(sysroot) = discover_rust_toolchain_sysroot() {
            let tc_rustc = sysroot.join("bin/rustc");
            if let Ok(canon) = fs::canonicalize(&tc_rustc) {
                if canon.is_file() {
                    return Some(canon);
                }
            }
        }
    }

    let mut search_dirs: Vec<PathBuf> = vec![
        PathBuf::from("/usr/local/cuda/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
        PathBuf::from("/bin"),
    ];
    if let Some(sysroot) = discover_rust_toolchain_sysroot() {
        search_dirs.insert(0, sysroot.join("bin"));
    }
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if !dir.to_string_lossy().contains("ccache") {
                search_dirs.push(dir);
            }
        }
    }

    for dir in search_dirs {
        let cand = dir.join(compiler_token);
        if !cand.is_file() {
            continue;
        }
        if let Ok(canon) = fs::canonicalize(&cand) {
            if canon.is_file() {
                return Some(canon);
            }
        }
    }
    None
}
