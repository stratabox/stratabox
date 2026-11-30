//! Node-shared C, C++, CUDA, and Rust content-addressed compilation cache pool
//! (`CompilerCachePool`) + transparent `FnCall` slot compiler wrapper shims + `sccache` integration.

mod hasher;
mod shim;
#[cfg(test)]
mod tests;
mod toolchain;

pub use self::hasher::{
    compute_compile_cache_key, parse_cacheable_compile_command, ParsedCompileCommand,
};
pub use self::shim::{install_compiler_wrapper_shims, SLOT_CCACHE_EVENTS_FILENAME};
pub(crate) use self::shim::harvest_slot_ccache_events;
pub use self::toolchain::{
    build_sccache_env_vars, default_host_sccache_binary, discover_rust_toolchain_sysroot,
    resolve_host_compiler_binary, CompilerCacheConfig, CompilerCacheStats, DirectCompileResult,
};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;
use stratabox_proto::error::{ApiError, ApiResult};
use uuid::Uuid;

/// Default maximum node-shared compilation cache capacity (`2 GiB`).
pub const DEFAULT_COMPILE_CACHE_MAX_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Standard mountpoint of the node-shared compilation cache inside `FnCall` container slots.
pub const IN_SLOT_COMPILE_CACHE_DIR: &str = "/var/cache/stratabox-ccache";

/// Read-only mountpoint of transparent compiler wrapper shims inside `FnCall` container slots.
pub const IN_SLOT_CCACHE_BIN_DIR: &str = "/opt/stratabox-ccache-bin";

/// Optional read-only mountpoint of a host `rustup` toolchain sysroot inside `FnCall` container slots.
pub const IN_SLOT_RUST_TOOLCHAIN_DIR: &str = "/opt/rust-toolchain";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedDiagnostics {
    #[serde(default)]
    stdout: String,
    #[serde(default)]
    stderr: String,
}

#[derive(Debug, Clone)]
struct LruEntry {
    size_bytes: u64,
    seq: u64,
    blob_path: PathBuf,
    meta_path: PathBuf,
    stdout: String,
    stderr: String,
}

#[derive(Debug, Default)]
struct CacheLruState {
    entries: HashMap<String, LruEntry>,
    order: BTreeMap<u64, String>,
    next_seq: u64,
    total_bytes: u64,
}

/// Persistent node-shared compilation artifact cache with atomic writes and bounded byte-size LRU eviction.
pub struct CompilerCachePool {
    config: CompilerCacheConfig,
    blobs_dir: PathBuf,
    lru: Mutex<CacheLruState>,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl CompilerCachePool {
    pub fn new(config: CompilerCacheConfig) -> ApiResult<Self> {
        let blobs_dir = config.cache_dir.join("blobs");
        fs::create_dir_all(&blobs_dir).map_err(|e| {
            ApiError::internal(format!(
                "failed creating compilation cache dir {}: {e}",
                blobs_dir.display()
            ))
        })?;
        if config.sccache_binary.is_some() {
            let _ = fs::create_dir_all(config.cache_dir.join("sccache"));
        }

        let pool = Self {
            config,
            blobs_dir,
            lru: Mutex::new(CacheLruState::default()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        };
        pool.sync_external_blobs_and_evict();
        Ok(pool)
    }

    pub fn with_dir_and_max_bytes(
        cache_dir: impl Into<PathBuf>,
        max_bytes: u64,
    ) -> ApiResult<Self> {
        Self::new(CompilerCacheConfig::new(cache_dir).with_max_bytes(max_bytes))
    }

    pub fn cache_dir(&self) -> &Path {
        &self.config.cache_dir
    }

    pub fn max_bytes(&self) -> u64 {
        self.config.max_bytes
    }

    pub fn sccache_binary(&self) -> Option<&Path> {
        self.config.sccache_binary.as_deref()
    }

    pub fn stats(&self) -> CompilerCacheStats {
        let guard = self.lru.lock();
        CompilerCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries: guard.entries.len() as u64,
            total_bytes: guard.total_bytes,
        }
    }

    pub(crate) fn record_external_events(&self, hits: u64, misses: u64) {
        if hits > 0 {
            self.hits.fetch_add(hits, Ordering::Relaxed);
        }
        if misses > 0 {
            self.misses.fetch_add(misses, Ordering::Relaxed);
            self.sync_external_blobs_and_evict();
        }
    }

    fn paths_for_key(&self, key: &str) -> (PathBuf, PathBuf) {
        let shard = if key.len() >= 2 { &key[..2] } else { "00" };
        let dir = self.blobs_dir.join(shard);
        (
            dir.join(format!("{key}.bin")),
            dir.join(format!("{key}.meta")),
        )
    }

    pub fn sync_external_blobs_and_evict(&self) {
        let Ok(shards) = fs::read_dir(&self.blobs_dir) else {
            return;
        };
        let mut discovered: Vec<(i64, String, PathBuf, PathBuf, u64)> = Vec::new();
        for shard_ent in shards.flatten() {
            let Ok(files) = fs::read_dir(shard_ent.path()) else {
                continue;
            };
            for file_ent in files.flatten() {
                let p = file_ent.path();
                let Some(fname) = p.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                let Some(key) = fname.strip_suffix(".bin") else {
                    continue;
                };
                if key.starts_with(".tmp.") || key.is_empty() {
                    continue;
                }
                if let Ok(meta) = fs::metadata(&p) {
                    if meta.is_file() {
                        let meta_p = p.with_extension("meta");
                        discovered.push((meta.mtime(), key.to_string(), p, meta_p, meta.len()));
                    }
                }
            }
        }
        discovered.sort_by_key(|item| item.0);

        let mut guard = self.lru.lock();
        for (_, key, blob_path, meta_path, size_bytes) in discovered {
            if guard.entries.contains_key(&key) {
                continue;
            }
            if size_bytes > self.config.max_bytes {
                let _ = fs::remove_file(&blob_path);
                let _ = fs::remove_file(&meta_path);
                self.evictions.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            let diag = fs::read(&meta_path)
                .ok()
                .and_then(|b| serde_json::from_slice::<CachedDiagnostics>(&b).ok())
                .unwrap_or(CachedDiagnostics {
                    stdout: String::new(),
                    stderr: String::new(),
                });
            guard.next_seq = guard.next_seq.saturating_add(1);
            let seq = guard.next_seq;
            guard.total_bytes = guard.total_bytes.saturating_add(size_bytes);
            guard.order.insert(seq, key.clone());
            guard.entries.insert(
                key,
                LruEntry {
                    size_bytes,
                    seq,
                    blob_path,
                    meta_path,
                    stdout: diag.stdout,
                    stderr: diag.stderr,
                },
            );
        }
        self.evict_overflow_locked(&mut guard);
    }

    fn evict_overflow_locked(&self, guard: &mut CacheLruState) {
        while guard.total_bytes > self.config.max_bytes {
            let Some((oldest_seq, oldest_key)) =
                guard.order.iter().next().map(|(&s, k)| (s, k.clone()))
            else {
                guard.total_bytes = 0;
                break;
            };
            guard.order.remove(&oldest_seq);
            if let Some(removed) = guard.entries.remove(&oldest_key) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.size_bytes);
                let _ = fs::remove_file(&removed.blob_path);
                let _ = fs::remove_file(&removed.meta_path);
                self.evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    pub fn try_materialize_cached(
        &self,
        key: &str,
        output_path: &Path,
    ) -> io::Result<Option<(String, String)>> {
        let hit_info = {
            let mut guard = self.lru.lock();
            let state = &mut *guard;
            if let Some(entry) = state.entries.get_mut(key) {
                if entry.blob_path.is_file() {
                    let old_seq = entry.seq;
                    state.order.remove(&old_seq);
                    state.next_seq = state.next_seq.saturating_add(1);
                    let new_seq = state.next_seq;
                    entry.seq = new_seq;
                    let blob_p = entry.blob_path.clone();
                    let out_s = entry.stdout.clone();
                    let err_s = entry.stderr.clone();
                    state.order.insert(new_seq, key.to_string());
                    Some((blob_p, out_s, err_s))
                } else {
                    let old_seq = entry.seq;
                    let sz = entry.size_bytes;
                    state.order.remove(&old_seq);
                    state.entries.remove(key);
                    state.total_bytes = state.total_bytes.saturating_sub(sz);
                    None
                }
            } else {
                let (disk_blob, disk_meta) = self.paths_for_key(key);
                if let Ok(meta) = fs::metadata(&disk_blob) {
                    if meta.is_file() && meta.len() <= self.config.max_bytes {
                        let diag = fs::read(&disk_meta)
                            .ok()
                            .and_then(|b| serde_json::from_slice::<CachedDiagnostics>(&b).ok())
                            .unwrap_or(CachedDiagnostics {
                                stdout: String::new(),
                                stderr: String::new(),
                            });
                        guard.next_seq = guard.next_seq.saturating_add(1);
                        let seq = guard.next_seq;
                        guard.total_bytes = guard.total_bytes.saturating_add(meta.len());
                        guard.order.insert(seq, key.to_string());
                        guard.entries.insert(
                            key.to_string(),
                            LruEntry {
                                size_bytes: meta.len(),
                                seq,
                                blob_path: disk_blob.clone(),
                                meta_path: disk_meta,
                                stdout: diag.stdout.clone(),
                                stderr: diag.stderr.clone(),
                            },
                        );
                        self.evict_overflow_locked(&mut guard);
                        Some((disk_blob, diag.stdout, diag.stderr))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        let Some((blob_path, cached_stdout, cached_stderr)) = hit_info else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return Ok(None);
        };

        if let Some(parent) = output_path.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::symlink_metadata(output_path).is_ok() {
            let _ = fs::remove_file(output_path);
        }
        fs::copy(&blob_path, output_path)?;
        fs::set_permissions(output_path, fs::Permissions::from_mode(0o755))?;
        self.hits.fetch_add(1, Ordering::Relaxed);
        Ok(Some((cached_stdout, cached_stderr)))
    }

    pub fn store_compiled_artifact(
        &self,
        key: &str,
        artifact_path: &Path,
        stdout: &str,
        stderr: &str,
    ) -> io::Result<bool> {
        let meta = fs::symlink_metadata(artifact_path)?;
        if !meta.file_type().is_file() {
            return Ok(false);
        }
        let size_bytes = meta.len();
        if size_bytes == 0 || size_bytes > self.config.max_bytes {
            return Ok(false);
        }

        let (blob_path, meta_path) = self.paths_for_key(key);
        if let Some(shard_dir) = blob_path.parent() {
            fs::create_dir_all(shard_dir)?;
        }

        let uid = Uuid::new_v4().simple();
        let tmp_blob = blob_path.with_file_name(format!(".tmp.{key}.{uid}.bin"));
        fs::copy(artifact_path, &tmp_blob)?;
        let _ = fs::set_permissions(&tmp_blob, fs::Permissions::from_mode(0o555));
        if let Err(e) = fs::rename(&tmp_blob, &blob_path) {
            let _ = fs::remove_file(&tmp_blob);
            return Err(e);
        }

        if !stdout.is_empty() || !stderr.is_empty() {
            let tmp_meta = meta_path.with_file_name(format!(".tmp.{key}.{uid}.meta"));
            if let Ok(json) = serde_json::to_vec(&CachedDiagnostics {
                stdout: stdout.to_string(),
                stderr: stderr.to_string(),
            }) {
                if fs::write(&tmp_meta, &json).is_ok() {
                    let _ = fs::rename(&tmp_meta, &meta_path);
                } else {
                    let _ = fs::remove_file(&tmp_meta);
                }
            }
        }

        let mut guard = self.lru.lock();
        if let Some(prev) = guard.entries.remove(key) {
            guard.order.remove(&prev.seq);
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.size_bytes);
        }
        guard.next_seq = guard.next_seq.saturating_add(1);
        let seq = guard.next_seq;
        guard.total_bytes = guard.total_bytes.saturating_add(size_bytes);
        guard.order.insert(seq, key.to_string());
        guard.entries.insert(
            key.to_string(),
            LruEntry {
                size_bytes,
                seq,
                blob_path,
                meta_path,
                stdout: stdout.to_string(),
                stderr: stderr.to_string(),
            },
        );
        self.evict_overflow_locked(&mut guard);
        Ok(true)
    }

    pub fn compile_command(
        &self,
        work_dir: &Path,
        cmd: &str,
        env: &BTreeMap<String, String>,
    ) -> ApiResult<DirectCompileResult> {
        let t0 = Instant::now();
        let Some(parsed) = parse_cacheable_compile_command(cmd) else {
            return Err(ApiError::invalid_argument(format!(
                "command is not a single-output cacheable compile invocation: {cmd}"
            )));
        };

        let key = compute_compile_cache_key(&parsed, work_dir, env)
            .map_err(|e| ApiError::internal(format!("failed computing compile cache key: {e}")))?;
        let out_path = work_dir.join(&parsed.output_rel_path);

        if let Some((stdout, stderr)) = self
            .try_materialize_cached(&key, &out_path)
            .map_err(|e| ApiError::internal(format!("compile cache materialization error: {e}")))?
        {
            return Ok(DirectCompileResult {
                exit_code: 0,
                stdout,
                stderr,
                cache_hit: true,
                duration_ms: t0.elapsed().as_millis() as u64,
                cache_key: Some(key),
            });
        }

        let compiler_bin = resolve_host_compiler_binary(&parsed.compiler_token)
            .unwrap_or_else(|| PathBuf::from(&parsed.compiler_token));

        let mut command = if let Some(ref sccache) = self.config.sccache_binary {
            let mut c = Command::new(sccache);
            c.arg(&compiler_bin);
            for (k, v) in build_sccache_env_vars(sccache, &self.config.cache_dir) {
                c.env(k, v);
            }
            c
        } else {
            Command::new(&compiler_bin)
        };

        command
            .args(&parsed.raw_args_after_compiler)
            .current_dir(work_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            command.env(k, v);
        }

        let out = command.output().map_err(|e| {
            ApiError::internal(format!(
                "failed executing compiler '{}': {e}",
                compiler_bin.display()
            ))
        })?;
        let exit_code = out.status.code().unwrap_or(-1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

        if exit_code == 0 && out_path.is_file() {
            let _ = self.store_compiled_artifact(&key, &out_path, &stdout, &stderr);
        }

        Ok(DirectCompileResult {
            exit_code,
            stdout,
            stderr,
            cache_hit: false,
            duration_ms: t0.elapsed().as_millis() as u64,
            cache_key: Some(key),
        })
    }
}
