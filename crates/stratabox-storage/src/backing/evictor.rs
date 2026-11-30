//! Thread-safe refcounted High/Low Watermark Local L2 Chunk LRU Evictor.
//!
//! Protects chunks belonging to any actively mounted sandbox layer (`refcount > 0`) via RAII
//! [`LayerPinGuard`] handles while evicting unpinned cold 256 KiB chunks in strict LRU order
//! whenever either `max_l2_bytes` or host filesystem usage (`libc::statvfs`) crosses the configured
//! high watermark (`85%` default) until usage drops to or below the low watermark (`70%` default).

use super::core::ChunkedLayerManifest;
use crate::fs_util::safe_layer_slug;
use crate::stats::StorageMetrics;
use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::UNIX_EPOCH;

mod config;
#[cfg(test)]
mod tests;

pub use config::*;

pub(crate) type InFlightChunkPredicate<'a> = &'a dyn Fn(&str, u32) -> bool;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct ChunkKey {
    blob_slug: String,
    chunk_idx: u32,
}

#[derive(Debug, Clone, Copy)]
struct ChunkLruEntry {
    size_bytes: u64,
    seq: u64,
}

#[derive(Debug, Clone)]
enum PinTarget {
    Layer(String),
    BlobSlug(String),
}

/// RAII pin guard keeping a mounted layer's or VM blob's L2 chunks immune to LRU eviction.
///
/// Automatically decrements the active reference count when dropped (including on early error
/// returns during `prepare_rootfs` and normal `cleanup_rootfs` / `cleanup_rootfs_blocking`).
pub struct LayerPinGuard {
    evictor: Arc<L2ChunkEvictor>,
    target: Option<PinTarget>,
}

impl std::fmt::Debug for LayerPinGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LayerPinGuard")
            .field("target", &self.target)
            .finish()
    }
}

impl Drop for LayerPinGuard {
    fn drop(&mut self) {
        if let Some(target) = self.target.take() {
            self.evictor.release_pin_target(target);
        }
    }
}

struct EvictorState {
    config: L2WatermarkConfig,
    entries: HashMap<ChunkKey, ChunkLruEntry>,
    lru_order: BTreeMap<u64, ChunkKey>,
    next_seq: u64,
    cached_bytes: u64,
    evicted_chunks: u64,
    evicted_bytes: u64,
    layer_refcounts: HashMap<String, usize>,
    blob_refcounts: HashMap<String, usize>,
    layer_blobs: HashMap<String, HashSet<String>>,
}

impl EvictorState {
    fn new(config: L2WatermarkConfig) -> Self {
        Self {
            config: config.normalized(),
            entries: HashMap::new(),
            lru_order: BTreeMap::new(),
            next_seq: 1,
            cached_bytes: 0,
            evicted_chunks: 0,
            evicted_bytes: 0,
            layer_refcounts: HashMap::new(),
            blob_refcounts: HashMap::new(),
            layer_blobs: HashMap::new(),
        }
    }

    #[inline]
    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        s
    }

    fn upsert_chunk(&mut self, key: ChunkKey, size_bytes: u64) {
        let seq = self.alloc_seq();
        if let Some(prev) = self
            .entries
            .insert(key.clone(), ChunkLruEntry { size_bytes, seq })
        {
            self.lru_order.remove(&prev.seq);
            self.cached_bytes = self.cached_bytes.saturating_sub(prev.size_bytes);
        }
        self.cached_bytes = self.cached_bytes.saturating_add(size_bytes);
        self.lru_order.insert(seq, key);
    }

    fn touch_existing_chunk(&mut self, key: &ChunkKey) -> bool {
        let Some(old_seq) = self.entries.get(key).map(|e| e.seq) else {
            return false;
        };
        let new_seq = self.alloc_seq();
        if let Some(ent) = self.entries.get_mut(key) {
            self.lru_order.remove(&old_seq);
            ent.seq = new_seq;
            self.lru_order.insert(new_seq, key.clone());
            true
        } else {
            false
        }
    }

    fn remove_chunk(&mut self, key: &ChunkKey) -> Option<u64> {
        if let Some(prev) = self.entries.remove(key) {
            self.lru_order.remove(&prev.seq);
            self.cached_bytes = self.cached_bytes.saturating_sub(prev.size_bytes);
            Some(prev.size_bytes)
        } else {
            None
        }
    }

    fn collect_pinned_blob_slugs(&self) -> HashSet<String> {
        let mut pinned = HashSet::new();
        for (slug, &rc) in &self.blob_refcounts {
            if rc > 0 {
                pinned.insert(slug.clone());
            }
        }
        for (layer_id, &rc) in &self.layer_refcounts {
            if rc > 0 {
                pinned.insert(safe_layer_slug(&format!("blob:{layer_id}")));
                pinned.insert(safe_layer_slug(layer_id));
                if let Some(mapped) = self.layer_blobs.get(layer_id) {
                    for slug in mapped {
                        pinned.insert(slug.clone());
                    }
                }
            }
        }
        pinned
    }
}

/// Thread-safe refcounted High/Low Watermark LRU evictor for `local_l2_dir/chunks`.
pub struct L2ChunkEvictor {
    local_l2_dir: PathBuf,
    chunks_dir: PathBuf,
    metrics: Arc<StorageMetrics>,
    state: Mutex<EvictorState>,
}

impl L2ChunkEvictor {
    /// Initialize `L2ChunkEvictor` over `local_l2_dir` and scan any pre-existing L2 chunks on disk.
    pub fn new(
        local_l2_dir: impl Into<PathBuf>,
        config: L2WatermarkConfig,
        metrics: Arc<StorageMetrics>,
    ) -> Self {
        let local_l2_dir = local_l2_dir.into();
        let chunks_dir = local_l2_dir.join("chunks");
        let evictor = Self {
            local_l2_dir,
            chunks_dir,
            metrics,
            state: Mutex::new(EvictorState::new(config)),
        };
        evictor.scan_existing_l2_dir();
        evictor
    }

    /// Update watermark configuration dynamically at runtime.
    pub fn set_watermark_config(&self, config: L2WatermarkConfig) {
        self.state.lock().config = config.normalized();
    }

    /// Read current watermark configuration.
    pub fn watermark_config(&self) -> L2WatermarkConfig {
        self.state.lock().config.clone()
    }

    /// Return a point-in-time snapshot of cached L2 bytes, chunks, pins, and eviction totals.
    pub fn snapshot(&self) -> L2EvictorSnapshot {
        let st = self.state.lock();
        let pinned_blobs = st.collect_pinned_blob_slugs().len();
        L2EvictorSnapshot {
            cached_chunks: st.entries.len(),
            cached_bytes: st.cached_bytes,
            pinned_layers: st.layer_refcounts.len(),
            pinned_blobs,
            evicted_chunks: st.evicted_chunks,
            evicted_bytes: st.evicted_bytes,
        }
    }

    /// Active reference count for `layer_id` (`> 0` while mounted by one or more sandboxes).
    pub fn layer_refcount(&self, layer_id: &str) -> usize {
        self.state
            .lock()
            .layer_refcounts
            .get(layer_id)
            .copied()
            .unwrap_or(0)
    }

    /// Active direct pin reference count for `blob_id` (`> 0` while pinned).
    pub fn blob_refcount(&self, blob_id: &str) -> usize {
        let slug = safe_layer_slug(blob_id);
        let st = self.state.lock();
        st.blob_refcounts
            .get(&slug)
            .or_else(|| st.blob_refcounts.get(blob_id))
            .copied()
            .unwrap_or(0)
    }

    /// Returns `true` if chunks belonging to `blob_id` (or `blob_slug`) are currently protected
    /// by any active layer or blob pin (`refcount > 0`).
    pub fn is_blob_pinned(&self, blob_id_or_slug: &str) -> bool {
        let st = self.state.lock();
        let pinned = st.collect_pinned_blob_slugs();
        pinned.contains(blob_id_or_slug) || pinned.contains(&safe_layer_slug(blob_id_or_slug))
    }

    /// Record that `layer_id` is backed by `blob_id` so pinning `layer_id` protects `blob_id`'s chunks.
    pub fn register_layer_blob(&self, layer_id: &str, blob_id: &str) {
        let blob_slug = safe_layer_slug(blob_id);
        let mut st = self.state.lock();
        let set = st.layer_blobs.entry(layer_id.to_string()).or_default();
        set.insert(blob_slug);
        if !blob_id.contains('/') && !blob_id.contains(':') {
            set.insert(blob_id.to_string());
        }
    }

    /// Increment active reference count on `layer_id`, returning an RAII [`LayerPinGuard`] that
    /// decrements the pin automatically on drop.
    pub fn pin_layer(self: &Arc<Self>, layer_id: impl Into<String>) -> LayerPinGuard {
        let layer_id = layer_id.into();
        {
            let mut st = self.state.lock();
            *st.layer_refcounts.entry(layer_id.clone()).or_insert(0) += 1;
        }
        LayerPinGuard {
            evictor: Arc::clone(self),
            target: Some(PinTarget::Layer(layer_id)),
        }
    }

    /// Increment active reference count directly on `blob_id`, returning an RAII [`LayerPinGuard`].
    pub fn pin_blob(self: &Arc<Self>, blob_id: impl Into<String>) -> LayerPinGuard {
        let raw = blob_id.into();
        let slug = safe_layer_slug(&raw);
        {
            let mut st = self.state.lock();
            *st.blob_refcounts.entry(slug.clone()).or_insert(0) += 1;
        }
        LayerPinGuard {
            evictor: Arc::clone(self),
            target: Some(PinTarget::BlobSlug(slug)),
        }
    }

    fn release_pin_target(&self, target: PinTarget) {
        let mut dropped_to_zero = false;
        {
            let mut st = self.state.lock();
            match target {
                PinTarget::Layer(layer_id) => {
                    if let Some(rc) = st.layer_refcounts.get_mut(&layer_id) {
                        *rc = rc.saturating_sub(1);
                        if *rc == 0 {
                            st.layer_refcounts.remove(&layer_id);
                            dropped_to_zero = true;
                        }
                    }
                }
                PinTarget::BlobSlug(slug) => {
                    if let Some(rc) = st.blob_refcounts.get_mut(&slug) {
                        *rc = rc.saturating_sub(1);
                        if *rc == 0 {
                            st.blob_refcounts.remove(&slug);
                            dropped_to_zero = true;
                        }
                    }
                }
            }
            if dropped_to_zero {
                let _ = self.evict_if_needed_locked(&mut st, None, None);
            }
        }
    }

    /// Promote `(blob_slug, chunk_idx)` to most-recently-used on L2 cache hit.
    pub(crate) fn record_cache_hit(&self, blob_slug: &str, chunk_idx: u32) {
        let key = ChunkKey {
            blob_slug: blob_slug.to_string(),
            chunk_idx,
        };
        self.state.lock().touch_existing_chunk(&key);
    }

    /// Record a newly persisted L2 chunk `(blob_slug, chunk_idx)` of `size_bytes` and run
    /// high->low watermark LRU eviction if needed.
    pub(crate) fn record_insert_and_maybe_evict(
        &self,
        blob_slug: &str,
        chunk_idx: u32,
        size_bytes: u64,
        is_in_flight: Option<InFlightChunkPredicate<'_>>,
    ) -> EvictionPassReport {
        let key = ChunkKey {
            blob_slug: blob_slug.to_string(),
            chunk_idx,
        };
        let mut st = self.state.lock();
        st.upsert_chunk(key.clone(), size_bytes);
        self.evict_if_needed_locked(&mut st, Some(&key), is_in_flight)
    }

    /// Explicitly evaluate watermarks and evict unpinned cold chunks down to low watermark if needed.
    pub fn maybe_evict(&self) -> EvictionPassReport {
        let mut st = self.state.lock();
        self.evict_if_needed_locked(&mut st, None, None)
    }

    /// Rescan `local_l2_dir/chunks` and `local_l2_dir/layers` on startup or after external changes.
    pub fn scan_existing_l2_dir(&self) {
        let layers_dir = self.local_l2_dir.join("layers");
        let mut discovered_layer_blobs: Vec<(String, String)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&layers_dir) {
            for ent in rd.flatten() {
                let manifest_path = ent.path().join("layer_manifest.json");
                if let Ok(bytes) = fs::read(&manifest_path) {
                    if let Ok(m) = serde_json::from_slice::<ChunkedLayerManifest>(&bytes) {
                        discovered_layer_blobs.push((m.layer_id, safe_layer_slug(&m.blob_id)));
                    }
                }
            }
        }

        let mut discovered_chunks: Vec<(u128, ChunkKey, u64)> = Vec::new();
        if let Ok(blob_dirs) = fs::read_dir(&self.chunks_dir) {
            for blob_ent in blob_dirs.flatten() {
                let Ok(ft) = blob_ent.file_type() else {
                    continue;
                };
                if !ft.is_dir() {
                    continue;
                }
                let blob_slug = blob_ent.file_name().to_string_lossy().to_string();
                if blob_slug.starts_with('.') {
                    continue;
                }
                let Ok(files) = fs::read_dir(blob_ent.path()) else {
                    continue;
                };
                for file_ent in files.flatten() {
                    let fname = file_ent.file_name().to_string_lossy().to_string();
                    let Some(chunk_idx) = parse_chunk_filename(&fname) else {
                        continue;
                    };
                    let Ok(meta) = file_ent.metadata() else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let mtime_ns = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    discovered_chunks.push((
                        mtime_ns,
                        ChunkKey {
                            blob_slug: blob_slug.clone(),
                            chunk_idx,
                        },
                        meta.len(),
                    ));
                }
            }
        }

        // Oldest mtime first so oldest on-disk chunks receive the smallest `seq` (evicted first).
        discovered_chunks.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let mut st = self.state.lock();
        for (layer_id, blob_slug) in discovered_layer_blobs {
            st.layer_blobs
                .entry(layer_id)
                .or_default()
                .insert(blob_slug);
        }
        st.entries.clear();
        st.lru_order.clear();
        st.cached_bytes = 0;
        for (_, key, size_bytes) in discovered_chunks {
            st.upsert_chunk(key, size_bytes);
        }
    }

    fn sample_fs_usage(config: &L2WatermarkConfig, target_dir: &Path) -> Option<FilesystemUsage> {
        if let Some(probe) = &config.disk_probe {
            probe(target_dir)
        } else {
            sample_filesystem_usage_statvfs(target_dir)
        }
    }

    fn evict_if_needed_locked(
        &self,
        st: &mut EvictorState,
        protected_key: Option<&ChunkKey>,
        is_in_flight: Option<InFlightChunkPredicate<'_>>,
    ) -> EvictionPassReport {
        let high_pct = u128::from(st.config.high_watermark_pct);
        let low_pct = u128::from(st.config.low_watermark_pct);

        let (l2_over_high, l2_low_target) = match st.config.max_l2_bytes {
            Some(max_b) => {
                let high_bytes = ((u128::from(max_b) * high_pct) / 100) as u64;
                let low_bytes = ((u128::from(max_b) * low_pct) / 100) as u64;
                let over = st.cached_bytes > high_bytes || st.cached_bytes > max_b;
                (over, Some(low_bytes))
            }
            None => (false, None),
        };

        let fs_over_high = if st.config.enable_statvfs_watermark {
            Self::sample_fs_usage(&st.config, &self.chunks_dir)
                .is_some_and(|u| u.used_pct >= f64::from(st.config.high_watermark_pct))
        } else {
            false
        };

        if !l2_over_high && !fs_over_high {
            return EvictionPassReport {
                chunks_evicted: 0,
                bytes_evicted: 0,
                remaining_bytes: st.cached_bytes,
                remaining_chunks: st.entries.len(),
            };
        }

        let pinned_slugs = st.collect_pinned_blob_slugs();
        let mut pass_chunks = 0u64;
        let mut pass_bytes = 0u64;

        // Collect candidate `(seq, key)` snapshot in strict ascending LRU order (oldest first).
        let candidates: Vec<(u64, ChunkKey)> = st
            .lru_order
            .iter()
            .map(|(&seq, key)| (seq, key.clone()))
            .collect();

        for (_seq, key) in candidates {
            let l2_satisfied =
                !l2_over_high || l2_low_target.is_none_or(|low| st.cached_bytes <= low);
            let fs_satisfied = !fs_over_high
                || Self::sample_fs_usage(&st.config, &self.chunks_dir)
                    .is_none_or(|u| u.used_pct <= f64::from(st.config.low_watermark_pct));

            if l2_satisfied && fs_satisfied {
                break;
            }

            if pinned_slugs.contains(&key.blob_slug) {
                continue;
            }
            if protected_key.is_some_and(|pk| pk == &key) && l2_low_target != Some(0) {
                continue;
            }
            if is_in_flight.is_some_and(|f| f(&key.blob_slug, key.chunk_idx)) {
                continue;
            }

            let chunk_path = self
                .chunks_dir
                .join(&key.blob_slug)
                .join(format!("chunk_{:06}.bin", key.chunk_idx));

            let unlink_ok = match fs::remove_file(&chunk_path) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
                Err(e) => {
                    tracing::warn!(
                        path = %chunk_path.display(),
                        error = %e,
                        "failed unlinking cold L2 chunk during watermark eviction"
                    );
                    false
                }
            };

            if unlink_ok {
                if let Some(freed) = st.remove_chunk(&key) {
                    st.evicted_chunks = st.evicted_chunks.saturating_add(1);
                    st.evicted_bytes = st.evicted_bytes.saturating_add(freed);
                    pass_chunks += 1;
                    pass_bytes += freed;
                    self.metrics.record_l2_eviction(1, freed);
                }
            }
        }

        EvictionPassReport {
            chunks_evicted: pass_chunks,
            bytes_evicted: pass_bytes,
            remaining_bytes: st.cached_bytes,
            remaining_chunks: st.entries.len(),
        }
    }
}

fn parse_chunk_filename(fname: &str) -> Option<u32> {
    let mid = fname.strip_prefix("chunk_")?.strip_suffix(".bin")?;
    if mid.is_empty() || !mid.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    mid.parse::<u32>().ok()
}
