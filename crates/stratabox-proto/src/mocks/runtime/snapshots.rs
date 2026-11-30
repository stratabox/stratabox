//! Snapshot CRUD, local/remote chunked clone, and materialization handlers for [`MockSandboxRuntime`].

use super::{decode_mock_upper_and_sessions, MockSandboxEntry, MockSandboxRuntime, MockSnapshotEntry};
use crate::constants::ON_DEMAND_CHUNK_BYTES;
use crate::error::{ApiError, ApiResult};
use crate::id::{validate_snapshot_id, SandboxId};
use crate::models::{
    BackendKind, CreateSnapshotRequest, SnapshotChunkEntry, SnapshotChunkManifest, SnapshotInfo,
    SnapshotKind, SnapshotRestoreMode, SnapshotSparseExtent,
};
use crate::traits::{
    AetherEndpoint, MountedRootfs, RemoteChunkFetcher, SandboxSpawnSpec, SpawnedSandbox,
};
use base64::engine::general_purpose::STANDARD as B64_STD;
use base64::Engine as _;
use dashmap::DashMap;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

fn snapshot_dir_files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    if !root.exists() {
        return out;
    }
    let mut stack = vec![(root.to_path_buf(), PathBuf::new())];
    while let Some((cur, rel)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for item in rd.flatten() {
            let path = item.path();
            let next_rel = rel.join(item.file_name());
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push((path, next_rel));
            } else if meta.is_file() {
                if let Ok(bytes) = std::fs::read(&path) {
                    out.insert(next_rel, bytes);
                }
            }
        }
    }
    out
}

fn mock_chunk_digest(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(64);
    for lane in 0u64..4 {
        let mut h: u64 = 0xcbf29ce484222325u64 ^ lane.wrapping_mul(0x9e3779b97f4a7c15);
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{h:016x}");
    }
    out
}

impl MockSandboxRuntime {
    pub(super) async fn create_snapshot_impl(
        &self,
        sandbox_id: &SandboxId,
        req: &CreateSnapshotRequest,
    ) -> ApiResult<SnapshotInfo> {
        let snapshot_id = match req.snapshot_id.as_deref() {
            Some(custom) => validate_snapshot_id(custom)?.to_string(),
            None => format!("snap-{}", Uuid::new_v4().simple()),
        };

        if self.snapshots.contains_key(&snapshot_id) {
            return Err(ApiError::already_exists(format!(
                "snapshot '{snapshot_id}' already exists"
            )));
        }

        let mut entry = self
            .sandboxes
            .get_mut(sandbox_id)
            .ok_or_else(|| ApiError::not_found(format!("sandbox {sandbox_id} not found")))?;
        if !entry.alive {
            return Err(ApiError::sandbox_failed(
                "cannot snapshot failed/dead sandbox",
            ));
        }

        let parent_snapshot_id = match req.snapshot_kind {
            SnapshotKind::Full => None,
            SnapshotKind::Diff => entry.last_snapshot_id.clone(),
        };
        let effective_kind =
            if req.snapshot_kind == SnapshotKind::Diff && parent_snapshot_id.is_some() {
                SnapshotKind::Diff
            } else {
                SnapshotKind::Full
            };
        let mem_size_bytes = entry.memory_limit_mb.saturating_mul(1024 * 1024);
        let dirty_bytes = match effective_kind {
            SnapshotKind::Full => mem_size_bytes,
            SnapshotKind::Diff => (4 * 1024 * 1024u64).min(mem_size_bytes),
        };
        let files = snapshot_dir_files(&entry.merged_dir);
        let sessions: BTreeMap<String, BTreeMap<String, String>> = entry
            .sessions
            .iter()
            .map(|s| (s.key().clone(), s.value().clone()))
            .collect();
        let info = SnapshotInfo {
            snapshot_id: snapshot_id.clone(),
            source_sandbox_id: sandbox_id.clone(),
            edge_id: sandbox_id.edge_id().to_string(),
            project_id: None,
            backend: entry.backend,
            snapshot_kind: effective_kind,
            parent_snapshot_id,
            mem_size_bytes,
            dirty_bytes,
            memory_limit_mb: entry.memory_limit_mb,
            cpu_cores_limit: entry.cpu_cores_limit,
            created_at_ms: crate::now_epoch_ms(),
            labels: req.labels.clone(),
        };

        if !req.keep_running {
            entry.paused = true;
        } else if !entry.paused
            && matches!(entry.backend, BackendKind::MicroVm | BackendKind::FullVm)
        {
            entry.pid = self.alloc_mock_pid();
        }
        entry.last_snapshot_id = Some(snapshot_id.clone());
        drop(entry);

        self.snapshots.insert(
            snapshot_id,
            MockSnapshotEntry {
                info: info.clone(),
                files,
                sessions,
            },
        );
        Ok(info)
    }

    pub(super) async fn clone_from_snapshot_impl(
        &self,
        spec: &SandboxSpawnSpec,
        snapshot_id: &str,
        restore_mode: SnapshotRestoreMode,
    ) -> ApiResult<SpawnedSandbox> {
        let snap = self
            .snapshots
            .get(snapshot_id)
            .ok_or_else(|| ApiError::not_found(format!("snapshot '{snapshot_id}' not found")))?
            .clone();

        if !self.supported.contains(&snap.info.backend) {
            return Err(ApiError::invalid_argument(format!(
                "backend {:?} not supported by mock runtime",
                snap.info.backend
            )));
        }

        let merged_dir = spec.host_runtime_dir.join("mock_merged");
        let upper_dir = spec.host_runtime_dir.join("mock_upper");
        let work_dir = spec.host_runtime_dir.join("mock_work");
        tokio::fs::create_dir_all(&merged_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        tokio::fs::create_dir_all(&upper_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        tokio::fs::create_dir_all(&work_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let cloned_rootfs = (snap.info.backend == BackendKind::Container).then(|| MountedRootfs {
            sandbox_id: spec.sandbox_id.clone(),
            merged_dir: merged_dir.clone(),
            upper_dir: upper_dir.clone(),
            work_dir,
            lower_dirs: Vec::new(),
            pmem_layer_files: Vec::new(),
            pmem_layer_blobs: Vec::new(),
            writable_block_dev: None,
            docker_block_dev: None,
        });

        for (rel, bytes) in &snap.files {
            let target = merged_dir.join(rel);
            if let Some(parent) = target.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            tokio::fs::write(&target, bytes)
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }

        let restored_sessions = Arc::new(DashMap::new());
        for (sid, map) in &snap.sessions {
            restored_sessions.insert(sid.clone(), map.clone());
        }

        let pid = self.alloc_mock_pid();
        self.sandboxes.insert(
            spec.sandbox_id.clone(),
            MockSandboxEntry {
                alive: true,
                paused: false,
                pid,
                backend: snap.info.backend,
                memory_limit_mb: snap.info.memory_limit_mb,
                cpu_cores_limit: snap.info.cpu_cores_limit.max(1),
                merged_dir,
                upper_dir,
                lower_dirs: Vec::new(),
                network_rules: spec.request.network_rules.clone(),
                custom_allowlist: spec.request.custom_network_allowlist.clone(),
                last_snapshot_id: Some(snapshot_id.to_string()),
                sessions: restored_sessions,
            },
        );
        self.clone_restore_modes
            .insert(spec.sandbox_id.clone(), restore_mode);
        let mode_label = match restore_mode {
            SnapshotRestoreMode::Uffd => "uffd",
            SnapshotRestoreMode::File | SnapshotRestoreMode::Auto => "file",
        };
        self.actual_restore_modes
            .insert(spec.sandbox_id.clone(), mode_label.to_string());

        Ok(SpawnedSandbox {
            sandbox_id: spec.sandbox_id.clone(),
            pid: Some(pid),
            aether_endpoint: AetherEndpoint::MockInMemory {
                key: spec.sandbox_id.to_string(),
            },
            cgroup_path: None,
            rootfs: cloned_rootfs,
        })
    }

    pub(super) async fn export_snapshot_chunk_manifest_impl(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<SnapshotChunkManifest> {
        let snap = self
            .snapshots
            .get(snapshot_id)
            .ok_or_else(|| ApiError::not_found(format!("snapshot '{snapshot_id}' not found")))?
            .clone();

        let chunk_sz = ON_DEMAND_CHUNK_BYTES;
        let vmstate_bytes = format!("mock-vmstate:{}", snap.info.snapshot_id).into_bytes();
        let vmstate_b64 = B64_STD.encode(&vmstate_bytes);

        let total_blob_len =
            (chunk_sz * 2).min(snap.info.mem_size_bytes.max(chunk_sz as u64) as usize);
        let mut mem_blob = vec![0u8; total_blob_len];
        for (i, b) in mem_blob.iter_mut().enumerate() {
            *b = ((i / 4096) as u8).wrapping_add(0x41);
        }

        let mut chunks = Vec::new();
        let mut off = 0usize;
        let mut idx = 0u64;
        while off < mem_blob.len() {
            let end = (off + chunk_sz).min(mem_blob.len());
            let slice = &mem_blob[off..end];
            chunks.push(SnapshotChunkEntry {
                chunk_index: idx,
                logical_offset: off as u64,
                blob_offset: off as u64,
                len: slice.len() as u32,
                sha256: mock_chunk_digest(slice),
            });
            off = end;
            idx += 1;
        }

        let mut upper_files_b64 = BTreeMap::new();
        for (rel, bytes) in &snap.files {
            let key = rel.to_string_lossy().replace('\\', "/");
            upper_files_b64.insert(key, B64_STD.encode(bytes));
        }
        if !snap.sessions.is_empty() {
            if let Ok(sess_json) = serde_json::to_vec(&snap.sessions) {
                upper_files_b64.insert(".stratabox_mock_sessions.json".into(), B64_STD.encode(sess_json));
            }
        }

        self.exported_blobs
            .insert((snapshot_id.to_string(), "vmstate.bin".into()), vmstate_bytes);
        self.exported_blobs
            .insert((snapshot_id.to_string(), "mem.blob".into()), mem_blob.clone());

        Ok(SnapshotChunkManifest {
            info: snap.info,
            chunk_size: chunk_sz as u32,
            vmstate_b64,
            mem_blob_bytes: mem_blob.len() as u64,
            extents: vec![SnapshotSparseExtent {
                start: 0,
                end: mem_blob.len() as u64,
            }],
            chunks,
            rw_disk: None,
            docker_disk: None,
            pmem_layer_files: Vec::new(),
            pmem_layer_blobs: Vec::new(),
            staged_pmem_backings: Vec::new(),
            staged_ro_drive_backings: Vec::new(),
            has_tap: false,
            guest_mac: None,
            guest_ip: None,
            host_ip: None,
            vsock_port: 5500,
            upper_files_b64,
            lower_dirs: Vec::new(),
        })
    }

    pub(super) async fn clone_from_remote_chunks_uffd_impl(
        &self,
        spec: &SandboxSpawnSpec,
        manifest: &SnapshotChunkManifest,
        chunk_fetcher: Arc<dyn RemoteChunkFetcher>,
    ) -> ApiResult<SpawnedSandbox> {
        if !self.supported.contains(&manifest.info.backend) {
            return Err(ApiError::invalid_argument(format!(
                "backend {:?} not supported by mock runtime",
                manifest.info.backend
            )));
        }

        if let Some(first) = manifest.chunks.first() {
            let data = chunk_fetcher
                .fetch_range(
                    &manifest.info.snapshot_id,
                    "mem.blob",
                    first.blob_offset,
                    u64::from(first.len),
                )
                .await?;
            if data.len() != first.len as usize {
                return Err(ApiError::internal(format!(
                    "short remote chunk read for '{}': expected {}, got {}",
                    manifest.info.snapshot_id,
                    first.len,
                    data.len()
                )));
            }
        }

        let merged_dir = spec.host_runtime_dir.join("mock_merged");
        let upper_dir = spec.host_runtime_dir.join("mock_upper");
        let work_dir = spec.host_runtime_dir.join("mock_work");
        tokio::fs::create_dir_all(&merged_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        tokio::fs::create_dir_all(&upper_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        tokio::fs::create_dir_all(&work_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;

        let cloned_rootfs =
            (manifest.info.backend == BackendKind::Container).then(|| MountedRootfs {
                sandbox_id: spec.sandbox_id.clone(),
                merged_dir: merged_dir.clone(),
                upper_dir: upper_dir.clone(),
                work_dir,
                lower_dirs: Vec::new(),
                pmem_layer_files: Vec::new(),
                pmem_layer_blobs: Vec::new(),
                writable_block_dev: None,
                docker_block_dev: None,
            });

        let (files, sessions) = decode_mock_upper_and_sessions(&manifest.upper_files_b64)?;
        for (rel, bytes) in &files {
            let target = merged_dir.join(rel);
            if let Some(parent) = target.parent() {
                let _ = tokio::fs::create_dir_all(parent).await;
            }
            tokio::fs::write(&target, bytes)
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
        }

        let restored_sessions = Arc::new(DashMap::new());
        for (sid, map) in sessions {
            restored_sessions.insert(sid, map);
        }

        let pid = self.alloc_mock_pid();
        self.sandboxes.insert(
            spec.sandbox_id.clone(),
            MockSandboxEntry {
                alive: true,
                paused: false,
                pid,
                backend: manifest.info.backend,
                memory_limit_mb: manifest.info.memory_limit_mb,
                cpu_cores_limit: manifest.info.cpu_cores_limit.max(1),
                merged_dir,
                upper_dir,
                lower_dirs: Vec::new(),
                network_rules: spec.request.network_rules.clone(),
                custom_allowlist: spec.request.custom_network_allowlist.clone(),
                last_snapshot_id: Some(manifest.info.snapshot_id.clone()),
                sessions: restored_sessions,
            },
        );
        self.clone_restore_modes
            .insert(spec.sandbox_id.clone(), SnapshotRestoreMode::Uffd);
        self.actual_restore_modes
            .insert(spec.sandbox_id.clone(), "uffd".to_string());

        Ok(SpawnedSandbox {
            sandbox_id: spec.sandbox_id.clone(),
            pid: Some(pid),
            aether_endpoint: AetherEndpoint::MockInMemory {
                key: spec.sandbox_id.to_string(),
            },
            cgroup_path: None,
            rootfs: cloned_rootfs,
        })
    }
}
