//! Pluggable remote snapshot backend (`SharedDir`, Peer-Edge HTTP `Range`, and S3 HTTP `Range`).

use super::super::store::validate_snapshot_id;
use super::s3_client::S3SnapshotClient;
use crate::common::proc_fs::sibling_temp_path;
use async_trait::async_trait;
use reqwest::header::RANGE;
use reqwest::StatusCode;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::{RemoteSnapshotS3Config, SnapshotChunkManifest};
use stratabox_proto::traits::RemoteChunkFetcher;
use uuid::Uuid;

/// Pluggable remote snapshot store supporting SharedDir, S3 HTTP Range, and Peer-Edge HTTP Range.
#[derive(Clone)]
pub enum RemoteSnapshotBackend {
    SharedDir(PathBuf),
    S3(S3SnapshotClient),
    PeerHttp {
        endpoint: String,
        client: reqwest::Client,
    },
}

impl RemoteSnapshotBackend {
    pub fn shared_dir(dir: impl Into<PathBuf>) -> ApiResult<Self> {
        let p = dir.into();
        fs::create_dir_all(&p).map_err(|e| {
            ApiError::internal(format!(
                "failed creating shared snapshot directory {}: {e}",
                p.display()
            ))
        })?;
        Ok(Self::SharedDir(p))
    }

    pub fn s3(cfg: RemoteSnapshotS3Config) -> ApiResult<Self> {
        Ok(Self::S3(S3SnapshotClient::new(cfg)?))
    }

    pub fn peer_http(endpoint: impl Into<String>) -> Self {
        let ep = endpoint.into().trim_end_matches('/').to_string();
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_default();
        Self::PeerHttp {
            endpoint: ep,
            client,
        }
    }

    /// Discover default remote snapshot backend from config or `STRATABOX_SNAPSHOT_SHARED_DIR` / S3 env vars.
    pub fn from_config_or_env(
        shared_dir: Option<&Path>,
        s3_cfg: Option<&RemoteSnapshotS3Config>,
    ) -> ApiResult<Option<Self>> {
        if let Some(s3) = s3_cfg {
            return Ok(Some(Self::s3(s3.clone())?));
        }
        if let Some(dir) = shared_dir {
            return Ok(Some(Self::shared_dir(dir)?));
        }
        if let Some(s3_env) = S3SnapshotClient::from_env() {
            return Ok(Some(Self::S3(s3_env)));
        }
        if let Ok(dir_env) = std::env::var("STRATABOX_SNAPSHOT_SHARED_DIR") {
            let trimmed = dir_env.trim();
            if !trimmed.is_empty() {
                return Ok(Some(Self::shared_dir(trimmed)?));
            }
        }
        Ok(None)
    }

    /// Publish all snapshot artifacts (`vmstate.bin`, `mem.blob`, optional disk blobs) and
    /// `chunk_manifest.json` (uploaded last so readers never observe a manifest before its blobs).
    pub async fn publish_bundle(
        &self,
        manifest: &SnapshotChunkManifest,
        local_export_dir: &Path,
    ) -> ApiResult<()> {
        let snap_id = &manifest.info.snapshot_id;
        validate_snapshot_id(snap_id)?;

        let mut artifacts = vec!["vmstate.bin".to_string(), "mem.blob".to_string()];
        if let Some(ref rw) = manifest.rw_disk {
            artifacts.push(rw.artifact_name.clone());
        }
        if let Some(ref dk) = manifest.docker_disk {
            artifacts.push(dk.artifact_name.clone());
        }

        match self {
            Self::SharedDir(root) => {
                let dst_dir = root.join(snap_id);
                let src_dir = local_export_dir.to_path_buf();
                let manifest_json = serde_json::to_vec_pretty(manifest)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                tokio::task::spawn_blocking(move || -> ApiResult<()> {
                    fs::create_dir_all(&dst_dir)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    for art in &artifacts {
                        let src = src_dir.join(art);
                        if src.is_file() {
                            let dst = dst_dir.join(art);
                            let tmp = sibling_temp_path(&dst, "pub");
                            fs::copy(&src, &tmp).map_err(|e| ApiError::internal(e.to_string()))?;
                            fs::rename(&tmp, &dst)
                                .map_err(|e| ApiError::internal(e.to_string()))?;
                        }
                    }
                    let target_m = dst_dir.join("chunk_manifest.json");
                    let tmp_m =
                        dst_dir.join(format!(".chunk_manifest.{}.tmp", Uuid::new_v4().simple()));
                    let mut f = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&tmp_m)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    f.write_all(&manifest_json)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    f.sync_all()
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    drop(f);
                    fs::rename(&tmp_m, &target_m)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    Ok(())
                })
                .await
                .map_err(|e| ApiError::internal(e.to_string()))??;
                Ok(())
            }
            Self::S3(s3) => {
                for art in &artifacts {
                    let src = local_export_dir.join(art);
                    if src.is_file() {
                        let bytes = tokio::fs::read(&src)
                            .await
                            .map_err(|e| ApiError::internal(e.to_string()))?;
                        s3.put_bytes(snap_id, art, bytes).await?;
                    }
                }
                let manifest_json = serde_json::to_vec_pretty(manifest)
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                s3.put_bytes(snap_id, "chunk_manifest.json", manifest_json)
                    .await?;
                Ok(())
            }
            Self::PeerHttp { .. } => Ok(()),
        }
    }

    pub async fn fetch_manifest(&self, snapshot_id: &str) -> ApiResult<SnapshotChunkManifest> {
        validate_snapshot_id(snapshot_id)?;
        match self {
            Self::SharedDir(root) => {
                let path = root.join(snapshot_id).join("chunk_manifest.json");
                let bytes = match tokio::fs::read(&path).await {
                    Ok(b) => b,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {
                        return Err(ApiError::not_found(format!(
                            "remote snapshot '{snapshot_id}' not found in shared dir"
                        )));
                    }
                    Err(e) => return Err(ApiError::internal(e.to_string())),
                };
                serde_json::from_slice(&bytes).map_err(|e| {
                    ApiError::internal(format!("corrupt remote chunk_manifest.json: {e}"))
                })
            }
            Self::S3(s3) => {
                let bytes = s3.get_full(snapshot_id, "chunk_manifest.json").await?;
                serde_json::from_slice(&bytes)
                    .map_err(|e| ApiError::internal(format!("corrupt S3 chunk_manifest.json: {e}")))
            }
            Self::PeerHttp { endpoint, client } => {
                let url = format!("{endpoint}/v1/edge/snapshots/{snapshot_id}/remote_manifest");
                let resp = client.get(&url).send().await.map_err(|e| {
                    ApiError::internal(format!("peer manifest GET {url} failed: {e}"))
                })?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Err(ApiError::not_found(format!(
                        "snapshot '{snapshot_id}' not found on peer edge"
                    )));
                }
                if !resp.status().is_success() {
                    return Err(ApiError::internal(format!(
                        "peer manifest GET {url} returned {}",
                        resp.status()
                    )));
                }
                resp.json::<SnapshotChunkManifest>()
                    .await
                    .map_err(|e| ApiError::internal(format!("invalid peer manifest JSON: {e}")))
            }
        }
    }
}

#[async_trait]
impl RemoteChunkFetcher for RemoteSnapshotBackend {
    async fn fetch_range(
        &self,
        snapshot_id: &str,
        artifact: &str,
        offset: u64,
        len: u64,
    ) -> ApiResult<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        validate_snapshot_id(snapshot_id)?;
        match self {
            Self::SharedDir(root) => {
                let path = root.join(snapshot_id).join(artifact);
                tokio::task::spawn_blocking(move || -> ApiResult<Vec<u8>> {
                    let f = File::open(&path).map_err(|e| {
                        if e.kind() == io::ErrorKind::NotFound {
                            ApiError::not_found(format!(
                                "shared snapshot artifact {} not found",
                                path.display()
                            ))
                        } else {
                            ApiError::internal(e.to_string())
                        }
                    })?;
                    let mut buf = vec![0u8; len as usize];
                    let mut done = 0usize;
                    while done < buf.len() {
                        let n = f
                            .read_at(&mut buf[done..], offset + done as u64)
                            .map_err(|e| ApiError::internal(e.to_string()))?;
                        if n == 0 {
                            buf.truncate(done);
                            break;
                        }
                        done += n;
                    }
                    Ok(buf)
                })
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?
            }
            Self::S3(s3) => s3.get_range(snapshot_id, artifact, offset, len).await,
            Self::PeerHttp { endpoint, client } => {
                let end_incl = offset.saturating_add(len - 1);
                let range_val = format!("bytes={offset}-{end_incl}");
                let url =
                    format!("{endpoint}/v1/edge/snapshots/{snapshot_id}/artifacts/{artifact}");
                let resp = client
                    .get(&url)
                    .header(RANGE, &range_val)
                    .send()
                    .await
                    .map_err(|e| {
                        ApiError::internal(format!("peer Range GET {url} ({range_val}) failed: {e}"))
                    })?;
                let status = resp.status();
                if status == StatusCode::NOT_FOUND {
                    return Err(ApiError::not_found(format!(
                        "peer snapshot '{snapshot_id}' artifact '{artifact}' not found"
                    )));
                }
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| ApiError::internal(format!("peer Range body error: {e}")))?;
                if status == StatusCode::PARTIAL_CONTENT {
                    return Ok(bytes.to_vec());
                }
                if status == StatusCode::OK {
                    let start = (offset as usize).min(bytes.len());
                    let end = (offset.saturating_add(len) as usize).min(bytes.len());
                    return Ok(bytes[start..end].to_vec());
                }
                Err(ApiError::internal(format!(
                    "peer Range GET {url} returned unexpected status {status}"
                )))
            }
        }
    }
}
