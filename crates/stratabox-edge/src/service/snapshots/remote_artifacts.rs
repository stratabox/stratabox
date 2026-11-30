//! Cross-node 256 KiB snapshot chunk stores (`SharedDir`, AWS SigV4 `S3`, and `PeerHttp` Range
//! requests) plus peer-edge manifest/artifact handlers.

use super::s3_push::build_signed_s3_request;
use crate::service::EdgeDaemon;
use async_trait::async_trait;
use axum::http::header::RANGE;
use axum::http::StatusCode;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;
use stratabox_proto::crypto::{sha256_hex, EMPTY_SHA256_HEX};
use stratabox_proto::{
    ApiError, ApiResult, RemoteChunkFetcher, RemoteSnapshotS3Config, SnapshotChunkManifest,
};
use uuid::Uuid;

#[derive(Clone)]
pub(super) enum EdgeRemoteStore {
    SharedDir(PathBuf),
    S3 {
        cfg: RemoteSnapshotS3Config,
        client: reqwest::Client,
    },
    PeerHttp {
        endpoint: String,
        client: reqwest::Client,
    },
}

impl EdgeRemoteStore {
    pub(super) async fn put_bytes(
        &self,
        snapshot_id: &str,
        artifact: &str,
        data: Vec<u8>,
    ) -> ApiResult<()> {
        match self {
            Self::SharedDir(root) => {
                let dst_dir = root.join(snapshot_id);
                let art_owned = artifact.to_string();
                tokio::task::spawn_blocking(move || -> ApiResult<()> {
                    fs::create_dir_all(&dst_dir).map_err(|e| ApiError::internal(e.to_string()))?;
                    let target = dst_dir.join(&art_owned);
                    let tmp = dst_dir.join(format!(".{art_owned}.{}.tmp", Uuid::new_v4().simple()));
                    let mut f = OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .open(&tmp)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    f.write_all(&data)
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    f.sync_all()
                        .map_err(|e| ApiError::internal(e.to_string()))?;
                    drop(f);
                    fs::rename(&tmp, &target).map_err(|e| ApiError::internal(e.to_string()))?;
                    Ok(())
                })
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?
            }
            Self::S3 { cfg, client } => {
                let payload_sha = sha256_hex(&data);
                let (url, headers) =
                    build_signed_s3_request("PUT", cfg, snapshot_id, artifact, None, &payload_sha)?;
                let resp = client
                    .put(&url)
                    .headers(headers)
                    .body(data)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("S3 PUT {url} failed: {e}")))?;
                if !resp.status().is_success() {
                    return Err(ApiError::internal(format!(
                        "S3 PUT {url} returned {}",
                        resp.status()
                    )));
                }
                Ok(())
            }
            Self::PeerHttp { .. } => Ok(()),
        }
    }

    pub(super) async fn get_manifest(&self, snapshot_id: &str) -> ApiResult<SnapshotChunkManifest> {
        match self {
            Self::SharedDir(root) => {
                let path = root.join(snapshot_id).join("chunk_manifest.json");
                let bytes = match tokio::fs::read(&path).await {
                    Ok(b) => b,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        return Err(ApiError::not_found(format!(
                            "snapshot '{snapshot_id}' not found in shared store"
                        )));
                    }
                    Err(e) => return Err(ApiError::internal(e.to_string())),
                };
                serde_json::from_slice(&bytes)
                    .map_err(|e| ApiError::internal(format!("corrupt chunk_manifest.json: {e}")))
            }
            Self::S3 { cfg, client } => {
                let (url, headers) = build_signed_s3_request(
                    "GET",
                    cfg,
                    snapshot_id,
                    "chunk_manifest.json",
                    None,
                    EMPTY_SHA256_HEX,
                )?;
                let resp = client
                    .get(&url)
                    .headers(headers)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("S3 GET {url} failed: {e}")))?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Err(ApiError::not_found(format!(
                        "snapshot '{snapshot_id}' not found in S3"
                    )));
                }
                if !resp.status().is_success() {
                    return Err(ApiError::internal(format!(
                        "S3 GET {url} returned {}",
                        resp.status()
                    )));
                }
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                serde_json::from_slice(&bytes)
                    .map_err(|e| ApiError::internal(format!("corrupt S3 chunk_manifest.json: {e}")))
            }
            Self::PeerHttp { endpoint, client } => {
                let url = format!("{endpoint}/v1/edge/snapshots/{snapshot_id}/remote_manifest");
                let resp = client
                    .get(&url)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("peer GET {url} failed: {e}")))?;
                if resp.status() == StatusCode::NOT_FOUND {
                    return Err(ApiError::not_found(format!(
                        "snapshot '{snapshot_id}' not found on peer edge"
                    )));
                }
                if !resp.status().is_success() {
                    return Err(ApiError::internal(format!(
                        "peer GET {url} returned {}",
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
impl RemoteChunkFetcher for EdgeRemoteStore {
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
        match self {
            Self::SharedDir(root) => {
                let path = root.join(snapshot_id).join(artifact);
                tokio::task::spawn_blocking(move || -> ApiResult<Vec<u8>> {
                    let f = File::open(&path).map_err(|e| {
                        if e.kind() == std::io::ErrorKind::NotFound {
                            ApiError::not_found(format!(
                                "shared snapshot artifact {} missing",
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
            Self::S3 { cfg, client } => {
                let end_incl = offset.saturating_add(len - 1);
                let range_str = format!("bytes={offset}-{end_incl}");
                let (url, headers) = build_signed_s3_request(
                    "GET",
                    cfg,
                    snapshot_id,
                    artifact,
                    Some(&range_str),
                    EMPTY_SHA256_HEX,
                )?;
                let resp = client
                    .get(&url)
                    .headers(headers)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("S3 Range GET {url} failed: {e}")))?;
                let status = resp.status();
                if status == StatusCode::NOT_FOUND {
                    return Err(ApiError::not_found(format!(
                        "S3 artifact '{artifact}' for '{snapshot_id}' not found"
                    )));
                }
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                if status == StatusCode::PARTIAL_CONTENT {
                    return Ok(bytes.to_vec());
                }
                if status == StatusCode::OK {
                    let s = (offset as usize).min(bytes.len());
                    let e = (offset.saturating_add(len) as usize).min(bytes.len());
                    return Ok(bytes[s..e].to_vec());
                }
                Err(ApiError::internal(format!(
                    "S3 Range GET {url} returned {status}"
                )))
            }
            Self::PeerHttp { endpoint, client } => {
                let end_incl = offset.saturating_add(len - 1);
                let range_str = format!("bytes={offset}-{end_incl}");
                let url =
                    format!("{endpoint}/v1/edge/snapshots/{snapshot_id}/artifacts/{artifact}");
                let resp = client
                    .get(&url)
                    .header(RANGE, &range_str)
                    .send()
                    .await
                    .map_err(|e| ApiError::internal(format!("peer Range GET {url} failed: {e}")))?;
                let status = resp.status();
                if status == StatusCode::NOT_FOUND {
                    return Err(ApiError::not_found(format!(
                        "peer artifact '{artifact}' for '{snapshot_id}' not found"
                    )));
                }
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| ApiError::internal(e.to_string()))?;
                if status == StatusCode::PARTIAL_CONTENT {
                    return Ok(bytes.to_vec());
                }
                if status == StatusCode::OK {
                    let s = (offset as usize).min(bytes.len());
                    let e = (offset.saturating_add(len) as usize).min(bytes.len());
                    return Ok(bytes[s..e].to_vec());
                }
                Err(ApiError::internal(format!(
                    "peer Range GET {url} returned {status}"
                )))
            }
        }
    }
}

impl EdgeDaemon {
    /// Export portable 256 KiB [`SnapshotChunkManifest`] for peer-edge HTTP Range pulling.
    pub async fn get_snapshot_remote_manifest(
        &self,
        snapshot_id: &str,
    ) -> ApiResult<SnapshotChunkManifest> {
        let valid_id = self.validate_snapshot_id(snapshot_id)?;
        let mut manifest = self
            .inner
            .runtime
            .export_snapshot_chunk_manifest(valid_id)
            .await
            .map_err(|e| self.tag_err(e))?;
        if manifest.info.edge_id.is_empty() {
            manifest.info.edge_id = self.inner.config.edge_id.clone();
        }
        Ok(manifest)
    }

    /// Serve byte range `[offset, offset + len)` of a snapshot artifact (`mem.blob`, `vmstate.bin`, etc.).
    pub async fn read_snapshot_artifact_range(
        &self,
        snapshot_id: &str,
        artifact: &str,
        offset: u64,
        len: Option<u64>,
    ) -> ApiResult<(u64, Vec<u8>)> {
        let valid_id = self.validate_snapshot_id(snapshot_id)?;
        self.inner
            .runtime
            .read_snapshot_artifact_range(valid_id, artifact, offset, len)
            .await
            .map_err(|e| self.tag_err(e))
    }
}
