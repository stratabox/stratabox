//! S3 SigV4 request builder (delegating to `stratabox_proto::sigv4`) and remote store push/pull
//! configuration for `EdgeDaemon` snapshots.

use super::remote_artifacts::EdgeRemoteStore;
use crate::service::EdgeDaemon;
use axum::http::header::{AUTHORIZATION, HOST, RANGE};
use axum::http::{HeaderMap, HeaderName, HeaderValue};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use stratabox_proto::sigv4::{parse_s3_endpoint_url, sign_s3_v4_request, SigV4Params};
use stratabox_proto::{ApiError, ApiResult, RemoteSnapshotS3Config};

impl EdgeDaemon {
    pub(super) fn configured_push_stores(&self) -> Vec<EdgeRemoteStore> {
        let mut stores = Vec::new();
        if let Some(ref s3_cfg) = self.inner.config.snapshot_s3 {
            stores.push(EdgeRemoteStore::S3 {
                cfg: s3_cfg.clone(),
                client: self.inner.http_client.clone(),
            });
        } else if let Some(env_s3) = env_s3_config() {
            stores.push(EdgeRemoteStore::S3 {
                cfg: env_s3,
                client: self.inner.http_client.clone(),
            });
        }

        if let Some(ref dir) = self.inner.config.shared_snapshot_dir {
            stores.push(EdgeRemoteStore::SharedDir(dir.clone()));
        } else if let Ok(env_dir) = std::env::var("STRATABOX_SNAPSHOT_SHARED_DIR") {
            let trimmed = env_dir.trim();
            if !trimmed.is_empty() {
                stores.push(EdgeRemoteStore::SharedDir(PathBuf::from(trimmed)));
            }
        }
        stores
    }

    pub(super) fn candidate_pull_stores(
        &self,
        peer_source_endpoint: Option<&str>,
    ) -> Vec<EdgeRemoteStore> {
        let mut stores = self.configured_push_stores();
        if let Some(peer_ep) = peer_source_endpoint
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let clean_peer = peer_ep.trim_end_matches('/').to_string();
            let my_ep = self
                .inner
                .advertised_endpoint
                .read()
                .trim_end_matches('/')
                .to_string();
            if clean_peer != my_ep {
                stores.push(EdgeRemoteStore::PeerHttp {
                    endpoint: clean_peer,
                    client: self.inner.http_client.clone(),
                });
            }
        }
        stores
    }

    pub(super) async fn publish_snapshot_to_configured_stores(
        &self,
        snapshot_id: &str,
        fallback_project_id: Option<&str>,
    ) -> ApiResult<()> {
        let stores = self.configured_push_stores();
        if stores.is_empty() {
            return Ok(());
        }
        let mut manifest = match self
            .inner
            .runtime
            .export_snapshot_chunk_manifest(snapshot_id)
            .await
        {
            Ok(m) => m,
            Err(_) => return Ok(()),
        };
        if manifest.info.edge_id.is_empty() {
            manifest.info.edge_id = self.inner.config.edge_id.clone();
        }
        if manifest.info.project_id.is_none() {
            manifest.info.project_id = fallback_project_id.map(str::to_string);
        }

        let mut artifacts = vec!["vmstate.bin".to_string(), "mem.blob".to_string()];
        if let Some(ref rw) = manifest.rw_disk {
            artifacts.push(rw.artifact_name.clone());
        }
        if let Some(ref dk) = manifest.docker_disk {
            artifacts.push(dk.artifact_name.clone());
        }

        let manifest_bytes =
            serde_json::to_vec_pretty(&manifest).map_err(|e| ApiError::internal(e.to_string()))?;

        for store in stores {
            for art in &artifacts {
                if let Ok((_, data)) = self
                    .inner
                    .runtime
                    .read_snapshot_artifact_range(snapshot_id, art, 0, None)
                    .await
                {
                    store.put_bytes(snapshot_id, art, data).await?;
                }
            }
            store
                .put_bytes(snapshot_id, "chunk_manifest.json", manifest_bytes.clone())
                .await?;
        }
        Ok(())
    }
}

fn env_s3_config() -> Option<RemoteSnapshotS3Config> {
    let endpoint = std::env::var("STRATABOX_SNAPSHOT_S3_ENDPOINT")
        .or_else(|_| std::env::var("STRATABOX_S3_ENDPOINT"))
        .ok()
        .filter(|s| !s.trim().is_empty())?;
    let bucket = std::env::var("STRATABOX_SNAPSHOT_S3_BUCKET")
        .or_else(|_| std::env::var("STRATABOX_S3_BUCKET"))
        .ok()
        .filter(|s| !s.trim().is_empty())?;
    let prefix =
        std::env::var("STRATABOX_SNAPSHOT_S3_PREFIX").unwrap_or_else(|_| "snapshots".to_string());
    let region = std::env::var("STRATABOX_SNAPSHOT_S3_REGION")
        .or_else(|_| std::env::var("AWS_REGION"))
        .unwrap_or_else(|_| "us-east-1".to_string());
    let access_key = std::env::var("STRATABOX_SNAPSHOT_S3_ACCESS_KEY")
        .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
        .unwrap_or_default();
    let secret_key = std::env::var("STRATABOX_SNAPSHOT_S3_SECRET_KEY")
        .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
        .unwrap_or_default();
    let path_style = std::env::var("STRATABOX_SNAPSHOT_S3_PATH_STYLE")
        .map(|v| v != "false" && v != "0")
        .unwrap_or(true);
    Some(RemoteSnapshotS3Config {
        endpoint,
        bucket,
        prefix,
        region,
        access_key,
        secret_key,
        path_style,
    })
}

pub(super) fn build_signed_s3_request(
    method: &str,
    cfg: &RemoteSnapshotS3Config,
    snapshot_id: &str,
    artifact: &str,
    range: Option<&str>,
    payload_sha: &str,
) -> ApiResult<(String, HeaderMap)> {
    stratabox_proto::id::validate_snapshot_id(snapshot_id)?;
    let parsed = parse_s3_endpoint_url(&cfg.endpoint).map_err(ApiError::invalid_argument)?;

    let pfx = cfg.prefix.trim_matches('/');
    let key = if pfx.is_empty() {
        format!("{snapshot_id}/{artifact}")
    } else {
        format!("{pfx}/{snapshot_id}/{artifact}")
    };

    let (host, raw_uri) = if cfg.path_style {
        let uri = if parsed.base_path.is_empty() {
            format!("/{}/{key}", cfg.bucket)
        } else {
            format!("/{}/{}/{key}", parsed.base_path, cfg.bucket)
        };
        (parsed.authority.clone(), uri)
    } else {
        let vhost = format!("{}.{}", cfg.bucket, parsed.authority);
        let uri = if parsed.base_path.is_empty() {
            format!("/{key}")
        } else {
            format!("/{}/{key}", parsed.base_path)
        };
        (vhost, uri)
    };

    let epoch_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let extra_range: [(&str, &str); 1];
    let extra_headers: &[(&str, &str)] = match range {
        Some(r) => {
            extra_range = [("range", r)];
            &extra_range
        }
        None => &[],
    };

    let signed = sign_s3_v4_request(&SigV4Params {
        method,
        raw_uri_path: &raw_uri,
        canonical_query: "",
        host_header: &host,
        extra_headers,
        payload_sha256: payload_sha,
        region: &cfg.region,
        access_key: &cfg.access_key,
        secret_key: &cfg.secret_key,
        session_token: None,
        epoch_secs,
    });

    let url = format!("{}://{host}{}", parsed.scheme, signed.canonical_uri);

    let mut headers = HeaderMap::new();
    headers.insert(
        HOST,
        HeaderValue::from_str(&host).map_err(|e| ApiError::invalid_argument(e.to_string()))?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&signed.amz_date).map_err(|e| ApiError::internal(e.to_string()))?,
    );
    headers.insert(
        HeaderName::from_static("x-amz-content-sha256"),
        HeaderValue::from_str(&signed.payload_sha256)
            .map_err(|e| ApiError::internal(e.to_string()))?,
    );
    if let Some(r) = range {
        headers.insert(
            RANGE,
            HeaderValue::from_str(r).map_err(|e| ApiError::internal(e.to_string()))?,
        );
    }
    if !cfg.access_key.is_empty() {
        headers.insert(
            AUTHORIZATION,
            HeaderValue::from_str(&signed.authorization)
                .map_err(|e| ApiError::internal(e.to_string()))?,
        );
    }
    Ok((url, headers))
}
