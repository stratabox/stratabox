//! Native `reqwest` S3 snapshot object client (`PUT`, `GET`, `GET Range`) backed by shared
//! `stratabox_proto::sigv4` request signing and endpoint parsing.

use super::super::store::validate_snapshot_id;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, HOST, RANGE};
use reqwest::StatusCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use stratabox_proto::crypto::sha256_hex;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::RemoteSnapshotS3Config;
use stratabox_proto::sigv4::{
    parse_s3_endpoint_url, sign_s3_v4_request, SigV4Params, EMPTY_PAYLOAD_SHA256,
};

/// Native `reqwest` + shared `stratabox_proto::sigv4` S3 snapshot object client
/// (`PUT`, `GET`, `GET Range`).
#[derive(Clone)]
pub struct S3SnapshotClient {
    cfg: RemoteSnapshotS3Config,
    client: reqwest::Client,
}

impl S3SnapshotClient {
    pub fn new(cfg: RemoteSnapshotS3Config) -> ApiResult<Self> {
        let _ = parse_s3_endpoint_url(&cfg.endpoint).map_err(ApiError::invalid_argument)?;
        if cfg.bucket.trim().is_empty() {
            return Err(ApiError::invalid_argument("S3 bucket must not be empty"));
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .build()
            .map_err(|e| ApiError::internal(format!("failed building S3 HTTP client: {e}")))?;
        Ok(Self { cfg, client })
    }

    /// Construct from `STRATABOX_SNAPSHOT_S3_ENDPOINT` + `STRATABOX_SNAPSHOT_S3_BUCKET`
    /// (falling back to `STRATABOX_S3_*` / `AWS_*` env vars) if configured.
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("STRATABOX_SNAPSHOT_S3_ENDPOINT")
            .or_else(|_| std::env::var("STRATABOX_S3_ENDPOINT"))
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let bucket = std::env::var("STRATABOX_SNAPSHOT_S3_BUCKET")
            .or_else(|_| std::env::var("STRATABOX_S3_BUCKET"))
            .ok()
            .filter(|s| !s.trim().is_empty())?;
        let prefix = std::env::var("STRATABOX_SNAPSHOT_S3_PREFIX")
            .unwrap_or_else(|_| "snapshots".to_string());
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

        Self::new(RemoteSnapshotS3Config {
            endpoint,
            bucket,
            prefix,
            region,
            access_key,
            secret_key,
            path_style,
        })
        .ok()
    }

    pub(super) fn sign_s3_request(
        &self,
        method: &str,
        snapshot_id: &str,
        artifact: &str,
        range_header: Option<&str>,
        payload_sha256: &str,
        epoch_secs: u64,
    ) -> ApiResult<(String, HeaderMap)> {
        validate_snapshot_id(snapshot_id)?;
        let parsed =
            parse_s3_endpoint_url(&self.cfg.endpoint).map_err(ApiError::invalid_argument)?;
        let clean_prefix = self.cfg.prefix.trim_matches('/');
        let key = if clean_prefix.is_empty() {
            format!("{snapshot_id}/{artifact}")
        } else {
            format!("{clean_prefix}/{snapshot_id}/{artifact}")
        };

        let (host_header, raw_uri_path) = if self.cfg.path_style {
            let raw = if parsed.base_path.is_empty() {
                format!("/{}/{key}", self.cfg.bucket)
            } else {
                format!("/{}/{}/{key}", parsed.base_path, self.cfg.bucket)
            };
            (parsed.authority, raw)
        } else {
            let vhost = format!("{}.{}", self.cfg.bucket, parsed.authority);
            let raw = if parsed.base_path.is_empty() {
                format!("/{key}")
            } else {
                format!("/{}/{key}", parsed.base_path)
            };
            (vhost, raw)
        };

        let range_pair = [("range", range_header.unwrap_or_default())];
        let extra_headers: &[(&str, &str)] = if range_header.is_some() {
            &range_pair
        } else {
            &[]
        };

        let signed = sign_s3_v4_request(&SigV4Params {
            method,
            raw_uri_path: &raw_uri_path,
            canonical_query: "",
            host_header: &host_header,
            extra_headers,
            payload_sha256,
            region: &self.cfg.region,
            access_key: &self.cfg.access_key,
            secret_key: &self.cfg.secret_key,
            session_token: None,
            epoch_secs,
        });

        let url = format!("{}://{}{}", parsed.scheme, host_header, signed.canonical_uri);
        let mut headers = HeaderMap::new();
        headers.insert(
            HOST,
            HeaderValue::from_str(&host_header)
                .map_err(|e| ApiError::invalid_argument(format!("invalid S3 host header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-date"),
            HeaderValue::from_str(&signed.amz_date)
                .map_err(|e| ApiError::internal(format!("invalid x-amz-date: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("x-amz-content-sha256"),
            HeaderValue::from_str(&signed.payload_sha256)
                .map_err(|e| ApiError::internal(format!("invalid x-amz-content-sha256: {e}")))?,
        );
        if let Some(r) = range_header {
            headers.insert(
                RANGE,
                HeaderValue::from_str(r)
                    .map_err(|e| ApiError::internal(format!("invalid Range header: {e}")))?,
            );
        }
        if !self.cfg.access_key.is_empty() {
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&signed.authorization)
                    .map_err(|e| ApiError::internal(format!("invalid Authorization header: {e}")))?,
            );
        }
        Ok((url, headers))
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub async fn put_bytes(
        &self,
        snapshot_id: &str,
        artifact: &str,
        data: Vec<u8>,
    ) -> ApiResult<()> {
        let payload_hash = sha256_hex(&data);
        let (url, headers) = self.sign_s3_request(
            "PUT",
            snapshot_id,
            artifact,
            None,
            &payload_hash,
            Self::now_secs(),
        )?;
        let resp = self
            .client
            .put(&url)
            .headers(headers)
            .body(data)
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("S3 PUT {url} failed: {e}")))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApiError::internal(format!(
                "S3 PUT {url} returned {status}: {body}"
            )));
        }
        Ok(())
    }

    pub async fn get_full(&self, snapshot_id: &str, artifact: &str) -> ApiResult<Vec<u8>> {
        let (url, headers) = self.sign_s3_request(
            "GET",
            snapshot_id,
            artifact,
            None,
            EMPTY_PAYLOAD_SHA256,
            Self::now_secs(),
        )?;
        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("S3 GET {url} failed: {e}")))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(ApiError::not_found(format!(
                "S3 snapshot '{snapshot_id}' artifact '{artifact}' not found"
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
            .map_err(|e| ApiError::internal(format!("S3 GET {url} body error: {e}")))?;
        Ok(bytes.to_vec())
    }

    pub async fn get_range(
        &self,
        snapshot_id: &str,
        artifact: &str,
        offset: u64,
        len: u64,
    ) -> ApiResult<Vec<u8>> {
        if len == 0 {
            return Ok(Vec::new());
        }
        let end_incl = offset.saturating_add(len - 1);
        let range_val = format!("bytes={offset}-{end_incl}");
        let (url, headers) = self.sign_s3_request(
            "GET",
            snapshot_id,
            artifact,
            Some(&range_val),
            EMPTY_PAYLOAD_SHA256,
            Self::now_secs(),
        )?;
        let resp = self
            .client
            .get(&url)
            .headers(headers)
            .send()
            .await
            .map_err(|e| ApiError::internal(format!("S3 Range GET {url} failed: {e}")))?;
        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(ApiError::not_found(format!(
                "S3 snapshot '{snapshot_id}' artifact '{artifact}' not found"
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| ApiError::internal(format!("S3 Range GET {url} body error: {e}")))?;
        if status == StatusCode::PARTIAL_CONTENT {
            return Ok(bytes.to_vec());
        }
        if status == StatusCode::OK {
            let start = (offset as usize).min(bytes.len());
            let end = (offset.saturating_add(len) as usize).min(bytes.len());
            return Ok(bytes[start..end].to_vec());
        }
        Err(ApiError::internal(format!(
            "S3 Range GET {url} ({range_val}) returned unexpected status {status}"
        )))
    }
}
