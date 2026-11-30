//! HTTP `Range` (`206 Partial Content`) object client (`S3RangeBackend`) supporting both
//! SigV4-authenticated S3/MinIO/OSS/R2 buckets and anonymous `hf://` / `http(s)://` origins
//! with a dedicated background Tokio I/O runtime for FUSE and synchronous callers.

use super::anon_http::{parse_content_length, probe_object_via_range_zero};
use super::config::S3BackendConfig;
use crate::backing::core::ChunkedBlobManifest;
use crate::backing::remote::RemoteChunkBackend;
use reqwest::StatusCode;
use std::future::Future;
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use stratabox_proto::crypto::{sha256_base64, sha256_hex};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::sigv4::{
    aws_uri_encode, parse_s3_endpoint_url, sign_s3_v4_request, ParsedEndpointUrl, SigV4Params,
    SignedHeaders, EMPTY_PAYLOAD_SHA256,
};

/// Native S3 / MinIO / OSS / GCS HTTP `Range` chunk backend.
///
/// Owns a dedicated background `tokio` I/O runtime bridged via OS `mpsc` channels so synchronous
/// callers (including `/dev/fuse` kernel read workers, `spawn_blocking` tasks, and `#[tokio::test]`
/// single- or multi-thread executors) never panic or starve.
pub struct S3RangeBackend {
    pub(super) config: S3BackendConfig,
    pub(super) endpoint: ParsedEndpointUrl,
    client: reqwest::Client,
    io_rt: Option<tokio::runtime::Runtime>,
}

impl Drop for S3RangeBackend {
    fn drop(&mut self) {
        if let Some(rt) = self.io_rt.take() {
            // `shutdown_background()` is safe even when `S3RangeBackend` is dropped inside an `async fn`.
            rt.shutdown_background();
        }
    }
}

impl S3RangeBackend {
    /// Initialize `S3RangeBackend` from [`S3BackendConfig`].
    pub fn new(config: S3BackendConfig) -> ApiResult<Self> {
        if config.bucket.trim().is_empty() {
            return Err(ApiError::invalid_argument(
                "S3 bucket name must not be empty",
            ));
        }
        let endpoint = parse_s3_endpoint_url(&config.endpoint).map_err(ApiError::invalid_argument)?;

        let mut builder = reqwest::Client::builder()
            .timeout(config.request_timeout)
            .pool_max_idle_per_host(32);
        if endpoint.is_loopback {
            // Ensure host HTTP_PROXY env vars never hijack local mock/MinIO loopback endpoints.
            builder = builder.no_proxy();
        }
        let client = builder
            .build()
            .map_err(|e| ApiError::internal(format!("failed building S3 reqwest client: {e}")))?;

        let io_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("stratabox-s3-io")
            .enable_all()
            .build()
            .map_err(|e| ApiError::internal(format!("failed starting S3 I/O runtime: {e}")))?;

        Ok(Self {
            config,
            endpoint,
            client,
            io_rt: Some(io_rt),
        })
    }

    /// Initialize `S3RangeBackend` from any supported remote URI (`s3://`, `hf://`, `https://`, `http://`).
    pub fn from_uri(uri: &str) -> ApiResult<Self> {
        Self::new(S3BackendConfig::from_uri(uri)?)
    }

    /// Initialize `S3RangeBackend` from an `"s3://<bucket>[/<prefix>]"` URI + env vars.
    pub fn from_s3_uri(uri: &str) -> ApiResult<Self> {
        Self::new(S3BackendConfig::from_s3_uri(uri)?)
    }

    /// Returns `true` when SigV4 credentials (`access_key` or `secret_key`) are configured.
    pub fn has_credentials(&self) -> bool {
        !self.config.access_key.is_empty() || !self.config.secret_key.is_empty()
    }

    pub fn config(&self) -> &S3BackendConfig {
        &self.config
    }

    /// Resolve relative key into `(full_url, raw_unencoded_uri_path, host_header)`.
    pub(super) fn build_target(&self, key: &str) -> ApiResult<(String, String, String)> {
        let clean_key = key.trim_matches('/');
        if clean_key.is_empty() || clean_key.split('/').any(|seg| seg == "..") {
            return Err(ApiError::invalid_argument(format!(
                "invalid S3 object key {key:?}"
            )));
        }

        let full_key = if self.config.prefix.is_empty() {
            clean_key.to_string()
        } else {
            format!("{}/{clean_key}", self.config.prefix)
        };

        let mut raw_segments: Vec<String> = Vec::new();
        let mut encoded_segments: Vec<String> = Vec::new();
        if !self.endpoint.base_path.is_empty() {
            for seg in self.endpoint.base_path.split('/').filter(|s| !s.is_empty()) {
                raw_segments.push(seg.to_string());
                encoded_segments.push(aws_uri_encode(seg, true));
            }
        }

        let host_header = if self.config.path_style {
            raw_segments.push(self.config.bucket.clone());
            encoded_segments.push(aws_uri_encode(&self.config.bucket, true));
            self.endpoint.authority.clone()
        } else {
            format!("{}.{}", self.config.bucket, self.endpoint.authority)
        };

        for seg in full_key.split('/').filter(|s| !s.is_empty()) {
            raw_segments.push(seg.to_string());
            encoded_segments.push(aws_uri_encode(seg, true));
        }

        let raw_uri_path = format!("/{}", raw_segments.join("/"));
        let encoded_uri_path = format!("/{}", encoded_segments.join("/"));
        let full_url = format!(
            "{}://{}{}",
            self.endpoint.scheme, host_header, encoded_uri_path
        );
        Ok((full_url, raw_uri_path, host_header))
    }

    pub(super) fn sign_headers(
        &self,
        method: &str,
        raw_uri_path: &str,
        host_header: &str,
        extra_headers: &[(&str, &str)],
        payload_sha256: &str,
    ) -> SignedHeaders {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        sign_s3_v4_request(&SigV4Params {
            method,
            raw_uri_path,
            canonical_query: "",
            host_header,
            extra_headers,
            payload_sha256,
            region: &self.config.region,
            access_key: &self.config.access_key,
            secret_key: &self.config.secret_key,
            session_token: self.config.session_token.as_deref(),
            epoch_secs: now_secs,
        })
    }

    fn run_sync<T, F>(&self, fut: F) -> ApiResult<T>
    where
        F: Future<Output = ApiResult<T>> + Send + 'static,
        T: Send + 'static,
    {
        let rt = self
            .io_rt
            .as_ref()
            .ok_or_else(|| ApiError::internal("S3 I/O runtime already shut down"))?;
        let (tx, rx) = mpsc::sync_channel::<ApiResult<T>>(1);
        rt.spawn(async move {
            let _ = tx.send(fut.await);
        });
        let wait_limit = self
            .config
            .request_timeout
            .saturating_add(Duration::from_secs(5));
        rx.recv_timeout(wait_limit).map_err(|e| {
            ApiError::internal(format!(
                "S3 I/O task failed or timed out ({wait_limit:?}): {e}"
            ))
        })?
    }

    fn attach_signed_headers(
        mut req: reqwest::RequestBuilder,
        signed: &SignedHeaders,
    ) -> reqwest::RequestBuilder {
        for (k, v) in &signed.headers {
            req = req.header(k.as_str(), v.as_str());
        }
        req.header("authorization", signed.authorization.as_str())
    }
}

impl RemoteChunkBackend for S3RangeBackend {
    fn backend_kind(&self) -> &'static str {
        "s3_range"
    }

    fn head_object(&self, key: &str) -> ApiResult<Option<u64>> {
        let (url, raw_path, host) = self.build_target(key)?;
        let client = self.client.clone();
        let key_owned = key.to_string();

        if !self.has_credentials() {
            return self.run_sync(async move {
                let req = client
                    .get(&url)
                    .header(reqwest::header::RANGE, "bytes=0-0");
                probe_object_via_range_zero(req, &key_owned).await
            });
        }

        let head_signed = self.sign_headers("HEAD", &raw_path, &host, &[], EMPTY_PAYLOAD_SHA256);
        let range_signed = self.sign_headers(
            "GET",
            &raw_path,
            &host,
            &[("range", "bytes=0-0")],
            EMPTY_PAYLOAD_SHA256,
        );

        self.run_sync(async move {
            let req = Self::attach_signed_headers(client.head(&url), &head_signed);
            let resp = req
                .send()
                .await
                .map_err(|e| ApiError::internal(format!("S3 HEAD {key_owned} failed: {e}")))?;
            match resp.status() {
                StatusCode::OK | StatusCode::NO_CONTENT => {
                    Ok(Some(parse_content_length(resp.headers()).unwrap_or(0)))
                }
                StatusCode::NOT_FOUND => Ok(None),
                StatusCode::FORBIDDEN | StatusCode::METHOD_NOT_ALLOWED => {
                    let fallback_req =
                        Self::attach_signed_headers(client.get(&url), &range_signed);
                    probe_object_via_range_zero(fallback_req, &key_owned).await
                }
                status => Err(ApiError::internal(format!(
                    "S3 HEAD {key_owned} returned unexpected HTTP {status}"
                ))),
            }
        })
    }

    fn get_object(&self, key: &str) -> ApiResult<Vec<u8>> {
        let (url, raw_path, host) = self.build_target(key)?;
        let signed = self
            .has_credentials()
            .then(|| self.sign_headers("GET", &raw_path, &host, &[], EMPTY_PAYLOAD_SHA256));
        let client = self.client.clone();
        let key_owned = key.to_string();

        self.run_sync(async move {
            let req = match &signed {
                Some(s) => Self::attach_signed_headers(client.get(&url), s),
                None => client.get(&url),
            };
            let resp = req
                .send()
                .await
                .map_err(|e| ApiError::internal(format!("S3 GET {key_owned} failed: {e}")))?;
            match resp.status() {
                StatusCode::OK | StatusCode::PARTIAL_CONTENT => resp
                    .bytes()
                    .await
                    .map(|b| b.to_vec())
                    .map_err(|e| ApiError::internal(format!("S3 GET {key_owned} body error: {e}"))),
                StatusCode::NOT_FOUND => Err(ApiError::not_found(format!(
                    "S3 object {key_owned:?} not found (404)"
                ))),
                status => {
                    let body = resp.text().await.unwrap_or_default();
                    Err(ApiError::internal(format!(
                        "S3 GET {key_owned} failed with HTTP {status}: {body}"
                    )))
                }
            }
        })
    }

    fn get_range(&self, key: &str, offset: u64, length: usize) -> ApiResult<Vec<u8>> {
        if length == 0 {
            return Ok(Vec::new());
        }
        let end_inclusive = offset.saturating_add((length as u64).saturating_sub(1));
        let range_value = format!("bytes={offset}-{end_inclusive}");

        let (url, raw_path, host) = self.build_target(key)?;
        let signed = self.has_credentials().then(|| {
            self.sign_headers(
                "GET",
                &raw_path,
                &host,
                &[("range", &range_value)],
                EMPTY_PAYLOAD_SHA256,
            )
        });
        let client = self.client.clone();
        let key_owned = key.to_string();

        self.run_sync(async move {
            let req = match &signed {
                Some(s) => Self::attach_signed_headers(client.get(&url), s),
                None => client
                    .get(&url)
                    .header(reqwest::header::RANGE, &range_value),
            };
            let resp = req.send().await.map_err(|e| {
                ApiError::internal(format!(
                    "S3 GET Range ({offset}-{end_inclusive}) {key_owned} failed: {e}"
                ))
            })?;
            match resp.status() {
                StatusCode::PARTIAL_CONTENT => resp
                    .bytes()
                    .await
                    .map(|b| b.to_vec())
                    .map_err(|e| ApiError::internal(format!("S3 206 body error on {key_owned}: {e}"))),
                StatusCode::OK => {
                    let full = resp.bytes().await.map_err(|e| {
                        ApiError::internal(format!("S3 200 body error on {key_owned}: {e}"))
                    })?;
                    if (offset as usize) >= full.len() {
                        return Ok(Vec::new());
                    }
                    let start = offset as usize;
                    let end = start.saturating_add(length).min(full.len());
                    Ok(full[start..end].to_vec())
                }
                StatusCode::RANGE_NOT_SATISFIABLE => Ok(Vec::new()),
                StatusCode::NOT_FOUND => Err(ApiError::not_found(format!(
                    "S3 object {key_owned:?} not found (404)"
                ))),
                status => {
                    let body = resp.text().await.unwrap_or_default();
                    Err(ApiError::internal(format!(
                        "S3 GET Range ({offset}-{end_inclusive}) {key_owned} failed with HTTP {status}: {body}"
                    )))
                }
            }
        })
    }

    fn put_object(&self, key: &str, data: &[u8]) -> ApiResult<()> {
        if !self.has_credentials() {
            return Err(ApiError::forbidden(format!(
                "cannot PUT object {key:?}: remote backend has no credentials (anonymous read-only mode)"
            )));
        }
        let (url, raw_path, host) = self.build_target(key)?;
        let payload_hash = sha256_hex(data);
        let checksum_b64 = sha256_base64(data);
        let signed = self.sign_headers(
            "PUT",
            &raw_path,
            &host,
            &[("x-amz-checksum-sha256", &checksum_b64)],
            &payload_hash,
        );
        let client = self.client.clone();
        let body_vec = data.to_vec();
        let key_owned = key.to_string();

        self.run_sync(async move {
            let req = Self::attach_signed_headers(client.put(&url).body(body_vec), &signed);
            let resp = req
                .send()
                .await
                .map_err(|e| ApiError::internal(format!("S3 PUT {key_owned} failed: {e}")))?;
            if resp.status().is_success() {
                Ok(())
            } else {
                let status = resp.status();
                let body = resp.text().await.unwrap_or_default();
                Err(ApiError::internal(format!(
                    "S3 PUT {key_owned} failed with HTTP {status}: {body}"
                )))
            }
        })
    }

    fn put_object_if_absent(&self, key: &str, data: &[u8]) -> ApiResult<bool> {
        if !self.has_credentials() {
            return Err(ApiError::forbidden(format!(
                "cannot PUT object {key:?}: remote backend has no credentials (anonymous read-only mode)"
            )));
        }
        let (url, raw_path, host) = self.build_target(key)?;
        let payload_hash = sha256_hex(data);
        let checksum_b64 = sha256_base64(data);
        let signed = self.sign_headers(
            "PUT",
            &raw_path,
            &host,
            &[
                ("if-none-match", "*"),
                ("x-amz-checksum-sha256", &checksum_b64),
            ],
            &payload_hash,
        );
        let client = self.client.clone();
        let body_vec = data.to_vec();
        let key_owned = key.to_string();

        self.run_sync(async move {
            let req = Self::attach_signed_headers(client.put(&url).body(body_vec), &signed);
            let resp = req.send().await.map_err(|e| {
                ApiError::internal(format!("S3 conditional PUT {key_owned} failed: {e}"))
            })?;
            match resp.status() {
                s if s.is_success() => Ok(true),
                StatusCode::PRECONDITION_FAILED | StatusCode::CONFLICT => Ok(false),
                status => {
                    let body = resp.text().await.unwrap_or_default();
                    Err(ApiError::internal(format!(
                        "S3 conditional PUT {key_owned} failed with HTTP {status}: {body}"
                    )))
                }
            }
        })
    }

    fn publish_blob_file(
        &self,
        blob_slug: &str,
        blob_id: &str,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        self.publish_blob_file_impl(blob_slug, blob_id, blob_path)
    }

    fn publish_blob_chunks(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunks: &[Vec<u8>],
    ) -> ApiResult<ChunkedBlobManifest> {
        self.publish_blob_chunks_impl(blob_slug, blob_id, chunks)
    }

    fn fetch_blob_chunk(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunk_idx: u32,
        expected_len: Option<usize>,
    ) -> ApiResult<Vec<u8>> {
        self.fetch_blob_chunk_impl(blob_slug, blob_id, chunk_idx, expected_len)
    }
}
