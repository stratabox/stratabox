//! Native S3 / MinIO / OSS / GCS / Hugging Face Hub (`hf://`) / HTTP `Range` object backend
//! (`S3RangeBackend`) delegating AWS Signature Version 4 (`AWS4-HMAC-SHA256`), `HMAC-SHA256`,
//! and UTC calendar formatting to `stratabox-proto`.

mod anon_http;
mod client;
mod config;
#[cfg(test)]
mod hf_tests;
#[cfg(test)]
mod tests;

pub use client::S3RangeBackend;
pub use config::{S3BackendConfig, DEFAULT_HF_ENDPOINT};
pub use stratabox_proto::crypto::{hmac_sha256, sha256_base64, sha256_hex};
pub use stratabox_proto::sigv4::{
    aws_uri_encode, parse_s3_endpoint_url, sign_s3_v4_request, ParsedEndpointUrl, SigV4Params,
    SignedHeaders, EMPTY_PAYLOAD_SHA256, UNSIGNED_PAYLOAD,
};
pub use stratabox_proto::time_util::format_amz_datetime;

use super::core::{read_full_or_eof, ChunkDescriptor, ChunkedBlobManifest};
use super::remote::RemoteChunkBackend;
use std::fs::File;
use std::path::Path;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};

impl S3RangeBackend {
    pub(super) fn publish_blob_file_impl(
        &self,
        blob_slug: &str,
        blob_id: &str,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        if !self.has_credentials() {
            return Err(ApiError::forbidden(format!(
                "cannot publish blob {blob_id:?}: remote backend has no credentials (anonymous read-only mode)"
            )));
        }
        let mut file = File::open(blob_path).map_err(|e| {
            ApiError::not_found(format!(
                "failed opening source blob {}: {e}",
                blob_path.display()
            ))
        })?;
        let total_bytes = file
            .metadata()
            .map_err(|e| ApiError::internal(e.to_string()))?
            .len();

        let mut chunks = Vec::new();
        let mut full_payload = Vec::with_capacity(total_bytes as usize);
        let mut buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];
        let mut offset = 0u64;
        let mut index = 0u32;

        loop {
            let n = read_full_or_eof(&mut file, &mut buf)?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            let digest = sha256_hex(slice);
            full_payload.extend_from_slice(slice);

            chunks.push(ChunkDescriptor {
                index,
                offset,
                length: n as u32,
                sha256: digest,
            });
            offset += n as u64;
            index += 1;
        }

        // Upload contiguous `data.blob` first, then publish `blob_manifest.json` last so readers
        // never observe a manifest before its underlying byte-range object is complete in S3.
        let data_key = format!("blobs/{blob_slug}/data.blob");
        self.put_object(&data_key, &full_payload)?;

        let manifest = ChunkedBlobManifest {
            blob_id: blob_id.to_string(),
            total_bytes,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            chunks,
        };
        let json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::internal(format!("serialize blob manifest: {e}")))?;
        self.put_object(&format!("blobs/{blob_slug}/blob_manifest.json"), &json)?;
        Ok(manifest)
    }

    pub(super) fn publish_blob_chunks_impl(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunks: &[Vec<u8>],
    ) -> ApiResult<ChunkedBlobManifest> {
        if !self.has_credentials() {
            return Err(ApiError::forbidden(format!(
                "cannot publish blob {blob_id:?}: remote backend has no credentials (anonymous read-only mode)"
            )));
        }
        let total_cap: usize = chunks.iter().map(Vec::len).sum();
        let mut full_payload = Vec::with_capacity(total_cap);
        let mut descriptors = Vec::with_capacity(chunks.len());
        let mut offset = 0u64;

        for (idx, slice) in chunks.iter().enumerate() {
            let digest = sha256_hex(slice);
            full_payload.extend_from_slice(slice);
            descriptors.push(ChunkDescriptor {
                index: idx as u32,
                offset,
                length: slice.len() as u32,
                sha256: digest,
            });
            offset += slice.len() as u64;
        }

        let data_key = format!("blobs/{blob_slug}/data.blob");
        self.put_object(&data_key, &full_payload)?;

        let manifest = ChunkedBlobManifest {
            blob_id: blob_id.to_string(),
            total_bytes: offset,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            chunks: descriptors,
        };
        let json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::internal(format!("serialize blob manifest: {e}")))?;
        self.put_object(&format!("blobs/{blob_slug}/blob_manifest.json"), &json)?;
        Ok(manifest)
    }

    pub(super) fn fetch_blob_chunk_impl(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunk_idx: u32,
        expected_len: Option<usize>,
    ) -> ApiResult<Vec<u8>> {
        if expected_len == Some(0) {
            return Ok(Vec::new());
        }
        let offset = u64::from(chunk_idx) * (ON_DEMAND_CHUNK_BYTES as u64);
        let len = expected_len.unwrap_or(ON_DEMAND_CHUNK_BYTES);
        let data_key = format!("blobs/{blob_slug}/data.blob");

        match self.get_range(&data_key, offset, len) {
            Ok(bytes) => Ok(bytes),
            Err(e) if e.code == ErrorCode::NotFound => {
                // Fallback if individual chunk objects were uploaded directly.
                let legacy_key = format!("blobs/{blob_slug}/chunk_{chunk_idx:06}.bin");
                self.get_object(&legacy_key).map_err(|_| {
                    ApiError::not_found(format!(
                        "S3 chunk {chunk_idx} of blob {blob_id:?} not found at {data_key}"
                    ))
                })
            }
            Err(e) => Err(e),
        }
    }
}
