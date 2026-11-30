//! Chunk-file and contiguous single-file (`data.blob`) blob publishing and `pread` chunk fetching
//! for [`super::LocalDirBackend`].

use super::{LocalDirBackend, RemoteChunkBackend};
use crate::backing::core::{read_full_or_eof, ChunkDescriptor, ChunkedBlobManifest};
use crate::fs_util::remove_any_entry;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use stratabox_proto::constants::ON_DEMAND_CHUNK_BYTES;
use stratabox_proto::crypto::sha256_hex;
use stratabox_proto::error::{ApiError, ApiResult, ErrorCode};
use uuid::Uuid;

impl LocalDirBackend {
    pub(super) fn publish_blob_file_contiguous(
        &self,
        blob_slug: &str,
        blob_id: &str,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        let blob_dir = self.root_dir.join("blobs").join(blob_slug);
        remove_any_entry(&blob_dir)?;
        fs::create_dir_all(&blob_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", blob_dir.display())))?;

        let mut src = File::open(blob_path).map_err(|e| {
            ApiError::not_found(format!(
                "failed opening source blob {}: {e}",
                blob_path.display()
            ))
        })?;
        let total_bytes = src
            .metadata()
            .map_err(|e| ApiError::internal(e.to_string()))?
            .len();

        let final_blob = blob_dir.join("data.blob");
        let tmp_blob = blob_dir.join(format!(".data.blob.tmp.{}", Uuid::new_v4().simple()));

        let stream_res = (|| -> ApiResult<Vec<ChunkDescriptor>> {
            let mut dst = File::create(&tmp_blob).map_err(|e| {
                ApiError::internal(format!("create temp blob {}: {e}", tmp_blob.display()))
            })?;
            let mut chunks = Vec::new();
            let mut buf = vec![0u8; ON_DEMAND_CHUNK_BYTES];
            let mut offset = 0u64;
            let mut index = 0u32;

            loop {
                let n = read_full_or_eof(&mut src, &mut buf)?;
                if n == 0 {
                    break;
                }
                let slice = &buf[..n];
                let digest = sha256_hex(slice);
                dst.write_all(slice).map_err(|e| {
                    ApiError::internal(format!("write temp blob {}: {e}", tmp_blob.display()))
                })?;

                chunks.push(ChunkDescriptor {
                    index,
                    offset,
                    length: n as u32,
                    sha256: digest,
                });
                offset += n as u64;
                index += 1;
            }
            dst.flush().map_err(|e| {
                ApiError::internal(format!("flush temp blob {}: {e}", tmp_blob.display()))
            })?;
            Ok(chunks)
        })();

        let chunks = match stream_res {
            Ok(c) => c,
            Err(e) => {
                let _ = fs::remove_file(&tmp_blob);
                return Err(e);
            }
        };

        fs::rename(&tmp_blob, &final_blob).map_err(|e| {
            let _ = fs::remove_file(&tmp_blob);
            ApiError::internal(format!(
                "rename {} -> {}: {e}",
                tmp_blob.display(),
                final_blob.display()
            ))
        })?;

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

    pub(super) fn publish_blob_chunks_contiguous(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunks: &[Vec<u8>],
    ) -> ApiResult<ChunkedBlobManifest> {
        let blob_dir = self.root_dir.join("blobs").join(blob_slug);
        remove_any_entry(&blob_dir)?;
        fs::create_dir_all(&blob_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", blob_dir.display())))?;

        let final_blob = blob_dir.join("data.blob");
        let tmp_blob = blob_dir.join(format!(".data.blob.tmp.{}", Uuid::new_v4().simple()));

        let stream_res = (|| -> ApiResult<(Vec<ChunkDescriptor>, u64)> {
            let mut dst = File::create(&tmp_blob).map_err(|e| {
                ApiError::internal(format!("create temp blob {}: {e}", tmp_blob.display()))
            })?;
            let mut descriptors = Vec::with_capacity(chunks.len());
            let mut offset = 0u64;

            for (idx, slice) in chunks.iter().enumerate() {
                let digest = sha256_hex(slice);
                dst.write_all(slice).map_err(|e| {
                    ApiError::internal(format!("write temp blob {}: {e}", tmp_blob.display()))
                })?;
                descriptors.push(ChunkDescriptor {
                    index: idx as u32,
                    offset,
                    length: slice.len() as u32,
                    sha256: digest,
                });
                offset += slice.len() as u64;
            }
            dst.flush().map_err(|e| {
                ApiError::internal(format!("flush temp blob {}: {e}", tmp_blob.display()))
            })?;
            Ok((descriptors, offset))
        })();

        let (descriptors, total_bytes) = match stream_res {
            Ok(v) => v,
            Err(e) => {
                let _ = fs::remove_file(&tmp_blob);
                return Err(e);
            }
        };

        fs::rename(&tmp_blob, &final_blob).map_err(|e| {
            let _ = fs::remove_file(&tmp_blob);
            ApiError::internal(format!(
                "rename {} -> {}: {e}",
                tmp_blob.display(),
                final_blob.display()
            ))
        })?;

        let manifest = ChunkedBlobManifest {
            blob_id: blob_id.to_string(),
            total_bytes,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            chunks: descriptors,
        };
        let json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::internal(format!("serialize blob manifest: {e}")))?;
        self.put_object(&format!("blobs/{blob_slug}/blob_manifest.json"), &json)?;
        Ok(manifest)
    }

    pub(super) fn publish_blob_file_chunked(
        &self,
        blob_slug: &str,
        blob_id: &str,
        blob_path: &Path,
    ) -> ApiResult<ChunkedBlobManifest> {
        let chunk_dir = self.root_dir.join("blobs").join(blob_slug);
        remove_any_entry(&chunk_dir)?;
        fs::create_dir_all(&chunk_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", chunk_dir.display())))?;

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

            let chunk_file = chunk_dir.join(format!("chunk_{index:06}.bin"));
            fs::write(&chunk_file, slice).map_err(|e| {
                ApiError::internal(format!("failed writing {}: {e}", chunk_file.display()))
            })?;

            chunks.push(ChunkDescriptor {
                index,
                offset,
                length: n as u32,
                sha256: digest,
            });
            offset += n as u64;
            index += 1;
        }

        let manifest = ChunkedBlobManifest {
            blob_id: blob_id.to_string(),
            total_bytes,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            chunks,
        };
        let json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::internal(format!("serialize blob manifest: {e}")))?;
        self.put_object(
            &format!("blobs/{blob_slug}/blob_id.txt"),
            blob_id.as_bytes(),
        )?;
        self.put_object(&format!("blobs/{blob_slug}/blob_manifest.json"), &json)?;
        Ok(manifest)
    }

    pub(super) fn publish_blob_chunks_chunked(
        &self,
        blob_slug: &str,
        blob_id: &str,
        chunks: &[Vec<u8>],
    ) -> ApiResult<ChunkedBlobManifest> {
        let chunk_dir = self.root_dir.join("blobs").join(blob_slug);
        remove_any_entry(&chunk_dir)?;
        fs::create_dir_all(&chunk_dir)
            .map_err(|e| ApiError::internal(format!("mkdir {}: {e}", chunk_dir.display())))?;

        let mut descriptors = Vec::with_capacity(chunks.len());
        let mut offset = 0u64;

        for (idx, slice) in chunks.iter().enumerate() {
            let digest = sha256_hex(slice);
            let chunk_file = chunk_dir.join(format!("chunk_{idx:06}.bin"));
            fs::write(&chunk_file, slice).map_err(|e| {
                ApiError::internal(format!("failed writing {}: {e}", chunk_file.display()))
            })?;

            descriptors.push(ChunkDescriptor {
                index: idx as u32,
                offset,
                length: slice.len() as u32,
                sha256: digest,
            });
            offset += slice.len() as u64;
        }

        let manifest = ChunkedBlobManifest {
            blob_id: blob_id.to_string(),
            total_bytes: offset,
            chunk_size_bytes: ON_DEMAND_CHUNK_BYTES,
            chunks: descriptors,
        };
        let json = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::internal(format!("serialize blob manifest: {e}")))?;
        self.put_object(
            &format!("blobs/{blob_slug}/blob_id.txt"),
            blob_id.as_bytes(),
        )?;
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
        let chunk_key = format!("blobs/{blob_slug}/chunk_{chunk_idx:06}.bin");

        if self.contiguous_blobs {
            match self.get_range(&data_key, offset, len) {
                Ok(bytes) => Ok(bytes),
                Err(e) if e.code == ErrorCode::NotFound => self.get_object(&chunk_key).map_err(|_| {
                    ApiError::not_found(format!(
                        "remote chunk {chunk_idx} of blob {blob_id:?} not found at {data_key}"
                    ))
                }),
                Err(e) => Err(e),
            }
        } else {
            match self.get_object(&chunk_key) {
                Ok(bytes) => Ok(bytes),
                Err(e) if e.code == ErrorCode::NotFound => {
                    self.get_range(&data_key, offset, len).map_err(|_| {
                        ApiError::not_found(format!(
                            "remote chunk {chunk_idx} of blob {blob_id:?} not found at {chunk_key}"
                        ))
                    })
                }
                Err(e) => Err(e),
            }
        }
    }
}
