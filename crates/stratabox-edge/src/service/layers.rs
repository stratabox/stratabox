//! Layer query, archive/OCI import, O(1)-RAM streaming upload, and deletion on an `EdgeDaemon`.

use super::EdgeDaemon;
use futures::StreamExt;
use std::path::{Path, PathBuf};
use stratabox_proto::{
    ApiError, ApiResult, DeleteLayerResponse, ImportOciLayerRequest, LayerInfo, LayerKind,
    ListLayersQuery, ListLayersResponse, UploadLayerRequest,
};
use tokio::io::AsyncWriteExt;

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

impl EdgeDaemon {
    pub fn list_layers(&self, query: &ListLayersQuery) -> ListLayersResponse {
        let edge_id = self.inner.config.edge_id.clone();
        let mut layers: Vec<LayerInfo> = self
            .inner
            .storage
            .list_layer_infos()
            .into_iter()
            .filter(|info| {
                if let Some(kind) = query.kind {
                    if info.kind != kind {
                        return false;
                    }
                }
                if let Some(ref prefix) = query.prefix {
                    if !info.layer_id.starts_with(prefix.as_str()) {
                        return false;
                    }
                }
                true
            })
            .map(|mut info| {
                if !info.edge_ids.contains(&edge_id) {
                    info.edge_ids.push(edge_id.clone());
                }
                info
            })
            .collect();
        layers.sort_by(|a, b| a.layer_id.cmp(&b.layer_id));
        ListLayersResponse { layers }
    }

    pub fn get_layer(&self, layer_id: &str) -> ApiResult<LayerInfo> {
        let mut info = self.inner.storage.get_layer_info(layer_id).ok_or_else(|| {
            ApiError::not_found(format!(
                "layer '{layer_id}' not found on edge '{}'",
                self.inner.config.edge_id
            ))
            .with_edge_id(&self.inner.config.edge_id)
        })?;
        if !info.edge_ids.contains(&self.inner.config.edge_id) {
            info.edge_ids.push(self.inner.config.edge_id.clone());
        }
        Ok(info)
    }

    pub fn has_layer(&self, layer_id: &str) -> bool {
        self.inner.storage.get_layer_info(layer_id).is_some()
            || self.inner.storage.has_layer(layer_id)
    }

    pub async fn upload_layer(&self, req: UploadLayerRequest) -> ApiResult<LayerInfo> {
        let mut info = self
            .inner
            .storage
            .upload_layer_archive(&req)
            .await
            .map_err(|e| self.tag_err(e))?;
        if !info.edge_ids.contains(&self.inner.config.edge_id) {
            info.edge_ids.push(self.inner.config.edge_id.clone());
        }
        self.inner
            .extra_cached_layers
            .write()
            .insert(info.layer_id.clone());
        Ok(info)
    }

    /// Import an OCI image (`docker:<ref>`, local OCI layout dir, or local `docker save` tarball)
    /// into an immutable EROFS layer via the configured `StorageProvider`.
    pub async fn import_oci_layer(&self, req: ImportOciLayerRequest) -> ApiResult<LayerInfo> {
        if req.layer_id.trim().is_empty() {
            return Err(ApiError::invalid_argument("layer_id must not be empty")
                .with_edge_id(&self.inner.config.edge_id));
        }
        if req.source.trim().is_empty() {
            return Err(ApiError::invalid_argument("source must not be empty")
                .with_edge_id(&self.inner.config.edge_id));
        }
        let mut info = self
            .inner
            .storage
            .import_oci_layer(&req)
            .await
            .map_err(|e| self.tag_err(e))?;
        if !info.edge_ids.contains(&self.inner.config.edge_id) {
            info.edge_ids.push(self.inner.config.edge_id.clone());
        }
        self.inner
            .extra_cached_layers
            .write()
            .insert(info.layer_id.clone());
        Ok(info)
    }

    /// Open a new staging tarball file on the first writable disk-backed directory among
    /// `/var/tmp`, `<runtime_base_dir>/upload-staging`, and `std::env::temp_dir()`.
    async fn open_upload_staging_file(&self) -> ApiResult<(tokio::fs::File, PathBuf)> {
        let filename = format!(
            "stratabox-layer-upload-{}.tar",
            uuid::Uuid::new_v4().simple()
        );
        let runtime_staging = self.inner.config.runtime_base_dir.join("upload-staging");
        let candidates = [
            (PathBuf::from("/var/tmp"), false),
            (runtime_staging, true),
            (std::env::temp_dir(), false),
        ];

        let mut last_err: Option<(PathBuf, std::io::Error)> = None;
        for (dir, create_dir) in candidates {
            if create_dir {
                if let Err(e) = tokio::fs::create_dir_all(&dir).await {
                    last_err = Some((dir, e));
                    continue;
                }
            } else if !Path::new(&dir).is_dir() {
                continue;
            }

            let candidate_path = dir.join(&filename);
            match tokio::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&candidate_path)
                .await
            {
                Ok(file) => return Ok((file, candidate_path)),
                Err(e) => {
                    last_err = Some((candidate_path, e));
                }
            }
        }

        let (failed_path, err) = last_err.unwrap_or_else(|| {
            (
                std::env::temp_dir().join(&filename),
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no writable staging directory",
                ),
            )
        });
        Err(ApiError::internal(format!(
            "failed creating layer upload temp file {}: {err}",
            failed_path.display()
        ))
        .with_edge_id(&self.inner.config.edge_id))
    }

    /// Stream an arbitrary-sized raw tarball (`rootfs_tar` or `oci_tar`) to a temporary file in
    /// O(1) RAM and delegate ingestion to `StorageProvider::import_layer_file`.
    /// The staging temp file is unconditionally removed on completion, error, or cancellation.
    pub async fn upload_layer_stream(
        &self,
        layer_id: &str,
        kind: LayerKind,
        format: &str,
        overwrite: bool,
        body: axum::body::Body,
    ) -> ApiResult<LayerInfo> {
        let layer_id = layer_id.trim();
        if layer_id.is_empty() {
            return Err(ApiError::invalid_argument("layer_id must not be empty")
                .with_edge_id(&self.inner.config.edge_id));
        }
        if !matches!(format, "rootfs_tar" | "oci_tar") {
            return Err(ApiError::invalid_argument(format!(
                "unsupported upload format '{format}'; expected 'rootfs_tar' or 'oci_tar'"
            ))
            .with_edge_id(&self.inner.config.edge_id));
        }

        let (file, tmp_path) = self.open_upload_staging_file().await?;
        let cleanup_guard = TempFileGuard {
            path: tmp_path.clone(),
            armed: true,
        };

        let write_res: ApiResult<u64> = async {
            let mut writer = tokio::io::BufWriter::with_capacity(256 * 1024, file);
            let mut data_stream = body.into_data_stream();
            let mut total_bytes = 0u64;

            while let Some(chunk_res) = data_stream.next().await {
                let chunk = chunk_res.map_err(|e| {
                    ApiError::invalid_argument(format!("failed reading upload stream body: {e}"))
                        .with_edge_id(&self.inner.config.edge_id)
                })?;
                if !chunk.is_empty() {
                    writer.write_all(&chunk).await.map_err(|e| {
                        ApiError::internal(format!(
                            "failed writing layer upload temp file {}: {e}",
                            tmp_path.display()
                        ))
                        .with_edge_id(&self.inner.config.edge_id)
                    })?;
                    total_bytes = total_bytes.saturating_add(chunk.len() as u64);
                }
            }
            writer.flush().await.map_err(|e| {
                ApiError::internal(format!(
                    "failed flushing layer upload temp file {}: {e}",
                    tmp_path.display()
                ))
                .with_edge_id(&self.inner.config.edge_id)
            })?;
            Ok(total_bytes)
        }
        .await;

        let total_bytes = match write_res {
            Ok(n) => n,
            Err(err) => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                cleanup_guard.disarm();
                return Err(err);
            }
        };

        if total_bytes == 0 {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            cleanup_guard.disarm();
            return Err(ApiError::invalid_argument(
                "uploaded layer archive body must not be empty",
            )
            .with_edge_id(&self.inner.config.edge_id));
        }

        let import_res = self
            .inner
            .storage
            .import_layer_file(layer_id, kind, &tmp_path, format, overwrite)
            .await
            .map_err(|e| self.tag_err(e));

        // Asynchronously unlink potentially multi-GiB temp archive so Tokio workers aren't blocked
        // inside synchronous `Drop` on normal completion/error paths.
        let _ = tokio::fs::remove_file(&tmp_path).await;
        cleanup_guard.disarm();

        let mut info = import_res?;
        if !info.edge_ids.contains(&self.inner.config.edge_id) {
            info.edge_ids.push(self.inner.config.edge_id.clone());
        }
        self.inner
            .extra_cached_layers
            .write()
            .insert(info.layer_id.clone());
        Ok(info)
    }

    pub async fn delete_layer(&self, layer_id: &str) -> ApiResult<DeleteLayerResponse> {
        let deleted = self
            .inner
            .storage
            .delete_layer(layer_id)
            .await
            .map_err(|e| self.tag_err(e))?;
        self.inner.extra_cached_layers.write().remove(layer_id);
        let deleted_edges = if deleted {
            vec![self.inner.config.edge_id.clone()]
        } else {
            Vec::new()
        };
        Ok(DeleteLayerResponse {
            layer_id: layer_id.to_string(),
            deleted,
            deleted_edges,
        })
    }
}
