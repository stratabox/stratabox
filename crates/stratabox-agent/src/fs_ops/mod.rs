//! Native in-sandbox filesystem operations (`FileRead`, `FileWrite`, `BatchWrite`, `FileList`,
//! `FileStat`, `FileDelete`, `ListModified`, and `DownloadTar`).
//!
//! Performs direct async syscall I/O inside `chronus` without shell-escaping overhead, encoding
//! binary payloads via base64 wire DTOs defined in `stratabox-proto`.

mod archive;
mod basic;
mod diff;
mod path;
#[cfg(test)]
mod tests;

pub use archive::{
    download_tar, file_batch_write_tar_raw, stream_download_tar_raw,
    MAX_DOWNLOAD_TAR_COMPRESSED_BYTES, MAX_DOWNLOAD_TAR_UNCOMPRESSED_BYTES,
};
pub use basic::{file_write_raw_stream, stream_file_read_raw, MAX_FILE_READ_BYTES};

use archive::file_batch_write;
use basic::{file_delete, file_list, file_read, file_stat, file_write};
use diff::file_list_modified;
use std::path::Path;
use stratabox_proto::{ApiResult, FileOpRequest, FileOpResponse};

pub async fn handle_file_op(req: FileOpRequest, base_cwd: &Path) -> ApiResult<FileOpResponse> {
    match req {
        FileOpRequest::Read(r) => file_read(r, base_cwd).await.map(FileOpResponse::Read),
        FileOpRequest::Write(w) => file_write(w, base_cwd).await.map(FileOpResponse::Write),
        FileOpRequest::BatchWrite(b) => file_batch_write(b, base_cwd)
            .await
            .map(FileOpResponse::BatchWrite),
        FileOpRequest::List(l) => file_list(l, base_cwd).await.map(FileOpResponse::List),
        FileOpRequest::Stat(s) => file_stat(s, base_cwd).await.map(FileOpResponse::Stat),
        FileOpRequest::Delete(d) => file_delete(d, base_cwd).await.map(FileOpResponse::Delete),
        FileOpRequest::ListModified { upper_dir } => file_list_modified(upper_dir)
            .await
            .map(FileOpResponse::ModifiedFiles),
    }
}
