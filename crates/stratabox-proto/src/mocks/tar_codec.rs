//! Dependency-free tar and stored-DEFLATE gzip helpers for `MockSandboxRuntime`.

use crate::error::{ApiError, ApiResult};
use std::path::{Path, PathBuf};

pub(super) fn pack_mock_dir_to_targz(
    target: &Path,
    display_path: &str,
) -> ApiResult<(String, u64, u64)> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    let (gz_bytes, file_count, total_bytes) = pack_mock_dir_to_targz_bytes(target, display_path)?;
    Ok((B64.encode(&gz_bytes), file_count, total_bytes))
}

pub(super) fn pack_mock_dir_to_targz_bytes(
    target: &Path,
    display_path: &str,
) -> ApiResult<(Vec<u8>, u64, u64)> {
    let meta = std::fs::metadata(target).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            ApiError::not_found(format!("download_tar '{display_path}': {e}"))
        } else {
            ApiError::internal(format!("download_tar '{display_path}': {e}"))
        }
    })?;
    if !meta.is_dir() {
        return Err(ApiError::invalid_argument(format!(
            "cannot download_tar '{display_path}': not a directory"
        )));
    }

    let mut tar_buf = Vec::new();
    let mut file_count = 0u64;
    let mut total_bytes = 0u64;
    append_mock_dir_entries(
        target,
        Path::new(""),
        &mut tar_buf,
        &mut file_count,
        &mut total_bytes,
    )?;
    // Two 512-byte zero blocks terminate a ustar tar archive.
    tar_buf.resize(tar_buf.len() + 1024, 0);

    let gz_bytes = wrap_gzip_stored(&tar_buf);
    Ok((gz_bytes, file_count, total_bytes))
}

fn append_mock_dir_entries(
    dir: &Path,
    rel_prefix: &Path,
    tar_buf: &mut Vec<u8>,
    file_count: &mut u64,
    total_bytes: &mut u64,
) -> ApiResult<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| ApiError::internal(format!("read_dir {}: {e}", dir.display())))?
        .filter_map(Result::ok)
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for ent in entries {
        let full = ent.path();
        let name = ent.file_name();
        let rel = if rel_prefix.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel_prefix.join(&name)
        };
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let sym_meta = std::fs::symlink_metadata(&full)
            .map_err(|e| ApiError::internal(format!("lstat {}: {e}", full.display())))?;
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            sym_meta.permissions().mode() & 0o7777
        };
        #[cfg(not(unix))]
        let mode = if sym_meta.is_dir() { 0o755 } else { 0o644 };

        if sym_meta.file_type().is_dir() {
            write_mock_tar_header(tar_buf, &format!("{rel_str}/"), b'5', mode, 0, None);
            append_mock_dir_entries(&full, &rel, tar_buf, file_count, total_bytes)?;
        } else if sym_meta.file_type().is_symlink() {
            let link_target = std::fs::read_link(&full)
                .map_err(|e| ApiError::internal(format!("read_link {}: {e}", full.display())))?;
            let link_str = link_target.to_string_lossy();
            write_mock_tar_header(tar_buf, &rel_str, b'2', mode, 0, Some(&link_str));
            *file_count += 1;
        } else if sym_meta.file_type().is_file() {
            let data = std::fs::read(&full)
                .map_err(|e| ApiError::internal(format!("read {}: {e}", full.display())))?;
            write_mock_tar_header(tar_buf, &rel_str, b'0', mode, data.len() as u64, None);
            tar_buf.extend_from_slice(&data);
            let rem = data.len() % 512;
            if rem != 0 {
                tar_buf.resize(tar_buf.len() + (512 - rem), 0);
            }
            *file_count += 1;
            *total_bytes = total_bytes.saturating_add(data.len() as u64);
        }
    }
    Ok(())
}

fn write_mock_tar_header(
    out: &mut Vec<u8>,
    name: &str,
    typeflag: u8,
    mode: u32,
    size: u64,
    linkname: Option<&str>,
) {
    let mut hdr = [0u8; 512];
    let name_bytes = name.as_bytes();
    let n_len = name_bytes.len().min(100);
    hdr[..n_len].copy_from_slice(&name_bytes[..n_len]);
    let mode_s = format!("{:07o}\0", mode & 0o7777);
    hdr[100..108].copy_from_slice(mode_s.as_bytes());
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_s = format!("{size:011o}\0");
    hdr[124..136].copy_from_slice(size_s.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    if let Some(link) = linkname {
        let lb = link.as_bytes();
        let l_len = lb.len().min(100);
        hdr[157..157 + l_len].copy_from_slice(&lb[..l_len]);
    }
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let cksum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum_s = format!("{cksum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum_s.as_bytes());
    out.extend_from_slice(&hdr);
}

/// Minimal RFC 1952 gzip container wrapping uncompressed RFC 1951 stored DEFLATE blocks.
fn wrap_gzip_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + 32);
    // GZIP header: ID1, ID2, CM=8 (DEFLATE), FLG=0, MTIME=0, XFL=0, OS=255.
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0xff]);
    if raw.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let mut offset = 0usize;
        while offset < raw.len() {
            let chunk_len = (raw.len() - offset).min(65_535);
            let is_last = offset + chunk_len == raw.len();
            out.push(if is_last { 0x01 } else { 0x00 });
            let len16 = chunk_len as u16;
            out.extend_from_slice(&len16.to_le_bytes());
            out.extend_from_slice(&(!len16).to_le_bytes());
            out.extend_from_slice(&raw[offset..offset + chunk_len]);
            offset += chunk_len;
        }
    }
    let crc = ieee_crc32(raw);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out
}

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    !crc
}

pub(super) fn unpack_mock_plain_tar(
    raw: &[u8],
    dest_rel: &str,
    merged_dir: &Path,
    upper_dir: &Path,
) -> ApiResult<(usize, u64)> {
    let mut offset = 0usize;
    let mut files_written = 0usize;
    let mut bytes_written = 0u64;
    while offset + 512 <= raw.len() {
        let header = &raw[offset..offset + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        offset += 512;
        let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let name = std::str::from_utf8(&header[..name_end])
            .map_err(|e| ApiError::invalid_argument(format!("invalid tar entry name: {e}")))?;
        let size_end = header[124..136]
            .iter()
            .position(|&b| b == 0 || b == b' ')
            .unwrap_or(12);
        let size_str = std::str::from_utf8(&header[124..124 + size_end])
            .unwrap_or("0")
            .trim();
        let size = usize::from_str_radix(size_str, 8).unwrap_or(0);
        let typeflag = header[156];

        if offset + size > raw.len() {
            return Err(ApiError::invalid_argument("truncated tar entry payload"));
        }
        let data = &raw[offset..offset + size];
        let padded = size.div_ceil(512) * 512;
        offset = offset.saturating_add(padded);

        let mut clean_rel = PathBuf::new();
        for comp in Path::new(name).components() {
            match comp {
                std::path::Component::Normal(p) => clean_rel.push(p),
                std::path::Component::CurDir | std::path::Component::RootDir => {}
                std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                    return Err(ApiError::invalid_argument(format!(
                        "tar entry '{name}' contains disallowed path traversal"
                    )));
                }
            }
        }
        if clean_rel.as_os_str().is_empty() {
            continue;
        }
        let full_rel = if dest_rel.is_empty() {
            clean_rel
        } else {
            Path::new(dest_rel).join(clean_rel)
        };
        if typeflag == b'5' {
            for base in [merged_dir, upper_dir] {
                let _ = std::fs::create_dir_all(base.join(&full_rel));
            }
        } else if typeflag == 0 || typeflag == b'0' {
            for base in [merged_dir, upper_dir] {
                let target = base.join(&full_rel);
                if let Some(parent) = target.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                std::fs::write(&target, data).map_err(|e| ApiError::internal(e.to_string()))?;
            }
            files_written += 1;
            bytes_written = bytes_written.saturating_add(data.len() as u64);
        }
    }
    Ok((files_written, bytes_written))
}
