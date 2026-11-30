use super::archive::pack_dir_to_targz;
use super::{download_tar, handle_file_op, MAX_DOWNLOAD_TAR_COMPRESSED_BYTES};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use flate2::write::GzEncoder;
use flate2::Compression;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use stratabox_proto::{
    BatchFileWriteRequest, ErrorCode, FileChangeKind, FileOpRequest, FileOpResponse,
    FileWriteRequest, ModifiedFileEntry,
};

fn build_tar_bytes(entries: &[(&str, &[u8], u32)], gzip: bool) -> Vec<u8> {
    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        for (path, data, mode) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(*mode);
            header.set_cksum();
            builder.append_data(&mut header, *path, *data).unwrap();
        }
        builder.finish().unwrap();
    }
    if gzip {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        std::io::Write::write_all(&mut enc, &tar_buf).unwrap();
        enc.finish().unwrap()
    } else {
        tar_buf
    }
}

#[tokio::test]
async fn batch_write_writes_files_and_unpacks_gzip_and_plain_tar_safely() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();

    let gz_tar = build_tar_bytes(
        &[
            ("src/main.py", b"print('hi')\n", 0o644),
            ("scripts/run.sh", b"#!/bin/sh\necho ok\n", 0o755),
        ],
        true,
    );
    let req = BatchFileWriteRequest {
        files: vec![
            FileWriteRequest::from_bytes("direct/a.txt", b"alpha"),
            FileWriteRequest {
                path: "direct/b.sh".into(),
                content_b64: B64.encode(b"beta"),
                mode: Some(0o750),
                create_dirs: true,
                append: false,
            },
        ],
        tar_b64: Some(B64.encode(&gz_tar)),
        dest_dir: Some(base.join("repo").to_string_lossy().into_owned()),
    };

    let resp = match handle_file_op(FileOpRequest::BatchWrite(req), base)
        .await
        .unwrap()
    {
        FileOpResponse::BatchWrite(r) => r,
        other => panic!("unexpected response: {other:?}"),
    };

    assert_eq!(resp.files_written, 4);
    assert_eq!(resp.bytes_written, 5 + 4 + 12 + 18);
    assert_eq!(
        std::fs::read_to_string(base.join("direct/a.txt")).unwrap(),
        "alpha"
    );
    assert_eq!(
        std::fs::metadata(base.join("direct/b.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o750
    );
    assert_eq!(
        std::fs::read_to_string(base.join("repo/src/main.py")).unwrap(),
        "print('hi')\n"
    );
    assert_eq!(
        std::fs::metadata(base.join("repo/scripts/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );

    let mut evil_buf = Vec::new();
    {
        let mut header = tar::Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        let name_bytes = b"../escape.txt";
        header.as_gnu_mut().unwrap().name[..name_bytes.len()].copy_from_slice(name_bytes);
        header.set_cksum();
        evil_buf.extend_from_slice(header.as_bytes());
        evil_buf.extend_from_slice(b"evil");
        evil_buf.resize(evil_buf.len() + 508 + 1024, 0);
    }
    let evil_req = BatchFileWriteRequest {
        files: Vec::new(),
        tar_b64: Some(B64.encode(&evil_buf)),
        dest_dir: Some(base.join("repo").to_string_lossy().into_owned()),
    };
    let err = handle_file_op(FileOpRequest::BatchWrite(evil_req), base)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn list_modified_scans_upper_dir_files_whiteouts_and_opaque_dirs() {
    let dir = tempfile::tempdir().unwrap();
    let upper = dir.path();
    std::fs::create_dir_all(upper.join("workspace/sub")).unwrap();
    std::fs::write(upper.join("workspace/new.py"), b"x = 1\n").unwrap();
    std::fs::write(upper.join("workspace/.wh.deleted.py"), b"").unwrap();
    std::fs::write(upper.join("workspace/sub/.wh..wh..opq"), b"").unwrap();

    let resp = match handle_file_op(
        FileOpRequest::ListModified {
            upper_dir: upper.to_string_lossy().into_owned(),
        },
        upper,
    )
    .await
    .unwrap()
    {
        FileOpResponse::ModifiedFiles(r) => r,
        other => panic!("unexpected response: {other:?}"),
    };

    assert_eq!(
        resp.files,
        vec![
            ModifiedFileEntry {
                path: "/workspace/deleted.py".into(),
                change: FileChangeKind::Deleted,
                size_bytes: 0,
            },
            ModifiedFileEntry {
                path: "/workspace/new.py".into(),
                change: FileChangeKind::Modified,
                size_bytes: 6,
            },
            ModifiedFileEntry {
                path: "/workspace/sub".into(),
                change: FileChangeKind::OpaqueDir,
                size_bytes: 0,
            },
        ]
    );
}

#[tokio::test]
async fn file_write_append_creates_appends_preserves_mode_and_truncates_when_false() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path();
    let rel_path = "logs/chunks/out.bin";
    let full_path = base.join(rel_path);

    let mut chunk1 = FileWriteRequest::from_bytes(rel_path, b"first-chunk|");
    chunk1.append = true;
    chunk1.mode = Some(0o640);
    chunk1.create_dirs = true;
    let r1 = match handle_file_op(FileOpRequest::Write(chunk1), base)
        .await
        .unwrap()
    {
        FileOpResponse::Write(w) => w,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(r1.bytes_written, 12);
    assert_eq!(std::fs::read(&full_path).unwrap(), b"first-chunk|");
    assert_eq!(
        std::fs::metadata(&full_path).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let mut chunk2 = FileWriteRequest::from_bytes(rel_path, b"second-chunk");
    chunk2.append = true;
    let r2 = match handle_file_op(FileOpRequest::Write(chunk2), base)
        .await
        .unwrap()
    {
        FileOpResponse::Write(w) => w,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(r2.bytes_written, 12);
    assert_eq!(
        std::fs::read(&full_path).unwrap(),
        b"first-chunk|second-chunk"
    );
    assert_eq!(
        std::fs::metadata(&full_path).unwrap().permissions().mode() & 0o777,
        0o640
    );

    let replace = FileWriteRequest::from_bytes(rel_path, b"reset");
    assert!(!replace.append);
    let r3 = match handle_file_op(FileOpRequest::Write(replace), base)
        .await
        .unwrap()
    {
        FileOpResponse::Write(w) => w,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(r3.bytes_written, 5);
    assert_eq!(std::fs::read(&full_path).unwrap(), b"reset");
}

#[tokio::test]
async fn download_tar_packs_files_dirs_symlinks_modes_and_enforces_errors_and_cap() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("export_root");
    std::fs::create_dir_all(src.join("nested/sub")).unwrap();
    std::fs::create_dir_all(src.join("empty_dir")).unwrap();
    std::fs::write(src.join("hello.txt"), b"hello world\n").unwrap();
    std::fs::set_permissions(src.join("hello.txt"), std::fs::Permissions::from_mode(0o640))
        .unwrap();
    std::fs::write(src.join("nested/sub/run.sh"), b"#!/bin/sh\necho ok\n").unwrap();
    std::fs::set_permissions(
        src.join("nested/sub/run.sh"),
        std::fs::Permissions::from_mode(0o755),
    )
    .unwrap();
    std::os::unix::fs::symlink("../hello.txt", src.join("nested/link_to_hello")).unwrap();

    let resp = download_tar(src.to_str().unwrap(), dir.path())
        .await
        .unwrap();
    assert_eq!(resp.file_count, 3);
    assert_eq!(
        resp.total_bytes,
        (b"hello world\n".len() + b"#!/bin/sh\necho ok\n".len()) as u64
    );

    let gz_bytes = resp.decode_tar().unwrap();
    assert!(gz_bytes.len() >= 2 && gz_bytes[0] == 0x1f && gz_bytes[1] == 0x8b);

    let dst = dir.path().join("unpacked");
    let bw_resp = match handle_file_op(
        FileOpRequest::BatchWrite(BatchFileWriteRequest {
            files: Vec::new(),
            tar_b64: Some(resp.tar_b64.clone()),
            dest_dir: Some(dst.to_string_lossy().into_owned()),
        }),
        dir.path(),
    )
    .await
    .unwrap()
    {
        FileOpResponse::BatchWrite(r) => r,
        other => panic!("unexpected response: {other:?}"),
    };
    assert_eq!(bw_resp.files_written, 3);
    assert_eq!(
        std::fs::read(dst.join("hello.txt")).unwrap(),
        b"hello world\n"
    );
    assert_eq!(
        std::fs::metadata(dst.join("hello.txt"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
    assert_eq!(
        std::fs::read(dst.join("nested/sub/run.sh")).unwrap(),
        b"#!/bin/sh\necho ok\n"
    );
    assert_eq!(
        std::fs::metadata(dst.join("nested/sub/run.sh"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o755
    );
    assert!(dst.join("empty_dir").is_dir());
    assert_eq!(
        std::fs::read_link(dst.join("nested/link_to_hello")).unwrap(),
        PathBuf::from("../hello.txt")
    );

    let missing_err = download_tar("/does/not/exist/stratabox_tar_test", dir.path())
        .await
        .unwrap_err();
    assert_eq!(missing_err.code, ErrorCode::NotFound);

    let file_err = download_tar(src.join("hello.txt").to_str().unwrap(), dir.path())
        .await
        .unwrap_err();
    assert_eq!(file_err.code, ErrorCode::InvalidArgument);

    let cap_err =
        pack_dir_to_targz(&src, "export_root", 10, MAX_DOWNLOAD_TAR_COMPRESSED_BYTES).unwrap_err();
    assert_eq!(cap_err.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn batch_write_tar_rejects_symlink_parent_escape() {
    let dir = tempfile::tempdir().unwrap();
    let outside = dir.path().join("outside_secret");
    let dest = dir.path().join("workspace");
    std::fs::create_dir_all(&outside).unwrap();

    let mut tar_buf = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_buf);
        let mut sym_hdr = tar::Header::new_gnu();
        sym_hdr.set_entry_type(tar::EntryType::Symlink);
        sym_hdr.set_size(0);
        sym_hdr.set_mode(0o777);
        builder
            .append_link(&mut sym_hdr, "escape_dir", &outside)
            .unwrap();

        let payload = b"escaped-outside-workspace";
        let mut file_hdr = tar::Header::new_gnu();
        file_hdr.set_entry_type(tar::EntryType::Regular);
        file_hdr.set_size(payload.len() as u64);
        file_hdr.set_mode(0o644);
        file_hdr.set_cksum();
        builder
            .append_data(&mut file_hdr, "escape_dir/pwned.txt", &payload[..])
            .unwrap();
        builder.finish().unwrap();
    }

    let err = handle_file_op(
        FileOpRequest::BatchWrite(BatchFileWriteRequest {
            files: Vec::new(),
            tar_b64: Some(B64.encode(&tar_buf)),
            dest_dir: Some(dest.to_string_lossy().into_owned()),
        }),
        dir.path(),
    )
    .await
    .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
    assert!(
        !outside.join("pwned.txt").exists(),
        "tar unpack must not write through symlinked parent directory"
    );
}
