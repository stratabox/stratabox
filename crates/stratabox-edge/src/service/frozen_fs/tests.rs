//! Symlink confinement and parent traversal security tests for `frozen_fs`.

use super::*;
use stratabox_proto::{ErrorCode, FileReadRequest, FileWriteRequest, MountedRootfs};

#[test]
fn openat2_resolve_in_root_confines_symlinks_and_parent_traversal() {
    let host_tmp = tempfile::tempdir().unwrap();
    let host_secret = host_tmp.path().join("host_secret.txt");
    std::fs::write(&host_secret, b"TOP_SECRET_HOST_ONLY").unwrap();

    let root_tmp = tempfile::tempdir().unwrap();
    let merged = root_tmp.path().join("merged");
    std::fs::create_dir_all(merged.join("workspace")).unwrap();
    std::fs::create_dir_all(merged.join("etc")).unwrap();
    std::fs::write(merged.join("etc/hostname"), b"sandbox-guest-node\n").unwrap();
    std::fs::write(merged.join("workspace/patch.diff"), b"+fixed_bug\n").unwrap();

    // 1. Absolute symlink `/workspace/link_hostname -> /etc/hostname` resolves inside `merged`
    // (returning `"sandbox-guest-node\n"`, not the host's `/etc/hostname`).
    std::os::unix::fs::symlink("/etc/hostname", merged.join("workspace/link_hostname")).unwrap();
    let r_host = frozen_file_read(
        &merged,
        FileReadRequest {
            path: "/workspace/link_hostname".into(),
            offset: None,
            max_bytes: None,
        },
    )
    .unwrap();
    assert_eq!(r_host.decode_bytes().unwrap(), b"sandbox-guest-node\n");

    // 2. Absolute symlink pointing to a real host file outside `merged` -> 404 NotFound.
    std::os::unix::fs::symlink(&host_secret, merged.join("workspace/escape_abs")).unwrap();
    let escape_err = frozen_file_read(
        &merged,
        FileReadRequest {
            path: "/workspace/escape_abs".into(),
            offset: None,
            max_bytes: None,
        },
    )
    .unwrap_err();
    assert_eq!(escape_err.code, ErrorCode::NotFound);

    // 3. Deep `../../../../` relative symlink and path traversal clamp to `merged` root.
    std::os::unix::fs::symlink(
        "../../../../../../etc/hostname",
        merged.join("workspace/escape_rel"),
    )
    .unwrap();
    let r_rel = frozen_file_read(
        &merged,
        FileReadRequest {
            path: "/workspace/escape_rel".into(),
            offset: None,
            max_bytes: None,
        },
    )
    .unwrap();
    assert_eq!(r_rel.decode_bytes().unwrap(), b"sandbox-guest-node\n");

    let r_dotdot = frozen_file_read(
        &merged,
        FileReadRequest {
            path: "/workspace/../../../../etc/hostname".into(),
            offset: None,
            max_bytes: None,
        },
    )
    .unwrap();
    assert_eq!(r_dotdot.decode_bytes().unwrap(), b"sandbox-guest-node\n");

    // 4. Attempting to write through an absolute symlink to `host_secret` fails with NotFound
    // and leaves `host_secret` completely untouched.
    let rootfs = MountedRootfs {
        sandbox_id: stratabox_proto::SandboxId::generate(
            "edge01",
            stratabox_proto::BackendKind::Container,
        )
        .unwrap(),
        merged_dir: merged.clone(),
        upper_dir: root_tmp.path().join("upper"),
        work_dir: root_tmp.path().join("work"),
        lower_dirs: Vec::new(),
        pmem_layer_files: Vec::new(),
        pmem_layer_blobs: Vec::new(),
        writable_block_dev: None,
        docker_block_dev: None,
    };
    let w_err = frozen_file_write(
        &rootfs,
        false,
        FileWriteRequest::from_bytes("/workspace/escape_abs", b"OVERWRITTEN"),
    )
    .unwrap_err();
    assert_eq!(w_err.code, ErrorCode::NotFound);
    assert_eq!(
        std::fs::read(&host_secret).unwrap(),
        b"TOP_SECRET_HOST_ONLY"
    );
}
