//! Integration tests for MicroVM/FullVM pmem and docker block attachments, `tmpfs` storage root
//! fallback, `/dev/loopN` CoW block devices, and chained incremental block snapshots.

mod common;

use common::{find_loop_backing_files_containing, find_mountinfo_lines_containing, temp_ext4_dir};
use nix::mount::{mount, MsFlags};
use std::fs;
use std::os::unix::fs::FileTypeExt;
use std::sync::Arc;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, LayerKind};
use stratabox_storage::{
    unmount_clean, ChunkedBackingStore, LinuxStorageProvider, RootfsSpec, StorageConfig,
    StorageProvider,
};

#[tokio::test]
async fn microvm_attachments_tmpfs_root_compat_and_abrupt_drop_mount_hygiene() {
    let tmpfs_dir = tempfile::Builder::new()
        .prefix("stratabox-tmpfs-root-")
        .tempdir_in("/tmp")
        .unwrap();

    let ext4_tag: String;
    {
        let provider = LinuxStorageProvider::new(tmpfs_dir.path().join("root")).unwrap();
        ext4_tag = provider
            .ext4_root()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        let src = tmpfs_dir.path().join("uvm_base");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("init"), b"microvm-init").unwrap();
        provider
            .import_directory("base/uvm:v1", LayerKind::Base, &src)
            .unwrap();

        let sbx_uvm = SandboxId::generate("edge-01", BackendKind::MicroVm).unwrap();
        let rf = provider
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_uvm,
                backend: BackendKind::MicroVm,
                base_layer: Some("base/uvm:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(64),
                enable_docker_disk: true,
            })
            .await
            .unwrap();

        assert_eq!(rf.pmem_layer_files.len(), 1);
        assert!(rf.pmem_layer_files[0].exists());
        assert!(rf.writable_block_dev.as_ref().is_some_and(|p| p.exists()));
        assert!(rf.docker_block_dev.as_ref().is_some_and(|p| p.exists()));

        // Intentionally skip `cleanup_rootfs` to verify RAII `Drop` teardown on `provider`.
    }

    let stray_mounts = find_mountinfo_lines_containing(&ext4_tag);
    assert!(
        stray_mounts.is_empty(),
        "RAII Drop must leave zero stray mounts when cleanup_rootfs is skipped: {stray_mounts:?}"
    );
}

#[tokio::test]
async fn vm_cow_block_device_lazy_ondemand_isolation_and_incremental_snapshots() {
    let work = temp_ext4_dir("stratabox-test-vm-cow-");
    let tag = work
        .path()
        .file_name()
        .unwrap()
        .to_string_lossy()
        .to_string();
    let remote_dir = work.path().join("remote_vm_store");

    let hot_weights: Vec<u8> = (0usize..300_000)
        .map(|i| ((i.wrapping_mul(89).wrapping_add(29)) % 251 + 1) as u8)
        .collect();
    let patch_payload: Vec<u8> = (0usize..48_000)
        .map(|i| ((i.wrapping_mul(17).wrapping_add(3)) % 251 + 1) as u8)
        .collect();

    // Node 1: Import 64 MiB (256-chunk) populated base ext4 disk, boot MicroVM CoW, and export 2 incremental snapshots.
    {
        let l2_node1 = work.path().join("l2_node1");
        let store1 = Arc::new(ChunkedBackingStore::new(&remote_dir, &l2_node1).unwrap());
        let provider1 = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_node1")),
            Some(Arc::clone(&store1)),
        )
        .unwrap();

        let vm_src = work.path().join("vm_base_src");
        fs::create_dir_all(vm_src.join("workspace")).unwrap();
        fs::create_dir_all(vm_src.join("cold_archive")).unwrap();
        fs::write(vm_src.join("workspace/readme.txt"), b"base-readme-v1\n").unwrap();
        fs::write(vm_src.join("workspace/hot_data.bin"), &hot_weights).unwrap();
        for idx in 0..6usize {
            let cold_4mb = vec![(idx as u8) + 0x31; 4 * 1024 * 1024];
            fs::write(
                vm_src.join(format!("cold_archive/blob_{idx}.bin")),
                &cold_4mb,
            )
            .unwrap();
        }

        let base_rec = provider1
            .import_vm_disk_from_dir("vm/ubuntu-base:v1", LayerKind::Base, &vm_src, 64)
            .unwrap();
        assert_eq!(base_rec.total_bytes, 64 * 1024 * 1024);

        provider1.metrics().reset();

        let sbx_vm1 = SandboxId::generate("edge-01", BackendKind::MicroVm).unwrap();
        let rf_vm1 = provider1
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_vm1.clone(),
                backend: BackendKind::MicroVm,
                base_layer: Some("vm/ubuntu-base:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(64),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            provider1.storage_stats().chunks_fetched,
            0,
            "attaching CoW VM block device must fetch 0 data chunks before guest mount/read"
        );

        let dev1 = rf_vm1
            .writable_block_dev
            .as_ref()
            .expect("MicroVm must receive writable_block_dev");
        let dev1_meta = fs::metadata(dev1).unwrap();
        assert!(
            dev1_meta.file_type().is_block_device(),
            "expected /dev/loopN block device, got {}",
            dev1.display()
        );

        let vm1_mnt = work.path().join("vm1_ext4_mnt");
        fs::create_dir_all(&vm1_mnt).unwrap();
        mount(
            Some(dev1.as_path()),
            &vm1_mnt,
            Some("ext4"),
            MsFlags::MS_NOATIME,
            None::<&str>,
        )
        .expect("mount CoW /dev/loopN as ext4 must succeed");

        assert_eq!(
            fs::read_to_string(vm1_mnt.join("workspace/readme.txt")).unwrap(),
            "base-readme-v1\n"
        );
        assert_eq!(
            fs::read(vm1_mnt.join("workspace/hot_data.bin")).unwrap(),
            hot_weights
        );

        let stats_after_vm1_read = provider1.storage_stats();
        assert!(
            stats_after_vm1_read.chunks_fetched > 0 && stats_after_vm1_read.chunks_fetched < 32,
            "lazy CoW block device must fetch only touched ext4 metadata + hot chunks (<32 of 256 chunks), got {}",
            stats_after_vm1_read.chunks_fetched
        );

        fs::write(vm1_mnt.join("workspace/readme.txt"), b"mutated-by-vm1\n").unwrap();
        fs::write(vm1_mnt.join("workspace/step1_patch.diff"), &patch_payload).unwrap();
        unmount_clean(&vm1_mnt).unwrap();

        let cow1 = provider1.active_cow_block_device(&sbx_vm1).unwrap();
        let dirty1 = cow1.dirty_chunk_count();
        assert!(
            (1..=16).contains(&dirty1),
            "expected compact dirty chunk count (1..=16 out of 256 chunks), got {dirty1}"
        );

        // Parallel MicroVM booting `vm/ubuntu-base:v1` must observe the unmodified base image.
        let sbx_clean = SandboxId::generate("edge-01", BackendKind::MicroVm).unwrap();
        let rf_clean = provider1
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_clean.clone(),
                backend: BackendKind::MicroVm,
                base_layer: Some("vm/ubuntu-base:v1".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(64),
                enable_docker_disk: false,
            })
            .await
            .unwrap();
        let clean_mnt = work.path().join("vm_clean_mnt");
        fs::create_dir_all(&clean_mnt).unwrap();
        mount(
            Some(rf_clean.writable_block_dev.as_ref().unwrap().as_path()),
            &clean_mnt,
            Some("ext4"),
            MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(clean_mnt.join("workspace/readme.txt")).unwrap(),
            "base-readme-v1\n",
            "CoW writes in VM1 must not mutate shared base ext4 blob"
        );
        assert!(!clean_mnt.join("workspace/step1_patch.diff").exists());
        unmount_clean(&clean_mnt).unwrap();
        provider1
            .cleanup_rootfs(&sbx_clean, &rf_clean)
            .await
            .unwrap();

        let snap1 = provider1
            .snapshot_vm_block(&sbx_vm1, "vm-snap/step1", LayerKind::Workspace)
            .await
            .unwrap();
        assert_eq!(snap1.dirty_chunks.len(), dirty1);
        assert_eq!(
            provider1.active_erofs_mount_count(),
            0,
            "incremental block snapshot must not repack or mount EROFS"
        );
        provider1.cleanup_rootfs(&sbx_vm1, &rf_vm1).await.unwrap();

        let sbx_vm2 = SandboxId::generate("edge-01", BackendKind::FullVm).unwrap();
        let rf_vm2 = provider1
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_vm2.clone(),
                backend: BackendKind::FullVm,
                base_layer: Some("vm/ubuntu-base:v1".into()),
                workspace_layers: vec!["vm-snap/step1".into()],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(64),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        let vm2_mnt = work.path().join("vm2_ext4_mnt");
        fs::create_dir_all(&vm2_mnt).unwrap();
        mount(
            Some(rf_vm2.writable_block_dev.as_ref().unwrap().as_path()),
            &vm2_mnt,
            Some("ext4"),
            MsFlags::MS_NOATIME,
            None::<&str>,
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(vm2_mnt.join("workspace/readme.txt")).unwrap(),
            "mutated-by-vm1\n"
        );
        assert_eq!(
            fs::read(vm2_mnt.join("workspace/step1_patch.diff")).unwrap(),
            patch_payload
        );
        fs::write(
            vm2_mnt.join("workspace/step2_verdict.json"),
            br#"{"status":"passed"}"#,
        )
        .unwrap();
        unmount_clean(&vm2_mnt).unwrap();

        let snap2 = provider1
            .snapshot_vm_block(&sbx_vm2, "vm-snap/step2", LayerKind::Workspace)
            .await
            .unwrap();
        assert_eq!(snap2.parent_snapshots, vec!["vm-snap/step1".to_string()]);
        assert!(!snap2.dirty_chunks.is_empty() && snap2.dirty_chunks.len() <= 16);

        // Intentionally drop `provider1` without `cleanup_rootfs(&sbx_vm2, ...)` to test Drop cleanup.
    }

    assert!(
        find_loop_backing_files_containing(&tag).is_empty(),
        "Node 1 Drop leaked loop devices: {:?}",
        find_loop_backing_files_containing(&tag)
    );
    assert!(
        find_mountinfo_lines_containing(&tag).is_empty(),
        "Node 1 Drop leaked mounts: {:?}",
        find_mountinfo_lines_containing(&tag)
    );

    // Node 2 (cold L2): auto-discover and lazy-restore chained `vm-snap/step2` via `prepare_rootfs`.
    {
        let l2_node2 = work.path().join("l2_node2_cold");
        let store2 = Arc::new(ChunkedBackingStore::new(&remote_dir, &l2_node2).unwrap());
        store2.metrics().reset();
        let provider2 = LinuxStorageProvider::with_config(
            StorageConfig::new(work.path().join("provider_node2")),
            Some(Arc::clone(&store2)),
        )
        .unwrap();

        let sbx_node2 = SandboxId::generate("edge-02", BackendKind::MicroVm).unwrap();
        let rf_node2 = provider2
            .prepare_rootfs(&RootfsSpec {
                sandbox_id: sbx_node2.clone(),
                backend: BackendKind::MicroVm,
                base_layer: Some("vm-snap/step2".into()),
                workspace_layers: vec![],
                toolkit_layers: vec![],
                scratch_quota_mb: Some(64),
                enable_docker_disk: false,
            })
            .await
            .unwrap();

        assert_eq!(
            provider2.storage_stats().chunks_fetched,
            0,
            "cold node restoring incremental block snapshot must fetch 0 data chunks before mount"
        );

        let node2_mnt = work.path().join("node2_ext4_mnt");
        fs::create_dir_all(&node2_mnt).unwrap();
        mount(
            Some(rf_node2.writable_block_dev.as_ref().unwrap().as_path()),
            &node2_mnt,
            Some("ext4"),
            MsFlags::MS_RDONLY,
            None::<&str>,
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(node2_mnt.join("workspace/readme.txt")).unwrap(),
            "mutated-by-vm1\n"
        );
        assert_eq!(
            fs::read(node2_mnt.join("workspace/step1_patch.diff")).unwrap(),
            patch_payload
        );
        assert_eq!(
            fs::read_to_string(node2_mnt.join("workspace/step2_verdict.json")).unwrap(),
            r#"{"status":"passed"}"#
        );
        assert_eq!(
            fs::read(node2_mnt.join("workspace/hot_data.bin")).unwrap(),
            hot_weights
        );
        unmount_clean(&node2_mnt).unwrap();

        let node2_stats = provider2.storage_stats();
        assert!(
            node2_stats.chunks_fetched > 0 && node2_stats.chunks_fetched < 40,
            "Node 2 lazy snapshot restore must skip untouched 24 MiB cold base chunks (<40 of 256 fetched), got {}",
            node2_stats.chunks_fetched
        );

        provider2
            .cleanup_rootfs(&sbx_node2, &rf_node2)
            .await
            .unwrap();
        assert!(
            find_loop_backing_files_containing(&tag).is_empty(),
            "cleanup_rootfs must immediately detach /dev/loopN"
        );
    }

    assert!(find_loop_backing_files_containing(&tag).is_empty());
    assert!(find_mountinfo_lines_containing(&tag).is_empty());
}
