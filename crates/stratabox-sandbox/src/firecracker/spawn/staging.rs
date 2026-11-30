//! Initramfs build wrapper, cold-boot drive/pmem staging, and `fc-config.json` generation.

use super::super::{FirecrackerSnapshotConfig, StagedBackingFile, FIRECRACKER_GUEST_CID};
use super::staging_links::stage_unjailed_symlink;
use crate::jailer::JailedSandboxRoot;
use crate::network::SandboxTapLink;
use crate::vm::{
    build_vm_initramfs, prepare_pmem_layer_file, sanitize_vm_cmdline_value, vd_device_name,
};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::traits::{MountedRootfs, SandboxSpawnSpec};

/// Build a Firecracker guest initramfs delegating to [`build_vm_initramfs`].
pub fn build_firecracker_initramfs(agent_bin: &Path, kernel_path: &Path) -> ApiResult<Vec<u8>> {
    build_vm_initramfs(agent_bin, kernel_path)
}

pub(super) struct StagedColdBootConfig {
    pub(super) fc_config_arg: PathBuf,
    pub(super) api_sock_path: PathBuf,
    pub(super) vsock_uds_path: PathBuf,
    pub(super) pmem_backings: Vec<StagedBackingFile>,
    pub(super) pmem_layer_blobs: Vec<Option<PathBuf>>,
    pub(super) ro_drive_backings: Vec<StagedBackingFile>,
    pub(super) rw_disk_host_path: Option<PathBuf>,
    pub(super) docker_disk_host_path: Option<PathBuf>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn stage_boot_media_and_write_config(
    spec: &SandboxSpawnSpec,
    rootfs: &MountedRootfs,
    kernel_path: &Path,
    initrd_path: &Path,
    config_json_path: &Path,
    sock_dir: &Path,
    jail_root_opt: Option<&JailedSandboxRoot>,
    tap: Option<&SandboxTapLink>,
    guest_mem_mb: u64,
    vcpus: u32,
    base_boot_args: &str,
    snapshot_cfg: &FirecrackerSnapshotConfig,
) -> ApiResult<StagedColdBootConfig> {
    let mut pmem_devices = Vec::new();
    let mut drives = Vec::new();
    let mut layer_devs = Vec::new();
    let mut pmem_backings = Vec::new();
    let mut pmem_layer_blobs = Vec::new();
    let mut ro_drive_backings = Vec::new();
    let mut pmem_idx = 0usize;
    let mut vd_idx = 0usize;

    let (fc_kernel_path, fc_initrd_path, api_sock_path, vsock_uds_path, fc_vsock_path) =
        if let Some(jail) = jail_root_opt {
            let staged_kernel = jail.stage_readonly_file(kernel_path, "vmlinux")?;
            let staged_initrd = jail.stage_readonly_file(initrd_path, "fc-initramfs.cpio")?;
            let api_host = jail.host_path_for("api.sock")?;
            let vsock_host = jail.host_path_for("vsock.sock")?;
            (
                staged_kernel.jail_path,
                staged_initrd.jail_path,
                api_host,
                vsock_host,
                PathBuf::from("/vsock.sock"),
            )
        } else {
            let api_host = sock_dir.join("api.sock");
            let vsock_host = sock_dir.join("vsock.sock");
            (
                kernel_path.to_path_buf(),
                initrd_path.to_path_buf(),
                api_host,
                vsock_host,
                PathBuf::from("vsock.sock"),
            )
        };

    for (idx, layer_img) in rootfs.pmem_layer_files.iter().enumerate() {
        if !layer_img.exists() {
            continue;
        }
        let blob_opt = rootfs.pmem_layer_blobs.get(idx).and_then(|b| b.as_ref());
        if let Some(blob_path) = blob_opt {
            if !blob_path.exists() {
                return Err(ApiError::not_found(format!(
                    "EROFS companion blobdev missing: {}",
                    blob_path.display()
                )));
            }
        }

        let meta_dev = match prepare_pmem_layer_file(layer_img) {
            Ok((aligned_path, _aligned_sz)) => {
                let jail_rel = format!("layers/pmem{pmem_idx}.erofs");
                let fc_path = if let Some(jail) = jail_root_opt {
                    jail.stage_readonly_file(&aligned_path, &jail_rel)?
                        .jail_path
                } else {
                    stage_unjailed_symlink(sock_dir, &jail_rel, &aligned_path)?
                };
                pmem_backings.push(StagedBackingFile {
                    jail_rel,
                    host_path: aligned_path,
                });
                pmem_layer_blobs.push(blob_opt.cloned());
                pmem_devices.push(json!({
                    "id": format!("pmem{pmem_idx}"),
                    "path_on_host": fc_path,
                    "root_device": false,
                    "read_only": true
                }));
                let dev = format!("pmem{pmem_idx}");
                pmem_idx += 1;
                dev
            }
            Err(_) => {
                let vdev = vd_device_name(vd_idx);
                vd_idx += 1;
                let jail_rel = format!("layers/layer{idx}.img");
                let fc_path = if let Some(jail) = jail_root_opt {
                    jail.stage_readonly_file(layer_img, &jail_rel)?.jail_path
                } else {
                    stage_unjailed_symlink(sock_dir, &jail_rel, layer_img)?
                };
                ro_drive_backings.push(StagedBackingFile {
                    jail_rel,
                    host_path: layer_img.clone(),
                });
                drives.push(json!({
                    "drive_id": format!("layer{idx}"),
                    "path_on_host": fc_path,
                    "is_root_device": false,
                    "is_read_only": true
                }));
                vdev
            }
        };

        if let Some(blob_path) = blob_opt {
            let blob_vdev = vd_device_name(vd_idx);
            vd_idx += 1;
            let jail_rel = format!("layers/layerblob{idx}.img");
            let fc_blob_path = if let Some(jail) = jail_root_opt {
                jail.stage_readonly_file(blob_path, &jail_rel)?.jail_path
            } else {
                stage_unjailed_symlink(sock_dir, &jail_rel, blob_path)?
            };
            ro_drive_backings.push(StagedBackingFile {
                jail_rel,
                host_path: blob_path.clone(),
            });
            drives.push(json!({
                "drive_id": format!("layerblob{idx}"),
                "path_on_host": fc_blob_path,
                "is_root_device": false,
                "is_read_only": true
            }));
            layer_devs.push(format!("{meta_dev}:{blob_vdev}"));
        } else {
            layer_devs.push(meta_dev);
        }
    }

    let mut rw_dev_name = String::new();
    let mut rw_disk_host_path = None;
    if let Some(rw) = &rootfs.writable_block_dev {
        if rw.exists() {
            rw_dev_name = vd_device_name(vd_idx);
            vd_idx += 1;
            let fc_rw_path = if let Some(jail) = jail_root_opt {
                jail.stage_writable_file(rw, "disks/rwdisk.ext4")?.jail_path
            } else {
                stage_unjailed_symlink(sock_dir, "disks/rwdisk.ext4", rw)?
            };
            rw_disk_host_path = Some(rw.clone());
            drives.push(json!({
                "drive_id": "rwdisk",
                "path_on_host": fc_rw_path,
                "is_root_device": false,
                "is_read_only": false
            }));
        }
    }

    let mut docker_dev_name = String::new();
    let mut docker_disk_host_path = None;
    if let Some(dk) = &rootfs.docker_block_dev {
        if dk.exists() {
            docker_dev_name = vd_device_name(vd_idx);
            let _ = vd_idx;
            let fc_dk_path = if let Some(jail) = jail_root_opt {
                jail.stage_writable_file(dk, "disks/dockerdisk.ext4")?
                    .jail_path
            } else {
                stage_unjailed_symlink(sock_dir, "disks/dockerdisk.ext4", dk)?
            };
            docker_disk_host_path = Some(dk.clone());
            drives.push(json!({
                "drive_id": "dockerdisk",
                "path_on_host": fc_dk_path,
                "is_root_device": false,
                "is_read_only": false
            }));
        }
    }

    let n_layers = layer_devs.len();
    let has_rw = !rw_dev_name.is_empty();
    let has_docker = !docker_dev_name.is_empty();
    let stratabox_user = sanitize_vm_cmdline_value(&spec.request.init_user);
    let mut boot_args = format!(
        "{base_boot_args} stratabox.layers={n_layers} stratabox.rw={} stratabox.docker={} stratabox.user={stratabox_user}",
        u8::from(has_rw),
        u8::from(has_docker),
    );
    if !layer_devs.is_empty() {
        boot_args.push_str(&format!(" stratabox.layer_devs={}", layer_devs.join(",")));
    }
    if has_rw {
        boot_args.push_str(&format!(" stratabox.rw_dev={rw_dev_name}"));
    }
    if has_docker {
        boot_args.push_str(&format!(" stratabox.docker_dev={docker_dev_name}"));
    }

    let mut full_config = json!({
        "boot-source": {
            "kernel_image_path": fc_kernel_path,
            "initrd_path": fc_initrd_path,
            "boot_args": boot_args
        },
        "machine-config": {
            "vcpu_count": vcpus,
            "mem_size_mib": guest_mem_mb,
            "smt": false,
            "track_dirty_pages": snapshot_cfg.enable_diff_snapshots
        },
        "drives": drives,
        "balloon": {
            "amount_mib": 0,
            "deflate_on_oom": true,
            "free_page_reporting": true,
            "free_page_hinting": false,
            "stats_polling_interval_s": 0
        },
        "vsock": {
            "guest_cid": FIRECRACKER_GUEST_CID,
            "uds_path": fc_vsock_path
        }
    });
    if !pmem_devices.is_empty() {
        full_config["pmem"] = Value::Array(pmem_devices);
    }
    if let Some(t) = tap {
        full_config["network-interfaces"] = json!([{
            "iface_id": "eth0",
            "guest_mac": t.guest_mac,
            "host_dev_name": t.host_ifname
        }]);
    }

    let config_bytes = serde_json::to_vec_pretty(&full_config)
        .map_err(|e| ApiError::internal(format!("failed serializing fc-config.json: {e}")))?;

    let fc_config_arg = if let Some(jail) = jail_root_opt {
        let _ = fs::write(config_json_path, &config_bytes);
        jail.write_readonly_file("fc-config.json", &config_bytes)?
            .jail_path
    } else {
        fs::write(config_json_path, &config_bytes)
            .map_err(|e| ApiError::internal(format!("failed writing fc-config.json: {e}")))?;
        config_json_path.to_path_buf()
    };

    Ok(StagedColdBootConfig {
        fc_config_arg,
        api_sock_path,
        vsock_uds_path,
        pmem_backings,
        pmem_layer_blobs,
        ro_drive_backings,
        rw_disk_host_path,
        docker_disk_host_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use stratabox_proto::elf::HostArch;
    use stratabox_proto::id::SandboxId;
    use stratabox_proto::models::{BackendKind, CreateSandboxRequest};

    #[test]
    fn firecracker_aarch64_boot_args_and_config_omit_x86_uart_and_ps2_flags() {
        let arm_args = crate::default_firecracker_boot_args_for_arch(HostArch::Aarch64);
        assert!(arm_args.starts_with("keep_bootcon console=ttyS0 reboot=k panic=1 pci=off"));
        assert!(!arm_args.contains("i8042"));
        assert!(!arm_args.contains("8250.nr_uarts"));
        assert!(arm_args.contains("rdinit=/init"));

        let x86_args = crate::default_firecracker_boot_args_for_arch(HostArch::X86_64);
        assert!(x86_args.contains("console=ttyS0 reboot=k panic=1 pci=off"));
        assert!(x86_args.contains("i8042.noaux"));
        assert!(x86_args.contains("8250.nr_uarts=1"));

        // Overriding with x86-flavored flags on aarch64 strips i8042.* and 8250.nr_uarts=*.
        let sanitized = crate::resolve_firecracker_base_boot_args_for_arch(
            HostArch::Aarch64,
            Some("keep_bootcon console=ttyS0 reboot=k panic=1 pci=off i8042.noaux 8250.nr_uarts=1 rdinit=/init"),
        );
        assert!(!sanitized.contains("i8042"));
        assert!(!sanitized.contains("8250.nr_uarts"));
        assert!(sanitized.contains("keep_bootcon console=ttyS0 reboot=k panic=1 pci=off"));

        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("Image");
        let initrd = tmp.path().join("fc-initramfs.cpio");
        let cfg_path = tmp.path().join("fc-config.json");
        let sock_dir = tmp.path().join("socks");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::write(&kernel, b"arm64 Image").unwrap();
        fs::write(&initrd, b"cpio").unwrap();

        let id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
        let spec = SandboxSpawnSpec {
            sandbox_id: id.clone(),
            request: CreateSandboxRequest {
                backend: BackendKind::MicroVm,
                env: BTreeMap::new(),
                ..Default::default()
            },
            host_runtime_dir: tmp.path().join("rt"),
        };
        let rootfs = MountedRootfs {
            sandbox_id: id,
            merged_dir: tmp.path().join("merged"),
            upper_dir: tmp.path().join("upper"),
            work_dir: tmp.path().join("work"),
            lower_dirs: Vec::new(),
            pmem_layer_files: Vec::new(),
            pmem_layer_blobs: Vec::new(),
            writable_block_dev: None,
            docker_block_dev: None,
        };

        let _staged = stage_boot_media_and_write_config(
            &spec,
            &rootfs,
            &kernel,
            &initrd,
            &cfg_path,
            &sock_dir,
            None,
            None,
            256,
            2,
            arm_args,
            &FirecrackerSnapshotConfig::default(),
        )
        .unwrap();

        let parsed: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
        let boot_args = parsed["boot-source"]["boot_args"].as_str().unwrap();
        assert!(boot_args.starts_with("keep_bootcon console=ttyS0 reboot=k panic=1 pci=off"));
        assert!(!boot_args.contains("i8042"));
        assert!(!boot_args.contains("8250.nr_uarts"));
        assert_eq!(parsed["machine-config"]["smt"], json!(false));
    }

    #[test]
    fn firecracker_multidev_erofs_stages_pmem_and_ro_blob_drive_in_fc_config_and_boot_args() {
        use stratabox_proto::error::ErrorCode;

        let tmp = tempfile::tempdir().unwrap();
        let kernel = tmp.path().join("vmlinux");
        let initrd = tmp.path().join("fc-initramfs.cpio");
        let cfg_path = tmp.path().join("fc-config.json");
        let sock_dir = tmp.path().join("socks");
        fs::create_dir_all(&sock_dir).unwrap();
        fs::write(&kernel, b"elf-vmlinux").unwrap();
        fs::write(&initrd, b"cpio").unwrap();

        let meta0 = tmp.path().join("meta0.erofs");
        let blob0 = tmp.path().join("blob0.erofs");
        let single1 = tmp.path().join("single1.erofs");
        let meta2 = tmp.path().join("meta2.erofs");
        let blob2 = tmp.path().join("blob2.erofs");
        let rw_disk = tmp.path().join("rw.ext4");
        let dk_disk = tmp.path().join("docker.ext4");

        for p in [&meta0, &blob0, &single1, &meta2, &blob2, &rw_disk, &dk_disk] {
            fs::write(p, vec![0xAAu8; 4096]).unwrap();
        }

        let id = SandboxId::generate("edge01", BackendKind::MicroVm).unwrap();
        let spec = SandboxSpawnSpec {
            sandbox_id: id.clone(),
            request: CreateSandboxRequest {
                backend: BackendKind::MicroVm,
                env: BTreeMap::new(),
                ..Default::default()
            },
            host_runtime_dir: tmp.path().join("rt"),
        };

        let rootfs = MountedRootfs {
            sandbox_id: id.clone(),
            merged_dir: tmp.path().join("merged"),
            upper_dir: tmp.path().join("upper"),
            work_dir: tmp.path().join("work"),
            lower_dirs: Vec::new(),
            pmem_layer_files: vec![meta0.clone(), single1.clone(), meta2.clone()],
            pmem_layer_blobs: vec![Some(blob0.clone()), None, Some(blob2.clone())],
            writable_block_dev: Some(rw_disk.clone()),
            docker_block_dev: Some(dk_disk.clone()),
        };

        let x86_args = crate::default_firecracker_boot_args_for_arch(HostArch::X86_64);
        let staged = stage_boot_media_and_write_config(
            &spec,
            &rootfs,
            &kernel,
            &initrd,
            &cfg_path,
            &sock_dir,
            None,
            None,
            256,
            2,
            x86_args,
            &FirecrackerSnapshotConfig::default(),
        )
        .unwrap();

        assert_eq!(staged.pmem_backings.len(), 3);
        assert_eq!(staged.pmem_backings[0].jail_rel, "layers/pmem0.erofs");
        assert_eq!(staged.pmem_backings[1].jail_rel, "layers/pmem1.erofs");
        assert_eq!(staged.pmem_backings[2].jail_rel, "layers/pmem2.erofs");
        assert_eq!(
            staged.pmem_layer_blobs,
            vec![Some(blob0.clone()), None, Some(blob2.clone())]
        );

        assert_eq!(staged.ro_drive_backings.len(), 2);
        assert_eq!(staged.ro_drive_backings[0].jail_rel, "layers/layerblob0.img");
        assert_eq!(staged.ro_drive_backings[0].host_path, blob0);
        assert_eq!(staged.ro_drive_backings[1].jail_rel, "layers/layerblob2.img");
        assert_eq!(staged.ro_drive_backings[1].host_path, blob2);

        let parsed: Value = serde_json::from_slice(&fs::read(&cfg_path).unwrap()).unwrap();
        let boot_args = parsed["boot-source"]["boot_args"].as_str().unwrap();
        assert!(
            boot_args.contains("stratabox.layers=3"),
            "boot_args={boot_args}"
        );
        assert!(
            boot_args.contains("stratabox.layer_devs=pmem0:vda,pmem1,pmem2:vdb"),
            "boot_args={boot_args}"
        );
        assert!(
            boot_args.contains("stratabox.rw_dev=vdc"),
            "boot_args={boot_args}"
        );
        assert!(
            boot_args.contains("stratabox.docker_dev=vdd"),
            "boot_args={boot_args}"
        );

        let pmems = parsed["pmem"].as_array().unwrap();
        assert_eq!(pmems.len(), 3);
        assert_eq!(pmems[0]["id"], "pmem0");
        assert_eq!(pmems[0]["read_only"], true);
        assert_eq!(pmems[1]["id"], "pmem1");
        assert_eq!(pmems[2]["id"], "pmem2");

        let drives = parsed["drives"].as_array().unwrap();
        assert_eq!(drives.len(), 4);
        assert_eq!(drives[0]["drive_id"], "layerblob0");
        assert_eq!(drives[0]["is_read_only"], true);
        assert_eq!(drives[1]["drive_id"], "layerblob2");
        assert_eq!(drives[1]["is_read_only"], true);
        assert_eq!(drives[2]["drive_id"], "rwdisk");
        assert_eq!(drives[2]["is_read_only"], false);
        assert_eq!(drives[3]["drive_id"], "dockerdisk");
        assert_eq!(drives[3]["is_read_only"], false);

        // Missing companion blob file fails deterministically with NotFound.
        let mut missing_blob_rf = rootfs;
        missing_blob_rf.pmem_layer_blobs = vec![Some(tmp.path().join("missing.blob"))];
        let err = match stage_boot_media_and_write_config(
            &spec,
            &missing_blob_rf,
            &kernel,
            &initrd,
            &cfg_path,
            &sock_dir,
            None,
            None,
            256,
            2,
            x86_args,
            &FirecrackerSnapshotConfig::default(),
        ) {
            Ok(_) => panic!("missing companion blobdev must fail"),
            Err(e) => e,
        };
        assert_eq!(err.code, ErrorCode::NotFound);
    }
}
