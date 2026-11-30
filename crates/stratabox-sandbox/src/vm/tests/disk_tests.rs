use super::super::*;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use stratabox_proto::models::BackendKind;
use stratabox_proto::traits::{MountedRootfs, SandboxSpawnSpec};

fn make_fullvm_spec(
    env: BTreeMap<String, String>,
    base_layer: Option<String>,
    runtime_dir: PathBuf,
) -> (SandboxSpawnSpec, MountedRootfs) {
    let id = stratabox_proto::id::SandboxId::generate("edge01", BackendKind::FullVm).unwrap();
    let req = stratabox_proto::models::CreateSandboxRequest {
        backend: BackendKind::FullVm,
        base_layer,
        env,
        ..Default::default()
    };
    let rootfs = MountedRootfs {
        sandbox_id: id.clone(),
        merged_dir: runtime_dir.join("merged"),
        upper_dir: runtime_dir.join("upper"),
        work_dir: runtime_dir.join("work"),
        lower_dirs: Vec::new(),
        pmem_layer_files: Vec::new(),
        pmem_layer_blobs: Vec::new(),
        writable_block_dev: None,
        docker_block_dev: None,
    };
    (
        SandboxSpawnSpec {
            sandbox_id: id,
            request: req,
            host_runtime_dir: runtime_dir,
        },
        rootfs,
    )
}

fn write_synthetic_ext4_raw_image(path: &Path) {
    let mut buf = vec![0u8; 4096];
    buf[1080] = 0x53;
    buf[1081] = 0xef;
    fs::write(path, &buf).unwrap();
}

fn write_synthetic_bios_mbr_image(path: &Path) {
    let mut buf = vec![0u8; 4096];
    buf[0] = 0xeb;
    buf[1] = 0x3c;
    buf[510] = 0x55;
    buf[511] = 0xaa;
    fs::write(path, &buf).unwrap();
}

#[test]
fn gap_p0_03_fullvm_vm_image_allowlist_and_cow_only_hardening() {
    let tmp = tempfile::tempdir().unwrap();
    let allowed_dir = tmp.path().join("allowed");
    let allowed_sibling = tmp.path().join("allowed_evil");
    let outside_dir = tmp.path().join("outside");
    let sub_dir = allowed_dir.join("nested");
    let rt_dir = tmp.path().join("runtime");
    fs::create_dir_all(&sub_dir).unwrap();
    fs::create_dir_all(&allowed_sibling).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&rt_dir).unwrap();

    let valid_ext4 = sub_dir.join("os-ext4.raw");
    write_synthetic_ext4_raw_image(&valid_ext4);
    let valid_mbr = allowed_dir.join("os-bios.raw");
    write_synthetic_bios_mbr_image(&valid_mbr);
    let non_disk_secret = allowed_dir.join("secret.txt");
    fs::write(&non_disk_secret, vec![b'S'; 1024]).unwrap();

    let outside_disk = outside_dir.join("secret-disk.raw");
    write_synthetic_ext4_raw_image(&outside_disk);
    let sibling_disk = allowed_sibling.join("prefix-trick.raw");
    write_synthetic_ext4_raw_image(&sibling_disk);

    let sym_passwd = allowed_dir.join("link-passwd.raw");
    std::os::unix::fs::symlink("/etc/passwd", &sym_passwd).unwrap();
    let sym_outside = allowed_dir.join("link-outside.raw");
    std::os::unix::fs::symlink(&outside_disk, &sym_outside).unwrap();
    let sym_dir = allowed_dir.join("dir_escape");
    std::os::unix::fs::symlink(&outside_dir, &sym_dir).unwrap();
    let sym_devnull = allowed_dir.join("link-devnull.raw");
    std::os::unix::fs::symlink("/dev/null", &sym_devnull).unwrap();

    assert!(validate_fullvm_disk_image_path(&valid_ext4.to_string_lossy(), &[]).is_err());
    assert!(validate_fullvm_disk_image_path("/etc/passwd", &[]).is_err());
    assert!(validate_fullvm_disk_image_path("/dev/null", &[]).is_err());

    assert!(parse_vm_image_allowlist_dirs_str("/::relative/path:/ ").is_empty());
    assert_eq!(
        parse_vm_image_allowlist_dirs_str(&format!("/:{}:rel", allowed_dir.display())),
        vec![allowed_dir.clone()]
    );

    let allowlist = vec![allowed_dir.clone()];

    for bad in [
        "/etc/passwd".to_string(),
        "/dev/null".to_string(),
        "FILE:///etc/passwd".to_string(),
        "file://file:///etc/passwd".to_string(),
        "\u{4f60}\u{597d}\u{4e16}\u{754c}".to_string(),
        "\u{1f525}\u{1f525}".to_string(),
        "file://\u{4f60}\u{597d}\u{4e16}\u{754c}".to_string(),
        "\u{955c}\u{50cf}/../../etc/passwd".to_string(),
        "relative/os.raw".to_string(),
        "./os-ext4.raw".to_string(),
        format!("{}/../outside/secret-disk.raw", allowed_dir.display()),
        format!("{}/../../etc/passwd", sub_dir.display()),
        sym_passwd.to_string_lossy().into_owned(),
        sym_outside.to_string_lossy().into_owned(),
        sym_dir
            .join("secret-disk.raw")
            .to_string_lossy()
            .into_owned(),
        sym_devnull.to_string_lossy().into_owned(),
        sibling_disk.to_string_lossy().into_owned(),
        outside_disk.to_string_lossy().into_owned(),
        allowed_dir.to_string_lossy().into_owned(),
        format!("{},readonly=off", valid_ext4.display()),
        format!("{}\0tail", valid_ext4.display()),
    ] {
        assert!(
            validate_fullvm_disk_image_path(&bad, &allowlist).is_err(),
            "expected FullVm image path '{bad}' to be rejected"
        );
    }

    assert!(validate_fullvm_disk_image_path("/dev/null", &[PathBuf::from("/dev")]).is_err());

    for key in [
        "vm_image",
        "VM_IMAGE",
        "Vm_Image",
        "STRATABOX_VM_IMAGE",
        "stratabox_vm_image",
    ] {
        let mut env = BTreeMap::new();
        env.insert(key.to_string(), "/etc/passwd".to_string());
        let (spec, rootfs) = make_fullvm_spec(env, None, rt_dir.clone());
        assert!(
            inspect_and_prepare_fullvm_disk_with_allowlist(&spec, &rootfs, &allowlist).is_err()
        );
    }

    {
        let mut env = BTreeMap::new();
        env.insert("vm_image".into(), valid_ext4.to_string_lossy().into_owned());
        env.insert("STRATABOX_VM_IMAGE".into(), "/etc/passwd".into());
        let (spec, rootfs) = make_fullvm_spec(env, None, rt_dir.clone());
        assert!(
            inspect_and_prepare_fullvm_disk_with_allowlist(&spec, &rootfs, &allowlist).is_err()
        );
    }

    {
        let mut env = BTreeMap::new();
        env.insert(
            "vm_image".into(),
            non_disk_secret.to_string_lossy().into_owned(),
        );
        let (spec, rootfs) = make_fullvm_spec(env, None, rt_dir.clone());
        assert!(
            inspect_and_prepare_fullvm_disk_with_allowlist(&spec, &rootfs, &allowlist).is_err()
        );
    }

    {
        let (spec_evil_base, rootfs_evil) =
            make_fullvm_spec(BTreeMap::new(), Some("/etc/passwd".into()), rt_dir.clone());
        assert!(inspect_and_prepare_fullvm_disk_with_allowlist(
            &spec_evil_base,
            &rootfs_evil,
            &allowlist
        )
        .is_err());

        let (spec_logical, rootfs_logical) =
            make_fullvm_spec(BTreeMap::new(), Some("base:fullvm".into()), rt_dir.clone());
        assert!(inspect_and_prepare_fullvm_disk_with_allowlist(
            &spec_logical,
            &rootfs_logical,
            &allowlist
        )
        .unwrap()
        .is_none());

        for utf8_val in [
            "\u{4f60}\u{597d}\u{4e16}\u{754c}",
            "\u{1f525}\u{1f525}",
            "\u{57fa}\u{7840}\u{955c}\u{50cf}:v1",
        ] {
            let (spec_utf8_base, rootfs_utf8_base) =
                make_fullvm_spec(BTreeMap::new(), Some(utf8_val.into()), rt_dir.clone());
            assert!(inspect_and_prepare_fullvm_disk_with_allowlist(
                &spec_utf8_base,
                &rootfs_utf8_base,
                &allowlist
            )
            .unwrap()
            .is_none());

            let mut utf8_env = BTreeMap::new();
            utf8_env.insert("vm_image".into(), utf8_val.into());
            let (spec_utf8_env, rootfs_utf8_env) = make_fullvm_spec(utf8_env, None, rt_dir.clone());
            assert!(inspect_and_prepare_fullvm_disk_with_allowlist(
                &spec_utf8_env,
                &rootfs_utf8_env,
                &allowlist
            )
            .is_err());
        }
    }

    let has_qemu_img = StdCommand::new("qemu-img")
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());

    let mut env_direct = BTreeMap::new();
    env_direct.insert("vm_image".into(), valid_ext4.to_string_lossy().into_owned());
    env_direct.insert("STRATABOX_VM_DISK_DIRECT".into(), "1".into());
    env_direct.insert("stratabox_vm_disk_direct".into(), "1".into());
    env_direct.insert("STRATABOX_FORCE_DISK_BIOS_BOOT".into(), "1".into());
    let rt_ext4 = rt_dir.join("case_ext4");
    let (spec_ext4, rootfs_ext4) = make_fullvm_spec(env_direct, None, rt_ext4);
    let ext4_res =
        inspect_and_prepare_fullvm_disk_with_allowlist(&spec_ext4, &rootfs_ext4, &allowlist);

    if !has_qemu_img {
        let err = ext4_res.expect_err("missing qemu-img must fail CoW overlay creation");
        assert!(err.message.contains("failed invoking qemu-img create"));
        return;
    }

    let prepared = ext4_res.unwrap().unwrap();
    assert_eq!(prepared.source_path, fs::canonicalize(&valid_ext4).unwrap());
    assert_eq!(prepared.drive_format, "qcow2");
    assert!(prepared.overlay_created.is_some());
    assert_ne!(prepared.drive_path, prepared.source_path);
    assert!(prepared.drive_path.is_file());
    assert!(!prepared.direct_bios_boot);

    let mut env_mbr = BTreeMap::new();
    env_mbr.insert("vm_image".into(), format!("file://{}", valid_mbr.display()));
    env_mbr.insert("STRATABOX_VM_DISK_DIRECT".into(), "1".into());
    env_mbr.insert("STRATABOX_FORCE_DISK_KERNEL_BOOT".into(), "1".into());
    let rt_mbr = rt_dir.join("case_mbr");
    let (spec_mbr, rootfs_mbr) = make_fullvm_spec(env_mbr, None, rt_mbr);
    let prepared_mbr =
        inspect_and_prepare_fullvm_disk_with_allowlist(&spec_mbr, &rootfs_mbr, &allowlist)
            .unwrap()
            .unwrap();
    assert!(prepared_mbr.overlay_created.is_some());
    assert_ne!(prepared_mbr.drive_path, prepared_mbr.source_path);
    assert!(prepared_mbr.direct_bios_boot);
}
