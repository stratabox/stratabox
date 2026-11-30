use super::*;
use std::os::unix::fs::PermissionsExt;
use stratabox_proto::error::ErrorCode;

#[test]
fn gpu_allocator_sandbox_leases_mig_exhaustion_isolation_and_driver_discovery() {
    let temp = tempfile::tempdir().expect("tempdir");
    let dev_dir = temp.path().join("dev");
    let caps_dir = dev_dir.join("nvidia-caps");
    let drv_dir = temp.path().join("driver");
    std::fs::create_dir_all(&caps_dir).unwrap();
    std::fs::create_dir_all(&drv_dir).unwrap();

    for name in [
        "nvidia0",
        "nvidia1",
        "nvidiactl",
        "nvidia-uvm",
        "nvidia-uvm-tools",
    ] {
        std::fs::write(dev_dir.join(name), name.as_bytes()).unwrap();
    }
    let cap1 = caps_dir.join("nvidia-cap1");
    let cap2 = caps_dir.join("nvidia-cap2");
    std::fs::write(&cap1, b"cap1").unwrap();
    std::fs::write(&cap2, b"cap2").unwrap();

    let real_cuda = drv_dir.join("libcuda.so.550.54.15");
    std::fs::write(&real_cuda, b"FAKE_LIBCUDA_ELF").unwrap();
    std::os::unix::fs::symlink(&real_cuda, drv_dir.join("libcuda.so.1")).unwrap();
    std::fs::write(drv_dir.join("libnvidia-ml.so.1"), b"FAKE_NVML").unwrap();
    std::fs::write(
        drv_dir.join("libnvidia-ptxjitcompiler.so.1"),
        b"FAKE_PTXJIT",
    )
    .unwrap();
    std::fs::write(
        drv_dir.join("libnvidia-fatbinaryloader.so.1"),
        b"FAKE_FATBIN",
    )
    .unwrap();
    let fake_smi = drv_dir.join("nvidia-smi");
    std::fs::write(&fake_smi, b"#!/bin/sh\necho SMI_OK\n").unwrap();
    std::fs::set_permissions(&fake_smi, std::fs::Permissions::from_mode(0o755)).unwrap();

    let drivers = discover_nvidia_driver_files_in_dirs(
        std::slice::from_ref(&drv_dir),
        std::slice::from_ref(&fake_smi),
    );
    assert!(drivers.nvidia_smi.is_some());
    let lib_names: Vec<&str> = drivers
        .driver_libs
        .iter()
        .map(|(n, _)| n.as_str())
        .collect();
    assert!(lib_names.contains(&"libcuda.so.1"));
    assert!(lib_names.contains(&"libnvidia-ml.so.1"));
    assert!(lib_names.contains(&"libnvidia-ptxjitcompiler.so.1"));
    assert!(lib_names.contains(&"libnvidia-fatbinaryloader.so.1"));

    let inv = GpuHardwareInventory {
        hardware_present: true,
        gpus: vec![
            DiscoveredNvidiaGpu {
                index: 0,
                model: "NVIDIA H100".into(),
                uuid: "GPU-0000".into(),
                device_node: dev_dir.join("nvidia0"),
            },
            DiscoveredNvidiaGpu {
                index: 1,
                model: "NVIDIA H100".into(),
                uuid: "GPU-1111".into(),
                device_node: dev_dir.join("nvidia1"),
            },
        ],
        mig_instances: vec![
            DiscoveredMigSlice {
                parent_gpu_index: 0,
                profile: "1g.10gb".into(),
                device_index: 0,
                uuid: "MIG-slice-0".into(),
            },
            DiscoveredMigSlice {
                parent_gpu_index: 0,
                profile: "1g.10gb".into(),
                device_index: 1,
                uuid: "MIG-slice-1".into(),
            },
        ],
        device_nodes: vec![
            dev_dir.join("nvidia0"),
            dev_dir.join("nvidia1"),
            dev_dir.join("nvidiactl"),
            dev_dir.join("nvidia-uvm"),
            dev_dir.join("nvidia-uvm-tools"),
            cap1.clone(),
            cap2.clone(),
        ],
    };

    let alloc = GpuDeviceAllocator::from_inventory_and_drivers(inv, drivers)
        .with_mig_cap_nodes("MIG-slice-0", vec![cap1])
        .with_mig_cap_nodes("MIG-slice-1", vec![cap2]);

    let shared0 = alloc.try_acquire_for_sandbox(GpuMode::Shared, 1).unwrap();
    assert_eq!(shared0.allocated_gpus, vec!["GPU-0000"]);
    let dev_rels: Vec<&str> = shared0.dev_binds.iter().map(|(r, _)| r.as_str()).collect();
    assert!(dev_rels.contains(&"nvidia0"));
    assert!(dev_rels.contains(&"nvidiactl"));
    assert!(dev_rels.contains(&"nvidia-uvm"));
    assert!(!dev_rels.contains(&"nvidia1"));

    let mig_a = alloc
        .try_acquire_for_sandbox(GpuMode::ExclusiveMig, 1)
        .unwrap();
    let mig_b = alloc
        .try_acquire_for_sandbox(GpuMode::ExclusiveMig, 1)
        .unwrap();
    assert_eq!(mig_a.allocated_gpus, vec!["MIG-slice-0"]);
    assert_eq!(mig_b.allocated_gpus, vec!["MIG-slice-1"]);

    let mig_a_rels: Vec<&str> = mig_a.dev_binds.iter().map(|(r, _)| r.as_str()).collect();
    assert!(mig_a_rels.contains(&"nvidia0"));
    assert!(mig_a_rels.contains(&"nvidia-caps/nvidia-cap1"));
    assert!(!mig_a_rels.contains(&"nvidia-caps/nvidia-cap2"));
    assert!(!mig_a_rels.contains(&"nvidia1"));

    let exhausted = match alloc.try_acquire_for_sandbox(GpuMode::ExclusiveMig, 1) {
        Ok(_) => panic!("expected ResourceExhausted when both MIG slices are leased"),
        Err(e) => e,
    };
    assert_eq!(exhausted.code, ErrorCode::ResourceExhausted);

    drop(mig_a);
    assert_eq!(alloc.available_exclusive_slices(), 1);
    let mig_c = alloc
        .try_acquire_for_sandbox(GpuMode::ExclusiveMig, 1)
        .expect("re-acquire freed MIG slice");
    assert_eq!(mig_c.allocated_gpus, vec!["MIG-slice-0"]);
}
