//! End-to-end Linux namespace + cgroup v2 integration tests for:
//! 1. Stateful `Container` NVIDIA GPU (`Shared` single/multi-GPU) & `ExclusiveMig` leasing via
//!    shared `Arc<GpuDeviceAllocator>`: isolated `/dev/nvidia*` and `/dev/nvidia-caps/nvidia-cap*`
//!    bind-mounts (no sibling GPU exposure), read-only host driver `.so` + `nvidia-smi` bind-mounts,
//!    `CUDA_VISIBLE_DEVICES` / `NVIDIA_VISIBLE_DEVICES` injection, `ResourceExhausted` on exhaustion,
//!    and immediate lease release on `stop()` and spawn failure.
//! 2. Containerized `FnCallPool` node-shared `g++` and `rustc` compilation cache (`CompilerCachePool`)
//!    verifying 1st-call miss -> 2nd-call `< 5ms` hit speedup and `FnCallPoolTelemetry` counters.

mod common;

use common::{locate_test_responder_bin, rpc_exec};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use stratabox_proto::constants::DEFAULT_MAX_STDOUT_BYTES;
use stratabox_proto::error::ErrorCode;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, CreateSandboxRequest, FnCallInvokeRequest, GpuMode};
use stratabox_proto::traits::{MountedRootfs, SandboxRuntime, SandboxSpawnSpec};
use stratabox_sandbox::{
    discover_nvidia_driver_files_in_dirs, resolve_host_compiler_binary, CompilerCacheConfig,
    CompilerCachePool, DiscoveredMigSlice, DiscoveredNvidiaGpu, GpuDeviceAllocator,
    GpuHardwareInventory, LinuxSandboxRuntime, SandboxRuntimeConfig,
};
use tempfile::TempDir;
use uuid::Uuid;

struct GpuTestHarness {
    runtime: std::mem::ManuallyDrop<LinuxSandboxRuntime>,
    allocator: Arc<GpuDeviceAllocator>,
    cgroup_parent: PathBuf,
    temp_dir: TempDir,
}

impl GpuTestHarness {
    fn new_synthetic_two_gpu_two_mig() -> Self {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let fake_dev = temp_dir.path().join("fake-dev");
        let fake_caps = fake_dev.join("nvidia-caps");
        let fake_drv = temp_dir.path().join("fake-driver");
        fs::create_dir_all(&fake_caps).unwrap();
        fs::create_dir_all(&fake_drv).unwrap();

        for node in [
            "nvidia0",
            "nvidia1",
            "nvidiactl",
            "nvidia-uvm",
            "nvidia-uvm-tools",
        ] {
            fs::write(fake_dev.join(node), format!("DEV_NODE_{node}\n")).unwrap();
        }
        let cap1 = fake_caps.join("nvidia-cap1");
        let cap2 = fake_caps.join("nvidia-cap2");
        fs::write(&cap1, b"MIG_CAP_1\n").unwrap();
        fs::write(&cap2, b"MIG_CAP_2\n").unwrap();

        // Synthetic host NVIDIA/CUDA driver `.so` files and `nvidia-smi` binary.
        fs::write(fake_drv.join("libcuda.so.1"), b"SYNTHETIC_LIBCUDA_SO_1\n").unwrap();
        fs::write(
            fake_drv.join("libnvidia-ml.so.1"),
            b"SYNTHETIC_LIBNVIDIA_ML_1\n",
        )
        .unwrap();
        fs::write(
            fake_drv.join("libnvidia-ptxjitcompiler.so.1"),
            b"SYNTHETIC_PTXJIT_1\n",
        )
        .unwrap();
        fs::write(
            fake_drv.join("libnvidia-fatbinaryloader.so.1"),
            b"SYNTHETIC_FATBIN_1\n",
        )
        .unwrap();
        let fake_smi = fake_drv.join("nvidia-smi");
        fs::write(
            &fake_smi,
            b"#!/bin/sh\nprintf 'SYNTHETIC_NVIDIA_SMI:%s\\n' \"${CUDA_VISIBLE_DEVICES:-unset}\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake_smi, fs::Permissions::from_mode(0o755)).unwrap();

        let drivers = discover_nvidia_driver_files_in_dirs(
            std::slice::from_ref(&fake_drv),
            std::slice::from_ref(&fake_smi),
        );

        let inv = GpuHardwareInventory {
            hardware_present: true,
            gpus: vec![
                DiscoveredNvidiaGpu {
                    index: 0,
                    model: "NVIDIA H100 80GB HBM3".into(),
                    uuid: "GPU-00000000-aaaa-bbbb-cccc-000000000000".into(),
                    device_node: fake_dev.join("nvidia0"),
                },
                DiscoveredNvidiaGpu {
                    index: 1,
                    model: "NVIDIA H100 80GB HBM3".into(),
                    uuid: "GPU-11111111-aaaa-bbbb-cccc-111111111111".into(),
                    device_node: fake_dev.join("nvidia1"),
                },
            ],
            mig_instances: vec![
                DiscoveredMigSlice {
                    parent_gpu_index: 0,
                    profile: "1g.10gb".into(),
                    device_index: 0,
                    uuid: "MIG-slice-0000".into(),
                },
                DiscoveredMigSlice {
                    parent_gpu_index: 0,
                    profile: "1g.10gb".into(),
                    device_index: 1,
                    uuid: "MIG-slice-1111".into(),
                },
            ],
            device_nodes: vec![
                fake_dev.join("nvidia0"),
                fake_dev.join("nvidia1"),
                fake_dev.join("nvidiactl"),
                fake_dev.join("nvidia-uvm"),
                fake_dev.join("nvidia-uvm-tools"),
                cap1.clone(),
                cap2.clone(),
            ],
        };

        let allocator = Arc::new(
            GpuDeviceAllocator::from_inventory_and_drivers(inv, drivers)
                .with_mig_cap_nodes("MIG-slice-0000", vec![cap1])
                .with_mig_cap_nodes("MIG-slice-1111", vec![cap2]),
        );

        let cache = Arc::new(
            CompilerCachePool::new(
                CompilerCacheConfig::new(temp_dir.path().join("node-ccache"))
                    .with_max_bytes(128 << 20),
            )
            .unwrap(),
        );

        let cgroup_parent = PathBuf::from(format!(
            "/sys/fs/cgroup/stratabox-gpu-e2e-{}",
            &Uuid::new_v4().simple().to_string()[..12]
        ));
        let cfg = SandboxRuntimeConfig {
            edge_id: "edge-gpu-e2e".into(),
            agent_binary_path: Some(locate_test_responder_bin()),
            cgroup_parent: cgroup_parent.clone(),
            default_pids_max: 256,
            shm_size_mb: 32,
            enable_container_veth: false,
            fncall_pool_size: 2,
            warm_python_workers: 0,
            ..Default::default()
        };
        let runtime =
            LinuxSandboxRuntime::new_with_gpu_and_cache(cfg, Arc::clone(&allocator), Some(cache))
                .expect("init LinuxSandboxRuntime with synthetic GPU/MIG inventory");

        Self {
            runtime: std::mem::ManuallyDrop::new(runtime),
            allocator,
            cgroup_parent,
            temp_dir,
        }
    }

    fn prepare_rootfs(&self, id: &SandboxId) -> (MountedRootfs, PathBuf) {
        let base = self.temp_dir.path().join(id.as_str());
        let merged_dir = base.join("merged");
        let upper_dir = base.join("upper");
        let work_dir = base.join("work");
        let rt_dir = base.join("rt");
        for d in [&merged_dir, &upper_dir, &work_dir, &rt_dir] {
            fs::create_dir_all(d).unwrap();
        }
        (
            MountedRootfs {
                sandbox_id: id.clone(),
                merged_dir,
                upper_dir,
                work_dir,
                lower_dirs: Vec::new(),
                pmem_layer_files: Vec::new(),
                pmem_layer_blobs: Vec::new(),
                writable_block_dev: None,
                docker_block_dev: None,
            },
            rt_dir,
        )
    }
}

fn cleanup_cgroup_dir(parent: &Path) {
    if !parent.exists() {
        return;
    }
    if let Ok(rd) = fs::read_dir(parent) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let _ = fs::write(p.join("cgroup.kill"), "1");
                let _ = fs::remove_dir(&p);
            }
        }
    }
    let _ = fs::remove_dir(parent);
}

impl Drop for GpuTestHarness {
    fn drop(&mut self) {
        self.runtime.shutdown_blocking_cleanup();
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.runtime);
        }
        cleanup_cgroup_dir(&self.cgroup_parent);
    }
}

#[tokio::test]
async fn stateful_container_gpu_and_exclusive_mig_isolation_ro_drivers_exhaustion_and_release() {
    let harness = GpuTestHarness::new_synthetic_two_gpu_two_mig();

    let tags = harness.runtime.hardware_tags();
    assert!(tags.contains(&"gpu".to_string()));
    assert!(tags.contains(&"mig".to_string()));

    // 1. Spawn a `Shared` single-GPU container (leases GPU-0).
    //    Also pass a spoofed `CUDA_VISIBLE_DEVICES` in tenant `env` to prove sanitization/override.
    let sbx_gpu0_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (rootfs0, rt0) = harness.prepare_rootfs(&sbx_gpu0_id);
    let mut spoof_env = BTreeMap::new();
    spoof_env.insert(
        "CUDA_VISIBLE_DEVICES".into(),
        "GPU-SPOOFED-BY-TENANT".into(),
    );

    let spawned0 = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: sbx_gpu0_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::Shared,
                    gpu_count: Some(1),
                    env: spoof_env,
                    ..Default::default()
                },
                host_runtime_dir: rt0,
            },
            &rootfs0,
        )
        .await
        .expect("spawn GPU-0 container");

    assert_eq!(
        harness.runtime.sandbox_allocated_gpus(&sbx_gpu0_id),
        vec!["GPU-00000000-aaaa-bbbb-cccc-000000000000".to_string()]
    );

    // Verify inside Container 0:
    // - `/dev/nvidia0`, `/dev/nvidiactl`, `/dev/nvidia-uvm`, `/dev/nvidia-uvm-tools` exist
    // - Sibling `/dev/nvidia1` is not exposed.
    // - `CUDA_VISIBLE_DEVICES` and `NVIDIA_VISIBLE_DEVICES` match GPU-0 UUID (not spoofed)
    // - `/.stratabox/lib/libcuda.so.1` + `libnvidia-ml.so.1` + `libnvidia-ptxjitcompiler.so.1` +
    //   `libnvidia-fatbinaryloader.so.1` are mounted read-only (`MS_RDONLY` -> write fails)
    // - `nvidia-smi` is on `PATH` and executable.
    let probe_cmd = concat!(
        "set -eu\n",
        "test -e /dev/nvidia0\n",
        "test -e /dev/nvidiactl\n",
        "test -e /dev/nvidia-uvm\n",
        "test -e /dev/nvidia-uvm-tools\n",
        "test ! -e /dev/nvidia1\n",
        "cat /dev/nvidia0\n",
        "printf 'CUDA=%s\\nNVIDIA=%s\\n' \"$CUDA_VISIBLE_DEVICES\" \"$NVIDIA_VISIBLE_DEVICES\"\n",
        "cat /.stratabox/lib/libcuda.so.1\n",
        "test -r /.stratabox/lib/libnvidia-ml.so.1\n",
        "test -r /.stratabox/lib/libnvidia-ptxjitcompiler.so.1\n",
        "test -r /.stratabox/lib/libnvidia-fatbinaryloader.so.1\n",
        "if sh -c 'echo tamper >> /.stratabox/lib/libcuda.so.1' 2>/dev/null; then exit 99; fi\n",
        "nvidia-smi\n",
    );
    let exec0 = rpc_exec(
        &harness.runtime,
        &sbx_gpu0_id,
        &spawned0.aether_endpoint,
        probe_cmd,
    )
    .await;
    assert_eq!(exec0.exit_code, 0, "stderr: {}", exec0.stderr);
    assert!(exec0.stdout.contains("DEV_NODE_nvidia0"));
    assert!(exec0
        .stdout
        .contains("CUDA=GPU-00000000-aaaa-bbbb-cccc-000000000000"));
    assert!(exec0
        .stdout
        .contains("NVIDIA=GPU-00000000-aaaa-bbbb-cccc-000000000000"));
    assert!(exec0.stdout.contains("SYNTHETIC_LIBCUDA_SO_1"));
    assert!(exec0
        .stdout
        .contains("SYNTHETIC_NVIDIA_SMI:GPU-00000000-aaaa-bbbb-cccc-000000000000"));

    harness.runtime.stop(&sbx_gpu0_id).await.unwrap();

    // 2. ExclusiveMig leasing: 2 slices available (`MIG-slice-0000`, `MIG-slice-1111`).
    assert_eq!(harness.allocator.available_exclusive_slices(), 2);

    // Verify failed spawn (missing `merged_dir`) releases its `ExclusiveMig` lease immediately.
    let bad_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let bad_err = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: bad_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::ExclusiveMig,
                    ..Default::default()
                },
                host_runtime_dir: harness.temp_dir.path().join("bad-rt"),
            },
            &MountedRootfs {
                sandbox_id: bad_id,
                merged_dir: harness.temp_dir.path().join("nonexistent-merged"),
                upper_dir: PathBuf::new(),
                work_dir: PathBuf::new(),
                lower_dirs: Vec::new(),
                pmem_layer_files: Vec::new(),
                pmem_layer_blobs: Vec::new(),
                writable_block_dev: None,
                docker_block_dev: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(bad_err.code, ErrorCode::InvalidArgument);
    assert_eq!(
        harness.allocator.available_exclusive_slices(),
        2,
        "failed container spawn must immediately release leased ExclusiveMig slice"
    );

    // Spawn MIG Container 1 and MIG Container 2 concurrently holding both MIG slices.
    let mig1_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (mig1_rf, mig1_rt) = harness.prepare_rootfs(&mig1_id);
    let mig1_sp = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: mig1_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::ExclusiveMig,
                    ..Default::default()
                },
                host_runtime_dir: mig1_rt,
            },
            &mig1_rf,
        )
        .await
        .expect("spawn MIG-1");

    let mig2_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (mig2_rf, mig2_rt) = harness.prepare_rootfs(&mig2_id);
    let mig2_sp = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: mig2_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::ExclusiveMig,
                    ..Default::default()
                },
                host_runtime_dir: mig2_rt,
            },
            &mig2_rf,
        )
        .await
        .expect("spawn MIG-2");

    assert_eq!(harness.allocator.available_exclusive_slices(), 0);
    assert_eq!(
        harness.runtime.sandbox_allocated_gpus(&mig1_id),
        vec!["MIG-slice-0000".to_string()]
    );
    assert_eq!(
        harness.runtime.sandbox_allocated_gpus(&mig2_id),
        vec!["MIG-slice-1111".to_string()]
    );

    // Verify MIG capability device node isolation inside `mig1` vs `mig2`.
    let mig1_exec = rpc_exec(
        &harness.runtime,
        &mig1_id,
        &mig1_sp.aether_endpoint,
        "set -eu; test -e /dev/nvidia0; test ! -e /dev/nvidia1; test -e /dev/nvidia-caps/nvidia-cap1; test ! -e /dev/nvidia-caps/nvidia-cap2; printf '%s' \"$CUDA_VISIBLE_DEVICES\"",
    )
    .await;
    assert_eq!(mig1_exec.exit_code, 0, "stderr: {}", mig1_exec.stderr);
    assert_eq!(mig1_exec.stdout, "MIG-slice-0000");

    let mig2_exec = rpc_exec(
        &harness.runtime,
        &mig2_id,
        &mig2_sp.aether_endpoint,
        "set -eu; test -e /dev/nvidia0; test ! -e /dev/nvidia1; test -e /dev/nvidia-caps/nvidia-cap2; test ! -e /dev/nvidia-caps/nvidia-cap1; printf '%s' \"$CUDA_VISIBLE_DEVICES\"",
    )
    .await;
    assert_eq!(mig2_exec.exit_code, 0, "stderr: {}", mig2_exec.stderr);
    assert_eq!(mig2_exec.stdout, "MIG-slice-1111");

    // 3rd `ExclusiveMig` container must fail immediately with `503 ResourceExhausted`.
    let mig3_id = SandboxId::generate("edge01", BackendKind::Container).unwrap();
    let (mig3_rf, mig3_rt) = harness.prepare_rootfs(&mig3_id);
    let exhausted = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: mig3_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::ExclusiveMig,
                    ..Default::default()
                },
                host_runtime_dir: mig3_rt.clone(),
            },
            &mig3_rf,
        )
        .await
        .unwrap_err();
    assert_eq!(exhausted.code, ErrorCode::ResourceExhausted);

    // Stopping `mig1` must immediately return `MIG-slice-0000` to the pool so `mig3` now succeeds.
    harness.runtime.stop(&mig1_id).await.unwrap();
    assert_eq!(harness.allocator.available_exclusive_slices(), 1);

    let mig3_sp = harness
        .runtime
        .spawn(
            &SandboxSpawnSpec {
                sandbox_id: mig3_id.clone(),
                request: CreateSandboxRequest {
                    backend: BackendKind::Container,
                    gpu_mode: GpuMode::ExclusiveMig,
                    ..Default::default()
                },
                host_runtime_dir: mig3_rt,
            },
            &mig3_rf,
        )
        .await
        .expect("spawn MIG-3 after MIG-1 stop");
    assert_eq!(
        harness.runtime.sandbox_allocated_gpus(&mig3_id),
        vec!["MIG-slice-0000".to_string()]
    );
    let _ = mig3_sp;

    harness.runtime.stop(&mig2_id).await.unwrap();
    harness.runtime.stop(&mig3_id).await.unwrap();
    assert_eq!(harness.allocator.available_exclusive_slices(), 2);
}

#[tokio::test]
async fn containerized_fncall_pool_compiles_cpp_and_rust_once_and_serves_cached_hits() {
    let harness = GpuTestHarness::new_synthetic_two_gpu_two_mig();

    let cpp_req = FnCallInvokeRequest {
        language: "cpp".into(),
        code: r#"
#include <iostream>
int main() {
    long acc = 0;
    for (long i = 1; i <= 1000; ++i) acc += i;
    std::cout << "CTR_CPP=" << acc << "\n";
    return 0;
}
"#
        .into(),
        files: BTreeMap::new(),
        files_b64: BTreeMap::new(),
        compile_cmd: None,
        run_cmd: None,
        stdin: None,
        use_warm_python: false,
        gpu_mode: GpuMode::None,
        timeout_ms: 15_000,
        max_output_bytes: DEFAULT_MAX_STDOUT_BYTES,
        project_id: None,
        task_id: None,
        env: BTreeMap::new(),
        return_workspace_files: false,
    };

    let c1 = harness.runtime.invoke_fncall(&cpp_req).await.unwrap();
    assert_eq!(c1.exit_code, 0, "stderr: {}", c1.stderr);
    assert_eq!(c1.stdout.trim(), "CTR_CPP=500500");

    let c2 = harness.runtime.invoke_fncall(&cpp_req).await.unwrap();
    assert_eq!(c2.exit_code, 0);
    assert_eq!(c2.stdout, c1.stdout);
    assert!(
        c2.compile_duration_ms <= 5,
        "2nd C++ FnCall must hit binary cache in <= 5ms, got {}ms",
        c2.compile_duration_ms
    );

    let telem_after_cpp = harness.runtime.fncall_pool_telemetry();
    assert_eq!(telem_after_cpp.compile_cache_misses, 1);
    assert_eq!(telem_after_cpp.compile_cache_hits, 1);

    if resolve_host_compiler_binary("rustc").is_some() {
        let mut rs_req = cpp_req.clone();
        rs_req.language = "rust".into();
        rs_req.code = r#"
fn main() {
    let v: u64 = (1..=50).product::<u64>().wrapping_add(42);
    println!("CTR_RUST_OK={}", v > 0);
}
"#
        .into();

        let r1 = harness.runtime.invoke_fncall(&rs_req).await.unwrap();
        assert_eq!(r1.exit_code, 0, "stderr: {}", r1.stderr);
        assert_eq!(r1.stdout.trim(), "CTR_RUST_OK=true");

        let r2 = harness.runtime.invoke_fncall(&rs_req).await.unwrap();
        assert_eq!(r2.exit_code, 0);
        assert_eq!(r2.stdout, r1.stdout);
        assert!(r2.compile_duration_ms <= 5);

        let telem_final = harness.runtime.fncall_pool_telemetry();
        assert_eq!(telem_final.compile_cache_misses, 2);
        assert_eq!(telem_final.compile_cache_hits, 2);
    }
}
