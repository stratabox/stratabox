//! Shared runtime harnesses, filesystem image builders, and RPC helpers for integration tests.
#![allow(dead_code, unused_imports)]

use super::{locate_test_responder_bin, writable_var_tmp_or_temp_dir};
use std::fs::{self, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{ExecRequest, ExecResponse};
use stratabox_proto::rpc::{
    read_rpc_response, write_rpc_request, AetherRpcRequest, AetherRpcResponse,
};
use stratabox_proto::traits::{AetherEndpoint, MountedRootfs, SandboxRuntime};
use stratabox_sandbox::{
    default_firecracker_jailer_path, FirecrackerJailerConfig, FirecrackerSnapshotConfig,
    JailerMode, LinuxSandboxRuntime, SandboxRuntimeConfig, DEFAULT_JAILER_GID, DEFAULT_JAILER_UID,
};
use tempfile::TempDir;
use uuid::Uuid;

pub const PAGE_SIZE: usize = 4096;

pub fn fill_pattern_page(seed: u8, tag: u32) -> Vec<u8> {
    let mut page = vec![0u8; PAGE_SIZE];
    for (i, b) in page.iter_mut().enumerate() {
        *b = seed.wrapping_add((i as u8).wrapping_mul(17)) ^ ((tag & 0xff) as u8);
    }
    page[0..4].copy_from_slice(&tag.to_le_bytes());
    page
}

pub fn create_sparse_file(path: &Path, logical_pages: usize, pages: &[(usize, Vec<u8>)]) {
    let f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path)
        .expect("create sparse file");
    f.set_len((logical_pages * PAGE_SIZE) as u64)
        .expect("set_len sparse file");
    for (idx, data) in pages {
        assert_eq!(data.len(), PAGE_SIZE);
        f.write_all_at(data, (*idx * PAGE_SIZE) as u64)
            .expect("write_all_at sparse page");
    }
}

pub fn count_uffd_threads() -> usize {
    let Ok(entries) = fs::read_dir("/proc/self/task") else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            fs::read_to_string(e.path().join("comm"))
                .map(|c| c.trim() == "stratabox-uffd")
                .unwrap_or(false)
        })
        .count()
}

pub fn mountinfo_contains(needle: &str) -> bool {
    fs::read_to_string("/proc/self/mountinfo")
        .map(|s| s.contains(needle))
        .unwrap_or(false)
}

pub fn build_erofs_image(src_dir: &Path, dst_img: &Path) {
    let st = Command::new("mkfs.erofs")
        .args(["--quiet", "--chunksize=262144", "--ovlfs-strip=0"])
        .arg(dst_img)
        .arg(src_dir)
        .status()
        .expect("run mkfs.erofs");
    assert!(st.success(), "mkfs.erofs failed on {}", dst_img.display());
}

pub fn build_ext4_image(dst_img: &Path, size_mb: u64) {
    build_ext4_image_from_dir(None, dst_img, size_mb);
}

pub fn build_ext4_image_from_dir(src_dir: Option<&Path>, dst_img: &Path, size_mb: u64) {
    let f = fs::File::create(dst_img).unwrap();
    f.set_len(size_mb * 1024 * 1024).unwrap();
    drop(f);
    let mut cmd = Command::new("mkfs.ext4");
    cmd.args(["-q", "-F"]);
    if let Some(d) = src_dir {
        cmd.arg("-d").arg(d);
    }
    cmd.arg(dst_img);
    let st = cmd.status().expect("run mkfs.ext4");
    assert!(st.success(), "mkfs.ext4 failed on {}", dst_img.display());
}

pub fn host_has_kvm_and_jailer() -> bool {
    Path::new("/dev/kvm").exists()
        && Path::new("/usr/local/bin/firecracker").is_file()
        && default_firecracker_jailer_path().is_file()
        && unsafe { libc::geteuid() == 0 }
}

pub async fn rpc_exec(
    runtime: &LinuxSandboxRuntime,
    id: &SandboxId,
    ep: &AetherEndpoint,
    cmd: &str,
) -> ExecResponse {
    let mut stream = runtime
        .connect_aether(id, ep)
        .await
        .expect("connect_aether");
    write_rpc_request(
        &mut stream,
        1,
        AetherRpcRequest::Exec(ExecRequest {
            cmd: cmd.to_string(),
            timeout_ms: 25_000,
            ..Default::default()
        }),
    )
    .await
    .expect("write Exec");
    let frame = read_rpc_response(&mut stream)
        .await
        .expect("read Exec")
        .expect("non-EOF Exec reply");
    match frame.response {
        AetherRpcResponse::Exec(resp) => resp,
        other => panic!("expected Exec response for `{cmd}`, got {other:?}"),
    }
}

fn prepare_bare_rootfs_under(
    base_dir: &Path,
    id: &SandboxId,
    rt_name: &str,
) -> (MountedRootfs, PathBuf) {
    let base = base_dir.join(id.as_str());
    let merged_dir = base.join("merged");
    let upper_dir = base.join("upper");
    let work_dir = base.join("work");
    let runtime_dir = base.join(rt_name);
    for d in [&merged_dir, &upper_dir, &work_dir, &runtime_dir] {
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
        runtime_dir,
    )
}

fn cleanup_cgroup_tree(cgroup_parent: &Path) {
    if !cgroup_parent.exists() {
        return;
    }
    if let Ok(rd) = fs::read_dir(cgroup_parent) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() {
                let _ = fs::write(p.join("cgroup.kill"), "1");
                let _ = fs::remove_dir(&p);
            }
        }
    }
    let _ = fs::remove_dir(cgroup_parent);
}

pub struct TestRuntimeGuard {
    pub runtime: std::mem::ManuallyDrop<LinuxSandboxRuntime>,
    pub cgroup_parent: PathBuf,
    pub temp_dir: TempDir,
}

impl TestRuntimeGuard {
    pub fn new(default_pids_max: u32, enable_veth: bool) -> Self {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let cgroup_parent = PathBuf::from(format!(
            "/sys/fs/cgroup/stratabox-test-{}",
            Uuid::new_v4().simple()
        ));
        let cfg = SandboxRuntimeConfig {
            edge_id: "edge-test".into(),
            agent_binary_path: Some(locate_test_responder_bin()),
            cgroup_parent: cgroup_parent.clone(),
            default_pids_max,
            shm_size_mb: 32,
            enable_container_veth: enable_veth,
            ..Default::default()
        };
        let runtime = LinuxSandboxRuntime::new(cfg).expect("init LinuxSandboxRuntime");
        Self {
            runtime: std::mem::ManuallyDrop::new(runtime),
            cgroup_parent,
            temp_dir,
        }
    }

    pub fn new_sec(enable_veth: bool) -> Self {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let cgroup_parent = PathBuf::from(format!(
            "/sys/fs/cgroup/stratabox-sec-test-{}",
            Uuid::new_v4().simple()
        ));
        let cfg = SandboxRuntimeConfig {
            edge_id: "edge-sec-test".into(),
            agent_binary_path: Some(locate_test_responder_bin()),
            cgroup_parent: cgroup_parent.clone(),
            default_pids_max: 256,
            shm_size_mb: 32,
            enable_container_veth: enable_veth,
            fncall_pool_size: 2,
            warm_python_workers: 2,
            ..Default::default()
        };
        let runtime = LinuxSandboxRuntime::new(cfg).expect("init LinuxSandboxRuntime");
        Self {
            runtime: std::mem::ManuallyDrop::new(runtime),
            cgroup_parent,
            temp_dir,
        }
    }

    pub fn new_vm() -> Self {
        let temp_dir = tempfile::Builder::new()
            .prefix("stratabox-vm-dax-damon-")
            .tempdir_in(writable_var_tmp_or_temp_dir())
            .expect("tempdir for vm tests");
        let cgroup_parent = PathBuf::from(format!(
            "/sys/fs/cgroup/stratabox-vmt-{}",
            Uuid::new_v4().simple()
        ));
        let cfg = SandboxRuntimeConfig {
            edge_id: "edge-vmt".into(),
            agent_binary_path: Some(locate_test_responder_bin()),
            cgroup_parent: cgroup_parent.clone(),
            default_pids_max: 256,
            shm_size_mb: 32,
            enable_container_veth: false,
            fncall_pool_size: 1,
            warm_python_workers: 0,
            ..Default::default()
        };
        let runtime = LinuxSandboxRuntime::new(cfg).expect("init LinuxSandboxRuntime");
        Self {
            runtime: std::mem::ManuallyDrop::new(runtime),
            cgroup_parent,
            temp_dir,
        }
    }

    pub fn prepare_bare_rootfs(&self, id: &SandboxId) -> (MountedRootfs, PathBuf) {
        prepare_bare_rootfs_under(self.temp_dir.path(), id, "host_runtime")
    }
}

impl Drop for TestRuntimeGuard {
    fn drop(&mut self) {
        // Drop the runtime first so sandbox leaf cgroups are reaped before parent removal.
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.runtime);
        }
        cleanup_cgroup_tree(&self.cgroup_parent);
    }
}

pub struct FirecrackerHarness {
    pub runtime: std::mem::ManuallyDrop<LinuxSandboxRuntime>,
    pub cgroup_parent: PathBuf,
    pub chroot_base: PathBuf,
    pub temp_dir: TempDir,
}

impl FirecrackerHarness {
    pub fn new(jailer_mode: JailerMode, enable_diff: bool, enable_uffd: bool) -> Self {
        let temp_dir = tempfile::Builder::new()
            .prefix("sbx-fc-adv-")
            .tempdir_in(writable_var_tmp_or_temp_dir())
            .expect("tempdir for firecracker tests");
        let cgroup_parent = PathBuf::from(format!(
            "/sys/fs/cgroup/stratabox-fcadv-{}",
            &Uuid::new_v4().simple().to_string()[..10]
        ));
        let chroot_base = temp_dir.path().join("j");
        fs::create_dir_all(&chroot_base).unwrap();
        let snap_store = temp_dir.path().join("snapshots");

        let cfg = SandboxRuntimeConfig {
            edge_id: "edge-fcadv".into(),
            agent_binary_path: None,
            cgroup_parent: cgroup_parent.clone(),
            default_pids_max: 256,
            shm_size_mb: 32,
            enable_container_veth: false,
            fncall_pool_size: 1,
            warm_python_workers: 0,
            firecracker_jailer: FirecrackerJailerConfig {
                mode: jailer_mode,
                jailer_bin: default_firecracker_jailer_path(),
                chroot_base_dir: chroot_base.clone(),
                uid: DEFAULT_JAILER_UID,
                gid: DEFAULT_JAILER_GID,
                new_pid_ns: false,
                ..Default::default()
            },
            firecracker_snapshots: FirecrackerSnapshotConfig {
                enable_diff_snapshots: enable_diff,
                enable_uffd_restore: enable_uffd,
                max_diff_chain_depth: 8,
                snapshot_store_dir: Some(snap_store),
            },
            ..Default::default()
        };

        let runtime = LinuxSandboxRuntime::new(cfg).expect("init LinuxSandboxRuntime");
        Self {
            runtime: std::mem::ManuallyDrop::new(runtime),
            cgroup_parent,
            chroot_base,
            temp_dir,
        }
    }

    pub fn prepare_bare_rootfs(&self, id: &SandboxId) -> (MountedRootfs, PathBuf) {
        prepare_bare_rootfs_under(self.temp_dir.path(), id, "rt")
    }
}

impl Drop for FirecrackerHarness {
    fn drop(&mut self) {
        self.runtime.shutdown_blocking_cleanup();
        unsafe {
            std::mem::ManuallyDrop::drop(&mut self.runtime);
        }
        cleanup_cgroup_tree(&self.cgroup_parent);
    }
}
