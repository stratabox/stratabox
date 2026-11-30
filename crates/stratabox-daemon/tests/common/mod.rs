#![allow(dead_code)]

//! Shared integration test fixtures and helpers for `stratabox-daemon`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use stratabox_daemon::fs_atomic::default_writable_work_base_dir;
use stratabox_daemon::locate_static_shell_binary;
use stratabox_proto::elf::is_static_elf_binary;
use stratabox_proto::id::SandboxId;
use stratabox_proto::models::{BackendKind, QoSClass, SandboxInfo, SandboxState};
use stratabox_storage::fs_util::sha256_file;
use uuid::Uuid;

pub struct Ext4TestDir {
    path: PathBuf,
}

impl Ext4TestDir {
    pub fn new(prefix: &str) -> Self {
        let path =
            default_writable_work_base_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&path).expect("create writable test dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Ext4TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub struct DockerTempImageGuard {
    pub tag: String,
}

impl Drop for DockerTempImageGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rmi", "-f", &self.tag])
            .output();
    }
}

pub struct ChildProcessGuard {
    pub child: std::process::Child,
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Returns `true` when host kernel cgroup v2 write access and private mount namespaces are
/// permitted in the current execution environment.
pub fn host_kernel_isolation_available() -> bool {
    if unsafe { nix::libc::geteuid() } != 0 {
        return false;
    }
    let probe_cg = PathBuf::from(format!(
        "/sys/fs/cgroup/stratabox-probe-{}",
        &Uuid::new_v4().simple().to_string()[..8]
    ));
    if fs::create_dir(&probe_cg).is_err() {
        return false;
    }
    let _ = fs::remove_dir(&probe_cg);

    let pid = unsafe { nix::libc::fork() };
    if pid < 0 {
        return false;
    }
    if pid == 0 {
        let rc = unsafe { nix::libc::unshare(nix::libc::CLONE_NEWNS) };
        unsafe { nix::libc::_exit(if rc == 0 { 0 } else { 1 }) };
    }
    let mut status: i32 = 0;
    let _ = unsafe { nix::libc::waitpid(pid, &mut status, 0) };
    nix::libc::WIFEXITED(status) && nix::libc::WEXITSTATUS(status) == 0
}

/// Returns `true` when `CAP_SYS_ADMIN` `trusted.overlay.opaque` xattrs are writable on `dir`.
pub fn host_trusted_xattr_available(dir: &Path) -> bool {
    let probe = dir.join(format!("xattr-probe-{}", &Uuid::new_v4().simple().to_string()[..8]));
    if fs::create_dir_all(&probe).is_err() {
        return false;
    }
    let c_path = match std::ffi::CString::new(probe.to_string_lossy().as_bytes()) {
        Ok(p) => p,
        Err(_) => {
            let _ = fs::remove_dir_all(&probe);
            return false;
        }
    };
    let name = c"trusted.overlay.opaque";
    let val = b"y";
    let rc = unsafe {
        nix::libc::lsetxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            val.as_ptr().cast(),
            val.len(),
            0,
        )
    };
    let _ = fs::remove_dir_all(&probe);
    rc == 0
}

pub fn http_client(token: &str) -> reqwest::Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        reqwest::header::HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    reqwest::Client::builder()
        .no_proxy()
        .default_headers(headers)
        .build()
        .unwrap()
}

pub fn sample_sandbox_info(
    id: SandboxId,
    backend: BackendKind,
    state: SandboxState,
    edge_id: &str,
) -> SandboxInfo {
    SandboxInfo {
        sandbox_id: id,
        edge_id: edge_id.into(),
        backend,
        state,
        project_id: "root".into(),
        task_id: None,
        qos_class: QoSClass::BE,
        gpu_mode: Default::default(),
        allocated_gpus: vec![],
        memory_limit_mb: 1024,
        cpu_cores_limit: 2,
        ttl_running_stop: 300,
        ttl_max_lifetime: 14_400,
        init_user: "root".into(),
        base_layer: Some("base:default".into()),
        workspace_layers: vec![],
        toolkit_layers: vec![],
        network_rules: BTreeMap::new(),
        custom_network_allowlist: vec![],
        knowledge_cutoff: None,
        blocked_repos: vec![],
        created_at_ms: 1_700_000_000_000,
        last_active_at_ms: 1_700_000_000_000,
        idle_auto_pause_ms: None,
        pause_count: 0,
        auto_pause_count: 0,
        resume_count: 0,
        auto_resume_count: 0,
        reclaimed_bytes: 0,
        total_paused_ms: 0,
        restore_mode: None,
    }
}

pub fn create_skeleton_dirs_without_host_glibc(root: &Path) {
    for rel in [
        "bin",
        "sbin",
        "usr/bin",
        "usr/sbin",
        "usr/lib",
        "usr/lib64",
        "usr/lib/x86_64-linux-gnu",
        "lib",
        "lib/x86_64-linux-gnu",
        "lib64",
        "etc",
        "root",
        "tmp",
        "var/tmp",
        "workspace",
        "proc",
        "sys",
        "dev",
    ] {
        fs::create_dir_all(root.join(rel)).unwrap();
    }
    fs::set_permissions(root.join("tmp"), fs::Permissions::from_mode(0o1777)).unwrap();
    fs::set_permissions(root.join("var/tmp"), fs::Permissions::from_mode(0o1777)).unwrap();
}

pub fn populate_minimal_foreign_busybox_rootfs(root: &Path) {
    create_skeleton_dirs_without_host_glibc(root);
    let busybox = locate_static_shell_binary().expect("host static /bin/busybox must exist");
    assert!(
        is_static_elf_binary(&busybox),
        "busybox must be statically linked"
    );
    let dst_bb = root.join("bin/busybox");
    fs::copy(&busybox, &dst_bb).unwrap();
    fs::set_permissions(&dst_bb, fs::Permissions::from_mode(0o755)).unwrap();

    for applet in [
        "sh", "ash", "cat", "ls", "mkdir", "rm", "echo", "printf", "pwd", "id", "whoami", "uname",
        "test", "[", "true", "false", "touch", "chmod", "cp", "mv", "ln", "head", "tail", "wc",
        "grep",
    ] {
        let link = root.join("bin").join(applet);
        if !link.exists() {
            symlink("/bin/busybox", &link).unwrap();
        }
    }
    fs::write(
        root.join("etc/passwd"),
        b"root:x:0:0:root:/root:/bin/sh\nappuser:x:1000:1000:appuser:/workspace:/bin/sh\n",
    )
    .unwrap();
    fs::write(root.join("etc/group"), b"root:x:0:\nappuser:x:1000:\n").unwrap();
    fs::write(root.join("etc/os-release"), b"ID=foreign-minimal\n").unwrap();

    assert!(!root.join("lib/x86_64-linux-gnu/libc.so.6").exists());
    assert!(!root.join("usr/lib/x86_64-linux-gnu/libc.so.6").exists());
    assert!(!root.join("lib64/ld-linux-x86-64.so.2").exists());
}

pub fn create_tar_archive(src_dir: &Path, dst_archive: &Path, compression: &str) {
    if let Some(parent) = dst_archive.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let mut cmd = Command::new("tar");
    match compression {
        "gzip" => {
            cmd.arg("-czf");
        }
        "zstd" => {
            cmd.arg("--zstd").arg("-cf");
        }
        "none" => {
            cmd.arg("-cf");
        }
        other => panic!("unsupported compression {other}"),
    }
    let out = cmd
        .arg(dst_archive)
        .arg("-C")
        .arg(src_dir)
        .arg(".")
        .output()
        .expect("invoke system tar");
    assert!(
        out.status.success(),
        "tar failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

pub fn write_oci_blob(layout_dir: &Path, bytes: &[u8]) -> (String, u64) {
    let tmp = layout_dir.join(format!(".tmp-blob-{}", Uuid::new_v4().simple()));
    fs::write(&tmp, bytes).unwrap();
    let hex = sha256_file(&tmp).unwrap();
    let blob_dir = layout_dir.join("blobs/sha256");
    fs::create_dir_all(&blob_dir).unwrap();
    let dst = blob_dir.join(&hex);
    fs::rename(&tmp, &dst).unwrap();
    (format!("sha256:{hex}"), bytes.len() as u64)
}

pub fn move_file_to_oci_blob(layout_dir: &Path, src_file: &Path) -> (String, u64) {
    let hex = sha256_file(src_file).unwrap();
    let sz = fs::metadata(src_file).unwrap().len();
    let blob_dir = layout_dir.join("blobs/sha256");
    fs::create_dir_all(&blob_dir).unwrap();
    let dst = blob_dir.join(&hex);
    fs::copy(src_file, &dst).unwrap();
    (format!("sha256:{hex}"), sz)
}

pub fn assert_no_leaked_mounts(substr: &str) {
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    assert!(
        !mounts.contains(substr),
        "leaked mount found in /proc/mounts matching '{substr}':\n{mounts}"
    );
}
