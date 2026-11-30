//! Pre-allocated `CString` container bootstrap plan for zero-allocation post-`clone` setup.

mod child_exec;

pub(crate) use child_exec::child_bootstrap_and_exec;

use super::sanitize::{prepare_rootfs_resolv_conf_target, sanitize_container_tenant_env};
use crate::common::proc_fs::{cstr_lit, cstr_path};
use crate::fncall::GpuAllocationLease;
use crate::seccomp::{
    build_container_seccomp_bpf, AppArmorProfileLease, LandlockPathRule, EXTRA_MASKED_ETC_PATHS,
    EXTRA_MASKED_PROC_PATHS, EXTRA_MASKED_SYS_PATHS, LANDLOCK_DEV_DIR_RIGHTS,
    LANDLOCK_PROC_DIR_RIGHTS, LANDLOCK_RO_DATA_DIR_RIGHTS, LANDLOCK_RO_EXEC_DIR_RIGHTS,
    LANDLOCK_RW_WORKSPACE_RIGHTS,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::path::{Path, PathBuf};
use stratabox_proto::constants::{MASKED_PROC_PATHS, MASKED_SYS_PATHS};
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::QoSClass;
use stratabox_proto::traits::{MountedRootfs, SandboxSpawnSpec};

pub(super) const STAGE_WAIT_SYNC: u8 = 1;
pub(super) const STAGE_UNSHARE_CGROUP: u8 = 2;
pub(super) const STAGE_SETSID: u8 = 3;
pub(super) const STAGE_MOUNT_PRIVATE: u8 = 4;
pub(super) const STAGE_MOUNT_ROOT_BIND: u8 = 5;
pub(super) const STAGE_SETUP_DEV: u8 = 6;
pub(super) const STAGE_BIND_AGENT: u8 = 7;
pub(super) const STAGE_PIVOT_ROOT: u8 = 8;
pub(super) const STAGE_MOUNT_PROC_SYS: u8 = 9;
pub(super) const STAGE_LOOPBACK: u8 = 10;
pub(super) const STAGE_QOS: u8 = 11;
pub(super) const STAGE_CAPS: u8 = 12;
pub(super) const STAGE_LANDLOCK: u8 = 13;
pub(super) const STAGE_SECCOMP: u8 = 14;
pub(super) const STAGE_FORK_AETHER: u8 = 15;
pub(super) const STAGE_APPARMOR: u8 = 16;
pub(super) const STAGE_EXEC_AETHER: u8 = 17;

pub(crate) fn stage_name(stage: u8) -> &'static str {
    match stage {
        STAGE_WAIT_SYNC => "wait_sync",
        STAGE_UNSHARE_CGROUP => "unshare_cgroup",
        STAGE_SETSID => "setsid_hostname",
        STAGE_MOUNT_PRIVATE => "mount_private",
        STAGE_MOUNT_ROOT_BIND => "mount_root_bind",
        STAGE_SETUP_DEV => "setup_dev",
        STAGE_BIND_AGENT => "bind_protected_agent",
        STAGE_PIVOT_ROOT => "pivot_root",
        STAGE_MOUNT_PROC_SYS => "mount_proc_sys_masks",
        STAGE_LOOPBACK => "loopback_up",
        STAGE_QOS => "apply_qos",
        STAGE_CAPS => "drop_capabilities",
        STAGE_LANDLOCK => "install_landlock",
        STAGE_SECCOMP => "install_seccomp",
        STAGE_FORK_AETHER => "fork_aether",
        STAGE_APPARMOR => "prepare_apparmor_exec",
        STAGE_EXEC_AETHER => "exec_aether",
        _ => "unknown",
    }
}

/// Pre-allocated `CString` paths and fixed arrays constructed in the parent before `SYS_clone`
/// so the cloned child performs zero heap allocations prior to `execve`.
///
/// Kept `Send` (raw `*const c_char` slices are materialized right before `SYS_clone`) so
/// [`Self::build`] can execute inside `tokio::task::spawn_blocking`.
pub(crate) struct PreallocatedBootstrapPlan {
    pub(super) hostname: CString,
    pub(super) merged_dir: CString,
    pub(super) fallback_binds: Vec<(CString, CString)>,
    pub(super) resolv_conf_bind: Option<(CString, CString)>,
    pub(super) dev_dir: CString,
    pub(super) dev_tmpfs_opts: CString,
    pub(super) dev_pts_dir: CString,
    pub(super) dev_pts_opts: CString,
    pub(super) dev_shm_dir: CString,
    pub(super) dev_shm_opts: CString,
    pub(super) dev_char_binds: Vec<(CString, CString)>,
    pub(super) dev_symlinks: Vec<(CString, CString)>,
    pub(super) stratabox_dir: CString,
    pub(super) stratabox_tmpfs_opts: CString,
    pub(super) stratabox_empty_file: CString,
    pub(super) stratabox_bin_dir: CString,
    pub(super) stratabox_ro_binaries: Vec<(CString, CString)>,
    pub(super) proc_mount_dir: CString,
    pub(super) sys_mount_dir: CString,
    pub(super) tmp_mount_dir: CString,
    pub(super) root_mount_dir: CString,
    pub(super) workspace_mount_dir: CString,
    pub(super) masked_paths: Vec<CString>,
    pub(super) landlock_rules: Vec<LandlockPathRule>,
    pub(super) apparmor_exec_cmd: Option<Vec<u8>>,
    pub(super) exec_path: CString,
    pub(super) argv_storage: Vec<CString>,
    pub(super) envp_storage: Vec<CString>,
    pub(super) seccomp_bpf: Vec<libc::sock_filter>,
    pub(super) qos_class: QoSClass,
    pub(super) pids_rlimit: u64,
}

impl PreallocatedBootstrapPlan {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build(
        spec: &SandboxSpawnSpec,
        rootfs: &MountedRootfs,
        agent_bin: &Path,
        resolv_conf_host: &Path,
        shm_size_mb: u64,
        pids_max: u32,
        apparmor_lease: &AppArmorProfileLease,
        gpu_lease: Option<&GpuAllocationLease>,
    ) -> ApiResult<Self> {
        let merged = &rootfs.merged_dir;
        if !merged.exists() {
            return Err(ApiError::invalid_argument(format!(
                "merged_dir {} does not exist",
                merged.display()
            )));
        }
        if !agent_bin.is_file() {
            return Err(ApiError::internal(format!(
                "stratabox-agent binary {} not found or not a regular file",
                agent_bin.display()
            )));
        }

        let mut fallback_binds = Vec::new();
        let mut host_etc_fallback = false;
        for sub in [
            "bin",
            "sbin",
            "usr",
            "lib",
            "lib64",
            "etc",
            "usr/bin",
            "usr/sbin",
            "usr/lib",
            "usr/lib64",
            "usr/lib/x86_64-linux-gnu",
            "lib/x86_64-linux-gnu",
        ] {
            let merged_sub = merged.join(sub);
            let host_p = Path::new("/").join(sub);
            if let Some((top, _)) = sub.split_once('/') {
                if fs::symlink_metadata(merged.join(top)).is_err() {
                    continue;
                }
            }
            if fs::symlink_metadata(&merged_sub).is_err() && host_p.exists() {
                if sub == "etc" {
                    host_etc_fallback = true;
                }
                fallback_binds.push((cstr_path(&host_p)?, cstr_path(&merged_sub)?));
            }
        }

        // Verify `merged/etc` via `lstat` before preparing `merged/etc/resolv.conf` so a
        // symlinked `/etc` in an untrusted image cannot redirect writes outside `merged_dir`.
        let resolv_conf_bind = if host_etc_fallback {
            let resolv_dst = merged.join("etc/resolv.conf");
            Some((cstr_path(resolv_conf_host)?, cstr_path(&resolv_dst)?))
        } else if let Some(safe_dst) = prepare_rootfs_resolv_conf_target(merged) {
            Some((cstr_path(resolv_conf_host)?, cstr_path(&safe_dst)?))
        } else {
            None
        };

        let dev_dir_p = merged.join("dev");
        let mut dev_char_binds = Vec::new();
        for node in ["null", "zero", "full", "random", "urandom", "tty"] {
            let src = PathBuf::from(format!("/dev/{node}"));
            let dst = dev_dir_p.join(node);
            dev_char_binds.push((cstr_path(&src)?, cstr_path(&dst)?));
        }
        if let Some(lease) = gpu_lease {
            for (rel_dev, host_src) in &lease.dev_binds {
                if host_src.exists() {
                    let dst = dev_dir_p.join(rel_dev);
                    dev_char_binds.push((cstr_path(host_src)?, cstr_path(&dst)?));
                }
            }
        }

        let dev_symlinks = vec![
            (cstr_lit("pts/ptmx"), cstr_path(&dev_dir_p.join("ptmx"))?),
            (cstr_lit("/proc/self/fd"), cstr_path(&dev_dir_p.join("fd"))?),
            (
                cstr_lit("/proc/self/fd/0"),
                cstr_path(&dev_dir_p.join("stdin"))?,
            ),
            (
                cstr_lit("/proc/self/fd/1"),
                cstr_path(&dev_dir_p.join("stdout"))?,
            ),
            (
                cstr_lit("/proc/self/fd/2"),
                cstr_path(&dev_dir_p.join("stderr"))?,
            ),
        ];

        let stratabox_p = merged.join(".stratabox");
        let stratabox_bin_p = stratabox_p.join("bin");
        let mut stratabox_ro_binaries = vec![(
            cstr_path(agent_bin)?,
            cstr_path(&stratabox_bin_p.join("stratabox-agent"))?,
        )];
        let host_bash =
            fs::canonicalize("/bin/bash").unwrap_or_else(|_| PathBuf::from("/bin/bash"));
        if host_bash.is_file() {
            stratabox_ro_binaries.push((
                cstr_path(&host_bash)?,
                cstr_path(&stratabox_bin_p.join("bash"))?,
            ));
        }
        let host_sh = fs::canonicalize("/bin/sh").unwrap_or_else(|_| PathBuf::from("/bin/busybox"));
        if host_sh.is_file() {
            stratabox_ro_binaries.push((
                cstr_path(&host_sh)?,
                cstr_path(&stratabox_bin_p.join("sh"))?,
            ));
        }

        let mut has_nvidia_smi_shim = false;
        let mut has_nvidia_driver_libs = false;
        if let Some(lease) = gpu_lease {
            let stratabox_lib_p = stratabox_p.join("lib");
            let writable_rootfs_multiarch =
                prepare_writable_rootfs_driver_lib_dir(merged, &fallback_binds);

            for (soname, host_so) in &lease.driver_lib_binds {
                if !host_so.is_file() {
                    continue;
                }
                has_nvidia_driver_libs = true;
                stratabox_ro_binaries.push((
                    cstr_path(host_so)?,
                    cstr_path(&stratabox_lib_p.join(soname))?,
                ));
                if let Some(ref usr_lib_dir) = writable_rootfs_multiarch {
                    if let Some(safe_so_dst) = prepare_regular_mount_stub(usr_lib_dir, soname) {
                        stratabox_ro_binaries.push((cstr_path(host_so)?, cstr_path(&safe_so_dst)?));
                    }
                }
            }

            if let Some(ref smi_src) = lease.nvidia_smi_path {
                if smi_src.is_file() {
                    has_nvidia_smi_shim = true;
                    let smi_dst = stratabox_p.join("nvidia-bin").join("nvidia-smi");
                    stratabox_ro_binaries.push((cstr_path(smi_src)?, cstr_path(&smi_dst)?));
                }
            }
        }

        let mut unique_masks = BTreeSet::new();
        for &p in MASKED_PROC_PATHS
            .iter()
            .chain(EXTRA_MASKED_PROC_PATHS.iter())
            .chain(MASKED_SYS_PATHS.iter())
            .chain(EXTRA_MASKED_SYS_PATHS.iter())
        {
            unique_masks.insert(p);
        }
        if host_etc_fallback {
            for &p in EXTRA_MASKED_ETC_PATHS {
                unique_masks.insert(p);
            }
        }
        let masked_paths: Vec<CString> = unique_masks.into_iter().map(cstr_lit).collect();

        let landlock_rules = vec![
            LandlockPathRule::new("/", LANDLOCK_RW_WORKSPACE_RIGHTS),
            LandlockPathRule::new("/.stratabox", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/sys", LANDLOCK_RO_DATA_DIR_RIGHTS),
            LandlockPathRule::new("/proc", LANDLOCK_PROC_DIR_RIGHTS),
            LandlockPathRule::new("/dev", LANDLOCK_DEV_DIR_RIGHTS),
        ];

        let host_trunc: String = spec.sandbox_id.as_str().chars().take(63).collect();
        let hostname = CString::new(host_trunc).unwrap_or_else(|_| cstr_lit("stratabox-sandbox"));

        let init_user_cstr =
            CString::new(spec.request.init_user.as_str()).unwrap_or_else(|_| cstr_lit("root"));
        let exec_path = cstr_lit("/.stratabox/bin/stratabox-agent");
        let argv_storage = vec![
            cstr_lit("stratabox-agent"),
            cstr_lit("aether"),
            cstr_lit("--listen-fd"),
            cstr_lit("3"),
            cstr_lit("--reaper"),
            cstr_lit("--init-user"),
            init_user_cstr,
        ];

        let mut env_map = BTreeMap::new();
        env_map.insert(
            "PATH".to_string(),
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
        );
        env_map.insert("HOME".to_string(), "/root".to_string());
        env_map.insert("TERM".to_string(), "xterm-256color".to_string());
        for (k, v) in sanitize_container_tenant_env(&spec.request.env) {
            env_map.insert(k, v);
        }
        env_map.insert(
            "STRATABOX_INIT_USER".to_string(),
            spec.request.init_user.clone(),
        );
        if let Some(lease) = gpu_lease {
            env_map.insert(
                "CUDA_VISIBLE_DEVICES".to_string(),
                lease.cuda_visible_devices.clone(),
            );
            env_map.insert(
                "NVIDIA_VISIBLE_DEVICES".to_string(),
                lease.cuda_visible_devices.clone(),
            );
            env_map
                .entry("NVIDIA_DRIVER_CAPABILITIES".to_string())
                .or_insert_with(|| "compute,utility".to_string());
            if has_nvidia_driver_libs {
                let next_ld = match env_map.get("LD_LIBRARY_PATH") {
                    Some(existing) if !existing.is_empty() => {
                        format!("/.stratabox/lib:{existing}")
                    }
                    _ => "/.stratabox/lib".to_string(),
                };
                env_map.insert("LD_LIBRARY_PATH".to_string(), next_ld);
            }
            if has_nvidia_smi_shim {
                let base_path = env_map.get("PATH").cloned().unwrap_or_else(|| {
                    "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string()
                });
                env_map.insert(
                    "PATH".to_string(),
                    format!("/.stratabox/nvidia-bin:{base_path}"),
                );
            }
        }

        let stratabox_tmpfs_opts = if gpu_lease.is_some() {
            cstr_lit("mode=0755,size=4096k")
        } else {
            cstr_lit("mode=0755,size=1024k")
        };

        let mut envp_storage = Vec::with_capacity(env_map.len());
        for (k, v) in env_map {
            if let Ok(cs) = CString::new(format!("{k}={v}")) {
                envp_storage.push(cs);
            }
        }

        Ok(Self {
            hostname,
            merged_dir: cstr_path(merged)?,
            fallback_binds,
            resolv_conf_bind,
            dev_dir: cstr_path(&dev_dir_p)?,
            dev_tmpfs_opts: cstr_lit("mode=0755,size=65536k"),
            dev_pts_dir: cstr_path(&dev_dir_p.join("pts"))?,
            dev_pts_opts: cstr_lit("newinstance,ptmxmode=0666,mode=0620"),
            dev_shm_dir: cstr_path(&dev_dir_p.join("shm"))?,
            dev_shm_opts: CString::new(format!("mode=1777,size={}m", shm_size_mb.max(4))).unwrap(),
            dev_char_binds,
            dev_symlinks,
            stratabox_dir: cstr_path(&stratabox_p)?,
            stratabox_tmpfs_opts,
            stratabox_empty_file: cstr_path(&stratabox_p.join("empty"))?,
            stratabox_bin_dir: cstr_path(&stratabox_bin_p)?,
            stratabox_ro_binaries,
            proc_mount_dir: cstr_path(&merged.join("proc"))?,
            sys_mount_dir: cstr_path(&merged.join("sys"))?,
            tmp_mount_dir: cstr_path(&merged.join("tmp"))?,
            root_mount_dir: cstr_path(&merged.join("root"))?,
            workspace_mount_dir: cstr_path(&merged.join("workspace"))?,
            masked_paths,
            landlock_rules,
            apparmor_exec_cmd: apparmor_lease.exec_transition_bytes(),
            exec_path,
            argv_storage,
            envp_storage,
            seccomp_bpf: build_container_seccomp_bpf(),
            qos_class: spec.request.qos_class,
            pids_rlimit: (pids_max.max(16) as u64) * 2,
        })
    }

    /// Build NUL-terminated `argv` and `envp` pointer vectors borrowed from `self` right before `SYS_clone`.
    pub(crate) fn build_exec_ptr_vecs(
        &self,
    ) -> (Vec<*const libc::c_char>, Vec<*const libc::c_char>) {
        let mut argv_ptrs: Vec<*const libc::c_char> =
            self.argv_storage.iter().map(|s| s.as_ptr()).collect();
        argv_ptrs.push(std::ptr::null());

        let mut envp_ptrs: Vec<*const libc::c_char> =
            self.envp_storage.iter().map(|s| s.as_ptr()).collect();
        envp_ptrs.push(std::ptr::null());

        (argv_ptrs, envp_ptrs)
    }
}

fn host_multiarch_subdir() -> &'static str {
    #[cfg(target_arch = "aarch64")]
    {
        "aarch64-linux-gnu"
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        "x86_64-linux-gnu"
    }
}

/// If `<merged>/usr/lib/<multiarch>` resides inside the container's own writable rootfs
/// (rather than a read-only host fallback bind), prepare it symlink-safely so host NVIDIA `.so`
/// libraries are also bind-mounted at standard `/usr/lib/<multiarch>/libcuda.so*` paths.
fn prepare_writable_rootfs_driver_lib_dir(
    merged: &Path,
    fallback_binds: &[(CString, CString)],
) -> Option<PathBuf> {
    let multiarch = host_multiarch_subdir();
    let usr_rel = format!("usr/lib/{multiarch}");
    for (_, dst) in fallback_binds {
        let s = dst.to_string_lossy();
        if s.ends_with("/usr") || s.ends_with("/usr/lib") || s.ends_with(&usr_rel) {
            return None;
        }
    }

    let mut cur = merged.to_path_buf();
    for seg in ["usr", "lib", multiarch] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return None;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if fs::create_dir(&cur).is_err() {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    Some(cur)
}

fn prepare_regular_mount_stub(dir: &Path, file_name: &str) -> Option<PathBuf> {
    if file_name.is_empty() || file_name.contains('/') || file_name.contains('\0') {
        return None;
    }
    let dst = dir.join(file_name);
    if dst.as_os_str().len() >= 235 {
        return None;
    }
    match fs::symlink_metadata(&dst) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                return None;
            }
            if meta.file_type().is_symlink() {
                let _ = fs::remove_file(&dst);
            } else if meta.file_type().is_file() {
                return Some(dst);
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return None,
    }
    use std::os::unix::fs::OpenOptionsExt;
    let _ = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&dst);
    fs::symlink_metadata(&dst)
        .ok()
        .filter(|m| m.file_type().is_file() && !m.file_type().is_symlink())
        .map(|_| dst)
}
