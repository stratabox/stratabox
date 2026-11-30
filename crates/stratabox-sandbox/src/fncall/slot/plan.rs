//! Pre-allocated `CString` mount, Landlock, Seccomp, and AppArmor bootstrap plan for a slot.

use crate::common::proc_fs::{cstr_lit, cstr_path};
use crate::fncall::compile_cache::{
    build_sccache_env_vars, discover_rust_toolchain_sysroot, IN_SLOT_CCACHE_BIN_DIR,
    IN_SLOT_COMPILE_CACHE_DIR, IN_SLOT_RUST_TOOLCHAIN_DIR,
};
use crate::fncall::warm_python::{locate_python3_binary, WARM_PYTHON_BOOTSTRAP};
use crate::seccomp::{
    build_container_seccomp_bpf, AppArmorProfileLease, LandlockPathRule, EXTRA_MASKED_PROC_PATHS,
    EXTRA_MASKED_SYS_PATHS, LANDLOCK_DEV_DIR_RIGHTS, LANDLOCK_PROC_DIR_RIGHTS,
    LANDLOCK_RO_DATA_DIR_RIGHTS, LANDLOCK_RO_EXEC_DIR_RIGHTS, LANDLOCK_RW_WORKSPACE_RIGHTS,
};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use stratabox_proto::constants::{MASKED_PROC_PATHS, MASKED_SYS_PATHS};
use stratabox_proto::error::{ApiError, ApiResult};

/// Heap-free child bootstrap inputs built on the host before `SYS_clone`.
pub(super) struct SlotBootstrapPlan {
    pub(super) hostname: CString,
    pub(super) rootfs_dir: CString,
    pub(super) ro_system_binds: Vec<(CString, CString)>,
    pub(super) etc_dir: CString,
    pub(super) etc_file_binds: Vec<(CString, CString)>,
    pub(super) etc_dir_binds: Vec<(CString, CString)>,
    pub(super) workspace_src: CString,
    pub(super) workspace_dst: CString,
    pub(super) runtime_workspace_dir: CString,
    pub(super) tmp_src: CString,
    pub(super) tmp_dst: CString,
    pub(super) ccache_src: CString,
    pub(super) ccache_dst: CString,
    pub(super) root_dir: CString,
    pub(super) proc_dir: CString,
    pub(super) sys_dir: CString,
    pub(super) dev_dir: CString,
    pub(super) dev_pts_dir: CString,
    pub(super) dev_shm_dir: CString,
    pub(super) dev_char_binds: Vec<(CString, CString)>,
    pub(super) dev_symlinks: Vec<(CString, CString)>,
    pub(super) stratabox_dir: CString,
    pub(super) stratabox_empty_file: CString,
    pub(super) masked_paths: Vec<CString>,
    pub(super) landlock_rules: Vec<LandlockPathRule>,
    pub(super) seccomp_bpf: Vec<libc::sock_filter>,
    pub(super) apparmor_exec_cmd: Option<Vec<u8>>,
    pub(super) python3_path: CString,
    pub(super) py_argv_storage: [CString; 5],
    pub(super) base_env_storage: Vec<CString>,
}

impl SlotBootstrapPlan {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn build(
        slot_idx: usize,
        slot_dir: &Path,
        etc_template_dir: &Path,
        gpu_dev_nodes: &[PathBuf],
        apparmor_lease: &AppArmorProfileLease,
        ccache_dir: &Path,
        ccache_wrappers_dir: &Path,
        sccache_binary: Option<&Path>,
    ) -> ApiResult<Self> {
        let rootfs = slot_dir.join("rootfs");
        let workspace_src = slot_dir.join("workspace");
        let tmp_src = slot_dir.join("tmp");
        fs::create_dir_all(&rootfs).map_err(|e| ApiError::internal(e.to_string()))?;
        fs::create_dir_all(&workspace_src).map_err(|e| ApiError::internal(e.to_string()))?;
        fs::create_dir_all(&tmp_src).map_err(|e| ApiError::internal(e.to_string()))?;
        fs::create_dir_all(rootfs.join("opt")).map_err(|e| ApiError::internal(e.to_string()))?;
        let ccache_dst_path = rootfs.join(IN_SLOT_COMPILE_CACHE_DIR.trim_start_matches('/'));
        fs::create_dir_all(&ccache_dst_path).map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = fs::set_permissions(&workspace_src, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&tmp_src, fs::Permissions::from_mode(0o1777));

        let mut ro_system_binds = Vec::new();
        for top in ["bin", "sbin", "usr", "lib", "lib64"] {
            let host_p = Path::new("/").join(top);
            if host_p.exists() {
                ro_system_binds.push((cstr_path(&host_p)?, cstr_path(&rootfs.join(top))?));
            }
        }
        if ccache_wrappers_dir.exists() {
            let dst = rootfs.join(IN_SLOT_CCACHE_BIN_DIR.trim_start_matches('/'));
            ro_system_binds.push((cstr_path(ccache_wrappers_dir)?, cstr_path(&dst)?));
        }
        let rust_sysroot = discover_rust_toolchain_sysroot();
        if let Some(ref sysroot) = rust_sysroot {
            if sysroot.exists() {
                let dst = rootfs.join(IN_SLOT_RUST_TOOLCHAIN_DIR.trim_start_matches('/'));
                ro_system_binds.push((cstr_path(sysroot)?, cstr_path(&dst)?));
            }
        }

        let etc_dst = rootfs.join("etc");
        let mut etc_file_binds = Vec::new();
        for tpl_file in ["passwd", "group", "hosts", "nsswitch.conf"] {
            let src = etc_template_dir.join(tpl_file);
            let dst = etc_dst.join(tpl_file);
            etc_file_binds.push((cstr_path(&src)?, cstr_path(&dst)?));
        }
        for host_etc_f in ["/etc/ld.so.cache", "/etc/ld.so.conf"] {
            let hp = Path::new(host_etc_f);
            if hp.is_file() {
                if let Some(name) = hp.file_name() {
                    etc_file_binds.push((cstr_path(hp)?, cstr_path(&etc_dst.join(name))?));
                }
            }
        }

        let mut etc_dir_binds = Vec::new();
        for host_etc_d in ["/etc/ld.so.conf.d", "/etc/alternatives"] {
            let hp = Path::new(host_etc_d);
            if hp.is_dir() {
                if let Some(name) = hp.file_name() {
                    etc_dir_binds.push((cstr_path(hp)?, cstr_path(&etc_dst.join(name))?));
                }
            }
        }

        let dev_p = rootfs.join("dev");
        let mut dev_char_binds = Vec::new();
        for node in ["null", "zero", "full", "random", "urandom", "tty"] {
            let src = PathBuf::from(format!("/dev/{node}"));
            let dst = dev_p.join(node);
            dev_char_binds.push((cstr_path(&src)?, cstr_path(&dst)?));
        }
        for gpu_dev in gpu_dev_nodes {
            if let Ok(rel) = gpu_dev.strip_prefix("/dev") {
                if gpu_dev.exists() {
                    dev_char_binds.push((cstr_path(gpu_dev)?, cstr_path(&dev_p.join(rel))?));
                }
            }
        }

        let dev_symlinks = vec![
            (cstr_lit("pts/ptmx"), cstr_path(&dev_p.join("ptmx"))?),
            (cstr_lit("/proc/self/fd"), cstr_path(&dev_p.join("fd"))?),
            (
                cstr_lit("/proc/self/fd/0"),
                cstr_path(&dev_p.join("stdin"))?,
            ),
            (
                cstr_lit("/proc/self/fd/1"),
                cstr_path(&dev_p.join("stdout"))?,
            ),
            (
                cstr_lit("/proc/self/fd/2"),
                cstr_path(&dev_p.join("stderr"))?,
            ),
        ];

        let mut masks = BTreeSet::new();
        for &p in MASKED_PROC_PATHS
            .iter()
            .chain(EXTRA_MASKED_PROC_PATHS.iter())
            .chain(MASKED_SYS_PATHS.iter())
            .chain(EXTRA_MASKED_SYS_PATHS.iter())
        {
            masks.insert(p);
        }
        let masked_paths = masks.into_iter().map(cstr_lit).collect();

        let landlock_rules = vec![
            LandlockPathRule::new("/", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/bin", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/sbin", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/usr", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/lib", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/lib64", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/opt", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/etc", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/.stratabox", LANDLOCK_RO_EXEC_DIR_RIGHTS),
            LandlockPathRule::new("/sys", LANDLOCK_RO_DATA_DIR_RIGHTS),
            LandlockPathRule::new("/proc", LANDLOCK_PROC_DIR_RIGHTS),
            LandlockPathRule::new("/dev", LANDLOCK_DEV_DIR_RIGHTS),
            LandlockPathRule::new("/workspace", LANDLOCK_RW_WORKSPACE_RIGHTS),
            LandlockPathRule::new("/tmp", LANDLOCK_RW_WORKSPACE_RIGHTS),
            LandlockPathRule::new("/root", LANDLOCK_RW_WORKSPACE_RIGHTS),
            LandlockPathRule::new(IN_SLOT_COMPILE_CACHE_DIR, LANDLOCK_RW_WORKSPACE_RIGHTS),
        ];

        let py_bin = locate_python3_binary();
        let py_argv_storage = [
            cstr_lit("python3"),
            cstr_lit("-I"),
            cstr_lit("-u"),
            cstr_lit("-c"),
            cstr_lit(WARM_PYTHON_BOOTSTRAP),
        ];

        let mut path_parts = vec![IN_SLOT_CCACHE_BIN_DIR.to_string()];
        if rust_sysroot.is_some() {
            path_parts.push(format!("{IN_SLOT_RUST_TOOLCHAIN_DIR}/bin"));
        }
        path_parts.push("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());
        let mut base_env_storage = vec![
            cstr_lit(&format!("PATH={}", path_parts.join(":"))),
            cstr_lit("HOME=/root"),
            cstr_lit("TMPDIR=/tmp"),
            cstr_lit("GOCACHE=/tmp/go-cache"),
            cstr_lit(&format!("STRATABOX_CCACHE_DIR={IN_SLOT_COMPILE_CACHE_DIR}")),
            cstr_lit("PYTHONDONTWRITEBYTECODE=1"),
            cstr_lit("LANG=C.UTF-8"),
        ];
        if let Some(sccache) = sccache_binary {
            for (k, v) in build_sccache_env_vars(sccache, Path::new(IN_SLOT_COMPILE_CACHE_DIR)) {
                if let Ok(cs) = CString::new(format!("{k}={v}")) {
                    base_env_storage.push(cs);
                }
            }
        }

        let stratabox_p = rootfs.join(".stratabox");
        Ok(Self {
            hostname: cstr_lit(&format!("stratabox-fncall-slot-{slot_idx}")),
            rootfs_dir: cstr_path(&rootfs)?,
            ro_system_binds,
            etc_dir: cstr_path(&etc_dst)?,
            etc_file_binds,
            etc_dir_binds,
            workspace_src: cstr_path(&workspace_src)?,
            workspace_dst: cstr_path(&rootfs.join("workspace"))?,
            runtime_workspace_dir: cstr_lit("/workspace"),
            tmp_src: cstr_path(&tmp_src)?,
            tmp_dst: cstr_path(&rootfs.join("tmp"))?,
            ccache_src: cstr_path(ccache_dir)?,
            ccache_dst: cstr_path(&ccache_dst_path)?,
            root_dir: cstr_path(&rootfs.join("root"))?,
            proc_dir: cstr_path(&rootfs.join("proc"))?,
            sys_dir: cstr_path(&rootfs.join("sys"))?,
            dev_dir: cstr_path(&dev_p)?,
            dev_pts_dir: cstr_path(&dev_p.join("pts"))?,
            dev_shm_dir: cstr_path(&dev_p.join("shm"))?,
            dev_char_binds,
            dev_symlinks,
            stratabox_dir: cstr_path(&stratabox_p)?,
            stratabox_empty_file: cstr_path(&stratabox_p.join("empty"))?,
            masked_paths,
            landlock_rules,
            seccomp_bpf: build_container_seccomp_bpf(),
            apparmor_exec_cmd: apparmor_lease.exec_transition_bytes(),
            python3_path: cstr_path(&py_bin)?,
            py_argv_storage,
            base_env_storage,
        })
    }

    #[cfg(test)]
    pub(super) fn build_unprivileged_for_test(
        slot_idx: usize,
        slot_dir: &Path,
        ccache_dir: &Path,
        ccache_wrappers_dir: &Path,
        sccache_binary: Option<&Path>,
    ) -> ApiResult<Self> {
        let rootfs = slot_dir.join("rootfs");
        let workspace_src = slot_dir.join("workspace");
        let tmp_src = slot_dir.join("tmp");
        let ccache_dst_path = rootfs.join("ccache");
        fs::create_dir_all(&rootfs).map_err(|e| ApiError::internal(e.to_string()))?;
        fs::create_dir_all(&workspace_src).map_err(|e| ApiError::internal(e.to_string()))?;
        fs::create_dir_all(&tmp_src).map_err(|e| ApiError::internal(e.to_string()))?;
        let _ = fs::set_permissions(&workspace_src, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&tmp_src, fs::Permissions::from_mode(0o1777));

        let py_bin = locate_python3_binary();
        let py_argv_storage = [
            cstr_lit("python3"),
            cstr_lit("-I"),
            cstr_lit("-u"),
            cstr_lit("-c"),
            cstr_lit(WARM_PYTHON_BOOTSTRAP),
        ];
        let tmp_env = format!("TMPDIR={}", tmp_src.display());
        let gocache_env = format!("GOCACHE={}/go-cache", tmp_src.display());
        let mut path_parts = vec![ccache_wrappers_dir.display().to_string()];
        if let Some(sysroot) = discover_rust_toolchain_sysroot() {
            path_parts.push(sysroot.join("bin").display().to_string());
        }
        path_parts.push("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string());
        let mut base_env_storage = vec![
            cstr_lit(&format!("PATH={}", path_parts.join(":"))),
            cstr_lit(&format!("HOME={}", tmp_src.display())),
            cstr_lit(&tmp_env),
            cstr_lit(&gocache_env),
            cstr_lit(&format!("STRATABOX_CCACHE_DIR={}", ccache_dir.display())),
            cstr_lit("PYTHONDONTWRITEBYTECODE=1"),
            cstr_lit("LANG=C.UTF-8"),
        ];
        if let Some(sccache) = sccache_binary {
            for (k, v) in build_sccache_env_vars(sccache, ccache_dir) {
                if let Ok(cs) = CString::new(format!("{k}={v}")) {
                    base_env_storage.push(cs);
                }
            }
        }
        let stratabox_p = rootfs.join(".stratabox");
        let dev_p = rootfs.join("dev");
        Ok(Self {
            hostname: cstr_lit(&format!("stratabox-fncall-slot-{slot_idx}")),
            rootfs_dir: cstr_path(&rootfs)?,
            ro_system_binds: Vec::new(),
            etc_dir: cstr_path(&rootfs.join("etc"))?,
            etc_file_binds: Vec::new(),
            etc_dir_binds: Vec::new(),
            workspace_src: cstr_path(&workspace_src)?,
            workspace_dst: cstr_path(&rootfs.join("workspace"))?,
            runtime_workspace_dir: cstr_path(&workspace_src)?,
            tmp_src: cstr_path(&tmp_src)?,
            tmp_dst: cstr_path(&rootfs.join("tmp"))?,
            ccache_src: cstr_path(ccache_dir)?,
            ccache_dst: cstr_path(&ccache_dst_path)?,
            root_dir: cstr_path(&rootfs.join("root"))?,
            proc_dir: cstr_path(&rootfs.join("proc"))?,
            sys_dir: cstr_path(&rootfs.join("sys"))?,
            dev_dir: cstr_path(&dev_p)?,
            dev_pts_dir: cstr_path(&dev_p.join("pts"))?,
            dev_shm_dir: cstr_path(&dev_p.join("shm"))?,
            dev_char_binds: Vec::new(),
            dev_symlinks: Vec::new(),
            stratabox_dir: cstr_path(&stratabox_p)?,
            stratabox_empty_file: cstr_path(&stratabox_p.join("empty"))?,
            masked_paths: Vec::new(),
            landlock_rules: Vec::new(),
            seccomp_bpf: Vec::new(),
            apparmor_exec_cmd: None,
            python3_path: cstr_path(&py_bin)?,
            py_argv_storage,
            base_env_storage,
        })
    }
}
