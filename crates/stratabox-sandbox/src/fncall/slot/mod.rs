//! Isolated persistent `FnCall` container worker slot (`CLONE_NEW*`, `pivot_root`,
//! Landlock ABI v8, AppArmor, Seccomp-BPF, and cgroup v2 eBPF firewall).

mod bootstrap;
mod exec;
mod pid1;
mod plan;

use crate::cgroup::{CgroupLeaf, CgroupLimits, CgroupManager};
use crate::common::proc_fs::create_pipe_cloexec;
use crate::fncall::warm_python::WarmPythonProcess;
use crate::network::{CgroupEbpfFirewall, ServiceEndpointRegistry};
use crate::seccomp::AppArmorProfileLease;
use bootstrap::slot_child_bootstrap_and_serve;
#[cfg(test)]
use bootstrap::slot_child_unprivileged_bootstrap_and_serve;
use plan::SlotBootstrapPlan;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Duration;
use stratabox_proto::error::{ApiError, ApiResult};
use stratabox_proto::models::QoSClass;

const DEFAULT_FNCALL_SLOT_MEMORY_MB: u64 = 512;

pub(crate) struct CmdCapture {
    pub(crate) exit_code: i32,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) truncated: bool,
}

struct SlotLeafCleanupGuard {
    leaf: Option<CgroupLeaf>,
    pid: Option<i32>,
}

impl SlotLeafCleanupGuard {
    fn new(leaf: CgroupLeaf) -> Self {
        Self {
            leaf: Some(leaf),
            pid: None,
        }
    }

    fn set_pid(&mut self, pid: i32) {
        self.pid = Some(pid);
    }

    fn leaf(&self) -> &CgroupLeaf {
        self.leaf.as_ref().expect("SlotLeafCleanupGuard active")
    }

    fn commit(mut self) -> CgroupLeaf {
        self.leaf
            .take()
            .expect("SlotLeafCleanupGuard committed once")
    }
}

impl Drop for SlotLeafCleanupGuard {
    fn drop(&mut self) {
        if let Some(leaf) = self.leaf.take() {
            let _ = leaf.kill_and_remove(self.pid);
        }
    }
}

fn clone_slot_process_on_spawner_thread(
    plan: &SlotBootstrapPlan,
    leaf_guard: &mut SlotLeafCleanupGuard,
) -> ApiResult<(u32, OwnedFd, OwnedFd, OwnedFd)> {
    let mut sv = [0 as libc::c_int; 2];
    // SAFETY: `sv` is a valid 2-element stack buffer for `socketpair`.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } != 0
    {
        return Err(ApiError::internal(format!(
            "socketpair(SOCK_SEQPACKET) failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: `socketpair` succeeded and returned two newly created descriptors in `sv`.
    let host_ctrl = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let child_ctrl = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    let (sync_rd, sync_wr) = create_pipe_cloexec()?;
    let (err_rd, err_wr) = create_pipe_cloexec()?;

    let sync_rd_raw = sync_rd.as_raw_fd();
    let sync_wr_raw = sync_wr.as_raw_fd();
    let err_rd_raw = err_rd.as_raw_fd();
    let err_wr_raw = err_wr.as_raw_fd();
    let host_ctrl_raw = host_ctrl.as_raw_fd();
    let child_ctrl_raw = child_ctrl.as_raw_fd();

    let clone_flags = (libc::CLONE_NEWNS
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWNET
        | libc::SIGCHLD) as libc::c_ulong;

    // SAFETY: `FnCallPool` invokes `ContainerWorkerSlot::spawn` exclusively on its persistent
    // `"sbx-fncall-spawner-*"` OS thread. Because Linux `PR_SET_PDEATHSIG` tracks the creator
    // kernel TID, pinning slot `SYS_clone` calls to that thread keeps slots alive across caller
    // thread exits while delivering `SIGKILL` if the daemon process terminates. The child branch
    // calls only async-signal-safe functions and never unwinds into Rust.
    let pid_raw = unsafe {
        libc::syscall(
            libc::SYS_clone,
            clone_flags,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    };
    if pid_raw < 0 {
        return Err(ApiError::internal(format!(
            "FnCall slot SYS_clone failed: {}",
            io::Error::last_os_error()
        )));
    }
    if pid_raw == 0 {
        unsafe {
            let _ = libc::close(sync_wr_raw);
            let _ = libc::close(err_rd_raw);
            let _ = libc::close(host_ctrl_raw);
            slot_child_bootstrap_and_serve(plan, sync_rd_raw, err_wr_raw, child_ctrl_raw);
        }
    }

    drop(sync_rd);
    drop(err_wr);
    drop(child_ctrl);

    let host_pid = pid_raw as u32;
    leaf_guard.set_pid(host_pid as i32);
    Ok((host_pid, host_ctrl, sync_wr, err_rd))
}

pub(crate) struct ContainerWorkerSlot {
    pub(crate) slot_idx: usize,
    pub(crate) host_pid: u32,
    pub(crate) slot_pids_max: u32,
    ctrl_sock: OwnedFd,
    cgroup_leaf: Option<CgroupLeaf>,
    ebpf_fw: Option<CgroupEbpfFirewall>,
    pub(crate) workspace_dir: PathBuf,
    pub(crate) tmp_dir: PathBuf,
    in_container_workspace_dir: PathBuf,
    in_container_tmp_dir: PathBuf,
    pub(crate) warm_py: Option<WarmPythonProcess>,
    pub(crate) broken: bool,
    torn_down: bool,
}

impl ContainerWorkerSlot {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn spawn(
        slot_idx: usize,
        slot_dir: &Path,
        etc_template_dir: &Path,
        cgroup_mgr: &CgroupManager,
        leaf_name: &str,
        gpu_dev_nodes: &[PathBuf],
        apparmor_lease: &AppArmorProfileLease,
        slot_pids_max: u32,
        ccache_dir: &Path,
        ccache_wrappers_dir: &Path,
        sccache_binary: Option<&Path>,
    ) -> ApiResult<Self> {
        let _ = fs::remove_dir_all(slot_dir);
        let plan = SlotBootstrapPlan::build(
            slot_idx,
            slot_dir,
            etc_template_dir,
            gpu_dev_nodes,
            apparmor_lease,
            ccache_dir,
            ccache_wrappers_dir,
            sccache_binary,
        )?;

        let effective_slot_pids = slot_pids_max.max(4);
        let leaf = cgroup_mgr.create_leaf(
            leaf_name,
            &CgroupLimits {
                memory_limit_mb: DEFAULT_FNCALL_SLOT_MEMORY_MB,
                cpu_cores_limit: 2,
                cpu_millicores: None,
                pids_max: effective_slot_pids,
                qos_class: QoSClass::LS,
            },
        )?;
        let mut leaf_guard = SlotLeafCleanupGuard::new(leaf);

        let (host_pid, host_ctrl, sync_wr, err_rd) =
            clone_slot_process_on_spawner_thread(&plan, &mut leaf_guard)?;
        drop(plan);

        leaf_guard.leaf().attach_pid(host_pid)?;
        let empty_rules = BTreeMap::new();
        let empty_reg = ServiceEndpointRegistry::empty();
        let ebpf_fw = CgroupEbpfFirewall::attach(leaf_guard.leaf(), &empty_rules, &[], &empty_reg)?;

        let ready_byte = [1u8; 1];
        // SAFETY: `sync_wr` is an open pipe write descriptor owned by this frame.
        let _ = unsafe {
            libc::write(
                sync_wr.as_raw_fd(),
                ready_byte.as_ptr().cast::<libc::c_void>(),
                ready_byte.len(),
            )
        };
        drop(sync_wr);

        let mut err_buf = [0u8; 5];
        let mut read_n = 0usize;
        while read_n < err_buf.len() {
            // SAFETY: `err_rd` is an open pipe read descriptor and `err_buf[read_n..]` is valid.
            let r = unsafe {
                libc::read(
                    err_rd.as_raw_fd(),
                    err_buf[read_n..].as_mut_ptr().cast::<libc::c_void>(),
                    err_buf.len() - read_n,
                )
            };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if r <= 0 {
                break;
            }
            read_n += r as usize;
        }
        drop(err_rd);

        if read_n > 0 {
            let stg = err_buf[0];
            let eno = if read_n >= 5 {
                i32::from_le_bytes([err_buf[1], err_buf[2], err_buf[3], err_buf[4]])
            } else {
                libc::EIO
            };
            ebpf_fw.detach();
            return Err(ApiError::sandbox_failed(format!(
                "FnCall container slot {slot_idx} bootstrap failed at stage {stg} with errno {eno} ({})",
                io::Error::from_raw_os_error(eno)
            )));
        }

        let committed_leaf = leaf_guard.commit();
        Ok(Self {
            slot_idx,
            host_pid,
            slot_pids_max: effective_slot_pids,
            ctrl_sock: host_ctrl,
            cgroup_leaf: Some(committed_leaf),
            ebpf_fw: Some(ebpf_fw),
            workspace_dir: slot_dir.join("workspace"),
            tmp_dir: slot_dir.join("tmp"),
            in_container_workspace_dir: PathBuf::from("/workspace"),
            in_container_tmp_dir: PathBuf::from("/tmp"),
            warm_py: None,
            broken: false,
            torn_down: false,
        })
    }

    #[cfg(test)]
    pub(crate) fn spawn_unprivileged_for_test(
        slot_idx: usize,
        slot_dir: &Path,
        slot_pids_max: u32,
        ccache_dir: &Path,
        ccache_wrappers_dir: &Path,
        sccache_binary: Option<&Path>,
    ) -> ApiResult<Self> {
        let _ = fs::remove_dir_all(slot_dir);
        let plan = SlotBootstrapPlan::build_unprivileged_for_test(
            slot_idx,
            slot_dir,
            ccache_dir,
            ccache_wrappers_dir,
            sccache_binary,
        )?;
        let effective_slot_pids = slot_pids_max.max(4);

        let mut sv = [0 as libc::c_int; 2];
        if unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        } != 0
        {
            return Err(ApiError::internal(format!(
                "socketpair(SOCK_SEQPACKET) failed: {}",
                io::Error::last_os_error()
            )));
        }
        let host_ctrl = unsafe { OwnedFd::from_raw_fd(sv[0]) };
        let child_ctrl = unsafe { OwnedFd::from_raw_fd(sv[1]) };
        let (sync_rd, sync_wr) = create_pipe_cloexec()?;
        let (err_rd, err_wr) = create_pipe_cloexec()?;

        let sync_rd_raw = sync_rd.as_raw_fd();
        let sync_wr_raw = sync_wr.as_raw_fd();
        let err_rd_raw = err_rd.as_raw_fd();
        let err_wr_raw = err_wr.as_raw_fd();
        let host_ctrl_raw = host_ctrl.as_raw_fd();
        let child_ctrl_raw = child_ctrl.as_raw_fd();

        let pid_raw = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::SIGCHLD as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        };
        if pid_raw < 0 {
            return Err(ApiError::internal(format!(
                "unprivileged test slot SYS_clone failed: {}",
                io::Error::last_os_error()
            )));
        }
        if pid_raw == 0 {
            unsafe {
                let _ = libc::close(sync_wr_raw);
                let _ = libc::close(err_rd_raw);
                let _ = libc::close(host_ctrl_raw);
                slot_child_unprivileged_bootstrap_and_serve(
                    &plan,
                    sync_rd_raw,
                    err_wr_raw,
                    child_ctrl_raw,
                );
            }
        }
        drop(plan);
        drop(sync_rd);
        drop(err_wr);
        drop(child_ctrl);

        let host_pid = pid_raw as u32;
        let ready_byte = [1u8; 1];
        let _ = unsafe {
            libc::write(
                sync_wr.as_raw_fd(),
                ready_byte.as_ptr().cast::<libc::c_void>(),
                ready_byte.len(),
            )
        };
        drop(sync_wr);

        let mut err_buf = [0u8; 5];
        let mut read_n = 0usize;
        while read_n < err_buf.len() {
            let r = unsafe {
                libc::read(
                    err_rd.as_raw_fd(),
                    err_buf[read_n..].as_mut_ptr().cast::<libc::c_void>(),
                    err_buf.len() - read_n,
                )
            };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if r <= 0 {
                break;
            }
            read_n += r as usize;
        }
        drop(err_rd);

        if read_n > 0 {
            let stg = err_buf[0];
            let eno = if read_n >= 5 {
                i32::from_le_bytes([err_buf[1], err_buf[2], err_buf[3], err_buf[4]])
            } else {
                libc::EIO
            };
            unsafe {
                let _ = libc::kill(host_pid as i32, libc::SIGKILL);
                let mut st: libc::c_int = 0;
                let _ = libc::waitpid(host_pid as libc::pid_t, &mut st, 0);
            }
            return Err(ApiError::sandbox_failed(format!(
                "unprivileged test slot {slot_idx} bootstrap failed at stage {stg} with errno {eno}"
            )));
        }

        let workspace_dir = slot_dir.join("workspace");
        let tmp_dir = slot_dir.join("tmp");
        Ok(Self {
            slot_idx,
            host_pid,
            slot_pids_max: effective_slot_pids,
            ctrl_sock: host_ctrl,
            cgroup_leaf: None,
            ebpf_fw: None,
            in_container_workspace_dir: workspace_dir.clone(),
            in_container_tmp_dir: tmp_dir.clone(),
            workspace_dir,
            tmp_dir,
            warm_py: None,
            broken: false,
            torn_down: false,
        })
    }

    #[inline]
    pub(crate) fn is_broken(&self) -> bool {
        self.broken
    }

    #[inline]
    pub(crate) fn in_container_workspace_str(&self) -> &str {
        self.in_container_workspace_dir
            .to_str()
            .unwrap_or("/workspace")
    }

    pub(crate) fn set_pids_max(&self, pids_max: u32) -> ApiResult<()> {
        match &self.cgroup_leaf {
            Some(leaf) => leaf.set_pids_max(pids_max),
            None => Ok(()),
        }
    }

    pub(crate) fn reset_scratch(&self) {
        reset_directory_contents(&self.workspace_dir);
        reset_directory_contents(&self.tmp_dir);
    }

    pub(crate) fn teardown(&mut self) {
        self.broken = true;
        if self.torn_down {
            return;
        }
        self.torn_down = true;
        self.warm_py = None;
        if let Some(ref fw) = self.ebpf_fw {
            fw.detach();
        }
        if let Some(ref leaf) = self.cgroup_leaf {
            let _ = leaf.kill_and_remove(Some(self.host_pid as i32));
            let mut status: libc::c_int = 0;
            // SAFETY: Non-blocking reap of the terminated slot process.
            unsafe {
                let _ = libc::waitpid(self.host_pid as libc::pid_t, &mut status, libc::WNOHANG);
            }
        } else if self.host_pid > 1 {
            // SAFETY: Signals the unprivileged test slot process group and leader PID.
            unsafe {
                let _ = libc::kill(-(self.host_pid as i32), libc::SIGKILL);
                let _ = libc::kill(self.host_pid as i32, libc::SIGKILL);
            }
            let deadline = std::time::Instant::now() + Duration::from_millis(500);
            loop {
                let mut status: libc::c_int = 0;
                let rc = unsafe {
                    libc::waitpid(self.host_pid as libc::pid_t, &mut status, libc::WNOHANG)
                };
                if rc != 0 || std::time::Instant::now() >= deadline {
                    break;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

impl Drop for ContainerWorkerSlot {
    fn drop(&mut self) {
        self.teardown();
    }
}

fn reset_directory_contents(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            let _ = fs::remove_dir_all(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
}
