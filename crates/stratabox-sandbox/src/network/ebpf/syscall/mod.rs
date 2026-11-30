//! Raw `bpf(2)` syscall wrappers for `BPF_MAP_TYPE_HASH_OF_MAPS`, `BPF_MAP_TYPE_LPM_TRIE`,
//! capability detection, and parent cgroup v2 `connect4`/`connect6` socket-address attachment.

#[cfg(test)]
mod tests;

use super::prog::EbpfInsn;
use crate::cgroup::CgroupLeaf;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use stratabox_proto::error::{ApiError, ApiResult};

const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_LOOKUP_ELEM: libc::c_long = 1;
const BPF_MAP_UPDATE_ELEM: libc::c_long = 2;
const BPF_MAP_DELETE_ELEM: libc::c_long = 3;
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_PROG_ATTACH: libc::c_long = 8;
const BPF_PROG_DETACH: libc::c_long = 9;
const BPF_PROG_QUERY: libc::c_long = 16;

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_ARRAY: u32 = 2;
pub const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
pub const BPF_MAP_TYPE_HASH_OF_MAPS: u32 = 13;

const BPF_ANY: u64 = 0;
pub(in crate::network::ebpf) const BPF_F_NO_PREALLOC: u32 = 1;
const BPF_F_ALLOW_OVERRIDE: u32 = 1;
const BPF_F_QUERY_EFFECTIVE: u32 = 1;

pub(super) const BPF_PROG_TYPE_CGROUP_SOCK_ADDR: u32 = 18;
pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
pub const BPF_CGROUP_INET6_CONNECT: u32 = 11;
pub const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
pub const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;

pub(super) const BPF_PROG_LOAD_MAX_ATTEMPTS: u32 = 10;
const BPF_PROG_LOAD_BACKOFF_STEP_MS: u64 = 5;
pub(super) const BPF_VERIFIER_LOG_BUF_BYTES: usize = 16_384;

const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
pub(super) const CAP_NET_ADMIN_BIT: u64 = 1u64 << 12;
pub(super) const CAP_SYS_ADMIN_BIT: u64 = 1u64 << 21;
pub(super) const CAP_BPF_BIT: u64 = 1u64 << 39;

static BPF_PROG_LOAD_SYSCALL_COUNT: AtomicU64 = AtomicU64::new(0);

/// Monotonic counter of kernel `bpf(BPF_PROG_LOAD)` invocations executed by this process.
pub fn bpf_prog_load_syscall_count() -> u64 {
    BPF_PROG_LOAD_SYSCALL_COUNT.load(Ordering::Acquire)
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(super) struct RawBpfAttr {
    pub(super) bytes: [u8; 168],
}

impl Default for RawBpfAttr {
    fn default() -> Self {
        Self { bytes: [0u8; 168] }
    }
}

impl RawBpfAttr {
    pub(super) fn write_u32(&mut self, offset: usize, val: u32) {
        self.bytes[offset..offset + 4].copy_from_slice(&val.to_ne_bytes());
    }

    pub(super) fn write_u64(&mut self, offset: usize, val: u64) {
        self.bytes[offset..offset + 8].copy_from_slice(&val.to_ne_bytes());
    }

    pub(super) fn read_u32(&self, offset: usize) -> u32 {
        let mut b = [0u8; 4];
        b.copy_from_slice(&self.bytes[offset..offset + 4]);
        u32::from_ne_bytes(b)
    }
}

unsafe fn sys_bpf(cmd: libc::c_long, attr: &mut RawBpfAttr) -> io::Result<i32> {
    let rc = libc::syscall(
        libc::SYS_bpf,
        cmd,
        attr as *mut RawBpfAttr,
        std::mem::size_of::<RawBpfAttr>() as libc::c_uint,
    );
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc as i32)
}

pub(super) fn build_map_create_attr(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: Option<i32>,
) -> RawBpfAttr {
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, map_type);
    attr.write_u32(4, key_size);
    attr.write_u32(8, value_size);
    attr.write_u32(12, max_entries);
    attr.write_u32(16, map_flags);
    if let Some(inner_fd) = inner_map_fd {
        attr.write_u32(20, inner_fd as u32);
    }
    attr
}

pub(in crate::network::ebpf) fn create_bpf_map_with_inner(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
    inner_map_fd: Option<i32>,
) -> ApiResult<OwnedFd> {
    let mut attr = build_map_create_attr(
        map_type,
        key_size,
        value_size,
        max_entries,
        map_flags,
        inner_map_fd,
    );

    let raw_fd = unsafe { sys_bpf(BPF_MAP_CREATE, &mut attr) }.map_err(|e| {
        ApiError::internal(format!("bpf(BPF_MAP_CREATE, type={map_type}) failed: {e}"))
    })?;
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

pub(in crate::network::ebpf) fn create_bpf_map(
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
    map_flags: u32,
) -> ApiResult<OwnedFd> {
    create_bpf_map_with_inner(map_type, key_size, value_size, max_entries, map_flags, None)
}

pub(in crate::network::ebpf) fn create_bpf_hash_of_maps(
    max_entries: u32,
    template_inner_fd: i32,
) -> ApiResult<OwnedFd> {
    create_bpf_map_with_inner(
        BPF_MAP_TYPE_HASH_OF_MAPS,
        std::mem::size_of::<u64>() as u32,
        std::mem::size_of::<u32>() as u32,
        max_entries,
        0,
        Some(template_inner_fd),
    )
}

pub(super) fn parse_cap_eff_from_proc_status(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return u64::from_str_radix(rest.trim(), 16).ok();
        }
    }
    None
}

pub(super) fn cap_mask_allows_cgroup_ebpf(cap_eff: u64) -> bool {
    let has_bpf = (cap_eff & (CAP_BPF_BIT | CAP_SYS_ADMIN_BIT)) != 0;
    let has_net_admin = (cap_eff & (CAP_NET_ADMIN_BIT | CAP_SYS_ADMIN_BIT)) != 0;
    has_bpf && has_net_admin
}

/// Check whether the current process has effective `CAP_BPF`/`CAP_SYS_ADMIN` + `CAP_NET_ADMIN`
/// capabilities and `cgroup_dir` resides on a writable `cgroup2fs` mount.
pub fn host_supports_cgroup_ebpf(cgroup_dir: &Path) -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    let Some(cap_eff) = parse_cap_eff_from_proc_status(&status) else {
        return false;
    };
    if !cap_mask_allows_cgroup_ebpf(cap_eff) {
        return false;
    }

    let Ok(cpath) = CString::new(cgroup_dir.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(cpath.as_ptr(), &mut st) } != 0 {
        return false;
    }
    if (st.f_type as i64) != CGROUP2_SUPER_MAGIC {
        return false;
    }
    unsafe { libc::access(cpath.as_ptr(), libc::W_OK) == 0 }
}

pub(in crate::network::ebpf) fn open_cgroup_dir_fd_raw(dir: &Path) -> ApiResult<OwnedFd> {
    let cpath = CString::new(dir.as_os_str().as_bytes()).map_err(|e| {
        ApiError::invalid_argument(format!("cgroup path {} contains NUL: {e}", dir.display()))
    })?;
    let raw_fd = unsafe {
        libc::open(
            cpath.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(ApiError::internal(format!(
            "failed opening cgroup directory {}: {}",
            dir.display(),
            io::Error::last_os_error()
        )));
    }
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

fn is_transient_bpf_load_error(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINTR))
}

pub(super) fn build_prog_load_attr(
    insns: &[EbpfInsn],
    insn_cnt: u32,
    license: &[u8],
    expected_attach_type: u32,
    verifier_log: Option<&mut [u8]>,
) -> RawBpfAttr {
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, BPF_PROG_TYPE_CGROUP_SOCK_ADDR);
    attr.write_u32(4, insn_cnt);
    attr.write_u64(8, insns.as_ptr() as usize as u64);
    attr.write_u64(16, license.as_ptr() as usize as u64);
    if let Some(log_buf) = verifier_log {
        attr.write_u32(24, 1);
        attr.write_u32(28, log_buf.len() as u32);
        attr.write_u64(32, log_buf.as_mut_ptr() as usize as u64);
    }
    attr.write_u32(68, expected_attach_type);
    attr
}

pub(super) fn load_cgroup_sock_addr_prog_with<F>(
    insns: &[EbpfInsn],
    expected_attach_type: u32,
    backoff_step: std::time::Duration,
    mut load_fn: F,
) -> ApiResult<i32>
where
    F: FnMut(&mut RawBpfAttr) -> io::Result<i32>,
{
    let insn_cnt = u32::try_from(insns.len()).map_err(|_| {
        ApiError::internal(format!(
            "eBPF instruction count {} exceeds u32::MAX",
            insns.len()
        ))
    })?;
    let license = b"GPL\0";

    let mut last_err = None;
    for attempt in 0..BPF_PROG_LOAD_MAX_ATTEMPTS {
        let mut attr = build_prog_load_attr(insns, insn_cnt, license, expected_attach_type, None);
        match load_fn(&mut attr) {
            Ok(raw_fd) => return Ok(raw_fd),
            Err(e) if is_transient_bpf_load_error(&e) => {
                last_err = Some(e);
                if !backoff_step.is_zero() {
                    std::thread::sleep(backoff_step * (attempt + 1));
                }
            }
            Err(e) => {
                last_err = Some(e);
                break;
            }
        }
    }

    let err = last_err.expect("at least one BPF_PROG_LOAD attempt");
    let mut verifier_log = vec![0u8; BPF_VERIFIER_LOG_BUF_BYTES];
    let mut diag_attr = build_prog_load_attr(
        insns,
        insn_cnt,
        license,
        expected_attach_type,
        Some(&mut verifier_log),
    );
    if let Ok(raw_fd) = load_fn(&mut diag_attr) {
        return Ok(raw_fd);
    }
    let nul = verifier_log
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(verifier_log.len());
    let log_str = String::from_utf8_lossy(&verifier_log[..nul]);
    Err(ApiError::internal(format!(
        "bpf(BPF_PROG_LOAD, attach_type={expected_attach_type}) failed: {err} (verifier: {})",
        log_str.trim()
    )))
}

pub(in crate::network::ebpf) fn load_cgroup_sock_addr_prog(
    insns: &[EbpfInsn],
    expected_attach_type: u32,
) -> ApiResult<OwnedFd> {
    BPF_PROG_LOAD_SYSCALL_COUNT.fetch_add(1, Ordering::AcqRel);
    let raw_fd = load_cgroup_sock_addr_prog_with(
        insns,
        expected_attach_type,
        std::time::Duration::from_millis(BPF_PROG_LOAD_BACKOFF_STEP_MS),
        |attr| unsafe { sys_bpf(BPF_PROG_LOAD, attr) },
    )?;
    Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
}

pub(in crate::network::ebpf) fn attach_bpf_to_cgroup(
    cgroup_fd: i32,
    prog_fd: i32,
    attach_type: u32,
) -> ApiResult<()> {
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, cgroup_fd as u32);
    attr.write_u32(4, prog_fd as u32);
    attr.write_u32(8, attach_type);
    attr.write_u32(12, BPF_F_ALLOW_OVERRIDE);

    unsafe { sys_bpf(BPF_PROG_ATTACH, &mut attr) }.map_err(|e| {
        ApiError::internal(format!(
            "bpf(BPF_PROG_ATTACH, attach_type={attach_type}) failed: {e}"
        ))
    })?;
    Ok(())
}

pub(in crate::network::ebpf) fn detach_bpf_from_cgroup(
    cgroup_fd: i32,
    prog_fd: i32,
    attach_type: u32,
) {
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, cgroup_fd as u32);
    attr.write_u32(4, prog_fd as u32);
    attr.write_u32(8, attach_type);
    let _ = unsafe { sys_bpf(BPF_PROG_DETACH, &mut attr) };
}

pub(in crate::network::ebpf) fn bpf_map_lookup<K: Copy, V: Copy + Default>(
    map_fd: i32,
    key: &K,
) -> ApiResult<Option<V>> {
    let mut val = V::default();
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, map_fd as u32);
    attr.write_u64(8, key as *const K as usize as u64);
    attr.write_u64(16, &mut val as *mut V as usize as u64);

    match unsafe { sys_bpf(BPF_MAP_LOOKUP_ELEM, &mut attr) } {
        Ok(_) => Ok(Some(val)),
        Err(e) if e.raw_os_error() == Some(libc::ENOENT) => Ok(None),
        Err(e) => Err(ApiError::internal(format!(
            "bpf(BPF_MAP_LOOKUP_ELEM) failed: {e}"
        ))),
    }
}

pub(in crate::network::ebpf) fn bpf_map_update<K: Copy, V: Copy>(
    map_fd: i32,
    key: &K,
    val: &V,
) -> ApiResult<()> {
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, map_fd as u32);
    attr.write_u64(8, key as *const K as usize as u64);
    attr.write_u64(16, val as *const V as usize as u64);
    attr.write_u64(24, BPF_ANY);

    unsafe { sys_bpf(BPF_MAP_UPDATE_ELEM, &mut attr) }
        .map_err(|e| ApiError::internal(format!("bpf(BPF_MAP_UPDATE_ELEM) failed: {e}")))?;
    Ok(())
}

pub(in crate::network::ebpf) fn bpf_map_delete<K: Copy>(map_fd: i32, key: &K) {
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, map_fd as u32);
    attr.write_u64(8, key as *const K as usize as u64);
    let _ = unsafe { sys_bpf(BPF_MAP_DELETE_ELEM, &mut attr) };
}

fn query_cgroup_bpf_prog_ids_with_flags(
    cgroup_leaf: &CgroupLeaf,
    attach_type: u32,
    query_flags: u32,
) -> ApiResult<Vec<u32>> {
    let dir_fd = cgroup_leaf.open_dir_fd()?;
    let mut ids = [0u32; 16];
    let mut attr = RawBpfAttr::default();
    attr.write_u32(0, dir_fd.as_raw_fd() as u32);
    attr.write_u32(4, attach_type);
    attr.write_u32(8, query_flags);
    attr.write_u64(16, ids.as_mut_ptr() as usize as u64);
    attr.write_u32(24, ids.len() as u32);

    unsafe { sys_bpf(BPF_PROG_QUERY, &mut attr) }
        .map_err(|e| ApiError::internal(format!("bpf(BPF_PROG_QUERY) failed: {e}")))?;
    let cnt = (attr.read_u32(24) as usize).min(ids.len());
    Ok(ids[..cnt].to_vec())
}

/// Query kernel eBPF program IDs directly attached to `cgroup_leaf` for `attach_type`.
pub fn query_cgroup_attached_bpf_prog_ids(
    cgroup_leaf: &CgroupLeaf,
    attach_type: u32,
) -> ApiResult<Vec<u32>> {
    query_cgroup_bpf_prog_ids_with_flags(cgroup_leaf, attach_type, 0)
}

/// Query effective kernel eBPF program IDs active on `cgroup_leaf` for `attach_type` (`BPF_F_QUERY_EFFECTIVE`).
pub fn query_cgroup_effective_bpf_prog_ids(
    cgroup_leaf: &CgroupLeaf,
    attach_type: u32,
) -> ApiResult<Vec<u32>> {
    query_cgroup_bpf_prog_ids_with_flags(cgroup_leaf, attach_type, BPF_F_QUERY_EFFECTIVE)
}
