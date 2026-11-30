//! Node-global parent cgroup eBPF singleton (`GlobalCgroupEbpfManager`) and per-sandbox
//! `BPF_MAP_TYPE_HASH_OF_MAPS` policy handles (`CgroupEbpfFirewall`).

use super::syscall::{
    attach_bpf_to_cgroup, bpf_map_delete, bpf_map_lookup, bpf_map_update, create_bpf_hash_of_maps,
    create_bpf_map, detach_bpf_from_cgroup, host_supports_cgroup_ebpf, load_cgroup_sock_addr_prog,
    open_cgroup_dir_fd_raw, BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_INET6_CONNECT,
    BPF_CGROUP_UDP4_SENDMSG, BPF_CGROUP_UDP6_SENDMSG, BPF_F_NO_PREALLOC, BPF_MAP_TYPE_LPM_TRIE,
};
use super::{
    build_global_connect4_ebpf, build_global_connect6_ebpf, compile_ebpf_firewall_plan,
    EbpfFirewallPlan, GlobalLpmRuleVal, LpmIpv4Key, LpmIpv6Key,
};
use crate::cgroup::CgroupLeaf;
use crate::network::policy::{compile_firewall_policy, ServiceEndpointRegistry};
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::fs;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use stratabox_proto::error::ApiResult;

const OUTER_HASH_OF_MAPS_MAX_ENTRIES: u32 = 16_384;
const INNER_LPM_MAX_ENTRIES: u32 = 1_024;

fn create_inner_v4_lpm_map() -> ApiResult<OwnedFd> {
    create_bpf_map(
        BPF_MAP_TYPE_LPM_TRIE,
        std::mem::size_of::<LpmIpv4Key>() as u32,
        std::mem::size_of::<GlobalLpmRuleVal>() as u32,
        INNER_LPM_MAX_ENTRIES,
        BPF_F_NO_PREALLOC,
    )
}

fn create_inner_v6_lpm_map() -> ApiResult<OwnedFd> {
    create_bpf_map(
        BPF_MAP_TYPE_LPM_TRIE,
        std::mem::size_of::<LpmIpv6Key>() as u32,
        std::mem::size_of::<GlobalLpmRuleVal>() as u32,
        INNER_LPM_MAX_ENTRIES,
        BPF_F_NO_PREALLOC,
    )
}

fn build_populated_inner_maps(plan: &EbpfFirewallPlan) -> ApiResult<(OwnedFd, OwnedFd)> {
    let v4_fd = create_inner_v4_lpm_map()?;
    for (&(prefix, ip_u32), (flags, ports)) in &plan.lpm_v4_policies {
        let key = LpmIpv4Key {
            prefixlen: prefix as u32,
            ip4_be: ip_u32.to_be(),
        };
        let val = GlobalLpmRuleVal::from_policy(*flags, ports);
        bpf_map_update(v4_fd.as_raw_fd(), &key, &val)?;
    }

    let v6_fd = create_inner_v6_lpm_map()?;
    for (&(prefix, ip_u128), (flags, ports)) in &plan.lpm_v6_policies {
        let octs = ip_u128.to_be_bytes();
        let key = LpmIpv6Key {
            prefixlen: prefix as u32,
            ip6_be: [
                u32::from_ne_bytes([octs[0], octs[1], octs[2], octs[3]]),
                u32::from_ne_bytes([octs[4], octs[5], octs[6], octs[7]]),
                u32::from_ne_bytes([octs[8], octs[9], octs[10], octs[11]]),
                u32::from_ne_bytes([octs[12], octs[13], octs[14], octs[15]]),
            ],
        };
        let val = GlobalLpmRuleVal::from_policy(*flags, ports);
        bpf_map_update(v6_fd.as_raw_fd(), &key, &val)?;
    }

    Ok((v4_fd, v6_fd))
}

/// Shared kernel BPF programs and outer `BPF_MAP_TYPE_HASH_OF_MAPS` tables attached once to a
/// cgroup v2 parent root (e.g. `/sys/fs/cgroup/stratabox`).
pub struct ParentCgroupEbpf {
    parent_dir: PathBuf,
    parent_dir_fd: OwnedFd,
    outer_v4_map_fd: OwnedFd,
    outer_v6_map_fd: OwnedFd,
    connect4_prog_fd: OwnedFd,
    connect6_prog_fd: OwnedFd,
    udp4_sendmsg_prog_fd: OwnedFd,
    udp6_sendmsg_prog_fd: OwnedFd,
    detached: AtomicBool,
}

impl ParentCgroupEbpf {
    fn attach_new(parent_dir: PathBuf) -> ApiResult<Self> {
        let parent_dir_fd = open_cgroup_dir_fd_raw(&parent_dir)?;

        let tmpl_v4 = create_inner_v4_lpm_map()?;
        let outer_v4_map_fd =
            create_bpf_hash_of_maps(OUTER_HASH_OF_MAPS_MAX_ENTRIES, tmpl_v4.as_raw_fd())?;
        drop(tmpl_v4);

        let tmpl_v6 = create_inner_v6_lpm_map()?;
        let outer_v6_map_fd =
            create_bpf_hash_of_maps(OUTER_HASH_OF_MAPS_MAX_ENTRIES, tmpl_v6.as_raw_fd())?;
        drop(tmpl_v6);

        let insns_v4 = build_global_connect4_ebpf(outer_v4_map_fd.as_raw_fd());
        let insns_v6 =
            build_global_connect6_ebpf(outer_v6_map_fd.as_raw_fd(), outer_v4_map_fd.as_raw_fd());

        let connect4_prog_fd = load_cgroup_sock_addr_prog(&insns_v4, BPF_CGROUP_INET4_CONNECT)?;
        let connect6_prog_fd = load_cgroup_sock_addr_prog(&insns_v6, BPF_CGROUP_INET6_CONNECT)?;
        let udp4_sendmsg_prog_fd = load_cgroup_sock_addr_prog(&insns_v4, BPF_CGROUP_UDP4_SENDMSG)?;
        let udp6_sendmsg_prog_fd = load_cgroup_sock_addr_prog(&insns_v6, BPF_CGROUP_UDP6_SENDMSG)?;

        let attachments = [
            (connect4_prog_fd.as_raw_fd(), BPF_CGROUP_INET4_CONNECT),
            (connect6_prog_fd.as_raw_fd(), BPF_CGROUP_INET6_CONNECT),
            (udp4_sendmsg_prog_fd.as_raw_fd(), BPF_CGROUP_UDP4_SENDMSG),
            (udp6_sendmsg_prog_fd.as_raw_fd(), BPF_CGROUP_UDP6_SENDMSG),
        ];

        for (idx, &(prog_fd, attach_type)) in attachments.iter().enumerate() {
            if let Err(e) = attach_bpf_to_cgroup(parent_dir_fd.as_raw_fd(), prog_fd, attach_type) {
                for &(prev_fd, prev_type) in &attachments[..idx] {
                    detach_bpf_from_cgroup(parent_dir_fd.as_raw_fd(), prev_fd, prev_type);
                }
                return Err(e);
            }
        }

        Ok(Self {
            parent_dir,
            parent_dir_fd,
            outer_v4_map_fd,
            outer_v6_map_fd,
            connect4_prog_fd,
            connect6_prog_fd,
            udp4_sendmsg_prog_fd,
            udp6_sendmsg_prog_fd,
            detached: AtomicBool::new(false),
        })
    }

    pub fn parent_dir(&self) -> &Path {
        &self.parent_dir
    }

    fn upsert_sandbox_policy(
        &self,
        cgroup_id: u64,
        plan: &EbpfFirewallPlan,
    ) -> ApiResult<(OwnedFd, OwnedFd)> {
        let (inner_v4, inner_v6) = build_populated_inner_maps(plan)?;
        let v4_raw = inner_v4.as_raw_fd() as u32;
        let v6_raw = inner_v6.as_raw_fd() as u32;
        bpf_map_update(self.outer_v4_map_fd.as_raw_fd(), &cgroup_id, &v4_raw)?;
        if let Err(e) = bpf_map_update(self.outer_v6_map_fd.as_raw_fd(), &cgroup_id, &v6_raw) {
            bpf_map_delete(self.outer_v4_map_fd.as_raw_fd(), &cgroup_id);
            return Err(e);
        }
        Ok((inner_v4, inner_v6))
    }

    fn remove_sandbox_policy(&self, cgroup_id: u64) {
        bpf_map_delete(self.outer_v4_map_fd.as_raw_fd(), &cgroup_id);
        bpf_map_delete(self.outer_v6_map_fd.as_raw_fd(), &cgroup_id);
    }

    pub fn lookup_inner_map_ids(&self, cgroup_id: u64) -> ApiResult<(Option<u32>, Option<u32>)> {
        let v4_id = bpf_map_lookup::<u64, u32>(self.outer_v4_map_fd.as_raw_fd(), &cgroup_id)?;
        let v6_id = bpf_map_lookup::<u64, u32>(self.outer_v6_map_fd.as_raw_fd(), &cgroup_id)?;
        Ok((v4_id, v6_id))
    }

    fn detach_all(&self) {
        if self.detached.swap(true, Ordering::AcqRel) {
            return;
        }
        let cfd = self.parent_dir_fd.as_raw_fd();
        detach_bpf_from_cgroup(
            cfd,
            self.connect4_prog_fd.as_raw_fd(),
            BPF_CGROUP_INET4_CONNECT,
        );
        detach_bpf_from_cgroup(
            cfd,
            self.connect6_prog_fd.as_raw_fd(),
            BPF_CGROUP_INET6_CONNECT,
        );
        detach_bpf_from_cgroup(
            cfd,
            self.udp4_sendmsg_prog_fd.as_raw_fd(),
            BPF_CGROUP_UDP4_SENDMSG,
        );
        detach_bpf_from_cgroup(
            cfd,
            self.udp6_sendmsg_prog_fd.as_raw_fd(),
            BPF_CGROUP_UDP6_SENDMSG,
        );
    }
}

impl Drop for ParentCgroupEbpf {
    fn drop(&mut self) {
        self.detach_all();
    }
}

/// Node-global singleton managing parent-cgroup `connect4` & `connect6` eBPF attachments.
pub struct GlobalCgroupEbpfManager {
    parents: Mutex<BTreeMap<PathBuf, Arc<ParentCgroupEbpf>>>,
}

static GLOBAL_EBPF_MANAGER: OnceLock<GlobalCgroupEbpfManager> = OnceLock::new();

impl GlobalCgroupEbpfManager {
    pub fn global() -> &'static Self {
        GLOBAL_EBPF_MANAGER.get_or_init(|| Self {
            parents: Mutex::new(BTreeMap::new()),
        })
    }

    fn normalize_parent_path(parent_dir: &Path) -> PathBuf {
        fs::canonicalize(parent_dir).unwrap_or_else(|_| parent_dir.to_path_buf())
    }

    pub fn ensure_parent_attached(
        &self,
        parent_dir: &Path,
    ) -> ApiResult<Option<Arc<ParentCgroupEbpf>>> {
        let norm = Self::normalize_parent_path(parent_dir);
        if !host_supports_cgroup_ebpf(&norm) {
            tracing::debug!(
                parent_cgroup = %norm.display(),
                "skipping kernel cgroup eBPF attachment (unprivileged or non-cgroup2fs environment)"
            );
            return Ok(None);
        }

        let mut guard = self.parents.lock();
        if let Some(existing) = guard.get(&norm) {
            if norm.exists() && !existing.detached.load(Ordering::Acquire) {
                return Ok(Some(Arc::clone(existing)));
            }
            guard.remove(&norm);
        }

        let created = Arc::new(ParentCgroupEbpf::attach_new(norm.clone())?);
        guard.insert(norm, Arc::clone(&created));
        Ok(Some(created))
    }

    pub fn lookup_sandbox_inner_map_ids(
        &self,
        parent_dir: &Path,
        cgroup_id: u64,
    ) -> ApiResult<(Option<u32>, Option<u32>)> {
        let norm = Self::normalize_parent_path(parent_dir);
        let entry = self.parents.lock().get(&norm).cloned();
        match entry {
            Some(parent) => parent.lookup_inner_map_ids(cgroup_id),
            None => Ok((None, None)),
        }
    }

    pub fn detach_parent(&self, parent_dir: &Path) {
        let norm = Self::normalize_parent_path(parent_dir);
        let removed = {
            let mut guard = self.parents.lock();
            guard.remove(&norm).or_else(|| guard.remove(parent_dir))
        };
        if let Some(parent) = removed {
            parent.detach_all();
        }
    }
}

pub(crate) fn detach_global_ebpf_for_parent(parent_dir: &Path) {
    if let Some(mgr) = GLOBAL_EBPF_MANAGER.get() {
        mgr.detach_parent(parent_dir);
    }
}

struct FirewallMapState {
    generation: u64,
    inner_maps: Option<(OwnedFd, OwnedFd)>,
    plan: EbpfFirewallPlan,
    detached: bool,
}

/// Per-sandbox handle to an entry (`cgroup_id -> inner_policy_map_fd`) inside the node-global
/// [`GlobalCgroupEbpfManager`] `BPF_MAP_TYPE_HASH_OF_MAPS` firewall.
pub struct CgroupEbpfFirewall {
    cgroup_id: u64,
    parent_ebpf: Option<Arc<ParentCgroupEbpf>>,
    state: Mutex<FirewallMapState>,
}

impl CgroupEbpfFirewall {
    pub fn attach(
        cgroup_leaf: &CgroupLeaf,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
    ) -> ApiResult<Self> {
        Self::attach_with_dns(cgroup_leaf, rules, custom_allowlist, registry, &[])
    }

    pub fn attach_with_dns(
        cgroup_leaf: &CgroupLeaf,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
        dns_servers: &[String],
    ) -> ApiResult<Self> {
        let policy = compile_firewall_policy(rules, custom_allowlist, registry, dns_servers)?;
        let plan = compile_ebpf_firewall_plan(&policy)?;

        let parent_dir = cgroup_leaf.path().parent().unwrap_or(cgroup_leaf.path());
        let parent_ebpf = GlobalCgroupEbpfManager::global().ensure_parent_attached(parent_dir)?;

        let (cgroup_id, inner_maps) = if let Some(ref parent) = parent_ebpf {
            let cg_id = cgroup_leaf.cgroup_id()?;
            let maps = parent.upsert_sandbox_policy(cg_id, &plan)?;
            (cg_id, Some(maps))
        } else {
            let cg_id = cgroup_leaf.cgroup_id().unwrap_or(0);
            (cg_id, None)
        };

        Ok(Self {
            cgroup_id,
            parent_ebpf,
            state: Mutex::new(FirewallMapState {
                generation: 1,
                inner_maps,
                plan,
                detached: false,
            }),
        })
    }

    pub fn attach_unrestricted(cgroup_leaf: &CgroupLeaf) -> ApiResult<Self> {
        let empty_policy = compile_firewall_policy(
            &BTreeMap::new(),
            &[],
            &ServiceEndpointRegistry::empty(),
            &[],
        )?;
        let empty_plan = compile_ebpf_firewall_plan(&empty_policy)?;
        let parent_dir = cgroup_leaf.path().parent().unwrap_or(cgroup_leaf.path());
        let parent_ebpf = GlobalCgroupEbpfManager::global().ensure_parent_attached(parent_dir)?;
        let cgroup_id = cgroup_leaf.cgroup_id().unwrap_or(0);
        if let Some(ref parent) = parent_ebpf {
            parent.remove_sandbox_policy(cgroup_id);
        }

        Ok(Self {
            cgroup_id,
            parent_ebpf,
            state: Mutex::new(FirewallMapState {
                generation: 0,
                inner_maps: None,
                plan: empty_plan,
                detached: false,
            }),
        })
    }

    pub fn update_rules(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
    ) -> ApiResult<()> {
        self.update_rules_with_dns(rules, custom_allowlist, registry, &[])
    }

    pub fn update_rules_with_dns(
        &self,
        rules: &BTreeMap<String, bool>,
        custom_allowlist: &[String],
        registry: &ServiceEndpointRegistry,
        dns_servers: &[String],
    ) -> ApiResult<()> {
        let policy = compile_firewall_policy(rules, custom_allowlist, registry, dns_servers)?;
        let plan = compile_ebpf_firewall_plan(&policy)?;

        let mut guard = self.state.lock();
        let new_gen = guard.generation.wrapping_add(1).max(1);
        if let Some(ref parent) = self.parent_ebpf {
            let swapped_maps = parent.upsert_sandbox_policy(self.cgroup_id, &plan)?;
            guard.inner_maps = Some(swapped_maps);
        }
        guard.plan = plan;
        guard.generation = new_gen;
        guard.detached = false;
        Ok(())
    }

    pub fn active_generation(&self) -> u64 {
        self.state.lock().generation
    }

    pub fn cgroup_id(&self) -> u64 {
        self.cgroup_id
    }

    pub fn is_kernel_enforced(&self) -> bool {
        self.parent_ebpf.is_some()
    }

    pub fn current_plan(&self) -> EbpfFirewallPlan {
        self.state.lock().plan.clone()
    }

    pub fn detach(&self) {
        let mut guard = self.state.lock();
        if guard.detached {
            return;
        }
        if let Some(ref parent) = self.parent_ebpf {
            parent.remove_sandbox_policy(self.cgroup_id);
        }
        guard.inner_maps = None;
        guard.detached = true;
    }
}

impl Drop for CgroupEbpfFirewall {
    fn drop(&mut self) {
        self.detach();
    }
}
