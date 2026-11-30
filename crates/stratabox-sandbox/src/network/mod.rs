//! Per-sandbox network isolation and firewall subsystems:
//! - `ebpf`: node-global cgroup v2 `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` (`connect4`/`connect6`) with
//!   `BPF_MAP_TYPE_HASH_OF_MAPS` + `bpf_get_current_cgroup_id()`
//! - `netlink`: pure-Rust `AF_NETLINK` / `NETLINK_ROUTE` link, address, and route management
//! - `nftables`: one-time `OnceLock` host NAT masquerade and per-VM TAP ruleset rendering
//! - `policy`: bounded DNS resolution and dual-stack IPv4/IPv6 SSRF/IMDS priority firewall policy
//! - `links`: point-to-point `/30` veth and TAP provisioning with RAII lease guards

mod ebpf;
mod links;
pub mod netlink;
mod nftables;
mod policy;

pub(crate) use ebpf::detach_global_ebpf_for_parent;
pub use ebpf::{
    bpf_prog_load_syscall_count, build_cgroup_sock_addr_ebpf, build_global_connect4_ebpf,
    build_global_connect6_ebpf, compile_ebpf_firewall_plan, host_supports_cgroup_ebpf,
    query_cgroup_attached_bpf_prog_ids, query_cgroup_effective_bpf_prog_ids, CgroupEbpfFirewall,
    EbpfFirewallPlan, EbpfInsn, GlobalCgroupEbpfManager, ParentCgroupEbpf,
    BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_INET6_CONNECT, BPF_CGROUP_UDP4_SENDMSG,
    BPF_CGROUP_UDP6_SENDMSG, BPF_FUNC_GET_CURRENT_CGROUP_ID, BPF_FUNC_MAP_LOOKUP_ELEM,
    BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_HASH_OF_MAPS, BPF_MAP_TYPE_LPM_TRIE,
};
pub use links::{set_tap_device_owner, SandboxTapLink, SandboxVethLink};
pub use netlink::{
    decode_nlmsg_ack, decode_rtm_getlink_ifindex, encode_rtm_dellink, encode_rtm_getlink,
    encode_rtm_newaddr_ipv4, encode_rtm_newlink_veth, encode_rtm_newroute_default_ipv4,
    encode_rtm_setlink_up, NetlinkRouteClient, PeerNetnsTarget,
};
pub use nftables::{
    apply_nftables_host, apply_nftables_in_netns, ensure_host_nat_table, render_nftables_ruleset,
    render_nftables_ruleset_with_dns, render_vm_tap_nftables_ruleset,
};
pub use policy::{
    compile_endpoint_rules, compile_endpoint_rules_with_dns, compile_firewall_policy,
    is_imds_link_local_ipv4, is_imds_or_link_local_ipv6, is_protected_cidr, is_protected_cidr_v6,
    is_protected_ipv4, is_protected_ipv6, is_sibling_sandbox_ipv4, parse_allowlist_entries,
    parse_allowlist_entry, render_resolv_conf, resolve_default_dns_servers, CompiledFirewallPolicy,
    DomainEndpointSpec, EndpointRule, IpProto, ServiceEndpointRegistry,
    ALLOW_PRIVATE_EGRESS_CIDRS_ENV, PROTECTED_DENY_CIDRS_V4, PROTECTED_DENY_CIDRS_V6,
};

#[cfg(test)]
pub(crate) use links::{allocate_point_to_point_subnet, release_point_to_point_subnet_for_ip};
pub(crate) use links::{
    bring_up_loopback_raw, reserve_point_to_point_subnet_for_ip, TapLeaseGuard, VethLeaseGuard,
};
