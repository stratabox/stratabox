//! Node-global Cgroup v2 eBPF socket-address firewall (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`) backed
//! by `BPF_MAP_TYPE_HASH_OF_MAPS` + `bpf_get_current_cgroup_id()` (`#80`).

mod global_mgr;
mod prog;
mod syscall;
#[cfg(test)]
mod tests;

pub(crate) use self::global_mgr::detach_global_ebpf_for_parent;
pub use self::global_mgr::{CgroupEbpfFirewall, GlobalCgroupEbpfManager, ParentCgroupEbpf};
pub use prog::{
    build_cgroup_sock_addr_ebpf, build_global_connect4_ebpf, build_global_connect6_ebpf, EbpfInsn,
    BPF_FUNC_GET_CURRENT_CGROUP_ID, BPF_FUNC_MAP_LOOKUP_ELEM,
};
pub use syscall::{
    bpf_prog_load_syscall_count, host_supports_cgroup_ebpf, query_cgroup_attached_bpf_prog_ids,
    query_cgroup_effective_bpf_prog_ids, BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_INET6_CONNECT,
    BPF_CGROUP_UDP4_SENDMSG, BPF_CGROUP_UDP6_SENDMSG, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH,
    BPF_MAP_TYPE_HASH_OF_MAPS, BPF_MAP_TYPE_LPM_TRIE,
};

use super::policy::{
    ipv4_prefix_mask, ipv6_prefix_mask, is_imds_link_local_ipv4, is_imds_or_link_local_ipv6,
    is_protected_cidr, is_protected_cidr_v6, parse_ip_cidr_parts, CompiledFirewallPolicy,
    EndpointRule, IpProto, ParsedCidr, PROTECTED_DENY_NETS_V4, PROTECTED_DENY_NETS_V6,
};
use prog::{
    LPM_FLAG_ALLOW_ALL, LPM_FLAG_ALLOW_ALL_TCP, LPM_FLAG_ALLOW_ALL_UDP, LPM_FLAG_DENY,
    LPM_MAX_PORT_SLOTS, LPM_PORT_SLOT_UNUSED,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use stratabox_proto::error::ApiResult;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct LpmIpv4Key {
    pub(super) prefixlen: u32,
    pub(super) ip4_be: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct LpmIpv6Key {
    pub(super) prefixlen: u32,
    pub(super) ip6_be: [u32; 4],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub(super) struct GlobalLpmRuleVal {
    pub(super) flags: u32,
    pub(super) pad: u32,
    pub(super) entries: [u32; LPM_MAX_PORT_SLOTS],
}

impl Default for GlobalLpmRuleVal {
    fn default() -> Self {
        Self {
            flags: 0,
            pad: 0,
            entries: [LPM_PORT_SLOT_UNUSED; LPM_MAX_PORT_SLOTS],
        }
    }
}

impl GlobalLpmRuleVal {
    pub(super) fn from_policy(flags: u32, ports: &[u32]) -> Self {
        let mut val = Self {
            flags,
            pad: 0,
            entries: [LPM_PORT_SLOT_UNUSED; LPM_MAX_PORT_SLOTS],
        };
        for (idx, &tok) in ports.iter().take(LPM_MAX_PORT_SLOTS).enumerate() {
            val.entries[idx] = tok;
        }
        val
    }
}

/// In-memory compiled representation of per-sandbox IPv4 and IPv6 `BPF_MAP_TYPE_LPM_TRIE` policies.
#[derive(Debug, Clone)]
pub struct EbpfFirewallPlan {
    pub(super) lpm_v4_policies: BTreeMap<(u8, u32), (u32, Vec<u32>)>,
    pub(super) lpm_v6_policies: BTreeMap<(u8, u128), (u32, Vec<u32>)>,
}

impl EbpfFirewallPlan {
    pub fn lpm_has_deny_cidr(&self, cidr: &str) -> bool {
        if let Some((ip_str, pfx_str)) = cidr.split_once('/') {
            if let (Ok(v6), Ok(pfx)) = (ip_str.parse::<Ipv6Addr>(), pfx_str.parse::<u8>()) {
                if pfx <= 128 {
                    let net = u128::from(v6) & ipv6_prefix_mask(pfx);
                    return self
                        .lpm_v6_policies
                        .get(&(pfx, net))
                        .is_some_and(|(flags, _)| (flags & LPM_FLAG_DENY) != 0);
                }
            }
        }
        match parse_ip_cidr_parts(cidr) {
            Ok(ParsedCidr::V4(net_ip, prefix)) => self
                .lpm_v4_policies
                .get(&(prefix, u32::from(net_ip)))
                .is_some_and(|(flags, _)| (flags & LPM_FLAG_DENY) != 0),
            Ok(ParsedCidr::V6(net_ip, prefix)) => self
                .lpm_v6_policies
                .get(&(prefix, u128::from(net_ip)))
                .is_some_and(|(flags, _)| (flags & LPM_FLAG_DENY) != 0),
            Err(_) => false,
        }
    }

    pub fn evaluate(&self, ip: Ipv4Addr, port: u16, proto: IpProto) -> bool {
        if ip.octets()[0] == 127 {
            return true;
        }
        if is_imds_link_local_ipv4(ip) {
            return false;
        }

        let ip_u32 = u32::from(ip);
        let matched = self
            .lpm_v4_policies
            .iter()
            .rev()
            .find(|&(&(prefix, net_u32), _)| (ip_u32 & ipv4_prefix_mask(prefix)) == net_u32);

        let Some((_, (flags, ports))) = matched else {
            return false;
        };
        eval_matched_lpm_entry(*flags, ports, port, proto)
    }

    pub fn evaluate_v6(&self, ip: Ipv6Addr, port: u16, proto: IpProto) -> bool {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return self.evaluate(v4, port, proto);
        }
        if ip.is_loopback() {
            return true;
        }
        if is_imds_or_link_local_ipv6(ip) {
            return false;
        }

        let ip_u128 = u128::from(ip);
        let matched = self
            .lpm_v6_policies
            .iter()
            .rev()
            .find(|&(&(prefix, net_u128), _)| (ip_u128 & ipv6_prefix_mask(prefix)) == net_u128);

        let Some((_, (flags, ports))) = matched else {
            return false;
        };
        eval_matched_lpm_entry(*flags, ports, port, proto)
    }

    #[cfg(test)]
    pub(crate) fn encode_v4_lpm_bytes_for_test(&self) -> BTreeMap<(u8, u32), Vec<u8>> {
        self.lpm_v4_policies
            .iter()
            .map(|(&k, (flags, ports))| {
                let val = GlobalLpmRuleVal::from_policy(*flags, ports);
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&val as *const GlobalLpmRuleVal).cast::<u8>(),
                        std::mem::size_of::<GlobalLpmRuleVal>(),
                    )
                };
                (k, bytes.to_vec())
            })
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn encode_v6_lpm_bytes_for_test(&self) -> BTreeMap<(u8, u128), Vec<u8>> {
        self.lpm_v6_policies
            .iter()
            .map(|(&k, (flags, ports))| {
                let val = GlobalLpmRuleVal::from_policy(*flags, ports);
                let bytes = unsafe {
                    std::slice::from_raw_parts(
                        (&val as *const GlobalLpmRuleVal).cast::<u8>(),
                        std::mem::size_of::<GlobalLpmRuleVal>(),
                    )
                };
                (k, bytes.to_vec())
            })
            .collect()
    }
}

fn eval_matched_lpm_entry(flags: u32, ports: &[u32], port: u16, proto: IpProto) -> bool {
    if (flags & LPM_FLAG_DENY) != 0 {
        return false;
    }
    if (flags & LPM_FLAG_ALLOW_ALL) != 0 {
        return true;
    }
    if proto == IpProto::Tcp && (flags & LPM_FLAG_ALLOW_ALL_TCP) != 0 {
        return true;
    }
    if proto == IpProto::Udp && (flags & LPM_FLAG_ALLOW_ALL_UDP) != 0 {
        return true;
    }
    let proto_num: u8 = match proto {
        IpProto::Tcp => libc::IPPROTO_TCP as u8,
        IpProto::Udp => libc::IPPROTO_UDP as u8,
        IpProto::Any => 0,
    };
    let tok = ((proto_num as u32) << 16) | (port.to_be() as u32);
    ports.iter().take(LPM_MAX_PORT_SLOTS).any(|&e| e == tok)
}

fn insert_lpm_rule_entry(entry: &mut (u32, Vec<u32>), ep: &EndpointRule) {
    entry.0 &= !LPM_FLAG_DENY;
    match (ep.proto, ep.port) {
        (IpProto::Any, None) => entry.0 |= LPM_FLAG_ALLOW_ALL,
        (IpProto::Tcp, None) => entry.0 |= LPM_FLAG_ALLOW_ALL_TCP,
        (IpProto::Udp, None) => entry.0 |= LPM_FLAG_ALLOW_ALL_UDP,
        (IpProto::Tcp, Some(port)) => {
            let tok = ((libc::IPPROTO_TCP as u32) << 16) | (port.to_be() as u32);
            if !entry.1.contains(&tok) {
                entry.1.push(tok);
            }
        }
        (IpProto::Udp, Some(port)) => {
            let tok = ((libc::IPPROTO_UDP as u32) << 16) | (port.to_be() as u32);
            if !entry.1.contains(&tok) {
                entry.1.push(tok);
            }
        }
        (IpProto::Any, Some(port)) => {
            for pr in [libc::IPPROTO_TCP as u32, libc::IPPROTO_UDP as u32] {
                let tok = (pr << 16) | (port.to_be() as u32);
                if !entry.1.contains(&tok) {
                    entry.1.push(tok);
                }
            }
        }
    }
}

fn propagate_lpm_v4_supernets(cidr_policies: &mut BTreeMap<(u8, u32), (u32, Vec<u32>)>) {
    let ordered_keys: Vec<(u8, u32)> = cidr_policies.keys().copied().collect();
    for i in 0..ordered_keys.len() {
        let (p_anc, ip_anc) = ordered_keys[i];
        let (anc_flags, anc_ports) = cidr_policies[&(p_anc, ip_anc)].clone();
        if (anc_flags & LPM_FLAG_DENY) != 0 {
            continue;
        }
        let mask_anc = ipv4_prefix_mask(p_anc);
        for &(p_child, ip_child) in &ordered_keys[i + 1..] {
            if p_child > p_anc && (ip_child & mask_anc) == ip_anc {
                if let Some(child_pol) = cidr_policies.get_mut(&(p_child, ip_child)) {
                    if (child_pol.0 & LPM_FLAG_DENY) != 0 {
                        continue;
                    }
                    child_pol.0 |= anc_flags;
                    for &tok in &anc_ports {
                        if !child_pol.1.contains(&tok) {
                            child_pol.1.push(tok);
                        }
                    }
                }
            }
        }
    }
}

fn propagate_lpm_v6_supernets(cidr_policies: &mut BTreeMap<(u8, u128), (u32, Vec<u32>)>) {
    let ordered_keys: Vec<(u8, u128)> = cidr_policies.keys().copied().collect();
    for i in 0..ordered_keys.len() {
        let (p_anc, ip_anc) = ordered_keys[i];
        let (anc_flags, anc_ports) = cidr_policies[&(p_anc, ip_anc)].clone();
        if (anc_flags & LPM_FLAG_DENY) != 0 {
            continue;
        }
        let mask_anc = ipv6_prefix_mask(p_anc);
        for &(p_child, ip_child) in &ordered_keys[i + 1..] {
            if p_child > p_anc && (ip_child & mask_anc) == ip_anc {
                if let Some(child_pol) = cidr_policies.get_mut(&(p_child, ip_child)) {
                    if (child_pol.0 & LPM_FLAG_DENY) != 0 {
                        continue;
                    }
                    child_pol.0 |= anc_flags;
                    for &tok in &anc_ports {
                        if !child_pol.1.contains(&tok) {
                            child_pol.1.push(tok);
                        }
                    }
                }
            }
        }
    }
}

/// Compile a [`CompiledFirewallPolicy`] into dual-stack IPv4 + IPv6 [`EbpfFirewallPlan`].
pub fn compile_ebpf_firewall_plan(policy: &CompiledFirewallPolicy) -> ApiResult<EbpfFirewallPlan> {
    let mut public_v4: BTreeMap<(u8, u32), (u32, Vec<u32>)> = BTreeMap::new();
    let mut private_v4: BTreeMap<(u8, u32), (u32, Vec<u32>)> = BTreeMap::new();
    let mut public_v6: BTreeMap<(u8, u128), (u32, Vec<u32>)> = BTreeMap::new();
    let mut private_v6: BTreeMap<(u8, u128), (u32, Vec<u32>)> = BTreeMap::new();

    for &(net_ip, prefix) in &PROTECTED_DENY_NETS_V4 {
        private_v4.insert((prefix, u32::from(net_ip)), (LPM_FLAG_DENY, Vec::new()));
    }
    for &(net_ip, prefix) in &PROTECTED_DENY_NETS_V6 {
        private_v6.insert((prefix, u128::from(net_ip)), (LPM_FLAG_DENY, Vec::new()));
    }

    for ep in policy
        .dns_rules
        .iter()
        .chain(policy.host_private_allow_rules.iter())
    {
        match parse_ip_cidr_parts(&ep.cidr)? {
            ParsedCidr::V4(net_ip, prefix) => {
                let target = if is_protected_cidr(net_ip, prefix) {
                    &mut private_v4
                } else {
                    &mut public_v4
                };
                insert_lpm_rule_entry(target.entry((prefix, u32::from(net_ip))).or_default(), ep);
            }
            ParsedCidr::V6(net_ip, prefix) => {
                let target = if is_protected_cidr_v6(net_ip, prefix) {
                    &mut private_v6
                } else {
                    &mut public_v6
                };
                insert_lpm_rule_entry(target.entry((prefix, u128::from(net_ip))).or_default(), ep);
            }
        }
    }

    for ep in &policy.allow_rules {
        match parse_ip_cidr_parts(&ep.cidr)? {
            ParsedCidr::V4(net_ip, prefix) => {
                insert_lpm_rule_entry(
                    public_v4.entry((prefix, u32::from(net_ip))).or_default(),
                    ep,
                );
            }
            ParsedCidr::V6(net_ip, prefix) => {
                insert_lpm_rule_entry(
                    public_v6.entry((prefix, u128::from(net_ip))).or_default(),
                    ep,
                );
            }
        }
    }

    propagate_lpm_v4_supernets(&mut public_v4);
    propagate_lpm_v4_supernets(&mut private_v4);
    propagate_lpm_v6_supernets(&mut public_v6);
    propagate_lpm_v6_supernets(&mut private_v6);

    let mut lpm_v4_policies = public_v4;
    for (k, v) in private_v4 {
        lpm_v4_policies.insert(k, v);
    }
    let mut lpm_v6_policies = public_v6;
    for (k, v) in private_v6 {
        lpm_v6_policies.insert(k, v);
    }

    Ok(EbpfFirewallPlan {
        lpm_v4_policies,
        lpm_v6_policies,
    })
}
