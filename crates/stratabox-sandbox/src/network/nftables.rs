//! Node-global one-time NAT masquerade initialization (`OnceLock`) and host per-TAP VM
//! `nftables` ruleset rendering.
//!
//! Container sandboxes enforce per-sandbox egress entirely inside the global cgroup v2 eBPF
//! `connect4`/`connect6`/`sendmsg4`/`sendmsg6` `HASH_OF_MAPS` programs with zero per-container
//! `nft` subprocesses.

use super::policy::{
    cidr_contains_ip, compile_firewall_policy, parse_ip_cidr_parts, EndpointRule, IpProto,
    ParsedCidr, ServiceEndpointRegistry,
};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use stratabox_proto::error::{ApiError, ApiResult};

fn format_nft_accept_rule(ep: &EndpointRule) -> String {
    let family = if ep.cidr.contains(':') { "ip6" } else { "ip" };
    match (ep.proto, ep.port) {
        (IpProto::Tcp, Some(port)) => {
            format!("\t\t{family} daddr {} tcp dport {} accept\n", ep.cidr, port)
        }
        (IpProto::Udp, Some(port)) => {
            format!("\t\t{family} daddr {} udp dport {} accept\n", ep.cidr, port)
        }
        (IpProto::Tcp, None) => {
            format!("\t\t{family} daddr {} meta l4proto tcp accept\n", ep.cidr)
        }
        (IpProto::Udp, None) => {
            format!("\t\t{family} daddr {} meta l4proto udp accept\n", ep.cidr)
        }
        (IpProto::Any, Some(port)) => {
            format!(
                "\t\t{family} daddr {} tcp dport {} accept\n\t\t{family} daddr {} udp dport {} accept\n",
                ep.cidr, port, ep.cidr, port
            )
        }
        (IpProto::Any, None) => {
            format!("\t\t{family} daddr {} accept\n", ep.cidr)
        }
    }
}

/// Render an atomic `nftables` script (`table inet stratabox_fw`).
pub fn render_nftables_ruleset(
    rules: &BTreeMap<String, bool>,
    custom_allowlist: &[String],
    registry: &ServiceEndpointRegistry,
) -> ApiResult<String> {
    render_nftables_ruleset_with_dns(rules, custom_allowlist, registry, &[])
}

/// Render an atomic `nftables` script (`table inet stratabox_fw`), auto-allowing UDP+TCP :53 to
/// `dns_servers` when egress is non-empty and hard-blocking IMDS/sibling/RFC1918/CGNAT SSRF.
pub fn render_nftables_ruleset_with_dns(
    rules: &BTreeMap<String, bool>,
    custom_allowlist: &[String],
    registry: &ServiceEndpointRegistry,
    dns_servers: &[String],
) -> ApiResult<String> {
    let policy = compile_firewall_policy(rules, custom_allowlist, registry, dns_servers)?;

    let mut script = String::from(
        "table inet stratabox_fw\n\
         flush table inet stratabox_fw\n\
         table inet stratabox_fw {\n\
         \tchain output {\n\
         \t\ttype filter hook output priority 0; policy drop;\n\
         \t\toifname \"lo\" accept\n\
         \t\tct direction reply accept\n\
         \t\tip daddr 169.254.0.0/16 drop\n\
         \t\tip6 daddr fe80::/10 drop\n\
         \t\tip6 daddr fc00::/7 drop\n",
    );

    for ep in &policy.dns_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }

    for ep in &policy.host_private_allow_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }

    for &cidr in &policy.deny_cidrs {
        if cidr != "169.254.0.0/16" {
            script.push_str(&format!("\t\tip daddr {cidr} drop\n"));
        }
    }

    for ep in &policy.allow_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }

    script.push_str(
        "\t\tmeta l4proto tcp reject with tcp reset\n\
         \t\treject with icmpx type admin-prohibited\n\
         \t}\n\
         }\n",
    );
    Ok(script)
}

/// Render a per-VM host-side `nftables` table (`table inet <table_name>`) filtering egress from
/// `<tap_ifname>` in both `input` and `forward`.
pub fn render_vm_tap_nftables_ruleset(
    table_name: &str,
    tap_ifname: &str,
    host_ip: Ipv4Addr,
    rules: &BTreeMap<String, bool>,
    custom_allowlist: &[String],
    registry: &ServiceEndpointRegistry,
    dns_servers: &[String],
) -> ApiResult<String> {
    let policy = compile_firewall_policy(rules, custom_allowlist, registry, dns_servers)?;

    let mut host_input_rules = Vec::new();
    for ep in policy
        .dns_rules
        .iter()
        .chain(policy.host_private_allow_rules.iter())
    {
        if let ParsedCidr::V4(net_ip, prefix) = parse_ip_cidr_parts(&ep.cidr)? {
            if prefix > 0 && cidr_contains_ip(net_ip, prefix, host_ip) {
                host_input_rules.push(ep.clone());
            }
        }
    }

    let mut specific_forward_rules = Vec::new();
    let mut wildcard_forward_rules = Vec::new();
    for ep in &policy.allow_rules {
        let prefix = match parse_ip_cidr_parts(&ep.cidr)? {
            ParsedCidr::V4(_, pfx) | ParsedCidr::V6(_, pfx) => pfx,
        };
        if prefix == 0 {
            wildcard_forward_rules.push(ep.clone());
        } else {
            specific_forward_rules.push(ep.clone());
        }
    }

    let mut script = format!(
        "table inet {table_name}\n\
         flush table inet {table_name}\n\
         table inet {table_name} {{\n\
         \tchain input {{\n\
         \t\ttype filter hook input priority -10; policy accept;\n\
         \t\tiifname != \"{tap_ifname}\" accept\n\
         \t\tct direction reply accept\n\
         \t\tip daddr 169.254.0.0/16 drop\n"
    );

    for ep in &host_input_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }

    script.push_str(
        "\t\tmeta l4proto tcp reject with tcp reset\n\
         \t\treject with icmpx type admin-prohibited\n\
         \t\tdrop\n\
         \t}\n\
         \tchain forward {\n\
         \t\ttype filter hook forward priority -10; policy accept;\n",
    );
    script.push_str(&format!("\t\tiifname != \"{tap_ifname}\" accept\n"));
    script.push_str("\t\tip daddr 169.254.0.0/16 drop\n");

    for ep in &policy.dns_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }

    for ep in &policy.host_private_allow_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }

    for &cidr in &policy.deny_cidrs {
        if cidr != "169.254.0.0/16" {
            script.push_str(&format!("\t\tip daddr {cidr} drop\n"));
        }
    }

    for ep in &specific_forward_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }
    for ep in &wildcard_forward_rules {
        script.push_str(&format_nft_accept_rule(ep));
    }

    script.push_str(
        "\t\tmeta l4proto tcp reject with tcp reset\n\
         \t\treject with icmpx type admin-prohibited\n\
         \t\tdrop\n\
         \t}\n\
         }\n",
    );

    Ok(script)
}

/// Apply an `nftables` script atomically in the host network namespace (`nft -f -`).
pub fn apply_nftables_host(nft_script: &str) -> ApiResult<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| ApiError::internal(format!("failed spawning nft: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(nft_script.as_bytes())
            .map_err(|e| ApiError::internal(format!("failed writing nft script to stdin: {e}")))?;
    }

    let out = child
        .wait_with_output()
        .map_err(|e| ApiError::internal(format!("failed waiting for nft: {e}")))?;
    if !out.status.success() {
        return Err(ApiError::internal(format!(
            "host nftables apply failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

static HOST_NAT_INIT: OnceLock<Result<(), String>> = OnceLock::new();

/// Idempotently install host-side IPv4 NAT (`table ip stratabox_nat`) + forward accept rules for
/// StrataBox's `10.233.0.0/16` sandbox subnet once per node via [`OnceLock`], ensuring zero
/// per-sandbox subprocess invocations across container setup and teardown.
pub fn ensure_host_nat_table() -> ApiResult<()> {
    let res = HOST_NAT_INIT.get_or_init(|| {
        if fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
            .map(|s| s.trim() != "1")
            .unwrap_or(false)
        {
            let _ = fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
        }

        let nat_script = "\
table ip stratabox_nat
flush table ip stratabox_nat
table ip stratabox_nat {
\tchain postrouting {
\t\ttype nat hook postrouting priority srcnat; policy accept;
\t\tip saddr 10.233.0.0/16 oifname != \"lo\" masquerade
\t}
\tchain forward {
\t\ttype filter hook forward priority -20; policy accept;
\t\tip saddr 10.233.0.0/16 ip daddr 169.254.0.0/16 drop
\t\tip saddr 10.233.0.0/16 ip daddr 10.233.0.0/16 drop
\t\tip saddr 10.233.0.0/16 accept
\t\tip daddr 10.233.0.0/16 ct state established,related accept
\t}
}
";
        apply_nftables_host(nat_script).map_err(|e| e.message)
    });

    match res {
        Ok(()) => Ok(()),
        Err(msg) => Err(ApiError::internal(msg.clone())),
    }
}

/// Retained for crate-level API backwards compatibility; per-container egress filtering is
/// enforced entirely by the node-global cgroup v2 eBPF `HASH_OF_MAPS` programs with zero
/// per-sandbox `nft` subprocesses.
pub fn apply_nftables_in_netns(_sandbox_pid: u32, _nft_script: &str) -> ApiResult<()> {
    Ok(())
}
