use super::*;
use crate::cgroup::CgroupLeaf;
use crate::network::policy::{
    compile_firewall_policy, parse_allowlist_entries, ServiceEndpointRegistry,
    PROTECTED_DENY_CIDRS_V6,
};

#[test]
fn ipv6_and_ipv4_mapped_policy_compilation_and_ssrf_protection() {
    let reg = ServiceEndpointRegistry::empty();
    let custom = vec![
        "[2606:4700:4700::1111]:443".to_string(),
        "https://[2001:4860:4860::8888]/dns-query".to_string(),
        "2620:fe::/48".to_string(),
        "fe80::1".to_string(),
        "[fd00:ec2::254]:80".to_string(),
        "[fd12:3456::1]:8080".to_string(),
        "[::ffff:169.254.169.254]:80".to_string(),
        "[::ffff:10.0.0.1]:443".to_string(),
        "[::ffff:93.184.216.34]:8443".to_string(),
    ];

    let policy = compile_firewall_policy(
        &BTreeMap::new(),
        &custom,
        &reg,
        &["2001:4860:4860::8844".into()],
    )
    .unwrap();
    let plan = compile_ebpf_firewall_plan(&policy).unwrap();

    for cidr in PROTECTED_DENY_CIDRS_V6 {
        assert!(
            plan.lpm_has_deny_cidr(cidr),
            "expected IPv6 protected deny CIDR {cidr} in LPM plan"
        );
    }

    assert!(plan.evaluate_v6(
        "2606:4700:4700::1111".parse().unwrap(),
        443,
        IpProto::Tcp
    ));
    assert!(!plan.evaluate_v6(
        "2606:4700:4700::1111".parse().unwrap(),
        80,
        IpProto::Tcp
    ));
    assert!(plan.evaluate_v6(
        "2001:4860:4860::8888".parse().unwrap(),
        443,
        IpProto::Tcp
    ));
    assert!(plan.evaluate_v6("2620:fe::9".parse().unwrap(), 853, IpProto::Tcp));
    assert!(plan.evaluate_v6(
        "2001:4860:4860::8844".parse().unwrap(),
        53,
        IpProto::Udp
    ));
    assert!(plan.evaluate(Ipv4Addr::new(93, 184, 216, 34), 8443, IpProto::Tcp));
    assert!(plan.evaluate_v6(
        "::ffff:93.184.216.34".parse().unwrap(),
        8443,
        IpProto::Tcp
    ));

    for denied_v6 in [
        "fe80::1",
        "fd00:ec2::254",
        "fd12:3456::1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
    ] {
        let ip6: Ipv6Addr = denied_v6.parse().unwrap();
        assert!(
            !policy.is_endpoint_allowed_v6(ip6, 80, IpProto::Tcp),
            "policy must deny {denied_v6}"
        );
        assert!(
            !plan.evaluate_v6(ip6, 80, IpProto::Tcp),
            "eBPF plan must deny {denied_v6}"
        );
        assert!(
            !plan.evaluate_v6(ip6, 443, IpProto::Tcp),
            "eBPF plan must deny {denied_v6}:443"
        );
    }

    assert!(reg.allow_private_cidr("fe80::/10").is_err());
    assert!(reg.allow_private_cidr("fd00:ec2::254/128").is_err());
    reg.allow_private_cidr("fd12:3456::/32").unwrap();

    let policy_priv = compile_firewall_policy(
        &BTreeMap::new(),
        &["[fd12:3456::1]:8080".to_string()],
        &reg,
        &[],
    )
    .unwrap();
    let plan_priv = compile_ebpf_firewall_plan(&policy_priv).unwrap();
    assert!(plan_priv.evaluate_v6("fd12:3456::1".parse().unwrap(), 8080, IpProto::Tcp));
    assert!(!plan_priv.evaluate_v6("fd12:3456::1".parse().unwrap(), 22, IpProto::Tcp));

    let p = parse_allowlist_entries("udp://[2001:db8::42]:5353").unwrap();
    assert_eq!(p, vec![EndpointRule::udp("2001:db8::42", 5353)]);
}

#[test]
fn unprivileged_fallback_gracefully_attaches_updates_and_detaches_on_non_cgroupfs() {
    let tmp = tempfile::tempdir().unwrap();
    let leaf_dir = tmp.path().join("sandbox-unpriv-1");
    std::fs::create_dir_all(&leaf_dir).unwrap();
    let leaf = CgroupLeaf::from_path(&leaf_dir);
    let reg = ServiceEndpointRegistry::empty();

    let fw = CgroupEbpfFirewall::attach(&leaf, &BTreeMap::new(), &[], &reg)
        .expect("graceful fallback attach on tmpfs");
    assert!(!fw.is_kernel_enforced());
    assert_eq!(fw.active_generation(), 1);
    assert!(!fw
        .current_plan()
        .evaluate(Ipv4Addr::new(93, 184, 216, 34), 443, IpProto::Tcp));

    fw.update_rules(
        &BTreeMap::new(),
        &[
            "93.184.216.34:443".into(),
            "[2606:4700:4700::1111]:443".into(),
        ],
        &reg,
    )
    .expect("graceful fallback update_rules");
    assert_eq!(fw.active_generation(), 2);
    assert!(fw
        .current_plan()
        .evaluate(Ipv4Addr::new(93, 184, 216, 34), 443, IpProto::Tcp));
    assert!(fw.current_plan().evaluate_v6(
        "2606:4700:4700::1111".parse().unwrap(),
        443,
        IpProto::Tcp
    ));

    fw.detach();
}
