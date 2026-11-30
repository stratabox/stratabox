//! Crate-level unit tests for `stratabox-sandbox`.

mod security_regressions;

use super::*;
use stratabox_proto::constants::XFS_IOC_SWAPEXT_CMD;

#[test]
fn nftables_ruleset_generation_and_cidr_normalization() {
    let reg = ServiceEndpointRegistry::empty();
    reg.register_service("pypi", vec![EndpointRule::tcp("151.101.129.140/16", 443)]);
    reg.register_service("npm", vec![EndpointRule::tcp("104.16.0.0/12", 443)]);
    reg.allow_private_cidr("10.233.0.1/32").unwrap();
    reg.allow_private_cidr("10.0.0.53/32").unwrap();

    let mut rules = BTreeMap::new();
    rules.insert("pypi".into(), true);
    rules.insert("npm".into(), false);
    let custom = vec![
        "http://10.233.0.1:18080/api".into(),
        "udp://10.0.0.53:53".into(),
    ];

    let script = render_nftables_ruleset(&rules, &custom, &reg).unwrap();
    assert!(script.contains("table inet stratabox_fw"));
    assert!(script.contains("oifname \"lo\" accept"));
    assert!(script.contains("ct direction reply accept"));
    assert!(script.contains("ip daddr 151.101.0.0/16 tcp dport 443 accept"));
    assert!(!script.contains("104.16.0.0/12"));
    assert!(script.contains("ip daddr 10.233.0.1 tcp dport 18080 accept"));
    assert!(script.contains("ip daddr 10.0.0.53 udp dport 53 accept"));
    assert!(script.contains("policy drop;"));
}

#[test]
fn seccomp_bpf_program_contains_xfs_swapext_and_bounds() {
    let prog = build_container_seccomp_bpf();
    assert!(prog.len() > 25 && prog.len() < 100);
    assert!(prog.iter().any(|f| f.k == XFS_IOC_SWAPEXT_CMD as u32));
    assert_eq!(prog[prog.len() - 2].k, 0x7fff_0000);
    assert_eq!(prog[prog.len() - 1].k, 0x0005_0000 | (libc::EPERM as u32));
}

#[test]
fn cpio_newc_builder_produces_aligned_archive() {
    let mut b = CpioInitramfsBuilder::new();
    b.add_dir_all("/bin", 0o755);
    b.add_file("/init", 0o755, b"#!/bin/sh\nexit 0\n");
    b.add_symlink("/bin/sh", "/bin/busybox");
    let bytes = b.finish();
    assert_eq!(&bytes[..6], b"070701");
    assert_eq!(bytes.len() % 512, 0);
    assert!(String::from_utf8_lossy(&bytes).contains("TRAILER!!!"));
}

#[test]
fn cgroup_fractional_cpu_millicores_quota_calculation() {
    let half = CgroupLimits {
        memory_limit_mb: 512,
        cpu_cores_limit: 1,
        cpu_millicores: Some(500),
        pids_max: 128,
        qos_class: stratabox_proto::models::QoSClass::BE,
    };
    assert_eq!(half.effective_cpu_quota_us(), 50_000);

    let two_half = CgroupLimits {
        cpu_cores_limit: 3,
        cpu_millicores: Some(2_500),
        ..half.clone()
    };
    assert_eq!(two_half.effective_cpu_quota_us(), 250_000);

    let tiny = CgroupLimits {
        cpu_millicores: Some(1),
        ..half.clone()
    };
    assert_eq!(tiny.effective_cpu_quota_us(), 1_000);

    let integer_fallback = CgroupLimits {
        cpu_cores_limit: 4,
        cpu_millicores: None,
        ..half
    };
    assert_eq!(integer_fallback.effective_cpu_quota_us(), 400_000);
}

#[test]
fn dns_resolution_and_auto_port53_rule_gating() {
    let explicit = resolve_default_dns_servers(&[
        "8.8.4.4".into(),
        "not-an-ip".into(),
        "1.1.1.1".into(),
        "8.8.4.4".into(),
    ]);
    assert_eq!(explicit, vec!["8.8.4.4", "1.1.1.1"]);

    let defaults = resolve_default_dns_servers(&[]);
    assert!(!defaults.is_empty());
    for ns in &defaults {
        let ip: std::net::Ipv4Addr = ns.parse().expect("valid IPv4 DNS server");
        assert!(!ip.is_loopback(), "must not return loopback DNS {ip}");
    }

    let reg = ServiceEndpointRegistry::empty();
    let empty =
        compile_endpoint_rules_with_dns(&BTreeMap::new(), &[], &reg, &["8.8.8.8".into()]).unwrap();
    assert!(empty.is_empty());

    let mut disabled = BTreeMap::new();
    disabled.insert("pypi".into(), false);
    let still_empty =
        compile_endpoint_rules_with_dns(&disabled, &[], &reg, &["8.8.8.8".into()]).unwrap();
    assert!(still_empty.is_empty());

    let allowed = compile_endpoint_rules_with_dns(
        &BTreeMap::new(),
        &["93.184.216.34:443".into()],
        &reg,
        &["1.1.1.1".into()],
    )
    .unwrap();
    assert!(allowed.contains(&EndpointRule::tcp("93.184.216.34", 443)));
    assert!(allowed.contains(&EndpointRule::udp("1.1.1.1", 53)));
    assert!(allowed.contains(&EndpointRule::tcp("1.1.1.1", 53)));
}

#[test]
fn vm_tap_nftables_ruleset_blocks_host_under_wildcard_and_isolates_siblings() {
    let reg = ServiceEndpointRegistry::empty();
    let host_ip = std::net::Ipv4Addr::new(10, 233, 0, 1);

    let off = render_vm_tap_nftables_ruleset(
        "stratabox_vm_dt1_1",
        "dt1_1",
        host_ip,
        &BTreeMap::new(),
        &[],
        &reg,
        &["1.1.1.1".into()],
    )
    .unwrap();
    assert!(off.contains("iifname != \"dt1_1\" accept"));
    assert!(!off.contains("1.1.1.1"));
    assert!(!off.contains("0.0.0.0/0"));

    let pub_script = render_vm_tap_nftables_ruleset(
        "stratabox_vm_dt1_1",
        "dt1_1",
        host_ip,
        &BTreeMap::new(),
        &["0.0.0.0/0".into()],
        &reg,
        &["1.1.1.1".into()],
    )
    .unwrap();
    let (input_part, forward_part) = pub_script
        .split_once("chain forward")
        .expect("has forward chain");
    assert!(!input_part.contains("0.0.0.0/0"));
    assert!(forward_part.contains("ip daddr 1.1.1.1 udp dport 53 accept"));
    assert!(forward_part.contains("ip daddr 10.233.0.0/16 drop"));
    assert!(forward_part.contains("ip daddr 0.0.0.0/0 accept"));
    assert!(!forward_part.contains("ct state established"));

    let host_denied = render_vm_tap_nftables_ruleset(
        "stratabox_vm_dt1_1",
        "dt1_1",
        host_ip,
        &BTreeMap::new(),
        &["10.233.0.1:18080".into()],
        &reg,
        &["1.1.1.1".into()],
    )
    .unwrap();
    let (in_denied, _) = host_denied.split_once("chain forward").unwrap();
    assert!(!in_denied.contains("ip daddr 10.233.0.1 tcp dport 18080 accept"));

    reg.allow_private_cidr("10.233.0.1/32").unwrap();
    let host_allow = render_vm_tap_nftables_ruleset(
        "stratabox_vm_dt1_1",
        "dt1_1",
        host_ip,
        &BTreeMap::new(),
        &["10.233.0.1:18080".into()],
        &reg,
        &["1.1.1.1".into()],
    )
    .unwrap();
    let (in2, _) = host_allow.split_once("chain forward").unwrap();
    assert!(in2.contains("ip daddr 10.233.0.1 tcp dport 18080 accept"));
}

#[test]
fn vm_sandbox_overlay_cpio_packs_env_net_and_resolv() {
    let mut env = BTreeMap::new();
    env.insert("STRATABOX_OCI_WORKDIR".into(), "/testbed".into());
    env.insert("API_KEY".into(), "val'with\"quotes".into());
    let tap = SandboxTapLink {
        host_ifname: "dt1_1".into(),
        host_ip: std::net::Ipv4Addr::new(10, 233, 0, 5),
        guest_ip: std::net::Ipv4Addr::new(10, 233, 0, 6),
        guest_mac: "06:00:0a:e9:00:06".into(),
        nft_table: "stratabox_vm_dt1_1".into(),
    };
    let bytes =
        build_vm_sandbox_overlay_cpio(&env, Some(&tap), &["1.1.1.1".into(), "8.8.8.8".into()])
            .unwrap();
    assert_eq!(&bytes[..6], b"070701");
    assert_eq!(bytes.len() % 512, 0);
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains(".stratabox/env"));
    assert!(text.contains("STRATABOX_OCI_WORKDIR"));
    assert!(text.contains("/testbed"));
    assert!(text.contains(".stratabox/net.env"));
    assert!(text.contains("STRATABOX_GUEST_IP=10.233.0.6"));
    assert!(text.contains("STRATABOX_GATEWAY_IP=10.233.0.5"));
    assert!(text.contains(".stratabox/resolv.conf"));
    assert!(text.contains("nameserver 1.1.1.1\nnameserver 8.8.8.8\n"));

    let empty_env_bytes =
        build_vm_sandbox_overlay_cpio(&BTreeMap::new(), None, &["1.1.1.1".into()]).unwrap();
    let empty_text = String::from_utf8_lossy(&empty_env_bytes);
    assert!(!empty_text.contains(".stratabox/env"));
    assert!(!empty_text.contains(".stratabox/net.env"));
    assert!(empty_text.contains(".stratabox/resolv.conf"));
}

#[test]
fn fncall_env_wrapper_and_workspace_output_collector() {
    let mut env = BTreeMap::new();
    env.insert("FOO".into(), "bar'baz".into());
    env.insert("BAD-NAME".into(), "ignored".into());
    let wrapper = fncall::render_fncall_env_wrapper(&env, "/tmp/.stratabox_long_cmd.sh");
    assert!(wrapper.contains("export FOO='bar'\\''baz'\n"));
    assert!(!wrapper.contains("BAD-NAME"));
    assert!(wrapper.ends_with("exec /bin/sh /tmp/.stratabox_long_cmd.sh\n"));

    let tmp = tempfile::tempdir().unwrap();
    let ws = tmp.path();
    std::fs::create_dir_all(ws.join("sub")).unwrap();
    std::fs::write(ws.join("a.txt"), b"hello").unwrap();
    std::fs::write(ws.join("sub/b.bin"), b"world123").unwrap();
    std::fs::write(ws.join("too_big.bin"), vec![0u8; 64]).unwrap();
    #[cfg(unix)]
    let _ = std::os::unix::fs::symlink(ws.join("a.txt"), ws.join("link.txt"));

    let collected = fncall::collect_workspace_output_files(ws, 20);
    assert_eq!(collected.len(), 2);
    assert!(collected.contains_key("a.txt"));
    assert!(collected.contains_key("sub/b.bin"));
    assert!(!collected.contains_key("too_big.bin"));
    assert!(!collected.contains_key("link.txt"));
}

fn build_synthetic_elf64_binary(with_interp: bool, with_dt_needed: bool) -> Vec<u8> {
    let mut phdrs = Vec::new();
    let mut payload = Vec::new();
    let mut ph_count = 0u16;
    let payload_base = 256u64;

    if with_interp {
        let interp = b"/lib64/ld-linux-x86-64.so.2\0";
        let off = payload_base + payload.len() as u64;
        payload.extend_from_slice(interp);
        let mut ph = [0u8; 56];
        ph[0..4].copy_from_slice(&3u32.to_le_bytes());
        ph[8..16].copy_from_slice(&off.to_le_bytes());
        ph[32..40].copy_from_slice(&(interp.len() as u64).to_le_bytes());
        phdrs.extend_from_slice(&ph);
        ph_count += 1;
    }

    let dyn_off = payload_base + payload.len() as u64;
    let mut dyn_entries = Vec::new();
    if with_dt_needed {
        dyn_entries.extend_from_slice(&1i64.to_le_bytes());
        dyn_entries.extend_from_slice(&1u64.to_le_bytes());
    } else {
        dyn_entries.extend_from_slice(&7i64.to_le_bytes());
        dyn_entries.extend_from_slice(&0x1000u64.to_le_bytes());
    }
    dyn_entries.extend_from_slice(&0i64.to_le_bytes());
    dyn_entries.extend_from_slice(&0u64.to_le_bytes());
    payload.extend_from_slice(&dyn_entries);

    let mut dyn_ph = [0u8; 56];
    dyn_ph[0..4].copy_from_slice(&2u32.to_le_bytes());
    dyn_ph[8..16].copy_from_slice(&dyn_off.to_le_bytes());
    dyn_ph[32..40].copy_from_slice(&(dyn_entries.len() as u64).to_le_bytes());
    phdrs.extend_from_slice(&dyn_ph);
    ph_count += 1;

    let mut img = vec![0u8; payload_base as usize];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2;
    img[5] = 1;
    img[6] = 1;
    img[32..40].copy_from_slice(&64u64.to_le_bytes());
    img[54..56].copy_from_slice(&56u16.to_le_bytes());
    img[56..58].copy_from_slice(&ph_count.to_le_bytes());
    img[64..64 + phdrs.len()].copy_from_slice(&phdrs);
    img.extend_from_slice(&payload);
    img
}

#[test]
fn resolve_agent_binary_prefers_static_musl_over_dynamic_sibling() {
    let tmp = tempfile::tempdir().unwrap();
    let target_dir = tmp.path().join("target");
    let rel_dir = target_dir.join("release");
    let musl_rel_dir = target_dir.join(STATIC_AGENT_TARGET_TRIPLE).join("release");
    let cargo_out_dir = target_dir
        .join("debug")
        .join("build")
        .join("stratabox-sandbox")
        .join("abcdef1234")
        .join("out");
    std::fs::create_dir_all(&rel_dir).unwrap();
    std::fs::create_dir_all(&musl_rel_dir).unwrap();
    std::fs::create_dir_all(&cargo_out_dir).unwrap();

    let dynamic_elf = build_synthetic_elf64_binary(true, true);
    let dt_needed_only_elf = build_synthetic_elf64_binary(false, true);
    let static_pie_elf = build_synthetic_elf64_binary(false, false);

    let dyn_sibling = rel_dir.join("stratabox-agent");
    let dt_needed_bin = tmp.path().join("dt-needed-agent");
    let musl_static = musl_rel_dir.join("stratabox-agent");
    let fake_exe = rel_dir.join("my-direct-caller");
    let fake_cargo_out_exe = cargo_out_dir.join("my-test-bin");
    std::fs::write(&dyn_sibling, &dynamic_elf).unwrap();
    std::fs::write(&dt_needed_bin, &dt_needed_only_elf).unwrap();
    std::fs::write(&musl_static, &static_pie_elf).unwrap();
    std::fs::write(&fake_exe, &dynamic_elf).unwrap();
    std::fs::write(&fake_cargo_out_exe, &dynamic_elf).unwrap();

    assert!(!is_static_elf_binary(&dyn_sibling));
    assert!(!is_static_elf_binary(&dt_needed_bin));
    assert!(is_static_elf_binary(&musl_static));

    let picked =
        resolve_agent_binary_with_ctx(None, None, None, Some(&fake_exe), None, None, false)
            .unwrap();
    assert_eq!(picked, musl_static);

    let picked_out = resolve_agent_binary_with_ctx(
        None,
        None,
        None,
        Some(&fake_cargo_out_exe),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(picked_out, musl_static);

    let explicit = resolve_agent_binary_with_ctx(
        Some(&dyn_sibling),
        Some(&musl_static),
        None,
        Some(&fake_exe),
        None,
        None,
        false,
    )
    .unwrap();
    assert_eq!(explicit, dyn_sibling);

    let missing_explicit = resolve_agent_binary_with_ctx(
        Some(&tmp.path().join("does-not-exist")),
        None,
        None,
        Some(&fake_exe),
        None,
        None,
        false,
    );
    assert!(missing_explicit.is_err());

    let dist_dir = tmp.path().join("dist/bin");
    std::fs::create_dir_all(&dist_dir).unwrap();
    let dist_exe = dist_dir.join("app");
    let dist_agent = dist_dir.join("stratabox-agent");
    std::fs::write(&dist_exe, &dynamic_elf).unwrap();
    std::fs::write(&dist_agent, &static_pie_elf).unwrap();
    let picked_dist =
        resolve_agent_binary_with_ctx(None, None, None, Some(&dist_exe), None, None, false)
            .unwrap();
    assert_eq!(picked_dist, dist_agent);

    std::fs::remove_file(&musl_static).unwrap();
    let fallback =
        resolve_agent_binary_with_ctx(None, None, None, Some(&fake_exe), None, None, false)
            .unwrap();
    assert_eq!(fallback, dyn_sibling);
}
