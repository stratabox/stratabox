//! Security, SSRF/IMDS firewall, symlink-escape, VMA chunking, and PIDs/env sanitization tests.

use crate::*;

#[test]
fn sanitize_and_create_init_dirs_rejects_traversal_and_symlink_escapes() {
    use std::os::unix::fs::PermissionsExt;

    assert_eq!(sanitize_init_dir("/logs/agent"), Some("/logs/agent".into()));
    assert_eq!(
        sanitize_init_dir("//artifacts///sub/"),
        Some("/artifacts/sub".into())
    );
    assert_eq!(sanitize_init_dir(""), None);
    assert_eq!(sanitize_init_dir("/"), None);
    assert_eq!(sanitize_init_dir("relative/path"), None);
    assert_eq!(sanitize_init_dir("../escape"), None);
    assert_eq!(sanitize_init_dir("/logs/../../etc/evil"), None);
    assert_eq!(sanitize_init_dir("/logs\0bad"), None);
    assert_eq!(sanitize_init_dir("/logs\n/evil"), None);
    assert_eq!(sanitize_init_dir("/.stratabox/hijack"), None);
    assert_eq!(sanitize_init_dir("/proc/fake"), None);
    assert_eq!(sanitize_init_dir("/sys/fake"), None);
    assert_eq!(sanitize_init_dir("/dev/fake"), None);

    let tmp = tempfile::tempdir().unwrap();
    let merged = tmp.path().join("merged");
    let outside = tmp.path().join("host_outside");
    std::fs::create_dir_all(&merged).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, merged.join("sym_escape")).unwrap();

    let requested = vec![
        "/logs/agent".into(),
        "/logs/verifier".into(),
        "/artifacts".into(),
        "/logs/agent".into(),
        "../host_pwn".into(),
        "/logs/../../host_pwn2".into(),
        "/sym_escape/pwned".into(),
        "relative/ignored".into(),
    ];
    create_init_dirs_in_rootfs(&merged, &requested).unwrap();

    for rel in ["logs/agent", "logs/verifier", "artifacts"] {
        let p = merged.join(rel);
        assert!(p.is_dir(), "expected {} to be created", p.display());
        assert_eq!(
            std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o755
        );
    }
    assert!(!tmp.path().join("host_pwn").exists());
    assert!(!tmp.path().join("host_pwn2").exists());
    assert!(
        !outside.join("pwned").exists(),
        "symlink inside merged_dir must never be followed onto host"
    );

    let overlay = build_vm_sandbox_overlay_cpio_with_init_dirs(
        &BTreeMap::new(),
        None,
        &["1.1.1.1".into()],
        &requested,
    )
    .unwrap();
    let overlay_text = String::from_utf8_lossy(&overlay);
    assert!(overlay_text.contains(".stratabox/init_dirs"));
    assert!(overlay_text.contains("/logs/agent\n/logs/verifier\n/artifacts\n"));
    assert!(!overlay_text.contains("host_pwn"));
    assert!(!overlay_text.contains("relative/ignored"));
}

#[test]
fn prepare_rootfs_resolv_conf_target_blocks_etc_symlink_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let outside = tmp.path().join("host_etc_outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("resolv.conf"), b"nameserver 9.9.9.9\n").unwrap();

    let merged_sym_etc = tmp.path().join("merged_sym_etc");
    std::fs::create_dir_all(&merged_sym_etc).unwrap();
    std::os::unix::fs::symlink(&outside, merged_sym_etc.join("etc")).unwrap();

    let res = container::prepare_rootfs_resolv_conf_target(&merged_sym_etc);
    assert!(
        res.is_none(),
        "expected symlinked /etc escape to be rejected"
    );
    assert_eq!(
        std::fs::read_to_string(outside.join("resolv.conf")).unwrap(),
        "nameserver 9.9.9.9\n",
        "host target outside merged_dir must remain untouched"
    );

    let merged_real_etc = tmp.path().join("merged_real_etc");
    std::fs::create_dir_all(merged_real_etc.join("etc")).unwrap();
    let outside_secret = outside.join("secret.conf");
    std::fs::write(&outside_secret, b"TOP_SECRET\n").unwrap();
    std::os::unix::fs::symlink(&outside_secret, merged_real_etc.join("etc/resolv.conf")).unwrap();

    let target = container::prepare_rootfs_resolv_conf_target(&merged_real_etc).unwrap();
    let target_meta = std::fs::symlink_metadata(&target).unwrap();
    assert!(
        target_meta.file_type().is_file() && !target_meta.file_type().is_symlink(),
        "expected symlink to be replaced by an isolated regular file"
    );
    std::fs::write(&target, b"nameserver 1.1.1.1\n").unwrap();
    assert_eq!(
        std::fs::read_to_string(&outside_secret).unwrap(),
        "TOP_SECRET\n",
        "unlinking resolv.conf symlink must protect host target from overwrite"
    );
}

#[test]
fn parse_process_vmas_splits_mappings_larger_than_64mib() {
    let maps = "\
7f0000000000-7f000a000000 rw-p 00000000 00:00 0                          [heap]
7fff00000000-7fff00002000 r-xp 00000000 00:00 0                          [vdso]
7f1000000000-7f1000004000 r--s 00000000 00:06 42                         /dev/zero
";
    let chunks = reclaim::parse_process_vmas_from_maps(maps, true);
    let mib = 1024 * 1024;
    assert_eq!(
        chunks,
        vec![
            (0x7f00_0000_0000, 64 * mib),
            (0x7f00_0400_0000, 64 * mib),
            (0x7f00_0800_0000, 32 * mib),
        ]
    );
}

#[test]
fn point_to_point_subnet_allocator_tracks_and_releases_active_slots() {
    let (slot1, host1, peer1) = network::allocate_point_to_point_subnet().unwrap();
    let (slot2, host2, peer2) = network::allocate_point_to_point_subnet().unwrap();
    assert_ne!(slot1, slot2);
    assert_ne!(host1, host2);
    assert_ne!(peer1, peer2);
    assert_eq!(u32::from(peer1), u32::from(host1) + 1);
    assert_eq!(u32::from(peer2), u32::from(host2) + 1);

    network::release_point_to_point_subnet_for_ip(host1);
    network::release_point_to_point_subnet_for_ip(peer2);
}

#[test]
fn gap_p0_04_wildcard_allowlist_blocks_imds_sibling_rfc1918_cgnat_and_preserves_dns_loopback() {
    use std::net::Ipv4Addr;

    let reg = ServiceEndpointRegistry::empty();
    let wildcard = vec!["0.0.0.0/0".to_string()];
    let dns = vec!["1.1.1.1".to_string(), "10.0.0.53".to_string()];

    let policy = compile_firewall_policy(&BTreeMap::new(), &wildcard, &reg, &dns).unwrap();
    for cidr in PROTECTED_DENY_CIDRS_V4 {
        assert!(
            policy.deny_cidrs.contains(cidr),
            "missing protected deny CIDR {cidr}"
        );
    }
    let flat = compile_endpoint_rules_with_dns(&BTreeMap::new(), &wildcard, &reg, &dns).unwrap();
    assert!(flat.contains(&EndpointRule::udp("1.1.1.1", 53)));
    assert!(flat.contains(&EndpointRule::tcp("1.1.1.1", 53)));
    assert!(flat.contains(&EndpointRule::udp("10.0.0.53", 53)));
    assert!(flat.contains(&EndpointRule::tcp("10.0.0.53", 53)));

    for (ip, port, proto) in [
        (Ipv4Addr::new(169, 254, 169, 254), 80, IpProto::Tcp),
        (Ipv4Addr::new(169, 254, 169, 254), 53, IpProto::Udp),
        (Ipv4Addr::new(169, 254, 0, 1), 443, IpProto::Tcp),
        (Ipv4Addr::new(10, 233, 0, 6), 8080, IpProto::Tcp),
        (Ipv4Addr::new(10, 0, 0, 1), 443, IpProto::Tcp),
        (Ipv4Addr::new(10, 0, 0, 53), 80, IpProto::Tcp),
        (Ipv4Addr::new(172, 16, 0, 1), 80, IpProto::Tcp),
        (Ipv4Addr::new(172, 31, 255, 254), 443, IpProto::Tcp),
        (Ipv4Addr::new(192, 168, 1, 1), 80, IpProto::Tcp),
        (Ipv4Addr::new(100, 64, 0, 1), 80, IpProto::Tcp),
        (Ipv4Addr::new(100, 100, 100, 200), 80, IpProto::Tcp),
    ] {
        assert!(
            !policy.is_endpoint_allowed(ip, port, proto),
            "policy must deny {ip}:{port} ({proto:?}) under 0.0.0.0/0"
        );
    }

    for (ip, port, proto) in [
        (Ipv4Addr::new(127, 0, 0, 1), 18999, IpProto::Tcp),
        (Ipv4Addr::new(1, 1, 1, 1), 53, IpProto::Udp),
        (Ipv4Addr::new(1, 1, 1, 1), 53, IpProto::Tcp),
        (Ipv4Addr::new(10, 0, 0, 53), 53, IpProto::Udp),
        (Ipv4Addr::new(10, 0, 0, 53), 53, IpProto::Tcp),
        (Ipv4Addr::new(93, 184, 216, 34), 443, IpProto::Tcp),
        (Ipv4Addr::new(172, 32, 0, 1), 443, IpProto::Tcp),
        (Ipv4Addr::new(100, 128, 0, 1), 443, IpProto::Tcp),
    ] {
        assert!(
            policy.is_endpoint_allowed(ip, port, proto),
            "policy must allow {ip}:{port} ({proto:?}) under 0.0.0.0/0"
        );
    }

    let ebpf_plan = compile_ebpf_firewall_plan(&policy).unwrap();
    for cidr in PROTECTED_DENY_CIDRS_V4 {
        assert!(
            ebpf_plan.lpm_has_deny_cidr(cidr),
            "eBPF LPM plan must explicitly deny {cidr}"
        );
    }
    for (ip, port, proto) in [
        (Ipv4Addr::new(169, 254, 169, 254), 80, IpProto::Tcp),
        (Ipv4Addr::new(10, 233, 0, 6), 8080, IpProto::Tcp),
        (Ipv4Addr::new(10, 0, 0, 1), 443, IpProto::Tcp),
        (Ipv4Addr::new(10, 0, 0, 53), 80, IpProto::Tcp),
        (Ipv4Addr::new(172, 16, 0, 1), 80, IpProto::Tcp),
        (Ipv4Addr::new(192, 168, 1, 1), 80, IpProto::Tcp),
        (Ipv4Addr::new(100, 100, 100, 200), 80, IpProto::Tcp),
    ] {
        assert!(
            !ebpf_plan.evaluate(ip, port, proto),
            "eBPF plan must deny {ip}:{port} ({proto:?}) under 0.0.0.0/0"
        );
    }
    for (ip, port, proto) in [
        (Ipv4Addr::new(127, 0, 0, 1), 18999, IpProto::Tcp),
        (Ipv4Addr::new(10, 0, 0, 53), 53, IpProto::Udp),
        (Ipv4Addr::new(10, 0, 0, 53), 53, IpProto::Tcp),
        (Ipv4Addr::new(1, 1, 1, 1), 53, IpProto::Udp),
        (Ipv4Addr::new(93, 184, 216, 34), 443, IpProto::Tcp),
        (Ipv4Addr::new(172, 32, 0, 1), 443, IpProto::Tcp),
    ] {
        assert!(
            ebpf_plan.evaluate(ip, port, proto),
            "eBPF plan must allow {ip}:{port} ({proto:?}) under 0.0.0.0/0"
        );
    }
    let ebpf_prog = build_cgroup_sock_addr_ebpf(1, 2, 3);
    let imds_imm = i32::from(u16::from_ne_bytes([169, 254]));
    assert!(
        ebpf_prog.iter().any(|i| i.imm == imds_imm),
        "eBPF bytecode must hardcode 169.254.0.0/16 IMDS deny"
    );

    let ctr_nft =
        render_nftables_ruleset_with_dns(&BTreeMap::new(), &wildcard, &reg, &dns).unwrap();
    let ctr_allow_pos = ctr_nft
        .find("ip daddr 0.0.0.0/0 accept")
        .expect("wildcard accept in container nftables");
    let ctr_dns_pos = ctr_nft
        .find("ip daddr 10.0.0.53 udp dport 53 accept")
        .expect("internal DNS :53 accept in container nftables");
    let ctr_rfc1918_10_pos = ctr_nft
        .find("ip daddr 10.0.0.0/8 drop")
        .expect("10.0.0.0/8 drop in container nftables");
    assert!(
        ctr_dns_pos < ctr_rfc1918_10_pos,
        "internal DNS :53 rule must precede 10.0.0.0/8 drop:\n{ctr_nft}"
    );
    for cidr in PROTECTED_DENY_CIDRS_V4 {
        let needle = format!("ip daddr {cidr} drop");
        let drop_pos = ctr_nft
            .find(&needle)
            .unwrap_or_else(|| panic!("missing '{needle}' in container nftables:\n{ctr_nft}"));
        assert!(
            drop_pos < ctr_allow_pos,
            "container nftables '{needle}' must appear BEFORE 0.0.0.0/0 accept:\n{ctr_nft}"
        );
    }

    let vm_nft = render_vm_tap_nftables_ruleset(
        "stratabox_vm_dt9_1",
        "dt9_1",
        Ipv4Addr::new(10, 233, 0, 1),
        &BTreeMap::new(),
        &wildcard,
        &reg,
        &dns,
    )
    .unwrap();
    let (vm_input, vm_forward) = vm_nft.split_once("chain forward").unwrap();
    assert!(vm_input.contains("ip daddr 169.254.0.0/16 drop"));
    assert!(!vm_input.contains("0.0.0.0/0"));

    let vm_allow_pos = vm_forward
        .find("ip daddr 0.0.0.0/0 accept")
        .expect("wildcard accept in VM forward chain");
    let vm_dns_pos = vm_forward
        .find("ip daddr 10.0.0.53 udp dport 53 accept")
        .expect("internal DNS :53 accept in VM forward chain");
    let vm_rfc1918_10_pos = vm_forward
        .find("ip daddr 10.0.0.0/8 drop")
        .expect("10.0.0.0/8 drop in VM forward chain");
    assert!(vm_dns_pos < vm_rfc1918_10_pos);
    for cidr in PROTECTED_DENY_CIDRS_V4 {
        let needle = format!("ip daddr {cidr} drop");
        let drop_pos = vm_forward
            .find(&needle)
            .unwrap_or_else(|| panic!("missing '{needle}' in VM forward chain:\n{vm_forward}"));
        assert!(
            drop_pos < vm_allow_pos,
            "VM forward '{needle}' must appear BEFORE 0.0.0.0/0 accept:\n{vm_forward}"
        );
    }

    let split_bypass = vec![
        "0.0.0.0/1".to_string(),
        "128.0.0.0/1".to_string(),
        "169.0.0.0/8".to_string(),
        "10.0.0.0/7".to_string(),
    ];
    let split_policy =
        compile_firewall_policy(&BTreeMap::new(), &split_bypass, &reg, &["1.1.1.1".into()])
            .unwrap();
    let split_ebpf = compile_ebpf_firewall_plan(&split_policy).unwrap();
    assert!(!split_ebpf.evaluate(Ipv4Addr::new(169, 254, 169, 254), 80, IpProto::Tcp));
    assert!(!split_ebpf.evaluate(Ipv4Addr::new(10, 233, 0, 6), 80, IpProto::Tcp));
    assert!(!split_ebpf.evaluate(Ipv4Addr::new(10, 0, 0, 1), 80, IpProto::Tcp));
    assert!(split_ebpf.evaluate(Ipv4Addr::new(93, 184, 216, 34), 443, IpProto::Tcp));

    let direct_private = vec![
        "169.254.169.254:80".to_string(),
        "10.233.0.6:8080".to_string(),
        "10.0.0.1:443".to_string(),
        "172.16.0.1:80".to_string(),
        "192.168.1.1:80".to_string(),
        "100.100.100.200:80".to_string(),
    ];
    let compiled_private = compile_endpoint_rules_with_dns(
        &BTreeMap::new(),
        &direct_private,
        &reg,
        &["1.1.1.1".into()],
    )
    .unwrap();
    assert!(
        compiled_private.is_empty(),
        "private-only tenant allowlist must compile to empty (zero egress, zero DNS): {compiled_private:?}"
    );

    let evil_dns = compile_endpoint_rules_with_dns(
        &BTreeMap::new(),
        &wildcard,
        &reg,
        &["169.254.169.254".into(), "10.233.0.6".into()],
    )
    .unwrap();
    assert!(!evil_dns.iter().any(|r| r.cidr.contains("169.254")));
    assert!(!evil_dns.iter().any(|r| r.cidr.contains("10.233")));

    assert!(reg.allow_private_cidr("169.254.0.0/16").is_err());
    assert!(reg.allow_private_cidr("169.254.169.254/32").is_err());
    assert!(reg.allow_private_cidr("0.0.0.0/0").is_err());

    let svc_reg = ServiceEndpointRegistry::empty();
    svc_reg.register_service("pypi", vec![EndpointRule::tcp("10.233.0.0/16", 19991)]);
    let svc_rules = BTreeMap::from([("pypi".to_string(), true)]);
    let svc_policy = compile_firewall_policy(&svc_rules, &wildcard, &svc_reg, &dns).unwrap();
    let svc_ebpf = compile_ebpf_firewall_plan(&svc_policy).unwrap();
    assert!(svc_ebpf.evaluate(Ipv4Addr::new(10, 233, 0, 5), 19991, IpProto::Tcp));
    assert!(!svc_ebpf.evaluate(Ipv4Addr::new(10, 233, 0, 5), 80, IpProto::Tcp));
    assert!(!svc_ebpf.evaluate(Ipv4Addr::new(10, 0, 0, 1), 19991, IpProto::Tcp));
    assert!(!svc_ebpf.evaluate(Ipv4Addr::new(169, 254, 169, 254), 80, IpProto::Tcp));
}

#[test]
fn gap_p0_05_pids_max_clamping_and_env_sanitization_container_and_fncall() {
    let env_with = |k: &str, v: &str| {
        let mut m = BTreeMap::new();
        m.insert(k.to_string(), v.to_string());
        m
    };

    for (raw, node_cap, expected) in [
        ("999999", 256u32, 256u32),
        ("4294967295", 256, 256),
        ("999999999999999999999", 256, 256),
        ("max", 256, 256),
        ("MAX", 128, 128),
        ("-1", 256, 256),
        ("-9999", 128, 128),
        ("0", 256, 256),
        ("", 256, 256),
        ("   ", 128, 128),
        ("not-a-number", 256, 256),
        ("1", 256, MIN_SAFE_PIDS_MAX),
        ("5", 128, MIN_SAFE_PIDS_MAX),
        ("16", 256, 16),
        ("64", 128, 64),
        ("96", 512, 96),
        (" 48 ", 256, 48),
        ("256", 256, 256),
        ("50", 12, 12),
        ("1", 12, 12),
    ] {
        let m = env_with("STRATABOX_PIDS_MAX", raw);
        assert_eq!(
            clamp_sandbox_pids_max(&m, node_cap),
            expected,
            "container clamp failed for raw='{raw}' cap={node_cap}"
        );
        assert_eq!(
            clamp_fncall_pids_max(&m, node_cap),
            expected,
            "fncall clamp failed for raw='{raw}' cap={node_cap}"
        );
    }
    assert_eq!(clamp_sandbox_pids_max(&BTreeMap::new(), 256), 256);
    assert_eq!(clamp_fncall_pids_max(&BTreeMap::new(), 128), 128);
    assert_eq!(
        clamp_sandbox_pids_max(&env_with("stratabox_pids_max", "999999"), 256),
        256
    );
    assert_eq!(
        clamp_fncall_pids_max(&env_with("stratabox_pids_max", "64"), 128),
        64
    );

    let mut ctr_env = BTreeMap::new();
    ctr_env.insert("STRATABOX_PIDS_MAX".into(), "999999".into());
    ctr_env.insert("STRATABOX_INIT_USER".into(), "root".into());
    ctr_env.insert("stratabox_vm_disk_direct".into(), "1".into());
    ctr_env.insert("STRATABOX_FORCE_DISK_BIOS_BOOT".into(), "1".into());
    ctr_env.insert("__STRATABOX_STATE".into(), "evil".into());
    ctr_env.insert("vm_image".into(), "/etc/passwd".into());
    ctr_env.insert("LD_PRELOAD".into(), "/workspace/hijack.so".into());
    ctr_env.insert("LD_AUDIT".into(), "/workspace/audit.so".into());
    ctr_env.insert("STRATABOX_OCI_WORKDIR".into(), "/testbed".into());
    ctr_env.insert("APP_MODE".into(), "prod".into());

    let clean_ctr = sanitize_container_tenant_env(&ctr_env);
    assert_eq!(clean_ctr.len(), 2);
    assert_eq!(
        clean_ctr.get("STRATABOX_OCI_WORKDIR").map(String::as_str),
        Some("/testbed")
    );
    assert_eq!(clean_ctr.get("APP_MODE").map(String::as_str), Some("prod"));

    let vm_cpio = build_vm_sandbox_overlay_cpio(&ctr_env, None, &["1.1.1.1".into()]).unwrap();
    let vm_cpio_text = String::from_utf8_lossy(&vm_cpio);
    assert!(vm_cpio_text.contains("STRATABOX_OCI_WORKDIR"));
    assert!(vm_cpio_text.contains("APP_MODE"));
    assert!(!vm_cpio_text.contains("STRATABOX_VM_DISK_DIRECT"));
    assert!(!vm_cpio_text.contains("STRATABOX_INIT_USER"));
    assert!(!vm_cpio_text.contains("LD_PRELOAD"));

    let mut fn_env = BTreeMap::new();
    fn_env.insert("STRATABOX_PIDS_MAX".into(), "999999".into());
    fn_env.insert("STRATABOX_GPU_HARDWARE_DETECTED".into(), "1".into());
    fn_env.insert(
        "STRATABOX_GPU_ALLOCATION_MODE".into(),
        "exclusive-gpu".into(),
    );
    fn_env.insert("STRATABOX_OCI_WORKDIR".into(), "/etc".into());
    fn_env.insert("CUDA_VISIBLE_DEVICES".into(), "0,1,2,3".into());
    fn_env.insert("NVIDIA_VISIBLE_DEVICES".into(), "all".into());
    fn_env.insert("LD_PRELOAD".into(), "/tmp/evil.so".into());
    fn_env.insert("USER_KEY".into(), "ok_value".into());

    let clean_fn = sanitize_fncall_tenant_env(&fn_env);
    assert_eq!(clean_fn.len(), 1);
    assert_eq!(
        clean_fn.get("USER_KEY").map(String::as_str),
        Some("ok_value")
    );

    let wrapper = fncall::render_fncall_env_wrapper(&fn_env, "/tmp/.stratabox_long_cmd.sh");
    assert!(wrapper.contains("export USER_KEY='ok_value'\n"));
    assert!(!wrapper.contains("CUDA_VISIBLE_DEVICES"));
    assert!(!wrapper.contains("STRATABOX_"));
    assert!(!wrapper.contains("LD_PRELOAD"));
}
