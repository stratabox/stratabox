use super::*;
use std::time::Duration;
use stratabox_proto::error::ErrorCode;

impl RawBpfAttr {
    fn read_u64(&self, offset: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.bytes[offset..offset + 8]);
        u64::from_ne_bytes(b)
    }
}

#[test]
fn hash_of_maps_create_attr_populates_inner_map_fd_and_cap_parser_checks_bits() {
    let attr = build_map_create_attr(BPF_MAP_TYPE_HASH_OF_MAPS, 8, 4, 16_384, 0, Some(99));
    assert_eq!(attr.read_u32(0), BPF_MAP_TYPE_HASH_OF_MAPS);
    assert_eq!(attr.read_u32(4), 8);
    assert_eq!(attr.read_u32(8), 4);
    assert_eq!(attr.read_u32(12), 16_384);
    assert_eq!(attr.read_u32(16), 0);
    assert_eq!(attr.read_u32(20), 99);

    assert_eq!(
        parse_cap_eff_from_proc_status("Name:\ttest\nCapEff:\t000001ffffffffff\n"),
        Some(0x0000_01ff_ffff_ffff)
    );
    assert!(cap_mask_allows_cgroup_ebpf(0x0000_01ff_ffff_ffff));
    assert!(cap_mask_allows_cgroup_ebpf(CAP_BPF_BIT | CAP_NET_ADMIN_BIT));
    assert!(cap_mask_allows_cgroup_ebpf(CAP_SYS_ADMIN_BIT));
    assert!(!cap_mask_allows_cgroup_ebpf(0));
    assert!(!cap_mask_allows_cgroup_ebpf(CAP_BPF_BIT));

    let tmp = tempfile::tempdir().unwrap();
    assert!(
        !host_supports_cgroup_ebpf(tmp.path()),
        "tmpfs directory must not be misidentified as cgroup2fs"
    );
}

#[test]
fn fast_path_bpf_prog_load_attr_keeps_log_fields_and_padding_zeroed() {
    let insns = [EbpfInsn::default(); 3];
    let license = b"GPL\0";
    let attr = build_prog_load_attr(&insns, 3, license, BPF_CGROUP_INET6_CONNECT, None);

    assert_eq!(attr.read_u32(0), BPF_PROG_TYPE_CGROUP_SOCK_ADDR);
    assert_eq!(attr.read_u32(4), 3);
    assert_eq!(attr.read_u64(8), insns.as_ptr() as usize as u64);
    assert_eq!(attr.read_u64(16), license.as_ptr() as usize as u64);
    assert_eq!(attr.read_u32(24), 0);
    assert_eq!(attr.read_u32(28), 0);
    assert_eq!(attr.read_u64(32), 0);
    assert_eq!(attr.read_u32(68), BPF_CGROUP_INET6_CONNECT);
    assert!(attr.bytes[24..68].iter().all(|&b| b == 0));
    assert!(attr.bytes[72..].iter().all(|&b| b == 0));

    let mut log_buf = vec![0u8; BPF_VERIFIER_LOG_BUF_BYTES];
    let diag_attr = build_prog_load_attr(
        &insns,
        3,
        license,
        BPF_CGROUP_UDP6_SENDMSG,
        Some(&mut log_buf),
    );
    assert_eq!(diag_attr.read_u32(24), 1);
    assert_eq!(diag_attr.read_u32(28), BPF_VERIFIER_LOG_BUF_BYTES as u32);
    assert_eq!(diag_attr.read_u64(32), log_buf.as_mut_ptr() as usize as u64);
    assert_eq!(diag_attr.read_u32(68), BPF_CGROUP_UDP6_SENDMSG);
}

#[test]
fn bpf_prog_load_retries_eagain_and_eintr_with_fresh_zeroed_log_fields() {
    let insns = [EbpfInsn::default(); 2];
    let mut calls = 0u32;

    let fd = load_cgroup_sock_addr_prog_with(
        &insns,
        BPF_CGROUP_INET4_CONNECT,
        Duration::ZERO,
        |attr| {
            calls += 1;
            assert_eq!(attr.read_u32(24), 0, "log_level must be 0 on fast path");
            assert_eq!(attr.read_u32(28), 0, "log_size must be 0 on fast path");
            assert_eq!(attr.read_u64(32), 0, "log_buf must be 0 on fast path");
            assert_eq!(
                attr.read_u32(136),
                0,
                "trailing attr fields must stay zeroed"
            );

            attr.write_u32(136, 999);

            match calls {
                1 | 2 => Err(io::Error::from_raw_os_error(libc::EAGAIN)),
                3 => Err(io::Error::from_raw_os_error(libc::EINTR)),
                4 => Ok(42),
                _ => unreachable!("should return immediately after fast-path success"),
            }
        },
    )
    .expect("transient EAGAIN/EINTR must recover on fast path");

    assert_eq!(fd, 42);
    assert_eq!(calls, 4);
}

#[test]
fn bpf_prog_load_permanent_error_runs_diagnostic_retry_with_verifier_log() {
    let insns = [EbpfInsn::default(); 2];
    let mut calls = 0u32;

    let err = load_cgroup_sock_addr_prog_with(
        &insns,
        BPF_CGROUP_UDP4_SENDMSG,
        Duration::ZERO,
        |attr| {
            calls += 1;
            if calls == 1 {
                assert_eq!(attr.read_u32(24), 0);
                assert_eq!(attr.read_u32(28), 0);
                assert_eq!(attr.read_u64(32), 0);
                Err(io::Error::from_raw_os_error(libc::EACCES))
            } else {
                assert_eq!(calls, 2, "permanent error must not retry 10 times");
                assert_eq!(attr.read_u32(24), 1);
                assert_eq!(attr.read_u32(28), BPF_VERIFIER_LOG_BUF_BYTES as u32);
                let log_ptr = attr.read_u64(32) as *mut u8;
                assert!(!log_ptr.is_null());
                let msg = b"R1 invalid mem access\0";
                unsafe {
                    std::ptr::copy_nonoverlapping(msg.as_ptr(), log_ptr, msg.len());
                }
                Err(io::Error::from_raw_os_error(libc::EACCES))
            }
        },
    )
    .expect_err("permanent EACCES must fail");

    assert_eq!(calls, 2);
    assert_eq!(err.code, ErrorCode::Internal);
    assert!(
        err.message.contains("R1 invalid mem access"),
        "verifier log missing from error: {}",
        err.message
    );
}

#[test]
fn bpf_prog_load_recovers_if_diagnostic_retry_succeeds_after_transient_exhaustion() {
    let insns = [EbpfInsn::default(); 1];
    let mut calls = 0u32;

    let fd = load_cgroup_sock_addr_prog_with(
        &insns,
        BPF_CGROUP_INET4_CONNECT,
        Duration::ZERO,
        |attr| {
            calls += 1;
            if calls <= BPF_PROG_LOAD_MAX_ATTEMPTS {
                assert_eq!(attr.read_u32(24), 0);
                Err(io::Error::from_raw_os_error(libc::EAGAIN))
            } else {
                assert_eq!(calls, BPF_PROG_LOAD_MAX_ATTEMPTS + 1);
                assert_eq!(attr.read_u32(24), 1);
                Ok(77)
            }
        },
    )
    .expect("diagnostic retry success should return fd");

    assert_eq!(fd, 77);
    assert_eq!(calls, BPF_PROG_LOAD_MAX_ATTEMPTS + 1);
}
