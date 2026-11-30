use super::*;
use crate::network::compile_ebpf_firewall_plan;
use crate::network::policy::{
    compile_firewall_policy, ipv4_prefix_mask, ipv6_prefix_mask, EndpointRule,
    ServiceEndpointRegistry,
};
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Minimal 64-bit eBPF bytecode VM executing `build_global_connect4_ebpf` and
/// `build_global_connect6_ebpf` instruction-by-instruction against mock outer `HASH_OF_MAPS`
/// and inner `LPM_TRIE` tables in unprivileged unit tests.
fn emulate_sock_addr_ebpf(
    insns: &[EbpfInsn],
    ctx_bytes: &[u8; 64],
    cgroup_id: u64,
    outer_v4_fd: i32,
    outer_v6_fd: i32,
    outer_v4: &BTreeMap<u64, BTreeMap<(u8, u32), Vec<u8>>>,
    outer_v6: &BTreeMap<u64, BTreeMap<(u8, u128), Vec<u8>>>,
) -> u64 {
    const CTX_BASE: u64 = 0x1000_0000;
    const STACK_TOP: u64 = 0x2000_0200;
    const INNER_V4_TAG_BASE: u64 = 0x3000_0000;
    const INNER_V6_TAG_BASE: u64 = 0x4000_0000;
    const MAP_VAL_BASE: u64 = 0x5000_0000;

    let mut regs = [0u64; 11];
    regs[1] = CTX_BASE;
    regs[10] = STACK_TOP;
    let mut stack = [0u8; 512];
    let mut scratch_val = vec![0u8; 256];
    let mut v4_handles: Vec<u64> = Vec::new();
    let mut v6_handles: Vec<u64> = Vec::new();

    let read_mem = |addr: u64, size: usize, stack: &[u8; 512], val_buf: &[u8]| -> u64 {
        let slice = if addr >= CTX_BASE && addr + (size as u64) <= CTX_BASE + 64 {
            let off = (addr - CTX_BASE) as usize;
            &ctx_bytes[off..off + size]
        } else if addr >= STACK_TOP - 512 && addr + (size as u64) <= STACK_TOP {
            let off = (addr - (STACK_TOP - 512)) as usize;
            &stack[off..off + size]
        } else if addr >= MAP_VAL_BASE && addr + (size as u64) <= MAP_VAL_BASE + (val_buf.len() as u64)
        {
            let off = (addr - MAP_VAL_BASE) as usize;
            &val_buf[off..off + size]
        } else {
            panic!("invalid eBPF memory read at {addr:#x} size={size}");
        };
        match size {
            1 => slice[0] as u64,
            2 => u16::from_ne_bytes([slice[0], slice[1]]) as u64,
            4 => u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]) as u64,
            8 => u64::from_ne_bytes(slice.try_into().unwrap()),
            _ => unreachable!(),
        }
    };

    let write_stack = |addr: u64, size: usize, val: u64, stack: &mut [u8; 512]| {
        assert!(
            addr >= STACK_TOP - 512 && addr + (size as u64) <= STACK_TOP,
            "invalid eBPF stack write at {addr:#x} size={size}"
        );
        let off = (addr - (STACK_TOP - 512)) as usize;
        match size {
            1 => stack[off] = val as u8,
            2 => stack[off..off + 2].copy_from_slice(&(val as u16).to_ne_bytes()),
            4 => stack[off..off + 4].copy_from_slice(&(val as u32).to_ne_bytes()),
            8 => stack[off..off + 8].copy_from_slice(&val.to_ne_bytes()),
            _ => unreachable!(),
        }
    };

    let mut pc = 0usize;
    while pc < insns.len() {
        let insn = insns[pc];
        let dst = (insn.regs & 0x0f) as usize;
        let src = ((insn.regs >> 4) & 0x0f) as usize;
        let class = insn.code & 0x07;

        match class {
            EBPF_LD => {
                assert_eq!(insn.code, EBPF_LD | EBPF_DW | EBPF_IMM);
                let hi = insns[pc + 1].imm as u32 as u64;
                let lo = insn.imm as u32 as u64;
                regs[dst] = (hi << 32) | lo;
                pc += 2;
                continue;
            }
            EBPF_LDX => {
                let sz = match insn.code & 0x18 {
                    EBPF_B => 1,
                    EBPF_H => 2,
                    EBPF_W => 4,
                    EBPF_DW => 8,
                    _ => panic!("unsupported LDX size"),
                };
                let addr = (regs[src] as i64 + insn.off as i64) as u64;
                regs[dst] = read_mem(addr, sz, &stack, &scratch_val);
            }
            EBPF_ST | EBPF_STX => {
                let sz = match insn.code & 0x18 {
                    EBPF_B => 1,
                    EBPF_H => 2,
                    EBPF_W => 4,
                    EBPF_DW => 8,
                    _ => panic!("unsupported ST size"),
                };
                let addr = (regs[dst] as i64 + insn.off as i64) as u64;
                let val = if class == EBPF_ST {
                    insn.imm as i64 as u64
                } else {
                    regs[src]
                };
                write_stack(addr, sz, val, &mut stack);
            }
            EBPF_ALU64 => {
                let rhs = if (insn.code & 0x08) == EBPF_X {
                    regs[src]
                } else {
                    insn.imm as i64 as u64
                };
                match insn.code & 0xf0 {
                    EBPF_MOV => regs[dst] = rhs,
                    EBPF_ADD => regs[dst] = regs[dst].wrapping_add(rhs),
                    EBPF_OR => regs[dst] |= rhs,
                    EBPF_AND => regs[dst] &= rhs,
                    EBPF_LSH => regs[dst] <<= rhs & 63,
                    EBPF_RSH => regs[dst] >>= rhs & 63,
                    _ => panic!("unsupported ALU64 op {:#x}", insn.code),
                }
            }
            EBPF_JMP => match insn.code & 0xf0 {
                EBPF_EXIT => return regs[0],
                EBPF_CALL => {
                    match insn.imm {
                        BPF_FUNC_GET_CURRENT_CGROUP_ID => {
                            regs[0] = cgroup_id;
                        }
                        BPF_FUNC_MAP_LOOKUP_ELEM => {
                            let map_ref = regs[1];
                            let key_ptr = regs[2];
                            if map_ref == outer_v4_fd as u32 as u64 {
                                let cg = read_mem(key_ptr, 8, &stack, &scratch_val);
                                if outer_v4.contains_key(&cg) {
                                    let idx = v4_handles.len() as u64;
                                    v4_handles.push(cg);
                                    regs[0] = INNER_V4_TAG_BASE + idx;
                                } else {
                                    regs[0] = 0;
                                }
                            } else if map_ref == outer_v6_fd as u32 as u64 {
                                let cg = read_mem(key_ptr, 8, &stack, &scratch_val);
                                if outer_v6.contains_key(&cg) {
                                    let idx = v6_handles.len() as u64;
                                    v6_handles.push(cg);
                                    regs[0] = INNER_V6_TAG_BASE + idx;
                                } else {
                                    regs[0] = 0;
                                }
                            } else if (INNER_V4_TAG_BASE..INNER_V6_TAG_BASE).contains(&map_ref) {
                                let cg = v4_handles[(map_ref - INNER_V4_TAG_BASE) as usize];
                                let pfx = read_mem(key_ptr, 4, &stack, &scratch_val);
                                assert_eq!(pfx, 32);
                                let ip_be = read_mem(key_ptr + 4, 4, &stack, &scratch_val) as u32;
                                let ip_host = u32::from_be(ip_be);
                                let inner = &outer_v4[&cg];
                                let matched = inner
                                    .iter()
                                    .rev()
                                    .find(|&(&(p, net), _)| (ip_host & ipv4_prefix_mask(p)) == net);
                                if let Some((_, val_bytes)) = matched {
                                    scratch_val[..val_bytes.len()].copy_from_slice(val_bytes);
                                    regs[0] = MAP_VAL_BASE;
                                } else {
                                    regs[0] = 0;
                                }
                            } else if (INNER_V6_TAG_BASE..MAP_VAL_BASE).contains(&map_ref) {
                                let cg = v6_handles[(map_ref - INNER_V6_TAG_BASE) as usize];
                                let pfx = read_mem(key_ptr, 4, &stack, &scratch_val);
                                assert_eq!(pfx, 128);
                                let mut ip6_bytes = [0u8; 16];
                                for i in 0..4 {
                                    let w =
                                        read_mem(key_ptr + 4 + (i * 4) as u64, 4, &stack, &scratch_val)
                                            as u32;
                                    ip6_bytes[i * 4..(i + 1) * 4].copy_from_slice(&w.to_ne_bytes());
                                }
                                let ip6_u128 = u128::from_be_bytes(ip6_bytes);
                                let inner = &outer_v6[&cg];
                                let matched = inner
                                    .iter()
                                    .rev()
                                    .find(|&(&(p, net), _)| (ip6_u128 & ipv6_prefix_mask(p)) == net);
                                if let Some((_, val_bytes)) = matched {
                                    scratch_val[..val_bytes.len()].copy_from_slice(val_bytes);
                                    regs[0] = MAP_VAL_BASE;
                                } else {
                                    regs[0] = 0;
                                }
                            } else {
                                panic!("unknown map_ref {map_ref:#x}");
                            }
                        }
                        other => panic!("unsupported helper #{other}"),
                    }
                    for r in &mut regs[1..=5] {
                        *r = 0xdead_beef_cafe_babe;
                    }
                }
                j => {
                    let rhs = if (insn.code & 0x08) == EBPF_X {
                        regs[src]
                    } else {
                        insn.imm as i64 as u64
                    };
                    let take = match j {
                        EBPF_JEQ => regs[dst] == rhs,
                        EBPF_JNE => regs[dst] != rhs,
                        EBPF_JGE => regs[dst] >= rhs,
                        EBPF_JLT => regs[dst] < rhs,
                        _ => panic!("unsupported jump {j:#x}"),
                    };
                    if take {
                        pc = (pc as isize + 1 + insn.off as isize) as usize;
                        continue;
                    }
                }
            },
            _ => panic!("unsupported insn class {class:#x}"),
        }
        pc += 1;
    }
    panic!("program fell off end without EXIT");
}

fn make_ctx_v4(ip: Ipv4Addr, port: u16, proto: i32) -> [u8; 64] {
    let mut ctx = [0u8; 64];
    ctx[0..4].copy_from_slice(&(libc::AF_INET as u32).to_ne_bytes());
    ctx[4..8].copy_from_slice(&ip.octets());
    let port_be = port.to_be() as u32;
    ctx[24..28].copy_from_slice(&port_be.to_ne_bytes());
    ctx[36..40].copy_from_slice(&(proto as u32).to_ne_bytes());
    ctx
}

fn make_ctx_v6(ip: Ipv6Addr, port: u16, proto: i32) -> [u8; 64] {
    let mut ctx = [0u8; 64];
    ctx[0..4].copy_from_slice(&(libc::AF_INET6 as u32).to_ne_bytes());
    ctx[8..24].copy_from_slice(&ip.octets());
    let port_be = port.to_be() as u32;
    ctx[24..28].copy_from_slice(&port_be.to_ne_bytes());
    ctx[36..40].copy_from_slice(&(proto as u32).to_ne_bytes());
    ctx
}

#[test]
fn global_connect4_and_connect6_bytecode_hash_of_maps_and_ipv4_mapped_ipv6_bypass_prevention() {
    let reg = ServiceEndpointRegistry::empty();
    reg.register_service(
        "dual_svc",
        vec![
            EndpointRule::tcp("93.184.216.0/24", 443),
            EndpointRule::tcp("2606:4700::/32", 443),
        ],
    );
    let mut rules = BTreeMap::new();
    rules.insert("dual_svc".to_string(), true);
    let allowlist = vec![
        "::/0".to_string(),
        "udp://[2001:4860:4860::8888]:53".to_string(),
    ];
    let policy = compile_firewall_policy(&rules, &allowlist, &reg, &["1.1.1.1".into()]).unwrap();
    let plan = compile_ebpf_firewall_plan(&policy).unwrap();

    let restricted_cg: u64 = 42_001;
    let unrestricted_cg: u64 = 99_999;

    let mut outer_v4 = BTreeMap::new();
    outer_v4.insert(restricted_cg, plan.encode_v4_lpm_bytes_for_test());
    let mut outer_v6 = BTreeMap::new();
    outer_v6.insert(restricted_cg, plan.encode_v6_lpm_bytes_for_test());

    let prog4 = build_global_connect4_ebpf(10);
    let prog6 = build_global_connect6_ebpf(20, 10);

    assert!(prog4
        .iter()
        .any(|i| i.code == (EBPF_JMP | EBPF_CALL) && i.imm == BPF_FUNC_GET_CURRENT_CGROUP_ID));
    assert!(prog6
        .iter()
        .any(|i| i.code == (EBPF_JMP | EBPF_CALL) && i.imm == BPF_FUNC_GET_CURRENT_CGROUP_ID));

    let run4 = |cg: u64, ip: Ipv4Addr, port: u16, proto: i32| -> u64 {
        emulate_sock_addr_ebpf(
            &prog4,
            &make_ctx_v4(ip, port, proto),
            cg,
            10,
            20,
            &outer_v4,
            &outer_v6,
        )
    };
    let run6 = |cg: u64, ip: Ipv6Addr, port: u16, proto: i32| -> u64 {
        emulate_sock_addr_ebpf(
            &prog6,
            &make_ctx_v6(ip, port, proto),
            cg,
            10,
            20,
            &outer_v4,
            &outer_v6,
        )
    };

    assert_eq!(
        run4(
            unrestricted_cg,
            Ipv4Addr::new(8, 8, 8, 8),
            80,
            libc::IPPROTO_TCP
        ),
        1
    );
    assert_eq!(
        run6(
            unrestricted_cg,
            "2607:f8b0:4005:805::200e".parse().unwrap(),
            80,
            libc::IPPROTO_TCP
        ),
        1
    );

    assert_eq!(
        run4(restricted_cg, Ipv4Addr::LOCALHOST, 18999, libc::IPPROTO_TCP),
        1
    );
    assert_eq!(
        run4(
            restricted_cg,
            Ipv4Addr::new(1, 1, 1, 1),
            53,
            libc::IPPROTO_UDP
        ),
        1
    );
    assert_eq!(
        run4(
            restricted_cg,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
            libc::IPPROTO_TCP
        ),
        1
    );
    assert_eq!(
        run4(
            restricted_cg,
            Ipv4Addr::new(93, 184, 216, 34),
            80,
            libc::IPPROTO_TCP
        ),
        0
    );
    assert_eq!(
        run4(
            restricted_cg,
            Ipv4Addr::new(169, 254, 169, 254),
            80,
            libc::IPPROTO_TCP
        ),
        0
    );
    assert_eq!(
        run4(
            restricted_cg,
            Ipv4Addr::new(10, 0, 0, 1),
            443,
            libc::IPPROTO_TCP
        ),
        0
    );

    assert_eq!(
        run6(restricted_cg, Ipv6Addr::LOCALHOST, 18999, libc::IPPROTO_TCP),
        1
    );
    assert_eq!(
        run6(
            restricted_cg,
            "2606:4700:4700::1111".parse().unwrap(),
            443,
            libc::IPPROTO_TCP
        ),
        1
    );
    assert_eq!(
        run6(
            restricted_cg,
            "fe80::1".parse().unwrap(),
            80,
            libc::IPPROTO_TCP
        ),
        0,
        "IPv6 link-local fe80::/10 must be blocked even under ::/0"
    );
    assert_eq!(
        run6(
            restricted_cg,
            "fd00:ec2::254".parse().unwrap(),
            80,
            libc::IPPROTO_TCP
        ),
        0,
        "AWS EC2 IPv6 IMDS fd00:ec2::254 (fc00::/7) must be blocked even under ::/0"
    );
    assert_eq!(
        run6(
            restricted_cg,
            "64:ff9b::a9fe:a9fe".parse().unwrap(),
            80,
            libc::IPPROTO_TCP
        ),
        0,
        "NAT64 IMDS 64:ff9b::169.254.169.254 must be blocked even under ::/0"
    );

    assert_eq!(
        run6(
            restricted_cg,
            "::ffff:169.254.169.254".parse().unwrap(),
            80,
            libc::IPPROTO_TCP
        ),
        0,
        "::ffff:169.254.169.254 must be blocked"
    );
    assert_eq!(
        run6(
            restricted_cg,
            "::ffff:10.0.0.1".parse().unwrap(),
            443,
            libc::IPPROTO_TCP
        ),
        0,
        "::ffff:10.0.0.1 must be blocked"
    );
    assert_eq!(
        run6(
            restricted_cg,
            "::ffff:8.8.8.8".parse().unwrap(),
            443,
            libc::IPPROTO_TCP
        ),
        0,
        "::ffff:8.8.8.8:443 must NOT inherit IPv6 ::/0 wildcard when IPv4 8.8.8.8:443 is denied"
    );
    assert_eq!(
        run6(
            restricted_cg,
            "::ffff:93.184.216.34".parse().unwrap(),
            443,
            libc::IPPROTO_TCP
        ),
        1,
        "::ffff:93.184.216.34:443 must be allowed via IPv4 rule"
    );
    assert_eq!(
        run6(
            restricted_cg,
            "::ffff:127.0.0.1".parse().unwrap(),
            8080,
            libc::IPPROTO_TCP
        ),
        1,
        "::ffff:127.0.0.1 loopback must be allowed"
    );
}
