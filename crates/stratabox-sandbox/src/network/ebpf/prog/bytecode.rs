//! Bytecode assemblers for `connect4`/`udp4_sendmsg`, `connect6`/`udp6_sendmsg`, and legacy cgroup socket programs.

use super::*;

/// Assemble the node-global IPv4 `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` program (`connect4` & `udp4_sendmsg`).
pub fn build_global_connect4_ebpf(outer_v4_map_fd: i32) -> Vec<EbpfInsn> {
    let mut prog = Vec::with_capacity(96);
    let mut jmp_allow = Vec::new();
    let mut jmp_deny = Vec::new();

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_6, REG_1, 0, 0));
    prog.push(op(
        EBPF_JMP | EBPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_CURRENT_CGROUP_ID,
    ));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_DW, REG_10_FP, REG_0, -8, 0));

    push_ld_map_fd(&mut prog, REG_1, outer_v4_map_fd);
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -8));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_7, REG_0, 0, 0));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_8, REG_6, 4, 0));

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_8, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_1, 0, 0, 0xff));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_1, 0, 0, 127));

    let imds_ne = i32::from(u16::from_ne_bytes([169, 254]));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_8, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_1, 0, 0, 0xffff));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_1, 0, 0, imds_ne));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_2, REG_6, 24, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_2, 0, 0, 0xffff));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_3, REG_6, 36, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_3, 0, 0, 0xff));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_9, REG_3, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_LSH | EBPF_K, REG_9, 0, 0, 16));
    prog.push(op(EBPF_ALU64 | EBPF_OR | EBPF_X, REG_9, REG_2, 0, 0));

    prog.push(op(EBPF_ST | EBPF_MEM | EBPF_W, REG_10_FP, 0, -16, 32));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_8, -12, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_7, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -16));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));

    emit_eval_global_lpm_val(&mut prog, &mut jmp_allow, &mut jmp_deny);

    let deny_idx = prog.len();
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_K, REG_0, 0, 0, 0));
    prog.push(op(EBPF_JMP | EBPF_EXIT, 0, 0, 0, 0));

    let allow_idx = prog.len();
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_K, REG_0, 0, 0, 1));
    prog.push(op(EBPF_JMP | EBPF_EXIT, 0, 0, 0, 0));

    for idx in jmp_allow {
        prog[idx].off = (allow_idx - idx - 1) as i16;
    }
    for idx in jmp_deny {
        prog[idx].off = (deny_idx - idx - 1) as i16;
    }

    prog
}

/// Assemble the node-global IPv6 `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` program (`connect6` & `udp6_sendmsg`).
pub fn build_global_connect6_ebpf(outer_v6_map_fd: i32, outer_v4_map_fd: i32) -> Vec<EbpfInsn> {
    let mut prog = Vec::with_capacity(176);
    let mut jmp_allow = Vec::new();
    let mut jmp_deny = Vec::new();
    let mut jmp_pure_v6 = Vec::new();

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_6, REG_1, 0, 0));
    prog.push(op(
        EBPF_JMP | EBPF_CALL,
        0,
        0,
        0,
        BPF_FUNC_GET_CURRENT_CGROUP_ID,
    ));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_DW, REG_10_FP, REG_0, -8, 0));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_2, REG_6, 24, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_2, 0, 0, 0xffff));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_3, REG_6, 36, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_3, 0, 0, 0xff));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_9, REG_3, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_LSH | EBPF_K, REG_9, 0, 0, 16));
    prog.push(op(EBPF_ALU64 | EBPF_OR | EBPF_X, REG_9, REG_2, 0, 0));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_1, REG_6, 8, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_2, REG_6, 12, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_3, REG_6, 16, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_8, REG_6, 20, 0));

    prog.push(op(EBPF_ST | EBPF_MEM | EBPF_W, REG_10_FP, 0, -32, 128));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_1, -28, 0));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_2, -24, 0));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_3, -20, 0));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_8, -16, 0));

    let mapped_w2 = u32::from_ne_bytes([0, 0, 0xff, 0xff]);
    let mapped_lo = (mapped_w2 & 0xffff) as i32;
    let mapped_hi = (mapped_w2 >> 16) as i32;

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_4, REG_1, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_OR | EBPF_X, REG_4, REG_2, 0, 0));
    jmp_pure_v6.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_4, 0, 0, 0));

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_4, REG_3, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_4, 0, 0, 0xffff));
    jmp_pure_v6.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_4, 0, 0, mapped_lo));

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_4, REG_3, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_RSH | EBPF_K, REG_4, 0, 0, 16));
    jmp_pure_v6.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_4, 0, 0, mapped_hi));

    // --- IPv4-mapped IPv6 (`::ffff:a.b.c.d`) branch (`R8 = ip4_be`) ---
    push_ld_map_fd(&mut prog, REG_1, outer_v4_map_fd);
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -8));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_7, REG_0, 0, 0));

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_8, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_1, 0, 0, 0xff));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_1, 0, 0, 127));

    let imds_v4_ne = i32::from(u16::from_ne_bytes([169, 254]));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_8, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_1, 0, 0, 0xffff));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_1, 0, 0, imds_v4_ne));

    prog.push(op(EBPF_ST | EBPF_MEM | EBPF_W, REG_10_FP, 0, -40, 32));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_8, -36, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_7, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -40));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));

    emit_eval_global_lpm_val(&mut prog, &mut jmp_allow, &mut jmp_deny);
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 0, 0));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_0, 0, 0, 0));

    // --- Pure IPv6 branch ---
    let pure_v6_idx = prog.len();
    for idx in jmp_pure_v6 {
        prog[idx].off = (pure_v6_idx - idx - 1) as i16;
    }

    push_ld_map_fd(&mut prog, REG_1, outer_v6_map_fd);
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -8));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_7, REG_0, 0, 0));

    let v6_loopback_w3 = u32::from_ne_bytes([0, 0, 0, 1]) as i32;
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_1, REG_10_FP, -28, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_2, REG_10_FP, -24, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_3, REG_10_FP, -20, 0));
    prog.push(op(EBPF_ALU64 | EBPF_OR | EBPF_X, REG_1, REG_2, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_OR | EBPF_X, REG_1, REG_3, 0, 0));
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_1, 0, 1, 0));
    jmp_allow.push(prog.len());
    prog.push(op(
        EBPF_JMP | EBPF_JEQ | EBPF_K,
        REG_8,
        0,
        0,
        v6_loopback_w3,
    ));

    let fe80_mask = i32::from(u16::from_ne_bytes([0xff, 0xc0]));
    let fe80_val = i32::from(u16::from_ne_bytes([0xfe, 0x80]));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_H, REG_1, REG_10_FP, -28, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_1, 0, 0, fe80_mask));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_1, 0, 0, fe80_val));

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_7, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -32));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));

    emit_eval_global_lpm_val(&mut prog, &mut jmp_allow, &mut jmp_deny);

    let deny_idx = prog.len();
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_K, REG_0, 0, 0, 0));
    prog.push(op(EBPF_JMP | EBPF_EXIT, 0, 0, 0, 0));

    let allow_idx = prog.len();
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_K, REG_0, 0, 0, 1));
    prog.push(op(EBPF_JMP | EBPF_EXIT, 0, 0, 0, 0));

    for idx in jmp_allow {
        prog[idx].off = (allow_idx - idx - 1) as i16;
    }
    for idx in jmp_deny {
        prog[idx].off = (deny_idx - idx - 1) as i16;
    }

    prog
}

/// Legacy single-cgroup `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` bytecode assembler retained for API compatibility.
pub fn build_cgroup_sock_addr_ebpf(
    gen_map_fd: i32,
    exact_map_fd: i32,
    lpm_map_fd: i32,
) -> Vec<EbpfInsn> {
    let mut prog = Vec::with_capacity(96);
    let mut jmp_allow = Vec::new();
    let mut jmp_deny = Vec::new();

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_6, REG_1, 0, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_8, REG_6, 4, 0));

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_8, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_1, 0, 0, 0xff));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_1, 0, 0, 127));

    let imds_ne = i32::from(u16::from_ne_bytes([169, 254]));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_8, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_1, 0, 0, 0xffff));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_1, 0, 0, imds_ne));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_2, REG_6, 24, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_2, 0, 0, 0xffff));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_3, REG_6, 36, 0));
    prog.push(op(EBPF_ALU64 | EBPF_AND | EBPF_K, REG_3, 0, 0, 0xff));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_9, REG_3, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_LSH | EBPF_K, REG_9, 0, 0, 16));
    prog.push(op(EBPF_ALU64 | EBPF_OR | EBPF_X, REG_9, REG_2, 0, 0));

    prog.push(op(EBPF_ST | EBPF_MEM | EBPF_W, REG_10_FP, 0, -4, 0));
    push_ld_map_fd(&mut prog, REG_1, gen_map_fd);
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -4));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 0, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_DW, REG_7, REG_0, 0, 0));

    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_8, -16, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_9, 0, 0));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_H, REG_10_FP, REG_1, -12, 0));
    prog.push(op(EBPF_ALU64 | EBPF_RSH | EBPF_K, REG_1, 0, 0, 16));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_B, REG_10_FP, REG_1, -10, 0));
    prog.push(op(EBPF_ST | EBPF_MEM | EBPF_B, REG_10_FP, 0, -9, 0));
    push_ld_map_fd(&mut prog, REG_1, exact_map_fd);
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -16));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 2, 0));
    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_DW, REG_1, REG_0, 0, 0));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JGE | EBPF_X, REG_1, REG_7, 0, 0));

    prog.push(op(EBPF_ST | EBPF_MEM | EBPF_W, REG_10_FP, 0, -16, 32));
    prog.push(op(EBPF_STX | EBPF_MEM | EBPF_W, REG_10_FP, REG_8, -12, 0));
    push_ld_map_fd(&mut prog, REG_1, lpm_map_fd);
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_2, REG_10_FP, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_ADD | EBPF_K, REG_2, 0, 0, -16));
    prog.push(op(EBPF_JMP | EBPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 0, 0));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_DW, REG_1, REG_0, 0, 0));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JLT | EBPF_X, REG_1, REG_7, 0, 0));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_2, REG_0, 8, 0));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_3, REG_2, 0, 0));
    prog.push(op(
        EBPF_ALU64 | EBPF_AND | EBPF_K,
        REG_3,
        0,
        0,
        LPM_FLAG_DENY as i32,
    ));
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_3, 0, 0, 0));

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_3, REG_2, 0, 0));
    prog.push(op(
        EBPF_ALU64 | EBPF_AND | EBPF_K,
        REG_3,
        0,
        0,
        LPM_FLAG_ALLOW_ALL as i32,
    ));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_3, 0, 0, 0));

    let deny_idx = prog.len();
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_K, REG_0, 0, 0, 0));
    prog.push(op(EBPF_JMP | EBPF_EXIT, 0, 0, 0, 0));

    let allow_idx = prog.len();
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_K, REG_0, 0, 0, 1));
    prog.push(op(EBPF_JMP | EBPF_EXIT, 0, 0, 0, 0));

    for idx in jmp_allow {
        prog[idx].off = (allow_idx - idx - 1) as i16;
    }
    for idx in jmp_deny {
        prog[idx].off = (deny_idx - idx - 1) as i16;
    }

    prog
}
