//! 64-bit eBPF `BPF_PROG_TYPE_CGROUP_SOCK_ADDR` instruction primitives and LPM evaluation helpers.

mod bytecode;
#[cfg(test)]
mod tests;

pub use self::bytecode::{
    build_cgroup_sock_addr_ebpf, build_global_connect4_ebpf, build_global_connect6_ebpf,
};

pub const BPF_FUNC_MAP_LOOKUP_ELEM: i32 = 1;
pub const BPF_FUNC_GET_CURRENT_CGROUP_ID: i32 = 80;
pub(super) const BPF_PSEUDO_MAP_FD: u8 = 1;

pub(super) const EBPF_LD: u8 = 0x00;
pub(super) const EBPF_LDX: u8 = 0x01;
pub(super) const EBPF_ST: u8 = 0x02;
pub(super) const EBPF_STX: u8 = 0x03;
pub(super) const EBPF_JMP: u8 = 0x05;
pub(super) const EBPF_ALU64: u8 = 0x07;

pub(super) const EBPF_W: u8 = 0x00;
pub(super) const EBPF_H: u8 = 0x08;
pub(super) const EBPF_B: u8 = 0x10;
pub(super) const EBPF_IMM: u8 = 0x00;
pub(super) const EBPF_DW: u8 = 0x18;
pub(super) const EBPF_MEM: u8 = 0x60;

pub(super) const EBPF_ADD: u8 = 0x00;
pub(super) const EBPF_OR: u8 = 0x40;
pub(super) const EBPF_AND: u8 = 0x50;
pub(super) const EBPF_LSH: u8 = 0x60;
pub(super) const EBPF_RSH: u8 = 0x70;
pub(super) const EBPF_MOV: u8 = 0xb0;

pub(super) const EBPF_JEQ: u8 = 0x10;
pub(super) const EBPF_JGE: u8 = 0x30;
pub(super) const EBPF_JNE: u8 = 0x50;
pub(super) const EBPF_JLT: u8 = 0xa0;
pub(super) const EBPF_CALL: u8 = 0x80;
pub(super) const EBPF_EXIT: u8 = 0x90;

pub(super) const EBPF_K: u8 = 0x00;
pub(super) const EBPF_X: u8 = 0x08;

pub(super) const REG_0: u8 = 0;
pub(super) const REG_1: u8 = 1;
pub(super) const REG_2: u8 = 2;
pub(super) const REG_3: u8 = 3;
pub(super) const REG_4: u8 = 4;
pub(super) const REG_6: u8 = 6;
pub(super) const REG_7: u8 = 7;
pub(super) const REG_8: u8 = 8;
pub(super) const REG_9: u8 = 9;
pub(super) const REG_10_FP: u8 = 10;

pub(in crate::network::ebpf) const LPM_MAX_PORT_SLOTS: usize = 16;
pub(in crate::network::ebpf) const LPM_PORT_SLOT_UNUSED: u32 = u32::MAX;
pub(in crate::network::ebpf) const LPM_FLAG_ALLOW_ALL: u32 = 1 << 0;
pub(in crate::network::ebpf) const LPM_FLAG_ALLOW_ALL_TCP: u32 = 1 << 1;
pub(in crate::network::ebpf) const LPM_FLAG_ALLOW_ALL_UDP: u32 = 1 << 2;
pub(in crate::network::ebpf) const LPM_FLAG_DENY: u32 = 1 << 3;

/// Raw 8-byte 64-bit eBPF instruction (`struct bpf_insn`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EbpfInsn {
    pub code: u8,
    pub regs: u8,
    pub off: i16,
    pub imm: i32,
}

impl EbpfInsn {
    #[inline]
    pub const fn new(code: u8, dst_reg: u8, src_reg: u8, off: i16, imm: i32) -> Self {
        Self {
            code,
            regs: (dst_reg & 0x0f) | ((src_reg & 0x0f) << 4),
            off,
            imm,
        }
    }
}

#[inline]
pub(super) const fn op(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> EbpfInsn {
    EbpfInsn::new(code, dst, src, off, imm)
}

pub(super) fn push_ld_map_fd(prog: &mut Vec<EbpfInsn>, dst_reg: u8, map_fd: i32) {
    prog.push(op(
        EBPF_LD | EBPF_DW | EBPF_IMM,
        dst_reg,
        BPF_PSEUDO_MAP_FD,
        0,
        map_fd,
    ));
    prog.push(op(0, 0, 0, 0, 0));
}

/// Emit evaluation of a `GlobalLpmRuleVal` (`flags: u32`, `pad: u32`, `entries: [u32; LPM_MAX_PORT_SLOTS]`)
/// returned in `R0` from an inner `BPF_MAP_TYPE_LPM_TRIE` lookup, given `R9 = (proto << 16) | port_be`.
pub(super) fn emit_eval_global_lpm_val(
    prog: &mut Vec<EbpfInsn>,
    jmp_allow: &mut Vec<usize>,
    jmp_deny: &mut Vec<usize>,
) {
    jmp_deny.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_K, REG_0, 0, 0, 0));

    prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_2, REG_0, 0, 0));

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

    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_1, REG_9, 0, 0));
    prog.push(op(EBPF_ALU64 | EBPF_RSH | EBPF_K, REG_1, 0, 0, 16));

    prog.push(op(
        EBPF_JMP | EBPF_JNE | EBPF_K,
        REG_1,
        0,
        3,
        libc::IPPROTO_TCP,
    ));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_3, REG_2, 0, 0));
    prog.push(op(
        EBPF_ALU64 | EBPF_AND | EBPF_K,
        REG_3,
        0,
        0,
        LPM_FLAG_ALLOW_ALL_TCP as i32,
    ));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_3, 0, 0, 0));

    prog.push(op(
        EBPF_JMP | EBPF_JNE | EBPF_K,
        REG_1,
        0,
        3,
        libc::IPPROTO_UDP,
    ));
    prog.push(op(EBPF_ALU64 | EBPF_MOV | EBPF_X, REG_3, REG_2, 0, 0));
    prog.push(op(
        EBPF_ALU64 | EBPF_AND | EBPF_K,
        REG_3,
        0,
        0,
        LPM_FLAG_ALLOW_ALL_UDP as i32,
    ));
    jmp_allow.push(prog.len());
    prog.push(op(EBPF_JMP | EBPF_JNE | EBPF_K, REG_3, 0, 0, 0));

    for slot in 0..LPM_MAX_PORT_SLOTS {
        let byte_off = (8 + slot * 4) as i16;
        prog.push(op(EBPF_LDX | EBPF_MEM | EBPF_W, REG_3, REG_0, byte_off, 0));
        jmp_allow.push(prog.len());
        prog.push(op(EBPF_JMP | EBPF_JEQ | EBPF_X, REG_3, REG_9, 0, 0));
    }
}
